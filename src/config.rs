//! Typed, validated view of the four config files. Nothing is applied or saved
//! unless the whole set passes validation.

use crate::uci::{Doc, Section};
use std::fs;
use std::net::Ipv4Addr;

pub type Mac = [u8; 6];

pub const FILES: [(&str, &str); 4] = [
    ("network", include_str!("../config/network")),
    ("dhcp", include_str!("../config/dhcp")),
    ("firewall", include_str!("../config/firewall")),
    ("system", include_str!("../config/system")),
];

#[derive(Clone, Debug, PartialEq)]
pub enum WanProto {
    None,
    Dhcp,
    Static { ip: Ipv4Addr, prefix: u8, gateway: Ipv4Addr },
    Pppoe(Pppoe),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Pppoe {
    pub username: String,
    pub password: String,
    /// Only answer access concentrators offering this service / with this name.
    pub service: Option<String>,
    pub ac: Option<String>,
    pub mtu: u16,
}

/// The kernel interface a PPPoE session runs on: the IP side of the WAN.
pub const PPP_DEV: &str = "ppp0";

/// An 802.1Q interface: `name` carries frames tagged `vid` on `parent`.
#[derive(Clone, Debug, PartialEq)]
pub struct Vlan {
    pub name: String,
    pub parent: String,
    pub vid: u16,
}

#[derive(Clone, Debug)]
pub struct Host {
    pub name: String,
    pub mac: Option<Mac>,
    pub ip: Ipv4Addr,
}

#[derive(Clone, Debug)]
pub struct Redirect {
    pub protos: Vec<u8>,
    pub sport: (u16, u16),
    pub ip: Ipv4Addr,
    pub dport: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub protos: Vec<u8>,
    pub dport: (u16, u16),
}

#[derive(Clone, Debug)]
pub struct Config {
    pub hostname: String,
    pub lan_ip: Ipv4Addr,
    pub lan_prefix: u8,
    pub lan_ports: Vec<String>,
    /// The device WAN frames leave on: a NIC, or a VLAN on one.
    pub wan_dev: String,
    /// Every VLAN interface the configuration uses.
    pub vlans: Vec<Vlan>,
    pub wan: WanProto,
    pub wan_dns: Vec<Ipv4Addr>,
    pub peer_dns: bool,
    pub upload_kbit: u64,
    pub dhcp: Option<Pool>,
    pub hosts: Vec<Host>,
    pub domain: String,
    pub dns_cache: usize,
    pub rebind_protection: bool,
    pub offload: bool,
    pub wan_ping: bool,
    pub redirects: Vec<Redirect>,
    pub rules: Vec<Rule>,
    pub ntp: Vec<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct Pool {
    pub first: Ipv4Addr,
    pub last: Ipv4Addr,
    pub lease_secs: u32,
}

pub fn mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix as u32)
    }
}

pub fn same_net(a: Ipv4Addr, b: Ipv4Addr, prefix: u8) -> bool {
    (u32::from(a) ^ u32::from(b)) & mask(prefix) == 0
}

pub fn parse_mac(s: &str) -> Option<Mac> {
    let mut m = [0; 6];
    let mut parts = s.split(':');
    for b in &mut m {
        let p = parts.next().filter(|p| p.len() == 2)?;
        *b = u8::from_str_radix(p, 16).ok()?;
    }
    parts.next().is_none().then_some(m)
}

pub fn fmt_mac(m: &Mac) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

/// A single DNS label, lowercased.
pub fn label(s: &str) -> Option<String> {
    let ok = (1..=63).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-');
    ok.then(|| s.to_ascii_lowercase())
}

type R<T> = Result<T, String>;

/// Files the web interface and the console may edit: the four above and the DNS blocklist.
pub fn editable(name: &str) -> bool {
    name == "blocklist" || FILES.iter().any(|(n, _)| *n == name)
}

/// Identifies the stored configuration, to tell whether it has been applied.
pub fn fingerprint() -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for (name, _) in FILES.iter().chain([&("blocklist", "")]) {
        fs::read(format!("{}/{name}", crate::sys::CONF)).ok().hash(&mut h);
    }
    h.finish()
}

fn opt<T>(s: Option<&Section>, key: &str, f: impl Fn(&str) -> Option<T>) -> R<Option<T>> {
    match s.and_then(|s| s.get(key)) {
        None => Ok(None),
        Some(v) => f(v).map(Some).ok_or_else(|| format!("bad value '{v}' for option {key}")),
    }
}

fn need<T>(s: &Section, key: &str, f: impl Fn(&str) -> Option<T>) -> R<T> {
    opt(Some(s), key, f)?.ok_or_else(|| format!("config {}: missing option {key}", s.kind))
}

fn ip(s: &str) -> Option<Ipv4Addr> {
    s.parse().ok()
}

fn boolean(s: &str) -> Option<bool> {
    match s {
        "1" | "on" | "true" | "yes" | "enabled" => Some(true),
        "0" | "off" | "false" | "no" | "disabled" => Some(false),
        _ => None,
    }
}

fn netmask(s: &str) -> Option<u8> {
    let m = u32::from(ip(s)?);
    let p = m.leading_ones() as u8;
    (mask(p) == m && (1..=32).contains(&p)).then_some(p)
}

fn ifname(s: &str) -> Option<String> {
    let ok = (1..=15).contains(&s.len()) && s != "." && s != ".." && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
    ok.then(|| s.to_string())
}

/// `eth1.835` names VLAN 835 on eth1 (as in OpenWrt).
fn dotted_vlan(name: &str) -> Option<Vlan> {
    let (parent, vid) = name.rsplit_once('.')?;
    let vid = vid.parse().ok().filter(|v| (1..=4094).contains(v))?;
    Some(Vlan { name: name.into(), parent: ifname(parent)?, vid })
}

/// PPP credentials go on the wire as length-prefixed strings.
fn secret(s: &str) -> Option<String> {
    (s.len() <= 255 && !s.chars().any(char::is_control)).then(|| s.to_string())
}

fn port(s: &str) -> Option<u16> {
    s.parse().ok().filter(|&p| p != 0)
}

fn ports(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once('-').unwrap_or((s, s));
    let r = (port(a)?, port(b)?);
    (r.0 <= r.1).then_some(r)
}

fn protos(s: &str) -> Option<Vec<u8>> {
    s.split_whitespace()
        .map(|p| match p {
            "tcp" => Some(vec![6]),
            "udp" => Some(vec![17]),
            "tcpudp" => Some(vec![6, 17]),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
        .map(|v| v.concat())
        .filter(|v| !v.is_empty())
}

fn duration(s: &str) -> Option<u32> {
    let (num, mul) = match s.as_bytes().last()? {
        b's' => (&s[..s.len() - 1], 1),
        b'm' => (&s[..s.len() - 1], 60),
        b'h' => (&s[..s.len() - 1], 3600),
        b'd' => (&s[..s.len() - 1], 86400),
        _ => (s, 1),
    };
    num.parse::<u32>().ok()?.checked_mul(mul).filter(|v| (120..=31_536_000).contains(v))
}

fn dns_name(s: &str) -> Option<String> {
    (s.len() <= 253).then_some(())?;
    s.split('.').map(label).collect::<Option<Vec<_>>>().map(|l| l.join("."))
}

impl Config {
    /// Load `dir`, substituting the text of some files (to validate edits).
    pub fn load(dir: &str, replace: &[(&str, &str)]) -> R<Config> {
        let mut docs = Vec::new();
        for (name, default) in FILES {
            let text = match replace.iter().find(|(n, _)| *n == name) {
                Some((_, t)) => t.to_string(),
                None => match fs::read_to_string(format!("{dir}/{name}")) {
                    Ok(t) => t,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => default.to_string(),
                    Err(e) => return Err(format!("{name}: {e}")),
                },
            };
            docs.push(Doc::parse(&text).map_err(|e| format!("{name}: {e}"))?);
        }
        Self::from_docs(&docs[0], &docs[1], &docs[2], &docs[3])
    }

    pub fn defaults() -> Config {
        Self::load("/nonexistent", &[]).expect("built-in config is valid")
    }

    /// Stored config, or the defaults if it is unusable, so that a damaged
    /// file never locks the owner out of the LAN.
    pub fn load_or_default(who: &str) -> Config {
        Self::load(crate::sys::CONF, &[]).unwrap_or_else(|e| {
            crate::sys::log(who, crate::sys::ERR, &format!("invalid config, using defaults: {e}"));
            Self::defaults()
        })
    }

    fn from_docs(network: &Doc, dhcp: &Doc, firewall: &Doc, system: &Doc) -> R<Config> {
        let lan = network.named("interface", "lan").ok_or("network: interface 'lan' is missing")?;
        let lan_ip = need(lan, "ipaddr", ip)?;
        let lan_prefix = need(lan, "netmask", netmask)?;
        if !(8..=30).contains(&lan_prefix) {
            return Err("network: LAN netmask must be between /8 and /30".into());
        }
        let net = u32::from(lan_ip) & mask(lan_prefix);
        let bcast = net | !mask(lan_prefix);
        let usable = |a: Ipv4Addr| same_net(a, lan_ip, lan_prefix) && u32::from(a) != net && u32::from(a) != bcast;
        if !usable(lan_ip) || lan_ip.is_loopback() || lan_ip.is_multicast() || lan_ip.is_unspecified() {
            return Err("network: LAN ipaddr is not a usable host address".into());
        }
        let lan_ports =
            lan.list("ports").iter().map(|p| ifname(p).ok_or_else(|| format!("network: bad port name '{p}'"))).collect::<R<Vec<_>>>()?;

        let mut vlans: Vec<Vlan> = Vec::new();
        for d in network.of_kind("device") {
            match d.get("type") {
                Some("8021q") => {}
                Some(t) => return Err(format!("network: unsupported device type '{t}' (8021q)")),
                None => continue,
            }
            let vid = need(d, "vid", |v| v.parse::<u16>().ok().filter(|v| (1..=4094).contains(v)))?;
            let parent = need(d, "ifname", ifname)?;
            let name = opt(Some(d), "name", ifname)?.unwrap_or_else(|| format!("{parent}.{vid}"));
            if name.len() > 15 || ifname(&name).is_none() {
                return Err(format!("network: VLAN name '{name}' is too long"));
            }
            vlans.push(Vlan { name, parent, vid });
        }

        let w = network.named("interface", "wan");
        let wan_dev = opt(w, "device", ifname)?.unwrap_or_else(|| "eth1".into());
        if lan_ports.contains(&wan_dev) {
            return Err(format!("network: {wan_dev} is both a LAN port and the WAN device"));
        }
        // Dotted names not declared as devices are VLANs too.
        for name in lan_ports.iter().chain([&wan_dev]) {
            if vlans.iter().any(|v| v.name == *name) {
                continue;
            }
            match dotted_vlan(name) {
                Some(v) => vlans.push(v),
                None if name.rsplit_once('.').is_some_and(|(_, n)| n.bytes().all(|b| b.is_ascii_digit())) => {
                    return Err(format!("network: {name}: VLAN IDs go from 1 to 4094"))
                }
                None => {}
            }
        }
        for (i, v) in vlans.iter().enumerate() {
            if vlans[..i].iter().any(|o| o.name == v.name || (o.parent == v.parent && o.vid == v.vid)) {
                return Err(format!("network: VLAN {} on {} is defined twice", v.vid, v.parent));
            }
            if vlans.iter().any(|o| o.name == v.parent) {
                return Err(format!("network: {} is a VLAN on a VLAN (not supported)", v.name));
            }
        }
        let wan = match w.map(|w| w.get("proto").unwrap_or("dhcp")) {
            None | Some("none") => WanProto::None,
            Some("dhcp") => WanProto::Dhcp,
            Some("static") => {
                let w = w.unwrap();
                let (ip_, prefix) = (need(w, "ipaddr", ip)?, need(w, "netmask", netmask)?);
                if same_net(ip_, lan_ip, prefix.min(lan_prefix)) {
                    return Err("network: WAN and LAN subnets overlap".into());
                }
                WanProto::Static { ip: ip_, prefix, gateway: need(w, "gateway", ip)? }
            }
            Some("pppoe") => {
                let w = w.unwrap();
                WanProto::Pppoe(Pppoe {
                    username: opt(Some(w), "username", secret)?.unwrap_or_default(),
                    password: opt(Some(w), "password", secret)?.unwrap_or_default(),
                    service: opt(Some(w), "service", secret)?.filter(|s| !s.is_empty()),
                    ac: opt(Some(w), "ac", secret)?.filter(|s| !s.is_empty()),
                    mtu: opt(Some(w), "mtu", |v| v.parse().ok().filter(|m| (576..=1492).contains(m)))?.unwrap_or(1492),
                })
            }
            Some(p) => return Err(format!("network: unsupported WAN proto '{p}' (dhcp, static, pppoe, none)")),
        };
        let wan_dns = w
            .map(|w| w.list("dns"))
            .unwrap_or_default()
            .iter()
            .map(|s| ip(s).ok_or_else(|| format!("network: bad dns server '{s}'")))
            .collect::<R<Vec<_>>>()?;

        let pool = match dhcp.named("dhcp", "lan") {
            Some(s) if !opt(Some(s), "ignore", boolean)?.unwrap_or(false) => {
                let start = opt(Some(s), "start", |v| v.parse::<u32>().ok())?.unwrap_or(100);
                let limit = opt(Some(s), "limit", |v| v.parse::<u32>().ok().filter(|&n| n > 0))?.unwrap_or(150);
                let first = net.checked_add(start).filter(|&f| f > net && f < bcast);
                let first = first.ok_or("dhcp: 'start' is outside the LAN subnet")?;
                Some(Pool {
                    first: first.into(),
                    last: first.saturating_add(limit - 1).min(bcast - 1).into(),
                    lease_secs: opt(Some(s), "leasetime", duration)?.unwrap_or(43200),
                })
            }
            _ => None,
        };
        let mut hosts: Vec<Host> = Vec::new();
        for s in dhcp.of_kind("host") {
            let h = Host { name: need(s, "name", label)?, mac: opt(Some(s), "mac", parse_mac)?, ip: need(s, "ip", ip)? };
            if !usable(h.ip) || h.ip == lan_ip {
                return Err(format!("dhcp: host {}: {} is not a free LAN address", h.name, h.ip));
            }
            if hosts.iter().any(|o| o.ip == h.ip || o.name == h.name || (h.mac.is_some() && o.mac == h.mac)) {
                return Err(format!("dhcp: host {} duplicates another host", h.name));
            }
            hosts.push(h);
        }
        let d = dhcp.of_kind("dnsmasq").next();

        let mut redirects = Vec::new();
        for s in firewall.of_kind("redirect") {
            if !opt(Some(s), "enabled", boolean)?.unwrap_or(true) {
                continue;
            }
            let r = Redirect {
                protos: opt(Some(s), "proto", protos)?.unwrap_or(vec![6, 17]),
                sport: need(s, "src_dport", ports)?,
                ip: need(s, "dest_ip", ip)?,
                dport: opt(Some(s), "dest_port", port)?,
            };
            if r.dport.is_some() && r.sport.0 != r.sport.1 {
                return Err("firewall: redirect with a port range cannot set dest_port".into());
            }
            if !usable(r.ip) || r.ip == lan_ip {
                return Err(format!("firewall: redirect target {} is not a LAN host", r.ip));
            }
            redirects.push(r);
        }
        let mut rules = Vec::new();
        for s in firewall.of_kind("rule") {
            if !opt(Some(s), "enabled", boolean)?.unwrap_or(true) {
                continue;
            }
            // Refuse what we do not implement instead of silently opening something else.
            if s.get("src").is_some_and(|v| v != "wan") || s.get("target").is_some_and(|v| v != "ACCEPT") || s.get("dest").is_some() {
                return Err("firewall: only wan-to-router ACCEPT rules are supported".into());
            }
            if let Some((k, _)) =
                s.options.iter().find(|(k, _)| !["name", "enabled", "src", "target", "proto", "dest_port", "family"].contains(&k.as_str()))
            {
                return Err(format!("firewall: unsupported rule option '{k}'"));
            }
            rules.push(Rule { protos: need(s, "proto", protos)?, dport: need(s, "dest_port", ports)? });
        }
        let f = firewall.of_kind("defaults").next();
        let n = system.named("timeserver", "ntp");
        let ntp = if opt(n, "enabled", boolean)?.unwrap_or(true) {
            let l = n.map(|n| n.list("server")).unwrap_or_default();
            l.iter().map(|s| dns_name(s).ok_or_else(|| format!("system: bad ntp server '{s}'"))).collect::<R<_>>()?
        } else {
            vec![]
        };

        Ok(Config {
            hostname: opt(system.of_kind("system").next(), "hostname", label)?.unwrap_or_else(|| "arcgate".into()),
            lan_ip,
            lan_prefix,
            lan_ports,
            wan_dev,
            vlans,
            wan,
            wan_dns,
            peer_dns: opt(w, "peerdns", boolean)?.unwrap_or(true),
            upload_kbit: opt(w, "upload", |v| v.parse().ok().filter(|&v| v <= 100_000_000))?.unwrap_or(0),
            dhcp: pool,
            hosts,
            domain: opt(d, "domain", dns_name)?.unwrap_or_else(|| "lan".into()),
            dns_cache: opt(d, "cachesize", |v| v.parse().ok().filter(|&v| v <= 262_144))?.unwrap_or(4096),
            rebind_protection: opt(d, "rebind_protection", boolean)?.unwrap_or(true),
            offload: opt(f, "flow_offloading", boolean)?.unwrap_or(true),
            wan_ping: opt(f, "wan_ping", boolean)?.unwrap_or(false),
            redirects,
            rules,
            ntp,
        })
    }

    /// The interface IP traffic to the internet uses: the PPP link over PPPoE.
    pub fn wan_iface(&self) -> &str {
        match self.wan {
            WanProto::Pppoe(_) => PPP_DEV,
            _ => &self.wan_dev,
        }
    }

    /// The physical NIC under an interface (itself unless it is a VLAN).
    pub fn nic_of<'a>(&'a self, dev: &'a str) -> &'a str {
        self.vlans.iter().find(|v| v.name == dev).map_or(dev, |v| &v.parent)
    }

    pub fn lan_net(&self) -> Ipv4Addr {
        (u32::from(self.lan_ip) & mask(self.lan_prefix)).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with(file: &str, text: &str) -> R<Config> {
        Config::load("/nonexistent", &[(file, text)])
    }

    #[test]
    fn defaults_are_sane() {
        let c = Config::defaults();
        assert_eq!(c.wan, WanProto::Dhcp);
        let p = c.dhcp.unwrap();
        assert_eq!((p.first, p.last), ("192.168.1.100".parse().unwrap(), "192.168.1.249".parse().unwrap()));
        assert!(c.offload && c.rebind_protection && !c.wan_ping);
    }

    #[test]
    fn rejects_dangerous_or_broken_config() {
        let lan = "config interface lan\noption ipaddr 192.168.1.1\noption netmask 255.255.255.0\n";
        assert!(with("network", lan).is_ok());
        for bad in [
            "",
            "config interface lan\noption ipaddr 192.168.1.0\noption netmask 255.255.255.0",
            "config interface lan\noption ipaddr 192.168.1.1\noption netmask 255.0.255.0",
        ] {
            assert!(with("network", bad).is_err(), "{bad}");
        }
        for extra in ["list ports eth1\nconfig interface wan\noption device eth1", "config interface wan\noption proto pptp",
            "config interface wan\noption proto static\noption ipaddr 192.168.1.9\noption netmask 255.255.255.0\noption gateway 192.168.1.8"] {
            assert!(with("network", &format!("{lan}{extra}")).is_err(), "{extra}");
        }
        assert!(with("firewall", "config rule\noption proto tcp\noption dest_port 22\noption src_ip 1.2.3.4").is_err());
        assert!(with("firewall", "config rule\noption proto tcp\noption dest_port 22\noption target DROP").is_err());
        assert!(with("firewall", "config redirect\noption src_dport 80\noption dest_ip 8.8.8.8").is_err());
        assert!(with("firewall", "config redirect\noption src_dport 9-1\noption dest_ip 192.168.1.5").is_err());
    }

    #[test]
    fn pppoe_and_vlans() {
        let lan = "config interface lan\noption ipaddr 192.168.1.1\noption netmask 255.255.255.0\nlist ports eth0\nlist ports eth2.10\n";
        let c = with(
            "network",
            &format!(
                "{lan}config interface wan\noption device eth1.835\noption proto pppoe\noption username 'u@isp'\noption password 'p w'\n"
            ),
        )
        .unwrap();
        let WanProto::Pppoe(p) = &c.wan else { panic!("{:?}", c.wan) };
        assert_eq!((p.username.as_str(), p.password.as_str(), p.mtu, &p.service), ("u@isp", "p w", 1492, &None));
        assert_eq!(c.wan_iface(), PPP_DEV);
        assert_eq!(c.nic_of("eth1.835"), "eth1");
        let names: Vec<_> = c.vlans.iter().map(|v| (v.name.as_str(), v.parent.as_str(), v.vid)).collect();
        assert_eq!(names, [("eth2.10", "eth2", 10), ("eth1.835", "eth1", 835)]);

        let dev = "config device\noption type 8021q\noption ifname eth1\noption vid 100\noption name wan100\n";
        let c = with("network", &format!("{lan}{dev}config interface wan\noption device wan100\n")).unwrap();
        assert_eq!((c.nic_of("wan100"), c.wan_iface()), ("eth1", "wan100"));

        for bad in [
            "config interface wan\noption device eth1.0",
            "config interface wan\noption proto pppoe\noption mtu 1500",
            "config interface wan\noption proto pppoe\noption password 'a\nb'",
            "config device\noption type bridge\n",
            "config device\noption type 8021q\noption ifname eth1\noption vid 5000",
            "config device\noption type 8021q\noption ifname eth2\noption vid 10\noption name lan10",
            "config device\noption type 8021q\noption ifname eth2.10\noption vid 7",
        ] {
            assert!(with("network", &format!("{lan}{bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn parses_units() {
        assert_eq!(duration("12h"), Some(43200));
        assert_eq!(duration("1s"), None);
        assert_eq!(parse_mac("02:00:00:00:00:0a"), Some([2, 0, 0, 0, 0, 10]));
        assert_eq!(parse_mac("02:00:00:00:00"), None);
        assert_eq!(netmask("255.255.255.252"), Some(30));
    }
}
