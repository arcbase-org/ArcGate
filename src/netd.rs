//! Network configuration daemon: firewall, bridge, addresses, WAN client.
//!
//! Order matters: the firewall is in place before any interface comes up, and
//! forwarding is only enabled once the ruleset has been accepted.

use crate::config::{Config, Vlan, WanProto};
use crate::netlink::{Rtnl, Socket};
use crate::wan::{self, Client, WanState};
use crate::{ip6, nft, pppoe, sys};
use std::fs;
use std::io;
use std::os::fd::RawFd;

const WHO: &str = "netd";

fn sysctl(path: &str, value: &str) {
    if let Err(e) = fs::write(format!("/proc/sys/{path}"), value) {
        sys::log(WHO, sys::WARN, &format!("sysctl {path}: {e}"));
    }
}

fn tune_kernel() {
    let mem_mb = sys::read_trim("/proc/meminfo").and_then(|m| m.split_whitespace().nth(1)?.parse::<u64>().ok()).unwrap_or(131_072) / 1024;
    // 256 connections per MB of RAM costs at most ~8% of memory.
    sysctl("net/netfilter/nf_conntrack_max", &(mem_mb * 256).clamp(16_384, 1_048_576).to_string());
    sysctl("net/netfilter/nf_conntrack_tcp_timeout_established", "7440");
    sysctl("net/core/netdev_max_backlog", "4096");
    sysctl("net/core/netdev_budget", "600");
    sysctl("net/ipv4/tcp_syncookies", "1");
    for d in ["all", "default"] {
        for k in ["accept_redirects", "send_redirects", "accept_source_route"] {
            sysctl(&format!("net/ipv4/conf/{d}/{k}"), "0");
        }
        sysctl(&format!("net/ipv4/conf/{d}/arp_ignore"), "1");
    }
}

/// Spread receive work over all CPUs when the NIC has fewer queues than cores.
fn spread_rx(dev: &str) {
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let queues: Vec<_> = fs::read_dir(format!("/sys/class/net/{dev}/queues"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("rx-"))
        .collect();
    if cpus < 2 || queues.len() >= cpus {
        return;
    }
    let mut left = cpus;
    let mut words = Vec::new();
    while left > 0 {
        let n = left.min(32);
        words.insert(0, format!("{:08x}", ((1u64 << n) - 1) as u32));
        left -= n;
    }
    for q in queues {
        let _ = fs::write(q.path().join("rps_cpus"), words.join(","));
    }
}

/// Whatever obtains the WAN address.
enum Uplink {
    Dhcp(Client),
    Pppoe(Box<pppoe::Client>),
}

impl Uplink {
    fn fds(&self) -> Vec<RawFd> {
        match self {
            Uplink::Dhcp(c) => vec![c.fd()],
            Uplink::Pppoe(p) => p.fds(),
        }
    }

    fn timeout_ms(&self) -> i32 {
        match self {
            Uplink::Dhcp(c) => c.timeout_ms(),
            Uplink::Pppoe(p) => p.timeout_ms(),
        }
    }

    fn link_up(&mut self) {
        match self {
            Uplink::Dhcp(c) => c.link_up(),
            Uplink::Pppoe(p) => p.link_up(),
        }
    }

    fn receive(&mut self, ready: &[bool], c: &Config, rt: &Rtnl) -> io::Result<()> {
        match self {
            Uplink::Dhcp(cl) if ready.first() == Some(&true) => cl.receive(c, rt),
            Uplink::Dhcp(_) => Ok(()),
            Uplink::Pppoe(p) => p.receive(ready, c, rt),
        }
    }

    fn tick(&mut self, c: &Config, rt: &Rtnl) -> io::Result<()> {
        match self {
            Uplink::Dhcp(cl) => cl.tick(c, rt),
            Uplink::Pppoe(p) => p.tick(),
        }
    }
}

fn exists(dev: &str) -> bool {
    fs::exists(format!("/sys/class/net/{dev}")).unwrap_or(false)
}

struct Net {
    c: Config,
    rt: Rtnl,
    ports: Vec<String>,
    guest_ports: Vec<String>,
    wan: bool,
    uplink: Option<Uplink>,
    v6: Option<ip6::Client>,
    carrier: bool,
}

impl Net {
    /// VLAN interfaces whose NIC is present; NICs appear late or come back.
    fn make_vlans(&self) {
        for v in &self.c.vlans {
            if !exists(&v.parent) {
                continue;
            }
            if !exists(&v.name) {
                match self.rt.create_vlan(&v.name, &v.parent, v.vid) {
                    Ok(()) => sys::log(WHO, sys::INFO, &format!("{}: VLAN {} on {}", v.name, v.vid, v.parent)),
                    Err(e) => sys::log(WHO, sys::ERR, &format!("{}: {e}", v.name)),
                }
            }
            // Tagged frames only flow while the NIC itself is up.
            let _ = self.rt.set_up(&v.parent);
        }
    }

    /// Reconcile interfaces with the config; called at start and on hotplug.
    fn sync(&mut self) -> io::Result<()> {
        self.make_vlans();
        let nics = sys::physical_nics();
        let c = &self.c;
        let wan_nic = c.nic_of(&c.wan_dev).to_string();
        let wan = c.wan != WanProto::None && exists(&c.wan_dev);
        let guest: Vec<String> = c.guest.iter().flat_map(|g| &g.ports).filter(|p| exists(p)).cloned().collect();
        let ports: Vec<String> = if c.lan_ports.is_empty() {
            nics.iter().filter(|n| **n != c.wan_dev && **n != wan_nic && !guest.contains(n)).cloned().collect()
        } else {
            c.lan_ports.iter().filter(|p| exists(p)).cloned().collect()
        };
        if ports == self.ports && guest == self.guest_ports && wan == self.wan {
            return Ok(());
        }
        // The flowtable hooks the physical NICs; the kernel sees through VLANs and PPPoE.
        let mut fast: Vec<String> = ports.iter().chain(&guest).map(|p| c.nic_of(p).to_string()).collect();
        if wan {
            fast.push(wan_nic.clone());
        }
        fast.sort();
        fast.dedup();
        if !c.offload || !wan {
            fast.clear();
        }
        if let Err(e) = nft::apply(c, &fast) {
            if fast.is_empty() {
                return Err(e);
            }
            sys::log(WHO, sys::WARN, &format!("flow offload unavailable ({e}), using the normal path"));
            nft::apply(c, &[])?;
        }

        for p in &ports {
            self.rt.set_master(p, Some(sys::BRIDGE))?;
            self.rt.set_up(p)?;
            spread_rx(c.nic_of(p));
        }
        for p in &guest {
            self.rt.set_master(p, Some(sys::GUEST_BRIDGE))?;
            let isolated = c.guest.as_ref().is_some_and(|g| g.isolate);
            let _ = fs::write(format!("/sys/class/net/{p}/brport/isolated"), if isolated { "1" } else { "0" });
            self.rt.set_up(p)?;
            spread_rx(c.nic_of(p));
        }
        // Ports of a previous configuration leave the bridge.
        for n in nics.iter().chain(c.vlans.iter().map(|v| &v.name)) {
            if !ports.contains(n) && !guest.contains(n) && fs::exists(format!("/sys/class/net/{n}/brport")).unwrap_or(false) {
                self.rt.set_master(n, None)?;
            }
        }
        if wan && self.wan {
            // Only LAN ports changed: leave the uplink and its lease alone.
        } else if wan {
            let dev = &c.wan_dev;
            // It may have been a bridge port under the previous config.
            self.rt.set_master(dev, None)?;
            self.rt.set_up(&wan_nic)?;
            self.rt.set_up(dev)?;
            spread_rx(&wan_nic);
            // Over PPPoE the queue goes on ppp0, once the session exists.
            if c.upload_kbit > 0 && !matches!(c.wan, WanProto::Pppoe(_)) {
                if let Err(e) = self.rt.cake(dev, c.upload_kbit) {
                    sys::log(WHO, sys::WARN, &format!("cake: {e}"));
                }
            }
            self.rt.flush_addrs(dev)?;
            WanState::default().publish()?;
            let _ = fs::remove_file(pppoe::STATUS_FILE);
            match &c.wan {
                WanProto::Dhcp => self.uplink = Some(Uplink::Dhcp(Client::new(dev)?)),
                WanProto::Pppoe(p) => self.uplink = Some(Uplink::Pppoe(Box::new(pppoe::Client::new(dev, p.clone(), c.ipv6)?))),
                WanProto::Static { ip, prefix, gateway } => {
                    let dns = wan::dns_servers(c, vec![]);
                    wan::apply_state(&self.rt, dev, &WanState { ip: Some(*ip), prefix: *prefix, gateway: Some(*gateway), dns })?;
                }
                WanProto::None => {}
            }
        } else {
            self.uplink = None;
            WanState::default().publish()?;
        }
        sys::log(WHO, sys::INFO, &format!("lan ports: [{}], wan: {}", ports.join(" "), if wan { &c.wan_dev } else { "none" }));
        if !guest.is_empty() {
            sys::log(WHO, sys::INFO, &format!("guest ports: [{}]", guest.join(" ")));
        }
        self.ports = ports;
        self.guest_ports = guest;
        self.wan = wan;
        Ok(())
    }

    /// The DHCPv6 client follows the interface that carries IP.
    fn sync_v6(&mut self) -> io::Result<()> {
        let c = &self.c;
        let ready = match &self.uplink {
            _ if !self.wan || !c.ipv6 || !ip6::supported() => false,
            Some(Uplink::Pppoe(p)) => p.ipv6_up(),
            _ => true,
        };
        match (&self.v6, ready) {
            (None, true) => self.v6 = Some(ip6::Client::new(c.wan_iface(), c.nic_of(&c.wan_dev))?),
            (Some(_), false) => {
                self.v6 = None;
                ip6::clear(&self.rt)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn poll_carrier(&mut self) {
        let up = sys::read_trim(format!("/sys/class/net/{}/carrier", self.c.nic_of(&self.c.wan_dev))).as_deref() == Some("1");
        if up && !self.carrier {
            if let Some(u) = &mut self.uplink {
                u.link_up();
            }
            if let Some(v) = &mut self.v6 {
                v.link_up();
            }
        }
        self.carrier = up;
    }
}

pub fn run() -> io::Result<()> {
    let c = Config::load_or_default(WHO);
    let _ = fs::write("/proc/sys/kernel/hostname", &c.hostname);
    // Subscribe before the first scan so no hotplug event is lost.
    let events = Socket::open(libc::NETLINK_ROUTE, libc::RTMGRP_LINK as u32)?;

    // Closed by default until `sync` has classified the interfaces.
    nft::apply(&c, &[])?;
    tune_kernel();
    ip6::prepare();

    let rt = Rtnl::open()?;
    rt.set_up("lo")?;
    rt.create_bridge(sys::BRIDGE)?;
    ip6::enable(sys::BRIDGE);
    rt.set_up(sys::BRIDGE)?;
    rt.flush_addrs(sys::BRIDGE)?;
    rt.add_addr(sys::BRIDGE, c.lan_ip, c.lan_prefix)?;
    match &c.guest {
        Some(g) => {
            rt.create_bridge(sys::GUEST_BRIDGE)?;
            ip6::enable(sys::GUEST_BRIDGE);
            rt.set_up(sys::GUEST_BRIDGE)?;
            rt.flush_addrs(sys::GUEST_BRIDGE)?;
            rt.add_addr(sys::GUEST_BRIDGE, g.ip, g.prefix)?;
        }
        None if exists(sys::GUEST_BRIDGE) => rt.delete_link(sys::GUEST_BRIDGE)?,
        None => {}
    }

    // Before the VLAN it may have run on goes away.
    pppoe::close_stale_session();
    // VLANs of a previous configuration go away, also when only the ID changed.
    for e in fs::read_dir("/proc/net/vlan").into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        let info = fs::read_to_string(e.path()).unwrap_or_default();
        let field = |k: &str| info.split_whitespace().skip_while(|w| *w != k).nth(1).map(str::to_string);
        let current = |v: &Vlan| v.name == n && field("VID:") == Some(v.vid.to_string()) && field("Device:").as_ref() == Some(&v.parent);
        if n != "config" && !c.vlans.iter().any(current) {
            let _ = rt.delete_link(&n);
        }
    }
    // So do the address and upload limit of whichever interface was the WAN.
    for n in sys::physical_nics().iter().chain(c.vlans.iter().map(|v| &v.name)).filter(|n| exists(n)) {
        rt.flush_addrs(n)?;
        let _ = rt.clear_qdisc(n);
    }
    let mut net = Net { c, rt, ports: vec![], guest_ports: vec![], wan: false, uplink: None, v6: None, carrier: false };
    net.sync()?;
    net.sync_v6()?;
    if !net.wan || !net.c.ipv6 {
        ip6::clear(&net.rt)?;
    }
    net.poll_carrier();
    sysctl("net/ipv4/ip_forward", "1");
    fs::write(format!("{}/net.ready", sys::RUN), "")?;

    let mut buf = vec![0u8; 32768];
    loop {
        let mut fds = vec![events.fd()];
        let mut timeout = i32::MAX;
        // No carrier, nothing to transmit: sleep until the link event.
        if let Some(u) = &net.uplink {
            fds.extend(u.fds());
            timeout = timeout.min(if net.carrier { u.timeout_ms() } else { i32::MAX });
        }
        let v6_at = fds.len();
        if let Some(v) = &net.v6 {
            fds.push(v.fd());
            timeout = timeout.min(if net.carrier { v.timeout_ms() } else { i32::MAX });
        }
        let ready = sys::poll(&fds, timeout)?;
        if ready[0] {
            // The content is irrelevant (and may overflow): any event means "look again".
            while matches!(events.recv(&mut buf, libc::MSG_DONTWAIT), Ok(n) if n > 0) {}
            net.sync()?;
            net.poll_carrier();
        }
        let Net { c, rt, uplink, v6, carrier, .. } = &mut net;
        if let Some(u) = uplink {
            u.receive(&ready[1..v6_at], c, rt)?;
            if *carrier {
                u.tick(c, rt)?;
            }
        }
        if let Some(v) = v6 {
            if ready.get(v6_at) == Some(&true) {
                v.receive(c, rt)?;
            }
            if *carrier {
                v.tick(rt)?;
            }
        }
        net.sync_v6()?;
    }
}
