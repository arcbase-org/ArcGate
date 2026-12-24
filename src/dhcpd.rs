//! LAN DHCP server.

use crate::config::{fmt_mac, label, parse_mac, Config, Mac, Pool};
use crate::dhcp::{self, o, Packet};
use crate::sys;
use std::fs;
use std::io;
use std::net::{Ipv4Addr, UdpSocket};

const RUN_FILE: &str = "/run/arcgate/leases";
const SAVE_FILE: &str = "/data/leases";
const GUEST_RUN_FILE: &str = "/run/arcgate/leases-guest";
const GUEST_SAVE_FILE: &str = "/data/leases-guest";
const MAX_LEASES: usize = 65_536;

#[derive(Clone, Debug)]
pub struct Lease {
    /// Uptime (seconds) at which the lease ends.
    pub expires: u64,
    /// All zeroes marks an address a client reported as already in use.
    pub mac: Mac,
    pub ip: Ipv4Addr,
    pub name: String,
}

pub struct Server {
    c: Config,
    pool: Pool,
    pub leases: Vec<Lease>,
    /// Where the lease table lives: in RAM and on disk.
    files: (&'static str, &'static str),
}

/// Parse `<seconds> <mac> <ip> [name]` lines, adding `base` to the seconds.
pub fn read_leases(path: &str, base: u64) -> Vec<Lease> {
    let parse = |l: &str| {
        let mut w = l.split(' ');
        Some(Lease {
            expires: base + w.next()?.parse::<u64>().ok()?.min(u32::MAX as u64),
            mac: parse_mac(w.next()?)?,
            ip: w.next()?.parse().ok()?,
            name: w.next().and_then(label).unwrap_or_default(),
        })
    };
    fs::read_to_string(path).unwrap_or_default().lines().filter_map(parse).collect()
}

/// Active leases, for other services to display and resolve.
pub fn active() -> Vec<Lease> {
    active_in(RUN_FILE)
}

/// The same for the guest network. Kept apart: guests get no local names.
pub fn active_guests() -> Vec<Lease> {
    active_in(GUEST_RUN_FILE)
}

fn active_in(file: &str) -> Vec<Lease> {
    let now = sys::uptime();
    let mut l = read_leases(file, 0);
    l.retain(|l| l.expires > now && l.mac != [0; 6]);
    l
}

impl Server {
    pub fn new(c: Config, pool: Pool) -> Self {
        Server { c, pool, leases: Vec::new(), files: (RUN_FILE, SAVE_FILE) }
    }

    fn in_pool(&self, ip: Ipv4Addr) -> bool {
        (self.pool.first..=self.pool.last).contains(&ip) && ip != self.c.lan_ip
    }

    fn free(&self, ip: Ipv4Addr, mac: &Mac, now: u64) -> bool {
        self.in_pool(ip)
            && !self.c.hosts.iter().any(|h| h.ip == ip)
            && !self.leases.iter().any(|l| l.ip == ip && l.mac != *mac && l.expires > now)
    }

    /// The address `mac` should have: static, current, requested, then hashed.
    fn choose(&self, mac: &Mac, wanted: Option<Ipv4Addr>, now: u64) -> Option<Ipv4Addr> {
        if let Some(h) = self.c.hosts.iter().find(|h| h.mac == Some(*mac)) {
            return Some(h.ip);
        }
        let current = self.leases.iter().find(|l| l.mac == *mac).map(|l| l.ip);
        if let Some(ip) = [current, wanted].into_iter().flatten().find(|&ip| self.free(ip, mac, now)) {
            return Some(ip);
        }
        // Start from a hash of the MAC so that devices keep their address even
        // if the lease database is lost.
        let taken: std::collections::HashSet<Ipv4Addr> = self
            .leases
            .iter()
            .filter(|l| l.expires > now && l.mac != *mac)
            .map(|l| l.ip)
            .chain(self.c.hosts.iter().map(|h| h.ip))
            .collect();
        let first = u32::from(self.pool.first);
        let size = u32::from(self.pool.last) - first + 1;
        let h = mac.iter().fold(0x811c_9dc5u32, |h, b| (h ^ *b as u32).wrapping_mul(0x0100_0193));
        (0..size).map(|i| Ipv4Addr::from(first + ((h % size) + i) % size)).find(|ip| *ip != self.c.lan_ip && !taken.contains(ip))
    }

    /// A name no other device, static host or the router itself already uses.
    fn accept_name(&self, p: &Packet) -> String {
        let name = p.get(o::HOSTNAME).and_then(|b| std::str::from_utf8(b).ok()).and_then(|s| label(s.trim_end_matches('\0')));
        let Some(n) = name else { return String::new() };
        // wpad/isatap would let any LAN device hijack its neighbours' traffic.
        let reserved = ["localhost", "wpad", "isatap"].contains(&n.as_str()) || n == self.c.hostname;
        let used =
            self.c.hosts.iter().any(|h| h.name == n && h.mac != Some(p.mac)) || self.leases.iter().any(|l| l.name == n && l.mac != p.mac);
        if reserved || used {
            String::new()
        } else {
            n
        }
    }

    fn reply(&self, p: &Packet, ty: u8, ip: Ipv4Addr) -> Packet {
        let mut r = Packet::new(true, p.xid, p.mac, ty).opt(o::SERVER, self.c.lan_ip.octets());
        r.broadcast = p.broadcast;
        r.giaddr = p.giaddr;
        if ty == dhcp::NAK {
            return r;
        }
        r.yiaddr = ip;
        let mask = crate::config::mask(self.c.lan_prefix);
        let bcast = u32::from(self.c.lan_ip) | !mask;
        let lan = self.c.lan_ip.octets();
        if p.kind() != dhcp::INFORM {
            let t = self.pool.lease_secs;
            r = r.opt(o::LEASE, t.to_be_bytes()).opt(o::T1, (t / 2).to_be_bytes()).opt(o::T2, (t / 8 * 7).to_be_bytes());
        }
        r.opt(o::MASK, mask.to_be_bytes())
            .opt(o::BROADCAST, bcast.to_be_bytes())
            .opt(o::ROUTER, lan)
            .opt(o::DNS, lan)
            .opt(o::DOMAIN, self.c.domain.as_bytes())
    }

    /// Process one message. Returns the reply and whether the lease table changed.
    pub fn handle(&mut self, p: &Packet, now: u64) -> (Option<Packet>, bool) {
        let me = self.c.lan_ip;
        // Relayed requests (giaddr) come from subnets we do not serve.
        if p.reply || p.mac == [0; 6] || p.mac[0] & 1 != 0 || !p.giaddr.is_unspecified() {
            return (None, false);
        }
        let wanted = p.ip(o::REQUESTED);
        match p.kind() {
            dhcp::DISCOVER => match self.choose(&p.mac, wanted, now) {
                Some(ip) => (Some(self.reply(p, dhcp::OFFER, ip)), false),
                None => {
                    sys::log("dhcpd", sys::WARN, "address pool exhausted");
                    (None, false)
                }
            },
            dhcp::REQUEST => {
                if p.ip(o::SERVER).is_some_and(|s| s != me) {
                    return (None, false); // the client chose another server
                }
                let ip = wanted.unwrap_or(p.ciaddr);
                if self.choose(&p.mac, Some(ip), now) != Some(ip) {
                    return (Some(self.reply(p, dhcp::NAK, ip)), false);
                }
                let name = self.accept_name(p);
                let expires = now + self.pool.lease_secs as u64;
                self.leases.retain(|l| l.mac != p.mac && l.ip != ip);
                if self.leases.len() >= MAX_LEASES {
                    return (None, false);
                }
                self.leases.push(Lease { expires, mac: p.mac, ip, name });
                (Some(self.reply(p, dhcp::ACK, ip)), true)
            }
            dhcp::DECLINE if p.ip(o::SERVER) == Some(me) => {
                // Only the holder may poison an address, and only for ten minutes.
                match self.leases.iter_mut().find(|l| l.mac == p.mac && Some(l.ip) == wanted) {
                    Some(l) => {
                        sys::log("dhcpd", sys::WARN, &format!("{} is already in use on the LAN", l.ip));
                        *l = Lease { expires: now + 600, mac: [0; 6], ip: l.ip, name: String::new() };
                        (None, true)
                    }
                    None => (None, false),
                }
            }
            dhcp::RELEASE => {
                let before = self.leases.len();
                self.leases.retain(|l| !(l.mac == p.mac && l.ip == p.ciaddr));
                (None, self.leases.len() != before)
            }
            dhcp::INFORM => (Some(self.reply(p, dhcp::ACK, Ipv4Addr::UNSPECIFIED)), false),
            _ => (None, false),
        }
    }

    fn store(&mut self, now: u64, durable: bool) -> io::Result<()> {
        self.leases.retain(|l| l.expires > now);
        let dump = |base: u64| {
            self.leases.iter().map(|l| format!("{} {} {} {}\n", l.expires - base, fmt_mac(&l.mac), l.ip, l.name)).collect::<String>()
        };
        sys::write_atomic(self.files.0, dump(0).as_bytes(), 0o644, false)?;
        if durable {
            // Remaining time, not absolute: many routers boot without a clock.
            sys::write_atomic(self.files.1, dump(now).as_bytes(), 0o600, false)?;
        }
        Ok(())
    }
}

pub fn run() -> io::Result<()> {
    let c = Config::load_or_default("dhcpd");
    if c.guest.is_none() {
        let _ = fs::remove_file(GUEST_RUN_FILE);
    }
    let guest = c.guest_view();
    let guest = guest.and_then(|g| Some((g.dhcp?, g)));
    if let Some((pool, g)) = guest {
        // One process for both: if either fails, the supervisor restarts them.
        std::thread::spawn(move || {
            let e = serve(g, pool, sys::GUEST_BRIDGE, (GUEST_RUN_FILE, GUEST_SAVE_FILE)).err();
            sys::log("dhcpd", sys::ERR, &format!("guest network: {e:?}"));
            std::process::exit(1);
        });
    }
    match c.dhcp {
        Some(pool) => serve(c, pool, sys::BRIDGE, (RUN_FILE, SAVE_FILE)),
        // Disabled: park instead of exiting, so the supervisor stays quiet.
        None => loop {
            std::thread::park();
        },
    }
}

fn serve(c: Config, pool: Pool, bridge: &str, files: (&'static str, &'static str)) -> io::Result<()> {
    let sock = UdpSocket::from(sys::listen4(libc::SOCK_DGRAM, Ipv4Addr::UNSPECIFIED, 67, Some(bridge))?);
    sock.set_broadcast(true)?;

    let now = sys::uptime();
    let mut s = Server::new(c, pool);
    s.files = files;
    // After a service restart the table in RAM is exact; after a boot use the saved one.
    s.leases = if fs::exists(files.0)? { read_leases(files.0, 0) } else { read_leases(files.1, now) };
    s.leases = std::mem::take(&mut s.leases).into_iter().filter(|l| s.in_pool(l.ip) || s.c.hosts.iter().any(|h| h.ip == l.ip)).collect();
    s.store(now, false)?;

    let mut buf = [0u8; 2048];
    loop {
        let (n, _) = sock.recv_from(&mut buf)?;
        let Some(p) = Packet::parse(&buf[..n]) else { continue };
        let now = sys::uptime();
        // Flash wear: renewals only touch RAM, new or removed leases hit the disk.
        let renewal = p.kind() == dhcp::REQUEST && !p.ciaddr.is_unspecified();
        let (reply, changed) = s.handle(&p, now);
        if changed {
            s.store(now, !renewal)?;
        }
        if let Some(r) = reply {
            // A client that already has the address can be reached directly.
            let direct = !p.ciaddr.is_unspecified() && r.kind() != dhcp::NAK;
            let to = if direct { p.ciaddr } else { Ipv4Addr::BROADCAST };
            if let Err(e) = sock.send_to(&r.encode(), (to, 68)) {
                sys::log("dhcpd", sys::WARN, &format!("send: {e}"));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(dhcp: &str) -> Server {
        let c = Config::load("/nonexistent", &[("dhcp", dhcp)]).unwrap();
        let pool = c.dhcp.unwrap();
        Server::new(c, pool)
    }

    fn mac(n: u8) -> Mac {
        [2, 0, 0, 0, 0, n]
    }

    fn lease(s: &mut Server, m: Mac, now: u64) -> Option<Ipv4Addr> {
        let offer = s.handle(&Packet::new(false, 1, m, dhcp::DISCOVER), now).0?;
        let req = Packet::new(false, 1, m, dhcp::REQUEST).opt(o::REQUESTED, offer.yiaddr.octets()).opt(o::SERVER, [192, 168, 1, 1]);
        let ack = s.handle(&req, now).0?;
        assert_eq!((ack.kind(), ack.yiaddr), (dhcp::ACK, offer.yiaddr));
        Some(ack.yiaddr)
    }

    #[test]
    fn unique_until_exhausted_then_reused() {
        let mut s = server("config dhcp lan\noption start 10\noption limit 3\noption leasetime 2m\n");
        let got: std::collections::HashSet<_> = (1..=3).map(|n| lease(&mut s, mac(n), 0).unwrap()).collect();
        assert_eq!(got.len(), 3);
        assert_eq!(lease(&mut s, mac(4), 0), None);
        assert!(lease(&mut s, mac(1), 0).is_some());
        assert!(lease(&mut s, mac(4), 10_000).is_some());
    }

    #[test]
    fn static_hosts_are_reserved() {
        let mut s = server("config dhcp lan\noption start 10\noption limit 2\nconfig host\noption name nas\noption mac 02:00:00:00:00:09\noption ip 192.168.1.10\n");
        assert_eq!(lease(&mut s, mac(1), 0), Some("192.168.1.11".parse().unwrap()));
        assert_eq!(lease(&mut s, mac(2), 0), None);
        assert_eq!(lease(&mut s, mac(9), 0), Some("192.168.1.10".parse().unwrap()));
    }

    #[test]
    fn naks_foreign_addresses_and_ignores_other_servers() {
        let mut s = server("config dhcp lan\n");
        let r = Packet::new(false, 1, mac(1), dhcp::REQUEST).opt(o::REQUESTED, [10, 0, 0, 5]);
        assert_eq!(s.handle(&r, 0).0.unwrap().kind(), dhcp::NAK);
        assert!(s.handle(&r.opt(o::SERVER, [10, 0, 0, 1]), 0).0.is_none());
    }

    #[test]
    fn hostnames_cannot_be_hijacked() {
        let s = server("config dhcp lan\n");
        let name = |n: &str| s.accept_name(&Packet::new(false, 1, mac(1), dhcp::REQUEST).opt(o::HOSTNAME, n.as_bytes()));
        assert_eq!(name("My-PC"), "my-pc");
        for bad in ["wpad", "arcgate", "<script>", "a b", ""] {
            assert_eq!(name(bad), "", "{bad}");
        }
    }
}
