//! WAN DHCP client state machine (RFC 2131) and the published WAN state.

use crate::config::{same_net, Config, Mac};
use crate::dhcp::{self, o, Packet};
use crate::netlink::{ifindex, Rtnl};
use crate::sys;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

/// What other services need to know about the uplink.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct WanState {
    pub ip: Option<Ipv4Addr>,
    pub prefix: u8,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

const FILE: &str = "/run/arcgate/wan";

impl WanState {
    pub fn publish(&self) -> io::Result<()> {
        let ip = |i: Option<Ipv4Addr>| i.map(|i| i.to_string()).unwrap_or_default();
        let dns: Vec<_> = self.dns.iter().map(|d| d.to_string()).collect();
        let s = format!("ip={}\nprefix={}\ngateway={}\ndns={}\n", ip(self.ip), self.prefix, ip(self.gateway), dns.join(" "));
        sys::write_atomic(FILE, s.as_bytes(), 0o644, false)
    }

    pub fn read() -> WanState {
        let mut w = WanState::default();
        for (k, v) in fs::read_to_string(FILE).unwrap_or_default().lines().filter_map(|l| l.split_once('=')) {
            match k {
                "ip" => w.ip = v.parse().ok(),
                "prefix" => w.prefix = v.parse().unwrap_or(0),
                "gateway" => w.gateway = v.parse().ok(),
                "dns" => w.dns = v.split(' ').filter_map(|d| d.parse().ok()).collect(),
                _ => {}
            }
        }
        w
    }
}

#[derive(Clone, Debug)]
struct Lease {
    ip: Ipv4Addr,
    server: Ipv4Addr,
    server_mac: Mac,
    renew: u64,
    rebind: u64,
    expire: u64,
}

enum State {
    Selecting,
    Requesting {
        ip: Ipv4Addr,
        server: Ipv4Addr,
    },
    Bound(Lease),
    /// Extending a lease: unicast until T2, then broadcast.
    Renewing(Lease),
}

pub struct Client {
    dev: String,
    index: u32,
    mac: Mac,
    sock: OwnedFd,
    state: State,
    xid: u32,
    tries: u32,
    wake: u64,
}

const BROADCAST: Mac = [0xff; 6];

impl Client {
    pub fn new(dev: &str) -> io::Result<Self> {
        let index = ifindex(dev)?;
        let mac = sys::read_trim(format!("/sys/class/net/{dev}/address"))
            .and_then(|s| crate::config::parse_mac(&s))
            .ok_or(io::ErrorKind::NotFound)?;
        Ok(Client {
            dev: dev.into(),
            index,
            mac,
            sock: sys::packet_socket(index)?,
            state: State::Selecting,
            xid: u32::from_ne_bytes(sys::random()),
            tries: 0,
            wake: 0,
        })
    }

    pub fn fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }

    /// Milliseconds until `tick` has something to do.
    pub fn timeout_ms(&self) -> i32 {
        (self.wake.saturating_sub(sys::uptime()).min(3600) * 1000) as i32
    }

    /// The cable was (re)plugged: we may be on another network.
    pub fn link_up(&mut self) {
        self.state = State::Selecting;
        self.tries = 0;
        self.wake = 0;
    }

    fn restart(&mut self, now: u64, delay: u64) {
        self.state = State::Selecting;
        self.xid = u32::from_ne_bytes(sys::random());
        self.tries = 0;
        self.wake = now + delay;
    }

    fn backoff(&mut self, now: u64) {
        self.wake = now + (2 << self.tries.min(4));
        self.tries += 1;
    }

    fn packet(&self, ty: u8, c: &Config) -> Packet {
        Packet::new(false, self.xid, self.mac, ty)
            .opt(o::PARAMS, [o::MASK, o::ROUTER, o::DNS, o::LEASE, o::T1, o::T2])
            .opt(o::HOSTNAME, c.hostname.as_bytes())
    }

    fn send(&self, p: &Packet, src: Ipv4Addr, to: Option<(Ipv4Addr, Mac)>) {
        let (ip, mac) = to.unwrap_or((Ipv4Addr::BROADCAST, BROADCAST));
        let frame = dhcp::wrap_udp(src, ip, &p.encode());
        // ENETDOWN and friends are transient; the retry timer covers them.
        let _ = sys::packet_send(self.fd(), self.index, mac, &frame);
    }

    /// Timer work: transmit, retransmit, renew, expire.
    pub fn tick(&mut self, c: &Config, rt: &Rtnl) -> io::Result<()> {
        let now = sys::uptime();
        if now < self.wake {
            return Ok(());
        }
        match &self.state {
            State::Selecting => {
                self.send(&self.packet(dhcp::DISCOVER, c), Ipv4Addr::UNSPECIFIED, None);
                self.backoff(now);
            }
            State::Requesting { .. } if self.tries >= 4 => self.restart(now, 0),
            State::Requesting { ip, server } => {
                let p = self.packet(dhcp::REQUEST, c).opt(o::REQUESTED, ip.octets()).opt(o::SERVER, server.octets());
                self.send(&p, Ipv4Addr::UNSPECIFIED, None);
                self.backoff(now);
            }
            State::Bound(l) | State::Renewing(l) if now >= l.expire => {
                sys::log("wan", sys::WARN, "lease expired");
                self.release_addr(rt)?;
                self.restart(now, 0);
            }
            State::Bound(l) if now < l.renew => self.wake = l.renew,
            State::Bound(l) | State::Renewing(l) => {
                let l = l.clone();
                if matches!(self.state, State::Bound(_)) {
                    self.xid = u32::from_ne_bytes(sys::random());
                }
                let mut p = self.packet(dhcp::REQUEST, c);
                p.ciaddr = l.ip;
                let to = (now < l.rebind).then_some((l.server, l.server_mac));
                self.send(&p, l.ip, to);
                // RFC 2131 4.4.5: wait half the remaining time, at least a minute.
                let until = if now < l.rebind { l.rebind } else { l.expire };
                self.wake = (now + ((until - now) / 2).max(60)).min(until.max(now + 1));
                self.state = State::Renewing(l);
            }
        }
        Ok(())
    }

    fn release_addr(&self, rt: &Rtnl) -> io::Result<()> {
        rt.flush_addrs(&self.dev)?;
        WanState::default().publish()
    }

    pub fn receive(&mut self, c: &Config, rt: &Rtnl) -> io::Result<()> {
        let mut buf = [0u8; 2048];
        // Bounded so that a flood cannot starve the rest of the event loop.
        for _ in 0..32 {
            let (n, from) = match sys::packet_recv(self.fd(), &mut buf) {
                Ok(r) => r,
                Err(_) => break,
            };
            let Some(p) = dhcp::unwrap_udp(&buf[..n]).and_then(Packet::parse) else { continue };
            if p.reply && p.xid == self.xid && p.mac == self.mac {
                self.handle(&p, from, c, rt)?;
            }
        }
        Ok(())
    }

    fn handle(&mut self, p: &Packet, from: Mac, c: &Config, rt: &Rtnl) -> io::Result<()> {
        let now = sys::uptime();
        let usable = !p.yiaddr.is_unspecified() && !p.yiaddr.is_broadcast() && !p.yiaddr.is_multicast() && !p.yiaddr.is_loopback();
        match (&self.state, p.kind()) {
            (State::Selecting, dhcp::OFFER) if usable => {
                if same_net(p.yiaddr, c.lan_ip, c.lan_prefix) {
                    sys::log("wan", sys::ERR, &format!("ISP offers {}, which overlaps the LAN: change the LAN subnet", p.yiaddr));
                    self.wake = now + 30;
                    return Ok(());
                }
                let Some(server) = p.ip(o::SERVER) else { return Ok(()) };
                self.state = State::Requesting { ip: p.yiaddr, server };
                self.tries = 0;
                self.wake = now;
            }
            (State::Requesting { ip, .. }, dhcp::ACK) if *ip == p.yiaddr => self.bind(p, from, now, c, rt)?,
            (State::Renewing(l), dhcp::ACK) if l.ip == p.yiaddr => self.bind(p, from, now, c, rt)?,
            (State::Requesting { .. }, dhcp::NAK) => self.restart(now, 2),
            (State::Renewing(_), dhcp::NAK) => {
                self.release_addr(rt)?;
                self.restart(now, 0);
            }
            _ => {}
        }
        Ok(())
    }

    fn bind(&mut self, p: &Packet, from: Mac, now: u64, c: &Config, rt: &Rtnl) -> io::Result<()> {
        let lease = p.secs(o::LEASE).unwrap_or(3600).max(60) as u64;
        let t2 = p.secs(o::T2).map(u64::from).filter(|&t| t < lease).unwrap_or(lease * 7 / 8);
        let t1 = p.secs(o::T1).map(u64::from).filter(|&t| t < t2).unwrap_or(t2.min(lease / 2));
        let prefix = p.ip(o::MASK).map_or(24, |m| u32::from(m).leading_ones() as u8).max(1);
        let next = WanState { ip: Some(p.yiaddr), prefix, gateway: p.ip(o::ROUTER), dns: dns_servers(c, p.ips(o::DNS)) };
        if next != WanState::read() {
            apply_state(rt, &self.dev, &next)?;
            sys::log("wan", sys::INFO, &format!("{}/{prefix} via {:?}, lease {lease}s", p.yiaddr, next.gateway));
        }
        self.wake = now + t1;
        self.state = State::Bound(Lease {
            ip: p.yiaddr,
            server: p.ip(o::SERVER).unwrap_or(Ipv4Addr::BROADCAST),
            server_mac: from,
            renew: now + t1,
            rebind: now + t2,
            expire: now + lease,
        });
        Ok(())
    }
}

/// Configured resolvers first, then the ISP's unless `peerdns` is off.
pub fn dns_servers(c: &Config, peer: Vec<Ipv4Addr>) -> Vec<Ipv4Addr> {
    let mut v = c.wan_dns.clone();
    if c.peer_dns {
        v.extend(peer.into_iter().filter(|d| !d.is_unspecified() && !d.is_loopback() && *d != c.lan_ip));
    }
    v.truncate(4);
    v
}

pub fn apply_state(rt: &Rtnl, dev: &str, w: &WanState) -> io::Result<()> {
    rt.flush_addrs(dev)?;
    if let Some(ip) = w.ip {
        rt.add_addr(dev, ip, w.prefix)?;
    }
    if let Some(gw) = w.gateway {
        rt.default_route(dev, gw)?;
    }
    w.publish()
}
