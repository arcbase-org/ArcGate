//! IPv6 on the WAN: a DHCPv6 client (RFC 8415) that asks for a prefix for the
//! local networks (IA_PD) and an address for the router (IA_NA).
//!
//! The kernel handles router advertisements from the provider: the default
//! route and, where offered, an address. `rad.rs` announces the delegated
//! prefix to the local networks.

use crate::config::Config;
use crate::netlink::{ifindex, Rtnl};
use crate::sys;
use std::fs;
use std::io;
use std::net::Ipv6Addr;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

const WHO: &str = "wan6";
/// Delegated prefix and what was made of it, for the other services.
const FILE: &str = "/run/arcgate/wan6";
/// How long a prefix from before a restart of netd is kept without an answer.
const GRACE: Duration = Duration::from_secs(30);

const SOLICIT: u8 = 1;
const ADVERTISE: u8 = 2;
const REQUEST: u8 = 3;
const RENEW: u8 = 5;
const REBIND: u8 = 6;
const REPLY: u8 = 7;

const O_CLIENTID: u16 = 1;
const O_SERVERID: u16 = 2;
const O_IA_NA: u16 = 3;
const O_IAADDR: u16 = 5;
const O_ORO: u16 = 6;
const O_ELAPSED: u16 = 8;
const O_STATUS: u16 = 13;
const O_IA_PD: u16 = 25;
const O_IAPREFIX: u16 = 26;

pub fn network(a: Ipv6Addr, len: u8) -> Ipv6Addr {
    let m = if len == 0 { 0 } else { u128::MAX << (128 - len.min(128) as u32) };
    (u128::from(a) & m).into()
}

/// The `n`th /64 of a delegated prefix.
pub fn subnet(prefix: Ipv6Addr, len: u8, n: u32) -> Option<Ipv6Addr> {
    let fits = len <= 64 && (n as u64) < 1u64.checked_shl(64 - len as u32).unwrap_or(u64::MAX);
    fits.then(|| (u128::from(network(prefix, len)) | (n as u128) << 64).into())
}

/// Addresses a provider may delegate to us: global unicast, or unique local.
fn usable(a: Ipv6Addr) -> bool {
    let b = a.octets();
    b[0] & 0xe0 == 0x20 || b[0] & 0xfe == 0xfc
}

// ---------------------------------------------------------------- packets

fn options(mut b: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut v = Vec::new();
    while !b.is_empty() {
        let head = b.get(..4)?;
        let (t, l) = (u16::from_be_bytes([head[0], head[1]]), u16::from_be_bytes([head[2], head[3]]) as usize);
        v.push((t, b.get(4..4 + l)?));
        b = &b[4 + l..];
    }
    Some(v)
}

fn opt(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    out.extend(ty.to_be_bytes());
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn ip6(b: &[u8], at: usize) -> Option<Ipv6Addr> {
    Some(<[u8; 16]>::try_from(b.get(at..at + 16)?).ok()?.into())
}

/// A lease as the server states it; times in seconds from now.
#[derive(Clone, Debug, Default, PartialEq)]
struct Grant {
    server: Vec<u8>,
    addr: Option<(Ipv6Addr, u32, u32)>,
    prefix: Option<(Ipv6Addr, u8, u32, u32)>,
    t1: u32,
    t2: u32,
}

fn status(opts: &[(u16, &[u8])]) -> u16 {
    opts.iter().find(|(t, d)| *t == O_STATUS && d.len() >= 2).map_or(0, |(_, d)| u16::from_be_bytes([d[0], d[1]]))
}

/// (type, transaction, what is granted) of a server's message to `duid`.
fn parse(b: &[u8], duid: &[u8]) -> Option<(u8, [u8; 3], Grant)> {
    let (ty, xid) = (*b.first()?, b.get(1..4)?.try_into().ok()?);
    let opts = options(&b[4..])?;
    let find = |t: u16| opts.iter().find(|(o, _)| *o == t).map(|(_, d)| *d);
    if find(O_CLIENTID)? != duid || status(&opts) != 0 {
        return None;
    }
    let mut g = Grant { server: find(O_SERVERID)?.to_vec(), ..Default::default() };
    let mut times = Vec::new();
    if let Some(ia) = find(O_IA_NA).filter(|d| d.len() >= 12) {
        let sub = options(&ia[12..])?;
        let addr = sub.iter().find(|(t, d)| *t == O_IAADDR && d.len() >= 24);
        if let (0, Some((_, d))) = (status(&sub), addr) {
            let (a, pref, valid) = (ip6(d, 0)?, be32(d, 16)?, be32(d, 20)?);
            if valid > 0 && pref <= valid && usable(a) {
                g.addr = Some((a, pref, valid));
                times.push((be32(ia, 4)?, be32(ia, 8)?, pref));
            }
        }
    }
    if let Some(ia) = find(O_IA_PD).filter(|d| d.len() >= 12) {
        let sub = options(&ia[12..])?;
        let mut all = sub.iter().filter(|(t, d)| *t == O_IAPREFIX && d.len() >= 25);
        // A server that renumbers lists the old prefix with a lifetime of zero.
        let live = all.find(|(_, d)| be32(d, 4) != Some(0));
        if let (0, Some((_, d))) = (status(&sub), live) {
            let (pref, valid, len, p) = (be32(d, 0)?, be32(d, 4)?, d[8], ip6(d, 9)?);
            if pref <= valid && (8..=64).contains(&len) && usable(p) {
                g.prefix = Some((network(p, len), len, pref, valid));
                times.push((be32(ia, 4)?, be32(ia, 8)?, pref));
            }
        }
    }
    // Zero leaves the times to us: half and four fifths of the preferred lifetime.
    let pref = times.iter().map(|t| t.2).min().unwrap_or(0).max(60);
    let sane = |t: u32, default: u32| if t == 0 || t > pref { default } else { t };
    g.t2 = times.iter().map(|t| sane(t.1, pref / 5 * 4)).min().unwrap_or(0);
    g.t1 = times.iter().map(|t| sane(t.0, pref / 2)).min().unwrap_or(0).min(g.t2);
    Some((ty, xid, g))
}

// ---------------------------------------------------------------- published state

/// A /64 on a local network, with its lifetimes as uptimes.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct LocalNet {
    pub guest: bool,
    pub prefix: Ipv6Addr,
    pub preferred: u64,
    pub valid: u64,
}

impl LocalNet {
    /// The router's own address in it.
    pub fn router(&self) -> Ipv6Addr {
        (u128::from(self.prefix) | 1).into()
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct State {
    pub prefix: Option<(Ipv6Addr, u8)>,
    pub nets: Vec<LocalNet>,
}

impl State {
    pub fn read() -> State {
        Self::parse(&fs::read_to_string(FILE).unwrap_or_default())
    }

    fn parse(text: &str) -> State {
        let mut s = State::default();
        for l in text.lines() {
            let w: Vec<&str> = l.split(' ').collect();
            match w[..] {
                ["prefix", p, len] => s.prefix = p.parse().ok().zip(len.parse().ok()),
                [net @ ("lan" | "guest"), p, pref, valid] => {
                    if let (Ok(prefix), Ok(preferred), Ok(valid)) = (p.parse(), pref.parse(), valid.parse()) {
                        s.nets.push(LocalNet { guest: net == "guest", prefix, preferred, valid });
                    }
                }
                _ => {}
            }
        }
        s
    }

    fn text(&self) -> String {
        let mut o = self.prefix.map(|(p, l)| format!("prefix {p} {l}\n")).unwrap_or_default();
        for n in &self.nets {
            o += &format!("{} {} {} {}\n", if n.guest { "guest" } else { "lan" }, n.prefix, n.preferred, n.valid);
        }
        o
    }

    fn publish(&self) -> io::Result<()> {
        sys::write_atomic(FILE, self.text().as_bytes(), 0o644, false)
    }
}

/// Global IPv6 addresses of an interface.
pub fn addresses(dev: &str) -> Vec<(Ipv6Addr, u8)> {
    let text = fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
    let parse = |l: &str| {
        let w: Vec<&str> = l.split_whitespace().collect();
        let (addr, len, scope, name) = (w.first()?, w.get(2)?, w.get(3)?, w.get(5)?);
        let a = u128::from_str_radix(addr, 16).ok()?;
        (*name == dev && *scope == "00").then_some((a.into(), u8::from_str_radix(len, 16).ok()?))
    };
    text.lines().filter_map(parse).collect()
}

fn sysctl(dev: &str, key: &str, value: &str) {
    let _ = fs::write(format!("/proc/sys/net/ipv6/conf/{dev}/{key}"), value);
}

pub fn supported() -> bool {
    fs::exists("/proc/net/if_inet6").unwrap_or(false)
}

/// IPv6 is off everywhere but on the interfaces that ask for it here.
pub fn prepare() {
    sysctl("all", "forwarding", "1");
    for (k, v) in [("accept_ra", "0"), ("accept_redirects", "0"), ("disable_ipv6", "1")] {
        sysctl("default", k, v);
    }
    for e in fs::read_dir("/sys/class/net").into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if ![sys::BRIDGE, sys::GUEST_BRIDGE, "lo"].contains(&n.as_str()) {
            disable(&n);
        }
    }
}

pub fn enable(dev: &str) {
    sysctl(dev, "accept_ra", "0");
    sysctl(dev, "accept_redirects", "0");
    sysctl(dev, "disable_ipv6", "0");
}

pub fn disable(dev: &str) {
    sysctl(dev, "disable_ipv6", "1");
}

/// Take the delegated prefix away from the local networks.
pub fn clear(rt: &Rtnl) -> io::Result<()> {
    let old = State::read();
    apply(rt, &old, &State::default())?;
    if old != State::default() {
        State::default().publish()?;
    }
    Ok(())
}

fn apply(rt: &Rtnl, old: &State, new: &State) -> io::Result<()> {
    let now = sys::uptime();
    for dev in [sys::BRIDGE, sys::GUEST_BRIDGE] {
        let net = new.nets.iter().find(|n| n.guest == (dev == sys::GUEST_BRIDGE));
        for (a, len) in addresses(dev) {
            if net.map(LocalNet::router) != Some(a) {
                rt.del_addr6(dev, a, len)?;
            }
        }
        if let Some(n) = net {
            let left = |t: u64| t.saturating_sub(now).min(u32::MAX as u64 - 1) as u32;
            rt.add_addr6(dev, n.router(), 64, Some((left(n.preferred), left(n.valid))))?;
        }
    }
    if old.prefix != new.prefix {
        // What is delegated but unused must not bounce between us and the provider.
        if let Some((p, l)) = old.prefix {
            let _ = rt.unreachable6(p, l, false);
        }
        if let Some((p, l)) = new.prefix {
            rt.unreachable6(p, l, true)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- client

enum Phase {
    Soliciting,
    Requesting(Grant),
    Bound { g: Grant, renew: Instant, rebind: Instant, expire: Instant },
}

pub struct Client {
    dev: String,
    index: u32,
    sock: OwnedFd,
    duid: Vec<u8>,
    phase: Phase,
    xid: [u8; 3],
    /// Start of the current exchange, for the elapsed-time option.
    since: Instant,
    tries: u32,
    next: Instant,
    grace: Option<Instant>,
    addr: Option<Ipv6Addr>,
}

impl Client {
    /// `nic` is the Ethernet card below `dev`; its MAC identifies us.
    pub fn new(dev: &str, nic: &str) -> io::Result<Self> {
        enable(dev);
        // 2: although we forward. The kernel sends the solicitations as well.
        sysctl(dev, "accept_ra", "2");
        let mac = sys::read_trim(format!("/sys/class/net/{nic}/address")).and_then(|m| crate::config::parse_mac(&m));
        let mut duid = vec![0, 3, 0, 1]; // DUID-LL, Ethernet
        duid.extend(mac.ok_or(io::ErrorKind::NotFound)?);
        let sock = sys::listen6(libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 546, dev)?;
        let now = Instant::now();
        Ok(Client {
            dev: dev.into(),
            index: ifindex(dev)?,
            sock,
            duid,
            phase: Phase::Soliciting,
            xid: sys::random(),
            since: now,
            tries: 0,
            next: now + Duration::from_millis(500),
            grace: Some(now + GRACE),
            addr: None,
        })
    }

    pub fn fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }

    pub fn timeout_ms(&self) -> i32 {
        let t = self.grace.map_or(self.next, |g| g.min(self.next));
        t.saturating_duration_since(Instant::now()).as_millis().min(3_600_000) as i32 + 1
    }

    /// The cable was replugged: ask at once, the network may be another.
    pub fn link_up(&mut self) {
        self.solicit(Duration::from_millis(500));
        self.grace = Some(Instant::now() + GRACE);
    }

    fn solicit(&mut self, delay: Duration) {
        self.phase = Phase::Soliciting;
        self.begin(delay);
    }

    fn begin(&mut self, delay: Duration) {
        self.xid = sys::random();
        self.since = Instant::now();
        self.tries = 0;
        self.next = Instant::now() + delay;
    }

    fn message(&self, ty: u8, g: Option<&Grant>) -> Vec<u8> {
        let mut m = vec![ty];
        m.extend(self.xid);
        opt(&mut m, O_CLIENTID, &self.duid);
        if let Some(g) = g.filter(|_| ty != REBIND) {
            opt(&mut m, O_SERVERID, &g.server);
        }
        let elapsed = (self.since.elapsed().as_millis() / 10).min(65535) as u16;
        opt(&mut m, O_ELAPSED, &elapsed.to_be_bytes());
        opt(&mut m, O_ORO, &[0, 82]); // SOL_MAX_RT, which clients must ask for
        let ia = |sub: &[u8]| [&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0], sub].concat();
        let mut na = vec![];
        if let Some((a, ..)) = g.and_then(|g| g.addr) {
            opt(&mut na, O_IAADDR, &[&a.octets()[..], &[0; 8]].concat());
        }
        if ty == SOLICIT || !na.is_empty() {
            opt(&mut m, O_IA_NA, &ia(&na));
        }
        let mut pd = vec![];
        // Without a grant, a hint: enough for every local network we may have.
        let (p, len) = g.map_or(Some((Ipv6Addr::UNSPECIFIED, 56)), |g| g.prefix.map(|p| (p.0, p.1))).unzip();
        if let (Some(p), Some(len)) = (p, len) {
            opt(&mut pd, O_IAPREFIX, &[&[0; 8][..], &[len], &p.octets()].concat());
            opt(&mut m, O_IA_PD, &ia(&pd));
        }
        m
    }

    pub fn tick(&mut self, rt: &Rtnl) -> io::Result<()> {
        let now = Instant::now();
        if self.grace.is_some_and(|g| now >= g) {
            self.grace = None;
            clear(rt)?;
        }
        if now < self.next {
            return Ok(());
        }
        let (msg, first, max) = match &self.phase {
            Phase::Soliciting => (self.message(SOLICIT, None), 1, 600),
            Phase::Requesting(_) if self.tries >= 8 => {
                self.solicit(Duration::from_secs(1));
                return Ok(());
            }
            Phase::Requesting(g) => (self.message(REQUEST, Some(g)), 1, 30),
            Phase::Bound { expire, .. } if now >= *expire => {
                sys::log(WHO, sys::WARN, "the provider did not renew the prefix");
                clear(rt)?;
                self.solicit(Duration::ZERO);
                return Ok(());
            }
            Phase::Bound { g, rebind, .. } => {
                let ty = if now >= *rebind { REBIND } else { RENEW };
                if self.tries == 0 {
                    self.xid = sys::random();
                    self.since = now;
                }
                (self.message(ty, Some(g)), 10, 600)
            }
        };
        // Until the link-local address has passed duplicate detection there is
        // no source address to send from: that does not count as an attempt.
        let all = "ff02::1:2".parse().unwrap();
        if sys::send6(self.fd(), &msg, all, 547, self.index).is_err() {
            self.next = now + Duration::from_secs(1);
            return Ok(());
        }
        let wait = (first << self.tries.min(10)).min(max);
        self.tries += 1;
        self.next = now + Duration::from_secs(wait) + Duration::from_millis(sys::random::<1>()[0] as u64);
        if let Phase::Bound { rebind, expire, .. } = &self.phase {
            let stop = if now >= *rebind { *expire } else { *rebind };
            self.next = self.next.min(stop.max(now + Duration::from_secs(1)));
        }
        Ok(())
    }

    pub fn receive(&mut self, c: &Config, rt: &Rtnl) -> io::Result<()> {
        let mut buf = [0u8; 4096];
        for _ in 0..32 {
            let n = unsafe { libc::recv(self.fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n <= 0 {
                break;
            }
            let Some((ty, xid, g)) = parse(&buf[..n as usize], &self.duid) else { continue };
            if xid == self.xid {
                self.handle(ty, g, c, rt)?;
            }
        }
        Ok(())
    }

    fn handle(&mut self, ty: u8, g: Grant, c: &Config, rt: &Rtnl) -> io::Result<()> {
        match (&self.phase, ty) {
            // An offer without a prefix is only good if nothing better comes.
            (Phase::Soliciting, ADVERTISE) if g.prefix.is_some() || (g.addr.is_some() && self.tries >= 3) => {
                self.phase = Phase::Requesting(g);
                self.begin(Duration::ZERO);
            }
            (Phase::Requesting(_), REPLY) => {
                if g.prefix.is_none() && g.addr.is_none() {
                    self.solicit(Duration::from_secs(10));
                } else {
                    self.bind(g, c, rt)?;
                }
            }
            (Phase::Bound { g: old, .. }, REPLY) if self.tries > 0 => {
                if old.prefix.is_some() && g.prefix.is_none() {
                    sys::log(WHO, sys::WARN, "the provider withdrew the prefix");
                    clear(rt)?;
                    self.solicit(Duration::from_secs(1));
                } else {
                    self.bind(g, c, rt)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn bind(&mut self, g: Grant, c: &Config, rt: &Rtnl) -> io::Result<()> {
        self.grace = None;
        let up = sys::uptime();
        let old = State::read();
        let new = plan(g.prefix, c.guest.is_some(), up);
        apply(rt, &old, &new)?;
        new.publish()?;
        if let Some((a, pref, valid)) = g.addr {
            rt.add_addr6(&self.dev, a, 128, Some((pref, valid)))?;
        }
        if let Some(a) = self.addr.filter(|a| Some(*a) != g.addr.map(|g| g.0)) {
            let _ = rt.del_addr6(&self.dev, a, 128);
        }
        self.addr = g.addr.map(|a| a.0);
        if old.prefix != new.prefix {
            match new.prefix {
                Some((p, l)) => sys::log(WHO, sys::INFO, &format!("prefix {p}/{l} for the local networks")),
                None => sys::log(WHO, sys::WARN, "the provider gives an address but no prefix: no IPv6 on the LAN"),
            }
            if new.prefix.is_some() && c.guest.is_some() && !new.nets.iter().any(|n| n.guest) {
                sys::log(WHO, sys::WARN, "the prefix has room for one network only: no IPv6 for guests");
            }
        }
        let now = Instant::now();
        let at = |s: u32| now + Duration::from_secs(s.min(30 * 86400) as u64);
        let valid = g.prefix.map(|p| p.3).into_iter().chain(g.addr.map(|a| a.2)).min().unwrap_or(0);
        self.tries = 0;
        self.next = at(g.t1);
        self.phase = Phase::Bound { renew: at(g.t1), rebind: at(g.t2), expire: at(valid), g };
        if let Phase::Bound { renew, .. } = &self.phase {
            self.next = *renew;
        }
        Ok(())
    }
}

/// Share a delegated prefix out: the first /64 to the LAN, the next to guests.
fn plan(prefix: Option<(Ipv6Addr, u8, u32, u32)>, guest: bool, now: u64) -> State {
    let Some((p, len, pref, valid)) = prefix else { return State::default() };
    let net = |n| {
        let prefix = subnet(p, len, n)?;
        Some(LocalNet { guest: n == 1, prefix, preferred: now + pref as u64, valid: now + valid as u64 })
    };
    State { prefix: Some((p, len)), nets: (0..=guest as u32).filter_map(net).collect() }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUID: [u8; 4] = [0, 3, 0, 1];

    fn reply(ty: u8, na: Option<(&str, u32)>, pd: &[(&str, u8, u32)]) -> Vec<u8> {
        let mut m = vec![ty, 1, 2, 3];
        opt(&mut m, O_CLIENTID, &DUID);
        opt(&mut m, O_SERVERID, b"srv");
        let ia = |sub: Vec<u8>| [vec![0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0], sub].concat();
        if let Some((a, valid)) = na {
            let mut s = vec![];
            let a: Ipv6Addr = a.parse().unwrap();
            opt(&mut s, O_IAADDR, &[&a.octets()[..], &(valid / 2).to_be_bytes(), &valid.to_be_bytes()].concat());
            opt(&mut m, O_IA_NA, &ia(s));
        }
        let mut s = vec![];
        for (p, len, valid) in pd {
            let p: Ipv6Addr = p.parse().unwrap();
            opt(&mut s, O_IAPREFIX, &[&(valid / 2).to_be_bytes()[..], &valid.to_be_bytes(), &[*len], &p.octets()].concat());
        }
        opt(&mut m, O_IA_PD, &ia(s));
        m
    }

    #[test]
    fn reads_grants() {
        let b = reply(REPLY, Some(("2001:db8::5", 4000)), &[("2001:db8:1::", 56, 0), ("2001:db8:2:ff::1", 56, 7200)]);
        let (ty, xid, g) = parse(&b, &DUID).unwrap();
        assert_eq!((ty, xid, g.server.as_slice()), (REPLY, [1, 2, 3], &b"srv"[..]));
        assert_eq!(g.prefix, Some(("2001:db8:2::".parse().unwrap(), 56, 3600, 7200)), "skips the expired one, clears host bits");
        assert_eq!(g.addr.unwrap().0, "2001:db8::5".parse::<Ipv6Addr>().unwrap());
        assert_eq!((g.t1, g.t2), (1000, 1600), "from the shortest preferred lifetime");
        assert!(parse(&b, &[9]).is_none(), "meant for another client");
        for bad in [("fe80::", 56), ("ff02::", 56), ("2001:db8::", 65), ("::", 0)] {
            assert_eq!(parse(&reply(REPLY, None, &[(bad.0, bad.1, 7200)]), &DUID).unwrap().2.prefix, None, "{bad:?}");
        }
        // Truncated or damaged input never panics.
        for i in 0..b.len() {
            let _ = parse(&b[..i], &DUID);
            let mut c = b.clone();
            c[i] ^= 0xff;
            let _ = parse(&c, &DUID);
        }
    }

    #[test]
    fn shares_out_the_prefix() {
        let p = |s: &str| s.parse::<Ipv6Addr>().unwrap();
        let s = plan(Some((p("2001:db8:1::"), 56, 100, 200)), true, 1000);
        assert_eq!(
            s.nets.iter().map(|n| (n.guest, n.router())).collect::<Vec<_>>(),
            [(false, p("2001:db8:1::1")), (true, p("2001:db8:1:1::1"))]
        );
        assert_eq!((s.nets[0].preferred, s.nets[0].valid), (1100, 1200));
        assert_eq!(State::parse(&s.text()), s);
        assert_eq!(plan(Some((p("2001:db8:1::"), 64, 1, 2)), true, 0).nets.len(), 1, "a /64 is only enough for the LAN");
        assert_eq!(subnet(p("2001:db8::"), 63, 2), None);
        assert_eq!(plan(None, true, 0), State::default());
    }
}
