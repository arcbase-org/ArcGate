//! Caching DNS forwarder with local names, blocklist and rebind protection.
//!
//! UDP is served by one epoll loop. Every upstream query uses its own connected
//! socket (random source port) and random id; identical questions in flight are
//! coalesced, which both saves traffic and defeats birthday-style spoofing.

use crate::config::{same_net, Config};
use crate::{dhcpd, sys, wan::WanState};
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::BuildHasher;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const MAX_PENDING: usize = 1024;
const MAX_WAITERS: usize = 64;
const MAX_TCP: usize = 32;
const RETRY: Duration = Duration::from_millis(1200);
const MAX_TTL: u32 = 86_400;

const A: u16 = 1;
const SOA: u16 = 6;
const PTR: u16 = 12;
const OPT: u16 = 41;

const NOERROR: u8 = 0;
const FORMERR: u8 = 1;
const SERVFAIL: u8 = 2;
const NXDOMAIN: u8 = 3;
const NOTIMP: u8 = 4;

// ---------------------------------------------------------------- wire format

fn be16(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?]))
}

fn be32(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(i..i + 4)?.try_into().ok()?))
}

/// Index just past a possibly compressed name.
fn skip_name(b: &[u8], mut i: usize) -> Option<usize> {
    loop {
        match *b.get(i)? {
            0 => return Some(i + 1),
            l if l & 0xc0 == 0xc0 => return Some(i + 2),
            l if l & 0xc0 != 0 => return None,
            l => i += l as usize + 1,
        }
    }
}

/// A client query: exactly one question, optionally EDNS.
#[derive(Clone, Debug)]
struct Query {
    /// Lowercased wire-format name.
    name: Vec<u8>,
    qtype: u16,
    /// End of the question section.
    qend: usize,
    /// Largest UDP answer the client accepts.
    max_udp: usize,
    /// Everything that may change the answer: name, type, class, RD/CD/AD, EDNS, DO.
    key: Vec<u8>,
}

fn parse_query(b: &[u8]) -> Result<Query, u8> {
    let bad = FORMERR;
    if b.len() < 12 {
        return Err(bad);
    }
    if b[2] & 0x78 != 0 {
        return Err(NOTIMP);
    }
    if be16(b, 4) != Some(1) || be16(b, 6) != Some(0) || be16(b, 8) != Some(0) {
        return Err(bad);
    }
    let mut i = 12;
    loop {
        let l = *b.get(i).ok_or(bad)? as usize;
        i += 1;
        if l == 0 {
            break;
        }
        // No compression in questions, and the 255 byte name limit.
        if l > 63 || i + l - 12 > 254 {
            return Err(bad);
        }
        i += l;
    }
    let name = b.get(12..i).ok_or(bad)?.to_ascii_lowercase();
    let qtype = be16(b, i).ok_or(bad)?;
    let qend = i + 4;
    let class = b.get(i..qend).ok_or(bad)?;
    let mut key = name.clone();
    key.extend_from_slice(class);
    key.extend([b[2] & 1, b[3] & 0x30]);
    let (mut max_udp, mut j) = (512, qend);
    for _ in 0..be16(b, 10).unwrap_or(0).min(4) {
        let n = skip_name(b, j).ok_or(bad)?;
        if be16(b, n) == Some(OPT) {
            max_udp = (be16(b, n + 2).ok_or(bad)? as usize).clamp(512, 4096);
            key.extend([1, *b.get(n + 6).ok_or(bad)? & 0x80]);
        }
        j = n + 10 + be16(b, n + 8).ok_or(bad)? as usize;
        if j > b.len() {
            return Err(bad);
        }
    }
    Ok(Query { name, qtype, qend, max_udp, key })
}

struct Answer {
    ttl_offsets: Vec<u16>,
    /// How long it may be cached; `None` when it must not be.
    ttl: Option<u32>,
    private: bool,
}

fn is_private(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_unspecified() || same_net(ip, Ipv4Addr::new(100, 64, 0, 0), 10)
}

fn is_private6(b: &[u8]) -> bool {
    let v6 = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(b).unwrap());
    match v6.to_ipv4() {
        Some(v4) => is_private(v4), // ::1, ::, mapped and compatible addresses
        None => b[0] & 0xfe == 0xfc || (b[0] == 0xfe && b[1] & 0xc0 == 0x80),
    }
}

/// Walk every record of an upstream response; `None` if it is malformed.
fn parse_answer(b: &[u8], q: &Query) -> Option<Answer> {
    let (an, ns, ar) = (be16(b, 6)?, be16(b, 8)?, be16(b, 10)?);
    let (mut min, mut neg, mut private) = (u32::MAX, None, false);
    let mut ttl_offsets = Vec::new();
    let mut i = q.qend;
    for r in 0..an as usize + ns as usize + ar as usize {
        i = skip_name(b, i)?;
        let (ty, ttl, len) = (be16(b, i)?, be32(b, i + 4)?, be16(b, i + 8)? as usize);
        let data = b.get(i + 10..i + 10 + len)?;
        if ty != OPT {
            ttl_offsets.push((i + 4) as u16);
            min = min.min(ttl);
        }
        match (ty, len) {
            (A, 4) => private |= is_private(Ipv4Addr::new(data[0], data[1], data[2], data[3])),
            (28, 16) => private |= is_private6(data),
            (SOA, 20..) if r >= an as usize => neg = Some(ttl.min(be32(data, len - 4)?)),
            _ => {}
        }
        i += 10 + len;
    }
    let truncated = b[2] & 2 != 0;
    let ttl = match b[3] & 15 {
        _ if truncated => None,
        NOERROR if an > 0 => Some(min.min(MAX_TTL)),
        // RFC 2308: negative answers live as long as the SOA says.
        NOERROR | NXDOMAIN => neg.map(|t| t.min(min).min(900)),
        _ => None,
    };
    Some(Answer { ttl_offsets, ttl: ttl.filter(|&t| t > 0), private })
}

/// Answer built from the client's own question section.
fn respond(req: &[u8], qend: usize, rcode: u8, rr: Option<(u16, &[u8], u32)>) -> Vec<u8> {
    let mut r = req.get(..qend).unwrap_or(&req[..12]).to_vec();
    r[2] = 0x80 | (r[2] & 0x79);
    r[3] = 0x80 | rcode;
    r[4..12].fill(0);
    r[5] = (qend > 12) as u8;
    if let Some((ty, data, ttl)) = rr {
        r[7] = 1;
        r.extend([0xc0, 12]);
        r.extend(ty.to_be_bytes());
        r.extend([0, 1]);
        r.extend(ttl.to_be_bytes());
        r.extend((data.len() as u16).to_be_bytes());
        r.extend(data);
    }
    r
}

fn to_wire(name: &str) -> Vec<u8> {
    let mut w = Vec::with_capacity(name.len() + 2);
    for l in name.split('.').filter(|l| !l.is_empty()) {
        w.push(l.len() as u8);
        w.extend(l.bytes().map(|b| b.to_ascii_lowercase()));
    }
    w.push(0);
    w
}

/// The name itself and each parent domain, root excluded.
fn suffixes(name: &[u8]) -> impl Iterator<Item = &[u8]> {
    let mut rest = name;
    std::iter::from_fn(move || {
        let l = *rest.first()? as usize;
        if l == 0 {
            return None;
        }
        let cur = rest;
        rest = &rest[l + 1..];
        Some(cur)
    })
}

// ---------------------------------------------------------------------- cache

struct Entry {
    key: Box<[u8]>,
    msg: Box<[u8]>,
    ttl_offsets: Box<[u16]>,
    stored: u64,
    expires: u64,
}

/// 4-way set-associative cache: constant-time, bounded, and never needs a sweep.
struct Cache {
    slots: Vec<Option<Entry>>,
    hasher: RandomState,
    pub hits: u64,
    pub misses: u64,
}

const WAYS: usize = 4;

impl Cache {
    fn new(entries: usize) -> Self {
        let n = if entries == 0 { 0 } else { entries.max(WAYS).next_power_of_two() };
        Cache { slots: (0..n).map(|_| None).collect(), hasher: RandomState::new(), hits: 0, misses: 0 }
    }

    fn set(&mut self, key: &[u8]) -> &mut [Option<Entry>] {
        if self.slots.is_empty() {
            return &mut [];
        }
        let i = (self.hasher.hash_one(key) as usize & (self.slots.len() / WAYS - 1)) * WAYS;
        &mut self.slots[i..i + WAYS]
    }

    /// Copy a live entry into `out`, ageing its TTLs.
    fn get(&mut self, key: &[u8], now: u64, out: &mut Vec<u8>) -> bool {
        let hit = match self.set(key).iter().flatten().find(|e| *e.key == *key && e.expires > now) {
            Some(e) => {
                out.clear();
                out.extend_from_slice(&e.msg);
                let age = (now - e.stored) as u32;
                for &o in &e.ttl_offsets {
                    let o = o as usize;
                    let ttl = be32(out, o).unwrap_or(0).min(MAX_TTL).saturating_sub(age);
                    out[o..o + 4].copy_from_slice(&ttl.to_be_bytes());
                }
                true
            }
            None => false,
        };
        *(if hit { &mut self.hits } else { &mut self.misses }) += 1;
        hit
    }

    fn put(&mut self, key: &[u8], msg: &[u8], a: Answer, now: u64) {
        let Some(ttl) = a.ttl else { return };
        let set = self.set(key);
        // Same key, else an empty or expired way, else the one expiring first.
        let i = set.iter().position(|s| s.as_ref().is_some_and(|e| *e.key == *key));
        let i = i.or_else(|| (0..set.len()).min_by_key(|&i| set[i].as_ref().map_or(0, |e| e.expires)));
        if let Some(i) = i {
            set[i] =
                Some(Entry { key: key.into(), msg: msg.into(), ttl_offsets: a.ttl_offsets.into(), stored: now, expires: now + ttl as u64 });
        }
    }
}

// ----------------------------------------------------------------- local data

/// Names and policy, shared between the UDP loop and the TCP threads.
struct Zone {
    c: Config,
    domain: Vec<u8>,
    names: HashMap<Vec<u8>, Ipv4Addr>,
    blocked: HashSet<u64>,
    hasher: RandomState,
    upstreams: Vec<Ipv4Addr>,
}

impl Zone {
    fn new(c: Config) -> Self {
        let domain = to_wire(&c.domain);
        Zone { c, domain, names: HashMap::new(), blocked: HashSet::new(), hasher: RandomState::new(), upstreams: vec![] }
    }

    /// Accepts both plain domain lists and hosts files.
    fn load_blocklist(&mut self, text: &str) {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("");
            let mut w = line.split_whitespace();
            let name = match (w.next(), w.next()) {
                (Some(ip), Some(name)) if ip.parse::<std::net::IpAddr>().is_ok() => name,
                (Some(name), None) => name,
                _ => continue,
            };
            // Hosts files start with localhost entries; a bare label is never an ad server.
            if name.contains('.') && name.parse::<Ipv4Addr>().is_err() {
                self.blocked.insert(self.hasher.hash_one(&to_wire(name)[..]));
            }
        }
    }

    fn refresh(&mut self, leases: &[dhcpd::Lease], wan: &WanState) {
        self.names.clear();
        let own = [(self.c.hostname.clone(), self.c.lan_ip)];
        let fixed = self.c.hosts.iter().map(|h| (h.name.clone(), h.ip));
        // Later entries win, so a lease can never shadow the router or a static host.
        let all = leases.iter().filter(|l| !l.name.is_empty()).map(|l| (l.name.clone(), l.ip)).chain(fixed).chain(own);
        for (name, ip) in all {
            self.names.insert(to_wire(&name), ip);
        }
        self.upstreams = if wan.dns.is_empty() { self.c.wan_dns.clone() } else { wan.dns.clone() };
        // Never forward to ourselves.
        let guest = self.c.guest.as_ref().map(|g| g.ip);
        self.upstreams.retain(|u| *u != self.c.lan_ip && Some(*u) != guest && !u.is_loopback());
    }

    /// The same for a guest, who learns nothing about the devices on the LAN:
    /// local names and private addresses do not exist.
    fn answer_guest(&self, req: &[u8], q: &Query) -> Option<Vec<u8>> {
        let local = suffixes(&q.name).any(|s| s == self.domain) || (q.name[0] > 0 && q.name[q.name[0] as usize + 1] == 0);
        let private = reverse(&q.name).is_some_and(|ip| is_private(ip) || self.c.local_net(ip).is_some());
        if local || private {
            return Some(respond(req, q.qend, NXDOMAIN, None));
        }
        self.answer(req, q)
    }

    /// Answer without going upstream, if policy or local data says so.
    fn answer(&self, req: &[u8], q: &Query) -> Option<Vec<u8>> {
        let addr = |ip: Ipv4Addr, ttl| match q.qtype {
            A | 255 => respond(req, q.qend, NOERROR, Some((A, &ip.octets(), ttl))),
            _ => respond(req, q.qend, NOERROR, None),
        };
        let fail = |code| Some(respond(req, q.qend, code, None));

        let first = q.name[0] as usize;
        let in_domain = suffixes(&q.name).any(|s| s == self.domain);
        if in_domain || (first > 0 && q.name[first + 1] == 0) {
            // `host.lan`, `lan` itself, or a bare label.
            if q.name == self.domain {
                return fail(NOERROR);
            }
            let parent_ok = q.name[first + 1..] == self.domain[..] || q.name[first + 1] == 0;
            let bare: Vec<u8> = q.name[..=first].iter().copied().chain([0]).collect();
            return match self.names.get(&bare).filter(|_| parent_ok) {
                Some(&ip) => Some(addr(ip, 60)),
                // Real single-label names (TLD NS/DS lookups) are not ours to deny.
                None if !in_domain && q.qtype != A && q.qtype != 28 => None,
                None => fail(NXDOMAIN),
            };
        }
        if let Some(ip) = reverse(&q.name) {
            if is_private(ip) || same_net(ip, self.c.lan_ip, self.c.lan_prefix) {
                let host = self.names.iter().find(|(_, &v)| v == ip).filter(|_| q.qtype == PTR);
                return match host {
                    Some((n, _)) => {
                        let target = [&n[..n.len() - 1], &self.domain].concat();
                        Some(respond(req, q.qend, NOERROR, Some((PTR, &target, 60))))
                    }
                    None => fail(NXDOMAIN), // do not leak private lookups to the ISP
                };
            }
        }
        if !self.blocked.is_empty() && suffixes(&q.name).any(|s| self.blocked.contains(&self.hasher.hash_one(s))) {
            return Some(addr(Ipv4Addr::UNSPECIFIED, 300));
        }
        None
    }
}

/// `4.3.2.1.in-addr.arpa` -> 1.2.3.4
fn reverse(name: &[u8]) -> Option<Ipv4Addr> {
    let head = name.strip_suffix(b"\x07in-addr\x04arpa\0")?;
    let (mut o, mut i, mut n) = ([0u8; 4], 0, 0);
    while i < head.len() {
        let l = head[i] as usize;
        *o.get_mut(3usize.checked_sub(n)?)? = std::str::from_utf8(&head[i + 1..i + 1 + l]).ok()?.parse().ok()?;
        i += l + 1;
        n += 1;
    }
    (n == 4).then_some(Ipv4Addr::from(o))
}

/// Checks that a response matches what we asked, whatever case it echoes.
fn matches(resp: &[u8], q: &Query, id: [u8; 2]) -> bool {
    resp.len() >= q.qend
        && resp[..2] == id
        && resp[2] & 0x80 != 0
        && be16(resp, 4) == Some(1)
        && resp[12..q.qend - 4].eq_ignore_ascii_case(&q.name)
        && resp[q.qend - 4..q.qend] == q.key[q.name.len()..q.name.len() + 4]
}

// ------------------------------------------------------------------ UDP server

struct Waiter {
    /// Which listening socket the query came in on.
    via: usize,
    from: SocketAddr,
    /// The client's header and question, echoed back verbatim.
    head: Vec<u8>,
    max_udp: usize,
}

struct Pending {
    q: Query,
    msg: Vec<u8>,
    sock: UdpSocket,
    tries: usize,
    retry_at: Instant,
    waiters: Vec<Waiter>,
}

struct Epoll(OwnedFd);

impl Epoll {
    fn new() -> io::Result<Self> {
        let fd = sys::cvt(unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
        Ok(Epoll(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    fn add(&self, fd: RawFd) -> io::Result<()> {
        let mut e = libc::epoll_event { events: libc::EPOLLIN as u32, u64: fd as u64 };
        sys::cvt(unsafe { libc::epoll_ctl(self.0.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut e) }).map(drop)
    }

    fn wait(&self, buf: &mut [libc::epoll_event], ms: i32) -> usize {
        // Errors here can only be EINTR; treat them as "nothing ready".
        unsafe { libc::epoll_wait(self.0.as_raw_fd(), buf.as_mut_ptr(), buf.len() as i32, ms) }.max(0) as usize
    }
}

struct Server {
    zone: Arc<RwLock<Zone>>,
    cache: Cache,
    listen: Vec<UdpSocket>,
    /// For each listening socket, whether it serves the guest network.
    guest: Vec<bool>,
    ep: Epoll,
    pending: HashMap<RawFd, Pending>,
    /// Question key -> socket already asking it.
    asking: HashMap<Vec<u8>, RawFd>,
    out: Vec<u8>,
}

/// Send `msg` with the client's own id and question, truncating if it is too big.
fn deliver(sock: &UdpSocket, w: &Waiter, msg: &mut [u8]) {
    let n = w.head.len();
    msg[..2].copy_from_slice(&w.head[..2]);
    msg[12..n].copy_from_slice(&w.head[12..]);
    if msg.len() <= w.max_udp {
        let _ = sock.send_to(msg, w.from);
    } else {
        let mut t = respond(&w.head, n, msg[3] & 15, None);
        t[2] |= 2; // TC: the client retries over TCP
        let _ = sock.send_to(&t, w.from);
    }
}

fn ask(msg: &mut [u8], to: Ipv4Addr) -> io::Result<UdpSocket> {
    msg[..2].copy_from_slice(&sys::random::<2>());
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    s.set_nonblocking(true)?;
    // Connected: the kernel discards datagrams from anyone but the upstream.
    s.connect((to, 53))?;
    s.send(msg)?;
    Ok(s)
}

impl Server {
    fn query(&mut self, via: usize, from: SocketAddr, b: &[u8]) {
        if b.len() < 12 || b[2] & 0x80 != 0 {
            return; // answering responses would let two servers loop forever
        }
        let q = match parse_query(b) {
            Ok(q) => q,
            Err(code) => return drop(self.listen[via].send_to(&respond(b, 12, code, None), from)),
        };
        let w = Waiter { via, from, head: b[..q.qend].to_vec(), max_udp: q.max_udp };
        let zone = self.zone.read().unwrap();
        let local = if self.guest[via] { zone.answer_guest(b, &q) } else { zone.answer(b, &q) };
        if let Some(r) = local {
            return drop(self.listen[via].send_to(&r, from));
        }
        if self.cache.get(&q.key, sys::uptime(), &mut self.out) {
            return deliver(&self.listen[via], &w, &mut self.out);
        }
        if let Some(p) = self.asking.get(&q.key).and_then(|fd| self.pending.get_mut(fd)) {
            if p.waiters.len() < MAX_WAITERS {
                p.waiters.push(w);
            }
            return;
        }
        let Some(&up) = zone.upstreams.first().filter(|_| self.pending.len() < MAX_PENDING) else {
            return drop(self.listen[via].send_to(&respond(b, q.qend, SERVFAIL, None), from));
        };
        drop(zone);
        let mut msg = b.to_vec();
        match ask(&mut msg, up).and_then(|s| self.ep.add(s.as_raw_fd()).map(|_| s)) {
            Ok(sock) => {
                let fd = sock.as_raw_fd();
                self.asking.insert(q.key.clone(), fd);
                self.pending.insert(fd, Pending { q, msg, sock, tries: 1, retry_at: Instant::now() + RETRY, waiters: vec![w] });
            }
            Err(_) => drop(self.listen[via].send_to(&respond(b, q.qend, SERVFAIL, None), from)),
        }
    }

    fn finish(&mut self, fd: RawFd, msg: Option<Vec<u8>>) {
        // Dropping the socket also removes it from the epoll set.
        let Some(p) = self.pending.remove(&fd) else { return };
        self.asking.remove(&p.q.key);
        for w in &p.waiters {
            let mut m = msg.clone().unwrap_or_else(|| respond(&w.head, w.head.len(), SERVFAIL, None));
            deliver(&self.listen[w.via], w, &mut m);
        }
    }

    fn response(&mut self, fd: RawFd, buf: &mut [u8]) {
        let Some(p) = self.pending.get_mut(&fd) else { return };
        let n = match p.sock.recv(buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
            // ICMP unreachable: move on to the next server right away.
            Err(_) => return self.retry(fd),
        };
        let r = &buf[..n];
        if !matches(r, &p.q, [p.msg[0], p.msg[1]]) {
            return;
        }
        // A broken server should not mask a working one.
        if matches!(r[3] & 15, SERVFAIL | 5) && p.tries < 2 {
            return self.retry(fd);
        }
        let Some(a) = parse_answer(r, &p.q) else { return self.retry(fd) };
        if a.private && self.zone.read().unwrap().c.rebind_protection {
            sys::log("dnsd", sys::WARN, "blocked a public name resolving to a private address");
            return self.finish(fd, None);
        }
        let msg = r.to_vec();
        self.cache.put(&p.q.key, &msg, a, sys::uptime());
        self.finish(fd, Some(msg));
    }

    /// Ask the next upstream, or give up after two rounds.
    fn retry(&mut self, fd: RawFd) {
        let ups = self.zone.read().unwrap().upstreams.clone();
        let Some(mut p) = self.pending.remove(&fd) else { return };
        while !ups.is_empty() && p.tries < (ups.len() * 2).max(3) {
            let up = ups[p.tries % ups.len()];
            p.tries += 1;
            // A fresh socket and id: late answers to the old one are simply lost.
            if let Ok(s) = ask(&mut p.msg, up).and_then(|s| self.ep.add(s.as_raw_fd()).map(|_| s)) {
                let new = s.as_raw_fd();
                p.sock = s;
                p.retry_at = Instant::now() + RETRY;
                self.asking.insert(p.q.key.clone(), new);
                self.pending.insert(new, p);
                return;
            }
        }
        self.pending.insert(fd, p);
        self.finish(fd, None);
    }
}

pub fn run() -> io::Result<()> {
    let c = Config::load_or_default("dnsd");
    let any = Ipv4Addr::UNSPECIFIED;
    // Every listening socket, and whether guests are behind it.
    let mut devs = vec![(sys::BRIDGE, false), ("lo", false)];
    if c.guest.is_some() {
        devs.push((sys::GUEST_BRIDGE, true));
    }
    let v6 = fs::exists("/proc/net/if_inet6")?;
    let bind = |ty| -> io::Result<Vec<(OwnedFd, bool)>> {
        let mut v = Vec::new();
        for &(d, guest) in &devs {
            v.push((sys::listen4(ty, any, 53, Some(d))?, guest));
            if v6 && d != "lo" {
                v.push((sys::listen6(ty, 53, d)?, guest));
            }
        }
        Ok(v)
    };
    let (listen, guest): (Vec<UdpSocket>, Vec<bool>) = bind(libc::SOCK_DGRAM)?.into_iter().map(|(s, g)| (UdpSocket::from(s), g)).unzip();
    let tcp: Vec<(TcpListener, bool)> = bind(libc::SOCK_STREAM)?.into_iter().map(|(s, g)| (TcpListener::from(s), g)).collect();

    let mut zone = Zone::new(c);
    zone.load_blocklist(&fs::read_to_string(format!("{}/blocklist", sys::CONF)).unwrap_or_default());
    if !zone.blocked.is_empty() {
        sys::log("dnsd", sys::INFO, &format!("{} blocked domains", zone.blocked.len()));
    }
    let stats = fs::File::create(format!("{}/dns", sys::RUN))?;
    // From here on hostile input is only ever parsed without privileges.
    sys::drop_privileges()?;

    let zone = Arc::new(RwLock::new(zone));
    for (l, guest) in tcp {
        let z = zone.clone();
        std::thread::Builder::new().stack_size(64 << 10).spawn(move || tcp_server(l, z, guest))?;
    }

    let ep = Epoll::new()?;
    for s in &listen {
        s.set_nonblocking(true)?;
        ep.add(s.as_raw_fd())?;
    }
    let entries = zone.read().unwrap().c.dns_cache;
    let mut s =
        Server { zone, cache: Cache::new(entries), listen, guest, ep, pending: HashMap::new(), asking: HashMap::new(), out: Vec::new() };

    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 64];
    let mut buf = vec![0u8; 65536];
    let (mut last_state, mut last_stats, mut next_tick) = (None, (u64::MAX, 0), Instant::now());
    loop {
        let now = Instant::now();
        if now >= next_tick {
            next_tick = now + Duration::from_secs(1);
            // Leases and uplink change rarely; two stats per second beat an IPC protocol.
            let stamp = |f: &str| fs::metadata(format!("{}/{f}", sys::RUN)).and_then(|m| m.modified()).ok();
            let state = Some((stamp("leases"), stamp("wan")));
            if state != last_state {
                let (leases, wan) = (dhcpd::active(), WanState::read());
                s.zone.write().unwrap().refresh(&leases, &wan);
                last_state = state;
            }
            let st = (s.cache.hits, s.cache.misses);
            if st != last_stats {
                use std::os::unix::fs::FileExt;
                // Fixed width, so it can be overwritten in place.
                let _ = stats.write_all_at(format!("{:020} {:020}\n", st.0, st.1).as_bytes(), 0);
                last_stats = st;
            }
        }
        let due: Vec<RawFd> = s.pending.iter().filter(|(_, p)| p.retry_at <= now).map(|(fd, _)| *fd).collect();
        for fd in due {
            s.retry(fd);
        }
        let wake = s.pending.values().map(|p| p.retry_at).min().unwrap_or(next_tick).min(next_tick);
        let ms = wake.saturating_duration_since(Instant::now()).as_millis() as i32 + 1;
        let n = s.ep.wait(&mut events, ms);
        for e in &events[..n] {
            let fd = e.u64 as RawFd;
            match s.listen.iter().position(|l| l.as_raw_fd() == fd) {
                Some(via) => {
                    for _ in 0..64 {
                        let Ok((n, from)) = s.listen[via].recv_from(&mut buf) else { break };
                        s.query(via, from, &buf[..n]);
                    }
                }
                None => s.response(fd, &mut buf),
            }
        }
    }
}

// ------------------------------------------------------------------ TCP server

static TCP_ACTIVE: AtomicUsize = AtomicUsize::new(0);

fn tcp_server(l: TcpListener, zone: Arc<RwLock<Zone>>, guest: bool) {
    for s in l.incoming().flatten() {
        if TCP_ACTIVE.fetch_add(1, Ordering::Relaxed) >= MAX_TCP {
            TCP_ACTIVE.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let z = zone.clone();
        let spawned = std::thread::Builder::new().stack_size(64 << 10).spawn(move || {
            let _ = tcp_client(s, &z, guest);
            TCP_ACTIVE.fetch_sub(1, Ordering::Relaxed);
        });
        if spawned.is_err() {
            TCP_ACTIVE.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

fn read_frame(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut l = [0; 2];
    s.read_exact(&mut l)?;
    let mut b = vec![0; u16::from_be_bytes(l) as usize];
    s.read_exact(&mut b)?;
    Ok(b)
}

fn write_frame(s: &mut TcpStream, b: &[u8]) -> io::Result<()> {
    s.write_all(&[&(b.len() as u16).to_be_bytes(), b].concat())
}

fn tcp_client(mut s: TcpStream, zone: &RwLock<Zone>, guest: bool) -> io::Result<()> {
    let t = Some(Duration::from_secs(5));
    s.set_read_timeout(t)?;
    s.set_write_timeout(t)?;
    for _ in 0..32 {
        let b = read_frame(&mut s)?;
        if b.len() < 12 || b[2] & 0x80 != 0 {
            break;
        }
        let r = match parse_query(&b) {
            Err(code) => respond(&b, 12, code, None),
            Ok(q) => {
                let (local, ups, protect) = {
                    let z = zone.read().unwrap();
                    (if guest { z.answer_guest(&b, &q) } else { z.answer(&b, &q) }, z.upstreams.clone(), z.c.rebind_protection)
                };
                local
                    .or_else(|| ups.iter().find_map(|u| tcp_ask(*u, &b, &q, protect).ok()))
                    .unwrap_or_else(|| respond(&b, q.qend, SERVFAIL, None))
            }
        };
        write_frame(&mut s, &r)?;
    }
    Ok(())
}

fn tcp_ask(up: Ipv4Addr, b: &[u8], q: &Query, protect: bool) -> io::Result<Vec<u8>> {
    let t = Duration::from_secs(3);
    let mut s = TcpStream::connect_timeout(&(up, 53).into(), t)?;
    s.set_read_timeout(Some(t))?;
    s.set_write_timeout(Some(t))?;
    write_frame(&mut s, b)?;
    let r = read_frame(&mut s)?;
    let ok = matches(&r, q, [b[0], b[1]]) && parse_answer(&r, q).is_some_and(|a| !(protect && a.private));
    if ok {
        Ok(r)
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

// ------------------------------------------------------------------- resolver

/// Resolve an IPv4 address through our own forwarder (there is no libc resolver
/// configuration on this system).
pub fn resolve(name: &str) -> io::Result<Vec<Ipv4Addr>> {
    let id = sys::random::<2>();
    let mut b = vec![id[0], id[1], 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    b.extend(to_wire(name));
    b.extend([0, 1, 0, 1]);
    let q = parse_query(&b).map_err(|_| io::ErrorKind::InvalidInput)?;
    let s = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    s.connect((Ipv4Addr::LOCALHOST, 53))?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.send(&b)?;
    let mut r = [0; 1500];
    let n = s.recv(&mut r)?;
    let r = &r[..n];
    if !matches(r, &q, id) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(a_records(r, &q).unwrap_or_default())
}

fn a_records(r: &[u8], q: &Query) -> Option<Vec<Ipv4Addr>> {
    let (mut i, mut v) = (q.qend, vec![]);
    for _ in 0..be16(r, 6)? {
        i = skip_name(r, i)?;
        let len = be16(r, i + 8)? as usize;
        let d = r.get(i + 10..i + 10 + len)?;
        if be16(r, i)? == A && len == 4 {
            v.push(Ipv4Addr::new(d[0], d[1], d[2], d[3]));
        }
        i += 10 + len;
    }
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(name: &str, qtype: u16) -> Vec<u8> {
        let mut b = vec![0xab, 0xcd, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.').filter(|l| !l.is_empty()) {
            b.push(l.len() as u8);
            b.extend(l.bytes());
        }
        b.push(0);
        b.extend(qtype.to_be_bytes());
        b.extend([0, 1]);
        b
    }

    fn zone() -> Zone {
        let c = Config::load("/nonexistent", &[("dhcp", "config host\noption name nas\noption ip 192.168.1.10\n")]).unwrap();
        let mut z = Zone::new(c);
        z.load_blocklist("# x\n0.0.0.0 localhost\n0.0.0.0 ads.example\ntracker.test\n");
        let l = |name: &str, ip: [u8; 4]| dhcpd::Lease { expires: 0, mac: [2; 6], ip: ip.into(), name: name.into() };
        z.refresh(&[l("pc", [192, 168, 1, 100]), l("nas", [192, 168, 1, 66])], &WanState::default());
        z
    }

    fn local(z: &Zone, name: &str, ty: u16) -> Option<(u8, Vec<u8>)> {
        let b = ask(name, ty);
        let q = parse_query(&b).unwrap();
        z.answer(&b, &q).map(|r| (r[3] & 15, r[q.qend..].to_vec()))
    }

    #[test]
    fn local_names() {
        let z = zone();
        assert!(local(&z, "PC.lan", 1).unwrap().1.ends_with(&[192, 168, 1, 100]));
        assert!(local(&z, "arcgate", 1).unwrap().1.ends_with(&[192, 168, 1, 1]));
        assert!(local(&z, "nas.lan", 1).unwrap().1.ends_with(&[192, 168, 1, 10]), "lease shadowed a static host");
        assert_eq!(local(&z, "pc.lan", 28), Some((NOERROR, vec![])));
        assert_eq!(local(&z, "nope.lan", 1), Some((NXDOMAIN, vec![])));
        assert_eq!(local(&z, "a.pc.lan", 1), Some((NXDOMAIN, vec![])));
        assert!(local(&z, "100.1.168.192.in-addr.arpa", 12).unwrap().1.ends_with(b"\x02pc\x03lan\0"));
        assert_eq!(local(&z, "9.9.9.10.in-addr.arpa", 12), Some((NXDOMAIN, vec![])));
        assert_eq!(local(&z, "example.com", 1), None);
        assert_eq!(local(&z, ".", 2), None);
    }

    #[test]
    fn blocklist_covers_subdomains_only() {
        let z = zone();
        assert!(local(&z, "a.b.ads.example", 1).unwrap().1.ends_with(&[0, 0, 0, 0]));
        assert!(local(&z, "tracker.test", 1).is_some());
        assert_eq!(local(&z, "notads.example", 1), None);
    }

    fn answer(q: &[u8], ttl: u32, ip: [u8; 4]) -> Vec<u8> {
        respond(q, q.len(), NOERROR, Some((A, &ip, ttl)))
    }

    #[test]
    fn cache_ages_and_expires() {
        let b = ask("example.com", 1);
        let q = parse_query(&b).unwrap();
        let r = answer(&b, 100, [1, 2, 3, 4]);
        let mut c = Cache::new(16);
        c.put(&q.key, &r, parse_answer(&r, &q).unwrap(), 1000);
        let mut out = vec![];
        assert!(c.get(&q.key, 1040, &mut out));
        assert_eq!(be32(&out, q.qend + 6), Some(60));
        assert!(!c.get(&q.key, 1100, &mut out));
        let mut none = Cache::new(0);
        none.put(&q.key, &r, parse_answer(&r, &q).unwrap(), 0);
        assert!(!none.get(&q.key, 0, &mut out));
    }

    #[test]
    fn detects_rebinding() {
        let b = ask("evil.example", 1);
        let q = parse_query(&b).unwrap();
        for (ip, bad) in [([192, 168, 1, 1], true), ([127, 0, 0, 1], true), ([100, 64, 0, 1], true), ([8, 8, 8, 8], false)] {
            assert_eq!(parse_answer(&answer(&b, 1, ip), &q).unwrap().private, bad);
        }
        assert!(is_private6(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 0, 0, 1]));
        assert!(!is_private6(&[0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
    }

    #[test]
    fn hostile_input_never_panics() {
        let z = zone();
        let mut edns = ask("www.example.com", 1);
        edns[11] = 1;
        edns.extend([0, 0, 41, 16, 0, 0, 0, 128, 0, 0, 0]);
        assert_eq!(parse_query(&edns).unwrap().max_udp, 4096);
        let q0 = parse_query(&edns).unwrap();
        let resp = answer(&ask("www.example.com", 1), 9, [1, 1, 1, 1]);
        let mut rng = 88172645463325252u64;
        for _ in 0..400_000 {
            let mut m = if rng & 1 == 0 { edns.clone() } else { resp.clone() };
            for _ in 0..3 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let i = rng as usize % m.len();
                m[i] = (rng >> 32) as u8;
            }
            m.truncate(12 + (rng >> 40) as usize % (m.len() - 11));
            if let Ok(q) = parse_query(&m) {
                let _ = z.answer(&m, &q);
            }
            if matches(&m, &q0, [m[0], m[1]]) {
                let _ = parse_answer(&m, &q0);
            }
        }
    }
}
