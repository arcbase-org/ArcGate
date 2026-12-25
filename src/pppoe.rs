//! PPPoE client: discovery (RFC 2516), link control (RFC 1661), PAP
//! (RFC 1334), CHAP-MD5 (RFC 1994) and IPCP with DNS (RFC 1332, 1877).
//!
//! Only the control protocols run here. Once the session exists, the kernel's
//! PPP driver carries the IP packets: they never pass through this process.

use crate::config::{Config, Mac, Pppoe as Settings, PPP_DEV};
use crate::netlink::{ifindex, Rtnl};
use crate::sys;
use crate::wan::{dns_servers, WanState};
use md5::{Digest, Md5};
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

const WHO: &str = "pppoe";
const ETH_P_PPP_DISC: u16 = 0x8863;
const BROADCAST: Mac = [0xff; 6];
/// The session we last opened, so that a restarted netd can close it: an
/// access concentrator may refuse a new session while it believes the old
/// one is alive.
const SESSION_FILE: &str = "/run/arcgate/pppoe";
/// One word for the web interface and console: searching, connecting,
/// auth-failed, up.
pub const STATUS_FILE: &str = "/run/arcgate/uplink";

// Discovery codes and tags.
const PADI: u8 = 0x09;
const PADO: u8 = 0x07;
const PADR: u8 = 0x19;
const PADS: u8 = 0x65;
const PADT: u8 = 0xa7;
const TAG_SERVICE: u16 = 0x0101;
const TAG_AC_NAME: u16 = 0x0102;
const TAG_HOST_UNIQ: u16 = 0x0103;
const TAG_COOKIE: u16 = 0x0104;
const TAG_RELAY: u16 = 0x0110;
const TAG_SERVICE_ERR: u16 = 0x0201;
const TAG_AC_ERR: u16 = 0x0202;
const TAG_GENERIC_ERR: u16 = 0x0203;

// PPP protocols and control codes.
const LCP: u16 = 0xc021;
const PAP: u16 = 0xc023;
const CHAP: u16 = 0xc223;
const IPCP: u16 = 0x8021;
const IPV6CP: u16 = 0x8057;
const CONF_REQ: u8 = 1;
const CONF_ACK: u8 = 2;
const CONF_NAK: u8 = 3;
const CONF_REJ: u8 = 4;
const TERM_REQ: u8 = 5;
const TERM_ACK: u8 = 6;
const CODE_REJ: u8 = 7;
const PROTO_REJ: u8 = 8;
const ECHO_REQ: u8 = 9;
const ECHO_REP: u8 = 10;
const DISCARD: u8 = 11;

const RESEND: Duration = Duration::from_secs(3);
const MAX_CONFIGURE: u32 = 10;
const ECHO_EVERY: Duration = Duration::from_secs(10);
const ECHO_LOST: u32 = 6;

// ---------------------------------------------------------------- packets

/// A discovery packet: code, session and tags.
#[derive(Clone, Debug, Default, PartialEq)]
struct Disc {
    code: u8,
    sid: u16,
    tags: Vec<(u16, Vec<u8>)>,
}

impl Disc {
    fn new(code: u8, sid: u16) -> Self {
        Disc { code, sid, tags: vec![] }
    }

    fn tag(mut self, ty: u16, v: impl Into<Vec<u8>>) -> Self {
        self.tags.push((ty, v.into()));
        self
    }

    fn get(&self, ty: u16) -> Option<&[u8]> {
        self.tags.iter().find(|(t, _)| *t == ty).map(|(_, v)| v.as_slice())
    }

    fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        for (t, v) in &self.tags {
            body.extend(t.to_be_bytes());
            body.extend((v.len() as u16).to_be_bytes());
            body.extend(v);
        }
        let mut b = vec![0x11, self.code];
        b.extend(self.sid.to_be_bytes());
        b.extend((body.len() as u16).to_be_bytes());
        b.extend(body);
        b
    }

    fn parse(b: &[u8]) -> Option<Disc> {
        if b.len() < 6 || b[0] != 0x11 {
            return None;
        }
        let len = u16::from_be_bytes([b[4], b[5]]) as usize;
        let mut p = b.get(6..6 + len)?;
        let mut d = Disc::new(b[1], u16::from_be_bytes([b[2], b[3]]));
        while p.len() >= 4 {
            let (t, l) = (u16::from_be_bytes([p[0], p[1]]), u16::from_be_bytes([p[2], p[3]]) as usize);
            if t == 0 {
                break;
            }
            d.tags.push((t, p.get(4..4 + l)?.to_vec()));
            p = &p[4 + l..];
        }
        Some(d)
    }
}

/// A PPP frame as the kernel channel carries it: protocol, then the packet.
fn ctl(proto: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut b = proto.to_be_bytes().to_vec();
    b.extend([code, id]);
    b.extend(((data.len() + 4) as u16).to_be_bytes());
    b.extend(data);
    b
}

/// (protocol, code, id, data) of a control packet.
fn parse_ctl(f: &[u8]) -> Option<(u16, u8, u8, &[u8])> {
    if f.len() < 6 {
        return None;
    }
    let len = u16::from_be_bytes([f[4], f[5]]) as usize;
    let data = f.get(6..len.checked_add(2)?).filter(|_| len >= 4)?;
    Some((u16::from_be_bytes([f[0], f[1]]), f[2], f[3], data))
}

/// Configuration options: (type, value).
fn options(mut d: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut v = Vec::new();
    while !d.is_empty() {
        let l = *d.get(1)? as usize;
        if l < 2 {
            return None;
        }
        v.push((d[0], d.get(2..l)?));
        d = &d[l..];
    }
    Some(v)
}

fn opt(out: &mut Vec<u8>, ty: u8, v: &[u8]) {
    out.extend([ty, v.len() as u8 + 2]);
    out.extend(v);
}

pub fn chap_md5(id: u8, secret: &[u8], challenge: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update([id]);
    h.update(secret);
    h.update(challenge);
    h.finalize().into()
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Auth {
    None,
    Pap,
    Chap,
}

/// Our answer to a peer's Configure-Request.
#[derive(Debug, PartialEq)]
enum Answer {
    Ack,
    Nak(Vec<u8>),
    Rej(Vec<u8>),
}

impl Answer {
    fn code(&self) -> u8 {
        match self {
            Answer::Ack => CONF_ACK,
            Answer::Nak(_) => CONF_NAK,
            Answer::Rej(_) => CONF_REJ,
        }
    }
}

/// What the peer asks for on the link: its MRU and how we must authenticate.
/// `naks` counts authentication protocols we already declined.
fn lcp_request(data: &[u8], naks: &mut u8) -> (Answer, Option<u16>, Auth) {
    let Some(opts) = options(data) else { return (Answer::Rej(data.to_vec()), None, Auth::None) };
    let (mut rej, mut nak, mut mru, mut auth) = (vec![], vec![], None, Auth::None);
    for (t, v) in opts {
        match (t, v.len()) {
            (1, 2) => mru = Some(u16::from_be_bytes([v[0], v[1]])),
            (2, 4) | (5, 4) => {}
            (3, _) if v.starts_with(&PAP.to_be_bytes()) => auth = Auth::Pap,
            (3, 3) if v.starts_with(&CHAP.to_be_bytes()) && v[2] == 5 => auth = Auth::Chap,
            (3, _) => {
                // MS-CHAP, EAP...: suggest what we speak.
                let ours: &[u8] = if *naks == 0 { &[0xc2, 0x23, 5] } else { &[0xc0, 0x23] };
                *naks = naks.saturating_add(1);
                opt(&mut nak, 3, ours);
            }
            _ => opt(&mut rej, t, v),
        }
    }
    let a = if !rej.is_empty() {
        Answer::Rej(rej)
    } else if !nak.is_empty() {
        Answer::Nak(nak)
    } else {
        Answer::Ack
    };
    (a, mru, auth)
}

fn interface_id() -> [u8; 8] {
    let mut id = sys::random::<8>();
    id[0] &= !2; // not globally unique
    id[7] |= 1; // never zero
    id
}

/// The peer's IPV6CP request: its interface identifier must differ from ours.
fn ipv6cp_request(data: &[u8], ours: &[u8; 8]) -> Answer {
    let Some(opts) = options(data) else { return Answer::Rej(data.to_vec()) };
    let (mut rej, mut nak) = (vec![], vec![]);
    for (t, v) in opts {
        match (t, v.len()) {
            (1, 8) if v == [0; 8] || v == ours => {
                let mut other = *ours;
                other[7] ^= 0xfe;
                opt(&mut nak, 1, &other);
            }
            (1, 8) => {}
            _ => opt(&mut rej, t, v),
        }
    }
    match (rej.is_empty(), nak.is_empty()) {
        (false, _) => Answer::Rej(rej),
        (_, false) => Answer::Nak(nak),
        _ => Answer::Ack,
    }
}

/// The peer's IPCP request: we only take its address.
fn ipcp_request(data: &[u8]) -> (Answer, Option<Ipv4Addr>) {
    let Some(opts) = options(data) else { return (Answer::Rej(data.to_vec()), None) };
    let (mut rej, mut peer) = (vec![], None);
    for (t, v) in opts {
        match (t, v.len()) {
            (3, 4) => peer = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3])),
            _ => opt(&mut rej, t, v),
        }
    }
    (if rej.is_empty() { Answer::Ack } else { Answer::Rej(rej) }, peer)
}

// ---------------------------------------------------------------- kernel

const AF_PPPOX: i32 = 24;
const PX_PROTO_OE: u32 = 0;
const PPPIOCGCHAN: libc::c_ulong = 0x8004_7437;
const PPPIOCATTCHAN: libc::c_ulong = 0x4004_7438;
const PPPIOCCONNECT: libc::c_ulong = 0x4004_743a;
const PPPIOCNEWUNIT: libc::c_ulong = 0xc004_743e;
const PPPIOCSMRU: libc::c_ulong = 0x4004_7452;

/// A session handed to the kernel: the PPPoE socket, the PPP channel it
/// feeds, and the `ppp0` unit on top.
struct Kernel {
    _pppox: OwnedFd,
    chan: OwnedFd,
    unit: OwnedFd,
}

fn open_ppp() -> io::Result<OwnedFd> {
    let fd = sys::cvt(unsafe { libc::open(c"/dev/ppp".as_ptr(), libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC) })?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn ioctl_int(fd: RawFd, req: libc::c_ulong, v: &mut i32) -> io::Result<()> {
    sys::cvt(unsafe { libc::ioctl(fd, req, v as *mut i32) }).map(drop)
}

impl Kernel {
    fn open(dev: &str, sid: u16, peer: Mac, mru: u16) -> io::Result<Kernel> {
        let pppox = sys::socket(AF_PPPOX, libc::SOCK_STREAM, PX_PROTO_OE as i32)?;
        // struct sockaddr_pppox (packed): family, protocol, sid, remote MAC, device.
        let mut a = Vec::with_capacity(30);
        a.extend((AF_PPPOX as u16).to_ne_bytes());
        a.extend(PX_PROTO_OE.to_ne_bytes());
        a.extend(sid.to_be_bytes());
        a.extend(peer);
        let mut name = [0u8; 16];
        name[..dev.len()].copy_from_slice(dev.as_bytes());
        a.extend(name);
        sys::cvt(unsafe { libc::connect(pppox.as_raw_fd(), a.as_ptr().cast(), a.len() as u32) })?;
        let mut chan_idx = 0;
        ioctl_int(pppox.as_raw_fd(), PPPIOCGCHAN, &mut chan_idx)?;
        let chan = open_ppp()?;
        ioctl_int(chan.as_raw_fd(), PPPIOCATTCHAN, &mut chan_idx)?;
        let unit = open_ppp()?;
        // Unit 0 is ppp0, the name the firewall expects.
        let mut n = 0;
        ioctl_int(unit.as_raw_fd(), PPPIOCNEWUNIT, &mut n)?;
        ioctl_int(chan.as_raw_fd(), PPPIOCCONNECT, &mut n)?;
        let mut mru = mru as i32;
        ioctl_int(unit.as_raw_fd(), PPPIOCSMRU, &mut mru)?;
        Ok(Kernel { _pppox: pppox, chan, unit })
    }

    fn send(&self, frame: &[u8]) {
        // Losses are covered by retransmission, like on the wire.
        unsafe { libc::write(self.chan.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
    }
}

fn read_frame(fd: RawFd, buf: &mut [u8]) -> Option<usize> {
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    (n > 0).then_some(n as usize)
}

// ---------------------------------------------------------------- client

#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase {
    /// Broadcasting PADI.
    Discovery,
    /// Sent PADR to the chosen concentrator.
    Request,
    /// Negotiating the link (LCP).
    Link,
    Auth,
    /// Negotiating addresses (IPCP).
    Network,
    Up,
    /// Before trying again, after a failure.
    Wait,
}

/// Progress of one Configure-Request exchange (LCP or IPCP).
#[derive(Default)]
struct Neg {
    id: u8,
    ack_rcvd: bool,
    ack_sent: bool,
    tries: u32,
}

pub struct Client {
    s: Settings,
    dev: String,
    index: u32,
    disc: OwnedFd,
    phase: Phase,
    next: Instant,
    tries: u32,
    uniq: [u8; 8],
    // The access concentrator and session.
    ac: Mac,
    cookie: Option<Vec<u8>>,
    relay: Option<Vec<u8>>,
    sid: u16,
    k: Option<Kernel>,
    id: u8,
    // Link.
    lcp: Neg,
    magic: u32,
    want_mru: Option<u16>,
    send_magic: bool,
    peer_mru: u16,
    auth: Auth,
    auth_naks: u8,
    auth_tries: u32,
    echo_lost: u32,
    // Network.
    ipcp: Neg,
    ip: Ipv4Addr,
    dns: [Option<Ipv4Addr>; 2],
    peer_ip: Ipv4Addr,
    // IPv6, negotiated beside IPv4: only interface identifiers.
    ip6cp: Neg,
    ifid: [u8; 8],
    want_v6: bool,
    /// Whether to speak it: configured, and not refused by the server.
    v6: bool,
    v6_up: bool,
}

fn status(s: &str) {
    let _ = sys::write_atomic(STATUS_FILE, format!("pppoe {s}\n").as_bytes(), 0o644, false);
}

/// Tell the concentrator that the session a previous netd opened is over,
/// whatever the WAN does now.
pub fn close_stale_session() {
    let Some(old) = sys::read_trim(SESSION_FILE) else { return };
    let _ = fs::remove_file(SESSION_FILE);
    let mut w = old.split(' ');
    let (Some(mac), Some(sid), Some(dev)) = (w.next().and_then(crate::config::parse_mac), w.next().and_then(|s| s.parse().ok()), w.next())
    else {
        return;
    };
    let Ok(index) = ifindex(dev) else { return };
    if let Ok(s) = sys::ether_socket(index, ETH_P_PPP_DISC) {
        sys::log(WHO, sys::INFO, &format!("closing the previous session {sid}"));
        let _ = sys::ether_send(s.as_raw_fd(), index, ETH_P_PPP_DISC, mac, &Disc::new(PADT, sid).encode());
    }
}

impl Client {
    pub fn new(dev: &str, s: Settings, ipv6: bool) -> io::Result<Self> {
        let index = ifindex(dev)?;
        let disc = sys::ether_socket(index, ETH_P_PPP_DISC)?;
        let c = Client {
            s,
            dev: dev.into(),
            index,
            disc,
            phase: Phase::Discovery,
            next: Instant::now(),
            tries: 0,
            uniq: sys::random(),
            ac: BROADCAST,
            cookie: None,
            relay: None,
            sid: 0,
            k: None,
            id: 0,
            lcp: Neg::default(),
            magic: 0,
            want_mru: None,
            send_magic: true,
            peer_mru: 1492,
            auth: Auth::None,
            auth_naks: 0,
            auth_tries: 0,
            echo_lost: 0,
            ipcp: Neg::default(),
            ip: Ipv4Addr::UNSPECIFIED,
            dns: [None; 2],
            peer_ip: Ipv4Addr::UNSPECIFIED,
            ip6cp: Neg::default(),
            ifid: interface_id(),
            want_v6: ipv6,
            v6: false,
            v6_up: false,
        };
        status("searching");
        Ok(c)
    }

    pub fn fds(&self) -> Vec<RawFd> {
        let mut v = vec![self.disc.as_raw_fd()];
        if let Some(k) = &self.k {
            v.extend([k.chan.as_raw_fd(), k.unit.as_raw_fd()]);
        }
        v
    }

    pub fn timeout_ms(&self) -> i32 {
        self.next.saturating_duration_since(Instant::now()).as_millis().min(3_600_000) as i32
    }

    /// The cable came back: start over unless the session survived.
    pub fn link_up(&mut self) {
        if matches!(self.phase, Phase::Discovery | Phase::Wait) {
            self.tries = 0;
            self.next = Instant::now();
        }
    }

    fn send_disc(&self, to: Mac, d: &Disc) {
        let _ = sys::ether_send(self.disc.as_raw_fd(), self.index, ETH_P_PPP_DISC, to, &d.encode());
    }

    fn send(&self, proto: u16, code: u8, id: u8, data: &[u8]) {
        if let Some(k) = &self.k {
            k.send(&ctl(proto, code, id, data));
        }
    }

    fn next_id(&mut self) -> u8 {
        self.id = self.id.wrapping_add(1);
        self.id
    }

    fn after(&mut self, d: Duration) {
        self.next = Instant::now() + d;
    }

    /// Drop the session and try again after `delay`.
    fn restart(&mut self, why: &str, delay: Duration) {
        if self.phase == Phase::Up {
            sys::log(WHO, sys::WARN, &format!("session {} down: {why}", self.sid));
        } else if !why.is_empty() {
            sys::log(WHO, sys::WARN, why);
        }
        if self.k.is_some() {
            self.send(LCP, TERM_REQ, self.id.wrapping_add(1), b"");
        }
        if self.sid != 0 {
            self.send_disc(self.ac, &Disc::new(PADT, self.sid));
        }
        self.v6_up = false;
        self.k = None; // closing the unit removes ppp0, its address and route
        let _ = fs::remove_file(SESSION_FILE);
        if WanState::read().ip.is_some() {
            let _ = WanState::default().publish();
        }
        self.sid = 0;
        self.ac = BROADCAST;
        self.phase = Phase::Wait;
        self.tries = 0;
        self.after(delay);
        if why != "authentication failed" {
            status("searching");
        }
    }

    // ---- timers

    pub fn tick(&mut self) -> io::Result<()> {
        if Instant::now() < self.next {
            return Ok(());
        }
        match self.phase {
            Phase::Wait => {
                self.phase = Phase::Discovery;
                self.next = Instant::now();
                return self.tick();
            }
            Phase::Discovery => {
                self.uniq = sys::random();
                let d = Disc::new(PADI, 0).tag(TAG_SERVICE, self.s.service.clone().unwrap_or_default()).tag(TAG_HOST_UNIQ, self.uniq);
                self.send_disc(BROADCAST, &d);
                if self.tries == 3 {
                    sys::log(WHO, sys::WARN, &format!("no PPPoE server answers on {}", self.dev));
                }
                self.after(Duration::from_secs((2u64 << self.tries.min(4)).min(30)));
                self.tries += 1;
            }
            Phase::Request if self.tries >= 4 => self.restart("", Duration::from_secs(1)),
            Phase::Request => {
                self.send_padr();
                self.tries += 1;
                self.after(RESEND);
            }
            Phase::Link if self.lcp.tries >= MAX_CONFIGURE => self.restart("link negotiation timed out", Duration::from_secs(5)),
            Phase::Link => {
                self.lcp_request();
                self.after(RESEND);
            }
            Phase::Auth if self.auth_tries >= MAX_CONFIGURE => self.restart("authentication timed out", Duration::from_secs(10)),
            Phase::Auth => {
                self.auth_tries += 1;
                if self.auth == Auth::Pap {
                    self.pap_request();
                }
                self.after(RESEND);
            }
            Phase::Network if self.ipcp.tries >= MAX_CONFIGURE => self.restart("address negotiation timed out", Duration::from_secs(5)),
            Phase::Network => {
                self.ipcp_request();
                self.after(RESEND);
            }
            Phase::Up if self.echo_lost >= ECHO_LOST => self.restart("the server stopped answering", Duration::from_secs(2)),
            Phase::Up => {
                self.echo_lost += 1;
                if !self.ip6cp.ack_rcvd {
                    self.ipv6cp_request();
                }
                let id = self.next_id();
                self.send(LCP, ECHO_REQ, id, &self.magic.to_be_bytes());
                self.after(ECHO_EVERY);
            }
        }
        Ok(())
    }

    fn send_padr(&self) {
        let mut d = Disc::new(PADR, 0).tag(TAG_SERVICE, self.s.service.clone().unwrap_or_default()).tag(TAG_HOST_UNIQ, self.uniq);
        if let Some(c) = &self.cookie {
            d = d.tag(TAG_COOKIE, c.clone());
        }
        if let Some(r) = &self.relay {
            d = d.tag(TAG_RELAY, r.clone());
        }
        self.send_disc(self.ac, &d);
    }

    fn lcp_request(&mut self) {
        let mut o = vec![];
        if let Some(m) = self.want_mru {
            opt(&mut o, 1, &m.to_be_bytes());
        }
        if self.send_magic {
            opt(&mut o, 5, &self.magic.to_be_bytes());
        }
        self.lcp.id = self.next_id();
        self.lcp.tries += 1;
        self.send(LCP, CONF_REQ, self.lcp.id, &o);
    }

    fn pap_request(&mut self) {
        let mut d = vec![self.s.username.len() as u8];
        d.extend(self.s.username.as_bytes());
        d.push(self.s.password.len() as u8);
        d.extend(self.s.password.as_bytes());
        let id = self.next_id();
        self.send(PAP, 1, id, &d);
    }

    fn ipcp_request(&mut self) {
        let mut o = vec![];
        opt(&mut o, 3, &self.ip.octets());
        for (i, ty) in [129u8, 131].into_iter().enumerate() {
            if let Some(d) = self.dns[i] {
                opt(&mut o, ty, &d.octets());
            }
        }
        self.ipcp.id = self.next_id();
        self.ipcp.tries += 1;
        self.send(IPCP, CONF_REQ, self.ipcp.id, &o);
    }

    // ---- input

    pub fn receive(&mut self, ready: &[bool], c: &Config, rt: &Rtnl) -> io::Result<()> {
        let mut buf = [0u8; 2048];
        if ready.first() == Some(&true) {
            for _ in 0..32 {
                let Ok((n, from)) = sys::packet_recv(self.disc.as_raw_fd(), &mut buf) else { break };
                if let Some(d) = Disc::parse(&buf[..n]) {
                    self.discovery(&d, from);
                }
            }
        }
        // Link and authentication arrive on the channel, IPCP on the unit.
        for i in 1..=2 {
            if ready.get(i) != Some(&true) {
                continue;
            }
            for _ in 0..32 {
                let Some(fd) = self.k.as_ref().map(|k| if i == 1 { k.chan.as_raw_fd() } else { k.unit.as_raw_fd() }) else { break };
                let Some(n) = read_frame(fd, &mut buf) else { break };
                if let Some((proto, code, id, data)) = parse_ctl(&buf[..n]) {
                    let data = data.to_vec();
                    self.control(proto, code, id, &data, &buf[2..n], c, rt)?;
                }
            }
        }
        Ok(())
    }

    fn discovery(&mut self, d: &Disc, from: Mac) {
        let ours = d.get(TAG_HOST_UNIQ) == Some(&self.uniq[..]);
        for t in [TAG_SERVICE_ERR, TAG_AC_ERR, TAG_GENERIC_ERR] {
            if let (true, Some(e)) = (ours, d.get(t)) {
                sys::log(WHO, sys::WARN, &format!("server error: {}", String::from_utf8_lossy(e)));
            }
        }
        match (self.phase, d.code) {
            (Phase::Discovery, PADO) if ours => {
                let name = String::from_utf8_lossy(d.get(TAG_AC_NAME).unwrap_or_default()).into_owned();
                if self.s.ac.as_ref().is_some_and(|a| *a != name) || d.get(TAG_SERVICE_ERR).is_some() {
                    return;
                }
                if let Some(svc) = &self.s.service {
                    if !d.tags.iter().any(|(t, v)| *t == TAG_SERVICE && v == svc.as_bytes()) {
                        return;
                    }
                }
                self.ac = from;
                self.cookie = d.get(TAG_COOKIE).map(<[u8]>::to_vec);
                self.relay = d.get(TAG_RELAY).map(<[u8]>::to_vec);
                sys::log(WHO, sys::INFO, &format!("server '{name}' answers"));
                self.phase = Phase::Request;
                self.tries = 0;
                self.next = Instant::now();
                status("connecting");
            }
            (Phase::Request, PADS) if ours && from == self.ac => {
                if d.sid == 0 {
                    return self.restart("the server refused the session", Duration::from_secs(10));
                }
                self.sid = d.sid;
                self.v6 = self.want_v6;
                match Kernel::open(&self.dev, d.sid, from, 1500) {
                    Ok(k) => self.k = Some(k),
                    Err(e) => return self.restart(&format!("kernel PPPoE: {e}"), Duration::from_secs(10)),
                }
                let _ = fs::write(SESSION_FILE, format!("{} {} {}", crate::config::fmt_mac(&from), d.sid, self.dev));
                self.magic = u32::from_ne_bytes(sys::random()) | 1;
                (self.want_mru, self.send_magic, self.auth, self.auth_naks, self.auth_tries) = (Some(self.s.mtu), true, Auth::None, 0, 0);
                self.peer_mru = 1492;
                self.lcp = Neg::default();
                self.ipcp = Neg::default();
                self.ip6cp = Neg::default();
                self.v6_up = false;
                (self.ip, self.dns, self.peer_ip) = (Ipv4Addr::UNSPECIFIED, [Some(Ipv4Addr::UNSPECIFIED); 2], Ipv4Addr::UNSPECIFIED);
                self.phase = Phase::Link;
                self.lcp_request();
                self.after(RESEND);
            }
            (_, PADT) if d.sid == self.sid && self.sid != 0 && from == self.ac => {
                self.sid = 0; // already gone on their side
                self.restart("the server closed the session", Duration::from_secs(2));
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn control(&mut self, proto: u16, code: u8, id: u8, data: &[u8], raw: &[u8], c: &Config, rt: &Rtnl) -> io::Result<()> {
        if self.k.is_none() {
            return Ok(());
        }
        match proto {
            LCP => self.lcp(code, id, data),
            // Late duplicates are harmless; only the first verdict counts.
            PAP if self.phase == Phase::Auth && self.auth == Auth::Pap => match code {
                2 => self.authenticated(),
                3 => self.auth_failed(),
                _ => {}
            },
            // The server may challenge again at any time while the session is up.
            CHAP if self.phase as u8 >= Phase::Auth as u8 && self.auth == Auth::Chap => match code {
                1 => {
                    let Some(&n) = data.first() else { return Ok(()) };
                    let Some(challenge) = data.get(1..1 + n as usize) else { return Ok(()) };
                    let mut r = vec![16];
                    r.extend(chap_md5(id, self.s.password.as_bytes(), challenge));
                    r.extend(self.s.username.as_bytes());
                    self.auth_tries += 1;
                    self.send(CHAP, 2, id, &r);
                }
                3 if self.phase == Phase::Auth => self.authenticated(),
                4 => self.auth_failed(),
                _ => {}
            },
            IPCP if matches!(self.phase, Phase::Auth | Phase::Network | Phase::Up) => self.ipcp(code, id, data, c, rt)?,
            IPV6CP if self.v6 && matches!(self.phase, Phase::Auth | Phase::Network | Phase::Up) => self.ipv6cp(code, id, data, rt)?,
            PAP | CHAP | IPCP => {}
            // IPv6CP, CCP and the like: tell the peer we do not speak them.
            _ if self.phase as u8 >= Phase::Auth as u8 => {
                let mut d = proto.to_be_bytes().to_vec();
                d.extend(&raw[..raw.len().min(1400)]);
                let id = self.next_id();
                self.send(LCP, PROTO_REJ, id, &d);
            }
            _ => {}
        }
        Ok(())
    }

    fn lcp(&mut self, code: u8, id: u8, data: &[u8]) {
        match code {
            CONF_REQ => {
                let (a, mru, auth) = lcp_request(data, &mut self.auth_naks);
                if self.phase == Phase::Auth && a == Answer::Ack && auth == self.auth {
                    // Our acknowledgement got lost and the peer repeats itself.
                    return self.send(LCP, CONF_ACK, id, data);
                }
                if self.phase as u8 > Phase::Link as u8 {
                    // The peer renegotiates: everything above the link starts over.
                    return self.restart("the server renegotiated the link", Duration::from_secs(2));
                }
                let reply = match &a {
                    Answer::Ack => data.to_vec(),
                    Answer::Nak(d) | Answer::Rej(d) => d.clone(),
                };
                self.send(LCP, a.code(), id, &reply);
                if a == Answer::Ack {
                    self.peer_mru = mru.unwrap_or(1500);
                    self.auth = auth;
                    self.lcp.ack_sent = true;
                    self.link_opened();
                }
            }
            CONF_ACK if id == self.lcp.id && self.phase == Phase::Link => {
                self.lcp.ack_rcvd = true;
                self.link_opened();
            }
            CONF_NAK | CONF_REJ if id == self.lcp.id && self.phase == Phase::Link => {
                for (t, v) in options(data).unwrap_or_default() {
                    match (t, code) {
                        (1, CONF_NAK) if v.len() == 2 => {
                            self.want_mru = Some(u16::from_be_bytes([v[0], v[1]]).clamp(576, self.s.mtu));
                        }
                        (1, _) => self.want_mru = None,
                        (5, CONF_NAK) => self.magic = u32::from_ne_bytes(sys::random()) | 1,
                        (5, _) => self.send_magic = false,
                        _ => {}
                    }
                }
                self.lcp_request();
                self.after(RESEND);
            }
            TERM_REQ => {
                self.send(LCP, TERM_ACK, id, b"");
                self.restart("the server ended the link", Duration::from_secs(3));
            }
            ECHO_REQ if self.phase as u8 >= Phase::Auth as u8 => {
                let mut d = self.magic.to_be_bytes().to_vec();
                d.extend(data.get(4..).unwrap_or_default());
                self.send(LCP, ECHO_REP, id, &d);
            }
            ECHO_REP => self.echo_lost = 0,
            PROTO_REJ if data.starts_with(&IPCP.to_be_bytes()) => {
                self.restart("the server does not offer IPv4", Duration::from_secs(30));
            }
            PROTO_REJ if data.starts_with(&IPV6CP.to_be_bytes()) => {
                sys::log(WHO, sys::INFO, "the server does not offer IPv6");
                self.v6 = false;
            }
            CONF_ACK | CONF_NAK | CONF_REJ | TERM_ACK | CODE_REJ | PROTO_REJ | ECHO_REQ | DISCARD => {}
            _ => {
                let mut d = vec![code, id];
                d.extend(((data.len() + 4) as u16).to_be_bytes());
                d.extend(data);
                let rid = self.next_id();
                self.send(LCP, CODE_REJ, rid, &d);
            }
        }
    }

    fn link_opened(&mut self) {
        if self.phase != Phase::Link || !(self.lcp.ack_rcvd && self.lcp.ack_sent) {
            return;
        }
        match self.auth {
            Auth::None => self.authenticated(),
            a => {
                self.phase = Phase::Auth;
                self.auth_tries = 0;
                if a == Auth::Pap {
                    self.auth_tries = 1;
                    self.pap_request();
                }
                self.after(RESEND);
            }
        }
    }

    fn authenticated(&mut self) {
        self.phase = Phase::Network;
        self.ipv6cp_request();
        self.ipcp_request();
        self.after(RESEND);
    }

    fn ipv6cp_request(&mut self) {
        if !self.v6 || self.v6_up || self.ip6cp.tries >= MAX_CONFIGURE {
            return;
        }
        let mut o = vec![];
        opt(&mut o, 1, &self.ifid);
        self.ip6cp.id = self.next_id();
        self.ip6cp.tries += 1;
        self.send(IPV6CP, CONF_REQ, self.ip6cp.id, &o);
    }

    fn ipv6cp(&mut self, code: u8, id: u8, data: &[u8], rt: &Rtnl) -> io::Result<()> {
        match code {
            CONF_REQ => {
                let a = ipv6cp_request(data, &self.ifid);
                let reply = match &a {
                    Answer::Ack => data.to_vec(),
                    Answer::Nak(d) | Answer::Rej(d) => d.clone(),
                };
                self.send(IPV6CP, a.code(), id, &reply);
                self.ip6cp.ack_sent |= a == Answer::Ack;
            }
            CONF_ACK if id == self.ip6cp.id => self.ip6cp.ack_rcvd = true,
            CONF_NAK if id == self.ip6cp.id && !self.v6_up => {
                let id = options(data).unwrap_or_default().into_iter().find(|(t, v)| *t == 1 && v.len() == 8 && *v != [0; 8]);
                self.ifid = id.map_or_else(interface_id, |(_, v)| v.try_into().unwrap());
                self.ipv6cp_request();
            }
            CONF_REJ if id == self.ip6cp.id => self.v6 = false,
            TERM_REQ => {
                self.send(IPV6CP, TERM_ACK, id, b"");
                (self.v6, self.v6_up) = (false, false);
            }
            _ => {}
        }
        self.check_v6(rt)
    }

    /// Both ends agree and ppp0 is up: give it its link-local address.
    fn check_v6(&mut self, rt: &Rtnl) -> io::Result<()> {
        if self.v6 && !self.v6_up && self.phase == Phase::Up && self.ip6cp.ack_rcvd && self.ip6cp.ack_sent {
            crate::ip6::enable(PPP_DEV);
            let mut a = [0u8; 16];
            a[..2].copy_from_slice(&[0xfe, 0x80]);
            a[8..].copy_from_slice(&self.ifid);
            rt.add_addr6(PPP_DEV, a.into(), 64, None)?;
            self.v6_up = true;
        }
        Ok(())
    }

    /// Whether the session carries IPv6, for the DHCPv6 client on top of it.
    pub fn ipv6_up(&self) -> bool {
        self.v6_up
    }

    fn auth_failed(&mut self) {
        status("auth-failed");
        // Concentrators often throttle failed logins: do not hammer them.
        self.restart("authentication failed", Duration::from_secs(60));
    }

    fn ipcp(&mut self, code: u8, id: u8, data: &[u8], c: &Config, rt: &Rtnl) -> io::Result<()> {
        match code {
            CONF_REQ => {
                let (a, peer) = ipcp_request(data);
                let reply = match &a {
                    Answer::Ack => data.to_vec(),
                    Answer::Nak(d) | Answer::Rej(d) => d.clone(),
                };
                self.send(IPCP, a.code(), id, &reply);
                if a == Answer::Ack {
                    self.peer_ip = peer.unwrap_or(Ipv4Addr::UNSPECIFIED);
                    self.ipcp.ack_sent = true;
                }
            }
            CONF_ACK if id == self.ipcp.id => self.ipcp.ack_rcvd = true,
            CONF_NAK | CONF_REJ if id == self.ipcp.id => {
                for (t, v) in options(data).unwrap_or_default() {
                    let ip = (v.len() == 4).then(|| Ipv4Addr::new(v[0], v[1], v[2], v[3]));
                    match (t, code) {
                        (3, CONF_NAK) => self.ip = ip.unwrap_or(self.ip),
                        (129, CONF_NAK) => self.dns[0] = ip,
                        (131, CONF_NAK) => self.dns[1] = ip,
                        (129, _) => self.dns[0] = None,
                        (131, _) => self.dns[1] = None,
                        _ => {}
                    }
                }
                if self.phase == Phase::Network {
                    self.ipcp_request();
                    self.after(RESEND);
                }
            }
            TERM_REQ => {
                self.send(IPCP, TERM_ACK, id, b"");
                self.restart("the server withdrew the address", Duration::from_secs(3));
            }
            _ => {}
        }
        if self.phase == Phase::Network && self.ipcp.ack_rcvd && self.ipcp.ack_sent {
            if self.ip.is_unspecified() {
                self.restart("the server gave no address", Duration::from_secs(10));
            } else if let Some(net) = c.local_net(self.ip) {
                self.restart(&format!("the provider assigns {}, inside the {net}: change its subnet", self.ip), Duration::from_secs(60));
            } else {
                self.up(c, rt)?;
            }
        }
        Ok(())
    }

    fn up(&mut self, c: &Config, rt: &Rtnl) -> io::Result<()> {
        let mtu = self.s.mtu.min(self.peer_mru).max(576) as u32;
        rt.set_mtu(PPP_DEV, mtu)?;
        rt.set_up(PPP_DEV)?;
        rt.add_peer_addr(PPP_DEV, self.ip, self.peer_ip)?;
        rt.default_route_dev(PPP_DEV)?;
        if c.upload_kbit > 0 {
            if let Err(e) = rt.cake(PPP_DEV, c.upload_kbit) {
                sys::log(WHO, sys::WARN, &format!("cake: {e}"));
            }
        }
        let peer_dns = self.dns.iter().flatten().copied().filter(|d| !d.is_unspecified()).collect();
        let gateway = (!self.peer_ip.is_unspecified()).then_some(self.peer_ip);
        WanState { ip: Some(self.ip), prefix: 32, gateway, dns: dns_servers(c, peer_dns) }.publish()?;
        sys::log(WHO, sys::INFO, &format!("session {} up: {} peer {} mtu {mtu}", self.sid, self.ip, self.peer_ip));
        status("up");
        self.phase = Phase::Up;
        self.check_v6(rt)?;
        self.echo_lost = 0;
        self.after(ECHO_EVERY);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovery_packets_round_trip() {
        let d = Disc::new(PADR, 0).tag(TAG_SERVICE, "").tag(TAG_HOST_UNIQ, [1, 2, 3]).tag(TAG_COOKIE, b"c".to_vec());
        let b = d.encode();
        assert_eq!(&b[..6], &[0x11, PADR, 0, 0, 0, 4 + 7 + 5]);
        assert_eq!(Disc::parse(&b), Some(d));
        // Hostile input: short, truncated tags, wrong version.
        for bad in [&b[..5], &b[..b.len() - 1], &[0x21, 7, 0, 0, 0, 0][..]] {
            assert_eq!(Disc::parse(bad), None);
        }
        for i in 0..b.len() {
            let _ = Disc::parse(&b[..i]);
        }
        // End-of-list stops parsing; trailing ethernet padding is ignored.
        let mut p = Disc::new(PADO, 0).tag(0, []).tag(TAG_AC_NAME, "x").encode();
        p.extend([0; 20]);
        assert!(Disc::parse(&p).unwrap().tags.is_empty());
    }

    #[test]
    fn control_packets() {
        let f = ctl(LCP, CONF_REQ, 7, &[1, 4, 5, 0xd4]);
        assert_eq!(f, [0xc0, 0x21, 1, 7, 0, 8, 1, 4, 5, 0xd4]);
        assert_eq!(parse_ctl(&f), Some((LCP, CONF_REQ, 7, &[1u8, 4, 5, 0xd4][..])));
        let mut padded = f.clone();
        padded.extend([0; 10]);
        assert_eq!(parse_ctl(&padded).unwrap().3.len(), 4);
        assert_eq!(parse_ctl(&f[..9]), None);
        assert_eq!(parse_ctl(&[0xc0, 0x21, 1, 1, 0, 2]), None);
        assert_eq!(options(&[1, 4, 5, 0xd4, 5, 6, 1, 2, 3, 4]), Some(vec![(1, &[5, 0xd4][..]), (5, &[1, 2, 3, 4][..])]));
        assert_eq!(options(&[1, 1]), None);
        assert_eq!(options(&[1, 9, 0]), None);
    }

    #[test]
    fn negotiates_the_link() {
        let mut naks = 0;
        // MRU, magic and CHAP-MD5: all fine.
        let (a, mru, auth) = lcp_request(&[1, 4, 5, 0xd4, 3, 5, 0xc2, 0x23, 5, 5, 6, 1, 2, 3, 4], &mut naks);
        assert_eq!((a, mru, auth), (Answer::Ack, Some(1492), Auth::Chap));
        // MS-CHAPv2 gets CHAP-MD5 suggested, then PAP.
        let (a, ..) = lcp_request(&[3, 5, 0xc2, 0x23, 0x81], &mut naks);
        assert_eq!(a, Answer::Nak(vec![3, 5, 0xc2, 0x23, 5]));
        let (a, ..) = lcp_request(&[3, 5, 0xc2, 0x23, 0x81], &mut naks);
        assert_eq!(a, Answer::Nak(vec![3, 4, 0xc0, 0x23]));
        // Header compression makes no sense on Ethernet: rejected.
        let (a, ..) = lcp_request(&[7, 2, 8, 2, 3, 4, 0xc0, 0x23], &mut naks);
        assert_eq!(a, Answer::Rej(vec![7, 2, 8, 2]));
        assert_eq!(lcp_request(&[3, 4, 0xc0, 0x23], &mut naks).2, Auth::Pap);
        assert!(matches!(lcp_request(&[1, 9], &mut naks).0, Answer::Rej(_)));

        assert_eq!(ipcp_request(&[3, 6, 10, 0, 0, 1]), (Answer::Ack, Some(Ipv4Addr::new(10, 0, 0, 1))));
        assert_eq!(ipcp_request(&[2, 6, 0, 0x2d, 0x0f, 1, 3, 6, 10, 0, 0, 1]).0, Answer::Rej(vec![2, 6, 0, 0x2d, 0x0f, 1]));
    }

    #[test]
    fn negotiates_ipv6() {
        let ours = interface_id();
        let req = |id: [u8; 8]| [vec![1, 10], id.to_vec()].concat();
        assert_eq!(ipv6cp_request(&req([9; 8]), &ours), Answer::Ack);
        for same in [ours, [0; 8]] {
            let Answer::Nak(n) = ipv6cp_request(&req(same), &ours) else { panic!() };
            assert!(n[..2] == [1, 10] && n[2..] != ours && n[2..] != [0; 8]);
        }
        assert_eq!(ipv6cp_request(&[2, 4, 0, 1], &ours), Answer::Rej(vec![2, 4, 0, 1]));
    }

    #[test]
    fn chap_matches_rfc1994() {
        // MD5(id || secret || challenge), checked against an independent implementation.
        let h = chap_md5(1, b"secret", &[0xaa; 16]);
        assert_eq!(h.iter().map(|b| format!("{b:02x}")).collect::<String>(), "ff7d4622a5e64f5f5874b1c5b5f43422");
    }
}
