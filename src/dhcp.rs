//! DHCPv4 wire format, shared by the WAN client and the LAN server.

use crate::config::Mac;
use std::net::Ipv4Addr;

pub const DISCOVER: u8 = 1;
pub const OFFER: u8 = 2;
pub const REQUEST: u8 = 3;
pub const DECLINE: u8 = 4;
pub const ACK: u8 = 5;
pub const NAK: u8 = 6;
pub const RELEASE: u8 = 7;
pub const INFORM: u8 = 8;

pub mod o {
    pub const MASK: u8 = 1;
    pub const ROUTER: u8 = 3;
    pub const DNS: u8 = 6;
    pub const HOSTNAME: u8 = 12;
    pub const DOMAIN: u8 = 15;
    pub const BROADCAST: u8 = 28;
    pub const REQUESTED: u8 = 50;
    pub const LEASE: u8 = 51;
    pub const TYPE: u8 = 53;
    pub const SERVER: u8 = 54;
    pub const PARAMS: u8 = 55;
    pub const T1: u8 = 58;
    pub const T2: u8 = 59;
}

const COOKIE: [u8; 4] = [99, 130, 83, 99];
const NONE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

#[derive(Clone, Debug)]
pub struct Packet {
    pub reply: bool,
    pub xid: u32,
    pub ciaddr: Ipv4Addr,
    pub yiaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub broadcast: bool,
    pub mac: Mac,
    pub options: Vec<(u8, Vec<u8>)>,
}

impl Packet {
    pub fn new(reply: bool, xid: u32, mac: Mac, ty: u8) -> Self {
        let options = vec![(o::TYPE, vec![ty])];
        Packet { reply, xid, ciaddr: NONE, yiaddr: NONE, giaddr: NONE, broadcast: false, mac, options }
    }

    pub fn opt(mut self, code: u8, data: impl Into<Vec<u8>>) -> Self {
        self.options.push((code, data.into()));
        self
    }

    pub fn get(&self, code: u8) -> Option<&[u8]> {
        self.options.iter().find(|(c, _)| *c == code).map(|(_, d)| d.as_slice())
    }

    pub fn ips(&self, code: u8) -> Vec<Ipv4Addr> {
        self.get(code).unwrap_or(&[]).chunks_exact(4).map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3])).collect()
    }

    pub fn ip(&self, code: u8) -> Option<Ipv4Addr> {
        self.ips(code).first().copied()
    }

    pub fn secs(&self, code: u8) -> Option<u32> {
        self.get(code)?.try_into().ok().map(u32::from_be_bytes)
    }

    pub fn kind(&self) -> u8 {
        self.get(o::TYPE).and_then(|d| d.first()).copied().unwrap_or(0)
    }

    pub fn parse(b: &[u8]) -> Option<Packet> {
        if b.len() < 240 || b[1] != 1 || b[2] != 6 || b[236..240] != COOKIE {
            return None;
        }
        let ip = |i: usize| Ipv4Addr::new(b[i], b[i + 1], b[i + 2], b[i + 3]);
        let mut options: Vec<(u8, Vec<u8>)> = Vec::new();
        let mut p = &b[240..];
        loop {
            match *p {
                [] | [255, ..] => break,
                [0, ..] => p = &p[1..],
                [code, len, ref rest @ ..] => {
                    let data = rest.get(..len as usize)?;
                    // RFC 3396: a repeated option continues the previous one.
                    match options.iter_mut().find(|(c, _)| *c == code) {
                        Some((_, d)) => d.extend_from_slice(data),
                        None => options.push((code, data.to_vec())),
                    }
                    p = &rest[len as usize..];
                }
                [_] => return None,
            }
        }
        Some(Packet {
            reply: b[0] == 2,
            xid: u32::from_be_bytes(b[4..8].try_into().unwrap()),
            broadcast: b[10] & 0x80 != 0,
            ciaddr: ip(12),
            yiaddr: ip(16),
            giaddr: ip(24),
            mac: b[28..34].try_into().unwrap(),
            options,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut b = vec![0u8; 240];
        b[0] = 1 + self.reply as u8;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&self.xid.to_be_bytes());
        b[10] = (self.broadcast as u8) << 7;
        b[12..16].copy_from_slice(&self.ciaddr.octets());
        b[16..20].copy_from_slice(&self.yiaddr.octets());
        b[24..28].copy_from_slice(&self.giaddr.octets());
        b[28..34].copy_from_slice(&self.mac);
        b[236..240].copy_from_slice(&COOKIE);
        for (code, data) in &self.options {
            for part in data.chunks(255) {
                b.extend([*code, part.len() as u8]);
                b.extend(part);
            }
        }
        b.push(255);
        b.resize(b.len().max(300), 0); // some relays drop shorter BOOTP frames
        b
    }
}

fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for p in parts {
        for c in p.chunks(2) {
            sum += u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Wrap a client payload in IPv4 + UDP (68 -> 67) for a packet socket.
pub fn wrap_udp(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let ulen = (8 + payload.len()) as u16;
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&(20 + ulen).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src.octets());
    ip[16..20].copy_from_slice(&dst.octets());
    let c = checksum(&[&ip]);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    let mut udp = [0, 68, 0, 67, 0, 0, 0, 0];
    udp[4..6].copy_from_slice(&ulen.to_be_bytes());
    let c = checksum(&[&ip[12..20], &[0, 17], &udp[4..6], &udp, payload]);
    udp[6..8].copy_from_slice(&(if c == 0 { 0xffff } else { c }).to_be_bytes());
    [&ip[..], &udp, payload].concat()
}

/// Payload of a server-to-client (67 -> 68) IPv4/UDP datagram.
pub fn unwrap_udp(b: &[u8]) -> Option<&[u8]> {
    let ihl = (*b.first()? & 15) as usize * 4;
    let total = u16::from_be_bytes([*b.get(2)?, *b.get(3)?]) as usize;
    let udp = b.get(..total)?.get(ihl.max(20)..)?;
    let ok = b[0] >> 4 == 4 && b[9] == 17 && udp.len() >= 8 && udp[..4] == [0, 67, 0, 68];
    let len = u16::from_be_bytes([*udp.get(4)?, *udp.get(5)?]) as usize;
    if ok {
        udp.get(8..len)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let p = Packet::new(false, 7, [2, 0, 0, 0, 0, 1], DISCOVER).opt(o::HOSTNAME, *b"pc").opt(200, vec![7; 300]);
        let q = Packet::parse(&p.encode()).unwrap();
        assert_eq!((q.xid, q.mac, q.kind(), q.get(o::HOSTNAME)), (7, p.mac, DISCOVER, Some(&b"pc"[..])));
        assert_eq!(q.get(200).unwrap().len(), 300);
    }

    #[test]
    fn udp_checksums_verify() {
        let w = wrap_udp(NONE, Ipv4Addr::BROADCAST, b"odd");
        assert_eq!(checksum(&[&w[..20]]), 0);
        assert_eq!(checksum(&[&w[12..20], &[0, 17], &w[24..26], &w[20..]]), 0);
    }

    #[test]
    fn hostile_input_never_panics() {
        let good = Packet::new(true, 7, [2; 6], OFFER).opt(o::DNS, [1, 1, 1, 1]).encode();
        let framed = wrap_udp(NONE, NONE, &good);
        let mut rng = 0x9e3779b97f4a7c15u64;
        for _ in 0..200_000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let mut a = good.clone();
            let i = rng as usize % a.len();
            a[i] = (rng >> 32) as u8;
            a.truncate((rng >> 40) as usize % (good.len() + 1));
            if let Some(p) = Packet::parse(&a) {
                let _ = (p.kind(), p.ips(o::DNS), p.secs(o::LEASE));
            }
            let mut f = framed.clone();
            f[(rng >> 8) as usize % 28] = (rng >> 48) as u8;
            f.truncate((rng >> 20) as usize % (framed.len() + 1));
            let _ = unwrap_udp(&f);
        }
    }
}
