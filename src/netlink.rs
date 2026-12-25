//! Minimal netlink: message building, acknowledged requests, and the handful of
//! rtnetlink operations a router needs.

use crate::sys;
use std::io;
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};

pub const REQ: u16 = libc::NLM_F_REQUEST as u16;
pub const ACK: u16 = libc::NLM_F_ACK as u16;
pub const CREATE: u16 = libc::NLM_F_CREATE as u16;
pub const REPLACE: u16 = libc::NLM_F_REPLACE as u16;
pub const EXCL: u16 = libc::NLM_F_EXCL as u16;
const NESTED: u16 = 1 << 15;

/// One or more netlink messages in a single buffer.
#[derive(Default)]
pub struct Msg {
    pub buf: Vec<u8>,
    start: usize,
    seq: u32,
}

impl Msg {
    /// Begin a message; the previous one, if any, must have been `end`ed.
    pub fn begin(&mut self, ty: u16, flags: u16, header: &[u8]) -> &mut Self {
        self.start = self.buf.len();
        self.seq += 1;
        self.buf.extend_from_slice(&0u32.to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(&flags.to_ne_bytes());
        self.buf.extend_from_slice(&self.seq.to_ne_bytes());
        self.buf.extend_from_slice(&0u32.to_ne_bytes());
        self.buf.extend_from_slice(header);
        self.pad();
        self
    }

    pub fn end(&mut self) {
        let len = (self.buf.len() - self.start) as u32;
        self.buf[self.start..self.start + 4].copy_from_slice(&len.to_ne_bytes());
    }

    fn pad(&mut self) {
        self.buf.resize(self.buf.len().next_multiple_of(4), 0);
    }

    pub fn attr(&mut self, ty: u16, data: &[u8]) -> &mut Self {
        self.buf.extend_from_slice(&((data.len() + 4) as u16).to_ne_bytes());
        self.buf.extend_from_slice(&ty.to_ne_bytes());
        self.buf.extend_from_slice(data);
        self.pad();
        self
    }

    pub fn str(&mut self, ty: u16, s: &str) -> &mut Self {
        let mut z = s.as_bytes().to_vec();
        z.push(0);
        self.attr(ty, &z)
    }

    /// Host-order u32 (rtnetlink).
    pub fn u32(&mut self, ty: u16, v: u32) -> &mut Self {
        self.attr(ty, &v.to_ne_bytes())
    }

    /// Network-order u32 (nfnetlink).
    pub fn be32(&mut self, ty: u16, v: u32) -> &mut Self {
        self.attr(ty, &v.to_be_bytes())
    }

    pub fn nest(&mut self, ty: u16, f: impl FnOnce(&mut Self)) -> &mut Self {
        let at = self.buf.len();
        self.buf.extend_from_slice(&[0, 0]);
        self.buf.extend_from_slice(&(ty | NESTED).to_ne_bytes());
        f(self);
        let len = (self.buf.len() - at) as u16;
        self.buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
        self
    }
}

pub struct Socket(OwnedFd);

impl Socket {
    pub fn open(proto: i32, groups: u32) -> io::Result<Self> {
        let s = sys::socket(libc::AF_NETLINK, libc::SOCK_RAW, proto)?;
        let mut a: libc::sockaddr_nl = unsafe { mem::zeroed() };
        a.nl_family = libc::AF_NETLINK as u16;
        a.nl_groups = groups;
        sys::cvt(unsafe { libc::bind(s.as_raw_fd(), (&raw const a).cast(), mem::size_of_val(&a) as u32) })?;
        sys::recv_timeout(s.as_raw_fd(), 3)?;
        Ok(Socket(s))
    }

    pub fn fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    pub fn recv(&self, buf: &mut [u8], flags: i32) -> io::Result<usize> {
        let n = unsafe { libc::recv(self.fd(), buf.as_mut_ptr().cast(), buf.len(), flags) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    /// Send and wait for `acks` acknowledgements; the first error wins.
    pub fn request(&self, m: &Msg, acks: usize) -> io::Result<()> {
        let n = unsafe { libc::send(self.fd(), m.buf.as_ptr().cast(), m.buf.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = vec![0u8; 32768];
        let (mut seen, mut first_err) = (0, None);
        while seen < acks {
            let n = match self.recv(&mut buf, 0) {
                Ok(n) => n,
                Err(e) => return Err(first_err.unwrap_or(e)),
            };
            let mut p = &buf[..n];
            while p.len() >= 20 {
                let len = u32::from_ne_bytes(p[..4].try_into().unwrap()) as usize;
                let ty = u16::from_ne_bytes([p[4], p[5]]);
                if len < 16 || len > p.len() {
                    break;
                }
                if ty == libc::NLMSG_ERROR as u16 {
                    seen += 1;
                    let code = i32::from_ne_bytes(p[16..20].try_into().unwrap());
                    if code != 0 && first_err.is_none() {
                        first_err = Some(io::Error::from_raw_os_error(-code));
                    }
                }
                p = &p[len.next_multiple_of(4).min(p.len())..];
            }
            if first_err.is_some() {
                // A rejected batch may not acknowledge every message: drain and leave.
                while self.recv(&mut buf, libc::MSG_DONTWAIT).is_ok() {}
                break;
            }
        }
        first_err.map_or(Ok(()), Err)
    }
}

pub fn ifindex(name: &str) -> io::Result<u32> {
    let c = sys::cstr(name)?;
    match unsafe { libc::if_nametoindex(c.as_ptr()) } {
        0 => Err(io::Error::last_os_error()),
        i => Ok(i),
    }
}

pub struct Rtnl(Socket);

// Attribute numbers from linux/{if_link,if_addr,rtnetlink}.h.
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINK: u16 = 5;
const IFLA_VLAN_ID: u16 = 1;
const IFLA_MASTER: u16 = 10;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_BR_FORWARD_DELAY: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_ADDRESS: u16 = 1;
const IFA_BROADCAST: u16 = 4;
const IFA_CACHEINFO: u16 = 6;
const RTA_DST: u16 = 1;
const RTA_PRIORITY: u16 = 6;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;
const TCA_CAKE_BASE_RATE64: u16 = 2;
const TCA_CAKE_NAT: u16 = 11;

fn ifinfo(index: u32, flags: u32, change: u32) -> [u8; 16] {
    let mut h = [0; 16];
    h[4..8].copy_from_slice(&index.to_ne_bytes());
    h[8..12].copy_from_slice(&flags.to_ne_bytes());
    h[12..].copy_from_slice(&change.to_ne_bytes());
    h
}

impl Rtnl {
    pub fn open() -> io::Result<Self> {
        Socket::open(libc::NETLINK_ROUTE, 0).map(Rtnl)
    }

    fn call(&self, ty: u16, flags: u16, header: &[u8], f: impl FnOnce(&mut Msg)) -> io::Result<()> {
        let mut m = Msg::default();
        f(m.begin(ty, REQ | ACK | flags, header));
        m.end();
        self.0.request(&m, 1)
    }

    pub fn set_up(&self, name: &str) -> io::Result<()> {
        let up = libc::IFF_UP as u32;
        self.call(libc::RTM_NEWLINK, 0, &ifinfo(ifindex(name)?, up, up), |_| {})
    }

    pub fn create_bridge(&self, name: &str) -> io::Result<()> {
        let r = self.call(libc::RTM_NEWLINK, CREATE | EXCL, &ifinfo(0, 0, 0), |m| {
            m.str(IFLA_IFNAME, name).nest(IFLA_LINKINFO, |m| {
                m.str(IFLA_INFO_KIND, "bridge");
                // Ports forward immediately instead of after a 15 s learning phase.
                m.nest(IFLA_INFO_DATA, |m| {
                    m.u32(IFLA_BR_FORWARD_DELAY, 0);
                });
            });
        });
        match r {
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            r => r,
        }
    }

    /// An 802.1Q interface on `parent`. An existing one is left alone.
    pub fn create_vlan(&self, name: &str, parent: &str, vid: u16) -> io::Result<()> {
        let p = ifindex(parent)?;
        let r = self.call(libc::RTM_NEWLINK, CREATE | EXCL, &ifinfo(0, 0, 0), |m| {
            m.str(IFLA_IFNAME, name).u32(IFLA_LINK, p).nest(IFLA_LINKINFO, |m| {
                m.str(IFLA_INFO_KIND, "vlan").nest(IFLA_INFO_DATA, |m| {
                    m.attr(IFLA_VLAN_ID, &vid.to_ne_bytes());
                });
            });
        });
        match r {
            Err(e) if e.raw_os_error() == Some(libc::EEXIST) => Ok(()),
            r => r,
        }
    }

    pub fn delete_link(&self, name: &str) -> io::Result<()> {
        self.call(libc::RTM_DELLINK, 0, &ifinfo(ifindex(name)?, 0, 0), |_| {})
    }

    pub fn set_mtu(&self, name: &str, mtu: u32) -> io::Result<()> {
        self.call(libc::RTM_NEWLINK, 0, &ifinfo(ifindex(name)?, 0, 0), |m| {
            m.u32(IFLA_MTU, mtu);
        })
    }

    /// Point-to-point address: `ip` here, `peer` at the other end.
    pub fn add_peer_addr(&self, dev: &str, ip: Ipv4Addr, peer: Ipv4Addr) -> io::Result<()> {
        let mut hdr = vec![libc::AF_INET as u8, 32, 0, 0];
        hdr.extend(ifindex(dev)?.to_ne_bytes());
        self.call(libc::RTM_NEWADDR, CREATE | REPLACE, &hdr, |m| {
            m.attr(IFA_LOCAL, &ip.octets()).attr(IFA_ADDRESS, &peer.octets());
        })
    }

    /// `life`: preferred and valid seconds, after which the kernel removes it.
    pub fn add_addr6(&self, dev: &str, ip: Ipv6Addr, prefix: u8, life: Option<(u32, u32)>) -> io::Result<()> {
        self.addr6(libc::RTM_NEWADDR, CREATE | REPLACE, dev, ip, prefix, life)
    }

    pub fn del_addr6(&self, dev: &str, ip: Ipv6Addr, prefix: u8) -> io::Result<()> {
        self.addr6(libc::RTM_DELADDR, 0, dev, ip, prefix, None)
    }

    fn addr6(&self, ty: u16, flags: u16, dev: &str, ip: Ipv6Addr, prefix: u8, life: Option<(u32, u32)>) -> io::Result<()> {
        let mut hdr = vec![libc::AF_INET6 as u8, prefix, 0, 0];
        hdr.extend(ifindex(dev)?.to_ne_bytes());
        self.call(ty, flags, &hdr, |m| {
            m.attr(IFA_LOCAL, &ip.octets()).attr(IFA_ADDRESS, &ip.octets());
            if let Some((preferred, valid)) = life {
                let t: Vec<u8> = [preferred, valid, 0, 0].iter().flat_map(|v| v.to_ne_bytes()).collect();
                m.attr(IFA_CACHEINFO, &t);
            }
        })
    }

    /// Add or remove a route that rejects what nothing more specific matches.
    pub fn unreachable6(&self, net: Ipv6Addr, prefix: u8, add: bool) -> io::Result<()> {
        // rtmsg: family, dst_len, src_len, tos, table=main, proto=boot, scope=0, type=unreachable
        let mut hdr = vec![libc::AF_INET6 as u8, prefix, 0, 0, 254, 3, 0, 7];
        hdr.extend(0u32.to_ne_bytes());
        let (ty, flags) = if add { (libc::RTM_NEWROUTE, CREATE | REPLACE) } else { (libc::RTM_DELROUTE, 0) };
        self.call(ty, flags, &hdr, |m| {
            m.attr(RTA_DST, &net.octets()).u32(RTA_PRIORITY, 4096);
        })
    }

    /// Default route out of a point-to-point link, which needs no gateway.
    pub fn default_route_dev(&self, dev: &str) -> io::Result<()> {
        // rtmsg: family, dst_len, src_len, tos, table=main, proto=boot, scope=link, type=unicast
        let mut hdr = vec![libc::AF_INET as u8, 0, 0, 0, 254, 3, 253, 1];
        hdr.extend(0u32.to_ne_bytes());
        let idx = ifindex(dev)?;
        self.call(libc::RTM_NEWROUTE, CREATE | REPLACE, &hdr, |m| {
            m.u32(RTA_OIF, idx);
        })
    }

    /// Attach to a bridge, or detach with `None`.
    pub fn set_master(&self, port: &str, master: Option<&str>) -> io::Result<()> {
        let m_idx = master.map_or(Ok(0), ifindex)?;
        self.call(libc::RTM_NEWLINK, 0, &ifinfo(ifindex(port)?, 0, 0), |m| {
            m.u32(IFLA_MASTER, m_idx);
        })
    }

    /// Remove every IPv4 address (and with them the routes) from an interface.
    pub fn flush_addrs(&self, dev: &str) -> io::Result<()> {
        let hdr = [libc::AF_INET as u8, 0, 0, 0].into_iter().chain(ifindex(dev)?.to_ne_bytes()).collect::<Vec<_>>();
        for _ in 0..64 {
            match self.call(libc::RTM_DELADDR, 0, &hdr, |_| {}) {
                Ok(()) => {}
                Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => return Ok(()),
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    pub fn add_addr(&self, dev: &str, ip: Ipv4Addr, prefix: u8) -> io::Result<()> {
        let mut hdr = vec![libc::AF_INET as u8, prefix, 0, 0];
        hdr.extend(ifindex(dev)?.to_ne_bytes());
        let bcast = Ipv4Addr::from(u32::from(ip) | !crate::config::mask(prefix));
        self.call(libc::RTM_NEWADDR, CREATE | REPLACE, &hdr, |m| {
            m.attr(IFA_LOCAL, &ip.octets()).attr(IFA_ADDRESS, &ip.octets());
            if prefix < 31 {
                m.attr(IFA_BROADCAST, &bcast.octets());
            }
        })
    }

    pub fn default_route(&self, dev: &str, gw: Ipv4Addr) -> io::Result<()> {
        // rtmsg: family, dst_len, src_len, tos, table=main, proto=boot, scope=0, type=unicast
        let mut hdr = vec![libc::AF_INET as u8, 0, 0, 0, 254, 3, 0, 1];
        // Many ISPs hand out a gateway outside the leased prefix; ONLINK permits it.
        hdr.extend(4u32.to_ne_bytes()); // RTNH_F_ONLINK
        let idx = ifindex(dev)?;
        self.call(libc::RTM_NEWROUTE, CREATE | REPLACE, &hdr, |m| {
            m.attr(RTA_GATEWAY, &gw.octets()).u32(RTA_OIF, idx);
        })
    }

    /// Back to the default queue; fails if there is no other, which is fine.
    pub fn clear_qdisc(&self, dev: &str) -> io::Result<()> {
        let mut hdr = vec![0u8; 4];
        hdr.extend(ifindex(dev)?.to_ne_bytes());
        hdr.extend(0u32.to_ne_bytes());
        hdr.extend(0xFFFF_FFFFu32.to_ne_bytes()); // TC_H_ROOT
        hdr.extend(0u32.to_ne_bytes());
        self.call(libc::RTM_DELQDISC, 0, &hdr, |_| {})
    }

    /// CAKE as root qdisc, seeing through NAT for per-host fairness.
    pub fn cake(&self, dev: &str, kbit: u64) -> io::Result<()> {
        let mut hdr = vec![0u8; 4];
        hdr.extend(ifindex(dev)?.to_ne_bytes());
        hdr.extend(0x0001_0000u32.to_ne_bytes()); // handle 1:
        hdr.extend(0xFFFF_FFFFu32.to_ne_bytes()); // TC_H_ROOT
        hdr.extend(0u32.to_ne_bytes());
        self.call(libc::RTM_NEWQDISC, CREATE | REPLACE, &hdr, |m| {
            m.str(TCA_KIND, "cake").nest(TCA_OPTIONS, |m| {
                m.attr(TCA_CAKE_BASE_RATE64, &(kbit * 125).to_ne_bytes()).u32(TCA_CAKE_NAT, 1);
            });
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_aligned_messages() {
        let mut m = Msg::default();
        m.begin(1, 2, &[0; 4]).nest(5, |m| {
            m.attr(1, b"abc");
        });
        m.end();
        assert_eq!(m.buf.len(), 16 + 4 + 4 + 8);
        assert_eq!(m.buf[0] as usize, m.buf.len());
        assert_eq!(&m.buf[20..24], &[12, 0, 5, 0x80]);
        assert_eq!(&m.buf[24..28], &[7, 0, 1, 0]);
    }
}
