//! Router advertisements (RFC 4861, 8106): tells the devices on the local
//! networks their IPv6 prefix, router and DNS server. Devices choose their own
//! addresses in it (SLAAC).

use crate::config::Config;
use crate::ip6::State;
use crate::netlink::ifindex;
use crate::sys;
use std::fs;
use std::io;
use std::net::Ipv6Addr;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::FileExt;
use std::time::{Duration, Instant};

/// What devices were told, so that a prefix that is gone can be withdrawn even
/// if we were restarted in between.
const SENT: &str = "/run/arcgate/ra-sent";
const EVERY: Duration = Duration::from_secs(200);
const ROUTER_LIFETIME: u16 = 1800;
// RFC 9096: short enough for a changed prefix to disappear in reasonable time.
const PREFERRED: u64 = 2700;
const VALID: u64 = 5400;

/// A prefix with its remaining (preferred, valid) lifetimes.
type Prefix = (Ipv6Addr, u32, u32);

fn advertisement(mac: [u8; 6], mtu: Option<u32>, live: Option<(Prefix, Ipv6Addr)>, gone: &[Ipv6Addr], domain: Option<&str>) -> Vec<u8> {
    let lifetime = if live.is_some() { ROUTER_LIFETIME } else { 0 };
    let mut b = vec![134, 0, 0, 0, 64, 0]; // the kernel fills in the checksum
    b.extend(lifetime.to_be_bytes());
    b.extend([0; 8]);
    b.extend([1, 1]);
    b.extend(mac);
    if let Some(m) = mtu {
        b.extend([5, 1, 0, 0]);
        b.extend(m.to_be_bytes());
    }
    for (p, pref, valid) in live.iter().map(|l| l.0).chain(gone.iter().map(|p| (*p, 0, 0))) {
        b.extend([3, 4, 64, 0xc0]); // on link, for autoconfiguration
        b.extend(valid.to_be_bytes());
        b.extend(pref.to_be_bytes());
        b.extend([0; 4]);
        b.extend(p.octets());
    }
    if let Some((_, router)) = live {
        b.extend([25, 3, 0, 0]);
        b.extend((ROUTER_LIFETIME as u32).to_be_bytes());
        b.extend(router.octets());
        if let Some(d) = domain {
            let mut n: Vec<u8> = d.split('.').flat_map(|l| [&[l.len() as u8], l.as_bytes()].concat()).collect();
            n.push(0);
            n.resize(n.len().next_multiple_of(8), 0);
            b.extend([31, 1 + (n.len() / 8) as u8, 0, 0]);
            b.extend((ROUTER_LIFETIME as u32).to_be_bytes());
            b.extend(n);
        }
    }
    b
}

struct Net {
    guest: bool,
    dev: &'static str,
    index: u32,
    sock: OwnedFd,
    current: Option<Ipv6Addr>,
    gone: Vec<(Ipv6Addr, Instant)>,
    next: Instant,
    last: Option<Instant>,
    /// Announcements still to be repeated quickly after a change.
    fast: u32,
}

impl Net {
    fn open(guest: bool, dev: &'static str) -> io::Result<Net> {
        let index = ifindex(dev)?;
        let sock = sys::socket(libc::AF_INET6, libc::SOCK_RAW | libc::SOCK_NONBLOCK, libc::IPPROTO_ICMPV6)?;
        let fd = sock.as_raw_fd();
        sys::bind_to_device(fd, dev)?;
        // Receive router solicitations only (a set bit blocks the type).
        let mut filter = [u32::MAX; 8];
        filter[133 >> 5] &= !(1 << (133 & 31));
        sys::setsockopt(fd, libc::IPPROTO_ICMPV6, 1, &filter)?; // ICMP6_FILTER
                                                                // Receivers drop advertisements that may have crossed a router.
        sys::setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, &255i32)?;
        let all_routers: Ipv6Addr = "ff02::2".parse().unwrap();
        let mut join = all_routers.octets().to_vec();
        join.extend(index.to_ne_bytes());
        let join: [u8; 20] = join.try_into().unwrap();
        sys::setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_ADD_MEMBERSHIP, &join)?;
        Ok(Net { guest, dev, index, sock, current: None, gone: vec![], next: Instant::now(), last: None, fast: 0 })
    }

    /// Take over a new state; returns whether anything changed.
    fn update(&mut self, st: &State) -> bool {
        let now = Instant::now();
        let prefix = st.nets.iter().find(|n| n.guest == self.guest && n.valid > sys::uptime()).map(|n| n.prefix);
        self.gone.retain(|(p, until)| *until > now && Some(*p) != prefix);
        if prefix == self.current {
            return false;
        }
        if let Some(old) = std::mem::replace(&mut self.current, prefix) {
            self.gone.push((old, now + Duration::from_secs(VALID)));
        }
        self.next = now;
        self.fast = 3;
        true
    }

    fn send(&mut self, st: &State, c: &Config) {
        let now = Instant::now();
        let up = sys::uptime();
        let live = st.nets.iter().find(|n| n.guest == self.guest && Some(n.prefix) == self.current).map(|n| {
            let left = |t: u64, max: u64| t.saturating_sub(up).min(max) as u32;
            ((n.prefix, left(n.preferred, PREFERRED), left(n.valid, VALID)), n.router())
        });
        let gone: Vec<Ipv6Addr> = self.gone.iter().map(|g| g.0).collect();
        if live.is_none() && gone.is_empty() {
            // Nothing to say, and nothing to take back.
            self.next = now + EVERY;
            return;
        }
        // Read every time: a bridge takes the MAC of one of its ports.
        let mac = sys::read_trim(format!("/sys/class/net/{}/address", self.dev)).and_then(|m| crate::config::parse_mac(&m));
        // Guests are not told the name of the local domain.
        let domain = (!self.guest).then_some(c.domain.as_str());
        let b = advertisement(mac.unwrap_or_default(), c.wan_mtu(), live, &gone, domain);
        if sys::send6(self.sock.as_raw_fd(), &b, "ff02::1".parse().unwrap(), 0, self.index).is_err() {
            self.next = now + Duration::from_secs(1); // no link-local address yet
            return;
        }
        self.last = Some(now);
        self.fast = self.fast.saturating_sub(1);
        self.next = now + if self.fast > 0 { Duration::from_secs(10) } else { EVERY };
    }
}

pub fn run() -> io::Result<()> {
    let c = Config::load_or_default("rad");
    if !fs::exists("/proc/net/if_inet6")? {
        loop {
            std::thread::park(); // a kernel without IPv6
        }
    }
    let mut nets = vec![Net::open(false, sys::BRIDGE)?];
    if c.guest.is_some() {
        nets.push(Net::open(true, sys::GUEST_BRIDGE)?);
    }
    for l in fs::read_to_string(SENT).unwrap_or_default().lines() {
        let (net, p) = l.split_once(' ').unwrap_or_default();
        if let (Some(n), Ok(p)) = (nets.iter_mut().find(|n| n.guest == (net == "guest")), p.parse()) {
            n.current = Some(p);
        }
    }
    let sent = fs::OpenOptions::new().write(true).create(true).truncate(false).open(SENT)?;
    sys::drop_privileges()?;

    let mut buf = [0u8; 1500];
    loop {
        let st = State::read();
        let mut changed = false;
        for n in &mut nets {
            changed |= n.update(&st);
            if n.next <= Instant::now() {
                n.send(&st, &c);
            }
        }
        if changed {
            let line = |n: &Net| n.current.map(|p| format!("{} {p}\n", if n.guest { "guest" } else { "lan" }));
            let text: String = nets.iter().filter_map(line).collect();
            sent.set_len(0)?;
            sent.write_all_at(text.as_bytes(), 0)?;
        }
        let fds: Vec<_> = nets.iter().map(|n| n.sock.as_raw_fd()).collect();
        for (n, ready) in nets.iter_mut().zip(sys::poll(&fds, 1000)?) {
            if !ready {
                continue;
            }
            while unsafe { libc::recv(n.sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) } > 0 {}
            // Answer everybody at once, at most every three seconds.
            let earliest = n.last.map_or(Instant::now(), |l| l + Duration::from_secs(3));
            n.next = n.next.min(earliest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_advertisements() {
        let p: Ipv6Addr = "2001:db8:1::".parse().unwrap();
        let r: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
        let b =
            advertisement([2, 0, 0, 0, 0, 1], Some(1492), Some(((p, 100, 200), r)), &["2001:db8:9::".parse().unwrap()], Some("home.lan"));
        assert_eq!(&b[..8], &[134, 0, 0, 0, 64, 0, 7, 8]);
        // Every option's length field leads exactly to the next one.
        let (mut i, mut seen) = (16, vec![]);
        while i < b.len() {
            seen.push((b[i], b[i + 1]));
            i += b[i + 1] as usize * 8;
        }
        assert_eq!(i, b.len());
        assert_eq!(seen, [(1, 1), (5, 1), (3, 4), (3, 4), (25, 3), (31, 3)]);
        assert!(b.windows(10).any(|w| w == b"\x04home\x03lan\0"));
        let off = advertisement([0; 6], None, None, &[p], Some("lan"));
        assert_eq!(&off[6..8], &[0, 0], "no longer a router");
        assert_eq!(off.len(), 16 + 8 + 32);
        assert_eq!(&off[28..36], &[0; 8], "prefix withdrawn");
    }
}
