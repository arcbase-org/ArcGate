//! Thin wrappers around the system calls std does not expose.

use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::mem;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

pub const RUN: &str = "/run/arcgate";
pub const DATA: &str = "/data";
pub const CONF: &str = "/data/config";
pub const BRIDGE: &str = "br-lan";
pub const GUEST_BRIDGE: &str = "br-guest";

pub const ERR: u8 = 3;
pub const WARN: u8 = 4;
pub const INFO: u8 = 6;

/// Log to the kernel ring buffer: no log daemon, no flash writes, bounded memory.
pub fn log(who: &str, level: u8, msg: &str) {
    let clean: String = msg.chars().map(|c| if c.is_control() { ' ' } else { c }).take(800).collect();
    match fs::OpenOptions::new().write(true).open("/dev/kmsg") {
        // Facility 3 (daemon) so user messages can be told apart from the kernel's.
        Ok(mut f) => drop(f.write_all(format!("<{}>arcgate[{who}]: {clean}\n", 24 + level).as_bytes())),
        Err(_) => eprintln!("{who}: {clean}"),
    }
}

pub fn cvt(r: libc::c_int) -> io::Result<libc::c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn cvt_len(r: isize) -> io::Result<usize> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as usize)
    }
}

pub fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// Seconds since boot; unlike wall time it never jumps when NTP syncs.
pub fn uptime() -> u64 {
    let mut ts: libc::timespec = unsafe { mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) };
    ts.tv_sec as u64
}

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    let mut done = 0;
    while done < N {
        let n = unsafe { libc::getrandom(b[done..].as_mut_ptr().cast(), N - done, 0) };
        if n > 0 {
            done += n as usize;
        } else if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            // Predictable ids and tokens are worse than a restart.
            panic!("getrandom failed");
        }
    }
    b
}

pub fn socket(domain: i32, ty: i32, proto: i32) -> io::Result<OwnedFd> {
    let fd = cvt(unsafe { libc::socket(domain, ty | libc::SOCK_CLOEXEC, proto) })?;
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn setsockopt<T>(fd: RawFd, level: i32, name: i32, val: &T) -> io::Result<()> {
    let len = mem::size_of::<T>() as libc::socklen_t;
    cvt(unsafe { libc::setsockopt(fd, level, name, (val as *const T).cast(), len) }).map(drop)
}

pub fn bind_to_device(fd: RawFd, dev: &str) -> io::Result<()> {
    let r = unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, dev.as_ptr().cast(), dev.len() as u32) };
    cvt(r).map(drop)
}

pub fn recv_timeout(fd: RawFd, secs: i64) -> io::Result<()> {
    setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, &libc::timeval { tv_sec: secs, tv_usec: 0 })
}

/// Bound IPv4 socket, optionally restricted to one interface.
pub fn listen4(ty: i32, ip: Ipv4Addr, port: u16, dev: Option<&str>) -> io::Result<OwnedFd> {
    let s = socket(libc::AF_INET, ty, 0)?;
    let fd = s.as_raw_fd();
    setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &1i32)?;
    if let Some(d) = dev {
        bind_to_device(fd, d)?;
    }
    let mut a: libc::sockaddr_in = unsafe { mem::zeroed() };
    a.sin_family = libc::AF_INET as u16;
    a.sin_port = port.to_be();
    a.sin_addr.s_addr = u32::from(ip).to_be();
    cvt(unsafe { libc::bind(fd, (&raw const a).cast(), mem::size_of_val(&a) as u32) })?;
    if ty & 0xf == libc::SOCK_STREAM {
        cvt(unsafe { libc::listen(fd, 64) })?;
    }
    Ok(s)
}

/// Bound IPv6 socket on one interface, for IPv6 only.
pub fn listen6(ty: i32, port: u16, dev: &str) -> io::Result<OwnedFd> {
    let s = socket(libc::AF_INET6, ty, 0)?;
    let fd = s.as_raw_fd();
    setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &1i32)?;
    setsockopt(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, &1i32)?;
    bind_to_device(fd, dev)?;
    let a = addr6(Ipv6Addr::UNSPECIFIED, port, 0);
    cvt(unsafe { libc::bind(fd, (&raw const a).cast(), mem::size_of_val(&a) as u32) })?;
    if ty & 0xf == libc::SOCK_STREAM {
        cvt(unsafe { libc::listen(fd, 64) })?;
    }
    Ok(s)
}

fn addr6(ip: Ipv6Addr, port: u16, scope: u32) -> libc::sockaddr_in6 {
    let mut a: libc::sockaddr_in6 = unsafe { mem::zeroed() };
    a.sin6_family = libc::AF_INET6 as u16;
    a.sin6_port = port.to_be();
    a.sin6_addr.s6_addr = ip.octets();
    a.sin6_scope_id = scope;
    a
}

/// Send a datagram to a (link-local) address on interface `ifindex`.
pub fn send6(fd: RawFd, data: &[u8], to: Ipv6Addr, port: u16, ifindex: u32) -> io::Result<()> {
    let a = addr6(to, port, ifindex);
    cvt_len(unsafe { libc::sendto(fd, data.as_ptr().cast(), data.len(), 0, (&raw const a).cast(), mem::size_of_val(&a) as u32) }).map(drop)
}

fn ll_addr(ifindex: u32) -> libc::sockaddr_ll {
    ll_addr_for(ifindex, libc::ETH_P_IP as u16)
}

fn ll_addr_for(ifindex: u32, ethertype: u16) -> libc::sockaddr_ll {
    let mut a: libc::sockaddr_ll = unsafe { mem::zeroed() };
    a.sll_family = libc::AF_PACKET as u16;
    a.sll_protocol = ethertype.to_be();
    a.sll_ifindex = ifindex as i32;
    a
}

/// Non-blocking packet socket for one ethertype on one interface (PPPoE discovery).
pub fn ether_socket(ifindex: u32, ethertype: u16) -> io::Result<OwnedFd> {
    let s = socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, ethertype.to_be() as i32)?;
    let a = ll_addr_for(ifindex, ethertype);
    cvt(unsafe { libc::bind(s.as_raw_fd(), (&raw const a).cast(), mem::size_of_val(&a) as u32) })?;
    Ok(s)
}

pub fn ether_send(fd: RawFd, ifindex: u32, ethertype: u16, dst: [u8; 6], data: &[u8]) -> io::Result<()> {
    let mut a = ll_addr_for(ifindex, ethertype);
    a.sll_halen = 6;
    a.sll_addr[..6].copy_from_slice(&dst);
    cvt_len(unsafe { libc::sendto(fd, data.as_ptr().cast(), data.len(), 0, (&raw const a).cast(), mem::size_of_val(&a) as u32) }).map(drop)
}

/// Packet socket carrying IPv4 datagrams on one interface; works before the
/// interface has an address, which is exactly what a DHCP client needs.
pub fn packet_socket(ifindex: u32) -> io::Result<OwnedFd> {
    // Protocol 0: receive nothing until bound to the right interface.
    let s = socket(libc::AF_PACKET, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK, 0)?;
    attach_udp_port_filter(s.as_raw_fd(), 68)?;
    let a = ll_addr(ifindex);
    cvt(unsafe { libc::bind(s.as_raw_fd(), (&raw const a).cast(), mem::size_of_val(&a) as u32) })?;
    Ok(s)
}

/// Classic BPF: only unfragmented UDP to `port` wakes us up. Without it the
/// DHCP client would be handed a copy of every packet the WAN receives.
fn attach_udp_port_filter(fd: RawFd, port: u32) -> io::Result<()> {
    let f = |code: u32, jt, jf, k| libc::sock_filter { code: code as u16, jt, jf, k };
    let mut prog = [
        f(libc::BPF_LD | libc::BPF_B | libc::BPF_ABS, 0, 0, 9),
        f(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 6, 17),
        f(libc::BPF_LD | libc::BPF_H | libc::BPF_ABS, 0, 0, 6),
        f(libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K, 4, 0, 0x3fff),
        f(libc::BPF_LDX | libc::BPF_B | libc::BPF_MSH, 0, 0, 0),
        f(libc::BPF_LD | libc::BPF_H | libc::BPF_IND, 0, 0, 2),
        f(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, 0, 1, port),
        f(libc::BPF_RET | libc::BPF_K, 0, 0, 0xffff),
        f(libc::BPF_RET | libc::BPF_K, 0, 0, 0),
    ];
    let p = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_mut_ptr() };
    setsockopt(fd, libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &p)
}

pub fn packet_send(fd: RawFd, ifindex: u32, dst: [u8; 6], data: &[u8]) -> io::Result<()> {
    let mut a = ll_addr(ifindex);
    a.sll_halen = 6;
    a.sll_addr[..6].copy_from_slice(&dst);
    cvt_len(unsafe { libc::sendto(fd, data.as_ptr().cast(), data.len(), 0, (&raw const a).cast(), mem::size_of_val(&a) as u32) }).map(drop)
}

/// Returns the datagram length and the sender's MAC.
pub fn packet_recv(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, [u8; 6])> {
    let mut a = ll_addr(0);
    let mut alen = mem::size_of_val(&a) as u32;
    let n = cvt_len(unsafe { libc::recvfrom(fd, buf.as_mut_ptr().cast(), buf.len(), 0, (&raw mut a).cast(), &mut alen) })?;
    let mut mac = [0; 6];
    mac.copy_from_slice(&a.sll_addr[..6]);
    Ok((n, mac))
}

pub fn poll(fds: &[RawFd], timeout_ms: i32) -> io::Result<Vec<bool>> {
    let mut p: Vec<_> = fds.iter().map(|&fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 }).collect();
    match cvt(unsafe { libc::poll(p.as_mut_ptr(), p.len() as _, timeout_ms) }) {
        Err(e) if e.kind() != io::ErrorKind::Interrupted => return Err(e),
        _ => {}
    }
    Ok(p.iter().map(|p| p.revents != 0).collect())
}

pub fn mount(src: &str, dst: &str, fstype: &str, flags: libc::c_ulong, data: &str) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    let (s, d, t, o) = (cstr(src)?, cstr(dst)?, cstr(fstype)?, cstr(data)?);
    cvt(unsafe { libc::mount(s.as_ptr(), d.as_ptr(), t.as_ptr(), flags, o.as_ptr().cast()) }).map(drop)
}

/// Irrevocably become `nobody`.
pub fn drop_privileges() -> io::Result<()> {
    unsafe {
        cvt(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        cvt(libc::setgroups(0, std::ptr::null()))?;
        cvt(libc::setgid(65534))?;
        cvt(libc::setuid(65534)).map(drop)
    }
}

pub fn unblock_signals() {
    unsafe {
        let mut set: libc::sigset_t = mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigprocmask(libc::SIG_SETMASK, &set, std::ptr::null_mut());
    }
}

pub fn kill(pid: i32, sig: i32) -> io::Result<()> {
    cvt(unsafe { libc::kill(pid, sig) }).map(drop)
}

/// Replace a file so that a power cut leaves either the old or the new version.
pub fn write_atomic(path: &str, data: &[u8], mode: u32, durable: bool) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = format!("{path}.tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(&tmp)?;
    f.write_all(data)?;
    if durable {
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    if durable {
        if let Some(dir) = Path::new(path).parent() {
            fs::File::open(dir)?.sync_all()?;
        }
    }
    Ok(())
}

pub fn read_trim(path: impl AsRef<Path>) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

/// Physical (non-virtual) Ethernet interfaces, in natural order.
pub fn physical_nics() -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        // Wi-Fi interfaces are Ethernet-like too, but hostapd manages those.
        .filter(|e| !e.path().join("phy80211").exists())
        .filter(|e| e.path().join("device").exists() && read_trim(e.path().join("type")).as_deref() == Some("1"))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    v.sort_by_key(|n| (n.len(), n.clone()));
    v
}
