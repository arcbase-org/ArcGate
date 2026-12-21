//! SNTP client: sets the clock, then keeps it within tolerance.

use crate::config::Config;
use crate::{dns, sys};
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const NTP_TO_UNIX: f64 = 2_208_988_800.0;

fn unix_now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

fn timestamp(b: &[u8]) -> f64 {
    let s = u32::from_be_bytes(b[..4].try_into().unwrap()) as f64;
    let f = u32::from_be_bytes(b[4..8].try_into().unwrap()) as f64 / 4_294_967_296.0;
    // NTP era 1 starts in 2036: small values belong to it.
    let era = if s < NTP_TO_UNIX { 4_294_967_296.0 } else { 0.0 };
    s + f + era - NTP_TO_UNIX
}

/// Clock offset in seconds according to one server.
fn query(ip: Ipv4Addr) -> io::Result<f64> {
    let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    s.connect((ip, 123))?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    let cookie = sys::random::<8>();
    let mut req = [0u8; 48];
    req[0] = 0x23; // version 4, client
                   // A random transmit timestamp doubles as an anti-spoofing nonce.
    req[40..].copy_from_slice(&cookie);
    let (t0, sent) = (unix_now(), Instant::now());
    s.send(&req)?;
    let mut r = [0u8; 48];
    let n = s.recv(&mut r)?;
    let rtt = sent.elapsed().as_secs_f64();
    let synced = r[0] >> 6 != 3 && (1..16).contains(&r[1]);
    if n < 48 || r[0] & 7 != 4 || !synced || r[24..32] != cookie || r[40..48] == [0; 8] {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((timestamp(&r[32..40]) + timestamp(&r[40..48])) / 2.0 - (t0 + rtt / 2.0))
}

fn correct(offset: f64) -> io::Result<()> {
    if offset.abs() < 0.4 {
        // Slew: never step a clock that is already about right.
        let mut tx: libc::timex = unsafe { std::mem::zeroed() };
        tx.modes = libc::ADJ_OFFSET_SINGLESHOT;
        tx.offset = (offset * 1e6) as libc::c_long;
        return sys::cvt(unsafe { libc::adjtimex(&mut tx) }).map(drop);
    }
    let t = unix_now() + offset;
    let ts = libc::timespec { tv_sec: t as i64, tv_nsec: (t.fract() * 1e9) as i64 };
    sys::cvt(unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) })?;
    sys::log("timed", sys::INFO, &format!("clock stepped by {offset:.3}s"));
    Ok(())
}

pub fn run() -> io::Result<()> {
    let c = Config::load_or_default("timed");
    let mut synced = false;
    let mut wait = 2;
    loop {
        for name in &c.ntp {
            let ips = dns::resolve(name).unwrap_or_default();
            if let Some(off) = ips.into_iter().take(2).find_map(|ip| query(ip).ok()) {
                correct(off)?;
                synced = true;
                break;
            }
        }
        wait = if c.ntp.is_empty() || synced { 2048 } else { (wait * 2).min(300) };
        synced = false;
        std::thread::sleep(Duration::from_secs(wait));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntp_eras() {
        assert_eq!(timestamp(&[0x83, 0xaa, 0x7e, 0x80, 0, 0, 0, 0]), 0.0);
        assert_eq!(timestamp(&[0, 0, 0, 0, 0x80, 0, 0, 0]), 2_085_978_496.5);
    }
}
