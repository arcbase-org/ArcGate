//! Copy the running system to another disk of the machine, e.g. from the USB
//! stick it was started from to the internal one.

use crate::sys;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;

const FIFREEZE: libc::c_ulong = 0xc004_5877;
const FITHAW: libc::c_ulong = 0xc004_5878;
const BLKRRPART: libc::c_ulong = 0x125f;

struct Disk {
    name: String,
    model: String,
    sectors: u64,
    /// First sector after our partitions, if this disk holds ArcGate.
    used: Option<u64>,
}

fn num(path: &str) -> u64 {
    sys::read_trim(path).and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn disks() -> Vec<Disk> {
    let mut v: Vec<Disk> = fs::read_dir("/sys/block")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| fs::exists(format!("/sys/block/{n}/device")).unwrap_or(false) && num(&format!("/sys/block/{n}/ro")) == 0)
        .map(|name| {
            let mut ours = false;
            let mut end = 0;
            for p in fs::read_dir(format!("/sys/block/{name}")).into_iter().flatten().flatten() {
                let part = p.path();
                let u = fs::read_to_string(part.join("uevent")).unwrap_or_default();
                if u.lines().any(|l| l == "PARTNAME=arcgate-boot" || l == "PARTNAME=arcgate-data") {
                    ours |= u.contains("PARTNAME=arcgate-boot");
                    let at = |f: &str| num(&part.join(f).to_string_lossy());
                    end = end.max(at("start") + at("size"));
                }
            }
            let model = sys::read_trim(format!("/sys/block/{name}/device/model")).unwrap_or_default();
            Disk { model, sectors: num(&format!("/sys/block/{name}/size")), used: ours.then_some(end), name }
        })
        .filter(|d| d.sectors > 0)
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

pub fn run(arg: &str) -> Result<(), String> {
    let all = disks();
    let mut w = arg.split_whitespace();
    let Some(target) = w.next() else {
        for d in &all {
            let note = if d.used.is_some() { "  (ArcGate is on this one)" } else { "" };
            println!("{:10} {:>7} MB  {}{note}", d.name, d.sectors / 2000, d.model);
        }
        println!("type 'install <disk>' to copy the running system there");
        return Ok(());
    };
    let t = all.iter().find(|d| d.name == target).ok_or("no such disk")?;
    let sources: Vec<&Disk> = all.iter().filter(|d| d.name != target && d.used.is_some()).collect();
    let [s] = sources[..] else {
        return Err(if sources.is_empty() {
            "no other disk holds ArcGate"
        } else {
            "ArcGate is on several disks: remove all but the source"
        }
        .into());
    };
    let len = s.used.unwrap_or(0) * 512;
    if t.sectors * 512 < len + (1 << 20) {
        return Err("the disk is too small".into());
    }
    if w.next() != Some("yes") {
        println!("this copies {} to {target} ({}) and ERASES everything on it;", s.name, t.model);
        println!("type 'install {target} yes' to confirm");
        return Ok(());
    }
    copy(&s.name, target, len).map_err(|e| e.to_string())?;
    println!("done: type 'poweroff', remove the disk you started from, and power on");
    Ok(())
}

fn copy(from: &str, to: &str, len: u64) -> io::Result<()> {
    // The configuration must not change while it is being read.
    let data = File::open(sys::DATA)?;
    unsafe { libc::sync() };
    let frozen = unsafe { libc::ioctl(data.as_raw_fd(), FIFREEZE, 0) } == 0;
    let r = (|| {
        let mut src = File::open(format!("/dev/{from}"))?.take(len);
        let mut dst = fs::OpenOptions::new().write(true).open(format!("/dev/{to}"))?;
        let mut buf = vec![0u8; 1 << 20];
        let mut done = 0;
        while done < len {
            let n = src.read(&mut buf)?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            dst.write_all(&buf[..n])?;
            done += n as u64;
        }
        dst.sync_all()?;
        unsafe { libc::ioctl(dst.as_raw_fd(), BLKRRPART, 0) };
        Ok(())
    })();
    if frozen {
        unsafe { libc::ioctl(data.as_raw_fd(), FITHAW, 0) };
    }
    r
}
