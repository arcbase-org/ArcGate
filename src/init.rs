//! PID 1: mounts, service supervision, watchdog, orderly shutdown.
//!
//! Kept deliberately small, since a panic here is a kernel panic. All parsing
//! of untrusted data happens in child processes.

use crate::{config, sys};
use std::fs;
use std::io::{self, Write};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

const WHO: &str = "init";
pub const SERVICES: [&str; 9] = ["netd", "dhcpd", "rad", "dnsd", "httpd", "timed", "wlan", SCREEN, SERIAL];
/// Interactive sessions; they survive an `apply`.
const SCREEN: &str = "screen";
const SERIAL: &str = "serial";

struct Service {
    name: &'static str,
    child: Option<Child>,
    started: Instant,
    backoff: Duration,
    /// Set while waiting to be started again.
    due: Option<Instant>,
}

impl Service {
    fn is_console(&self) -> bool {
        self.name == SCREEN || self.name == SERIAL
    }

    fn start(&mut self) {
        self.due = None;
        self.started = Instant::now();
        match Command::new("/init").arg(self.name).env_clear().current_dir("/").spawn() {
            Ok(c) => self.child = Some(c),
            Err(e) => {
                sys::log(WHO, sys::ERR, &format!("{}: {e}", self.name));
                self.schedule();
            }
        }
    }

    /// Restart with exponential backoff, forgiven after a minute of health.
    fn schedule(&mut self) {
        if self.started.elapsed() > Duration::from_secs(60) {
            self.backoff = Duration::from_millis(100);
        }
        self.due = Some(Instant::now() + self.backoff);
        self.backoff = (self.backoff * 2).min(Duration::from_secs(30));
    }
}

fn mounts() -> io::Result<()> {
    use libc::{MS_NODEV, MS_NOEXEC, MS_NOSUID, MS_RDONLY, MS_REMOUNT};
    let strict = MS_NOSUID | MS_NODEV | MS_NOEXEC;
    // The kernel may have mounted devtmpfs already (EBUSY).
    let _ = sys::mount("dev", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, "mode=0755");
    sys::mount("proc", "/proc", "proc", strict, "")?;
    sys::mount("sys", "/sys", "sysfs", strict, "")?;
    sys::mount("run", "/run", "tmpfs", strict, "mode=0755,size=16m")?;
    fs::create_dir_all(sys::RUN)?;
    fs::create_dir_all(sys::DATA)?;
    // The first boot-loader-less moment where / no longer needs to be writable.
    let _ = sys::mount("", "/", "", MS_REMOUNT | MS_RDONLY, "");
    Ok(())
}

/// The partition labelled `arcgate-data`, wherever it lives.
fn data_partition() -> Option<String> {
    fs::read_dir("/sys/class/block").ok()?.flatten().find_map(|e| {
        let u = fs::read_to_string(e.path().join("uevent")).ok()?;
        u.lines().any(|l| l == "PARTNAME=arcgate-data").then(|| format!("/dev/{}", e.file_name().to_string_lossy()))
    })
}

fn mount_data() {
    let strict = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;
    let diskless = fs::read_to_string("/proc/cmdline").unwrap_or_default().contains("arcgate.diskless");
    // USB and NVMe disks are probed asynchronously and can take a moment.
    let deadline = Instant::now() + Duration::from_secs(if diskless { 0 } else { 10 });
    loop {
        if let Some(dev) = data_partition() {
            match sys::mount(&dev, sys::DATA, "ext4", strict | libc::MS_NOATIME, "") {
                Ok(()) => return,
                Err(e) => sys::log(WHO, sys::ERR, &format!("{dev}: {e}")),
            }
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    sys::log(WHO, sys::WARN, "no arcgate-data partition: configuration will not survive a reboot");
    if let Err(e) = sys::mount("data", sys::DATA, "tmpfs", strict, "mode=0755,size=16m") {
        sys::log(WHO, sys::ERR, &format!("/data: {e}"));
    }
}

fn first_boot_config() -> io::Result<()> {
    fs::create_dir_all(sys::CONF)?;
    for (name, text) in config::FILES {
        let path = format!("{}/{name}", sys::CONF);
        if !fs::exists(&path)? {
            sys::write_atomic(&path, text.as_bytes(), 0o600, true)?;
        }
    }
    Ok(())
}

fn wait_for_network() {
    let ready = format!("{}/net.ready", sys::RUN);
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && !fs::exists(&ready).unwrap_or(false) {
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn start_all(services: &mut [Service], skip_console: bool) {
    let _ = fs::remove_file(format!("{}/net.ready", sys::RUN));
    // What the services are about to load: anything saved later is not active yet.
    let _ = fs::write(format!("{}/applied", sys::RUN), config::fingerprint().to_string());
    for s in services.iter_mut().filter(|s| !(skip_console && s.is_console())) {
        s.backoff = Duration::from_millis(100);
        s.start();
        if s.name == "netd" {
            // The others bind to the LAN bridge.
            wait_for_network();
        }
    }
}

fn stop_all(services: &mut [Service], skip_console: bool) {
    let mut victims: Vec<_> = services.iter_mut().filter(|s| !(skip_console && s.is_console())).collect();
    for s in &victims {
        if let Some(c) = &s.child {
            let _ = sys::kill(c.id() as i32, libc::SIGTERM);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    for s in &mut victims {
        s.due = None;
        let Some(mut c) = s.child.take() else { continue };
        while matches!(c.try_wait(), Ok(None)) {
            if Instant::now() > deadline {
                let _ = c.kill();
                let _ = c.wait();
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

fn shutdown(services: &mut [Service], how: libc::c_int) -> ! {
    sys::log(WHO, sys::INFO, "shutting down");
    stop_all(services, false);
    unsafe {
        libc::sync();
        libc::umount2(c"/data".as_ptr(), libc::MNT_DETACH);
        libc::sync();
        libc::reboot(how);
    }
    // Only reachable if the kernel refused; PID 1 must never return.
    loop {
        std::thread::sleep(Duration::from_secs(60));
    }
}

pub fn run() -> io::Result<()> {
    if let Err(e) = mounts() {
        sys::log(WHO, sys::ERR, &format!("mount: {e}"));
    }
    mount_data();
    if let Err(e) = first_boot_config() {
        // Services fall back to the built-in defaults.
        sys::log(WHO, sys::ERR, &format!("config: {e}"));
    }
    // Without this the kernel rate-limits our own log messages.
    let _ = fs::write("/proc/sys/kernel/printk_devkmsg", "on");
    let _ = fs::write("/proc/sys/kernel/dmesg_restrict", "1");
    let _ = fs::write("/proc/sys/kernel/kptr_restrict", "2");

    // Signals are the control interface: block them all and collect synchronously.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        for s in [libc::SIGCHLD, libc::SIGHUP, libc::SIGTERM, libc::SIGINT, libc::SIGUSR2] {
            libc::sigaddset(&mut set, s);
        }
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        // Ctrl-Alt-Del becomes SIGINT instead of an instant reset.
        libc::reboot(libc::RB_DISABLE_CAD);
    }

    let mut services =
        SERVICES.map(|name| Service { name, child: None, started: Instant::now(), backoff: Duration::from_millis(100), due: None });
    let mut watchdog = fs::OpenOptions::new().write(true).open("/dev/watchdog").ok();
    start_all(&mut services, false);
    sys::log(WHO, sys::INFO, &format!("arcgate {} up", env!("CARGO_PKG_VERSION")));
    // A serial-only image boots without `quiet` so the whole boot shows on the
    // port. From here on, keep routine messages off the console: they would
    // interleave with the prompt ('follow' and 'monitor' show them).
    if !fs::read_to_string("/proc/cmdline").unwrap_or_default().contains("loglevel=") {
        let _ = fs::write("/proc/sys/kernel/printk", "4");
    }

    loop {
        if let Some(w) = &mut watchdog {
            let _ = w.write_all(b"\0");
        }
        let next = services.iter().filter_map(|s| s.due).min();
        let nap = next.map_or(Duration::from_secs(10), |d| d.saturating_duration_since(Instant::now())).min(Duration::from_secs(10));
        let ts = libc::timespec { tv_sec: nap.as_secs() as i64, tv_nsec: nap.subsec_nanos() as i64 };
        match unsafe { libc::sigtimedwait(&set, std::ptr::null_mut(), &ts) } {
            libc::SIGHUP => {
                stop_all(&mut services, true);
                start_all(&mut services, true);
                sys::log(WHO, sys::INFO, "configuration applied");
            }
            libc::SIGTERM | libc::SIGINT => shutdown(&mut services, libc::RB_AUTOBOOT),
            libc::SIGUSR2 => shutdown(&mut services, libc::RB_POWER_OFF),
            _ => {}
        }
        for s in &mut services {
            if let Some(Ok(Some(status))) = s.child.as_mut().map(Child::try_wait) {
                s.child = None;
                sys::log(WHO, sys::WARN, &format!("{} exited ({status}), restarting", s.name));
                s.schedule();
            }
            if s.due.is_some_and(|d| d <= Instant::now()) {
                s.start();
            }
        }
        // Services spawn no processes of their own, so nothing else needs reaping.
    }
}
