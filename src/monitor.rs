//! Live views for a text terminal, written for the serial port of a router
//! without a screen: `monitor` is a full-screen dashboard, `follow` and
//! `dmesg` stream the kernel log.
//!
//! Serial links are slow (115200 baud is about 11 KB/s) and say nothing about
//! the size of the terminal at the other end, so the dashboard asks the
//! terminal for its size, sends only the lines that changed, and uses nothing
//! beyond plain ASCII and the ANSI escapes every terminal emulator knows.

use crate::config::{fmt_mac, Config};
use crate::wan::WanState;
use crate::{dhcpd, init, sys};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_secs(1);
/// Repaint everything now and then: kernel messages may have scribbled over the screen.
const REPAINT: Duration = Duration::from_secs(15);
const LOG_KEEP: usize = 2000;
const STDIN: RawFd = 0;

// ---------------------------------------------------------------- terminal

/// Raw input for the lifetime of the value; output processing stays on, so
/// `\n` still returns the carriage.
struct Raw {
    saved: libc::termios,
}

impl Raw {
    fn new() -> io::Result<Raw> {
        let mut t: libc::termios = unsafe { std::mem::zeroed() };
        sys::cvt(unsafe { libc::tcgetattr(STDIN, &mut t) })?;
        let saved = t;
        t.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG | libc::IEXTEN);
        t.c_iflag &= !(libc::ICRNL | libc::IXON | libc::INLCR);
        t.c_cc[libc::VMIN] = 0;
        t.c_cc[libc::VTIME] = 0;
        sys::cvt(unsafe { libc::tcsetattr(STDIN, libc::TCSANOW, &t) })?;
        Ok(Raw { saved })
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        unsafe {
            // Leftovers of escape sequences must not end up on the command line.
            libc::tcflush(STDIN, libc::TCIFLUSH);
            libc::tcsetattr(STDIN, libc::TCSANOW, &self.saved);
        }
    }
}

/// Keeps the kernel from printing on the console while a view owns the
/// screen; the views show those messages themselves.
struct QuietConsole(Option<i32>);

impl QuietConsole {
    fn new() -> QuietConsole {
        let old = sys::read_trim("/proc/sys/kernel/printk").and_then(|s| s.split_whitespace().next()?.parse().ok());
        if old.is_some() {
            // SYSLOG_ACTION_CONSOLE_LEVEL: emergencies only.
            unsafe { libc::klogctl(8, std::ptr::null_mut(), 1) };
        }
        QuietConsole(old)
    }
}

impl Drop for QuietConsole {
    fn drop(&mut self) {
        if let Some(l) = self.0 {
            unsafe { libc::klogctl(8, std::ptr::null_mut(), l) };
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Key {
    Char(u8),
    Up,
    Down,
    PgUp,
    PgDn,
    Home,
    End,
    Esc,
}

fn parse_keys(b: &[u8]) -> Vec<Key> {
    let mut keys = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != 0x1b {
            keys.push(Key::Char(b[i]));
            i += 1;
            continue;
        }
        // CSI or SS3 sequence: ESC [ params final, or ESC O final.
        if i + 1 < b.len() && (b[i + 1] == b'[' || b[i + 1] == b'O') {
            let start = i + 2;
            let mut j = start;
            while j < b.len() && !(0x40..=0x7e).contains(&b[j]) {
                j += 1;
            }
            if j < b.len() {
                keys.extend(match (&b[start..j], b[j]) {
                    (_, b'A') => Some(Key::Up),
                    (_, b'B') => Some(Key::Down),
                    (_, b'H') | (b"1" | b"7", b'~') => Some(Key::Home),
                    (_, b'F') | (b"4" | b"8", b'~') => Some(Key::End),
                    (b"5", b'~') => Some(Key::PgUp),
                    (b"6", b'~') => Some(Key::PgDn),
                    _ => None,
                });
                i = j + 1;
                continue;
            }
        }
        keys.push(Key::Esc);
        i += 1;
    }
    keys
}

fn read_input(timeout: Duration) -> io::Result<Vec<u8>> {
    let ms = timeout.as_millis().min(i32::MAX as u128) as i32;
    if !sys::poll(&[STDIN], ms)?[0] {
        return Ok(Vec::new());
    }
    let mut b = [0u8; 64];
    let n = unsafe { libc::read(STDIN, b.as_mut_ptr().cast(), b.len()) };
    match n {
        n if n > 0 => Ok(b[..n as usize].to_vec()),
        // Hang-up or a port nobody wired up: nobody is watching any more.
        0 => Err(io::ErrorKind::UnexpectedEof.into()),
        _ => match io::Error::last_os_error() {
            e if e.kind() == io::ErrorKind::Interrupted || e.kind() == io::ErrorKind::WouldBlock => Ok(Vec::new()),
            e => Err(e),
        },
    }
}

/// Answer to "report cursor position": `ESC [ rows ; cols R`.
fn parse_cpr(b: &[u8]) -> Option<(usize, usize)> {
    let s = std::str::from_utf8(b).ok()?;
    let s = &s[s.rfind("\x1b[")? + 2..];
    let (r, c) = s.strip_suffix('R').or_else(|| s.split_once('R').map(|(a, _)| a))?.split_once(';')?;
    Some((r.parse().ok()?, c.parse().ok()?))
}

/// Rows and columns. A serial line has no window size, so ask the terminal:
/// move the cursor far right and down, and have it report where it ended up.
fn term_size(ask: bool) -> (usize, usize) {
    let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
    let known = unsafe { libc::ioctl(STDIN, libc::TIOCGWINSZ, &mut ws) } == 0 && ws.ws_row > 0 && ws.ws_col > 0;
    let mut size = known.then_some((ws.ws_row as usize, ws.ws_col as usize));
    if ask || size.is_none() {
        let mut out = io::stdout().lock();
        let _ = out.write_all(b"\x1b7\x1b[999;999H\x1b[6n\x1b8");
        let _ = out.flush();
        let deadline = Instant::now() + Duration::from_millis(400);
        let mut got = Vec::new();
        while !got.contains(&b'R') {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match read_input(left) {
                Ok(b) => got.extend(b),
                Err(_) => break,
            }
        }
        if let Some(s) = parse_cpr(&got) {
            size = Some(s);
        }
    }
    let (r, c) = size.unwrap_or((24, 80));
    (r.clamp(8, 200), c.clamp(40, 300))
}

// ---------------------------------------------------------------- screen

#[derive(Clone, Copy, Debug, PartialEq)]
enum Style {
    Plain,
    Bold,
    Warn,
    Err,
    Bar,
}

#[derive(Clone, Debug, PartialEq)]
struct Line {
    text: String,
    style: Style,
}

fn line(style: Style, text: impl Into<String>) -> Line {
    Line { text: text.into(), style }
}

/// Printable ASCII only, cut or padded to the width of the terminal.
fn fit(s: &str, width: usize, pad: bool) -> String {
    let mut out: String = s.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).take(width).collect();
    if pad {
        let n = out.len();
        out.extend(std::iter::repeat_n(' ', width - n));
    }
    out
}

/// Escape sequences that turn `old` into `new` on the terminal.
fn diff(old: &[Line], new: &[Line], width: usize) -> String {
    let mut out = String::new();
    for (row, l) in new.iter().enumerate() {
        if old.get(row) == Some(l) {
            continue;
        }
        let sgr = match l.style {
            Style::Plain => "",
            Style::Bold => "\x1b[1m",
            Style::Warn => "\x1b[33m",
            Style::Err => "\x1b[1;31m",
            Style::Bar => "\x1b[7m",
        };
        let pad = l.style == Style::Bar;
        out += &format!("\x1b[{};1H{sgr}{}\x1b[0m\x1b[K", row + 1, fit(&l.text, width, pad));
    }
    out
}

// ---------------------------------------------------------------- formatting

fn human(n: f64, unit: &str) -> String {
    let mut v = n;
    for p in ["", "k", "M", "G", "T"] {
        if v < 999.5 {
            return if p.is_empty() { format!("{v:.0} {unit}") } else { format!("{v:.1} {p}{unit}") };
        }
        v /= 1000.0;
    }
    format!("{v:.0} P{unit}")
}

fn bytes(n: u64) -> String {
    let mut v = n as f64;
    for p in ["B", "KiB", "MiB", "GiB", "TiB"] {
        if v < 1023.5 {
            return if p == "B" { format!("{v:.0} B") } else { format!("{v:.1} {p}") };
        }
        v /= 1024.0;
    }
    format!("{v:.0} PiB")
}

fn duration(s: u64) -> String {
    match s {
        0..=59 => format!("{s}s"),
        60..=3599 => format!("{}m{:02}s", s / 60, s % 60),
        3600..=86399 => format!("{}h{:02}m", s / 3600, s / 60 % 60),
        _ => format!("{}d{:02}h", s / 86400, s / 3600 % 24),
    }
}

fn clock() -> String {
    let t = unsafe { libc::time(std::ptr::null_mut()) };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::gmtime_r(&t, &mut tm) };
    if tm.tm_year + 1900 < 2024 {
        return "clock not set".into();
    }
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)
}

// ---------------------------------------------------------------- kernel log

#[derive(Clone, Debug, PartialEq)]
pub struct Record {
    /// syslog facility << 3 | level
    prio: u8,
    usec: u64,
    msg: String,
}

impl Record {
    fn level(&self) -> u8 {
        self.prio & 7
    }

    /// Written by an ArcGate service rather than by the kernel.
    fn ours(&self) -> bool {
        self.prio >> 3 == 3 && self.msg.starts_with("arcgate[")
    }

    fn style(&self) -> Style {
        match self.level() {
            0..=3 => Style::Err,
            4 => Style::Warn,
            _ => Style::Plain,
        }
    }

    fn text(&self) -> String {
        format!("[{:5}.{:06}] {}", self.usec / 1_000_000, self.usec % 1_000_000, self.msg)
    }
}

/// One `/dev/kmsg` record: `prio,seq,usec,flags[,...];message`, followed by
/// optional ` KEY=value` lines.
fn parse_kmsg(r: &str) -> Option<Record> {
    let (head, rest) = r.split_once(';')?;
    let mut h = head.split(',');
    let prio = h.next()?.parse::<u32>().ok()?.min(255) as u8;
    let usec = h.nth(1)?.parse().ok()?;
    let msg = rest.lines().next().unwrap_or("");
    let msg = msg.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    Some(Record { prio, usec, msg })
}

/// Reader of the kernel log that never blocks.
struct Kmsg(OwnedFd);

impl Kmsg {
    fn open() -> io::Result<Kmsg> {
        let fd = sys::cvt(unsafe { libc::open(c"/dev/kmsg".as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC) })?;
        Ok(Kmsg(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    /// Everything that arrived since the last call.
    fn drain(&self) -> Vec<Record> {
        let mut out = Vec::new();
        let mut b = vec![0u8; 8192];
        loop {
            let n = unsafe { libc::read(self.0.as_raw_fd(), b.as_mut_ptr().cast(), b.len()) };
            if n > 0 {
                out.extend(parse_kmsg(&String::from_utf8_lossy(&b[..n as usize])));
                continue;
            }
            // EPIPE: records were overwritten before we read them; the next read resumes.
            if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EPIPE) {
                continue;
            }
            return out; // EAGAIN: caught up
        }
    }
}

// ---------------------------------------------------------------- samples

#[derive(Clone, Debug, Default)]
struct Nic {
    name: String,
    rx: u64,
    tx: u64,
    rx_drop: u64,
    tx_drop: u64,
}

struct Sample {
    at: Instant,
    /// (busy, total) jiffies over all CPUs
    cpu: (u64, u64),
    nics: Vec<Nic>,
}

fn cpu_times(stat: &str) -> (u64, u64) {
    let Some(l) = stat.lines().find(|l| l.starts_with("cpu ")) else { return (0, 0) };
    let v: Vec<u64> = l.split_whitespace().skip(1).filter_map(|n| n.parse().ok()).collect();
    let total: u64 = v.iter().take(8).sum();
    // idle + iowait
    let idle = v.get(3).copied().unwrap_or(0) + v.get(4).copied().unwrap_or(0);
    (total - idle.min(total), total)
}

fn num(path: &str) -> u64 {
    sys::read_trim(path).and_then(|s| s.parse().ok()).unwrap_or(0)
}

fn interfaces() -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n != "lo")
        .collect();
    v.sort_by_key(|n| (n.starts_with("br-"), n.len(), n.clone()));
    v
}

fn sample() -> Sample {
    let nics = interfaces()
        .into_iter()
        .map(|name| {
            let s = |f: &str| num(&format!("/sys/class/net/{name}/statistics/{f}"));
            Nic { rx: s("rx_bytes"), tx: s("tx_bytes"), rx_drop: s("rx_dropped"), tx_drop: s("tx_dropped"), name }
        })
        .collect();
    Sample { at: Instant::now(), cpu: cpu_times(&fs::read_to_string("/proc/stat").unwrap_or_default()), nics }
}

struct Proc {
    pid: u32,
    age: u64,
    rss_kb: u64,
}

/// Field `n` (1-based, as in proc(5)) of `/proc/<pid>/stat`.
fn stat_field(stat: &str, n: usize) -> Option<u64> {
    // The command name may contain spaces and parentheses; fields resume after the last ')'.
    stat[stat.rfind(')')? + 1..].split_whitespace().nth(n.checked_sub(3)?)?.parse().ok()
}

/// Running ArcGate services, found by the arguments init started them with.
fn services() -> Vec<(String, Proc)> {
    let tick = unsafe { libc::sysconf(libc::_SC_CLK_TCK) }.max(1) as u64;
    let page_kb = (unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) / 1024) as u64;
    let now = sys::uptime();
    let mut out = Vec::new();
    for e in fs::read_dir("/proc").into_iter().flatten().flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|p| p.parse::<u32>().ok()) else { continue };
        let Ok(cmd) = fs::read(e.path().join("cmdline")) else { continue };
        let mut args = cmd.split(|&b| b == 0);
        if args.next() != Some(b"/init") {
            continue;
        }
        let Some(name) = args.next().and_then(|a| std::str::from_utf8(a).ok()) else { continue };
        if !init::SERVICES.contains(&name) {
            continue;
        }
        let stat = fs::read_to_string(e.path().join("stat")).unwrap_or_default();
        let started = stat_field(&stat, 22).unwrap_or(0) / tick;
        let rss_kb = stat_field(&stat, 24).unwrap_or(0) * page_kb;
        out.push((name.to_string(), Proc { pid, age: now.saturating_sub(started), rss_kb }));
    }
    out
}

fn meminfo() -> (u64, u64) {
    let m = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let get = |k: &str| m.lines().find_map(|l| l.strip_prefix(k)?.split_whitespace().next()?.parse::<u64>().ok()).unwrap_or(0);
    (get("MemTotal:"), get("MemAvailable:"))
}

/// One line of /proc/net/nf_conntrack, shortened to what fits a terminal.
fn conntrack_line(l: &str) -> Option<String> {
    let w: Vec<&str> = l.split_whitespace().collect();
    let proto = *w.get(2)?;
    let state = w.get(5).filter(|s| s.chars().all(|c| c.is_ascii_uppercase() || c == '_')).copied().unwrap_or("");
    let first = |k: &str| w.iter().find_map(|f| f.strip_prefix(k)).unwrap_or("-");
    let flags: Vec<&str> = w.iter().filter(|f| f.starts_with('[')).copied().collect();
    let to = format!("{}:{}", first("dst="), first("dport="));
    Some(format!(
        "{proto:5} {:>21} -> {to:21} {state:12} {:>9} {}",
        format!("{}:{}", first("src="), first("sport=")),
        bytes(first("bytes=").parse().unwrap_or(0)),
        flags.join(" ")
    ))
}

// ---------------------------------------------------------------- dashboard

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Overview,
    Interfaces,
    Leases,
    Connections,
    Log,
}

struct Monitor {
    page: Page,
    scroll: usize,
    all_log: bool,
    log: VecDeque<Record>,
    kmsg: Option<Kmsg>,
    prev: Sample,
    cur: Sample,
    exits: Vec<(String, usize)>,
}

impl Monitor {
    fn ingest(&mut self) {
        let Some(k) = &self.kmsg else { return };
        for r in k.drain() {
            if let Some(rest) = r.msg.strip_prefix("arcgate[init]: ") {
                if let Some((name, _)) = rest.split_once(" exited") {
                    match self.exits.iter_mut().find(|(n, _)| n == name) {
                        Some(e) => e.1 += 1,
                        None => self.exits.push((name.to_string(), 1)),
                    }
                }
            }
            if self.log.len() == LOG_KEEP {
                self.log.pop_front();
            }
            self.log.push_back(r);
        }
    }

    fn tick(&mut self) {
        self.prev = std::mem::replace(&mut self.cur, sample());
        self.ingest();
    }

    fn secs(&self) -> f64 {
        self.cur.at.duration_since(self.prev.at).as_secs_f64().max(0.001)
    }

    fn header(&self, c: &Config) -> Vec<Line> {
        let load = sys::read_trim("/proc/loadavg").unwrap_or_default();
        let load: Vec<&str> = load.split(' ').take(3).collect();
        let (busy, total) = (self.cur.cpu.0.saturating_sub(self.prev.cpu.0), self.cur.cpu.1.saturating_sub(self.prev.cpu.1));
        let cpu = (busy * 100).checked_div(total).map_or("   -".into(), |p| format!("{p:3}%"));
        let (mt, ma) = meminfo();
        let w = WanState::read();
        let dns = sys::read_trim(format!("{}/dns", sys::RUN)).unwrap_or_default();
        let mut d = dns.split(' ').filter(|n| !n.is_empty());
        let mut v = vec![
            line(
                Style::Bold,
                format!(
                    "{}  ArcGate {}  kernel {}  up {}  {}",
                    c.hostname,
                    env!("CARGO_PKG_VERSION"),
                    sys::read_trim("/proc/sys/kernel/osrelease").unwrap_or_default(),
                    duration(sys::uptime()),
                    clock()
                ),
            ),
            line(
                Style::Plain,
                format!(
                    "cpu {cpu}  load {}  mem {} used of {}  conntrack {}/{}  dns cache hits {} misses {}",
                    load.join(" "),
                    bytes((mt - ma.min(mt)) * 1024),
                    bytes(mt * 1024),
                    num("/proc/sys/net/netfilter/nf_conntrack_count"),
                    num("/proc/sys/net/netfilter/nf_conntrack_max"),
                    d.next().unwrap_or("-"),
                    d.next().unwrap_or("-"),
                ),
            ),
        ];
        v.push(match w.ip {
            Some(ip) => {
                let dns: Vec<_> = w.dns.iter().map(|d| d.to_string()).collect();
                let gw = w.gateway.map(|g| g.to_string()).unwrap_or("-".into());
                line(Style::Plain, format!("wan {} {ip}/{} via {gw}  dns {}", c.wan_iface(), w.prefix, dns.join(" ")))
            }
            None => {
                let ppp = sys::read_trim(crate::pppoe::STATUS_FILE).unwrap_or_default();
                let why = if ppp.is_empty() { "no address".to_string() } else { ppp };
                line(Style::Warn, format!("wan {} down: {why}", c.wan_dev))
            }
        });
        if let Some(g) = &c.guest {
            v.push(line(
                Style::Plain,
                format!("guest {} {}/{}  leases {}", sys::GUEST_BRIDGE, g.ip, g.prefix, dhcpd::active_guests().len()),
            ));
        }
        if let Some((p, l)) = crate::ip6::State::read().prefix {
            v.push(line(Style::Plain, format!("ipv6 {p}/{l} for the local networks")));
        }
        for r in crate::wlan::states(c) {
            let style = if r.state == "enabled" { Style::Plain } else { Style::Warn };
            v.push(line(
                style,
                format!("wifi {} {} channel {}  clients {}  {}", r.phy, r.state, r.channel, r.stations.len(), r.ssids.join(", ")),
            ));
        }
        v.push(line(
            Style::Plain,
            format!("lan {} {}/{}  http://{}/  leases {}", sys::BRIDGE, c.lan_ip, c.lan_prefix, c.lan_ip, dhcpd::active().len()),
        ));
        v
    }

    fn nic_table(&self, c: &Config) -> Vec<Line> {
        let mut v = vec![line(
            Style::Bold,
            format!(
                "{:10} {:6} {:5} {:>9} {:>12} {:>12} {:>11} {:>11} {:>7}",
                "IFACE", "ROLE", "LINK", "SPEED", "RX", "TX", "RX TOTAL", "TX TOTAL", "DROPS"
            ),
        )];
        let dt = self.secs();
        for n in &self.cur.nics {
            let p = |f: &str| format!("/sys/class/net/{}/{f}", n.name);
            let before = self.prev.nics.iter().find(|o| o.name == n.name).cloned().unwrap_or_else(|| n.clone());
            let rate = |a: u64, b: u64| human(a.saturating_sub(b) as f64 * 8.0 / dt, "b/s");
            let role = if n.name == c.wan_dev || n.name == c.wan_iface() || n.name == c.nic_of(&c.wan_dev) {
                "wan"
            } else if n.name == sys::GUEST_BRIDGE || c.guest.as_ref().is_some_and(|g| g.ports.contains(&n.name)) {
                "guest"
            } else if n.name == sys::BRIDGE {
                "bridge"
            } else if fs::exists(p("master")).unwrap_or(false) {
                "lan"
            } else {
                ""
            };
            let oper = sys::read_trim(p("operstate")).unwrap_or_default();
            let up = oper == "up" || (oper == "unknown" && num(&p("carrier")) == 1);
            let speed = sys::read_trim(p("speed")).and_then(|s| s.parse::<i64>().ok()).filter(|&s| s > 0);
            let speed = speed.map_or("-".into(), |s| if s >= 1000 { format!("{}G", s as f64 / 1000.0) } else { format!("{s}M") });
            let drops = n.rx_drop + n.tx_drop;
            v.push(line(
                if !up && !role.is_empty() { Style::Warn } else { Style::Plain },
                format!(
                    "{:10} {role:6} {:5} {speed:>9} {:>12} {:>12} {:>11} {:>11} {drops:>7}",
                    n.name,
                    if up { "up" } else { "down" },
                    rate(n.rx, before.rx),
                    rate(n.tx, before.tx),
                    bytes(n.rx),
                    bytes(n.tx),
                ),
            ));
        }
        v
    }

    fn service_table(&self) -> Vec<Line> {
        let running = services();
        let mut v = vec![line(Style::Bold, format!("{:8} {:>6} {:>9} {:>10} {:>6}", "SERVICE", "PID", "UP", "MEMORY", "EXITS"))];
        for name in init::SERVICES {
            let exits = self.exits.iter().find(|(n, _)| n == name).map_or(0, |e| e.1);
            v.push(match running.iter().find(|(n, _)| n == name) {
                Some((_, p)) => line(
                    if exits > 0 { Style::Warn } else { Style::Plain },
                    format!("{name:8} {:>6} {:>9} {:>10} {exits:>6}", p.pid, duration(p.age), bytes(p.rss_kb * 1024)),
                ),
                None => line(Style::Err, format!("{name:8} {:>6} {:>9} {:>10} {exits:>6}", "-", "stopped", "-")),
            });
        }
        v
    }

    fn service_summary(&self) -> Line {
        let running = services();
        let mut bad = false;
        let parts: Vec<String> = init::SERVICES
            .iter()
            .map(|name| {
                let exits = self.exits.iter().find(|(n, _)| n == name).map_or(0, |e| e.1);
                let state = if !running.iter().any(|(n, _)| n == name) {
                    bad = true;
                    "DOWN".to_string()
                } else if exits > 0 {
                    bad = true;
                    format!("ok, {exits} restart{}", if exits == 1 { "" } else { "s" })
                } else {
                    "ok".into()
                };
                format!("{name} {state}")
            })
            .collect();
        line(if bad { Style::Warn } else { Style::Plain }, format!("services  {}", parts.join("  ")))
    }

    fn log_lines(&self, n: usize, from_end: usize) -> Vec<Line> {
        let shown: Vec<&Record> = self.log.iter().filter(|r| self.all_log || r.ours() || r.level() <= 4).collect();
        let end = shown.len().saturating_sub(from_end);
        shown[end.saturating_sub(n)..end].iter().map(|r| line(r.style(), r.text())).collect()
    }

    /// The scrollable part of a page: (title, lines).
    fn body(&self) -> (String, Vec<Line>) {
        match self.page {
            Page::Leases => {
                let now = sys::uptime();
                let mut l = dhcpd::active();
                l.sort_by_key(|l| u32::from(l.ip));
                let mut v = vec![line(Style::Bold, format!("{:15} {:17} {:>9}  {}", "ADDRESS", "MAC", "EXPIRES", "NAME"))];
                v.extend(l.iter().map(|l| {
                    line(
                        Style::Plain,
                        format!("{:15} {:17} {:>9}  {}", l.ip, fmt_mac(&l.mac), duration(l.expires.saturating_sub(now)), l.name),
                    )
                }));
                (format!("{} DHCP leases", l.len()), v)
            }
            Page::Connections => {
                let text = fs::read_to_string("/proc/net/nf_conntrack").unwrap_or_default();
                let mut v = vec![line(
                    Style::Bold,
                    format!("{:5} {:>21}    {:21} {:12} {:>9} {}", "PROTO", "FROM", "TO", "STATE", "SENT", "FLAGS"),
                )];
                v.extend(text.lines().filter_map(conntrack_line).map(|l| line(Style::Plain, l)));
                (format!("{} tracked connections ([OFFLOAD] = fast path)", v.len() - 1), v)
            }
            _ => (String::new(), Vec::new()),
        }
    }

    fn render(&self, rows: usize) -> Vec<Line> {
        let c = Config::load_or_default("monitor");
        let mut v = self.header(&c);
        v.push(line(Style::Plain, ""));
        let room = |v: &Vec<Line>| (rows - 1).saturating_sub(v.len());
        match self.page {
            Page::Overview => {
                v.extend(self.nic_table(&c));
                v.push(line(Style::Plain, ""));
                v.push(self.service_summary());
                v.push(line(Style::Plain, ""));
                let n = room(&v).saturating_sub(1);
                if n > 0 {
                    v.push(line(Style::Bold, "recent messages (g: full log)"));
                    v.extend(self.log_lines(n, 0));
                }
            }
            Page::Interfaces => {
                v.extend(self.nic_table(&c));
                v.push(line(Style::Plain, ""));
                v.extend(self.service_table());
            }
            Page::Log => {
                let what = if self.all_log { "all kernel messages" } else { "ArcGate messages, kernel warnings and errors" };
                let at = if self.scroll == 0 { "following".to_string() } else { format!("{} lines up", self.scroll) };
                v.push(line(Style::Bold, format!("{what}, {at} (a: toggle all)")));
                let n = room(&v);
                v.extend(self.log_lines(n, self.scroll));
            }
            Page::Leases | Page::Connections => {
                let (title, body) = self.body();
                v.push(line(Style::Bold, title));
                let mut body = body.into_iter();
                v.extend(body.next()); // column headings stay put
                let n = room(&v);
                v.extend(body.skip(self.scroll).take(n));
            }
        }
        v.truncate(rows - 1);
        v.resize(rows - 1, line(Style::Plain, ""));
        let tabs = [
            (Page::Overview, "o overview"),
            (Page::Interfaces, "i interfaces"),
            (Page::Leases, "l leases"),
            (Page::Connections, "c connections"),
            (Page::Log, "g log"),
        ];
        let tabs: Vec<String> = tabs.iter().map(|(p, t)| if *p == self.page { format!("[{t}]") } else { format!(" {t} ") }).collect();
        v.push(line(Style::Bar, format!("{} | arrows scroll  r redraw  q quit", tabs.join(""))));
        v
    }

    fn key(&mut self, k: Key, rows: usize) -> bool {
        let page = rows.saturating_sub(8).max(1);
        let log = self.page == Page::Log;
        let go = |p: Page, m: &mut Monitor| {
            m.page = p;
            m.scroll = 0;
        };
        match k {
            Key::Char(b'q' | b'Q' | 3 | 4) | Key::Esc => return false,
            Key::Char(b'o' | b'1') => go(Page::Overview, self),
            Key::Char(b'i' | b'2') => go(Page::Interfaces, self),
            Key::Char(b'l' | b'3') => go(Page::Leases, self),
            Key::Char(b'c' | b'4') => go(Page::Connections, self),
            Key::Char(b'g' | b'5') => go(Page::Log, self),
            Key::Char(b'a') => self.all_log = !self.all_log,
            // In the log, "up" means older; elsewhere, further down the list.
            Key::Up | Key::Char(b'k') if log => self.scroll += 1,
            Key::Down | Key::Char(b'j') if log => self.scroll = self.scroll.saturating_sub(1),
            Key::PgUp if log => self.scroll += page,
            Key::PgDn | Key::Char(b' ') if log => self.scroll = self.scroll.saturating_sub(page),
            Key::Up | Key::Char(b'k') => self.scroll = self.scroll.saturating_sub(1),
            Key::Down | Key::Char(b'j') => self.scroll += 1,
            Key::PgUp => self.scroll = self.scroll.saturating_sub(page),
            Key::PgDn | Key::Char(b' ') => self.scroll += page,
            Key::Home => self.scroll = if log { self.log.len() } else { 0 },
            Key::End => self.scroll = 0,
            _ => {}
        }
        self.scroll = self.scroll.min(if log { self.log.len() } else { 100_000 });
        true
    }
}

/// The full-screen dashboard. Returns when the user presses q.
pub fn run() -> io::Result<()> {
    let _raw = Raw::new()?;
    let kmsg = Kmsg::open().ok();
    let first = sample();
    let mut m = Monitor {
        page: Page::Overview,
        scroll: 0,
        all_log: false,
        log: VecDeque::new(),
        kmsg,
        prev: Sample { at: first.at, cpu: first.cpu, nics: first.nics.clone() },
        cur: first,
        exits: Vec::new(),
    };
    m.ingest();
    let _quiet = QuietConsole::new();
    let (mut rows, mut cols) = term_size(true);
    let mut out = io::stdout().lock();
    let mut shown: Vec<Line> = Vec::new();
    let mut next_tick = Instant::now() + TICK;
    let mut repaint = Instant::now();
    let result = loop {
        if repaint <= Instant::now() {
            shown.clear();
            repaint = Instant::now() + REPAINT;
            out.write_all(b"\x1b[0m\x1b[?25l\x1b[H\x1b[2J")?;
        }
        let frame = m.render(rows);
        out.write_all(diff(&shown, &frame, cols).as_bytes())?;
        out.flush()?;
        shown = frame;

        let input = match read_input(next_tick.saturating_duration_since(Instant::now())) {
            Ok(i) => i,
            Err(e) => break Err(e),
        };
        let keys = parse_keys(&input);
        if keys.iter().any(|&k| k == Key::Char(b'r') || k == Key::Char(12)) {
            (rows, cols) = term_size(true);
            repaint = Instant::now();
        }
        if !keys.into_iter().all(|k| m.key(k, rows)) {
            break Ok(());
        }
        if next_tick <= Instant::now() {
            m.tick();
            next_tick += TICK;
            if next_tick < Instant::now() {
                next_tick = Instant::now() + TICK;
            }
        }
    };
    let _ = writeln!(out, "\x1b[0m\x1b[?25h\x1b[{rows};1H");
    let _ = out.flush();
    result
}

// ---------------------------------------------------------------- streams

fn print_record(out: &mut impl Write, r: &Record) -> io::Result<()> {
    let (on, off) = match r.style() {
        Style::Err => ("\x1b[1;31m", "\x1b[0m"),
        Style::Warn => ("\x1b[33m", "\x1b[0m"),
        _ => ("", ""),
    };
    writeln!(out, "{on}{}{off}", r.text())
}

/// The last `n` messages from ArcGate, and the kernel's warnings and errors,
/// one per line, oldest first: `level message`.
pub fn recent(n: usize) -> String {
    let all = Kmsg::open().map(|k| k.drain()).unwrap_or_default();
    let shown: Vec<_> = all.iter().filter(|r| r.ours() || r.level() <= 4).collect();
    shown[shown.len().saturating_sub(n)..].iter().map(|r| format!("{} {}\n", r.level(), r.text())).collect()
}

/// The whole kernel log, kernel and services alike.
pub fn dmesg() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for r in Kmsg::open()?.drain() {
        print_record(&mut out, &r)?;
    }
    Ok(())
}

/// Recent messages, then new ones as they arrive, until a key is pressed.
pub fn follow() -> io::Result<()> {
    let k = Kmsg::open()?;
    let _raw = Raw::new()?;
    let _quiet = QuietConsole::new();
    let mut out = io::stdout().lock();
    let old = k.drain();
    for r in &old[old.len().saturating_sub(20)..] {
        print_record(&mut out, r)?;
    }
    writeln!(out, "\x1b[2m-- following the log, press any key to stop --\x1b[0m")?;
    out.flush()?;
    loop {
        let ready = sys::poll(&[STDIN, k.0.as_raw_fd()], 60_000)?;
        for r in k.drain() {
            print_record(&mut out, &r)?;
        }
        out.flush()?;
        if ready[0] {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        use Key::*;
        assert_eq!(parse_keys(b"q"), [Char(b'q')]);
        assert_eq!(parse_keys(b"\x1b[A\x1b[B\x1bOA"), [Up, Down, Up]);
        assert_eq!(parse_keys(b"\x1b[5~\x1b[6~\x1b[1~\x1b[F"), [PgUp, PgDn, Home, End]);
        assert_eq!(parse_keys(b"\x1b"), [Esc]);
        assert_eq!(parse_keys(b"\x1b[1;5A"), [Up]);
        assert_eq!(parse_keys(b"\x1b[99Zx"), [Char(b'x')]);
        // Cut off mid-sequence: never panics.
        for i in 0..=6 {
            parse_keys(&b"\x1b[1;5A"[..i]);
        }
    }

    #[test]
    fn cursor_report() {
        assert_eq!(parse_cpr(b"\x1b[50;132R"), Some((50, 132)));
        assert_eq!(parse_cpr(b"junk\x1b[24;80Rq"), Some((24, 80)));
        assert_eq!(parse_cpr(b"\x1b[24;80"), None);
        assert_eq!(parse_cpr(b""), None);
    }

    #[test]
    fn kmsg_records() {
        let r = parse_kmsg("30,812,5140900,-;arcgate[netd]: wan up\n SUBSYSTEM=net\n").unwrap();
        assert_eq!(r, Record { prio: 30, usec: 5140900, msg: "arcgate[netd]: wan up".into() });
        assert!(r.ours() && r.level() == 6);
        assert_eq!(r.text(), "[    5.140900] arcgate[netd]: wan up");
        let k = parse_kmsg("4,1,20,-;e1000e: link down\x07").unwrap();
        assert!(!k.ours() && k.style() == Style::Warn && k.msg == "e1000e: link down ");
        assert_eq!(parse_kmsg("garbage"), None);
        assert_eq!(parse_kmsg("x,1,2,-;a"), None);
    }

    #[test]
    fn units() {
        assert_eq!(human(0.0, "b/s"), "0 b/s");
        assert_eq!(human(999.0, "b/s"), "999 b/s");
        assert_eq!(human(1_234_567.0, "b/s"), "1.2 Mb/s");
        assert_eq!(human(2.5e9, "b/s"), "2.5 Gb/s");
        assert_eq!(bytes(1023), "1023 B");
        assert_eq!(bytes(1536), "1.5 KiB");
        assert_eq!(bytes(5 << 30), "5.0 GiB");
        assert_eq!(duration(59), "59s");
        assert_eq!(duration(3 * 3600 + 7 * 60), "3h07m");
        assert_eq!(duration(2 * 86400 + 5 * 3600), "2d05h");
    }

    #[test]
    fn proc_files() {
        let stat = "cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 2 3 4\n";
        assert_eq!(cpu_times(stat), (150, 1000));
        assert_eq!(cpu_times(""), (0, 0));
        let s = "42 (we ird) name) S 1 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 1234 5000000 321 18446744073709551615";
        assert_eq!(stat_field(s, 3), None); // 'S' is not a number
        assert_eq!(stat_field(s, 4), Some(1));
        assert_eq!(stat_field(s, 22), Some(1234));
        assert_eq!(stat_field(s, 24), Some(321));
        assert_eq!(stat_field("garbage", 22), None);
        let ct = "ipv4     2 tcp      6 431999 ESTABLISHED src=192.168.1.100 dst=198.51.100.1 sport=40000 dport=8080 \
                  packets=5 bytes=500 src=198.51.100.1 dst=203.0.113.50 sport=8080 dport=40000 [OFFLOAD] mark=0 use=2";
        let l = conntrack_line(ct).unwrap();
        assert!(l.contains("192.168.1.100:40000 -> 198.51.100.1:8080") && l.contains("ESTABLISHED") && l.ends_with("[OFFLOAD]"), "{l}");
        let udp = conntrack_line("ipv4 2 udp 17 20 src=1.1.1.1 dst=2.2.2.2 sport=1 dport=53 [UNREPLIED] src=2.2.2.2").unwrap();
        assert!(udp.starts_with("udp ") && udp.contains("[UNREPLIED]"), "{udp}");
    }

    #[test]
    fn screen_updates() {
        assert_eq!(fit("abc\x1b[2Jdef", 6, false), "abc?[2");
        assert_eq!(fit("ab", 4, true), "ab  ");
        assert_eq!(fit("caff\u{e8}", 10, false), "caff?");
        let a = vec![line(Style::Plain, "one"), line(Style::Plain, "two")];
        let b = vec![line(Style::Plain, "one"), line(Style::Warn, "TWO")];
        assert_eq!(diff(&a, &a, 80), "");
        assert_eq!(diff(&a, &b, 80), "\x1b[2;1H\x1b[33mTWO\x1b[0m\x1b[K");
        assert_eq!(diff(&[], &a, 2).matches("\x1b[K").count(), 2);
    }
}
