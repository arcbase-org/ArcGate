//! Local console. Physical access is administrative access, as on OpenWrt.

use crate::config::{fmt_mac, Config, FILES};
use crate::uci::{Doc, Value};
use crate::wan::WanState;
use crate::{dhcpd, http, ip6, monitor, sys, wlan};
use std::fs;
use std::io::{self, BufRead, Write};
use std::os::fd::AsRawFd;

const HELP: &str = "\
status                           uplink, memory, connections
monitor                          live full-screen view: traffic, services, leases, log
follow                           print log messages as they arrive (any key stops)
dmesg                            the whole kernel log
leases                           DHCP leases
connections                      tracked connections ([OFFLOAD] = fast path)
show [file]                      configuration (network dhcp firewall system wireless)
set file.section.option=value    change an option, e.g. network.lan.ipaddr=10.0.0.1
add_list file.section.option=v   append to a list
delete file.section[.option]     remove an option or a section
apply                            restart services with the saved configuration
log                              service messages
passwd <password>                set the web password
install [disk]                   copy the running system to another disk
factory-reset                    delete configuration, leases and password, then reboot
reboot | poweroff
Sections are named (network.wan) or positional (firewall.@redirect[0]).";

type R = Result<(), String>;

fn text<E: ToString>(e: E) -> String {
    e.to_string()
}

fn edit(file: &str, f: impl FnOnce(&mut Doc) -> R) -> R {
    if !FILES.iter().any(|(n, _)| *n == file) {
        return Err(format!("no such file: {file}"));
    }
    let path = format!("{}/{file}", sys::CONF);
    let mut doc = Doc::parse(&fs::read_to_string(&path).map_err(text)?)?;
    f(&mut doc)?;
    let new = doc.to_string();
    Config::load(sys::CONF, &[(file, &new)])?;
    sys::write_atomic(&path, new.as_bytes(), 0o600, true).map_err(text)?;
    println!("saved; run 'apply' to activate");
    Ok(())
}

fn set(arg: &str, append: bool) -> R {
    let usage = "expected file.section.option=value";
    let (path, value) = arg.split_once('=').ok_or(usage)?;
    let mut p = path.splitn(3, '.');
    let (Some(file), Some(sec), Some(opt)) = (p.next(), p.next(), p.next()) else { return Err(usage.into()) };
    let value = value.trim_matches(|c| c == '\'' || c == '"').to_string();
    edit(file, |d| {
        let s = d.select(sec).ok_or(format!("no such section: {sec}"))?;
        let v = if append {
            let mut l = s.list(opt);
            l.push(value);
            Value::List(l)
        } else {
            Value::One(value)
        };
        s.set(opt, v);
        Ok(())
    })
}

fn delete(arg: &str) -> R {
    let mut p = arg.splitn(3, '.');
    let (Some(file), Some(sec)) = (p.next(), p.next()) else { return Err("expected file.section[.option]".into()) };
    let opt = p.next();
    edit(file, |d| {
        let s = d.select(sec).ok_or(format!("no such section: {sec}"))?;
        match opt {
            Some(o) => s.options.retain(|(k, _)| k != o),
            None => {
                let target = s as *const _;
                d.0.retain(|s| !std::ptr::eq(s, target));
            }
        }
        Ok(())
    })
}

fn status() {
    let (c, w) = (Config::load_or_default("console"), WanState::read());
    let up = sys::uptime();
    let num = |p: &str| sys::read_trim(p).unwrap_or_default();
    println!("{} | arcgate {} | up {}h{:02}m{:02}s", c.hostname, env!("CARGO_PKG_VERSION"), up / 3600, up / 60 % 60, up % 60);
    println!("lan   {}/{}  http://{}/", c.lan_ip, c.lan_prefix, c.lan_ip);
    if let Some(g) = &c.guest {
        println!("guest {}/{}  leases {}", g.ip, g.prefix, dhcpd::active_guests().len());
    }
    for r in wlan::states(&c) {
        println!("wifi  {} ({}) {}  channel {}  clients {}  [{}]", r.name, r.phy, r.state, r.channel, r.stations.len(), r.ssids.join(", "));
    }
    match w.ip {
        Some(ip) => println!("wan   {ip}/{} via {}  dns {:?}", w.prefix, w.gateway.map(|g| g.to_string()).unwrap_or_default(), w.dns),
        None => println!("wan   down  {}", sys::read_trim(crate::pppoe::STATUS_FILE).unwrap_or_default()),
    }
    if c.ipv6 && ip6::supported() {
        match ip6::State::read().prefix {
            Some((p, l)) => println!("ipv6  {p}/{l} for the local networks"),
            None => println!("ipv6  no prefix from the provider"),
        }
    }
    println!("conns {}/{}", num("/proc/sys/net/netfilter/nf_conntrack_count"), num("/proc/sys/net/netfilter/nf_conntrack_max"));
    for l in fs::read_to_string("/proc/meminfo").unwrap_or_default().lines().take(3) {
        println!("{l}");
    }
}

fn show_log() {
    let mut b = vec![0u8; 1 << 20];
    // SYSLOG_ACTION_READ_ALL
    let n = unsafe { libc::klogctl(3, b.as_mut_ptr().cast(), b.len() as i32) }.max(0) as usize;
    for l in String::from_utf8_lossy(&b[..n]).lines().filter(|l| l.contains("arcgate[")) {
        println!("{}", l.split_once('>').map_or(l, |(_, r)| r));
    }
}

fn factory_reset() -> R {
    for (n, _) in FILES {
        let _ = fs::remove_file(format!("{}/{n}", sys::CONF));
    }
    for f in [&format!("{}/blocklist", sys::CONF), "/data/leases", "/data/leases-guest", "/data/auth"] {
        let _ = fs::remove_file(f);
    }
    sys::kill(1, libc::SIGTERM).map_err(text)
}

fn command(line: &str) -> R {
    let (cmd, arg) = line.split_once(' ').map_or((line, ""), |(c, a)| (c, a.trim()));
    match cmd {
        "" => {}
        "help" | "?" => println!("{HELP}"),
        "status" => status(),
        "leases" => {
            for (net, leases) in [("", dhcpd::active()), ("  (guest)", dhcpd::active_guests())] {
                for l in leases {
                    println!("{:15} {} {:>6}s {}{net}", l.ip, fmt_mac(&l.mac), l.expires - sys::uptime(), l.name);
                }
            }
        }
        "connections" => print!("{}", fs::read_to_string("/proc/net/nf_conntrack").map_err(text)?),
        "show" => {
            for (n, _) in FILES.iter().filter(|(n, _)| arg.is_empty() || *n == arg) {
                println!("# {n}\n{}", fs::read_to_string(format!("{}/{n}", sys::CONF)).map_err(text)?);
            }
        }
        "set" => set(arg, false)?,
        "add_list" => set(arg, true)?,
        "delete" => delete(arg)?,
        "apply" => sys::kill(1, libc::SIGHUP).map_err(text)?,
        "log" => show_log(),
        "monitor" | "top" => monitor::run().map_err(text)?,
        "follow" => monitor::follow().map_err(text)?,
        "dmesg" => monitor::dmesg().map_err(text)?,
        "passwd" if arg.len() >= 8 => http::set_password(arg).map_err(text)?,
        "passwd" => return Err("use at least 8 characters".into()),
        "install" => crate::install::run(arg)?,
        "factory-reset" if arg == "yes" => factory_reset()?,
        "factory-reset" => println!("this erases all settings; type 'factory-reset yes' to confirm"),
        "reboot" => sys::kill(1, libc::SIGTERM).map_err(text)?,
        "poweroff" => sys::kill(1, libc::SIGUSR2).map_err(text)?,
        _ => return Err(format!("unknown command '{cmd}', try 'help'")),
    }
    Ok(())
}

fn sleep_forever() -> ! {
    loop {
        std::thread::park();
    }
}

/// The serial port the kernel uses as its console (the last `console=ttyS..`
/// on the command line, as for the kernel), so the prompt follows it.
pub fn serial_device() -> String {
    serial_from_cmdline(&fs::read_to_string("/proc/cmdline").unwrap_or_default())
}

fn serial_from_cmdline(cmdline: &str) -> String {
    let port = cmdline
        .split_whitespace()
        .filter_map(|a| a.strip_prefix("console="))
        .map(|c| c.split(',').next().unwrap_or(""))
        .rfind(|d| d.starts_with("ttyS") && d.len() > 4 && d[4..].bytes().all(|b| b.is_ascii_digit()));
    format!("/dev/{}", port.unwrap_or("ttyS0"))
}

pub fn run(path: &str) -> io::Result<()> {
    let Ok(tty) = fs::OpenOptions::new().read(true).write(true).open(path) else {
        // Not present on this machine; exiting would only get us restarted.
        sleep_forever();
    };
    unsafe {
        libc::setsid();
        for fd in 0..3 {
            sys::cvt(libc::dup2(tty.as_raw_fd(), fd))?;
        }
        // Ctrl-C at the prompt should not kill the session.
        libc::signal(libc::SIGINT, libc::SIG_IGN);
    }
    println!("\nArcGate {} - type 'help'", env!("CARGO_PKG_VERSION"));
    let mut lines = io::stdin().lock().lines();
    loop {
        print!("arcgate> ");
        io::stdout().flush()?;
        match lines.next() {
            Some(Ok(l)) => {
                if let Err(e) = command(l.trim()) {
                    println!("error: {e}");
                }
            }
            _ => sleep_forever(), // a serial port nobody wired up reads as EIO
        }
    }
}

#[cfg(test)]
mod tests {
    use super::serial_from_cmdline as port;

    #[test]
    fn serial_port_follows_kernel_console() {
        assert_eq!(port("console=tty0 console=ttyS0,115200 quiet"), "/dev/ttyS0");
        assert_eq!(port("console=ttyS1,115200n8"), "/dev/ttyS1");
        assert_eq!(port("console=ttyS0 console=ttyS2,9600"), "/dev/ttyS2");
        assert_eq!(port("console=tty0"), "/dev/ttyS0");
        assert_eq!(port("console=ttyS../../x console=ttyS"), "/dev/ttyS0");
        assert_eq!(port(""), "/dev/ttyS0");
    }
}
