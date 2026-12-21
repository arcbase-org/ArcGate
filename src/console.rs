//! Local console. Physical access is administrative access, as on OpenWrt.

use crate::config::{fmt_mac, Config, FILES};
use crate::uci::{Doc, Value};
use crate::wan::WanState;
use crate::{dhcpd, http, sys};
use std::fs;
use std::io::{self, BufRead, Write};
use std::os::fd::AsRawFd;

const HELP: &str = "\
status                           uplink, memory, connections
leases                           DHCP leases
connections                      tracked connections ([OFFLOAD] = fast path)
show [file]                      configuration (network dhcp firewall system)
set file.section.option=value    change an option, e.g. network.lan.ipaddr=10.0.0.1
add_list file.section.option=v   append to a list
delete file.section[.option]     remove an option or a section
apply                            restart services with the saved configuration
log                              service messages
passwd <password>                set the web password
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
    Config::load(sys::CONF, Some((file, &new)))?;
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
    match w.ip {
        Some(ip) => println!("wan   {ip}/{} via {}  dns {:?}", w.prefix, w.gateway.map(|g| g.to_string()).unwrap_or_default(), w.dns),
        None => println!("wan   down"),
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
    for f in [&format!("{}/blocklist", sys::CONF), "/data/leases", "/data/auth"] {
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
            for l in dhcpd::active() {
                println!("{:15} {} {:>6}s {}", l.ip, fmt_mac(&l.mac), l.expires - sys::uptime(), l.name);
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
        "passwd" if arg.len() >= 8 => http::set_password(arg).map_err(text)?,
        "passwd" => return Err("use at least 8 characters".into()),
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
