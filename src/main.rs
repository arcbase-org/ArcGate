//! ArcGate: every userspace component of the router in one static binary.
//!
//! `/init` runs as PID 1 and re-executes itself once per service, so services
//! share their code pages but crash (and get restarted) independently.

mod config;
mod console;
mod dhcp;
mod dhcpd;
mod dns;
mod http;
mod init;
mod install;
mod ip6;
mod monitor;
mod netd;
mod netlink;
mod nft;
mod pppoe;
mod rad;
mod sys;
mod timed;
mod uci;
mod wan;
mod wlan;

fn main() {
    let arg = std::env::args().nth(1);
    // PID 1 blocks the signals it collects, and children inherit that mask.
    sys::unblock_signals();
    let result = match arg.as_deref() {
        None if std::process::id() == 1 => init::run(),
        Some("netd") => netd::run(),
        Some("dhcpd") => dhcpd::run(),
        Some("dnsd") => dns::run(),
        Some("httpd") => http::run(),
        Some("timed") => timed::run(),
        Some("rad") => rad::run(),
        Some("wlan") => wlan::run(),
        Some("screen") => console::run("/dev/tty1"),
        Some("serial") => console::run(&console::serial_device()),
        Some("check") => check(std::env::args().nth(2)),
        // Also handy on a development machine, against its own interfaces.
        Some("monitor") => monitor::run(),
        _ => {
            eprintln!("arcgate {}\nusage: arcgate check <config-dir> | arcgate monitor", env!("CARGO_PKG_VERSION"));
            std::process::exit(2);
        }
    };
    if let Err(e) = result {
        sys::log(arg.as_deref().unwrap_or("init"), sys::ERR, &format!("fatal: {e}"));
        std::process::exit(1);
    }
}

/// Validate a config directory on a development machine.
fn check(dir: Option<String>) -> std::io::Result<()> {
    let dir = dir.unwrap_or_else(|| "config".into());
    match config::Config::load(&dir, &[]) {
        Ok(_) => println!("{dir}: ok"),
        Err(e) => {
            eprintln!("{dir}: {e}");
            std::process::exit(1);
        }
    }
    Ok(())
}
