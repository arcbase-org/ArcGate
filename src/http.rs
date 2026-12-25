//! Web interface and JSON API, reachable from the LAN only.

use crate::config::{self, fmt_mac, Config};
use crate::wan::WanState;
use crate::{dhcpd, ip6, monitor, sys, wlan};
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PAGE: &str = include_str!("../web/index.html");
const AUTH: &str = "/data/auth";
/// In RAM, root-only: logins survive an `apply` (which restarts us) but not a reboot.
const SESSIONS: &str = "/run/arcgate/sessions";
const MAX_BODY: u64 = 8 << 20;
const MAX_CONN: usize = 16;
const SESSION_SECS: u64 = 12 * 3600;
const PBKDF2_ROUNDS: u32 = 100_000;

pub fn json_str(s: &str) -> String {
    let mut o = String::with_capacity(s.len() + 2);
    o.push('"');
    for c in s.chars() {
        match c {
            '"' | '\\' => o.extend(['\\', c]),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn hash(password: &str, salt: &str) -> String {
    hex(&pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, 32>(password.as_bytes(), salt.as_bytes(), PBKDF2_ROUNDS))
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

pub fn set_password(p: &str) -> io::Result<()> {
    let salt = hex(&sys::random::<16>());
    sys::write_atomic(AUTH, format!("{salt} {}", hash(p, &salt)).as_bytes(), 0o600, true)
}

/// `None` until the owner has chosen a password.
fn stored_password() -> Option<(String, String)> {
    let s = sys::read_trim(AUTH)?;
    s.split_once(' ').map(|(a, b)| (a.into(), b.into()))
}

struct App {
    allowed_hosts: Vec<String>,
    /// Session token -> expiry (uptime).
    sessions: Mutex<HashMap<String, u64>>,
    /// Held while checking a password: guesses are strictly serial.
    login: Mutex<()>,
    active: AtomicUsize,
}

fn save_sessions(s: &HashMap<String, u64>) {
    let text: String = s.iter().map(|(t, e)| format!("{t} {e}\n")).collect();
    let _ = sys::write_atomic(SESSIONS, text.as_bytes(), 0o600, false);
}

fn load_sessions() -> HashMap<String, u64> {
    let text = fs::read_to_string(SESSIONS).unwrap_or_default();
    text.lines().filter_map(|l| l.split_once(' ')).filter_map(|(t, e)| Some((t.into(), e.parse().ok()?))).collect()
}

struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

struct Response {
    code: u16,
    kind: &'static str,
    body: String,
    cookie: Option<String>,
}

fn json(code: u16, body: impl Into<String>) -> Response {
    Response { code, kind: "application/json", body: body.into(), cookie: None }
}

fn error(code: u16, msg: &str) -> Response {
    json(code, format!("{{\"error\":{}}}", json_str(msg)))
}

fn ok() -> Response {
    json(200, "{\"ok\":true}")
}

fn read_request(s: &TcpStream) -> io::Result<Request> {
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    let mut r = BufReader::new(s.take(16 << 10));
    let mut line = String::new();
    r.read_line(&mut line)?;
    let mut w = line.split_whitespace();
    let (method, path) = (w.next().ok_or_else(bad)?.to_string(), w.next().ok_or_else(bad)?.to_string());
    let mut headers = HashMap::new();
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            return Err(bad());
        }
        if line.trim_end().is_empty() {
            break;
        }
        let (k, v) = line.split_once(':').ok_or_else(bad)?;
        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
    }
    let len: u64 = headers.get("content-length").map_or(Ok(0), |l| l.parse()).map_err(|_| bad())?;
    if len > MAX_BODY || headers.contains_key("transfer-encoding") {
        return Err(bad());
    }
    let buffered = r.buffer().len() as u64;
    r.get_mut().set_limit(len.saturating_sub(buffered));
    let mut body = Vec::new();
    r.take(len).read_to_end(&mut body)?;
    if (body.len() as u64) < len {
        return Err(bad());
    }
    Ok(Request { method, path, headers, body: String::from_utf8(body).map_err(|_| bad())? })
}

fn number(path: &str) -> u64 {
    sys::read_trim(path).and_then(|s| s.parse().ok()).unwrap_or(0)
}

/// Several files in one body, each `<name> <bytes>\n` followed by its text.
fn parse_bundle(body: &str) -> Result<Vec<(&str, &str)>, String> {
    let mut out: Vec<(&str, &str)> = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let (head, tail) = rest.split_once('\n').ok_or("truncated header")?;
        let (name, len) = head.split_once(' ').ok_or("bad header")?;
        let len: usize = len.parse().map_err(|_| "bad length")?;
        let text = tail.get(..len).ok_or("truncated file")?;
        if !config::editable(name) || out.iter().any(|(n, _)| *n == name) {
            return Err(format!("unexpected file '{name}'"));
        }
        out.push((name, text));
        rest = &tail[len..];
    }
    if out.is_empty() {
        return Err("no files".into());
    }
    Ok(out)
}

/// `"ipv6":...,"guest":...,"wifi":...` for the status page.
fn networks(c: &Config, now: u64) -> String {
    let guest = c.guest.as_ref().map_or("null".into(), |g| {
        let l: Vec<_> = dhcpd::active_guests()
            .iter()
            .map(|l| {
                format!(
                    "{{\"ip\":\"{}\",\"mac\":\"{}\",\"name\":{},\"left\":{}}}",
                    l.ip,
                    fmt_mac(&l.mac),
                    json_str(&l.name),
                    l.expires - now
                )
            })
            .collect();
        format!("{{\"ip\":\"{}/{}\",\"leases\":[{}]}}", g.ip, g.prefix, l.join(","))
    });
    let phys: Vec<_> = wlan::phys().iter().map(|(p, d)| format!("{{\"phy\":{},\"driver\":{}}}", json_str(p), json_str(d))).collect();
    let radios: Vec<_> = wlan::states(c)
        .iter()
        .map(|r| {
            let st: Vec<_> = r
                .stations
                .iter()
                .map(|s| format!("{{\"mac\":{},\"signal\":{},\"ssid\":{}}}", json_str(&s.mac), s.signal, json_str(&s.ssid)))
                .collect();
            let (n, p, s) = (json_str(&r.name), json_str(&r.phy), json_str(&r.state));
            format!("{{\"name\":{n},\"phy\":{p},\"state\":{s},\"channel\":{},\"stations\":[{}]}}", r.channel, st.join(","))
        })
        .collect();
    let st = ip6::State::read();
    let prefix = st.prefix.map_or("null".into(), |(p, l)| format!("\"{p}/{l}\""));
    let nets: Vec<_> = st.nets.iter().map(|n| format!("{{\"guest\":{},\"prefix\":\"{}/64\"}}", n.guest, n.prefix)).collect();
    let addrs: Vec<_> = ip6::addresses(c.wan_iface()).iter().map(|(a, _)| format!("\"{a}\"")).collect();
    let (on, nets, addrs) = (c.ipv6 && ip6::supported(), nets.join(","), addrs.join(","));
    let v6 = format!("\"ipv6\":{{\"enabled\":{on},\"prefix\":{prefix},\"nets\":[{nets}],\"addresses\":[{addrs}]}}");
    format!(
        "{v6},\"guest\":{guest},\"wifi\":{{\"supported\":{},\"phys\":[{}],\"radios\":[{}]}}",
        wlan::supported(),
        phys.join(","),
        radios.join(",")
    )
}

/// The saved configuration differs from the one the services were started with.
fn pending() -> bool {
    sys::read_trim(format!("{}/applied", sys::RUN)).is_some_and(|a| a != config::fingerprint().to_string())
}

pub fn status_json() -> String {
    let c = Config::load_or_default("httpd");
    let now = sys::uptime();
    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mem = |k: &str| -> u64 { meminfo.lines().find_map(|l| l.strip_prefix(k)?.split_whitespace().next()?.parse().ok()).unwrap_or(0) };
    let w = WanState::read();
    let ip = |i: Option<Ipv4Addr>| i.map_or("null".into(), |i| format!("\"{i}\""));
    let dns: Vec<_> = w.dns.iter().map(|d| format!("\"{d}\"")).collect();
    let mut nics = sys::physical_nics();
    nics.sort();
    let ifaces: Vec<_> = nics
        .iter()
        .map(|n| {
            let p = |f: &str| format!("/sys/class/net/{n}/{f}");
            let role = if *n == c.wan_dev || *n == c.nic_of(&c.wan_dev) {
                "wan"
            } else if c.guest.as_ref().is_some_and(|g| g.ports.contains(n)) {
                "guest"
            } else if fs::exists(p("master")).unwrap_or(false) {
                "lan"
            } else {
                ""
            };
            format!(
                "{{\"name\":{},\"role\":\"{role}\",\"up\":{},\"speed\":{},\"rx\":{},\"tx\":{}}}",
                json_str(n),
                number(&p("carrier")) == 1,
                sys::read_trim(p("speed")).and_then(|s| s.parse::<i64>().ok()).unwrap_or(-1),
                number(&p("statistics/rx_bytes")),
                number(&p("statistics/tx_bytes")),
            )
        })
        .collect();
    let leases: Vec<_> = dhcpd::active()
        .iter()
        .map(|l| {
            format!("{{\"ip\":\"{}\",\"mac\":\"{}\",\"name\":{},\"left\":{}}}", l.ip, fmt_mac(&l.mac), json_str(&l.name), l.expires - now)
        })
        .collect();
    let dns_stats = sys::read_trim(format!("{}/dns", sys::RUN)).unwrap_or_default();
    let mut ds = dns_stats.split(' ').map(|n| n.parse::<u64>().unwrap_or(0));
    let load = sys::read_trim("/proc/loadavg").unwrap_or_default();
    format!(
        "{{\"version\":\"{}\",\"kernel\":{},\"hostname\":{},\"uptime\":{now},\"load\":{},\"mem_total_kb\":{},\"mem_free_kb\":{},\
         \"conntrack\":{},\"conntrack_max\":{},\"lan_ip\":\"{}/{}\",\"wan\":{{\"ip\":{},\"prefix\":{},\"gateway\":{},\"dns\":[{}]}},\
         \"dns_hits\":{},\"dns_misses\":{},\"interfaces\":[{}],\"leases\":[{}],\"pending\":{},\
         \"wan_proto\":\"{}\",\"wan_dev\":{},\"uplink\":{},{}}}",
        env!("CARGO_PKG_VERSION"),
        json_str(&sys::read_trim("/proc/sys/kernel/osrelease").unwrap_or_default()),
        json_str(&c.hostname),
        json_str(load.split(' ').next().unwrap_or("")),
        mem("MemTotal:"),
        mem("MemAvailable:"),
        number("/proc/sys/net/netfilter/nf_conntrack_count"),
        number("/proc/sys/net/netfilter/nf_conntrack_max"),
        c.lan_ip,
        c.lan_prefix,
        ip(w.ip),
        w.prefix,
        ip(w.gateway),
        dns.join(","),
        ds.next().unwrap_or(0),
        ds.next().unwrap_or(0),
        ifaces.join(","),
        leases.join(","),
        pending(),
        match c.wan {
            config::WanProto::None => "none",
            config::WanProto::Dhcp => "dhcp",
            config::WanProto::Static { .. } => "static",
            config::WanProto::Pppoe(_) => "pppoe",
        },
        json_str(&c.wan_dev),
        // What the PPPoE client is doing: searching, connecting, auth-failed, up.
        json_str(sys::read_trim(crate::pppoe::STATUS_FILE).unwrap_or_default().split(' ').nth(1).unwrap_or("")),
        networks(&c, now),
    )
}

impl App {
    fn authorized(&self, r: &Request) -> bool {
        let Some(token) = r.headers.get("cookie").and_then(|c| c.split(';').find_map(|c| c.trim().strip_prefix("sid="))) else {
            return false;
        };
        let now = sys::uptime();
        self.sessions.lock().unwrap().get(token).is_some_and(|&e| e > now)
    }

    fn open_session(&self) -> Response {
        let token = hex(&sys::random::<16>());
        let now = sys::uptime();
        let mut s = self.sessions.lock().unwrap();
        s.retain(|_, e| *e > now);
        s.insert(token.clone(), now + SESSION_SECS);
        save_sessions(&s);
        let cookie = format!("sid={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={SESSION_SECS}");
        Response { cookie: Some(cookie), ..ok() }
    }

    fn handle(&self, r: &Request) -> Response {
        // DNS rebinding: a hostile site can point its own name at us, but
        // cannot make the browser send our name in the Host header.
        let host = r.headers.get("host").map(|h| h.trim_end_matches(":80").to_ascii_lowercase()).unwrap_or_default();
        if !self.allowed_hosts.contains(&host) {
            return error(421, "unknown host");
        }
        // CSRF: a custom header cannot be sent cross-origin without a CORS preflight.
        if r.method != "GET" && !r.headers.contains_key("x-arcgate") {
            return error(403, "missing X-ArcGate header");
        }
        match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/") => return Response { code: 200, kind: "text/html; charset=utf-8", body: PAGE.into(), cookie: None },
            ("GET", "/api/session") => {
                return json(200, format!("{{\"setup\":{},\"auth\":{}}}", stored_password().is_none(), self.authorized(r)))
            }
            ("POST", "/api/setup") => {
                let _guard = self.login.lock().unwrap();
                if stored_password().is_some() {
                    return error(403, "a password is already set");
                }
                return self.change_password(&r.body);
            }
            ("POST", "/api/login") => {
                let _guard = self.login.lock().unwrap();
                let good = stored_password().is_some_and(|(salt, h)| same(&hash(&r.body, &salt), &h));
                if good {
                    return self.open_session();
                }
                std::thread::sleep(Duration::from_millis(500));
                return error(401, "wrong password");
            }
            _ => {}
        }
        if !self.authorized(r) {
            return error(401, "login required");
        }
        match (r.method.as_str(), r.path.as_str()) {
            ("GET", "/api/status") => json(200, status_json()),
            ("POST", "/api/password") => self.change_password(&r.body),
            ("POST", "/api/logout") => {
                let mut s = self.sessions.lock().unwrap();
                s.clear();
                save_sessions(&s);
                ok()
            }
            ("POST", "/api/apply") => signal(libc::SIGHUP),
            ("GET", "/api/log") => Response { code: 200, kind: "text/plain; charset=utf-8", body: monitor::recent(300), cookie: None },
            ("POST", "/api/config") => self.save_bundle(&r.body),
            ("POST", "/api/reboot") => signal(libc::SIGTERM),
            (m, p) => match p.strip_prefix("/api/config/") {
                Some(f) if config::editable(f) => self.config_file(m, f, &r.body),
                _ => error(404, "not found"),
            },
        }
    }

    fn change_password(&self, p: &str) -> Response {
        if p.len() < 8 {
            return error(400, "use at least 8 characters");
        }
        match set_password(p) {
            Ok(()) => {
                self.sessions.lock().unwrap().clear();
                self.open_session()
            }
            Err(e) => error(500, &e.to_string()),
        }
    }

    fn config_file(&self, method: &str, name: &str, body: &str) -> Response {
        let path = format!("{}/{name}", sys::CONF);
        match method {
            "GET" => {
                Response { code: 200, kind: "text/plain; charset=utf-8", body: fs::read_to_string(path).unwrap_or_default(), cookie: None }
            }
            "PUT" => {
                if name != "blocklist" {
                    if let Err(e) = Config::load(sys::CONF, &[(name, body)]) {
                        return error(400, &e);
                    }
                }
                match sys::write_atomic(&path, body.as_bytes(), 0o600, true) {
                    Ok(()) => ok(),
                    Err(e) => error(500, &e.to_string()),
                }
            }
            _ => error(405, "method not allowed"),
        }
    }

    /// Validate several files together, then save them: an edit that spans
    /// files (a new LAN subnet and the reservations inside it) is never refused
    /// half-way for being inconsistent with the old version of the other.
    fn save_bundle(&self, body: &str) -> Response {
        let files = match parse_bundle(body) {
            Ok(f) => f,
            Err(e) => return error(400, &e),
        };
        if let Err(e) = Config::load(sys::CONF, &files) {
            return error(400, &e);
        }
        for (name, text) in files {
            if let Err(e) = sys::write_atomic(&format!("{}/{name}", sys::CONF), text.as_bytes(), 0o600, true) {
                return error(500, &format!("{name}: {e}"));
            }
        }
        ok()
    }
}

/// Ask PID 1 to act, leaving time for the reply to reach the browser.
fn signal(sig: i32) -> Response {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        let _ = sys::kill(1, sig);
    });
    ok()
}

fn serve(app: &App, mut s: TcpStream) -> io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    let r = match read_request(&s) {
        Ok(r) => app.handle(&r),
        Err(_) => error(400, "bad request"),
    };
    let cookie = r.cookie.map(|c| format!("Set-Cookie: {c}\r\n")).unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {} \r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; form-action 'none'; base-uri 'none'\r\n{cookie}\r\n",
        r.code,
        r.kind,
        r.body.len()
    );
    s.write_all(head.as_bytes())?;
    s.write_all(r.body.as_bytes())
}

pub fn run() -> io::Result<()> {
    let c = Config::load_or_default("httpd");
    let l = TcpListener::from(sys::listen4(libc::SOCK_STREAM, c.lan_ip, 80, Some(sys::BRIDGE))?);
    let app = Arc::new(App {
        allowed_hosts: vec![c.lan_ip.to_string(), c.hostname.clone(), format!("{}.{}", c.hostname, c.domain)],
        sessions: Mutex::new(load_sessions()),
        login: Mutex::default(),
        active: AtomicUsize::new(0),
    });
    for s in l.incoming().flatten() {
        if app.active.fetch_add(1, Ordering::Relaxed) >= MAX_CONN {
            app.active.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let a = app.clone();
        let t = std::thread::Builder::new().stack_size(128 << 10).spawn(move || {
            let _ = serve(&a, s);
            a.active.fetch_sub(1, Ordering::Relaxed);
        });
        if t.is_err() {
            app.active.fetch_sub(1, Ordering::Relaxed);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(raw: &[u8]) -> io::Result<Request> {
        let l = TcpListener::bind("127.0.0.1:0")?;
        let mut c = TcpStream::connect(l.local_addr()?)?;
        c.write_all(raw)?;
        c.shutdown(std::net::Shutdown::Write)?;
        read_request(&l.accept()?.0)
    }

    #[test]
    fn reads_bodies_exactly() {
        let r = request(b"PUT /x HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabcEXTRA").unwrap();
        assert_eq!((r.method.as_str(), r.path.as_str(), r.body.as_str()), ("PUT", "/x", "abc"));
        let big = "z".repeat(100_000);
        let r = request(format!("PUT / HTTP/1.1\r\nContent-Length: 100000\r\n\r\n{big}").as_bytes()).unwrap();
        assert_eq!(r.body, big);
        assert!(request(b"PUT / HTTP/1.1\r\nContent-Length: 9\r\n\r\nabc").is_err());
        assert!(request(format!("GET / HTTP/1.1\r\nX: {big}\r\n\r\n").as_bytes()).is_err());
    }

    #[test]
    fn splits_bundles() {
        let b = parse_bundle("dhcp 3\nabcnetwork 0\nblocklist 7\nx.test\n").unwrap();
        assert_eq!(b, [("dhcp", "abc"), ("network", ""), ("blocklist", "x.test\n")]);
        // Lengths count bytes, not characters.
        assert_eq!(parse_bundle("system 4\n# \u{e8}").unwrap(), [("system", "# \u{e8}")]);
        for bad in ["", "dhcp 4\nabc", "dhcp\nabc", "auth 1\nx", "../x 1\nx", "dhcp 1\nadhcp 1\nb", "system 3\n# \u{e8}", "dhcp x\n"] {
            assert!(parse_bundle(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn escapes_json() {
        assert_eq!(json_str("a\"\\\n\u{1}"), "\"a\\\"\\\\\\n\\u0001\"");
    }

    #[test]
    fn password_hash_matches_reference() {
        // RFC 7914 section 11 test vector uses 1 round; check the primitive.
        let h = pbkdf2::pbkdf2_hmac_array::<sha2::Sha256, 32>(b"passwd", b"salt", 1);
        assert!(hex(&h).starts_with("55ac046e56e3089fec1691c22544b605"));
        assert!(same("ab", "ab") && !same("ab", "ac") && !same("a", "ab"));
    }
}
