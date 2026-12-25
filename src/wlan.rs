//! Wi-Fi access points. The kernel's drivers and hostapd do the work; this
//! service writes hostapd's configuration, keeps it running, and reads its
//! state for the web interface and console.
//!
//! hostapd is the one program in the image that is not ours: WPA2 and WPA3
//! are better left to the implementation everybody uses and audits.

use crate::config::{Config, Radio, Security};
use crate::sys;
use std::fs;
use std::io::{self, BufRead, BufReader};
use std::os::unix::net::UnixDatagram;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const WHO: &str = "wlan";
const HOSTAPD: &str = "/hostapd";
const CTRL: &str = "/run/arcgate/hostapd";

/// The first network interface of a radio, as the driver created it.
fn first_iface(phy: &str) -> Option<String> {
    let mut v: Vec<String> = fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| sys::read_trim(e.path().join("phy80211/name")).as_deref() == Some(phy))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    v.sort_by_key(|n| (n.len(), n.clone()));
    v.into_iter().next()
}

/// Every radio the kernel found: (phy, driver).
pub fn phys() -> Vec<(String, String)> {
    let mut v: Vec<(String, String)> = fs::read_dir("/sys/class/ieee80211")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let driver = fs::read_link(e.path().join("device/driver")).ok();
            let driver = driver.and_then(|d| Some(d.file_name()?.to_string_lossy().into_owned()));
            Some((e.file_name().into_string().ok()?, driver.unwrap_or_default()))
        })
        .collect();
    v.sort();
    v
}

/// Whether this image was built with Wi-Fi support.
pub fn supported() -> bool {
    fs::exists(HOSTAPD).unwrap_or(false)
}

/// Interface of the `n`th network of a radio.
fn bss_name(iface: &str, n: usize) -> String {
    if n == 0 {
        iface.to_string()
    } else {
        format!("{iface}-{n}")
    }
}

/// Lowest channel of the `width` MHz block that contains `ch`.
fn block_start(ch: u16, width: u16) -> u16 {
    let base = if ch >= 149 { 149 } else { 36 };
    let n = width / 5; // channel numbers per block
    base + (ch - base) / n * n
}

/// Capabilities are kept to what every chip of the last decade has: hostapd
/// refuses to start when asked for one the hardware lacks.
fn hostapd_conf(r: &Radio, iface: &str) -> String {
    let mut o = format!("driver=nl80211\ncountry_code={}\nieee80211d=1\nwmm_enabled=1\nieee80211n=1\nchannel={}\n", r.country, r.channel);
    if r.band5 {
        // Radar detection where the rules ask for it; automatic selection avoids those channels.
        o += "hw_mode=a\nieee80211h=1\nacs_exclude_dfs=1\n";
    } else {
        o += "hw_mode=g\n";
    }
    if r.width >= 40 {
        let above = match (r.band5, r.channel) {
            (_, 0) => true,
            (true, c) => block_start(c, 40) == c,
            (false, c) => c <= 7,
        };
        o += if above { "ht_capab=[HT40+]\n" } else { "ht_capab=[HT40-]\n" };
    }
    if r.vht {
        o += &format!("ieee80211ac=1\nvht_oper_chwidth={}\n", (r.width == 80) as u8);
        if r.width == 80 && r.channel != 0 {
            o += &format!("vht_oper_centr_freq_seg0_idx={}\n", block_start(r.channel, 80) + 6);
        }
    }
    for (i, n) in r.nets.iter().enumerate() {
        o += &format!("{}={}\n", if i == 0 { "interface" } else { "bss" }, bss_name(iface, i));
        o += &format!("ctrl_interface={CTRL}\nbridge={}\n", if n.guest { sys::GUEST_BRIDGE } else { sys::BRIDGE });
        // Hexadecimal, so that no name can add lines or options of its own.
        o += &format!("ssid2={}\n", n.ssid.bytes().map(|b| format!("{b:02x}")).collect::<String>());
        o += &format!("ignore_broadcast_ssid={}\nap_isolate={}\n", n.hidden as u8, n.isolate as u8);
        if n.security == Security::Open {
            continue;
        }
        let (mgmt, pmf) = match n.security {
            Security::Wpa2 => ("WPA-PSK", "0"),
            Security::Mixed => ("WPA-PSK SAE", "1\nsae_require_mfp=1\nsae_pwe=2"),
            _ => ("SAE", "2\nsae_pwe=2"),
        };
        o += &format!("wpa=2\nwpa_key_mgmt={mgmt}\nrsn_pairwise=CCMP\nieee80211w={pmf}\nwpa_passphrase={}\n", n.key);
    }
    o
}

// ---------------------------------------------------------------- state

/// One request on hostapd's control socket.
fn ask(iface: &str, cmd: &str) -> Option<String> {
    static N: AtomicU32 = AtomicU32::new(0);
    let own = format!("{}/ctl-{}-{}", sys::RUN, std::process::id(), N.fetch_add(1, Ordering::Relaxed));
    let _ = fs::remove_file(&own);
    let s = UnixDatagram::bind(&own).ok()?;
    let r = (|| {
        s.connect(format!("{CTRL}/{iface}")).ok()?;
        s.set_read_timeout(Some(Duration::from_millis(300))).ok()?;
        s.send(cmd.as_bytes()).ok()?;
        let mut b = [0u8; 4096];
        let n = s.recv(&mut b).ok()?;
        Some(String::from_utf8_lossy(&b[..n]).into_owned())
    })();
    let _ = fs::remove_file(&own);
    r
}

fn value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
}

pub struct Station {
    pub mac: String,
    pub signal: i32,
    pub ssid: String,
}

pub struct State {
    pub name: String,
    pub phy: String,
    /// hostapd's word in lower case (enabled, dfs, acs...), or `missing`, `down`.
    pub state: String,
    pub channel: u16,
    pub ssids: Vec<String>,
    pub stations: Vec<Station>,
}

/// What each configured radio is doing.
pub fn states(c: &Config) -> Vec<State> {
    let mut out = Vec::new();
    for r in &c.radios {
        let mut st = State {
            name: r.name.clone(),
            phy: r.phy.clone(),
            state: "missing".into(),
            channel: 0,
            ssids: r.nets.iter().map(|n| n.ssid.clone()).collect(),
            stations: vec![],
        };
        if let Some(iface) = first_iface(&r.phy) {
            let s = ask(&iface, "STATUS").unwrap_or_default();
            st.state = value(&s, "state").unwrap_or("down").to_ascii_lowercase();
            st.channel = value(&s, "channel").and_then(|c| c.parse().ok()).unwrap_or(0);
            for (i, n) in r.nets.iter().enumerate().filter(|_| st.state == "enabled") {
                let bss = bss_name(&iface, i);
                let mut next = ask(&bss, "STA-FIRST");
                while let Some(t) = next.filter(|t| crate::config::parse_mac(t.lines().next().unwrap_or("")).is_some()) {
                    let mac = t.lines().next().unwrap_or("").to_string();
                    if t.lines().any(|l| l.starts_with("flags=") && l.contains("[AUTHORIZED]")) {
                        let signal = value(&t, "signal").and_then(|s| s.parse().ok()).unwrap_or(0);
                        st.stations.push(Station { mac: mac.clone(), signal, ssid: n.ssid.clone() });
                    }
                    if st.stations.len() >= 256 {
                        break;
                    }
                    next = ask(&bss, &format!("STA-NEXT {mac}"));
                }
            }
        }
        out.push(st);
    }
    out
}

// ---------------------------------------------------------------- service

struct Ap {
    radio: Radio,
    child: Option<Child>,
    started: Instant,
    backoff: Duration,
    waiting: bool,
}

impl Ap {
    fn start(&mut self) -> io::Result<()> {
        let Some(iface) = first_iface(&self.radio.phy) else {
            if !self.waiting {
                self.waiting = true;
                sys::log(WHO, sys::WARN, &format!("{}: no {} in this machine", self.radio.name, self.radio.phy));
            }
            return Ok(());
        };
        self.waiting = false;
        let path = format!("{}/hostapd-{}.conf", sys::RUN, self.radio.phy);
        sys::write_atomic(&path, hostapd_conf(&self.radio, &iface).as_bytes(), 0o600, false)?;
        let mut cmd = Command::new(HOSTAPD);
        cmd.arg(&path).env_clear().stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
        // hostapd must not outlive us, however we end.
        unsafe {
            cmd.pre_exec(|| {
                // We block SIGTERM to collect it, and children inherit that.
                sys::unblock_signals();
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        if let Some(out) = child.stdout.take() {
            std::thread::spawn(move || {
                for l in BufReader::new(out).split(b'\n').map_while(Result::ok) {
                    sys::log(WHO, sys::INFO, String::from_utf8_lossy(&l).trim());
                }
            });
        }
        self.child = Some(child);
        Ok(())
    }

    fn poll(&mut self) -> io::Result<()> {
        if let Some(c) = &mut self.child {
            let Some(status) = c.try_wait()? else { return Ok(()) };
            sys::log(WHO, sys::ERR, &format!("{}: hostapd ended ({status})", self.radio.name));
            self.child = None;
            self.backoff = if self.started.elapsed() > Duration::from_secs(60) { Duration::from_secs(1) } else { self.backoff * 2 };
            self.backoff = self.backoff.min(Duration::from_secs(60));
            self.started = Instant::now();
        }
        if self.started.elapsed() >= self.backoff {
            self.started = Instant::now();
            self.start()?;
        }
        Ok(())
    }
}

/// Guests on different radios or cables must not reach each other either.
fn isolate_guests(c: &Config) {
    if !c.guest.as_ref().is_some_and(|g| g.isolate) {
        return;
    }
    for e in fs::read_dir(format!("/sys/class/net/{}/brif", sys::GUEST_BRIDGE)).into_iter().flatten().flatten() {
        let p = e.path().join("isolated");
        if sys::read_trim(&p).as_deref() == Some("0") {
            let _ = fs::write(p, "1");
        }
    }
}

pub fn run() -> io::Result<()> {
    // SIGTERM is collected below, so that hostapd can take its interfaces down.
    let mut set: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
    let c = Config::load_or_default(WHO);
    if !supported() && !c.radios.is_empty() {
        sys::log(WHO, sys::ERR, "this image was built without Wi-Fi support");
    }
    let now = Instant::now();
    let mut aps: Vec<Ap> = c
        .radios
        .iter()
        .filter(|_| supported())
        .map(|r| {
            let radio = guest_isolation(r, &c);
            Ap { radio, child: None, started: now, backoff: Duration::ZERO, waiting: false }
        })
        .collect();
    loop {
        for a in &mut aps {
            a.poll()?;
            a.backoff = a.backoff.max(Duration::from_secs(1));
        }
        isolate_guests(&c);
        let ts = libc::timespec { tv_sec: if aps.is_empty() { 3600 } else { 1 }, tv_nsec: 0 };
        if unsafe { libc::sigtimedwait(&set, std::ptr::null_mut(), &ts) } == libc::SIGTERM {
            break;
        }
    }
    for ch in aps.iter().filter_map(|a| a.child.as_ref()) {
        let _ = sys::kill(ch.id() as i32, libc::SIGTERM);
    }
    let deadline = Instant::now() + Duration::from_millis(1500);
    for ch in aps.iter_mut().filter_map(|a| a.child.as_mut()) {
        while matches!(ch.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    Ok(())
}

/// The guest network's isolation applies to its Wi-Fi names too.
fn guest_isolation(r: &Radio, c: &Config) -> Radio {
    let mut r = r.clone();
    let on = c.guest.as_ref().is_some_and(|g| g.isolate);
    for n in &mut r.nets {
        n.isolate |= n.guest && on;
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conf(dev: &str, nets: &str) -> String {
        let net = "config interface lan\noption ipaddr 192.168.1.1\noption netmask 255.255.255.0\n\
                   config interface guest\noption ipaddr 192.168.2.1\noption netmask 255.255.255.0\n";
        let w = format!("config wifi-device radio0\noption country IT\n{dev}\n{nets}");
        let c = Config::load("/nonexistent", &[("network", net), ("wireless", &w)]).unwrap();
        hostapd_conf(&guest_isolation(&c.radios[0], &c), "wlan0")
    }

    const HOME: &str =
        "config wifi-iface\noption device radio0\noption ssid 'Casa'\noption encryption sae-mixed\noption key 'pass word#1'\n";

    #[test]
    fn writes_hostapd_configuration() {
        let guest = "config wifi-iface\noption device radio0\noption network guest\noption ssid 'Ospiti'\noption encryption psk2\noption key '12345678'\n";
        let t = conf("option band 5g\noption channel 44\noption htmode VHT80", &format!("{HOME}{guest}"));
        for l in [
            "hw_mode=a",
            "channel=44",
            "ht_capab=[HT40+]",
            "vht_oper_chwidth=1",
            "vht_oper_centr_freq_seg0_idx=42",
            "interface=wlan0",
            "bss=wlan0-1",
        ] {
            assert!(t.lines().any(|x| x == l), "{l}\n{t}");
        }
        let (a, b) = t.split_once("bss=wlan0-1").unwrap();
        assert!(a.contains("bridge=br-lan\n") && a.contains("ap_isolate=0") && a.contains("wpa_key_mgmt=WPA-PSK SAE\n"));
        assert!(a.contains("ssid2=43617361\n") && a.contains("wpa_passphrase=pass word#1\n"));
        assert!(b.contains("bridge=br-guest\n") && b.contains("ap_isolate=1") && b.contains("wpa_key_mgmt=WPA-PSK\n"));

        let t = conf("option band 2g\noption channel 11\noption htmode HT40", HOME);
        assert!(t.contains("hw_mode=g") && t.contains("[HT40-]") && !t.contains("ieee80211ac"));
        let open = conf("option band 2g", "config wifi-iface\noption device radio0\noption ssid x\noption encryption none\n");
        assert!(!open.contains("wpa") && open.contains("channel=0"));
    }

    #[test]
    fn channel_blocks() {
        for (ch, w, first) in
            [(36, 80, 36), (48, 80, 36), (52, 80, 52), (112, 80, 100), (157, 80, 149), (40, 40, 36), (44, 40, 44), (161, 40, 157)]
        {
            assert_eq!(block_start(ch, w), first, "{ch}/{w}");
        }
    }
}
