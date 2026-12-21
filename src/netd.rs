//! Network configuration daemon: firewall, bridge, addresses, WAN client.
//!
//! Order matters: the firewall is in place before any interface comes up, and
//! forwarding is only enabled once the ruleset has been accepted.

use crate::config::{Config, WanProto};
use crate::netlink::{Rtnl, Socket};
use crate::wan::{self, Client, WanState};
use crate::{nft, sys};
use std::fs;
use std::io;

const WHO: &str = "netd";

fn sysctl(path: &str, value: &str) {
    if let Err(e) = fs::write(format!("/proc/sys/{path}"), value) {
        sys::log(WHO, sys::WARN, &format!("sysctl {path}: {e}"));
    }
}

fn tune_kernel() {
    let mem_mb = sys::read_trim("/proc/meminfo").and_then(|m| m.split_whitespace().nth(1)?.parse::<u64>().ok()).unwrap_or(131_072) / 1024;
    // 256 connections per MB of RAM costs at most ~8% of memory.
    sysctl("net/netfilter/nf_conntrack_max", &(mem_mb * 256).clamp(16_384, 1_048_576).to_string());
    sysctl("net/netfilter/nf_conntrack_tcp_timeout_established", "7440");
    sysctl("net/core/netdev_max_backlog", "4096");
    sysctl("net/core/netdev_budget", "600");
    sysctl("net/ipv4/tcp_syncookies", "1");
    for d in ["all", "default"] {
        for k in ["accept_redirects", "send_redirects", "accept_source_route"] {
            sysctl(&format!("net/ipv4/conf/{d}/{k}"), "0");
        }
        sysctl(&format!("net/ipv4/conf/{d}/arp_ignore"), "1");
    }
}

/// Spread receive work over all CPUs when the NIC has fewer queues than cores.
fn spread_rx(dev: &str) {
    let cpus = std::thread::available_parallelism().map_or(1, |n| n.get());
    let queues: Vec<_> = fs::read_dir(format!("/sys/class/net/{dev}/queues"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("rx-"))
        .collect();
    if cpus < 2 || queues.len() >= cpus {
        return;
    }
    let mut left = cpus;
    let mut words = Vec::new();
    while left > 0 {
        let n = left.min(32);
        words.insert(0, format!("{:08x}", ((1u64 << n) - 1) as u32));
        left -= n;
    }
    for q in queues {
        let _ = fs::write(q.path().join("rps_cpus"), words.join(","));
    }
}

struct Net {
    c: Config,
    rt: Rtnl,
    ports: Vec<String>,
    wan: bool,
    client: Option<Client>,
    carrier: bool,
}

impl Net {
    /// Reconcile interfaces with the config; called at start and on hotplug.
    fn sync(&mut self) -> io::Result<()> {
        let nics = sys::physical_nics();
        let c = &self.c;
        let wan = c.wan != WanProto::None && nics.contains(&c.wan_dev);
        let ports: Vec<String> =
            nics.iter().filter(|n| **n != c.wan_dev && (c.lan_ports.is_empty() || c.lan_ports.contains(n))).cloned().collect();
        if ports == self.ports && wan == self.wan {
            return Ok(());
        }
        let mut fast = ports.clone();
        if wan {
            fast.push(c.wan_dev.clone());
        }
        if !c.offload || !wan {
            fast.clear();
        }
        if let Err(e) = nft::apply(c, &fast) {
            if fast.is_empty() {
                return Err(e);
            }
            sys::log(WHO, sys::WARN, &format!("flow offload unavailable ({e}), using the normal path"));
            nft::apply(c, &[])?;
        }

        for p in &ports {
            self.rt.set_master(p, Some(sys::BRIDGE))?;
            self.rt.set_up(p)?;
            spread_rx(p);
        }
        if wan && self.wan {
            // Only LAN ports changed: leave the uplink and its lease alone.
        } else if wan {
            let dev = &c.wan_dev;
            // It may have been a bridge port under the previous config.
            self.rt.set_master(dev, None)?;
            self.rt.set_up(dev)?;
            spread_rx(dev);
            if c.upload_kbit > 0 {
                if let Err(e) = self.rt.cake(dev, c.upload_kbit) {
                    sys::log(WHO, sys::WARN, &format!("cake: {e}"));
                }
            }
            self.rt.flush_addrs(dev)?;
            WanState::default().publish()?;
            match c.wan {
                WanProto::Dhcp => self.client = Some(Client::new(dev)?),
                WanProto::Static { ip, prefix, gateway } => {
                    let dns = wan::dns_servers(c, vec![]);
                    wan::apply_state(&self.rt, dev, &WanState { ip: Some(ip), prefix, gateway: Some(gateway), dns })?;
                }
                WanProto::None => {}
            }
        } else {
            self.client = None;
            WanState::default().publish()?;
        }
        sys::log(WHO, sys::INFO, &format!("lan ports: [{}], wan: {}", ports.join(" "), if wan { &c.wan_dev } else { "none" }));
        self.ports = ports;
        self.wan = wan;
        Ok(())
    }

    fn poll_carrier(&mut self) {
        let up = sys::read_trim(format!("/sys/class/net/{}/carrier", self.c.wan_dev)).as_deref() == Some("1");
        if up && !self.carrier {
            if let Some(cl) = &mut self.client {
                cl.link_up();
            }
        }
        self.carrier = up;
    }
}

pub fn run() -> io::Result<()> {
    let c = Config::load_or_default(WHO);
    let _ = fs::write("/proc/sys/kernel/hostname", &c.hostname);
    // Subscribe before the first scan so no hotplug event is lost.
    let events = Socket::open(libc::NETLINK_ROUTE, libc::RTMGRP_LINK as u32)?;

    // Closed by default until `sync` has classified the interfaces.
    nft::apply(&c, &[])?;
    tune_kernel();

    let rt = Rtnl::open()?;
    rt.set_up("lo")?;
    rt.create_bridge(sys::BRIDGE)?;
    rt.set_up(sys::BRIDGE)?;
    rt.flush_addrs(sys::BRIDGE)?;
    rt.add_addr(sys::BRIDGE, c.lan_ip, c.lan_prefix)?;

    // After a config change some ports may no longer belong to the bridge.
    for n in sys::physical_nics() {
        if !c.lan_ports.is_empty() && !c.lan_ports.contains(&n) {
            rt.set_master(&n, None)?;
        }
    }
    let mut net = Net { c, rt, ports: vec![], wan: false, client: None, carrier: false };
    net.sync()?;
    net.poll_carrier();
    sysctl("net/ipv4/ip_forward", "1");
    fs::write(format!("{}/net.ready", sys::RUN), "")?;

    let mut buf = vec![0u8; 32768];
    loop {
        let mut fds = vec![events.fd()];
        let mut timeout = -1;
        if let Some(cl) = &net.client {
            fds.push(cl.fd());
            // No carrier, nothing to transmit: sleep until the link event.
            if net.carrier {
                timeout = cl.timeout_ms();
            }
        }
        let ready = sys::poll(&fds, timeout)?;
        if ready[0] {
            // The content is irrelevant (and may overflow): any event means "look again".
            while matches!(events.recv(&mut buf, libc::MSG_DONTWAIT), Ok(n) if n > 0) {}
            net.sync()?;
            net.poll_carrier();
        }
        let Net { c, rt, client, carrier, .. } = &mut net;
        if let Some(cl) = client {
            if ready.get(1) == Some(&true) {
                cl.receive(c, rt)?;
            }
            if *carrier {
                cl.tick(c, rt)?;
            }
        }
    }
}
