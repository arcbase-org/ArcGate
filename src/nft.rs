//! The firewall, compiled straight to nf_tables netlink.
//!
//! The whole ruleset is replaced in one kernel transaction: there is never a
//! moment with a partial or missing ruleset, and an error leaves the old one.

use crate::config::{mask, Config, WanProto};
use crate::netlink::{Msg, Socket, ACK, CREATE, REQ};
use crate::sys;
use std::io;
use std::net::Ipv4Addr;

const TABLE: &str = "arcgate";
const FLOWTABLE: &str = "fast";
const NFPROTO_IPV4: u8 = 2;
const NFPROTO_IPV6: u8 = 10;
const ICMPV6: u8 = 58;

const NEWTABLE: u16 = 0;
const DELTABLE: u16 = 2;
const NEWCHAIN: u16 = 3;
const NEWRULE: u16 = 6;
const NEWFLOWTABLE: u16 = 22;

const DROP: i32 = 0;
const ACCEPT: i32 = 1;

const META_IIFNAME: u32 = 6;
const META_OIFNAME: u32 = 7;
const META_L4PROTO: u32 = 16;
const CT_STATE: u32 = 0;
const CT_STATUS: u32 = 2;
const CT_INVALID: u32 = 1;
const CT_EST_REL: u32 = 2 | 4;
const CT_ESTABLISHED: u32 = 2;
const IPS_DST_NAT: u32 = 1 << 5;

const EQ: u32 = 0;
const GT: u32 = 4;
const NEQ: u32 = 1;
const LTE: u32 = 3;
const GTE: u32 = 5;

const NETWORK: u32 = 1;
const TRANSPORT: u32 = 2;

/// Builder for one rule's expression list.
struct Expr<'a>(&'a mut Msg);

impl Expr<'_> {
    fn expr(self, name: &str, f: impl FnOnce(&mut Msg)) -> Self {
        self.0.nest(1, |m| {
            m.str(1, name).nest(2, f);
        });
        self
    }

    fn cmp(self, op: u32, data: &[u8]) -> Self {
        self.expr("cmp", |m| {
            m.be32(1, 1).be32(2, op).nest(3, |m| {
                m.attr(1, data);
            });
        })
    }

    fn meta(self, key: u32) -> Self {
        self.expr("meta", |m| {
            m.be32(2, key).be32(1, 1);
        })
    }

    fn ifname(self, key: u32, name: &str) -> Self {
        let mut b = [0u8; 16];
        b[..name.len()].copy_from_slice(name.as_bytes());
        self.meta(key).cmp(EQ, &b)
    }

    fn iif(self, name: &str) -> Self {
        self.ifname(META_IIFNAME, name)
    }

    fn oif(self, name: &str) -> Self {
        self.ifname(META_OIFNAME, name)
    }

    fn l4proto(self, p: u8) -> Self {
        self.meta(META_L4PROTO).cmp(EQ, &[p])
    }

    fn icmpv6(self, ty: u8) -> Self {
        self.l4proto(ICMPV6).payload(TRANSPORT, 0, 1).cmp(EQ, &[ty])
    }

    fn payload(self, base: u32, off: u32, len: u32) -> Self {
        self.expr("payload", |m| {
            m.be32(1, 1).be32(2, base).be32(3, off).be32(4, len);
        })
    }

    fn masked(self, mask: &[u8]) -> Self {
        self.expr("bitwise", |m| {
            m.be32(1, 1).be32(2, 1).be32(3, mask.len() as u32);
            m.nest(4, |m| {
                m.attr(1, mask);
            });
            m.nest(5, |m| {
                m.attr(1, &vec![0; mask.len()]);
            });
        })
    }

    fn dport(self, (lo, hi): (u16, u16)) -> Self {
        let s = self.payload(TRANSPORT, 2, 2);
        if lo == hi {
            s.cmp(EQ, &lo.to_be_bytes())
        } else {
            s.cmp(GTE, &lo.to_be_bytes()).cmp(LTE, &hi.to_be_bytes())
        }
    }

    fn src_in(self, net: Ipv4Addr, prefix: u8) -> Self {
        self.payload(NETWORK, 12, 4).masked(&mask(prefix).to_be_bytes()).cmp(EQ, &net.octets())
    }

    fn ct_any(self, key: u32, bits: u32) -> Self {
        self.expr("ct", |m| {
            m.be32(2, key).be32(1, 1);
        })
        .masked(&bits.to_ne_bytes())
        .cmp(NEQ, &[0; 4])
    }

    /// TCP option `kind`, `len` bytes at `off` into it, into register 1 (load)
    /// or from register 1 (write).
    fn tcpopt(self, kind: u8, off: u32, len: u32, write: bool) -> Self {
        self.expr("exthdr", |m| {
            m.be32(if write { 7 } else { 1 }, 1).attr(2, &[kind]).be32(3, off).be32(4, len).be32(6, 1);
        })
    }

    /// Lower the MSS of a SYN to `mss` if it offers more.
    fn clamp_mss(self, mss: u16) {
        self.l4proto(6)
            .payload(TRANSPORT, 13, 1)
            .masked(&[0x02])
            .cmp(NEQ, &[0])
            .tcpopt(2, 2, 2, false)
            .cmp(GT, &mss.to_be_bytes())
            .load(1, &mss.to_be_bytes())
            .tcpopt(2, 2, 2, true);
    }

    fn limit_per_second(self, rate: u64) -> Self {
        self.expr("limit", |m| {
            m.attr(1, &rate.to_be_bytes()).attr(2, &1u64.to_be_bytes()).be32(3, rate as u32).be32(4, 0);
        })
    }

    fn load(self, reg: u32, data: &[u8]) -> Self {
        self.expr("immediate", |m| {
            m.be32(1, reg).nest(2, |m| {
                m.attr(1, data);
            });
        })
    }

    fn verdict(self, code: i32) {
        self.expr("immediate", |m| {
            m.be32(1, 0).nest(2, |m| {
                m.nest(2, |m| {
                    m.be32(1, code as u32);
                });
            });
        });
    }

    fn accept(self) {
        self.verdict(ACCEPT)
    }

    fn drop(self) {
        self.verdict(DROP)
    }

    fn masquerade(self) {
        self.expr("masq", |_| {});
    }

    fn offload(self) {
        self.expr("flow_offload", |m| {
            m.str(1, FLOWTABLE);
        });
    }

    fn dnat(self, ip: Ipv4Addr, port: Option<u16>) {
        let mut s = self.load(1, &ip.octets());
        if let Some(p) = port {
            s = s.load(2, &p.to_be_bytes());
        }
        s.expr("nat", |m| {
            m.be32(1, 1).be32(2, NFPROTO_IPV4 as u32).be32(3, 1);
            if port.is_some() {
                m.be32(5, 2);
            }
        });
    }
}

struct Batch {
    m: Msg,
    acks: usize,
    family: u8,
}

impl Batch {
    fn new() -> Self {
        let mut m = Msg::default();
        m.begin(0x10, REQ, &[0, 0, 0, 10]).end(); // NFNL_MSG_BATCH_BEGIN, res_id = NFTABLES
        Batch { m, acks: 0, family: NFPROTO_IPV4 }
    }

    fn msg(&mut self, ty: u16, flags: u16, f: impl FnOnce(&mut Msg)) {
        f(self.m.begin((10 << 8) | ty, REQ | ACK | flags, &[self.family, 0, 0, 0]));
        self.m.end();
        self.acks += 1;
    }

    /// A fresh table of the current family, with its flowtable.
    fn table(&mut self, fast_devs: &[String]) {
        // add + delete + add: "flush if present" without failing when absent.
        self.msg(NEWTABLE, CREATE, |m| _ = m.str(1, TABLE));
        self.msg(DELTABLE, 0, |m| _ = m.str(1, TABLE));
        self.msg(NEWTABLE, CREATE, |m| _ = m.str(1, TABLE));
        if fast_devs.is_empty() {
            return;
        }
        self.msg(NEWFLOWTABLE, CREATE, |m| {
            m.str(1, TABLE).str(2, FLOWTABLE).nest(3, |m| {
                m.be32(1, 0).be32(2, 0).nest(3, |m| {
                    for d in fast_devs {
                        m.str(1, d);
                    }
                });
            });
        });
    }

    fn chain(&mut self, name: &str, kind: &str, hook: u32, prio: i32, policy: i32) {
        self.msg(NEWCHAIN, CREATE, |m| {
            m.str(1, TABLE).str(3, name).str(7, kind).be32(5, policy as u32);
            m.nest(4, |m| {
                m.be32(1, hook).be32(2, prio as u32);
            });
        });
    }

    fn rule(&mut self, chain: &str, f: impl FnOnce(Expr)) {
        const APPEND: u16 = libc::NLM_F_APPEND as u16;
        self.msg(NEWRULE, CREATE | APPEND, |m| {
            m.str(1, TABLE).str(2, chain).nest(4, |m| f(Expr(m)));
        });
    }

    fn commit(mut self) -> io::Result<()> {
        self.m.begin(0x11, REQ, &[0, 0, 0, 10]).end();
        let s = Socket::open(libc::NETLINK_NETFILTER, 0)?;
        // Large rulesets exceed the default buffer; we are privileged, so force it.
        sys::setsockopt(s.fd(), libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, &(self.m.buf.len() as i32 * 2 + 65536))?;
        sys::setsockopt(s.fd(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &(1i32 << 21))?;
        s.request(&self.m, self.acks)
    }
}

/// Replace the ruleset. `fast_devs` are the NICs whose established flows skip
/// the normal forwarding path; empty disables offload.
pub fn apply(c: &Config, fast_devs: &[String]) -> io::Result<()> {
    let (lan, guest, wan) = (sys::BRIDGE, sys::GUEST_BRIDGE, c.wan_iface());
    let mut b = Batch::new();
    b.table(fast_devs);
    b.chain("prerouting", "nat", 0, -100, ACCEPT);
    b.chain("input", "filter", 1, 0, DROP);
    b.chain("forward", "filter", 2, 0, DROP);
    b.chain("postrouting", "nat", 4, 100, ACCEPT);

    for r in &c.redirects {
        for &p in &r.protos {
            b.rule("prerouting", |e| e.iif(wan).l4proto(p).dport(r.sport).dnat(r.ip, r.dport));
        }
    }

    // Nothing legitimate arrives on the WAN with a LAN source address.
    for chain in ["input", "forward"] {
        b.rule(chain, |e| e.iif(wan).src_in(c.lan_net(), c.lan_prefix).drop());
        if let Some(g) = &c.guest {
            b.rule(chain, |e| e.iif(wan).src_in((u32::from(g.ip) & mask(g.prefix)).into(), g.prefix).drop());
        }
    }

    b.rule("input", |e| e.ct_any(CT_STATE, CT_EST_REL).accept());
    b.rule("input", |e| e.ct_any(CT_STATE, CT_INVALID).drop());
    b.rule("input", |e| e.iif("lo").accept());
    b.rule("input", |e| e.iif(lan).accept());
    if c.guest.is_some() {
        // Addresses, names and ping; not the web interface.
        for (p, port) in [(17, 53), (6, 53), (17, 67)] {
            b.rule("input", |e| e.iif(guest).l4proto(p).dport((port, port)).accept());
        }
        b.rule("input", |e| e.iif(guest).l4proto(1).payload(TRANSPORT, 0, 1).cmp(EQ, &[8]).limit_per_second(10).accept());
    }
    if c.wan_ping {
        b.rule("input", |e| e.iif(wan).l4proto(1).payload(TRANSPORT, 0, 1).cmp(EQ, &[8]).limit_per_second(10).accept());
    }
    for r in &c.rules {
        for &p in &r.protos {
            b.rule("input", |e| e.iif(wan).l4proto(p).dport(r.dport).accept());
        }
    }

    if !fast_devs.is_empty() {
        for p in [6, 17] {
            b.rule("forward", |e| e.l4proto(p).ct_any(CT_STATE, CT_ESTABLISHED).offload());
        }
    }
    // PPPoE costs 8 bytes per packet. Many sites drop the ICMP that would tell
    // them, so make both ends agree on small enough TCP segments up front.
    if let WanProto::Pppoe(p) = &c.wan {
        b.rule("forward", |e| e.oif(wan).clamp_mss(p.mtu - 40));
        b.rule("forward", |e| e.iif(wan).clamp_mss(p.mtu - 40));
    }
    b.rule("forward", |e| e.ct_any(CT_STATE, CT_EST_REL).accept());
    b.rule("forward", |e| e.ct_any(CT_STATE, CT_INVALID).drop());
    b.rule("forward", |e| e.iif(lan).oif(wan).accept());
    if c.guest.is_some() {
        // The only way out of the guest network.
        b.rule("forward", |e| e.iif(guest).oif(wan).accept());
    }
    b.rule("forward", |e| e.iif(wan).oif(lan).ct_any(CT_STATUS, IPS_DST_NAT).accept());

    b.rule("postrouting", |e| e.oif(wan).masquerade());
    if std::path::Path::new("/proc/net/if_inet6").exists() {
        ipv6(&mut b, c, fast_devs);
    }
    b.commit()
}

/// The same policy for IPv6. There is no NAT to hide behind: every device has
/// a public address, and only this keeps the internet from reaching it.
fn ipv6(b: &mut Batch, c: &Config, fast_devs: &[String]) {
    let (lan, guest, wan) = (sys::BRIDGE, sys::GUEST_BRIDGE, c.wan_iface());
    b.family = NFPROTO_IPV6;
    b.table(fast_devs);
    b.chain("input", "filter", 1, 0, DROP);
    b.chain("forward", "filter", 2, 0, DROP);

    b.rule("input", |e| e.ct_any(CT_STATE, CT_EST_REL).accept());
    b.rule("input", |e| e.ct_any(CT_STATE, CT_INVALID).drop());
    b.rule("input", |e| e.iif("lo").accept());
    b.rule("input", |e| e.iif(lan).accept());
    // Multicast listener queries and reports, router advertisements, and
    // neighbour discovery: without them the link does not work at all.
    for ty in [130, 131, 132, 134, 135, 136] {
        b.rule("input", |e| e.iif(wan).icmpv6(ty).accept());
    }
    // DHCPv6 answers come from the provider's link-local address.
    b.rule("input", |e| {
        e.iif(wan).l4proto(17).dport((546, 546)).payload(NETWORK, 8, 2).masked(&[0xff, 0xc0]).cmp(EQ, &[0xfe, 0x80]).accept()
    });
    if c.wan_ping {
        b.rule("input", |e| e.iif(wan).icmpv6(128).limit_per_second(10).accept());
    }
    if c.guest.is_some() {
        for p in [17, 6] {
            b.rule("input", |e| e.iif(guest).l4proto(p).dport((53, 53)).accept());
        }
        for ty in [130, 131, 132, 133, 135, 136, 143] {
            b.rule("input", |e| e.iif(guest).icmpv6(ty).accept());
        }
        b.rule("input", |e| e.iif(guest).icmpv6(128).limit_per_second(10).accept());
    }

    if !fast_devs.is_empty() {
        for p in [6, 17] {
            b.rule("forward", |e| e.l4proto(p).ct_any(CT_STATE, CT_ESTABLISHED).offload());
        }
    }
    if let Some(mtu) = c.wan_mtu() {
        b.rule("forward", |e| e.oif(wan).clamp_mss(mtu as u16 - 60));
        b.rule("forward", |e| e.iif(wan).clamp_mss(mtu as u16 - 60));
    }
    b.rule("forward", |e| e.ct_any(CT_STATE, CT_EST_REL).accept());
    b.rule("forward", |e| e.ct_any(CT_STATE, CT_INVALID).drop());
    b.rule("forward", |e| e.iif(lan).oif(wan).accept());
    if c.guest.is_some() {
        b.rule("forward", |e| e.iif(guest).oif(wan).accept());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Loads the real ruleset into this network namespace's kernel tables.
    /// Run through `make test-nft`, which provides a throwaway namespace.
    #[test]
    #[ignore = "needs root and a private network namespace"]
    fn kernel_accepts_ruleset() {
        let fw = "config defaults\noption wan_ping 1\nconfig rule\noption proto udp\noption dest_port 1000-2000\n\
                  config redirect\noption proto tcp\noption src_dport 8443\noption dest_ip 192.168.1.10\noption dest_port 443\n\
                  config redirect\noption src_dport 6000-6010\noption dest_ip 192.168.1.11\n";
        let net = "config interface lan\noption ipaddr 192.168.1.1\noption netmask 255.255.255.0\n\
                   config interface wan\noption device eth1.835\noption proto pppoe\n\
                   config interface guest\noption ipaddr 192.168.50.1\noption netmask 255.255.255.0\n";
        let c = Config::load("/nonexistent", &[("firewall", fw), ("network", net)]).unwrap();
        apply(&c, &[]).unwrap();
        apply(&c, &[]).unwrap(); // replacing must work too
        let out = std::process::Command::new("nft").args(["list", "ruleset"]).output().unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        println!("{text}");
        assert_eq!(text.matches("table ip arcgate").count(), 1);
        assert_eq!(text.matches("policy drop").count(), 2);
        assert!(text.contains("dnat to 192.168.1.10:443"));
        assert!(text.contains("masquerade"));
        assert!(text.contains("iifname \"br-guest\" oifname \"ppp0\" accept") && !text.contains("iifname \"br-guest\" oifname \"br-lan\""));
        assert!(text.contains("oifname \"ppp0\" masquerade"), "NAT goes out of the PPP link");
        assert!(text.contains("tcp option maxseg size > 1452") && text.contains("tcp option maxseg size set 1452"));
    }
}
