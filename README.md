# ArcGate

A router operating system in the spirit of OpenWrt, whose entire userspace is a
single statically linked Rust binary. No shell, no busybox, no libc on disk, no
package manager: the root filesystem contains one file, `/init`.

The kernel is Linux (as in OpenWrt), reduced to what a router needs and built
without loadable modules. Kernel and userspace are linked into one EFI
executable of about 6 MB that runs entirely from RAM.

**Status: 0.1, experimental.** It passes the automated tests below in a virtual
machine. It has not been run on physical hardware or security-audited yet; do
not make it your only router.

## What it does

| | |
|---|---|
| Firewall | nf_tables programmed directly over netlink; atomic replacement, default deny, NAT, port forwards |
| Fast path | established TCP/UDP flows bypass the forwarding path (`flowtable`), RPS across cores, optional CAKE upload shaping |
| WAN | DHCP client or static address |
| LAN | bridge, DHCP server with static hosts and persistent leases |
| DNS | caching forwarder, local names, blocklist, DNS-rebinding protection |
| Time | SNTP client |
| Management | web interface on `http://192.168.1.1/`, console on screen and serial port |
| Configuration | UCI syntax in `network`, `dhcp`, `firewall`, `system`; validated as a whole before it is saved |

## What it does not do (yet)

- **IPv6** — not compiled in, so nothing leaks around the firewall either
- **Wi-Fi**, PPPoE, VPN, VLAN configuration, SSH, HTTPS for the web interface
- Packages, and in-place upgrades (replace `EFI/BOOT/BOOTX64.EFI` on the boot partition)
- Anything other than x86-64 machines with UEFI. Secure Boot must be off.

## Build

On Ubuntu 24.04, with a Rust toolchain ≥ 1.83:

```sh
sudo apt install build-essential flex bison bc libelf-dev libssl-dev cpio zstd \
    linux-source fdisk mtools e2fsprogs
make image          # build/arcgate.img
```

`KERNEL_SRC=/path/to/linux make image` uses another source tree; the build stops
if that version does not honour an option in `kernel/arcgate_x86_64.config`.

## Install

Writing the image **erases the target disk**:

```sh
sudo dd if=build/arcgate.img of=/dev/sdX bs=4M conv=fsync
```

The first NIC (`eth0`) is the LAN, the second (`eth1`) the WAN. Connect a computer
to the LAN port, open `http://192.168.1.1/` and choose a password. Do this before
connecting anyone else: until then, whoever opens the page first sets it. Anyone
with a keyboard or serial cable on the router has full control, as on OpenWrt.

## Test

```sh
make test           # unit tests, including mutated DNS and DHCP packets
sudo make test-nft  # loads the real ruleset into a throwaway network namespace
sudo make test-vm   # boots the image between a fake ISP and a fake LAN client
```

`test-vm` also needs `qemu-system-x86 ovmf dnsmasq-base udhcpc dnsutils curl nftables`.

## Layout

PID 1 (`init.rs`) mounts filesystems, supervises the services and feeds the
watchdog. It re-executes the same binary for each service, so they share memory
but fail and restart independently.

| Service | Source | Role |
|---|---|---|
| `netd` | `netd.rs` `wan.rs` `nft.rs` `netlink.rs` | interfaces, firewall, DHCP client |
| `dhcpd` | `dhcpd.rs` `dhcp.rs` | DHCP server |
| `dnsd` | `dns.rs` | DNS, runs as `nobody` |
| `httpd` | `http.rs` `web/index.html` | web interface and API |
| `timed` | `timed.rs` | clock |
| `screen`, `serial` | `console.rs` | local console |

Services publish their state as small files in `/run/arcgate`. Persistent data
(configuration, leases, password hash) lives on the partition labelled
`arcgate-data`; without one, the system runs diskless and forgets on reboot.
