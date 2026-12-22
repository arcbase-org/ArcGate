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
| WAN | DHCP client, static address or PPPoE (PAP, CHAP-MD5), on a port or on a VLAN of it |
| LAN | bridge of untagged and VLAN-tagged ports, DHCP server with static hosts and persistent leases |
| DNS | caching forwarder, local names, blocklist, DNS-rebinding protection |
| Time | SNTP client |
| Management | web interface on `http://192.168.1.1/`, console on screen and serial port, live full-screen `monitor` |
| Configuration | UCI syntax in `network`, `dhcp`, `firewall`, `system`; validated as a whole before it is saved, from forms in the web interface or as text |

## What it does not do (yet)

- **IPv6** — not compiled in, so nothing leaks around the firewall either
- **Wi-Fi**, VPN, SSH, HTTPS for the web interface
- Separate networks per VLAN (a guest network with its own subnet): tagged LAN
  ports all join the one LAN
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

### Serial-only boxes

Many router appliances have no display output at all, only a serial port.
`make image-serial` builds `build/arcgate-serial.img` for them: the kernel
console and the ArcGate prompt are on `ttyS0` at 115200 8N1, the whole boot is
printed there (no `quiet`), and the virtual terminals, framebuffer and keyboard
drivers are left out. If the board wires its console to another port, build with
`CONSOLE=ttyS1 make image-serial`; the prompt always follows the last
`console=ttyS…` on the kernel command line. The firmware must be UEFI (on most
appliances: with its own serial redirection), as for the normal image.

Connect with any terminal program, e.g. `picocom -b 115200 /dev/ttyUSB0`, and
press Enter for the prompt.

## Web interface

Open `http://192.168.1.1/` (or `http://arcgate.lan/`) from the LAN. The first
visit asks for a password. The interface follows the browser's language
(English or Italian, or choose in *System*) and works on phones.

| Page | |
|---|---|
| Overview | internet connection (and why it is down: no cable, or no answer from the provider), live download/upload chart, connected devices, memory, connections, ports and their links |
| Devices | every device that asked for an address; reserve a fixed address and a name for it, forward ports to it |
| Internet | DHCP, PPPoE, static address or off; internet port and VLAN ID; DNS servers; upload limit (CAKE) |
| Local network | router address and mask, LAN ports (tagged ones too), DHCP range and lease time, local domain. Moving to another subnet with the same mask moves the reservations and port forwards along |
| Firewall | port forwards and ports open on the router, with on/off switches; ping and fast path |
| DNS & blocking | rebinding protection, cache size, blocked domains (one at a time, or paste a hosts file) |
| System | router name, time servers, password, language, recent messages, reboot, and the raw configuration files for anything the forms do not cover |

Every form is checked in the browser, then by the router itself, which validates
all the files it touches together before saving any of them. Saving applies the
change at once (the network restarts for about a second). Changes saved some
other way, e.g. from the console, show up as a banner with an *Apply now*
button. When an edit moves the router to another address or name, the page
says where to find it. Edits keep the comments and layout of the files.

## PPPoE and VLANs

Many fibre and DSL lines need a PPPoE login, often on a VLAN. In the web
interface that is *Internet* > *PPPoE*, plus the VLAN ID. In `network`:

```
config interface 'wan'
	option device 'eth1.835'        # VLAN 835 on eth1; plain 'eth1' without a VLAN
	option proto 'pppoe'
	option username 'user@provider'
	option password 'secret'
	# option mtu '1492'
	# option service '...'          # only accept this service / concentrator
	# option ac '...'
```

VLANs work with DHCP and static addresses too, and on LAN ports, e.g. for a
managed switch: `list ports 'eth2.10'`. OpenWrt's `config device` sections with
`option type '8021q'` (`ifname`, `vid`, `name`) are understood as well.

`netd` handles login and keepalive; the kernel carries the traffic. TCP segment
sizes are clamped to the PPPoE MTU. `status` and `monitor` on the console, and
the web overview, say whether the server is missing or refused the login. The
password is stored in clear text in `network`, as on OpenWrt: PAP and CHAP both
need it.

## Watching the router from the console

These work on the screen and on the serial port alike:

| Command | |
|---|---|
| `monitor` (or `top`) | live full-screen view, refreshed every second: uplink, CPU, memory, per-interface traffic rates and totals, services with PID, uptime, memory and restarts, DHCP leases, tracked connections and the log. Keys: `o` overview, `i` interfaces and services, `l` leases, `c` connections, `g` log (`a` toggles kernel messages), arrows/PgUp/PgDn scroll, `r` redraw after resizing the terminal, `q` quit |
| `follow` | the last messages, then new ones as they arrive, until a key is pressed |
| `dmesg` | the whole kernel log, including the boot |
| `log` | ArcGate's own messages |

A serial line does not tell the router how big the terminal is, so `monitor`
asks the terminal (the standard cursor-position report); terminals that do not
answer get 80×24. Only lines that change are re-sent, so an idle screen costs a
few hundred bytes per second, little enough for 9600 baud. While `monitor` or
`follow` run, the kernel stops printing on the console so the screen stays
readable; the messages show up in the view itself.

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
sudo make test-vm   # boots the image between a fake ISP and a fake LAN client;
                    # with Playwright for Node installed, also drives the web interface
sudo make test-vm-serial   # the same with the serial-only image
```

`test-vm` also needs `qemu-system-x86 ovmf dnsmasq-base udhcpc dnsutils curl nftables`.

## Layout

PID 1 (`init.rs`) mounts filesystems, supervises the services and feeds the
watchdog. It re-executes the same binary for each service, so they share memory
but fail and restart independently.

| Service | Source | Role |
|---|---|---|
| `netd` | `netd.rs` `wan.rs` `pppoe.rs` `nft.rs` `netlink.rs` | interfaces, VLANs, firewall, DHCP and PPPoE client |
| `dhcpd` | `dhcpd.rs` `dhcp.rs` | DHCP server |
| `dnsd` | `dns.rs` | DNS, runs as `nobody` |
| `httpd` | `http.rs` `web/index.html` | web interface and API (`tests/ui.js` drives it in a browser) |
| `timed` | `timed.rs` | clock |
| `screen`, `serial` | `console.rs` `monitor.rs` | local console and live views |

Services publish their state as small files in `/run/arcgate`. Persistent data
(configuration, leases, password hash) lives on the partition labelled
`arcgate-data`; without one, the system runs diskless and forgets on reboot.
