#!/bin/busybox sh
# First program of the lab image, IPv6 scenario: leaves this script running in
# the background as provider and computers, then becomes the router's init.
if [ "$1" != lab ]; then
	/bin/busybox mknod /dev/null c 1 3 # until the kernel's /dev is mounted
	/bin/busybox mkdir -p /dev/pts /etc/ppp
	echo '* * "s3cret-pw" *' > /etc/ppp/chap-secrets
	/bin/busybox chmod 600 /etc/ppp/chap-secrets
	echo 'root:x:0:0:root:/:/bin/sh' > /etc/passwd # radvd looks it up
	: > /etc/ppp/options
	printf 'require-chap\nipv6 ,\nlcp-echo-interval 10\nlcp-echo-failure 3\n' > /etc/ppp/pppoe-server-options
	/bin/busybox ln -s /run /var
	/bin/busybox setsid /bin/busybox sh /test-init lab &
	exec /init
fi
export PATH=/bin
umask 022
while [ ! -e /run/arcgate/net.ready ]; do sleep 1; done
exec >/dev/ttyS0 2>&1
mkdir -p /run/t/www /run/t/pc /run/lib/dhcp /run/run
say() { echo "LAB $*"; }
check() { if [ "$2" = "$3" ]; then say "ok   $1"; else say "FAIL $1 [got '$2', expected '$3']"; fi; }
computer() { unshare -n sleep 100000 & eval "$1=$!"; sleep 1; ip link set "$2" netns $!; }
computer isp eth2; computer pc eth3; computer gpc eth5
isp() { nsenter -t $isp -n "$@"; }
pc() { nsenter -t $pc -n "$@"; }
gpc() { nsenter -t $gpc -n "$@"; }

# --- the provider: router advertisements, DHCPv6 with prefix delegation, and a web server
isp sh -c 'ip link set lo up; ip link set eth2 up; echo 1 > /proc/sys/net/ipv6/conf/all/forwarding; echo 1 > /proc/sys/net/ipv4/ip_forward
ip addr add 203.0.113.1/24 dev eth2; ip addr add 198.51.100.1/32 dev lo
ip -6 addr add 2001:db8:0:1::1/64 dev eth2; ip -6 addr add 2001:db8:ffff::1/128 dev lo
ip -6 route add 2001:db8:100::/40 via fe80::5054:ff:fe00:1 dev eth2'
echo internet-ok > /run/t/www/index.html; echo private > /run/t/pc/index.html
isp httpd -p '[::]:80' -h /run/t/www
radvd_conf() { # interface
	rm -f /run/t/radvd.conf
	printf 'interface %s { AdvSendAdvert on; UnicastOnly off; MinRtrAdvInterval 3; MaxRtrAdvInterval 5; AdvManagedFlag on; AdvOtherConfigFlag on; };\n' "$1" > /run/t/radvd.conf
	chmod 444 /run/t/radvd.conf # radvd insists
	isp radvd -C /run/t/radvd.conf -p /run/t/radvd.pid -m stderr 2>/run/t/radvd.log
}
dhcp_start() { # first prefix, interface
	cat > /run/t/dhcpd.conf <<X
authoritative;
server-duid EN 2495 "arcgate-lab";
default-lease-time 120;
preferred-lifetime 60;
option dhcp-renewal-time 8;
option dhcp-rebinding-time 16;
subnet6 $3 { range6 ${3%/64}1000 ${3%/64}2000; prefix6 $1 ${1%::}:ff00:: /56; }
X
	: > /run/t/leases$1
	isp dhcpd -6 -f -cf /run/t/dhcpd.conf -lf /run/t/leases$1 -pf /run/t/dhcpd.pid "$2" 2>/run/t/dhcpd.log &
	sleep 1
}
radvd_conf eth2
dhcp_start 2001:db8:100:: eth2 2001:db8:0:1::/64

# --- the computers
for n in pc:eth3 gpc:eth5; do ${n%:*} sh -c "ip link set lo up; ip link set ${n#*:} up"; done
pc httpd -p '[::]:80' -h /run/t/pc
addr() { $1 ip -6 addr show dev $2 scope global | grep -v deprecated | sed -n "s/.*inet6 \($3[0-9a-f:]*\).*/\1/p" | head -n1; }
await() { # seconds, command...: the first output it prints,
	# once duplicate address detection has had its two seconds
	n=$1; shift
	while [ $n -gt 0 ]; do r=$("$@"); [ -n "$r" ] && { sleep 2; echo "$r"; return; }; sleep 1; n=$((n - 1)); done
}
a=$(await 30 addr pc eth3 2001:db8:100:)
check "a LAN computer makes itself an address in the delegated prefix" "${a:+yes}" yes
if [ -z "$a" ]; then
	cat /run/t/dhcpd.log /run/t/radvd.log; isp ip -6 addr; cat /run/arcgate/wan6; ip -6 addr; ip -6 route; say done; exit
fi
check "it reaches the internet over IPv6" "$(pc wget -q -T 4 -O - 'http://[2001:db8:ffff::1]/')" internet-ok
r=$(ip -6 addr show dev br-lan scope global | sed -n 's/.*inet6 \([0-9a-f:]*\).*/\1/p' | head -n1)
check "the router's DNS answers over IPv6" "$(pc nslookup arcgate.lan $r 2>&1 | grep -c 192.168.1.1)" 1
check "the computer's own web server works" "$(pc wget -q -T 4 -O - "http://[$a]/")" private
check "but the internet cannot reach it" "$(isp wget -q -T 4 -O - "http://[$a]/" 2>/dev/null)" ""
isp ping -6 -c1 -W2 $a >/dev/null 2>&1; check "not even with a ping" $? 1
check "nor the router's DNS" "$(isp nslookup arcgate.lan $r 2>&1 | grep -c 192.168.1.1)" 0
isp ping -6 -c1 -W2 2001:db8:0:1::1 >/dev/null 2>&1; check "(the provider's ping works)" $? 0
g=$(await 20 addr gpc eth5 2001:db8:100:)
check "a guest gets IPv6 from another subnet" "$([ -n "$g" ] && [ "${g%:*:*:*:*}" != "${a%:*:*:*:*}" ] && echo yes)" yes
check "a guest reaches the internet over IPv6" "$(gpc wget -q -T 4 -O - 'http://[2001:db8:ffff::1]/')" internet-ok
check "a guest cannot reach the LAN over IPv6" "$(gpc wget -q -T 4 -O - "http://[$a]/" 2>/dev/null)" ""
check "guest DNS over IPv6 hides local names" "$(gpc nslookup arcgate.lan $r 2>&1 | grep -c 192.168.1.1)" 0
check "the router has an address of its own" "$(ip -6 addr show dev eth1 scope global | grep -c 2001:db8:0:1:)" 1
check "unused parts of the prefix are rejected" "$(ip -6 route | grep -c '^unreachable 2001:db8:100:.*/56')" 1
say status-please; sleep 3

# --- the provider changes the prefix
kill $(cat /run/t/dhcpd.pid); sleep 1
isp ip -6 route add 2001:db8:200::/40 via fe80::5054:ff:fe00:1 dev eth2
dhcp_start 2001:db8:200:: eth2 2001:db8:0:1::/64
b=$(await 40 addr pc eth3 2001:db8:200:)
check "a changed prefix reaches the computers" "${b:+yes}" yes
check "the old one is no longer used" "$(addr pc eth3 2001:db8:100:)" ""
check "the internet works with the new one" "$(pc wget -q -T 4 -O - 'http://[2001:db8:ffff::1]/')" internet-ok

# --- the same over PPPoE, with the real pppd
kill $(cat /run/t/dhcpd.pid) $(cat /run/t/radvd.pid); sleep 1
mkdir -p /dev/pts; mount -t devpts devpts /dev/pts
isp ip -6 route del 2001:db8:100::/40; isp ip -6 route del 2001:db8:200::/40; isp ip addr del 203.0.113.1/24 dev eth2
isp pppoe-server -I eth2 -L 203.0.113.1 -R 203.0.113.100 -k -F -O /etc/ppp/pppoe-server-options >/run/t/pppoe.log 2>&1 &
say pppoe-please
ppp() { isp ip -6 addr show dev ppp0 2>/dev/null | sed -n 's/.*inet6 \(fe80[0-9a-f:]*\).*/\1/p'; }
await 30 ppp >/run/t/ll
check "PPPoE carries IPv6 (IPV6CP with pppd)" "$([ -s /run/t/ll ] && await 10 sh -c "ip -6 addr show dev ppp0 | grep -c 'inet6 fe80'")" 1
peer=$(ip -6 addr show dev ppp0 | sed -n 's/.*inet6 \(fe80[0-9a-f:]*\).*/\1/p' | head -n1)
[ -n "$peer" ] || { cat /run/t/pppoe.log; say done; exit; }
isp ip -6 addr add 2001:db8:0:2::1/64 dev ppp0
isp ip -6 route add 2001:db8:300::/40 via $peer dev ppp0
radvd_conf ppp0
dhcp_start 2001:db8:300:: ppp0 2001:db8:0:2::/64
c=$(await 40 addr pc eth3 2001:db8:300:)
check "prefix delegation works over PPPoE" "${c:+yes}" yes
check "the internet works over PPPoE and IPv6" "$(pc wget -q -T 4 -O - 'http://[2001:db8:ffff::1]/')" internet-ok
check "the firewall holds there too" "$(isp wget -q -T 4 -O - "http://[$c]/" 2>/dev/null)" ""
if [ -z "$c" ]; then cat /run/t/dhcpd.log /run/t/radvd.log /run/t/pppoe.log; isp ip addr; ip addr; ip -6 route; fi
say done
