#!/bin/busybox sh
# First program of the lab image: leaves this script running in the
# background as the "laptop", then becomes the router's init.
if [ "$1" != laptop ]; then
	/bin/busybox mknod /dev/null c 1 3 # until the kernel's /dev is mounted
	/bin/busybox setsid /bin/busybox sh /test-init laptop &
	exec /init
fi
export PATH=/bin
while [ ! -S /run/arcgate/hostapd/wlan0 ]; do sleep 1; done
exec >/dev/ttyS0 2>&1
mkdir -p /run/t
say() { echo "LAB $*"; }
# The second radio lives in a network namespace of its own: another computer.
unshare -n sleep 100000 &
pc=$!
sleep 1
iw phy phy1 set netns $pc
on() { nsenter -t $pc -n "$@"; }
dev=wlan1
on ip link set lo up
on ip link set $dev up
join() { # name, security options
	printf 'ctrl_interface=/run/t/wpa\nsae_pwe=2\nnetwork={\n ssid="%s"\n %s\n}\n' "$1" "$2" > /run/t/wpa.conf
	on wpa_supplicant -B -i $dev -c /run/t/wpa.conf -P /run/t/wpa.pid >/dev/null
	n=0
	while [ $n -lt 12 ]; do
		on wpa_cli -s /run/t -p /run/t/wpa -i $dev status > /run/t/status 2>/dev/null
		grep -q '^wpa_state=COMPLETED' /run/t/status && return 0
		sleep 1; n=$((n + 1))
	done
	return 1
}
leave() { kill $(cat /run/t/wpa.pid); on ip addr flush dev $dev; sleep 1; }
lease() { on udhcpc -i $dev -n -q -t 8 -T 1 -s /test-dhcp >/dev/null 2>&1; on ip -4 addr show dev $dev | sed -n 's/.*inet \([0-9.]*\).*/\1/p'; }
web() { on wget -q -T 4 -O - "http://$1" 2>/dev/null | grep -c "$2"; }
check() { if [ "$2" = "$3" ]; then say "ok   $1"; else say "FAIL $1 [got '$2', expected '$3']"; fi; }

join "Casa mia" 'key_mgmt=SAE
 psk="correct horse #1"
 ieee80211w=2' ; check "WPA3 client joins the home network" $? 0
check "it really uses WPA3 (SAE)" "$(sed -n 's/^key_mgmt=//p' /run/t/status)" SAE
ip=$(lease); check "it gets a LAN address" "${ip%.*}" 192.168.1
check "it opens the web interface" "$(web 192.168.1.1/ '<title>ArcGate')" 1
check "it reaches the internet" "$(web 10.0.2.2:PORT/ internet-ok)" 1
say "status-please"; sleep 4
leave
join "Casa mia" 'key_mgmt=WPA-PSK
 psk="correct horse #1"'; check "WPA2 client joins the same name" $? 0
leave
join "Casa mia" 'key_mgmt=WPA-PSK
 psk="wrong password"'; check "a wrong password is refused" $? 1
leave

join "Ospiti" 'key_mgmt=WPA-PSK
 psk="guest password"'; check "guest joins the guest network" $? 0
ip=$(lease); check "guest gets a guest address" "${ip%.*}" 192.168.50
check "guest reaches the internet" "$(web 10.0.2.2:PORT/ internet-ok)" 1
check "guest cannot open the router at its LAN address" "$(web 192.168.1.1/ .)" 0
check "guest cannot open the router at the guest address" "$(web 192.168.50.1/ .)" 0
on ping -c1 -W2 192.168.50.1 >/dev/null 2>&1; check "guest can ping the gateway" $? 0
# A device on the LAN side, reachable from the router itself.
ip addr add 192.168.1.77/32 dev lo
on nslookup arcgate.lan 192.168.50.1 2>&1 | grep -q "192.168.1.1"; check "guest DNS does not reveal local names" $? 1
check "guests are isolated from each other" "$(cat /sys/class/net/br-guest/brif/wlan0-1/isolated)" 1
leave

say apply-please; sleep 8
join "Casa mia" 'key_mgmt=SAE
 psk="correct horse #1"
 ieee80211w=2'; check "the access point is back after an apply" $? 0
leave
say done
