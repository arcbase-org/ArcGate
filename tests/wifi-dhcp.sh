#!/bin/busybox sh
# udhcpc script of the simulated laptop.
[ "$1" = bound ] || exit 0
/bin/busybox ip addr add "$ip/$mask" dev "$interface"
/bin/busybox ip route add default via "$router"
