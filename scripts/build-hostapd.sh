#!/bin/sh
# Build hostapd, statically linked, for images with Wi-Fi: build/hostapd.
#   HOSTAPD_SRC  unpacked wpa_supplicant/hostapd source tree
#                (default: Ubuntu's source package, with its security fixes)
set -eu
cd "$(dirname "$0")/.."
root=$PWD
src=${HOSTAPD_SRC:-}
if [ -z "$src" ]; then
	src=$(ls -d build/wpa/wpa-*/ 2>/dev/null | head -n1)
	if [ -z "$src" ]; then
		mkdir -p build/wpa
		(cd build/wpa && apt-get source -qq hostapd) || {
			echo "set HOSTAPD_SRC, or enable deb-src in the apt sources" >&2; exit 1; }
		src=$(ls -d build/wpa/wpa-*/ | head -n1)
	fi
fi
# Only what an access point with a password needs: no RADIUS, no WPS, no WEP.
cat > "$src/hostapd/.config" <<EOC
CONFIG_DRIVER_NL80211=y
CONFIG_LIBNL32=y
CONFIG_TLS=openssl
CONFIG_IEEE80211N=y
CONFIG_IEEE80211AC=y
CONFIG_IEEE80211AX=y
CONFIG_SAE=y
CONFIG_ACS=y
CONFIG_NO_RADIUS=y
CONFIG_NO_ACCOUNTING=y
CONFIG_NO_VLAN=y
CONFIG_NO_RANDOM_POOL=y
EOC
make -s -C "$src/hostapd" clean >/dev/null
make -s -C "$src/hostapd" -j"$(nproc)" EXTRALIBS="-lm" LDFLAGS="-static -s" EXTRA_CFLAGS="-Os -ffunction-sections -Wno-deprecated-declarations" hostapd
mkdir -p build
cp "$src/hostapd/hostapd" "$root/build/hostapd"
ls -l build/hostapd
