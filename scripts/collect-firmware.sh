#!/bin/sh
# Collect the Wi-Fi firmware in scripts/firmware.list into build/firmware.
#   FIRMWARE  directory to take it from (default: the installed packages in
#             /lib/firmware, else Ubuntu's firmware packages, unpacked in build)
set -eu
cd "$(dirname "$0")/.."
dirs="${FIRMWARE:-/lib/firmware} build/linux-firmware/lib/firmware build/linux-firmware/usr/lib/firmware"
rm -rf build/firmware
grep -v '^#' scripts/firmware.list | while read -r f; do
	mkdir -p "build/firmware/$(dirname "$f")"
	found=
	for try in 1 2; do
		for d in $dirs; do
			if [ -e "$d/$f" ]; then cp -L "$d/$f" "build/firmware/$f"; found=1; break 2; fi
			if [ -e "$d/$f.zst" ]; then zstd -dqf "$d/$f.zst" -o "build/firmware/$f"; found=1; break 2; fi
		done
		[ ! -d build/linux-firmware ] || break
		mkdir -p build/linux-firmware
		(cd build/linux-firmware && apt-get download -qq linux-firmware-qualcomm-wireless linux-firmware-mediatek &&
			for p in ./*.deb; do dpkg-deb -x "$p" . && rm "$p"; done)
	done
	[ -n "$found" ] || { echo "firmware $f not found (apt install linux-firmware-qualcomm-wireless linux-firmware-mediatek wireless-regdb)" >&2; exit 1; }
done
