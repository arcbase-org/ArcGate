#!/bin/sh
# Build the kernel with the userspace binary embedded: the result is one EFI
# executable that contains the entire operating system.
#   KERNEL_SRC  unpacked Linux source tree (default: Ubuntu's linux-source package)
#   VARIANT     fragments to merge on top, in order: names (serial, wifi) from
#               kernel/, or paths of .config files. With wifi, hostapd and the
#               firmware are added to the root filesystem.
#   NAME        output build/arcgate-$NAME.efi (default: the names in VARIANT)
#   CONSOLE     serial port the kernel console uses (default ttyS0)
set -eu
cd "$(dirname "$0")/.."
root=$PWD
bin=${1:-target/x86_64-unknown-linux-gnu/release/arcgate}
console=${CONSOLE:-ttyS0}
case $console in ttyS[0-9] | ttyS[0-9][0-9]) ;; *) echo "CONSOLE must look like ttyS1" >&2; exit 1 ;; esac
fragments=kernel/arcgate_x86_64.config
suffix=
wifi=
for v in ${VARIANT:-}; do
	case $v in
	*/*) f=$v ;;
	*) f=kernel/$v.config suffix=$suffix-$v ;;
	esac
	[ -f "$f" ] || { echo "no $f" >&2; exit 1; }
	[ "$v" != wifi ] || wifi=1
	fragments="$fragments $f"
done
[ -z "${NAME:-}" ] || suffix=-$NAME
src=${KERNEL_SRC:-}
if [ -z "$src" ]; then
	tar=$(ls /usr/src/linux-source-*/linux-source-*.tar.bz2 /usr/src/linux-source-*.tar.bz2 2>/dev/null | head -n1)
	[ -n "$tar" ] || { echo "set KERNEL_SRC, or: apt install linux-source" >&2; exit 1; }
	src=$root/build/$(basename "$tar" .tar.bz2)
	[ -d "$src" ] || { mkdir -p build; tar xf "$tar" -C build; }
fi
out=$root/build/kernel$suffix
mkdir -p "$out"

# Contents of the root filesystem (/init is all there is without Wi-Fi). Everything else is created at boot.
cat > "$out/initramfs.list" <<EOF
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
dir /proc 0755 0 0
dir /sys 0755 0 0
dir /run 0755 0 0
dir /data 0755 0 0
file /init $root/$bin 0755 0 0
EOF
if [ -n "$wifi" ]; then
	[ -x build/hostapd ] || ./scripts/build-hostapd.sh
	./scripts/collect-firmware.sh
	{
		echo "file /hostapd $root/build/hostapd 0755 0 0"
		echo "dir /lib 0755 0 0"
		cd build
		find firmware -type d | sort | sed 's|.*|dir /lib/& 0755 0 0|'
		find firmware -type f | sort | sed "s|.*|file /lib/& $root/build/& 0644 0 0|"
		cd ..
	} >> "$out/initramfs.list"
fi

mk() { make -s -C "$src" O="$out" ARCH=x86_64 "$@"; }
mk tinyconfig
# One file per fragment, so that merge_config.sh lets later ones override earlier ones.
merged=
for f in $fragments; do
	sed "s/console=ttyS0,/console=$console,/" "$f" > "$out/$(basename "$f")"
	merged="$merged $(basename "$f")"
done
{
	echo "CONFIG_INITRAMFS_SOURCE=\"$out/initramfs.list\""
	echo "CONFIG_INITRAMFS_COMPRESSION_NONE=y" # the kernel image itself is zstd-compressed
} > "$out/initramfs.config"
(cd "$out" && "$src/scripts/kconfig/merge_config.sh" -m -O "$out" .config $merged initramfs.config >/dev/null 2>&1)
mk olddefconfig

# Kconfig drops options it cannot satisfy, and keeps options something else
# selects, without a word. Fail instead. The last fragment to name an option wins.
wanted=$(cat $fragments | sed -n 's/^\(CONFIG_[A-Z0-9_]*\)=y$/\1 y/p; s/^# \(CONFIG_[A-Z0-9_]*\) is not set$/\1 n/p' |
	awk '{ v[$1] = $2 } END { for (k in v) print k, v[k] }')
missing=$(echo "$wanted" | while read -r k v; do
	if [ "$v" = y ]; then grep -qxF "$k=y" "$out/.config" || echo "$k=y"
	else ! grep -qxF "$k=y" "$out/.config" || echo "$k off"; fi
done)
[ -z "$missing" ] || { echo "options not honoured by this kernel version:" $missing >&2; exit 1; }

mk -j"$(nproc)" bzImage
cp "$out/arch/x86/boot/bzImage" "build/arcgate$suffix.efi"
ls -l "build/arcgate$suffix.efi"
