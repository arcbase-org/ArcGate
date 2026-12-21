#!/bin/sh
# Build the kernel with the userspace binary embedded: the result is one EFI
# executable that contains the entire operating system.
#   KERNEL_SRC  unpacked Linux source tree (default: Ubuntu's linux-source package)
#   VARIANT     also merge kernel/$VARIANT.config; output build/arcgate-$VARIANT.efi
#   CONSOLE     serial port the kernel console uses (default ttyS0)
set -eu
cd "$(dirname "$0")/.."
root=$PWD
bin=${1:-target/x86_64-unknown-linux-gnu/release/arcgate}
variant=${VARIANT:-}
suffix=${variant:+-$variant}
console=${CONSOLE:-ttyS0}
case $console in ttyS[0-9] | ttyS[0-9][0-9]) ;; *) echo "CONSOLE must look like ttyS1" >&2; exit 1 ;; esac
fragments=kernel/arcgate_x86_64.config
if [ -n "$variant" ]; then
	[ -f "kernel/$variant.config" ] || { echo "no kernel/$variant.config" >&2; exit 1; }
	fragments="$fragments kernel/$variant.config"
fi
src=${KERNEL_SRC:-}
if [ -z "$src" ]; then
	tar=$(ls /usr/src/linux-source-*/linux-source-*.tar.bz2 /usr/src/linux-source-*.tar.bz2 2>/dev/null | head -n1)
	[ -n "$tar" ] || { echo "set KERNEL_SRC, or: apt install linux-source" >&2; exit 1; }
	src=$root/build/$(basename "$tar" .tar.bz2)
	[ -d "$src" ] || { mkdir -p build; tar xf "$tar" -C build; }
fi
out=$root/build/kernel$suffix
mkdir -p "$out"

# Contents of the root filesystem. Everything else is created at boot.
cat > "$out/initramfs.list" <<EOF
dir /dev 0755 0 0
nod /dev/console 0600 0 0 c 5 1
dir /proc 0755 0 0
dir /sys 0755 0 0
dir /run 0755 0 0
dir /data 0755 0 0
file /init $root/$bin 0755 0 0
EOF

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
