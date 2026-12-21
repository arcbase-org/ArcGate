#!/bin/sh
# Build the kernel with the userspace binary embedded: the result is one EFI
# executable that contains the entire operating system.
#   KERNEL_SRC  unpacked Linux source tree (default: Ubuntu's linux-source package)
set -eu
cd "$(dirname "$0")/.."
root=$PWD
bin=${1:-target/x86_64-unknown-linux-gnu/release/arcgate}
src=${KERNEL_SRC:-}
if [ -z "$src" ]; then
	tar=$(ls /usr/src/linux-source-*/linux-source-*.tar.bz2 /usr/src/linux-source-*.tar.bz2 2>/dev/null | head -n1)
	[ -n "$tar" ] || { echo "set KERNEL_SRC, or: apt install linux-source" >&2; exit 1; }
	src=$root/build/$(basename "$tar" .tar.bz2)
	[ -d "$src" ] || { mkdir -p build; tar xf "$tar" -C build; }
fi
out=$root/build/kernel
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
{
	cat kernel/arcgate_x86_64.config
	echo "CONFIG_INITRAMFS_SOURCE=\"$out/initramfs.list\""
	echo "CONFIG_INITRAMFS_COMPRESSION_NONE=y" # the kernel image itself is zstd-compressed
} > "$out/fragment"
(cd "$out" && "$src/scripts/kconfig/merge_config.sh" -m -O "$out" .config fragment >/dev/null 2>&1)
mk olddefconfig

# Kconfig drops options it cannot satisfy without a word. Fail instead.
missing=$(grep '^CONFIG_.*=y$' kernel/arcgate_x86_64.config | while read -r l; do grep -qxF "$l" "$out/.config" || echo "$l"; done)
[ -z "$missing" ] || { echo "options not honoured by this kernel version:" "$missing" >&2; exit 1; }

mk -j"$(nproc)" bzImage
cp "$out/arch/x86/boot/bzImage" build/arcgate.efi
ls -l build/arcgate.efi
