#!/bin/sh
# Assemble a UEFI-bootable disk image: ESP with the OS, ext4 partition with the config.
set -eu
cd "$(dirname "$0")/.."
img=${1:-build/arcgate.img}
efi=${2:-build/arcgate.efi}
esp=64 data=32 # MiB; one-sector clusters keep the ESP a valid FAT32 (>= 65525 clusters)
rm -f "$img"
truncate -s $((esp + data + 2))M "$img"
sfdisk -q "$img" <<EOF
label: gpt
start=1MiB, size=${esp}MiB, type=C12A7328-F81F-11D2-BA4B-00A0C93EC93B, name="arcgate-boot"
start=$((esp + 1))MiB, size=${data}MiB, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name="arcgate-data"
EOF
mformat -i "$img@@1M" -F -c 1 -T $((esp * 2048)) -h 64 -s 32 -v ARCGATE ::
mmd -i "$img@@1M" ::/EFI ::/EFI/BOOT
mcopy -i "$img@@1M" "$efi" ::/EFI/BOOT/BOOTX64.EFI
mke2fs -q -t ext4 -L arcgate-data -E offset=$(((esp + 1) << 20)) "$img" ${data}M
ls -l "$img"
