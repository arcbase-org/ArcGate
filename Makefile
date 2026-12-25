TARGET := x86_64-unknown-linux-gnu
BIN    := target/$(TARGET)/release/arcgate

.PHONY: all bin kernel image kernel-serial image-serial image-wifi test test-nft test-vm test-vm-serial test-wifi test-ipv6 test-bios clean
all: image

bin:
	cargo build --release --locked --target $(TARGET)
kernel: bin
	./scripts/build-kernel.sh $(BIN)
image: kernel
	./scripts/build-image.sh
# For boxes without a display: everything on the serial port (CONSOLE=ttyS1 to move it).
kernel-serial: bin
	VARIANT=serial ./scripts/build-kernel.sh $(BIN)
image-serial: kernel-serial
	./scripts/build-image.sh build/arcgate-serial.img build/arcgate-serial.efi
# With Wi-Fi drivers, their firmware and hostapd.
image-wifi: bin
	VARIANT=wifi ./scripts/build-kernel.sh $(BIN)
	./scripts/build-image.sh build/arcgate-wifi.img build/arcgate-wifi.efi

test:
	cargo test --locked
# Loads the real ruleset into a throwaway network namespace (root).
test-nft:
	unshare -n cargo test --locked kernel_accepts_ruleset -- --ignored --nocapture
# Boots the image in QEMU between a fake ISP and a fake LAN client (root).
test-vm:
	python3 -I tests/vm.py
test-vm-serial:
	python3 -I tests/vm.py build/arcgate-serial.img
# Wi-Fi with simulated radios, and IPv6 with a simulated provider, inside QEMU.
test-wifi:
	python3 -I tests/lab.py wifi
test-ipv6:
	python3 -I tests/lab.py ipv6
# Boots from a legacy BIOS, installs itself to an empty disk, boots that one.
test-bios:
	python3 -I tests/bios.py
clean:
	cargo clean
	rm -rf build
