TARGET := x86_64-unknown-linux-gnu
BIN    := target/$(TARGET)/release/arcgate

.PHONY: all bin kernel image kernel-serial image-serial test test-nft test-vm test-vm-serial clean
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
clean:
	cargo clean
	rm -rf build
