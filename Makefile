TARGET := x86_64-unknown-linux-gnu
BIN    := target/$(TARGET)/release/arcgate

.PHONY: all bin kernel image test test-nft test-vm clean
all: image

bin:
	cargo build --release --locked --target $(TARGET)
kernel: bin
	./scripts/build-kernel.sh $(BIN)
image: kernel
	./scripts/build-image.sh

test:
	cargo test --locked
# Loads the real ruleset into a throwaway network namespace (root).
test-nft:
	unshare -n cargo test --locked kernel_accepts_ruleset -- --ignored --nocapture
# Boots the image in QEMU between a fake ISP and a fake LAN client (root).
test-vm:
	python3 -I tests/vm.py
clean:
	cargo clean
	rm -rf build
