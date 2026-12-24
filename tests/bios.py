#!/usr/bin/env python3
"""Boots the image from a legacy BIOS (SeaBIOS) as a USB stick, installs it to an
empty disk with the console's `install`, and boots that disk alone.

Needs qemu-system-x86; no root. Usage: bios.py [image]   (default: build/arcgate-serial.img)
"""
import os, socket, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IMAGE = sys.argv[1] if len(sys.argv) > 1 else f"{ROOT}/build/arcgate-serial.img"
PORT = int(os.environ.get("SERIAL", "0"))  # which serial port the image uses
TMP = tempfile.mkdtemp(prefix="arcgate-bios-")
failed = 0


class Machine:
    def __init__(self, *disks):
        self.path = tempfile.mktemp(dir=TMP)
        kvm = ["-enable-kvm", "-cpu", "host"] if os.path.exists("/dev/kvm") else ["-cpu", "max"]
        self.q = subprocess.Popen(["qemu-system-x86_64", *kvm, "-m", "256", "-display", "none", "-monitor", "none", "-net", "none",
                                   "-device", "qemu-xhci", *["-serial", "null"] * PORT, "-serial", f"unix:{self.path},server=on,wait=off", *disks])
        while not os.path.exists(self.path):
            time.sleep(0.05)
        self.s = socket.socket(socket.AF_UNIX)
        self.s.connect(self.path)
        self.s.settimeout(0.3)
        self.log = ""

    def run(self, cmd, until="\narcgate> ", secs=60):
        n = len(self.log)
        if cmd:
            self.s.sendall(cmd.encode() + b"\n")
        end = time.time() + secs
        while until not in self.log[n:] and time.time() < end:
            try:
                self.log += self.s.recv(65536).decode(errors="replace")
            except socket.timeout:
                pass
        return self.log[n:]


def check(name, ok, detail=""):
    global failed
    failed += not ok
    print(("ok   " if ok else "FAIL ") + name + ("" if ok else f"\n{detail[-1500:]}"), flush=True)


disk = f"{TMP}/internal.img"
with open(disk, "wb") as f:
    f.truncate(512 << 20)
usb = ["-drive", f"id=u,if=none,format=raw,snapshot=on,file={IMAGE}", "-device", "usb-storage,drive=u,bootindex=1"]
sata = ["-drive", f"id=d,if=none,format=raw,file={disk}", "-device", "virtio-blk-pci,drive=d"]
m = Machine(*usb, *sata)
out = m.run("", secs=90)
check("boots from USB with a legacy BIOS", "arcgate> " in out, out)
check("finds its data partition", "no arcgate-data partition" not in m.run("log"), m.log)
m.run("set system.@system[0].hostname=copied")
out = m.run("install")
check("lists the disks", "vda" in out and "ArcGate is on this one" in out, out)
check("asks before erasing", "type 'install vda yes'" in m.run("install vda"), m.log)
check("installs to the other disk", "done:" in m.run("install vda yes", "done:"), m.log)
m.s.sendall(b"poweroff\n")
try:
    m.q.wait(20)
except subprocess.TimeoutExpired:
    m.q.kill()
m = Machine("-drive", f"id=d,if=none,format=raw,file={disk}", "-device", "virtio-blk-pci,drive=d,bootindex=1")
out = m.run("", secs=90)
check("the installed disk boots by itself", "arcgate> " in out, out)
check("the configuration came along", "copied |" in m.run("status"), m.log)
m.q.kill()
print(f"{failed} failed" if failed else "all passed")
sys.exit(bool(failed))
