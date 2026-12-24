#!/usr/bin/env python3
"""Wi-Fi and guest network test: boots the router with two simulated radios
(mac80211_hwsim) in QEMU. One is the access point, the other a client run by
tests/wifi-init.sh in its own network namespace, with a real wpa_supplicant.

Needs qemu-system-x86, busybox-static, iw, wpasupplicant, cpio; no root.
Usage: wifi.py [-v] [-n]     (-n: do not rebuild the router)
"""
import http.server, os, re, shutil, socket, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
B = f"{ROOT}/build/wifi-test"
TARGET = "x86_64-unknown-linux-gnu"


class Internet(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "11")
        self.end_headers()
        self.wfile.write(b"internet-ok")

    def log_message(self, *a):
        pass


def build_router():
    env = {**os.environ, "ARCGATE_CONFIG": f"{ROOT}/tests/wifi-config", "CARGO_TARGET_DIR": f"{B}/target"}
    subprocess.run(["cargo", "build", "-q", "--release", "--locked", "--target", TARGET], check=True, env=env)
    subprocess.run(["./scripts/build-kernel.sh", f"build/wifi-test/target/{TARGET}/release/arcgate"], check=True,
                   env={**env, "VARIANT": "serial wifi tests/hwsim.config", "NAME": "wifi-test"})


def build_tools(port):
    """The client's programs, as an initrd on top of the image's own root filesystem."""
    top = f"{B}/tools"
    shutil.rmtree(top, ignore_errors=True)
    os.makedirs(f"{top}/bin")
    script = open("tests/wifi-init.sh").read().replace("PORT", str(port))
    open(f"{top}/test-init", "w").write(script)
    os.chmod(f"{top}/test-init", 0o755)
    shutil.copy("tests/wifi-dhcp.sh", f"{top}/test-dhcp")
    os.chmod(f"{top}/test-dhcp", 0o755)
    shutil.copy("/bin/busybox", f"{top}/bin/busybox")
    path = os.environ["PATH"] + ":/usr/sbin:/sbin"
    for tool in ("iw", "wpa_supplicant", "wpa_cli"):
        src = shutil.which(tool, path=path)
        shutil.copy(src, f"{top}/bin/{tool}")
        for lib in re.findall(r"(/\S+) \(0x", subprocess.run(["ldd", src], capture_output=True, text=True).stdout):
            os.makedirs(os.path.dirname(top + lib), exist_ok=True)
            shutil.copy(os.path.realpath(lib), top + lib)
    for a in subprocess.run([f"{top}/bin/busybox", "--list"], capture_output=True, text=True).stdout.split():
        if not os.path.exists(f"{top}/bin/{a}"):
            os.symlink("busybox", f"{top}/bin/{a}")
    subprocess.run("find . | cpio -o -H newc --quiet -R 0:0 > ../tools.cpio", shell=True, cwd=top, check=True)


def main():
    os.makedirs(B, exist_ok=True)
    port = 18099
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Internet)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    if "-n" not in sys.argv:
        build_router()
    build_tools(port)
    kvm = ["-enable-kvm", "-cpu", "host"] if os.path.exists("/dev/kvm") else ["-cpu", "max"]
    path = tempfile.mktemp(prefix="arcgate-wifi-")
    q = subprocess.Popen(["qemu-system-x86_64", *kvm, "-smp", "2", "-m", "384", "-display", "none", "-monitor", "none", "-no-reboot",
                          "-kernel", "build/arcgate-wifi-test.efi", "-initrd", f"{B}/tools.cpio",
                          "-netdev", "hubport,id=lan,hubid=1", "-device", "virtio-net-pci,netdev=lan,romfile=",
                          "-netdev", "user,id=wan", "-device", "virtio-net-pci,netdev=wan,romfile=",
                          "-serial", f"unix:{path},server=on,wait=off"])
    log, asked, end = "", 0, time.time() + 100
    try:
        while not os.path.exists(path):
            time.sleep(0.05)
        s = socket.socket(socket.AF_UNIX)
        s.connect(path)
        s.settimeout(0.5)
        while time.time() < end and "WIFI-TEST done" not in log:
            try:
                log += s.recv(65536).decode(errors="replace")
            except socket.timeout:
                pass
            if "station-online" in log and not asked:
                asked = 1
                s.sendall(b"status\n")
        s.sendall(b"log\n")
        try:
            while True:
                log += s.recv(65536).decode(errors="replace")
        except socket.timeout:
            pass
    finally:
        q.kill()
    results = re.findall(r"WIFI-TEST (ok  |FAIL) (.*)", log)
    shown = re.search(r"wifi  radio0 \(phy0\) enabled  channel 36  clients 1", log)
    results.append(("ok  " if shown else "FAIL", "status shows the radio and its client"))
    if "WIFI-TEST done" not in log:
        results.append(("FAIL", "the test ran to its end"))
    for ok, name in results:
        print(ok, name.strip())
    bad = [r for r in results if r[0] == "FAIL"]
    if bad or "-v" in sys.argv:
        print(log[-9000:])
    print(f"{len(bad)} failed" if bad else "all passed")
    sys.exit(bool(bad))


main()
