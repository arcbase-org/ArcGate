#!/usr/bin/env python3
"""Tests inside one virtual machine: the router, and around it a provider and
other computers that live in network namespaces of the same kernel.

  wifi   an access point and a client on simulated radios (mac80211_hwsim),
         with a real wpa_supplicant; the guest network
  ipv6   a provider with radvd, ISC dhcpd and pppoe-server; a LAN and a guest
         computer

Needs qemu-system-x86, busybox-static, iproute2, cpio, and for wifi: iw,
wpasupplicant; for ipv6: isc-dhcp-server, radvd, ppp, pppoe. No root.
Usage: lab.py [-v] [-n] wifi|ipv6     (-n: do not rebuild the router)
"""
import glob, http.server, os, re, shutil, socket, subprocess, sys, tempfile, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
B = f"{ROOT}/build/lab"
TOOLS = {
    "wifi": ["ip", "iw", "wpa_supplicant", "wpa_cli"],
    "ipv6": ["ip", "radvd", "dhcpd", "pppoe-server", "/usr/sbin/pppd"] + sorted(glob.glob("/usr/lib/pppd/*/pppoe.so") + glob.glob("/usr/lib/pppd/*/rp-pppoe.so")),
}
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
    env = {**os.environ, "ARCGATE_CONFIG": f"{ROOT}/tests/lab-config", "CARGO_TARGET_DIR": f"{B}/target"}
    subprocess.run(["cargo", "build", "-q", "--release", "--locked", "--target", TARGET], check=True, env=env)
    subprocess.run(["./scripts/build-kernel.sh", f"build/lab/target/{TARGET}/release/arcgate"], check=True,
                   env={**env, "VARIANT": "serial wifi tests/lab.config", "NAME": "lab"})


def build_tools(scene, port):
    """The client's programs, as an initrd on top of the image's own root filesystem."""
    top = f"{B}/{scene}"
    shutil.rmtree(top, ignore_errors=True)
    os.makedirs(f"{top}/bin")
    script = open(f"tests/lab-{scene}.sh").read().replace("PORT", str(port))
    open(f"{top}/test-init", "w").write(script)
    os.chmod(f"{top}/test-init", 0o755)
    shutil.copy("tests/lab-dhcp.sh", f"{top}/test-dhcp")
    os.chmod(f"{top}/test-dhcp", 0o755)
    shutil.copy("/bin/busybox", f"{top}/bin/busybox")
    path = os.environ["PATH"] + ":/usr/sbin:/sbin"
    for tool in TOOLS[scene]:
        src = shutil.which(tool, path=path) or tool
        dst = f"{top}/bin/{tool}" if "/" not in tool else top + tool
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copy(src, dst)
        for lib in re.findall(r"(/\S+) \(0x", subprocess.run(["ldd", src], capture_output=True, text=True).stdout):
            os.makedirs(os.path.dirname(top + lib), exist_ok=True)
            shutil.copy(os.path.realpath(lib), top + lib)
    for a in subprocess.run([f"{top}/bin/busybox", "--list"], capture_output=True, text=True).stdout.split():
        if not os.path.exists(f"{top}/bin/{a}"):
            os.symlink("busybox", f"{top}/bin/{a}")
    subprocess.run(f"find . | cpio -o -H newc --quiet -R 0:0 > ../{scene}.cpio", shell=True, cwd=top, check=True)


def nics(scene):
    """The router's LAN and WAN, then (ipv6) the other ends of its cables."""
    def nic(n, netdev):
        return ["-netdev", f"{netdev},id=n{n}", "-device", f"virtio-net-pci,netdev=n{n},romfile=,mac=52:54:00:00:00:0{n}"]
    if scene == "wifi":
        return nic(0, "hubport,hubid=1") + nic(1, "user")
    return [a for n, hub in enumerate([1, 2, 2, 1, 3, 3]) for a in nic(n, f"hubport,hubid={hub}")]


# What the test script asks for on the serial console, as it cannot type there.
TYPED = {
    "status-please": ["status"],
    "apply-please": ["apply"],
    "pppoe-please": ["set network.wan.proto=pppoe", "set network.wan.username=user@test", "set network.wan.password=s3cret-pw", "apply"],
}


def main():
    scene = next((a for a in sys.argv[1:] if a in TOOLS), None) or sys.exit(__doc__)
    os.makedirs(B, exist_ok=True)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Internet)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    if "-n" not in sys.argv:
        build_router()
    build_tools(scene, server.server_address[1])
    kvm = ["-enable-kvm", "-cpu", "host"] if os.path.exists("/dev/kvm") else ["-cpu", "max"]
    path = tempfile.mktemp(prefix="arcgate-lab-")
    q = subprocess.Popen(["qemu-system-x86_64", *kvm, "-smp", "2", "-m", "384", "-display", "none", "-monitor", "none", "-no-reboot",
                          "-kernel", "build/arcgate-lab.efi", "-initrd", f"{B}/{scene}.cpio", *nics(scene),
                          "-serial", f"unix:{path},server=on,wait=off"])
    log, asked, end = "", set(), time.time() + 160
    try:
        while not os.path.exists(path):
            time.sleep(0.05)
        s = socket.socket(socket.AF_UNIX)
        s.connect(path)
        s.settimeout(0.5)

        def listen(until, secs):
            nonlocal log
            stop, n = time.time() + secs, len(log)
            while time.time() < stop and until not in log[n:]:
                try:
                    log += s.recv(65536).decode(errors="replace")
                except socket.timeout:
                    pass

        while time.time() < end and "LAB done" not in log:
            listen("LAB ", 1)
            for mark, commands in TYPED.items():
                if f"LAB {mark}" in log and mark not in asked:
                    asked.add(mark)
                    for c in commands:
                        s.sendall(c.encode() + b"\n")
                        listen("\narcgate> ", 3)
        s.sendall(b"log\n")
        listen("\narcgate> ", 3)
    finally:
        q.kill()
    results = [(ok, name.strip()) for ok, name in re.findall(r"LAB (ok  |FAIL) (.*)", log)]
    if scene == "wifi":
        shown = re.search(r"wifi  radio0 \(phy0\) enabled  channel 36  clients 1", log)
        results.append(("ok  " if shown else "FAIL", "status shows the radio and its client"))
    if "exited" in log or "fatal" in log:
        results.append(("FAIL", "no service crashed"))
    if "LAB done" not in log:
        results.append(("FAIL", "the test ran to its end"))
    for ok, name in results:
        print(ok, name)
    bad = [r for r in results if r[0] == "FAIL"]
    if bad or "-v" in sys.argv:
        print(log[-14000:])
    print(f"{len(bad)} failed" if bad else "all passed")
    sys.exit(bool(bad))


main()
