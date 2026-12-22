#!/usr/bin/env python3
"""End-to-end test: boot the disk image under UEFI between a fake ISP and a fake
LAN client, each in its own network namespace, and use it as a router.

Needs root, qemu-system-x86, ovmf, iproute2, dnsmasq, udhcpc, dig, curl.
Usage: vm.py [image] [-v]   (default image: build/arcgate.img)
"""
import json, os, re, shutil, socket, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="arcgate-vm-")
SERVER = "198.51.100.1"   # "the internet", behind the ISP
ISP = "203.0.113.1"
IMAGE = next((a for a in sys.argv[1:] if not a.startswith("-")), f"{ROOT}/build/arcgate.img")
procs, failed = [], []


def sh(cmd, ns=None, check=True, timeout=30):
    if ns:
        cmd = ["ip", "netns", "exec", ns] + (["sh", "-c", cmd] if isinstance(cmd, str) else cmd)
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True, timeout=timeout)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: {r.stdout}{r.stderr}")
    return r.stdout.strip()


def spawn(cmd, ns=None):
    p = subprocess.Popen((["ip", "netns", "exec", ns] if ns else []) + cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    procs.append(p)
    return p


def check(name, ok, detail=""):
    print(("ok   " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)
    if not ok:
        failed.append(name)


def wait(f, secs):
    end = time.time() + secs
    while time.time() < end:
        try:
            v = f()
            if v:
                return v
        except Exception:
            pass
        time.sleep(0.05)
    return None


class Console:
    def __init__(self, path):
        self.s = wait(lambda: self._open(path), 10)
        self.log = ""

    def _open(self, path):
        s = socket.socket(socket.AF_UNIX)
        s.connect(path)
        s.settimeout(0.2)
        return s

    def until(self, text, secs, start=0):
        end = time.time() + secs
        while text not in self.log[start:] and time.time() < end:
            try:
                self.log += self.s.recv(65536).decode(errors="replace")
            except socket.timeout:
                pass
        return text in self.log[start:]

    def run(self, cmd, secs=10):
        n = len(self.log)
        self.s.sendall(cmd.encode() + b"\n")
        self.until("\narcgate> ", secs, n)
        return self.log[n:]


def api(method, path, body=None, header=True, host=None):
    cmd = ["curl", "-s", "-m", "10", "-w", "\n%{http_code}", "-b", f"{TMP}/jar", "-c", f"{TMP}/jar", "-X", method]
    if header:
        cmd += ["-H", "X-ArcGate: 1"]
    if host:
        cmd += ["-H", f"Host: {host}"]
    if body is not None:
        cmd += ["--data-binary", body]
    text, code = sh(cmd + [f"http://192.168.1.1{path}"], "arc-lan", check=False).rsplit("\n", 1)
    return int(code), text


def dig(name, *args):
    return sh(["dig", "+tries=1", "+time=4", "+short", "@192.168.1.1", name, *args], "arc-lan", check=False)


def lease():
    sh("ip addr flush dev arc1", "arc-lan")
    sh(["udhcpc", "-i", "arc1", "-n", "-q", "-t", "10", "-T", "1", "-x", "hostname:testpc", "-s", f"{TMP}/udhcpc.sh"], "arc-lan")
    return json.load(open(f"{TMP}/lease"))


def main():
    img = f"{TMP}/disk.img"
    shutil.copy(IMAGE, img)
    shutil.copy("/usr/share/OVMF/OVMF_VARS_4M.fd", f"{TMP}/vars.fd")
    for ns in ("arc-isp", "arc-lan"):
        sh(f"ip netns del {ns}", check=False)
        sh(f"ip netns add {ns}")
        sh("ip link set lo up", ns)
    for t in ("arc0", "arc1"):
        sh(f"ip link del {t}", check=False)
        sh(f"ip tuntap add {t} mode tap")
    with open(f"{TMP}/udhcpc.sh", "w") as f:
        f.write(f"""#!/bin/sh
[ "$1" = bound ] || exit 0
ip addr add $ip/$mask dev $interface
ip route add default via $router
echo "{{\\"ip\\":\\"$ip\\",\\"router\\":\\"$router\\",\\"dns\\":\\"$dns\\",\\"domain\\":\\"$domain\\"}}" > {TMP}/lease
""")
    os.chmod(f"{TMP}/udhcpc.sh", 0o755)
    kvm = ["-enable-kvm", "-cpu", "host"] if os.path.exists("/dev/kvm") else ["-cpu", "max"]
    t0 = time.time()
    qemu = spawn(["qemu-system-x86_64", *kvm, "-machine", "q35", "-smp", "2", "-m", "128", "-display", "none", "-monitor", "none",
           "-drive", "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd",
           "-drive", f"if=pflash,format=raw,file={TMP}/vars.fd",
           "-drive", f"if=virtio,format=raw,file={img}",
           "-netdev", "tap,id=lan,ifname=arc1,script=no,downscript=no", "-device", "virtio-net-pci,netdev=lan,romfile=",
           "-netdev", "tap,id=wan,ifname=arc0,script=no,downscript=no", "-device", "virtio-net-pci,netdev=wan,romfile=",
           "-serial", f"unix:{TMP}/serial,server=on,wait=off"])
    con = Console(f"{TMP}/serial")
    # QEMU holds the tap descriptors, so the interfaces can move to other namespaces.
    sh("ip link set arc0 netns arc-isp")
    sh("ip link set arc1 netns arc-lan")
    sh(f"ip addr add {ISP}/24 dev arc0; ip link set arc0 up; ip addr add {SERVER}/32 dev lo", "arc-isp")
    sh("ip link set arc1 up", "arc-lan")
    spawn(["dnsmasq", "-k", "-C", "/dev/null", "-i", "arc0", "--bind-interfaces", "--no-resolv", "--no-hosts", "--log-facility=/dev/null",
           "--dhcp-range=203.0.113.50,203.0.113.99,1h", f"--dhcp-option=3,{ISP}", f"--dhcp-option=6,{ISP}", "--dhcp-authoritative",
           f"--address=/www.example.test/{SERVER}", "--address=/evil.example.test/192.168.1.1", "--local-ttl=300",
           f"--dhcp-leasefile={TMP}/isp.leases", "--user=root"], "arc-isp")
    os.mkdir(f"{TMP}/www")
    with open(f"{TMP}/www/big", "wb") as f:
        f.write(os.urandom(4 << 20))
    server = f"""
import http.server, os
os.chdir({TMP + '/www'!r})
class H(http.server.SimpleHTTPRequestHandler):
    def do_GET(s):
        if s.path != '/ip': return super().do_GET()
        b = s.client_address[0].encode(); s.send_response(200); s.send_header('Content-Length', str(len(b))); s.end_headers(); s.wfile.write(b)
http.server.ThreadingHTTPServer(('', 8080), H).serve_forever()
"""
    spawn(["python3", "-c", server], "arc-isp")
    spawn(["python3", "-c", server], "arc-lan")

    check("boots to a prompt under UEFI", con.until("arcgate> ", 120), f"{time.time() - t0:.1f}s including firmware")
    if "serial" in os.path.basename(IMAGE):
        check("serial image shows the whole boot on the port", "Linux version" in con.log and "arcgate[init]: arcgate" in con.log)

    l = lease()
    check("LAN client gets a lease", l["router"] == l["dns"] == "192.168.1.1" and l["domain"] == "lan", l["ip"])
    wan = wait(lambda: re.search(r"wan   (203\.0\.113\.\d+)", con.run("status")), 15)
    check("WAN gets a lease from the ISP", wan, wan and wan[1])

    check("resolves the client's own name", dig("testpc.lan") == l["ip"])
    check("reverse lookup", dig("-x", l["ip"]) == "testpc.lan.")
    check("forwards to the ISP resolver", dig("www.example.test") == SERVER)
    check("DNS over TCP", dig("www.example.test", "+tcp") == SERVER)
    check("blocks DNS rebinding", dig("evil.example.test") == "" and dig("evil.example.test", "+tcp") == "")

    get = lambda url, ns="arc-lan": sh(["curl", "-s", "-m", "5", url], ns, check=False)
    check("NAT: the internet sees the WAN address", get(f"http://{SERVER}:8080/ip") == wan[1])
    sh(["curl", "-s", "-m", "60", "-o", f"{TMP}/got", f"http://{SERVER}:8080/big"], "arc-lan", timeout=70)
    check("bulk download is intact", open(f"{TMP}/got", "rb").read() == open(f"{TMP}/www/big", "rb").read())
    slow = spawn(["curl", "-s", "--limit-rate", "200k", "-o", "/dev/null", f"http://{SERVER}:8080/big"], "arc-lan")
    time.sleep(2)
    conns = con.run("connections")
    check("established flows use the fast path", "[OFFLOAD]" in conns)
    n = len(con.log)
    con.s.sendall(b"monitor\n")
    con.until("q quit", 10, n)
    time.sleep(2.5)  # a few refreshes, so traffic rates are measured
    con.until("never", 0.3)
    screen = con.log[n:]
    check("monitor shows uplink and live traffic", f"wan eth1 {wan[1]}/24" in screen and re.search(r"eth1 +wan +up .*[kMG]b/s", screen), )
    con.s.sendall(b"i")
    con.until("SERVICE", 5, n)
    con.until("never", 0.5)
    screen = con.log[n:]
    check("monitor lists every service as running", all(re.search(rf"{s} +\d+ ", screen) for s in ("netd", "dhcpd", "dnsd", "httpd", "timed")))
    m = len(con.log)
    con.s.sendall(b"c")
    check("monitor shows connections", con.until("[OFFLOAD]", 5, m))
    m = len(con.log)
    con.s.sendall(b"q")
    check("monitor quits back to the prompt", con.until("\narcgate> ", 5, m))
    slow.kill()
    n = len(con.log)
    con.s.sendall(b"follow\n")
    con.until("press any key", 5, n)
    con.s.sendall(b"x")
    check("follow streams the log until a key is pressed", con.until("\narcgate> ", 5, n) and "arcgate[" in con.log[n:])
    check("dmesg shows the kernel log", "Linux version" in con.run("dmesg"))

    def closed(port, proto="tcp"):
        code = f"import socket;s=socket.socket();s.settimeout(1);print(s.connect_ex(('{wan[1]}',{port})))"
        return sh(["python3", "-c", code], "arc-isp") not in ("0",)
    check("web and DNS are closed on the WAN", closed(80) and closed(53))
    check("WAN ping is ignored", "0 received" in sh(["ping", "-c1", "-W1", wan[1]], "arc-isp", check=False))
    sh(f"ip route add 192.168.1.0/24 via {wan[1]}", "arc-isp")
    check("LAN is unreachable from the WAN", get(f"http://{l['ip']}:8080/ip", "arc-isp") == "")

    check("API needs a login", api("GET", "/api/status")[0] == 401)
    check("API rejects foreign Host headers", api("GET", "/api/session", host="evil.example.test")[0] == 421)
    check("API rejects requests without the CSRF header", api("POST", "/api/setup", "hunter2hunter2", header=False)[0] == 403)
    check("first-run password setup", api("POST", "/api/setup", "hunter2hunter2")[0] == 200)
    check("setup works only once", api("POST", "/api/setup", "somethingelse")[0] == 403)
    st = json.loads(api("GET", "/api/status")[1])
    check("status", st["wan"]["ip"] == wan[1] and st["leases"][0]["name"] == "testpc" and st["dns_misses"] > 0,
          f"RAM used {(st['mem_total_kb'] - st['mem_free_kb']) / 1024:.0f} of {st['mem_total_kb'] / 1024:.0f} MiB")
    check("invalid config is refused", api("PUT", "/api/config/network", "config interface 'lan'")[0] == 400)

    fw = api("GET", "/api/config/firewall")[1]
    fw += f"\nconfig redirect\n\toption proto tcp\n\toption src_dport 8443\n\toption dest_ip {l['ip']}\n\toption dest_port 8080\n"
    check("save a port forward", api("PUT", "/api/config/firewall", fw)[0] == 200)
    check("saved but not applied is reported", json.loads(api("GET", "/api/status")[1])["pending"])
    dhcp = api("GET", "/api/config/dhcp")[1]
    bad = dhcp + "\nconfig host\n\toption name x\n\toption ip 10.9.9.9\n"
    bundle = lambda files: "".join(f"{n} {len(t.encode())}\n{t}" for n, t in files)
    check("multi-file save is validated as a whole", api("POST", "/api/config", bundle([("system", "config system\n\toption hostname changed\n"), ("dhcp", bad)]))[0] == 400
          and "changed" not in api("GET", "/api/config/system")[1])
    check("save a blocklist", api("PUT", "/api/config/blocklist", "0.0.0.0 www.example.test\n")[0] == 200)
    t = time.time()
    api("POST", "/api/apply")
    fwd = wait(lambda: get(f"http://{wan[1]}:8443/ip", "arc-isp") == ISP, 20)
    check("port forward works after apply", fwd, f"{time.time() - t:.1f}s")
    check("login survives an apply", wait(lambda: api("GET", "/api/status")[0] == 200, 5))
    check("applied configuration is no longer pending", not json.loads(api("GET", "/api/status")[1])["pending"])
    check("web interface shows recent messages", "arcgate[" in api("GET", "/api/log")[1])
    check("blocklist works", wait(lambda: dig("a.www.example.test") == "0.0.0.0", 5))

    if subprocess.run(["node", "-e", "require('playwright')"], capture_output=True).returncode == 0:
        out = sh(["node", f"{ROOT}/tests/ui.js", "http://192.168.1.1/", "hunter2hunter2", "testpc"], "arc-lan", check=False, timeout=120)
        for line in out.splitlines():
            if line[:5] in ("ok   ", "FAIL "):
                check(line[5:], line.startswith("ok"))
        check("port forward made in the web interface works", wait(lambda: get(f"http://{wan[1]}:8444/ip", "arc-isp") == ISP, 20))
    else:
        print("skip web interface checks: Playwright for Node is not installed")
    n = len(con.log)
    con.s.sendall(b"set system.@system[0].hostname=rebooted\n")
    con.until("saved", 5, n)
    n = len(con.log)
    con.s.sendall(b"reboot\n")
    check("reboots", con.until("arcgate> ", 5, n) and con.until("type 'help'", 120, n))
    check("lease survives a reboot", wait(lambda: dig("testpc.lan") == l["ip"], 20))
    check("config survives a reboot", dig("rebooted.lan") == "192.168.1.1")
    check("password survives a reboot", api("POST", "/api/login", "wrong-password")[0] == 401 and api("POST", "/api/login", "hunter2hunter2")[0] == 200)
    log = con.run("log")
    check("no service crashed", "exited" not in log and "fatal" not in log)
    con.s.sendall(b"poweroff\n")
    check("powers off", wait(lambda: qemu.poll() is not None, 20))
    if failed or "-v" in sys.argv:
        print(log)
        print(con.log[-3000:])


try:
    main()
finally:
    for p in procs:
        p.kill()
    for ns in ("arc-isp", "arc-lan"):
        sh(f"ip netns del {ns}", check=False)
    shutil.rmtree(TMP, ignore_errors=True)
print(f"\n{len(failed)} failed" if failed else "\nall passed")
sys.exit(bool(failed))
