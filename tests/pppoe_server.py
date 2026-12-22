#!/usr/bin/env python3
"""A small PPPoE access concentrator for tests/vm.py, in plain Python.

It answers on a tap device (VLAN-tagged or not), authenticates with CHAP-MD5
or PAP, hands out an address and DNS server with IPCP, and carries the IP
traffic to a TUN device, dropping packets bigger than PPPoE allows, as a real
line would. Events go to a log file, one JSON object per line, for the test
to check.

usage: pppoe_server.py IFACE VLAN USER PASSWORD chap|pap CLIENT_IP SERVER_IP DNS LOG
       (VLAN 0 = untagged; needs root, run it in the ISP's network namespace)
"""
import fcntl, hashlib, json, os, select, socket, struct, subprocess, sys, time

IFACE, VLAN, USER, PASSWORD, AUTH, CLIENT_IP, SERVER_IP, DNS, LOG = sys.argv[1:10]
VLAN = int(VLAN)
MAC = bytes.fromhex("02aa00000001")
DISC, SESS = 0x8863, 0x8864
LCP, PAP, CHAP, IPCP, IP = 0xC021, 0xC023, 0xC223, 0x8021, 0x0021
MTU = 1492
SOL_PACKET, PACKET_AUXDATA, TP_STATUS_VLAN_VALID = 263, 8, 0x10

log_file = open(LOG, "a", buffering=1)
def event(kind, **kw):
    log_file.write(json.dumps({"event": kind, **kw}) + "\n")

raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
raw.bind((IFACE, 0))
raw.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)

tun_fd = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(tun_fd, 0x400454CA, struct.pack("16sH", b"tunppp", 0x0001 | 0x1000))  # TUNSETIFF, IFF_TUN|IFF_NO_PI
subprocess.run(["ip", "link", "set", "tunppp", "up"], check=True)
subprocess.run(["ip", "route", "replace", CLIENT_IP + "/32", "dev", "tunppp"], check=True)

ip4 = socket.inet_aton
peer = None          # client MAC
sid = 0
state = {}

def tags(b):
    out, i = [], 0
    while i + 4 <= len(b):
        t, l = struct.unpack("!HH", b[i:i + 4])
        out.append((t, b[i + 4:i + 4 + l]))
        i += 4 + l
    return out

def send(dst, ethertype, payload):
    head = dst + MAC
    if VLAN:
        head += struct.pack("!HH", 0x8100, VLAN)
    raw.send(head + struct.pack("!H", ethertype) + payload)

def disc(dst, code, session, tag_list):
    body = b"".join(struct.pack("!HH", t, len(v)) + v for t, v in tag_list)
    send(dst, DISC, struct.pack("!BBHH", 0x11, code, session, len(body)) + body)

def ppp(proto, code, ident, data):
    pkt = struct.pack("!HBBH", proto, code, ident, len(data) + 4) + data
    send(peer, SESS, struct.pack("!BBHH", 0x11, 0, sid, len(pkt)) + pkt)

def opts(data):
    out, i = [], 0
    while i + 2 <= len(data):
        t, l = data[i], data[i + 1]
        if l < 2:
            break
        out.append((t, data[i + 2:i + l]))
        i += l
    return out

def opt(t, v):
    return bytes([t, len(v) + 2]) + v

def reset():
    state.clear()
    state.update(lcp_acked=False, lcp_ours=False, authed=False, ipcp_ours=False, ipcp_acked=False, challenge=os.urandom(16))

def start_lcp():
    auth = opt(3, struct.pack("!HB", CHAP, 5)) if AUTH == "chap" else opt(3, struct.pack("!H", PAP))
    ppp(LCP, 1, 1, opt(1, struct.pack("!H", MTU)) + auth + opt(5, os.urandom(4)))

def maybe_auth():
    if state["lcp_acked"] and state["lcp_ours"] and AUTH == "chap" and not state.get("challenged"):
        state["challenged"] = True
        ppp(CHAP, 1, 7, bytes([16]) + state["challenge"] + b"test-ac")

def start_ipcp():
    state["authed"] = True
    ppp(IPCP, 1, 1, opt(3, ip4(SERVER_IP)))

def handle_session(payload):
    global sid, peer
    proto, = struct.unpack("!H", payload[:2])
    if proto == IP:
        pkt = payload[2:]
        state["biggest"] = max(state.get("biggest", 0), len(pkt))
        if pkt[9] == 17 and pkt[22:24] == b"\x00\x35":
            event("dns")
        os.write(tun_fd, pkt)
        return
    if len(payload) < 6:
        return
    code, ident, length = struct.unpack("!BBH", payload[2:6])
    data = payload[6:2 + length]
    if proto == LCP:
        if code == 1:  # Configure-Request: ack whatever the client wants
            o = dict(opts(data))
            event("lcp_request", mru=struct.unpack("!H", o[1])[0] if 1 in o else None)
            ppp(LCP, 2, ident, data)
            state["lcp_acked"] = True
            maybe_auth()
        elif code == 2:
            state["lcp_ours"] = True
            maybe_auth()
            if AUTH == "pap":
                pass  # the client sends its credentials now
        elif code == 9:
            ppp(LCP, 10, ident, os.urandom(4) + data[4:])
        elif code == 8:
            event("protocol_reject", proto=struct.unpack("!H", data[:2])[0])
        elif code == 5:
            ppp(LCP, 6, ident, b"")
            event("lcp_terminate")
    elif proto == CHAP and code == 2:
        size = data[0]
        resp, name = data[1:1 + size], data[1 + size:].decode(errors="replace")
        good = resp == hashlib.md5(bytes([ident]) + PASSWORD.encode() + state["challenge"]).digest() and name == USER
        event("auth", method="chap", ok=good, user=name)
        ppp(CHAP, 3 if good else 4, ident, b"Welcome" if good else b"Bad password")
        if good and not state["authed"]:
            start_ipcp()
    elif proto == PAP and code == 1:
        ul = data[0]
        user = data[1:1 + ul].decode(errors="replace")
        pw = data[2 + ul:2 + ul + data[1 + ul]].decode(errors="replace")
        good = user == USER and pw == PASSWORD
        event("auth", method="pap", ok=good, user=user)
        ppp(PAP, 2 if good else 3, ident, b"\x00")
        if good:
            start_ipcp()
    elif proto == IPCP and state.get("authed"):
        if code == 1:
            o = opts(data)
            want = {3: ip4(CLIENT_IP), 129: ip4(DNS), 131: ip4(DNS)}
            nak = b"".join(opt(t, want[t]) for t, v in o if t in want and v != want[t])
            rej = b"".join(opt(t, v) for t, v in o if t not in want)
            if rej:
                ppp(IPCP, 4, ident, rej)
            elif nak:
                ppp(IPCP, 3, ident, nak)
            else:
                ppp(IPCP, 2, ident, data)
                state["ipcp_acked"] = True
        elif code == 2:
            state["ipcp_ours"] = True
        if state["ipcp_acked"] and state["ipcp_ours"] and not state.get("up"):
            state["up"] = True
            event("up", ip=CLIENT_IP)
            if AUTH == "chap":  # servers may challenge again during the session
                ppp(CHAP, 1, 8, bytes([16]) + state["challenge"] + b"test-ac")
    elif proto not in (LCP, PAP, CHAP, IPCP):
        event("unknown_protocol", proto=proto)

reset()
last_lcp = 0.0
while True:
    r, _, _ = select.select([raw, tun_fd], [], [], 1)
    # Like a real concentrator, repeat our Configure-Request until it is acknowledged.
    if sid and not state["lcp_ours"] and time.time() - last_lcp > 2:
        last_lcp = time.time()
        start_lcp()
    if tun_fd in r:
        pkt = os.read(tun_fd, 65535)
        if peer and sid and state.get("up"):
            if len(pkt) > MTU:
                state["oversize"] = state.get("oversize", 0) + 1
                event("oversize", size=len(pkt))
            else:
                payload = struct.pack("!H", IP) + pkt
                send(peer, SESS, struct.pack("!BBHH", 0x11, 0, sid, len(payload)) + payload)
    if raw not in r:
        continue
    frame, anc, _, addr = raw.recvmsg(2048, socket.CMSG_SPACE(32))
    if addr[2] == socket.PACKET_OUTGOING or len(frame) < 14:
        continue
    vid = 0
    for level, kind, data in anc:
        if level == SOL_PACKET and kind == PACKET_AUXDATA:
            status, _, _, _, _, tci, _ = struct.unpack("IIIHHHH", data[:20])
            if status & TP_STATUS_VLAN_VALID:
                vid = tci & 0xFFF
    ethertype, = struct.unpack("!H", frame[12:14])
    body = frame[14:]
    if ethertype == 0x8100:  # tag still in the data
        vid = struct.unpack("!H", body[:2])[0] & 0xFFF
        ethertype, = struct.unpack("!H", body[2:4])
        body = body[4:]
    if ethertype not in (DISC, SESS):
        continue
    if vid != VLAN:
        event("wrong_vlan", vlan=vid)
        continue
    src = frame[6:12]
    ver, code, session, length = struct.unpack("!BBHH", body[:6])
    payload = body[6:6 + length]
    if ethertype == DISC:
        t = tags(payload)
        uniq = [v for k, v in t if k == 0x0103]
        service = [v for k, v in t if k == 0x0101]
        echo = [(0x0101, service[0] if service else b"")] + [(0x0103, u) for u in uniq]
        if code == 0x09:
            event("padi", vlan=vid)
            disc(src, 0x07, 0, [(0x0102, b"test-ac"), (0x0104, b"cookie42")] + echo)
        elif code == 0x19:
            if (0x0104, b"cookie42") not in t:
                event("padr_without_cookie")
                continue
            peer, sid = src, int.from_bytes(os.urandom(2), "big") | 1
            reset()
            event("session", sid=sid)
            disc(src, 0x65, sid, echo)
            start_lcp()
        elif code == 0xA7:
            event("padt", sid=session, current=sid)
            if session == sid:
                sid = 0
                reset()
    elif ethertype == SESS and session == sid and src == peer:
        handle_session(payload)
