#!/usr/bin/env python3
"""The other side of Hydra's network discovery VM test (w27-m; docs/net-discovery.md).

Runs in the WSL network namespace of tests/discovery/vm-discovery.sh, on the tap device the
VM's card is attached to (10.27.0.1/24), and plays a small LAN:

  * a DHCP server: the VM gets 10.27.0.15/24 (router and name server 10.27.0.1);
  * an HTTP server (the guest script and its files, and a few endpoints: /hostname?name=X
    makes the querier below look up X.local, /resolved tells what it found, /mdnslog the
    mDNS names the VM announced, /say?msg= logs a line);
  * an mDNS responder (RFC 6762/6763) for the host name peer27.local and two services:
    an IPP Everywhere printer "W27 Test Printer" (_ipp._tcp, port 8631: ippeveprinter, run
    by vm-discovery.sh with its own DNS-SD off) and a web page (_http._tcp); it announces
    them at start and every 20 s, and answers queries (multicast, or unicast to QU ones);
  * an mDNS querier: looks up the VM's NAME.local (A) every 2 s once told the name, and logs
    every mDNS message the VM sends (IPv4 and IPv6), so the test sees both directions.

    python3 peer.py --dir WWW --port PORT --log LOG   (root: ports 67 and 5353)
"""
import argparse
import http.server
import json
import socket
import struct
import threading
import time
import urllib.parse

ME = "10.27.0.1"
VM = "10.27.0.15"
IFNAME = "t27"
MDNS = ("224.0.0.251", 5353)
LOG = None
lock = threading.Lock()
state = {"query": None, "resolved": [], "seen": {}, "seen6": {}}


def log(*a):
    with lock:
        line = time.strftime("%H:%M:%S ") + " ".join(str(x) for x in a)
        print(line, flush=True)
        if LOG:
            with open(LOG, "a") as f:
                f.write(line + "\n")


# ----------------------------------------------------------------------
# DHCP
# ----------------------------------------------------------------------

def dhcp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, IFNAME.encode())
    s.bind(("0.0.0.0", 67))
    while True:
        p, _ = s.recvfrom(2048)
        if len(p) < 240 or p[0] != 1 or p[236:240] != b"\x63\x82\x53\x63":
            continue
        opts = p[240:]
        mtype = None
        i = 0
        while i < len(opts) and opts[i] != 255:
            if opts[i] == 0:
                i += 1
                continue
            t, l = opts[i], opts[i + 1]
            if t == 53:
                mtype = opts[i + 2]
            i += 2 + l
        if mtype not in (1, 3):
            continue
        reply = 2 if mtype == 1 else 5
        xid, flags, chaddr = p[4:8], p[10:12], p[28:44]
        r = bytearray(240)
        r[0], r[1], r[2] = 2, 1, 6
        r[4:8] = xid
        r[10:12] = flags
        r[16:20] = socket.inet_aton(VM)
        r[20:24] = socket.inet_aton(ME)
        r[28:44] = chaddr
        r[236:240] = b"\x63\x82\x53\x63"
        o = bytes([53, 1, reply, 54, 4]) + socket.inet_aton(ME)
        o += bytes([51, 4]) + struct.pack(">I", 3600)
        o += bytes([1, 4]) + socket.inet_aton("255.255.255.0")
        o += bytes([3, 4]) + socket.inet_aton(ME)
        o += bytes([6, 4]) + socket.inet_aton(ME)
        o += bytes([28, 4]) + socket.inet_aton("10.27.0.255")
        o += bytes([255])
        s.sendto(bytes(r) + o, ("255.255.255.255", 68))
        log("DHCP", "OFFER" if reply == 2 else "ACK", VM, "to", chaddr[:6].hex(":"))


# ----------------------------------------------------------------------
# DNS messages
# ----------------------------------------------------------------------

A, PTR, TXT, AAAA, SRV, ANY = 1, 12, 16, 28, 33, 255


def enc_name(n):
    out = b""
    for part in n.rstrip(".").split("."):
        b = part.encode()
        out += bytes([len(b)]) + b
    return out + b"\0"


def dec_name(m, o, depth=0):
    labels = []
    jumped = False
    end = o
    while True:
        if o >= len(m) or depth > 20:
            raise ValueError("bad name")
        l = m[o]
        if l == 0:
            o += 1
            break
        if l & 0xC0 == 0xC0:
            ptr = ((l & 0x3F) << 8) | m[o + 1]
            if not jumped:
                end = o + 2
            jumped = True
            o = ptr
            depth += 1
            continue
        labels.append(m[o + 1:o + 1 + l].decode(errors="replace"))
        o += 1 + l
    return ".".join(labels), (end if jumped else o)


def parse(m):
    """(id, flags, questions [(name, type, qu)], records [(name, type, class, ttl, rdata, rdata offset)])"""
    if len(m) < 12:
        raise ValueError("short")
    mid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", m[:12])
    o = 12
    qs = []
    for _ in range(qd):
        n, o = dec_name(m, o)
        t, c = struct.unpack(">HH", m[o:o + 4])
        o += 4
        qs.append((n.lower(), t, bool(c & 0x8000)))
    rr = []
    for _ in range(an + ns + ar):
        n, o = dec_name(m, o)
        t, c, ttl, l = struct.unpack(">HHIH", m[o:o + 10])
        o += 10
        rr.append((n, t, c & 0x7FFF, ttl, m[o:o + l], o))
        o += l
    return mid, flags, qs, rr


def rr(name, t, data, ttl=120, flush=True):
    return enc_name(name) + struct.pack(">HHIH", t, (0x8001 if flush else 1), ttl, len(data)) + data


def txt(items):
    return b"".join(bytes([len(x.encode())]) + x.encode() for x in items)


HOST = "peer27.local"
PRINTER = "W27 Test Printer._ipp._tcp.local"
WEB = "W27 Web._http._tcp.local"
PRINTER_TXT = ["txtvers=1", "qtotal=1", "rp=ipp/print", "ty=W27 Test Printer", "product=(W27 Test Printer)", "note=w27-m",
               "pdl=application/pdf,image/jpeg,image/pwg-raster", "URF=none", "Color=F", "Duplex=F",
               "UUID=6f2c27aa-0b8e-4d27-9c27-270000000027", "printer-type=0x800044", "kind=document", "TLS=", "priority=0"]


def records():
    """Every record we own: name -> [(type, rdata, shared)]."""
    host_a = socket.inet_aton(ME)
    srv = lambda port: struct.pack(">HHH", 0, 0, port) + enc_name(HOST)
    return {
        HOST: [(A, host_a, False)],
        "_services._dns-sd._udp.local": [(PTR, enc_name("_ipp._tcp.local"), True), (PTR, enc_name("_http._tcp.local"), True)],
        "_ipp._tcp.local": [(PTR, enc_name(PRINTER), True)],
        "_print._sub._ipp._tcp.local": [(PTR, enc_name(PRINTER), True)],
        PRINTER: [(SRV, srv(8631), False), (TXT, txt(PRINTER_TXT), False)],
        "_http._tcp.local": [(PTR, enc_name(WEB), True)],
        WEB: [(SRV, srv(8080), False), (TXT, txt(["path=/"]), False)],
    }


def response(answers, additional=()):
    m = struct.pack(">HHHHHH", 0, 0x8400, 0, len(answers), 0, len(additional))
    return m + b"".join(answers) + b"".join(additional)


def all_answers():
    out = []
    for n, lst in records().items():
        for t, d, shared in lst:
            out.append(rr(n, t, d, 120 if t != A else 120, not shared))
    return out


def answers_for(qname, qtype):
    recs = records()
    out, extra = [], []
    for n, lst in recs.items():
        if n.lower() != qname:
            continue
        for t, d, shared in lst:
            if qtype in (t, ANY):
                out.append(rr(n, t, d, 120, not shared))
                # the usual additional records of a browse: SRV, TXT, A
                if t == PTR:
                    target, _ = dec_name(d, 0)
                    for t2, d2, _s in recs.get(target, []):
                        extra.append(rr(target, t2, d2))
                    extra.append(rr(HOST, A, socket.inet_aton(ME)))
                if t == SRV:
                    extra.append(rr(HOST, A, socket.inet_aton(ME)))
    return out, extra


def mdns_socket():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    s.bind(("0.0.0.0", 5353))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(MDNS[0]) + socket.inet_aton(ME))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ME))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
    return s


def summarize(rrs):
    out = []
    for n, t, c, ttl, d, off in rrs:
        name = {A: "A", PTR: "PTR", TXT: "TXT", AAAA: "AAAA", SRV: "SRV"}.get(t, str(t))
        if t == A and len(d) == 4:
            out.append(f"{n} A {socket.inet_ntoa(d)}")
        elif t == AAAA and len(d) == 16:
            out.append(f"{n} AAAA {socket.inet_ntop(socket.AF_INET6, d)}")
        elif t == PTR:
            out.append(f"{n} PTR")
        else:
            out.append(f"{n} {name}")
    return out


def responder(s):
    last = {}
    while True:
        m, src = s.recvfrom(9000)
        try:
            mid, flags, qs, rrs = parse(m)
        except Exception as e:  # noqa: BLE001
            log("mDNS bad packet from", src, e)
            continue
        if src[0] == ME:
            continue
        if src[0] == VM:
            kind = "response" if flags & 0x8000 else "query"
            what = summarize(rrs) if flags & 0x8000 else [f"{n} ?{t}" for n, t, _ in qs]
            for w in what:
                if w not in state["seen"]:
                    state["seen"][w] = time.time()
                    log("mDNS from VM", kind, w)
            # the querier's answer
            q = state["query"]
            if q and flags & 0x8000:
                for n, t, c, ttl, d, off in rrs:
                    if n.lower() == q.lower() and t == A and len(d) == 4:
                        ip = socket.inet_ntoa(d)
                        if ip not in state["resolved"]:
                            state["resolved"].append(ip)
                            log("RESOLVED", q, ip)
        if flags & 0x8000:
            continue
        ans, extra = [], []
        unicast = False
        for qn, qt, qu in qs:
            a, e = answers_for(qn, qt)
            ans += a
            extra += e
            unicast |= qu
        if not ans:
            continue
        msg = response(ans, extra)
        # (legacy unicast queries, from a port other than 5353, get a unicast answer with the id)
        if src[1] != 5353:
            msg = struct.pack(">H", mid) + msg[2:]
            s.sendto(msg, src)
            log("mDNS legacy answer to", src, [q[0] for q in qs])
            continue
        key = tuple(q[0] for q in qs)
        if unicast:
            s.sendto(msg, src)
        elif time.time() - last.get(key, 0) > 0.5:
            last[key] = time.time()
            s.sendto(msg, MDNS)
        if src[0] == VM:
            log("mDNS answered VM", "unicast" if unicast else "multicast", [f"{q[0]}/{q[1]}" for q in qs])


def announcer(s):
    while True:
        try:
            s.sendto(response(all_answers()), MDNS)
        except OSError as e:
            log("announce failed", e)
        time.sleep(20)


def querier(s):
    while True:
        q = state["query"]
        if q:
            m = struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0) + enc_name(q) + struct.pack(">HH", A, 1)
            try:
                s.sendto(m, MDNS)
            except OSError as e:
                log("query failed", e)
        time.sleep(2)


def listener6():
    """IPv6 mDNS on the link: logs what the VM sends to ff02::fb (its link-local source)."""
    try:
        s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        s.bind(("::", 5353))
        idx = socket.if_nametoindex(IFNAME)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_JOIN_GROUP, socket.inet_pton(socket.AF_INET6, "ff02::fb") + struct.pack("@I", idx))
    except OSError as e:
        log("mDNS6 listener failed", e)
        return
    while True:
        m, src = s.recvfrom(9000)
        try:
            mid, flags, qs, rrs = parse(m)
        except Exception:  # noqa: BLE001
            continue
        what = summarize(rrs) if flags & 0x8000 else [f"{n} ?{t}" for n, t, _ in qs]
        for w in what:
            if w not in state["seen6"]:
                state["seen6"][w] = src[0]
                log("mDNS6 from", src[0], "response" if flags & 0x8000 else "query", w)


# ----------------------------------------------------------------------
# HTTP
# ----------------------------------------------------------------------

class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, fmt, *args):
        log("HTTP", self.address_string(), fmt % args)

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if u.path == "/hostname":
            state["query"] = q.get("name", [""])[0] + ".local"
            state["resolved"] = []
            log("querier: looking up", state["query"])
            return self.text("ok\n")
        if u.path == "/resolved":
            return self.text(" ".join(state["resolved"]) + "\n")
        if u.path == "/mdnslog":
            return self.text(json.dumps({"v4": sorted(state["seen"]), "v6": sorted(state["seen6"])}, indent=1) + "\n")
        if u.path == "/say":
            log("GUEST", q.get("msg", [""])[0])
            return self.text("ok\n")
        return super().do_GET()

    def text(self, t):
        b = t.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


def forwarder(port, to):
    """The printer on the LAN: TCP on ME:port carried to `to` (ippeveprinter listens on
    the loopback only when it announces nothing itself)."""
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind((ME, port))
    ls.listen(16)

    def pipe(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except OSError:
            pass
        for x in (a, b):
            try:
                x.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    while True:
        c, addr = ls.accept()
        try:
            u = socket.create_connection(to)
        except OSError as e:
            log("forward", port, "from", addr, "failed:", e)
            c.close()
            continue
        log("forward", port, "from", addr)
        threading.Thread(target=pipe, args=(c, u), daemon=True).start()
        threading.Thread(target=pipe, args=(u, c), daemon=True).start()


def main():
    global LOG
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", required=True)
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--log", default=None)
    ap.add_argument("--forward", type=int, default=0, help="TCP port on the LAN carried to 127.0.0.1")
    a = ap.parse_args()
    LOG = a.log
    if a.forward:
        threading.Thread(target=forwarder, args=(a.forward, ("127.0.0.1", a.forward)), daemon=True).start()
    s = mdns_socket()
    for f in (dhcp_server, listener6):
        threading.Thread(target=f, daemon=True).start()
    for f in (responder, announcer, querier):
        threading.Thread(target=f, args=(s,), daemon=True).start()
    handler = lambda *x, **k: Handler(*x, directory=a.dir, **k)  # noqa: E731
    srv = http.server.ThreadingHTTPServer((ME, a.port), handler)
    log("peer up: http", a.port)
    srv.serve_forever()


if __name__ == "__main__":
    main()
