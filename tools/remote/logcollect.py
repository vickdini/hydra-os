#!/usr/bin/env python3
"""Collector for Hydra's UDP boot log (wave 16, group 16-R). Python 3.8 or newer, no packages.

    logcollect.py [--bind ADDR] [--port PORT] [--dir DIR] [--from ADDR ...]

Hydra sends its boot log (the same text as \\logs\\bootNNN.txt) when it is started with the
boot word logto=HOST:PORT (hydra-trial install --log-to HOST:PORT), one line per datagram:

    HYDRA-LOG <boot id, 8 hex digits> <sequence number> <line>

The boot id is random per boot. Every boot gets its own file DIR/<UTC start>-<boot id>.log;
a gap in the sequence numbers is written as "[logcollect: N lines lost]", a line that comes
again is dropped. DIR/latest.log.name holds the newest boot's file name (a name, not a
link, so it works on Windows drives too). Datagrams that are not in this form, or that come
from an address not in --from, are counted and dropped. --from defaults to the private and
loopback networks (10/8, 172.16/12, 192.168/16, 169.254/16, 127/8); at most --max-boots new
files are made per run (100), so a flood of made-up boot ids cannot fill the disk.

The log is plain text on the network: run the collector only on a network you trust.
"""
import argparse
import datetime
import ipaddress
import os
import re
import signal
import socket
import sys

FRAME = re.compile(rb"^HYDRA-LOG ([0-9a-f]{8}) ([0-9]{1,12}) (.*)$", re.S)
MAX_BOOTS_OPEN = 32
PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128"]


class Boot:
    def __init__(self, path):
        self.path = path
        self.file = open(path, "ab", buffering=0)
        self.next = 0
        self.lines = 0
        self.lost = 0

    def take(self, seq, line):
        if seq < self.next:
            return
        if seq > self.next:
            gap = seq - self.next
            self.lost += gap
            self.file.write(b"[logcollect: %d lines lost]\n" % gap)
        self.file.write(line.rstrip(b"\r\n").replace(b"\0", b"") + b"\n")
        self.next = seq + 1
        self.lines += 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--bind", default="0.0.0.0", help="address to listen on (default all)")
    ap.add_argument("--port", type=int, default=5514, help="UDP port (default 5514)")
    ap.add_argument("--dir", default="hydra-logs", help="where the files go (default ./hydra-logs)")
    ap.add_argument("--from", dest="sources", action="append", default=[],
                    help="only from this address or network (may repeat; default: private and loopback networks)")
    ap.add_argument("--max-boots", type=int, default=100, help="at most this many boot files per run (default 100)")
    ap.add_argument("--quiet", action="store_true", help="no line per new boot on stdout")
    a = ap.parse_args()
    nets = [ipaddress.ip_network(s, strict=False) for s in (a.sources or PRIVATE)]
    made = 0
    os.makedirs(a.dir, exist_ok=True)
    fam = socket.AF_INET6 if ":" in a.bind else socket.AF_INET
    sock = socket.socket(fam, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((a.bind, a.port))
    boots = {}
    dropped = 0
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    if not a.quiet:
        print("logcollect: listening on %s:%d, files in %s" % (a.bind, a.port, os.path.abspath(a.dir)), flush=True)
    try:
        while True:
            data, src = sock.recvfrom(65535)
            if not any(ipaddress.ip_address(src[0]) in n for n in nets if n.version == ipaddress.ip_address(src[0]).version):
                dropped += 1
                continue
            m = FRAME.match(data)
            if not m:
                dropped += 1
                continue
            bid = m.group(1).decode()
            seq = int(m.group(2))
            b = boots.get(bid)
            if b is None:
                if made >= a.max_boots:
                    dropped += 1
                    continue
                made += 1
                if len(boots) >= MAX_BOOTS_OPEN:
                    old = min(boots, key=lambda k: boots[k].lines)
                    boots.pop(old).file.close()
                stamp = datetime.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
                path = os.path.join(a.dir, "%s-%s.log" % (stamp, bid))
                b = boots[bid] = Boot(path)
                with open(os.path.join(a.dir, "latest.log.name"), "w") as f:
                    f.write(os.path.basename(path) + "\n")
                if not a.quiet:
                    print("logcollect: boot %s from %s -> %s" % (bid, src[0], path), flush=True)
            b.take(seq, m.group(3))
    except KeyboardInterrupt:
        pass
    finally:
        for b in boots.values():
            b.file.close()
        if not a.quiet:
            for bid, b in boots.items():
                print("logcollect: boot %s: %d lines, %d lost" % (bid, b.lines, b.lost))
            if dropped:
                print("logcollect: %d datagrams dropped" % dropped)


if __name__ == "__main__":
    main()
