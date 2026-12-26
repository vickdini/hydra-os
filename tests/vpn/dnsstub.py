#!/usr/bin/env python3
"""A DNS stub for the VPN tests (w28-v): answers A queries for the names given, NXDOMAIN
for others, on UDP port 53 of ADDRESS.  python3 dnsstub.py ADDRESS name=ip [name=ip...]"""
import socket
import sys


def answer(q, names):
    tid, flags = q[:2], q[2:4]
    i, labels = 12, []
    while q[i]:
        labels.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace").lower())
        i += 1 + q[i]
    qtype = int.from_bytes(q[i + 1:i + 3], "big")
    question = q[12:i + 5]
    name = ".".join(labels)
    ip = names.get(name)
    if ip and qtype == 1:
        rr = b"\xc0\x0c" + (1).to_bytes(2, "big") + (1).to_bytes(2, "big") + (30).to_bytes(4, "big") + (4).to_bytes(2, "big") + socket.inet_aton(ip)
        return tid + b"\x81\x80" + b"\x00\x01\x00\x01\x00\x00\x00\x00" + question + rr
    rcode = b"\x81\x80" if ip else b"\x81\x83"
    return tid + rcode + b"\x00\x01\x00\x00\x00\x00\x00\x00" + question


def main():
    addr = sys.argv[1]
    names = dict(a.split("=", 1) for a in sys.argv[2:])
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((addr, 53))
    print("dnsstub on", addr, names, flush=True)
    while True:
        q, peer = s.recvfrom(1500)
        try:
            s.sendto(answer(q, names), peer)
            print("asked", peer, q[12:40], flush=True)
        except Exception as e:  # (a malformed query: ignored)
            print("bad query", e, flush=True)


main()
