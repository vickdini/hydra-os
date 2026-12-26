#!/usr/bin/env python3
"""A UDP relay for the VPN tests (w28-v): takes datagrams on 0.0.0.0:PORT of the current
network namespace and relays them to HOST:HPORT inside network namespace NSFILE (one
client: answers go back to the last sender).  python3 udprelay.py PORT NSFILE HOST HPORT"""
import os
import select
import socket
import sys

port, nsfile, host, hport = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
outer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
outer.bind(("0.0.0.0", port))
fd = os.open(nsfile, os.O_RDONLY)
os.setns(fd, os.CLONE_NEWNET)
inner = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
inner.connect((host, hport))
print("relay", port, "->", host, hport, flush=True)
client = None
n = 0
while True:
    r, _, _ = select.select([outer, inner], [], [])
    if outer in r:
        d, client = outer.recvfrom(65535)
        inner.send(d)
        n += 1
        if n <= 3 or n % 500 == 0:
            print("in", n, client, len(d), flush=True)
    if inner in r:
        d = inner.recv(65535)
        if client:
            outer.sendto(d, client)
