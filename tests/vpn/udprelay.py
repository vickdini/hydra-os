#!/usr/bin/env python3
"""A UDP relay for the VPN tests (w28-v): takes datagrams on 0.0.0.0:PORT of the current
network namespace and relays them to HOST:HPORT inside network namespace NSFILE.  Like a
NAT (w29-p review 4): one upstream socket per client address, so a client that reconnects
from a new port is a new peer for the server.  python3 udprelay.py PORT NSFILE HOST HPORT"""
import os
import select
import socket
import sys

port, nsfile, host, hport = int(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])
outer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
outer.bind(("0.0.0.0", port))
fd = os.open(nsfile, os.O_RDONLY)
os.setns(fd, os.CLONE_NEWNET)
print("relay", port, "->", host, hport, flush=True)
up = {}    # client address -> upstream socket
back = {}  # upstream socket -> client address
n = 0
while True:
    r, _, _ = select.select([outer] + list(back), [], [])
    for s in r:
        if s is outer:
            d, client = outer.recvfrom(65535)
            inner = up.get(client)
            if inner is None:
                inner = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                inner.connect((host, hport))
                up[client], back[inner] = inner, client
                print("new client", client, flush=True)
            inner.send(d)
            n += 1
            if n <= 3 or n % 500 == 0:
                print("in", n, client, len(d), flush=True)
        else:
            try:
                d = s.recv(65535)
            except OSError:
                continue
            outer.sendto(d, back[s])
