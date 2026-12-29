#!/usr/bin/env python3
"""A stand-in for Tor's TransPort and DNSPort (w28-v tests, no internet needed): the TCP
port answers every connection with "ORIG ip:port" (its SO_ORIGINAL_DST) as an HTTP reply;
the DNS port answers A queries for *.onion with 100.64.0.7 (as Tor's automap would), and
NXDOMAIN otherwise.  python3 torstub.py TRANSPORT DNSPORT [ADDRESS]"""
import socket
import struct
import sys
import threading

tport, dport = int(sys.argv[1]), int(sys.argv[2])
host = sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1"  # (w29-p: a per-app Tor tunnel's address)


def tcp():
    l = socket.socket()
    l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind((host, tport))
    l.listen(8)
    while True:
        c, peer = l.accept()
        try:
            raw = c.getsockopt(socket.SOL_IP, 80, 16)
            port = struct.unpack("!H", raw[2:4])[0]
            ip = socket.inet_ntoa(raw[4:8])
            body = f"ORIG {ip}:{port}\n"
        except OSError as e:
            body = f"NO-ORIG {e}\n"
        print("accepted", peer, body.strip(), flush=True)
        try:
            c.settimeout(2)
            try:
                c.recv(4096)
            except OSError:
                pass
            c.sendall(f"HTTP/1.0 200 OK\r\nContent-Length: {len(body)}\r\n\r\n{body}".encode())
        except OSError:
            pass
        c.close()


def dns():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((host, dport))
    while True:
        q, peer = s.recvfrom(1500)
        i, labels = 12, []
        while q[i]:
            labels.append(q[i + 1:i + 1 + q[i]].decode("ascii", "replace").lower())
            i += 1 + q[i]
        qtype = int.from_bytes(q[i + 1:i + 3], "big")
        question = q[12:i + 5]
        print("dns", ".".join(labels), qtype, flush=True)
        if labels and labels[-1] == "onion" and qtype == 1:
            rr = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x1e\x00\x04" + socket.inet_aton("100.64.0.7")
            s.sendto(q[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + question + rr, peer)
        elif labels and labels[-1] == "onion":
            s.sendto(q[:2] + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + question, peer)
        else:
            s.sendto(q[:2] + b"\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00" + question, peer)


threading.Thread(target=dns, daemon=True).start()
tcp()
