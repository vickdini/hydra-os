#!/usr/bin/env python3
"""A fake USB printer for QEMU (usbredir protocol): end-to-end tests of Hydra's printer path
(xHCI -> usb-driver -> usb-printer -> kernel usbfs/usblp -> libusb -> CUPS' usb backend)
without a real printer. Group 26-D, docs/printing.md.

    python3 fake_usb_printer.py PORT OUTFILE [--unidir] [--rate KIB_PER_S] [--log FILE]
    qemu ... -chardev socket,id=lp0,host=127.0.0.1,port=PORT,reconnect-ms=1000 \
             -device usb-redir,chardev=lp0,bus=xhci.0

It listens on 127.0.0.1:PORT (start it before QEMU) and plays a high-speed printer:
interface 0, class 7/1, protocol 2 (bidirectional; protocol 1 with --unidir), bulk OUT 0x01,
bulk IN 0x82, an IEEE 1284 device ID "MFG:Hydra;MDL:Fake USB Printer;CMD:PDF,POSTSCRIPT;...".
Everything sent to bulk OUT is appended to OUTFILE. Bulk IN reads get nothing (they are held,
as a real printer does, until cancelled), except after a PJL "@PJL INFO STATUS" which is
answered. A line "unplug" / "plug" written to OUTFILE + ".ctl" (polled each second) sends a
device disconnect / connect. --rate: bulk OUT is taken at most that fast (a slow printer: data
then waits in Hydra's queues, e.g. to test what a killed CUPS backend leaves behind).

Protocol: usbredir (spice usbredirproto.h) with the capabilities QEMU's xHCI needs:
ep_info_max_packet_size, 64bits_ids (16-byte headers after the hellos), 32bits_bulk_length;
and connect_device_version.
"""
import argparse
import os
import socket
import struct
import sys
import time

HELLO, CONNECT, DISCONNECT, RESET, IFACE_INFO, EP_INFO = 0, 1, 2, 3, 4, 5
SET_CONFIG, GET_CONFIG, CONFIG_STATUS, SET_ALT, GET_ALT, ALT_STATUS = 6, 7, 8, 9, 10, 11
START_INT, STOP_INT, INT_STATUS = 15, 16, 17
CANCEL, DISCONNECT_ACK = 21, 24
CONTROL, BULK, INTERRUPT = 100, 101, 103
OK, CANCELLED, INVAL, IOERROR, STALL = 0, 1, 2, 3, 4
CAPS = (1 << 1) | (1 << 4) | (1 << 5) | (1 << 6)  # device_version, ep mps, 64-bit ids, 32-bit bulk

DEVID = b"MFG:Hydra;MDL:Fake USB Printer;CMD:PDF,POSTSCRIPT,PJL;CLS:PRINTER;DES:Hydra test printer;SN:HY0001;"
STRINGS = {1: "Hydra", 2: "Fake USB Printer", 3: "HY0001"}


def device_desc():
    # USB 2.0, class 0 (per interface), mps0 64, vid 0x1209 (pid.codes test) pid 0x7701
    return bytes([18, 1, 0x00, 0x02, 0, 0, 0, 64, 0x09, 0x12, 0x01, 0x77, 0x00, 0x01, 1, 2, 3, 1])


def config_desc(proto):
    iface = bytes([9, 4, 0, 0, 2, 7, 1, proto, 0])
    out = bytes([7, 5, 0x01, 2, 0x00, 0x02, 0])
    inn = bytes([7, 5, 0x82, 2, 0x00, 0x02, 0])
    body = iface + out + inn
    total = 9 + len(body)
    return bytes([9, 2, total & 0xFF, total >> 8, 1, 1, 0, 0xC0, 1]) + body


def string_desc(i):
    if i == 0:
        return bytes([4, 3, 0x09, 0x04])
    s = STRINGS.get(i)
    if s is None:
        return None
    b = s.encode("utf-16-le")
    return bytes([2 + len(b), 3]) + b


class Printer:
    def __init__(self, sock, outfile, proto, log, rate=0):
        self.rate = rate
        self.s = sock
        self.outfile = outfile
        self.proto = proto
        self.log = log
        self.config = 0
        self.connected = False
        self.held_in = []  # ids of IN reads waiting
        self.answer = b""
        self.total = 0
        self.buf = b""
        self.ids64 = False  # (after the peer's hello)

    def say(self, *a):
        print(time.strftime("%H:%M:%S"), *a, file=self.log, flush=True)

    def send(self, ty, pid, payload):
        if self.ids64:
            self.s.sendall(struct.pack("<IIQ", ty, len(payload), pid) + payload)
        else:
            self.s.sendall(struct.pack("<III", ty, len(payload), pid) + payload)

    def hello(self):
        v = b"hydra-fake-usb-printer 1".ljust(64, b"\0")
        self.send(HELLO, 0, v + struct.pack("<I", CAPS))

    def plug(self):
        # interface info, endpoint info, then the device itself (usbredirhost's order)
        n = 32
        ifc = bytes([0] + [0] * 31)
        cls = bytes([7] + [0] * 31)
        sub = bytes([1] + [0] * 31)
        pro = bytes([self.proto] + [0] * 31)
        self.send(IFACE_INFO, 0, struct.pack("<I", 1) + ifc + cls + sub + pro)
        types = [255] * n
        mps = [0] * n
        types[0] = 0  # control OUT
        types[16] = 0  # control IN
        mps[0] = mps[16] = 64
        types[1] = 2  # bulk OUT 0x01
        mps[1] = 512
        types[16 + 2] = 2  # bulk IN 0x82
        mps[16 + 2] = 512
        self.send(EP_INFO, 0, bytes(types) + bytes(n) + bytes(n) + struct.pack("<32H", *mps))
        self.send(CONNECT, 0, struct.pack("<BBBBHHH", 2, 0, 0, 0, 0x1209, 0x7701, 0x0100))
        self.connected = True
        self.say("device connected")

    def unplug(self):
        for pid, _len in self.held_in:
            self.bulk_reply(pid, 0x82, CANCELLED, b"")
        self.held_in = []
        self.send(DISCONNECT, 0, b"")
        self.connected = False
        self.say("device disconnected")

    def control(self, pid, p):
        ep, req, rt, _st, value, index, length = struct.unpack_from("<BBBBHHH", p)
        data = p[10:]
        reply, status = b"", OK
        if rt == 0x80 and req == 6:  # GET_DESCRIPTOR
            ty, i = value >> 8, value & 0xFF
            d = {1: device_desc(), 2: config_desc(self.proto)}.get(ty)
            if ty == 3:
                d = string_desc(i)
            if ty == 6:  # device qualifier: none (a high-speed-only device answers too, fine)
                d = None
            if d is None:
                status = STALL
            else:
                reply = d[:length]
        elif rt == 0x80 and req == 0:  # GET_STATUS device
            reply = b"\x01\x00"[:length]
        elif rt in (0x81, 0x82) and req == 0:
            reply = b"\x00\x00"[:length]
        elif rt == 0x80 and req == 8:
            reply = bytes([self.config])[:length]
        elif rt == 0xA1 and req == 0:  # GET_DEVICE_ID
            d = struct.pack(">H", len(DEVID) + 2) + DEVID
            reply = d[:length]
            self.say("GET_DEVICE_ID wValue %d wIndex %#x" % (value, index))
        elif rt == 0xA1 and req == 1:  # GET_PORT_STATUS: selected, no error
            reply = b"\x18"[:length]
        elif rt == 0x21 and req == 2:  # SOFT_RESET
            self.say("SOFT_RESET")
        elif rt == 0x02 and req == 1:  # CLEAR_FEATURE(ENDPOINT_HALT)
            pass
        elif rt == 0x00 and req in (9, 5):
            pass
        else:
            self.say("control %02x %02x %04x %04x %d: stall" % (rt, req, value, index, length))
            status = STALL
        self.send(CONTROL, pid, struct.pack("<BBBBHHH", ep, req, rt, status, value, index, len(reply) if rt & 0x80 else length) + (reply if rt & 0x80 else b""))

    def bulk_reply(self, pid, ep, status, data):
        n = len(data)
        self.send(BULK, pid, struct.pack("<BBHIH", ep, status, n & 0xFFFF, 0, n >> 16) + data)

    def bulk(self, pid, p):
        ep, _st, length, _stream, high = struct.unpack_from("<BBHIH", p)
        length |= high << 16
        data = p[10:]
        if ep & 0x80 == 0:
            with open(self.outfile, "ab") as f:
                f.write(data)
            self.total += len(data)
            if b"@PJL INFO STATUS" in data:
                self.answer += b'@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY="Ready"\r\nONLINE=TRUE\r\n\x0c'
            if self.rate:
                time.sleep(len(data) / (self.rate * 1024.0))
            self.bulk_reply(pid, ep, OK, b"")
            if self.total < 1 << 20 or len(data) < 512:
                self.say("bulk OUT %d bytes (total %d)" % (len(data), self.total))
            self.flush_in()
        else:
            self.held_in.append((pid, length))
            self.flush_in()

    def flush_in(self):
        while self.answer and self.held_in:
            pid, length = self.held_in.pop(0)
            d, self.answer = self.answer[:length], self.answer[length:]
            self.bulk_reply(pid, 0x82, OK, d)
            self.say("bulk IN %d bytes" % len(d))

    def cancel(self, pid):
        for i, (h, _l) in enumerate(self.held_in):
            if h == pid:
                del self.held_in[i]
                self.bulk_reply(pid, 0x82, CANCELLED, b"")
                return

    def packet(self, ty, pid, p):
        if ty == HELLO:
            self.say("peer:", p[:64].rstrip(b"\0").decode(errors="replace"))
            caps = struct.unpack_from("<I", p, 64)[0] if len(p) >= 68 else 0
            self.ids64 = bool(caps & (1 << 5))
            self.plug()
        elif ty == CONTROL:
            self.control(pid, p)
        elif ty == BULK:
            self.bulk(pid, p)
        elif ty == SET_CONFIG:
            self.config = p[0]
            self.send(CONFIG_STATUS, pid, bytes([OK, self.config]))
            self.say("SET_CONFIGURATION", self.config)
        elif ty == GET_CONFIG:
            self.send(CONFIG_STATUS, pid, bytes([OK, self.config]))
        elif ty == SET_ALT:
            self.send(ALT_STATUS, pid, bytes([OK if p[1] == 0 else INVAL, p[0], 0]))
        elif ty == GET_ALT:
            self.send(ALT_STATUS, pid, bytes([OK, p[0], 0]))
        elif ty == RESET:
            self.say("reset")
        elif ty == CANCEL:
            self.cancel(pid)
        elif ty in (START_INT, STOP_INT):
            self.send(INT_STATUS, pid, bytes([INVAL, p[0]]))
        else:
            self.say("packet type %d (%d bytes) ignored" % (ty, len(p)))

    def run(self):
        self.hello()
        self.s.settimeout(1.0)
        ctl = self.outfile + ".ctl"
        while True:
            try:
                d = self.s.recv(65536)
                if not d:
                    self.say("QEMU closed the connection")
                    return
                self.buf += d
            except socket.timeout:
                pass
            while True:
                hl = 16 if self.ids64 else 12
                if len(self.buf) < hl:
                    break
                if self.ids64:
                    ty, ln, pid = struct.unpack_from("<IIQ", self.buf)
                else:
                    ty, ln, pid = struct.unpack_from("<III", self.buf)
                if len(self.buf) < hl + ln:
                    break
                p = self.buf[hl : hl + ln]
                self.buf = self.buf[hl + ln :]
                self.packet(ty, pid, p)
            if os.path.exists(ctl):
                cmd = open(ctl).read().strip()
                os.unlink(ctl)
                if cmd == "unplug" and self.connected:
                    self.unplug()
                elif cmd == "plug" and not self.connected:
                    self.plug()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("port", type=int)
    ap.add_argument("outfile")
    ap.add_argument("--unidir", action="store_true")
    ap.add_argument("--rate", type=int, default=0, help="KiB/s taken on bulk OUT (0: no limit)")
    ap.add_argument("--log")
    a = ap.parse_args()
    log = open(a.log, "a") if a.log else sys.stderr
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", a.port))
    srv.listen(1)
    print("listening on", a.port, file=log, flush=True)
    while True:
        c, _ = srv.accept()
        try:
            Printer(c, a.outfile, 1 if a.unidir else 2, log, a.rate).run()
        except (OSError, struct.error, ValueError) as e:
            print("connection ended:", e, file=log, flush=True)
        c.close()


if __name__ == "__main__":
    main()
