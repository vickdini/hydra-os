"""ptrmove.py SOCK SECONDS [PERIOD_MS [LOG MARK]]: moves QEMU's absolute pointer every PERIOD_MS
(default 16) for SECONDS through the QMP socket SOCK (wave 17, group 17-D, from 17-B's
tools/usbdrives/usbmove.py; read in the VM by tests/linux/ptrrec.c and the display service's
[ptrlat] log). Every position differs from the 4,000 before it (x steps of 250 = 15 pixels at
1920, a new row every 100 moves), so tools/ptrlat/ptrlat.py can match cursor moves to reports. With LOG and MARK it first waits (at most 20 minutes) until the VM's
serial log LOG contains MARK. Runs where QEMU runs (the /opt/u2604 root in WSL). It first makes
the tablet QEMU's active mouse (monitor "mouse_set"), else the vmmouse would get the moves."""
import re
import json
import os
import socket
import sys
import time


def main():
    sock, secs = sys.argv[1], float(sys.argv[2])
    period = (float(sys.argv[3]) if len(sys.argv) > 3 else 16.0) / 1000.0
    if len(sys.argv) > 5:
        log, mark = sys.argv[4], sys.argv[5].encode()
        limit = time.monotonic() + 1200
        while time.monotonic() < limit:
            try:
                with open(log, "rb") as f:
                    if mark in f.read():
                        break
            except OSError:
                pass
            time.sleep(0.5)
    while not os.path.exists(sock):
        time.sleep(0.5)
    s = socket.socket(socket.AF_UNIX)
    s.connect(sock)
    f = s.makefile("rwb")
    f.readline()  # greeting

    def cmd(name, args=None):
        msg = {"execute": name}
        if args:
            msg["arguments"] = args
        f.write(json.dumps(msg).encode() + b"\r\n")
        f.flush()
        while True:
            r = json.loads(f.readline())
            if "event" not in r:
                return r

    cmd("qmp_capabilities")
    mice = cmd("human-monitor-command", {"command-line": "info mice"}).get("return", "")
    m = re.search(r"Mouse #(\d+): [^\n]*Tablet", mice)
    if m:
        cmd("human-monitor-command", {"command-line": "mouse_set " + m.group(1)})
    print("ptrmove: mice:", " | ".join(l.strip() for l in mice.splitlines() if l.strip()))
    end = time.monotonic() + secs
    nxt = time.monotonic()
    i = 0
    while time.monotonic() < end:
        # Rows across the screen in absolute coordinates (0..32767)
        x = 3000 + (i % 100) * 250
        y = 6000 + ((i // 100) % 40) * 500
        try:
            r = cmd("input-send-event", {"events": [
                {"type": "abs", "data": {"axis": "x", "value": x}},
                {"type": "abs", "data": {"axis": "y", "value": y}}]})
        except (OSError, ValueError):
            break  # the VM ended
        if "error" in r and i == 0:
            print("ptrmove: QMP error:", r["error"])
        i += 1
        nxt += period
        delay = nxt - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        else:
            nxt = time.monotonic()
    print(f"ptrmove: {i} moves in {secs:.0f} s")


main()
