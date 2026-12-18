"""usbplug.py SOCK LOG MARK DELAY STEP...: plugs QEMU usb-storage sticks in and out on a
schedule through the QMP socket SOCK (wave 18, group 18-B; tools/usbdrives/usb-plug-test.sh).
It waits (at most 20 minutes) until the VM's serial log LOG contains MARK, then DELAY seconds,
then runs the steps in order. A step is one of:

    plug:NAME:FILE[:OPTS]   drive_add of FILE (raw; OPTS: more drive options joined with ",",
                            e.g. throttling.bps-read=16384) and device_add usb-storage NAME
                            on bus xhci.0 (serial NAME)
    unplug:NAME             device_del NAME (QEMU deletes its drive with it)
    wait:SECONDS            sleeps

Each plug gets a fresh drive id. Prints one line per step with the host time. Runs where QEMU
runs (the /opt/u2604 root in WSL)."""
import json
import os
import socket
import sys
import time


def main():
    sock, log, mark, delay = sys.argv[1], sys.argv[2], sys.argv[3].encode(), float(sys.argv[4])
    steps = sys.argv[5:]
    limit = time.monotonic() + 1200
    while time.monotonic() < limit:
        try:
            with open(log, "rb") as f:
                if mark in f.read():
                    break
        except OSError:
            pass
        time.sleep(0.5)
    else:
        print("usbplug: the mark never came")
        return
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

    def hmp(line):
        return cmd("human-monitor-command", {"command-line": line}).get("return", "")

    cmd("qmp_capabilities")
    time.sleep(delay)
    t0 = time.monotonic()
    n = 0
    for st in steps:
        p = st.split(":")
        at = time.monotonic() - t0
        try:
            if p[0] == "plug":
                n += 1
                name, path = p[1], p[2]
                opts = "," + p[3] if len(p) > 3 and p[3] else ""
                drive = f"drv{name}{n}"
                out = hmp(f"drive_add 0 if=none,id={drive},format=raw,file={path}{opts}")
                r = cmd("device_add", {"driver": "usb-storage", "bus": "xhci.0", "drive": drive, "id": name, "serial": name, "removable": True})
                print(f"usbplug: {at:6.1f} s plug {name} ({os.path.basename(path)}{opts}): {out.strip() or 'ok'} {r.get('error', '')}", flush=True)
            elif p[0] == "unplug":
                r = cmd("device_del", {"id": p[1]})
                print(f"usbplug: {at:6.1f} s unplug {p[1]} {r.get('error', '')}", flush=True)
            elif p[0] == "wait":
                time.sleep(float(p[1]))
        except (OSError, ValueError) as e:
            print(f"usbplug: {at:6.1f} s the VM ended ({e})", flush=True)
            return
    print(f"usbplug: done after {time.monotonic() - t0:.1f} s", flush=True)


main()
