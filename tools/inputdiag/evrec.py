#!/usr/bin/env python3
"""evrec.py SECONDS DEV...: prints the pointer events (EV_REL, EV_ABS, buttons BTN_*) of Linux
event devices DEV for SECONDS, one line each: time, device, type, code, value (w22-e,
tools/inputdiag). Keyboard keys (codes below BTN_MISC) are never printed: a password may be
typed meanwhile."""
import os
import select
import struct
import sys
import time

EV = struct.Struct("llHHi")
NAMES = {(1, 0x110): "BTN_LEFT", (1, 0x111): "BTN_RIGHT", (1, 0x112): "BTN_MIDDLE",
         (2, 0): "REL_X", (2, 1): "REL_Y", (2, 8): "REL_WHEEL", (2, 11): "REL_WHEEL_HI_RES",
         (3, 0): "ABS_X", (3, 1): "ABS_Y", (0, 3): "SYN_DROPPED"}


def main():
    secs = float(sys.argv[1])
    fds = {}
    for d in sys.argv[2:]:
        try:
            fds[os.open(d, os.O_RDONLY | os.O_NONBLOCK)] = d
        except OSError as e:
            print(f"evrec: {d}: {e}", flush=True)
    end = time.monotonic() + secs
    while fds and time.monotonic() < end:
        r, _, _ = select.select(list(fds), [], [], 0.5)
        for fd in r:
            try:
                data = os.read(fd, EV.size * 64)
            except BlockingIOError:
                continue
            for i in range(0, len(data) - EV.size + 1, EV.size):
                sec, usec, ty, code, val = EV.unpack_from(data, i)
                if ty == 0 and code == 0:
                    continue
                if ty == 1 and code < 0x100:
                    continue  # a key: never logged
                if ty not in (0, 1, 2, 3):
                    continue
                name = NAMES.get((ty, code), f"{ty}:{code:#x}")
                print(f"{sec}.{usec:06d} {os.path.basename(fds[fd])} {name} {val}", flush=True)


if __name__ == "__main__":
    main()
