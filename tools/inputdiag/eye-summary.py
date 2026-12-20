#!/usr/bin/env python3
"""eye-summary.py DIR: reads eye-diag.sh's DIR/client.txt (WAYLAND_DEBUG=client of the
dialog) and DIR/evdev.txt (evrec.py) and prints what the dialog's pointer got (w22-e,
tools/inputdiag): each enter/leave, the last position before every button and every cursor
change, the buttons, and the cursor shapes the dialog asked for (text = the I-beam). Then the
device's buttons for comparison. A click the device made that the client never got, or got
while it had asked for the text cursor, is the bug's trace."""
import os
import re
import sys

LINE = re.compile(r"\[\s*([\d.]+)\]\s*(?:\{[^}]*\}\s*)?(->)?\s*([\w]+)[#@](\d+)\.(\w+)\((.*)\)\s*$")
# wp_cursor_shape_device_v1 shapes (cursor-shape-v1.xml)
SHAPES = {1: "default", 2: "context_menu", 3: "help", 4: "pointer", 5: "progress", 6: "wait",
          7: "cell", 8: "crosshair", 9: "text", 10: "vertical_text", 11: "alias", 12: "copy",
          13: "move", 14: "no_drop", 15: "not_allowed", 16: "grab", 17: "grabbing"}
BUTTONS = {"272": "left", "273": "right", "274": "middle"}


def parse_client(path):
    out = []
    try:
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    except FileNotFoundError:
        return out
    for l in lines:
        m = LINE.search(l)
        if m:
            t, req, iface, oid, name, args = m.groups()
            out.append((float(t) / 1000.0, bool(req), iface, int(oid), name, [a.strip() for a in args.split(",")] if args else []))
    return out


def main():
    d = sys.argv[1]
    ev = parse_client(os.path.join(d, "client.txt"))
    print(f"client: {len(ev)} Wayland messages parsed")
    pos = None
    shape = "?"
    pend = 0
    counts = {"motion": 0, "button": 0, "enter": 0, "leave": 0, "set_shape": 0, "set_cursor": 0}
    for t, req, iface, oid, name, a in ev:
        if iface == "wl_pointer" and not req:
            if name == "enter":
                counts["enter"] += 1
                pos = (a[2], a[3]) if len(a) >= 4 else None
                print(f"{t:12.3f} enter {a[1] if len(a) > 1 else ''} at {pos}")
            elif name == "leave":
                counts["leave"] += 1
                print(f"{t:12.3f} leave (last position {pos}, after {pend} moves)")
                pend = 0
            elif name == "motion" and len(a) >= 3:
                counts["motion"] += 1
                pos = (a[1], a[2])
                pend += 1
            elif name == "button" and len(a) >= 4:
                counts["button"] += 1
                b = BUTTONS.get(a[2], a[2])
                print(f"{t:12.3f} button {b} {'down' if a[3] == '1' else 'up'} at {pos} (cursor asked: {shape}; {pend} moves before)")
                pend = 0
        elif req and iface.startswith("wp_cursor_shape_device") and name == "set_shape" and len(a) >= 2:
            counts["set_shape"] += 1
            shape = SHAPES.get(int(a[1]) if a[1].isdigit() else -1, a[1])
            print(f"{t:12.3f} cursor -> {shape} at {pos} (serial {a[0]}; {pend} moves before)")
            pend = 0
        elif req and iface == "wl_pointer" and name == "set_cursor":
            counts["set_cursor"] += 1
            shape = f"image(surface {a[1] if len(a) > 1 else '?'}, hot {a[2:4]})"
            print(f"{t:12.3f} cursor -> {shape} at {pos} (serial {a[0] if a else '?'}; {pend} moves before)")
            pend = 0
    print("client totals:", counts)
    try:
        dev = open(os.path.join(d, "evdev.txt"), encoding="utf-8", errors="replace").read().splitlines()
    except FileNotFoundError:
        dev = []
    btn = [l for l in dev if " BTN_" in l]
    moves = sum(1 for l in dev if " REL_X " in l or " REL_Y " in l or " ABS_X " in l)
    drops = sum(1 for l in dev if "SYN_DROPPED" in l)
    print(f"devices: {moves} motion events, {len(btn)} button events, {drops} SYN_DROPPED")
    for l in btn:
        print("  ", l)
    down_dev = sum(1 for l in btn if l.endswith(" 1"))
    down_cli = sum(1 for e in ev if e[2] == "wl_pointer" and e[4] == "button" and len(e[5]) >= 4 and e[5][3] == "1")
    print(f"button presses: devices {down_dev}, dialog {down_cli} (presses outside the dialog count only on the device side)")


if __name__ == "__main__":
    main()
