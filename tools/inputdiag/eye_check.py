#!/usr/bin/env python3
"""eye_check.py DIR PREFIX:X:Y...: checks eye-vm-test.sh's screens (w22-e, tools/inputdiag).
(X, Y): the eye's centre. Per PREFIX: PREFIX-0 (pointer in the text: I-beam), -1 (pointer on the eye: arrow), -2 (after a
click: the text shown), -3 (after a second click: dots again). The cursor is judged by the
dark pixels at the pointer (an arrow fills a triangle below and right of its tip, the I-beam
is a thin bar), the field by its pixels left of the buttons. Prints EYE-TEST OK|FAIL."""
import sys

# The text part of the field relative to the eye's centre (left of the pointer's place in
# the text, 223 pixels left of the eye; kdialog --password test)
FIELD = (-305, -11, -233, 12)


def ppm(path):
    with open(path, "rb") as f:
        data = f.read()
    parts, i = [], 0
    while len(parts) < 4:
        while data[i:i + 1].isspace():
            i += 1
        if data[i:i + 1] == b"#":
            while data[i:i + 1] != b"\n":
                i += 1
            continue
        j = i
        while not data[j:j + 1].isspace():
            j += 1
        parts.append(data[i:j])
        i = j
    w, h = int(parts[1]), int(parts[2])
    return w, h, data[i + 1:]


def px(img, x, y):
    w, _, d = img
    o = (y * w + x) * 3
    return d[o], d[o + 1], d[o + 2]


def dark(img, box):
    return sum(1 for y in range(box[1], box[3]) for x in range(box[0], box[2]) if sum(px(img, x, y)) < 200)


def field(img, ex, ey):
    return [px(img, x, y) for y in range(ey + FIELD[1], ey + FIELD[3]) for x in range(ex + FIELD[0], ex + FIELD[2])]


def main():
    d = sys.argv[1]
    ok = True
    for arg in sys.argv[2:]:
        p, ex, ey = arg.split(":")
        ex, ey = int(ex), int(ey)
        try:
            s = [ppm(f"{d}/{p}-{i}.ppm") for i in range(4)]
        except OSError as e:
            print(f"EYECHK {p}: missing screen ({e})")
            ok = False
            continue
        # The arrow's body: dark pixels right of and below the tip (the I-beam has few there)
        arrow = dark(s[1], (ex + 2, ey + 4, ex + 9, ey + 14))
        tx = ex - 223
        ibeam = dark(s[0], (tx + 2, ey + 4, tx + 9, ey + 14))
        f0, f2, f3 = field(s[0], ex, ey), field(s[2], ex, ey), field(s[3], ex, ey)
        changed = sum(1 for a, b in zip(f0, f2) if a != b)
        back = sum(1 for a, b in zip(f0, f3) if a != b)
        r = ibeam < 25 and arrow >= 15 and changed > 40 and back < 40
        print(f"EYECHK {p}: arrow over the eye {arrow} dark px (in the text {ibeam}); field changed by the click {changed} px, after the second {back} px: {'ok' if r else 'FAIL'}")
        ok = ok and r
    print("EYE-TEST OK" if ok else "EYE-TEST FAIL")


if __name__ == "__main__":
    main()
