"""ptrlat.py LOG [W H]: the pointer's latency from a serial log (wave 17, group 17-D).

The log holds, per measured phase, a PTRREC block (tests/linux/ptrrec.c: every absolute
pointer report with the kernel's time stamp, when it reached the kernel) and a [ptrlat] block
(the display service: cursor moves, flips, copies, same clock). For every report it finds the
first cursor move at or after its position in the sequence of positions shown: latency =
that move's time - the report's time (the screen copy of the 64x64 cursor area follows within
tens of microseconds). Each PTRREC block pairs with the [ptrlat] block printed last before
it (the console switch that ended the phase). Prints per phase: reports, cursor moves, latency p50/p90/p99/max,
share over 33/50/100 ms, the evdev read delay of ptrrec, flips and copies per second.
W H: the screen (default 1920 1080), for the first guess of the mapping."""
import bisect
import re
import sys


def blocks(text, tag):
    out, cur = [], None
    for n, line in enumerate(text.splitlines()):
        i = line.find(tag)
        if i < 0:
            continue
        rest = line[i + len(tag):].strip()
        if rest.startswith("B "):
            cur = []
        elif rest == "E":
            if cur is not None:
                out.append((n, cur))
            cur = None
        elif cur is not None and not rest.startswith("device") and not rest.startswith("FAIL"):
            cur.extend(r for r in rest.split(";") if r)
    return out


def pct(v, p):
    if not v:
        return float("nan")
    v = sorted(v)
    return v[min(len(v) - 1, int(p / 100 * len(v)))]


def fit(xs, ys):
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    a = sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / sxx if sxx else 0
    return a, my - a * mx


def main():
    text = open(sys.argv[1], "rb").read().decode("utf-8", "replace").replace("\r", "")
    W = int(sys.argv[2]) if len(sys.argv) > 2 else 1920
    H = int(sys.argv[3]) if len(sys.argv) > 3 else 1080
    recs = blocks(text, "PTRREC ")
    logs = blocks(text, "[ptrlat] ")
    for pi, (rn, rr) in enumerate(recs):
        # the display service's block printed last before this one (the console switch
        # that ended the phase)
        before = [b for b in logs if b[0] < rn]
        if not before:
            continue
        ll = before[-1][1]
        rep = []
        for r in rr:
            f = r.split(",")
            # (w18-d: a record the console's echo of a typed command broke is skipped)
            if len(f) == 4 and all(x.strip().isdigit() for x in f):
                rep.append((int(f[0]), int(f[1]), int(f[2]), int(f[3])))
        ev, t = [], 0
        for k, r in enumerate(ll):
            f = r.split(",")
            if len(f) != 4 or not all(x.strip().lstrip("-").isdigit() for x in f[1:]):
                continue
            t = int(f[1]) if k == 0 else t + int(f[1])
            ev.append((f[0], t, int(f[2]), int(f[3])))
        cur = [e for e in ev if e[0] == "C"]
        flips = [e for e in ev if e[0] == "F"]
        copies = [e for e in ev if e[0] == "P"]
        if not rep or not cur:
            print(f"phase {pi}: reports {len(rep)}, cursor moves {len(cur)}: nothing to match")
            continue
        # The mapping report value -> cursor position: fit on pairs (cursor move, the last
        # report before it) where both are near in time (a quiet moment), refined by matching
        ts = [r[0] for r in rep]
        ax, bx = W / 32768.0, 0.0
        ay, by = H / 32768.0, 0.0
        pairs = []
        for c in cur:
            j = bisect.bisect_right(ts, c[1]) - 1
            if j >= 0 and c[1] - ts[j] < 3000:
                pairs.append((rep[j], c))
        # vmmouse reports 0..65535: the slope is the screen over 65536; the offset (the
        # cursor image's hot spot) is the most common difference
        vmax = max(max(r[1] for r in rep), max(r[2] for r in rep))
        span_v = 65536.0 if vmax > 32767 else 32768.0
        ax, ay = W / span_v, H / span_v
        # The cursor image's hot spot shifts the position by an offset per image (arrow,
        # hand, text beam): the offsets are the peaks of the differences between cursor moves
        # and the reports just before them
        xs = [r[1] * ax for r in rep]
        ys = [r[2] * ay for r in rep]
        hist = {}
        sample = cur[:: max(1, len(cur) // 3000)]
        for c in sample:
            hi = bisect.bisect_right(ts, c[1])
            seen = set()
            for j in range(max(0, hi - 60), hi):
                o = (round(c[2] - xs[j]), round(c[3] - ys[j]))
                if abs(o[0]) <= 40 and abs(o[1]) <= 40 and o not in seen:
                    seen.add(o)
                    hist[o] = hist.get(o, 0) + 1
        # (a neighbouring report gives an alias of an offset: the offset plus k steps in x)
        steps = sorted(abs(xs[j + 1] - xs[j]) for j in range(len(xs) - 1))
        step = steps[len(steps) // 2] if steps else 0
        offs = []
        for o, n in sorted(hist.items(), key=lambda kv: -kv[1]):
            if n < 0.03 * len(sample) or len(offs) == 4:
                break
            alias = any(o[1] == q[1] and step > 3 and abs((o[0] - q[0]) / step - round((o[0] - q[0]) / step)) * step <= 2 and round((o[0] - q[0]) / step) != 0 for q in offs)
            if not alias and all(abs(o[0] - q[0]) + abs(o[1] - q[1]) > 2 for q in offs):
                offs.append(o)
        offs = offs or [(0, 0)]
        bx, by = offs[0]
        # Each cursor move -> the report it shows (the nearest predicted position among the
        # reports before it, from the last matched one on)
        shown = []  # (time, report index)
        last = 0
        for c in cur:
            hi = bisect.bisect_right(ts, c[1])
            best, bd = None, 1e9
            for j in range(max(last, hi - 400), hi):
                d = min(abs(xs[j] + ox - c[2]) + abs(ys[j] + oy - c[3]) for ox, oy in offs)
                if d < bd:
                    best, bd = j, d
            if best is not None and bd <= 3:
                shown.append((c[1], best))
                last = best
        # Each report: the first cursor move showing it or a later report
        lat = []
        si = 0
        for j, r in enumerate(rep):
            while si < len(shown) and shown[si][1] < j:
                si += 1
            if si < len(shown):
                lat.append((shown[si][0] - r[0]) / 1000.0)
        rd = [r[3] / 1000.0 for r in rep]
        span = (rep[-1][0] - rep[0][0]) / 1e6 or 1
        gaps = [(rep[i + 1][0] - rep[i][0]) / 1000.0 for i in range(len(rep) - 1)]
        cdur = [c[2] / 1000.0 for c in copies]
        over = lambda v, x: 100.0 * sum(1 for a in v if a > x) / max(len(v), 1)
        print(f"phase {pi}: {len(rep)} reports in {span:.0f} s (gap max {max(gaps) if gaps else 0:.0f} ms), "
              f"{len(cur)} cursor moves, {len(shown)} matched (hot spot offsets {offs})")
        print(f"  report -> cursor on screen ms: p50 {pct(lat, 50):.1f} p90 {pct(lat, 90):.1f} p99 {pct(lat, 99):.1f} "
              f"max {max(lat) if lat else 0:.1f}; over 33 ms {over(lat, 33):.1f} %, 50 ms {over(lat, 50):.1f} %, 100 ms {over(lat, 100):.1f} %")
        # Freezes: the gaps between cursor position changes while reports keep coming
        moves = []
        for c in cur:
            if not moves or (c[2], c[3]) != moves[-1][1]:
                moves.append((c[1], (c[2], c[3])))
        fz = [(moves[i + 1][0] - moves[i][0]) / 1000.0 for i in range(len(moves) - 1) if ts[0] <= moves[i][0] <= ts[-1]]
        print(f"  cursor freezes (gaps between position changes) ms: p50 {pct(fz, 50):.1f} p99 {pct(fz, 99):.1f} max {max(fz) if fz else 0:.0f}; "
              f"over 50 ms {sum(1 for g in fz if g > 50)}, over 100 ms {sum(1 for g in fz if g > 100)}, over 250 ms {sum(1 for g in fz if g > 250)}")
        print(f"  report -> ptrrec's read ms: p50 {pct(rd, 50):.1f} p90 {pct(rd, 90):.1f} max {max(rd):.1f}")
        print(f"  flips/s {len(flips) / span:.1f}, copies/s {len(copies) / span:.1f}, copy ms p50 {pct(cdur, 50):.2f} max {max(cdur) if cdur else 0:.2f}")
        if len(sys.argv) > 4:
            # the worst moments: time (s from phase start) and latency
            worst = sorted(range(len(lat)), key=lambda i: -lat[i])[:10]
            print("  worst:", ", ".join(f"{(rep[i][0] - rep[0][0]) / 1e6:.1f}s:{lat[i]:.0f}" for i in sorted(worst)))


main()
