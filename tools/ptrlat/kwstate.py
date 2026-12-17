"""kwstate.py LOG [PHASE]: what the compositor's thread did while the cursor froze (wave 17, 17-D).

Reads from a serial log: the display service's [ptrlat] blocks (cursor moves), the kernel's
`linux prof sample <tid> all` dump (`linux prof sample show 0`: [smp] samples t,tid,rip and
[sst] the watched thread's state at each tick of CPU 0), and optionally a MAPS block (lines
`MAPS <start>-<end> <perm> <off> <dev> <inode> <path>` of /proc/<tid>/maps). For the [ptrlat]
block printed last before the [smp] block: the freezes (cursor position unchanged for more
than 50 ms while the pointer moves) and, inside and outside them, the watched thread's
states (running / ready / blocked / sleeping) and where its samples were (kernel, or the
library of the user address)."""
import bisect
import collections
import sys


def blocks(lines, tag):
    out, cur = [], None
    for n, line in enumerate(lines):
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
        elif cur is not None:
            cur.extend(r for r in rest.split(";") if r)
    return out


def main():
    lines = open(sys.argv[1], "rb").read().decode("utf-8", "replace").replace("\r", "").splitlines()
    which = int(sys.argv[2]) if len(sys.argv) > 2 else -1
    smps = blocks(lines, "[smp] ")
    ssts = blocks(lines, "[sst] ")
    logs = blocks(lines, "[ptrlat] ")
    maps = []
    for l in lines:
        i = l.find("MAPS ")
        if i >= 0:
            f = l[i + 5:].split()
            if len(f) >= 6 and "-" in f[0]:
                a, b = (int(x, 16) for x in f[0].split("-"))
                maps.append((a, b, f[5].split("/")[-1]))
    maps.sort()
    starts = [m[0] for m in maps]

    def lib(rip):
        if rip >= 0xFFFF800000000000:
            return "[kernel]"
        k = bisect.bisect_right(starts, rip) - 1
        if k >= 0 and maps[k][0] <= rip < maps[k][1]:
            return maps[k][2]
        return "?"

    n, smp = smps[which]
    sst = [b for b in ssts if b[0] > n][0][1]
    ll = [b for b in logs if b[0] < n][-1][1]
    ev, t = [], 0
    for k, r in enumerate(ll):
        f = r.split(",")
        if len(f) != 4:
            continue
        t = int(f[1]) if k == 0 else t + int(f[1])
        ev.append((f[0], t, int(f[2]), int(f[3])))
    moves = []
    for c in ev:
        if c[0] == "C" and (not moves or (c[2], c[3]) != moves[-1][1]):
            moves.append((c[1], (c[2], c[3])))
    def parse(r):
        try:
            return tuple(int(x, 16) if i == 2 else int(x) for i, x in enumerate(r.split(",")))
        except ValueError:
            return None  # (a console line printed into the middle of the record)
    samples = [p for p in (parse(r) for r in smp if r.count(",") == 2) if p]
    states = [tuple(int(x) for x in r.split(",")) for r in sst if r.count(",") in (1, 2) and r.replace(",", "").isdigit()]
    calls = collections.Counter()  # (in a freeze, server of the driver call in progress)
    for st in states:
        if len(st) == 3:
            calls[(st[0], st[2])] += 1
    states = [st[:2] for st in states]
    server_at = {st[0]: 0 for st in states}
    for (tm, srv) in calls:
        server_at[tm] = srv
    lo = max(samples[0][0] if samples else 0, states[0][0] if states else 0, moves[0][0])
    hi = min(samples[-1][0] if samples else 1 << 62, states[-1][0] if states else 1 << 62, moves[-1][0])
    freezes = [(moves[i][0], moves[i + 1][0]) for i in range(len(moves) - 1)
               if moves[i + 1][0] - moves[i][0] > 50000 and lo <= moves[i][0] and moves[i + 1][0] <= hi]
    fs = [f[0] for f in freezes]

    def inside(tm):
        k = bisect.bisect_right(fs, tm) - 1
        return k >= 0 and tm < freezes[k][1]
    span = (hi - lo) / 1e6
    ftime = sum(b - a for a, b in freezes) / 1e6
    print(f"window {span:.1f} s: {len(freezes)} freezes over 50 ms, {ftime:.2f} s frozen (longest {max((b - a for a, b in freezes), default=0) / 1000:.0f} ms)")
    names = {0: "gone", 1: "running", 2: "ready", 3: "blocked", 4: "sleeping"}
    for label, want in (("in freezes", True), ("elsewhere", False)):
        st = collections.Counter(s for tm, s in states if lo <= tm <= hi and inside(tm) == want)
        tot = sum(st.values()) or 1
        print(f"  thread state {label} ({tot} ticks of CPU 0): " + ", ".join(f"{names[k]} {100 * v / tot:.0f} %" for k, v in sorted(st.items())))
        cs = collections.Counter(server_at.get(tm, 0) for tm, s in states if lo <= tm <= hi and inside(tm) == want)
        tot2 = sum(cs.values()) or 1
        print(f"  driver call in progress {label} (server task: share of ticks): " + ", ".join(f"{k or 'none'} {100 * v / tot2:.0f} %" for k, v in cs.most_common(6)))
        sm = collections.Counter(lib(r) for tm, tid, r in samples if lo <= tm <= hi and inside(tm) == want)
        tot = sum(sm.values()) or 1
        secs = (ftime if want else span - ftime) or 1
        print(f"  samples {label}: {sum(sm.values())} ({sum(sm.values()) / secs:.0f}/s; 100/s per busy CPU): " + ", ".join(f"{k} {100 * v / tot:.0f} %" for k, v in sm.most_common(8)))
    if len(sys.argv) > 3:
        for a, b in freezes[:: max(1, len(freezes) // 12)]:
            st = "".join("xRrBs"[s] for tm, s in states if a <= tm < b)
            sm = collections.Counter(lib(r) for tm, tid, r in samples if a <= tm < b)
            sv = collections.Counter(server_at.get(tm, 0) for tm, s in states if a <= tm < b)
            tids = collections.Counter(tid for tm, tid, r in samples if a <= tm < b)
            print(f"  freeze at {(a - lo) / 1e6:.2f} s, {(b - a) / 1000:.0f} ms: states {st}; call servers {dict(sv)}; samples {dict(sm.most_common(4))}; sampled tids {dict(tids.most_common(6))}")


main()
