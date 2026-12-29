"""greeter.py DIR [LOG]: the login screen's start from tools/lxbench/greeter.sh's screendumps
(g000 = the moment `linux plasma` was typed; the mtimes are the times) and its serial log.

Prints, per frame, the seconds since g000, the distinct colours sampled and the difference to
the final frame, then the milestones: the screen changes (the VT switch), the greeter's first
picture (many colours), the picture settled (every later frame within 1.0 of the final one).
From the log: every process started after `linux plasma` (its start, CPU time, faults), the
greeter's GL drivers (its maps) and
the kernel profile's top lines (`linux prof show`)."""
import os
import re
import sys


def load(p):
    b = open(p, "rb").read()
    parts = b.split(b"\n", 3)
    return parts[3]


def sample(px, step=97):
    return px[::step]


def colours(px):
    st = max(3, (len(px) // 3 // 6000) * 3)
    return len({px[i:i + 3] for i in range(0, len(px) - 2, st)})


def main():
    d = sys.argv[1]
    fs = sorted(f for f in os.listdir(d) if f.startswith("g") and f.endswith(".ppm"))
    if not fs:
        print("greeter.py: no frames in", d)
        return 1
    t0 = os.path.getmtime(os.path.join(d, fs[0]))
    final = sample(load(os.path.join(d, fs[-1])))
    first = sample(load(os.path.join(d, fs[0])))
    rows = []
    for f in fs:
        px = load(os.path.join(d, f))
        s = sample(px)
        n = min(len(s), len(final))
        dfin = sum(abs(s[i] - final[i]) for i in range(n)) / max(1, n)
        n0 = min(len(s), len(first))
        d0 = sum(abs(s[i] - first[i]) for i in range(n0)) / max(1, n0)
        rows.append((f, os.path.getmtime(os.path.join(d, f)) - t0, colours(px), dfin, d0))
    for r in rows:
        print(f"{r[0]} t={r[1]:6.2f}s colours {r[2]:5d} to-final {r[3]:6.2f} to-first {r[4]:6.2f}")
    changed = next((r for r in rows if r[4] > 2.0), None)
    many = max(r[2] for r in rows)
    pic = next((r for r in rows if r[2] >= max(64, many // 2)), None)
    settled = next((rows[i] for i in range(len(rows)) if all(x[3] < 1.0 for x in rows[i:])), None)
    print("GREETER-RESULT screen changed at %s, first picture (%s colours) at %s, settled at %s (seconds after `linux plasma`)" % (
        "%.2f" % changed[1] if changed else "?", many, "%.2f" % pic[1] if pic else "?", "%.2f" % settled[1] if settled else "?"))
    if len(sys.argv) > 2 and os.path.exists(sys.argv[2]):
        txt = open(sys.argv[2], encoding="utf-8", errors="replace").read().replace("\r", "")
        hz = 100
        m = re.search(r"GREETER-UPTIME ([\d.]+) HZ (\d+)", txt)
        up = float(m.group(1)) if m else None
        if m:
            hz = int(m.group(2))
        m0 = re.search(r"\nGREETER-T0 ([\d.]+)", txt)
        t_cmd = float(m0.group(1)) if m0 else None
        # PSTAT pid minflt majflt utime stime starttime comm (every process at the end)
        procs = []
        for g in re.findall(r"\nPSTAT (.*)", txt):
            f = g.split(None, 6)
            if len(f) == 7 and all(x.isdigit() for x in f[:6]):
                procs.append((int(f[5]) / hz - (t_cmd or 0.0), f[6].strip(), int(f[0]), int(f[3]) / hz, int(f[4]) / hz, int(f[1]), int(f[2])))
        for start, comm, pid, ut, st, mi, ma in sorted(procs):
            if t_cmd is None or start >= -1.0:
                print("GREETER-PROC %6.2f s %-18s pid %4d: CPU %.2f s user + %.2f s system, faults %d minor %d major" % (start, comm, pid, ut, st, mi, ma))
        for g in re.findall(r"\nGMAPS (.*)", txt):
            print("GREETER-GL GL/Vulkan drivers mapped by " + g.strip())
        prof = [l for l in txt.split("\n") if l.startswith("[prof]") and "slow poll" not in l and not l.startswith("[prof]   fd ")]
        for l in prof[:70]:
            print("PROF " + l)
    return 0


if __name__ == "__main__":
    sys.exit(main())
