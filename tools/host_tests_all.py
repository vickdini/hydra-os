"""Runs every host unit-test crate (tests/host and tests/host-*) and prints one line per crate
plus the total: passed, failed, ignored.

    python tools/host_tests_all.py [-j N]

Each crate is run from its own directory (cargo reads its .cargo/config.toml from there).
"""
import argparse
import concurrent.futures
import glob
import os
import re
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(crate):
    p = subprocess.run(["cargo", "test", "--offline", "--no-fail-fast", "-q"], cwd=crate, capture_output=True, text=True)
    out = p.stdout + p.stderr
    passed = sum(int(m) for m in re.findall(r"test result: \w+\. (\d+) passed", out))
    failed = sum(int(m) for m in re.findall(r"(\d+) failed", out.split("test result")[-1] if False else out) if False) if False else sum(
        int(m) for m in re.findall(r"test result: \w+\. \d+ passed; (\d+) failed", out)
    )
    ignored = sum(int(m) for m in re.findall(r"test result: \w+\. \d+ passed; \d+ failed; (\d+) ignored", out))
    errors = [l for l in out.splitlines() if l.startswith("error")][:5]
    fails = [l for l in out.splitlines() if l.strip().startswith("---- ") or "FAILED" in l][:10]
    # (a crate that did not compile prints no "test result" line: rc 101 with 0 passed)
    built = "test result:" in out
    return os.path.basename(crate), p.returncode, passed, failed, ignored, errors, fails, built


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-j", type=int, default=3, help="crates built at once")
    a = ap.parse_args()
    crates = sorted(os.path.dirname(c) for c in glob.glob(os.path.join(ROOT, "tests", "host*", "Cargo.toml")))
    tot = [0, 0, 0]
    bad = False
    unbuilt, failing = [], []
    with concurrent.futures.ThreadPoolExecutor(a.j) as ex:
        for name, rc, p, f, i, errors, fails, built in ex.map(run, crates):
            tot[0] += p
            tot[1] += f
            tot[2] += i
            if rc != 0:
                (failing if built else unbuilt).append(name)
            mark = "" if rc == 0 else ("   <-- rc %d" % rc if built else "   <-- rc %d: DID NOT BUILD" % rc)
            print(f"{name:12} passed {p:5}  failed {f:3}  ignored {i:3}{mark}")
            for l in errors + fails:
                print("    " + l)
            bad |= rc != 0
    # w28-u: the Python host tests of tools/*/test/test_*.py (the updater's logic), one line each
    import sys
    for t in sorted(glob.glob(os.path.join(ROOT, "tools", "*", "test", "test_*.py"))):
        p = subprocess.run([sys.executable, t], capture_output=True, text=True)
        out = p.stdout + p.stderr
        m = re.search(r"Ran (\d+) test", out)
        n = int(m.group(1)) if m else 0
        f = 0 if p.returncode == 0 else max(1, sum(int(x) for x in re.findall(r"(?:failures|errors)=(\d+)", out)))
        name = "py:" + os.path.basename(os.path.dirname(os.path.dirname(t)))
        tot[0] += n - f
        tot[1] += f
        print(f"{name:12} passed {n - f:5}  failed {f:3}  ignored {0:3}{'' if p.returncode == 0 else '   <-- rc %d' % p.returncode}")
        if p.returncode != 0:
            failing.append(name)
            bad = True
            for l in [l for l in out.splitlines() if l.startswith(("FAIL:", "ERROR:"))][:10]:
                print("    " + l)
    print(f"{'total':12} passed {tot[0]:5}  failed {tot[1]:3}  ignored {tot[2]:3}")
    if unbuilt:
        print("FAILED: %d crate(s) did not build (their tests did not run): %s" % (len(unbuilt), ", ".join(unbuilt)))
    if failing:
        print("FAILED: %d crate(s) with failing tests or a non-zero exit: %s" % (len(failing), ", ".join(failing)))
    if not bad:
        print("OK: all %d crates built and passed (and the Python host tests)" % len(crates))
    raise SystemExit(1 if bad else 0)


if __name__ == "__main__":
    main()
