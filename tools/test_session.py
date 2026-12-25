"""Login sessions, polkit and KDE's Restart/Shut Down/Log Out, end to end, under QEMU (wave 18, 18-A).

Usage: python tools/test_session.py [--disk scratch/session.qcow2] [--pool POOL] [--smp 2]
                                    [--fresh] [--shared-host] [cases...]
Also under Linux with KVM (in WSL's QEMU root: --pool /root/pool/hydrapool.qcow2 --disk
/root/pool/NAME.qcow2; HYDRA_ISO for another boot ISO), as tools/test_power.py.

The NUC's setup: remote desktop and SDDM autologin on (`hydra-rdp on`, `hydra-rdp autologin
on`: the desktop starts at boot and locks at once), and control-group directories an earlier
boot left in the pool. A setup boot (the Hydra shell) makes that and commits it; each case then
boots into the desktop and checks, from the Hydra console, with tools/session/session_check.sh
(served to the guest over QEMU's user network). Checked in every case: the desktop's processes
are in session-N.scope (startplasma, KWin, ksmserver; plasmashell in the session or in its app
scope under user@UID.service, not 0::/), the scope's cgroup.procs lists them, logind's session
file names the scope, the polkit KDE agent runs, and the taskbar's launch feedback lasts 30 s
(klaunchrc; KDE's 5 s ended it before a slow program's window appeared: the entry went and came
back). Then:

  autolock   autologin, locked start: the screen is unlocked; `pkexec` started as the user from
             plasmashell's group (as a program from the menu, e.g. gparted) waits for the
             password, the test types it into the agent's dialog and pkexec runs its command as
             root; then KDE's Restart (plasma-shutdown's logoutAndReboot): the machine restarts
             (QEMU exits on its own: -no-reboot)
  shutdown   autologin, locked start: KDE's Shut Down (logoutAndShutdown): the machine powers off
  logout     autologin, locked start: KDE's Log Out: logind ends the session and SDDM's greeter
             takes the seat (autologin's Relogin=false)
  login      autologin off, a normal login at SDDM's greeter: pkexec as in autolock, then Restart
  relogin    (w27-f) autologin, locked start; Log Out; a login at the greeter: the new session
             is not locked again (one password screen), logind's PAM service is sddm

Each case takes 4-6 minutes, plus ~2 for each setup boot (one per change of autologin on/off).
Exit status 0 when every case passed. The disk must be an overlay of the pool (made when
missing; --fresh: made again).
"""
import argparse
import functools
import http.server
import os
import re
import subprocess
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU_IMG = r"C:\Program Files\qemu\qemu-img.exe" if os.name == "nt" else "qemu-img"
POOL = os.path.join(ROOT, "dist", "x86_64", "hydrapool.qcow2")
USER, PASSWORD = "hydra", "hydra"
FAULT = "KERNEL PANIC|CPU EXCEPTION"

# case: (autologin, what the case does after the checks)
CASES = {
    "autolock": (True, "restart"),
    "shutdown": (True, "shutdown"),
    "logout": (True, "logout"),
    "login": (False, "restart"),
    # w27-f: autologin's locked start, Log Out, a login at the greeter: one password screen
    "relogin": (True, "relogin"),
}


def serve():
    """Serves tools/session on 127.0.0.1 (the guest's 10.0.2.2): the port."""
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a):
            pass
    class Files(Quiet):
        # w27-f: /rdp/... is tools/rdp/root/... (the tree's session start script)
        def translate_path(self, path):
            if path.startswith("/rdp/"):
                return os.path.join(ROOT, "tools", "rdp", "root", *[p for p in path[5:].split("?")[0].split("/") if p not in ("", "..", ".")])
            return super().translate_path(path)
    handler = functools.partial(Files, directory=os.path.join(ROOT, "tools", "session"))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


def phase(port, name, then=""):
    """The console command that runs one phase of session_check.sh as the desktop user."""
    return (f"linux chroot /ubuntu /usr/bin/bash -c 'curl -s http://10.0.2.2:{port}/session_check.sh -o /tmp/sc.sh; "
            f"SC_URL=http://10.0.2.2:{port} SC_PW={PASSWORD} bash /tmp/sc.sh {name} {USER} 2>&1{then}'")


def steps(port, case):
    autologin, action = CASES[case]
    if autologin:
        s = ["~150"]                                        # autologin, KWin, Plasma, the lock screen
        s += ["%ret", "~2", "@" + PASSWORD, "%ret", "~6"]   # unlock (it locked at the start)
    else:
        s = ["~100", "%ret", "~3", "@" + PASSWORD, "%ret", "~120"]  # SDDM's greeter (the user preselected)
    s += ["!sendkey ctrl-alt-f1", "~4", USER, "~2", PASSWORD, "~3"]  # the Hydra console
    s += [phase(port, "check"), "~25"]
    if action == "restart":
        s += [phase(port, "pkexec"), "~12"]
        s += ["!sendkey ctrl-alt-f2", "~8", "@" + PASSWORD, "%ret", "~10", "!sendkey ctrl-alt-f1", "~3"]
        s += [phase(port, "pkresult"), "~25"]
        s += [phase(port, "restart")]
    elif action == "shutdown":
        s += [phase(port, "shutdown")]
    elif action == "relogin":
        # w27-f: Log Out, then the greeter (on the desktop's terminal): the password once
        s += [phase(port, "logout"), "~60", "!sendkey ctrl-alt-f2", "~20", "%ret", "~3", "@" + PASSWORD, "%ret", "~150"]
        s += ["!sendkey ctrl-alt-f1", "~4", phase(port, "locked"), "~15", phase(port, "nothing")]
    else:
        s += [phase(port, "logout"), "~60", phase(port, "nothing")]
    return s


def run(args, log):
    out = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "hydra_run.py"), "--log", log, *args],
                         capture_output=True, text=True, errors="replace").stdout
    try:
        with open(log, "rb") as f:
            serial = f.read().decode("utf-8", errors="replace").replace("\r", "").replace("\0", "")
    except OSError:
        serial = ""
    return out, serial


def checks_of(serial):
    """The CHECK lines of session_check.sh: [(name, ok, text)]."""
    return [(m.group(1), m.group(2) == "ok", m.group(0)) for m in re.finditer(r"(?m)^CHECK (\S+) (ok|FAIL)\b.*$", serial)]


def setup(common, port, out, autologin):
    """The setup boot, committed (poweroff -f after sync: the kernel commits the pool)."""
    log = os.path.join(out, f"session_setup_{'auto' if autologin else 'login'}.log")
    cmd = phase(port, "setup" if autologin else "setup-login", f"; sync; echo {PASSWORD} | sudo -S /sbin/poweroff -f")
    if os.environ.get("SESSION_POOL_ENV"):
        # w27-f: keep the pool's own session start script (to see the behaviour before a fix)
        cmd = cmd.replace(f"SC_URL=http://10.0.2.2:{port} ", "SC_URL= ")
    _, serial = run(common + ["--wait", "300", "--until", r"\[power\] Powering off|" + FAULT, cmd], log)
    if "[power] Powering off" not in serial:
        sys.exit(f"FAIL setup: the setup boot did not power off (log {log})")
    m = re.search(r"groups: [0-9]+", serial)
    print(f"setup ({'autologin' if autologin else 'normal login'}) done ({m.group(0) if m else 'no group count'})")


def main():
    global POOL
    ap = argparse.ArgumentParser()
    ap.add_argument("--pool", default=POOL, help="the pool the overlay is made on (never booted itself)")
    ap.add_argument("--disk", default=os.path.join(ROOT, "scratch", "session.qcow2"))
    ap.add_argument("--smp", type=int, default=2)
    ap.add_argument("--fresh", action="store_true", help="make the overlay again")
    ap.add_argument("--shared-host", action="store_true", help="hydra_run's: other VMs on other overlays may run (vmslot)")
    ap.add_argument("--out", default=os.environ.get("SESSION_OUT") or os.path.join(ROOT, "scratch"), help="where the logs go")
    ap.add_argument("cases", nargs="*", default=list(CASES))
    a = ap.parse_args()
    POOL = a.pool
    if os.path.abspath(a.disk) == os.path.abspath(POOL):
        sys.exit("test_session: use an overlay of the pool, not the pool itself")
    for c in a.cases:
        if c not in CASES:
            sys.exit(f"test_session: no case {c} (cases: {', '.join(CASES)})")
    if a.fresh and os.path.exists(a.disk):
        os.remove(a.disk)
    if not os.path.exists(a.disk):
        subprocess.run([QEMU_IMG, "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", POOL, a.disk], check=True)
    port = serve()
    common = ["--smp", str(a.smp), "--disk", a.disk] + (["--shared-host"] if a.shared_host else [])

    failed = []
    mode = None
    for case in a.cases:
        autologin, action = CASES[case]
        if mode != autologin:
            setup(common, port, a.out, autologin)
            mode = autologin
        log = os.path.join(a.out, f"session_{case}.log")
        until = {"restart": r"\[power\] Restarting \(", "shutdown": r"\[power\] Powering off\.",
                 "logout": r"\nPHASE-nothing-DONE", "relogin": r"\nPHASE-nothing-DONE"}[action] + "|" + FAULT
        out, serial = run(common + ["--no-cancel", "--login=", "--wait", "600", "--until", until, *steps(port, case)], log)
        got = checks_of(serial)
        results = [(n, o) for n, o, _ in got]
        for _, o, text in got:
            if not o:
                print("  " + text)
        want = ["session-file", "scope-files", "cgroup-startplasma-wayland", "cgroup-kwin_wayland", "cgroup-plasmashell",
                "polkit-agent", "launch-feedback"]
        if action == "restart":
            results.append(("restarted", "[power] Restarting (" in serial))
            results.append(("QEMU exited on its own", "QEMU exited on its own with status 0" in out))
            want += ["pkexec-waits", "pkexec-ran", "restart-asked"]
        elif action == "shutdown":
            results.append(("powered off", "[power] Powering off." in serial))
            results.append(("QEMU exited on its own", "QEMU exited on its own with status 0" in out))
            want += ["shutdown-asked"]
        else:
            ended = re.search(r"hydra-logind: session \d+ \(" + USER + r"\) ended", serial)
            greeter = re.search(r"hydra-logind: session \d+ for sddm \(uid \d+, greeter", serial)
            results.append(("session ended", bool(ended)))
            results.append(("greeter started", bool(greeter)))
            want += ["logout-asked"]
            if action == "relogin":
                want += ["unlocked-after-login", "login-service"]
        names = [n for n, _ in results]
        results += [(w + " (missing)", False) for w in want if w not in names]
        results.append(("no kernel fault", not re.search(FAULT, serial)))
        ok = all(o for _, o in results)
        if not ok:
            failed.append(case)
        print(f"{'PASS' if ok else 'FAIL'} {case}: " + ", ".join(f"{n} {'yes' if o else 'NO'}" for n, o in results) + f"  (log {log})")
    print(f"{len(a.cases) - len(failed)}/{len(a.cases)} session cases passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
