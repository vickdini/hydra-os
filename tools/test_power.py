"""Shut down and restart, end to end, under QEMU.

Usage: python tools/test_power.py [--disk scratch/suite.qcow2] [--pool POOL] [--smp 4] [cases...]
Also under Linux with KVM (e.g. in WSL's QEMU root: --pool /root/pool/hydrapool.qcow2 --disk
/root/pool/NAME.qcow2, HYDRA_ISO for another boot ISO): qemu-img then comes from PATH.

Cases (all by default):
  kde-poweroff  SDDM login, tests/linux/sessionbus_test.c from the console as the desktop
                user, then plasma-shutdown's logoutAndShutdown (what the Shut Down button of
                KDE's logout dialog calls): logind must power the machine off
  kde-reboot    the same with logoutAndReboot
  kde-reboot-other   kde-reboot while root has a second login session (su -l in the
                background): logind needs the "-multiple-sessions" reboot action, which
                70-hydra-power.rules grants the local administrator (wave 16 16-P: polkit
                refused it silently and plasma-shutdown waited forever on a black screen)
  cmd-reboot, cmd-poweroff   `sudo /sbin/reboot` and `sudo systemctl poweroff` without -f in
                the desktop session: hydra-power asks logind (before 16-P systemctl said
                "System has not been booted with systemd" and nothing happened)
  shell-poweroff, shell-reboot   the Hydra shell's `shutdown` and `reboot`
  shell-reboot-late, shell-reboot-efi, shell-reboot-headless   (w19-c) `reboot` after a start
                whose screen a reconnect round found (--gop late), with the restart test
                words in /run/hydra/restart-test (reset=efi display=keep), after a start
                without a screen (--gop none); each checks its own log lines too

A case passes when the pool is committed, the kernel announces the power-off or restart
and QEMU exits on its own (the harness runs QEMU with -no-reboot, so a restart ends it too),
and for the KDE cases when the session bus test passed. The disk must be an overlay of
the pool (default scratch/suite.qcow2, created if missing): never the pool itself, which
the user's own VM may be using. Needs esp/bin/sessionbus.elf (gcc -O1 -w, stripped) in the
boot image. Exit status 0 when every case passed. Each case takes 1-5 minutes.
"""
import argparse
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QEMU_IMG = r"C:\Program Files\qemu\qemu-img.exe" if os.name == "nt" else "qemu-img"
POOL = os.path.join(ROOT, "dist", "x86_64", "hydrapool.qcow2")

# SDDM login (the greeter needs ~100 s; a key first shows its form), then the console
LOGIN = ["~100", "%ret", "~3", "@hydra", "%ret", "~120", "!sendkey ctrl-alt-f1", "~5", "hydra", "hydra", "~3"]
def kde(member):
    # One command: the shutdown request goes out only once the session bus test is done
    # (typed separately, it raced the test and lost its first characters)
    run = ("linux chroot /ubuntu /usr/bin/bash -c 'cat /tmp/sessionbus.elf > /tmp/sb; chmod 755 /tmp/sb; /tmp/sb; "
           f"dbus-send --session --print-reply --dest=org.kde.Shutdown /Shutdown org.kde.Shutdown.{member}'")
    return LOGIN + ["cp /bin/sessionbus.elf /ubuntu/tmp/sessionbus.elf", "~2", run, "~30", "!sendkey ctrl-alt-f2"]


def kde_other(member):
    # root's own login session (pam_systemd of su; without a tty it would be "background-light",
    # which does not count), alive while the desktop asks to restart
    other = "linux chroot /ubuntu /usr/bin/bash -c 'echo hydra | sudo -S -b env XDG_SESSION_CLASS=user su -l root -c \"sleep 900\"; sleep 3; loginctl list-sessions'"
    k = kde(member)
    return k[:len(LOGIN)] + [other, "~5"] + k[len(LOGIN):]


def cmd(line):
    return LOGIN + [f"linux chroot /ubuntu /usr/bin/bash -c 'echo hydra | sudo -S {line}'", "~60"]


KDE = ["--no-cancel", "--login", "", "--wait", "240"]


CASES = {
    "kde-poweroff": (KDE, kde("logoutAndShutdown"), "[power] Powering off."),
    # (the kernel names the first reset method: "[power] Restarting (FullCf9 first).")
    "kde-reboot": (KDE, kde("logoutAndReboot"), "[power] Restarting ("),
    "kde-reboot-other": (KDE, kde_other("logoutAndReboot"), "[power] Restarting ("),
    "cmd-reboot": (KDE, cmd("/sbin/reboot"), "[power] Restarting ("),
    "cmd-poweroff": (KDE, cmd("systemctl poweroff"), "[power] Powering off."),
    "shell-poweroff": (["--wait", "60"], ["shutdown"], "[power] Powering off."),
    "shell-reboot": (["--wait", "60"], ["reboot"], "[power] Restarting ("),
    # w19-c: the screen found by a reconnect round (the first connect does not count), and
    # the usual plan with the display turned off first
    "shell-reboot-late": (["--gop", "late", "--wait", "60"], ["reboot"], "[power] Restarting (",
                          ["reconnect round(s) (wait, DisconnectController, ConnectController), screen in round 1; screen found",
                           "[power] restart plan: [FullCf9, AcpiRegister, Keyboard, WarmCf9]; display turned off first"]),
    # w19-c: the restart test words from /run/hydra/restart-test (root's): the firmware's cold
    # reset first, the display kept on
    "shell-reboot-efi": (["--wait", "60"],
                         ["linux chroot /ubuntu /usr/bin/bash -c 'echo hydra | sudo -S sh -c \"echo reset=efi display=keep > /run/hydra/restart-test\"; ls -l /run/hydra/restart-test'",
                          "~3", "reboot"], "[power] Restarting (",
                         ["[power] restart test words: first reset Some(EfiCold), display kept",
                          "[power] restart plan: [EfiCold, FullCf9, AcpiRegister, Keyboard, WarmCf9]; display kept on (display=keep) (restart test words)"]),
    # w19-c: a start without a screen restarts as well
    "shell-reboot-headless": (["--gop", "none", "--wait", "60"], ["reboot"], "[power] Restarting (",
                              ["headless start (no framebuffer console)"]),
}


def run_case(name, disk, smp, extra=()):
    opts, cmds, announce, *more = CASES[name]
    more = more[0] if more else []
    log = os.path.join(os.environ.get("POWER_OUT") or os.path.join(ROOT, "scratch"), f"power_{name}.log")  # POWER_OUT: e.g. off a 9p mount
    out = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "hydra_run.py"), "--smp", str(smp), "--disk", disk,
                          "--log", log, "--until", "KERNEL PANIC|CPU EXCEPTION", *extra, *opts, *cmds],
                         capture_output=True, text=True, errors="replace").stdout
    if not os.path.exists(log):
        print(f"FAIL {name}: hydra_run wrote no log; its output:\n{out}")
        return False
    with open(log, "rb") as f:
        serial = f.read().decode("utf-8", errors="replace")
    checks = [("pool committed", "[power] Committing the pool..." in serial),
              (announce, announce in serial),
              ("QEMU exited on its own", "QEMU exited on its own with status 0" in out)]
    checks += [(m, m in serial) for m in more]  # w19-c
    if name.startswith("kde"):
        checks.insert(0, ("session bus test", "SESSIONBUS TEST PASSED" in serial))
    if name.startswith(("kde", "cmd")):
        # logind's own line (the desktop's or sudo's request went through logind and polkit)
        checks.insert(0, ("logind authorized", "power: authorized" in serial))
    ok = all(c for _, c in checks)
    print(f"{'PASS' if ok else 'FAIL'} {name}: " + ", ".join(f"{w} {'yes' if c else 'NO'}" for w, c in checks) + f"  (log {log})")
    return ok


def main():
    global POOL
    ap = argparse.ArgumentParser()
    ap.add_argument("--pool", default=POOL, help="the pool the overlay is made on (never booted itself)")
    ap.add_argument("--disk", default=os.path.join(ROOT, "scratch", "suite.qcow2"))
    ap.add_argument("--smp", type=int, default=4)
    ap.add_argument("--shared-host", action="store_true", help="hydra_run's: other VMs on other overlays may run (vmslot)")
    ap.add_argument("cases", nargs="*", default=list(CASES))
    a = ap.parse_args()
    POOL = a.pool
    if os.path.abspath(a.disk) == os.path.abspath(POOL):
        sys.exit("test_power: use an overlay of the pool, not the pool itself")
    if not os.path.exists(a.disk):
        subprocess.run([QEMU_IMG, "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", POOL, a.disk], check=True)
    failed = [c for c in a.cases if not run_case(c, a.disk, a.smp, ["--shared-host"] if a.shared_host else [])]
    print(f"{len(a.cases) - len(failed)}/{len(a.cases)} power cases passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
