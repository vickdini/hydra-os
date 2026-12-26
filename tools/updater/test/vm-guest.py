#!/usr/bin/python3
"""The updater VM test's guest side (w28-u; tools/updater/test/vm-test.sh): run as root in
Hydra's Ubuntu root, prints one W28U-GUEST line per fact. Uses hydra-update's own ESP code.

    vm-guest.py esp     the kernels on the EFI partition (stamps), \\hydra\\kbin, BootNext
"""
import importlib.machinery
import importlib.util
import json
import subprocess
import sys

spec = importlib.util.spec_from_loader("hu", importlib.machinery.SourceFileLoader("hu", "/usr/sbin/hydra-update"))
hu = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hu)


def main():
    esp = hu.find_esp()
    if not esp:
        print("W28U-GUEST esp=none")
        return
    for name, path in (("default", "::/EFI/hydra/hydra.efi"), ("previous", "::/EFI/hydra/previous.efi"),
                       ("fallback", "::/EFI/BOOT/BOOTX64.EFI"), ("trial", "::/EFI/hydra/trial.efi")):
        s = esp.stamp_of(path)
        print("W28U-GUEST %s=%s" % (name, "absent" if s is False else ("unstamped" if s is None else "%s/%s" % s)))
    dirs = esp.ls("::/hydra/kbin") or []
    full = [d for d in dirs if esp.has("::/hydra/kbin/%s/FILES.TXT" % d)]
    n = {d: len(esp.ls("::/hydra/kbin/" + d) or []) for d in dirs}
    print("W28U-GUEST kbin=%s" % ",".join("%s:%d%s" % (d, n[d], "" if d in full else "(incomplete)") for d in sorted(dirs)))
    print("W28U-GUEST legacy-bin=%d" % len(esp.ls("::/bin") or []))
    print("W28U-GUEST free-mib=%d" % ((esp.free() or 0) >> 20))
    f = hu.trial_facts()
    print("W28U-GUEST facts=%s" % json.dumps(f, sort_keys=True))
    print("W28U-GUEST stamp=%s" % open("/run/hydra/kernel-stamp").read().replace("\n", " ").strip())
    print("W28U-GUEST image=%s" % open("/run/hydra/boot-image").read().strip())


if __name__ == "__main__":
    main()
