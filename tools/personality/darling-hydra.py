#!/usr/bin/env python3
"""Hydra OS (wave 15, group N; wave15 GN): the changes to Darling's source that build
libSystem for Hydra's macOS personality: libsystem_kernel from XNU libsyscall's real system-call
stubs, without Darling's Linux emulation (design docs/personality-design.md 5.4, 6.8).

    darling-hydra.py DARLING_SOURCE_TREE          apply (idempotent)
    darling-hydra.py --check DARLING_SOURCE_TREE  only say what is applied

Every change is guarded by the HYDRA define (set by cmake -DHYDRA=ON), so an ordinary Darling
build of the same tree is unchanged. The list of changes (the libsyscall diff, in short):

 1. src/CMakeLists.txt: option HYDRA -> add_definitions(-DHYDRA).
 2. xnu osfmk/mach/i386/syscall_sw.h: the Mach trap stubs (kernel_trap) and the BSD/machdep trap
    macros use `syscall` (XNU's own) instead of calls into the emulation.
 3. xnu libsyscall custom/SYS.h, custom/*.S: the BSD stubs (UNIX_SYSCALL, PSEUDO, the ulock and
    custom stubs: fork, vfork, pipe, lseek, syscall) are XNU's: `syscall` with the class in rax,
    the carry flag for errors, rdx for the second result.
 4. xnu libsyscall os/tsd.h: _os_cpu_number() answers 0 (no Linux getcpu, no sidt).
 5. xnu libsyscall mach/mach_init.c: no mach_driver_init() (Darling's darlingserver connection).
 6. xnu libsyscall wrappers/_libkernel_init.c: no sigexc_setup() (signals are the kernel's).
 7. gen/bsdsyscalls/{SYS.h,___fork.S,...}: the generated copies the build compiles, same guards.
    voucher_mach_msg_* and elfcalls_get_pointer come from the shim (8).
 8. xnu libsyscall CMakeLists.txt: + wrappers/mach_absolute_time.S (the commpage clock, as XNU)
    and hydra/hydra_shim.c (the few private functions Darling's other libraries call).
 9. xnu darling/src/libsystem_kernel/CMakeLists.txt: libsystem_kernel.dylib and dyld's static
    copy without the emulation and libkqueue objects.
"""
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
MARK = "HYDRA"


def rd(p):
    with open(p, newline="") as f:
        return f.read()


def wr(p, s):
    with open(p, "w", newline="") as f:
        f.write(s)


class Tree:
    def __init__(self, root, check):
        self.root = root
        self.check = check
        self.changed = []
        self.missing = []

    def path(self, rel):
        return os.path.join(self.root, rel)

    def edit(self, rel, fn):
        p = self.path(rel)
        old = rd(p)
        new = fn(old)
        if new == old:
            return
        if self.check:
            self.missing.append(rel)
        else:
            wr(p, new)
            self.changed.append(rel)


def once(s, old, new, done_marker):
    """Replace `old` by `new` once, unless `done_marker` is already present."""
    if done_marker in s:
        return s
    if old not in s:
        raise SystemExit(f"darling-hydra: anchor not found: {old[:60]!r}")
    return s.replace(old, new, 1)


def guard_ifdefs(s):
    """`#ifdef DARLING` -> Apple's path under HYDRA (assembly stub files)."""
    s = re.sub(r"^#ifdef DARLING\b", "#if defined(DARLING) && !defined(HYDRA)", s, flags=re.M)
    s = re.sub(r"^#ifndef DARLING\b", "#if !defined(DARLING) || defined(HYDRA)", s, flags=re.M)
    return s


def main():
    args = sys.argv[1:]
    check = "--check" in args
    args = [a for a in args if a != "--check"]
    if len(args) != 1:
        raise SystemExit(__doc__)
    t = Tree(args[0], check)
    X = "src/external/xnu"
    L = X + "/libsyscall"

    # 1. the option
    t.edit("src/CMakeLists.txt", lambda s: once(
        s, "set(DARLING TRUE)\n",
        "set(DARLING TRUE)\n\n"
        "# Hydra OS (wave15 GN): libSystem for Hydra's macOS personality: libsystem_kernel from\n"
        "# XNU libsyscall's real system-call stubs, no Linux emulation\n"
        "option(HYDRA \"Build libSystem for Hydra OS (real XNU system-call stubs)\" OFF)\n"
        "if (HYDRA)\n\tadd_definitions(-DHYDRA)\nendif()\n",
        "option(HYDRA "))

    # 2. Mach trap and BSD trap macros
    t.edit(X + "/osfmk/mach/i386/syscall_sw.h", guard_ifdefs)

    # 3. libsyscall's custom stubs
    for f in ["SYS.h", "__fork.S", "__vfork.S", "__syscall.S", "custom.S", "__pipe.S", "__lseek.S"]:
        t.edit(L + "/custom/" + f, guard_ifdefs)
    # the generated BSD stubs (what the build compiles) are Darling's patched copies of
    # custom/: their own SYS.h, the fork/vfork/pipe/lseek/syscall stubs, custom.S
    for f in ["SYS.h", "___fork.S", "___vfork.S", "___pipe.S", "___lseek.S", "___syscall.S",
              "custom.S", "___getuid.S", "___geteuid.S", "___getgid.S", "___getegid.S"]:
        t.edit(X + "/gen/bsdsyscalls/" + f, guard_ifdefs)

    # 4. tsd.h: the CPU number
    t.edit(L + "/os/tsd.h", lambda s: once(
        s, "#ifdef DARLING\n\textern int __linux_syscall(int nr, ...);",
        "#if defined(HYDRA)\n\t/* Hydra: no per-CPU number for user space yet (no getcpu page) */\n\treturn 0;\n"
        "#elif defined(DARLING)\n\textern int __linux_syscall(int nr, ...);",
        "#if defined(HYDRA)\n\t/* Hydra"))

    # 5. mach_init: no darlingserver connection (nor its generated RPC header)
    t.edit(L + "/mach/mach_init.c", lambda s: once(once(
        s, "#ifdef DARLING\n\tmach_driver_init(applep);\n#endif",
        "#if defined(DARLING) && !defined(HYDRA)\n\tmach_driver_init(applep);\n#endif",
        "#if defined(DARLING) && !defined(HYDRA)\n\tmach_driver_init"),
        "#ifdef DARLING\n#include <darling/emulation/conversion/duct_errno.h>\n#include <darlingserver/rpc.h>",
        "#if defined(DARLING) && !defined(HYDRA)\n#include <darling/emulation/conversion/duct_errno.h>\n#include <darlingserver/rpc.h>",
        "#if defined(DARLING) && !defined(HYDRA)\n#include <darling/emulation/conversion/duct_errno.h>"))

    # 6. _libkernel_init: no sigexc_setup
    t.edit(L + "/wrappers/_libkernel_init.c", lambda s: once(
        s, "\tmach_init(apple);\n\tsigexc_setup();\n",
        "\tmach_init(apple);\n#ifndef HYDRA\n\tsigexc_setup();\n#endif\n",
        "#ifndef HYDRA\n\tsigexc_setup"))

    # 7. voucher_mach_msg_* and elfcalls_get_pointer: provided by hydra_shim.c
    #    (the MIG code in the static libsyscall used by dyld needs them too)

    # 8. libsyscall sources: the commpage clock and the shim
    t.edit(L + "/CMakeLists.txt", lambda s: once(
        s, "add_darling_object_library(libsyscall ${syscall_sources})",
        "# Hydra OS (wave15 GN): the commpage clock (the emulation had its own) and the shim\n"
        "if (HYDRA)\n\tlist(APPEND syscall_sources wrappers/mach_absolute_time.S hydra/hydra_shim.c)\nendif()\n\n"
        "add_darling_object_library(libsyscall ${syscall_sources})",
        "hydra/hydra_shim.c"))
    shim_dst = t.path(L + "/hydra/hydra_shim.c")
    shim_src = os.path.join(HERE, "darling-hydra", "hydra_shim.c")
    if not os.path.exists(shim_dst) or rd(shim_dst) != rd(shim_src):
        if check:
            t.missing.append(L + "/hydra/hydra_shim.c")
        else:
            os.makedirs(os.path.dirname(shim_dst), exist_ok=True)
            shutil.copyfile(shim_src, shim_dst)
            t.changed.append(L + "/hydra/hydra_shim.c")

    # 9. libsystem_kernel without the emulation
    K = X + "/darling/src/libsystem_kernel/CMakeLists.txt"

    def lsk(s):
        if "if (HYDRA)" in s:
            return s
        a = s.index("set(DYLIB_INSTALL_NAME \"/usr/lib/system/libsystem_kernel.dylib\")")
        b = s.index("target_link_libraries(system_kernel_static32 PRIVATE")
        orig = s[a:b]
        hyd = orig.replace("\t\t$<TARGET_OBJECTS:kqueue>\n", "").replace("\t\t$<TARGET_OBJECTS:emulation>\n", "")
        hyd = hyd.replace("\t$<TARGET_OBJECTS:emulation_dyld>\n", "")
        if hyd == orig or "emulation" in hyd:
            raise SystemExit("darling-hydra: libsystem_kernel CMakeLists.txt not as expected")
        return (s[:a] + "# Hydra OS (wave15 GN): XNU's stubs only, no Linux emulation, no libkqueue\n"
                "if (HYDRA)\n" + hyd + "else()\n" + orig + "endif()\n\n" + s[b:])
    t.edit(K, lsk)

    if check:
        print("not applied:" if t.missing else "all applied", *t.missing, sep="\n  ")
        return 1 if t.missing else 0
    print("changed:" if t.changed else "already applied", *t.changed, sep="\n  ")
    return 0


if __name__ == "__main__":
    sys.exit(main())
