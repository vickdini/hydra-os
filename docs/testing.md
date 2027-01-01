# Testing Hydra

Hydra is tested at two levels: **host unit tests** of the kernel's own source files, and
**system tests** that boot the kernel in QEMU.

## Host unit tests

The kernel (`src/`, all Rust) is compiled for the build machine, file by file, into ordinary
Rust test crates. Each crate includes kernel files with `#[path]` and stands in for what those
files call outside themselves (other kernel modules, hardware) with fakes.

| Crate | Covers |
|---|---|
| `tests/host` | The first crate (memory, exec, ELF, many Linux-layer modules, net-server's protocols, the shell parser) |
| `tests/host-t26` | Linux file layer: VFS, mounts, FUSE, inotify/fanotify, locks, ACLs, aio |
| `tests/host-t27` | Linux sockets, netlink, io_uring, select/epoll, timers, signalfd/pidfd/eventfd |
| `tests/host-t28` | Linux devices: the device table, DRM, ALSA sound, evdev, tty/pty |
| `tests/host-t29` | Linux processes: the syscall table, the process table, ptrace, execve, namespaces, limits, futexes |
| `tests/host-t30` | The forwarding core (`src/lx`) and IPC (`src/ipc`), on a simulated CPU |
| `tests/host-t31` | Tasks and the scheduler, sync primitives, native syscalls, capabilities |
| `tests/host-t32` | `src/arch` and `src/memory`, with a fake CPU (ports, MSRs, control registers) |
| `tests/host-t33` | fs, the ZFS client (against an in-memory server), personalities, packages, Linux security modules |
| `tests/host-t34` | The admin interface, video, the kernel's net-server client, the console, boot glue, the emergency shell |
| `tests/host-w7-71` | vfs-server's logic (wave 7, Group 7-1): the path walk, the name/attribute/link caches, permissions and ACLs, the boot mount table, on an in-memory file system |
| `tests/host-w8-t` | tty-server's logic (wave 8, Group T): the line discipline, the pseudo-terminal table, the console terminal, waiting calls and hang-ups; the kernel's `lx/console.rs` encodings |
| `tests/host-w30-u` | USB webcams (wave 30, group 30-U): video-server's UVC descriptors, probe/commit, payload headers and frame assembly (`uvc.rs`) and the V4L2 device (`v4l2.rs`) driven like `v4l2-ctl` and PipeWire against a fake camera and a fake USB device |
| `tests/host-w31-s` | Encrypted disks (wave 31, group 31-S): dm-crypt's AES-NI (`dm/aesni.rs`) against FIPS-197 and IEEE 1619 vectors and against the software AES for every dm-crypt cipher, the fallback, keyring keys in crypt table lines, the LUKS probe (`fsprobe.rs`); `cargo test --release -- --ignored speed --nocapture` is the speed benchmark |
| `tests/host-w23-r` | Network routing (wave 23, group 23-R): net-server's routing table (`rtable.rs`: longest prefix, metrics, DHCP and user routes, link down, bound devices), the route record (`rtrec.rs`), lx-net's rtnetlink route/neighbour encodings and `/proc/net/{dev,route,arp}` (`rtroute.rs`), the virtual-network journal |

Each crate is self-contained: its own `Cargo.toml`, `.cargo/config.toml` (target = the host),
`shim/` (an `x86_64` crate replacement whose privileged instructions act on a per-thread fake
CPU) and fakes. **Run a crate from its own directory**, because cargo reads that directory's
`.cargo/config.toml`:

```
cd tests/host-t30 && cargo test --offline
```

Run all of them: `python tools/host_tests_all.py` (one line per crate plus the total).

Some kernel files contain small host-only twins of hardware code
(`#[cfg(not(target_os = "uefi"))]`) and test hooks (`#[cfg(test)]`); the kernel build
(`target_os = "uefi"`) never compiles them.

Known bugs that are not fixed yet are tests marked `#[ignore = "BUG: ..."]`; list them with
`cargo test --offline -- --ignored`.

Code that cannot run on the host (the first instructions of a trap, firmware calls, the jump
to the high half) is listed per crate in `tests/host-tNN/UNTESTABLE.md`, with the reason.

### Userland C tests (WSL)

`bash tests/hydra-systemd-user/run.sh`, as root in WSL (w22-s): unit tests of the systemd
unit-file library (`userland/hydra-logind/sdunit.h`), then, when the Ubuntu 26.04 chroot
`/opt/u2604` is there, the user manager stand-in driven by Ubuntu's real `systemctl` on a
private session bus (`tests/hydra-systemd-user/integration.sh`). `host_tests_all.py` does
not run it.

`bash tests/hydra-systemd-system/run.sh`, as root in WSL (w25-s): the system-unit manager
(`hydra-systemd-user --system`, `userland/hydra-logind/sdsystem.h`): unit tests of the
`[Socket]`/sandbox settings, the unit classes, the baseline, conditions, the install
changes and the dependency order (`sdsystem_test.c`, with ASan), then the manager as root in
a private mount namespace of the chroot (its own `/run`, cgroup tree and system bus) driven
by Ubuntu's `systemctl`, `deb-systemd-invoke` and `journalctl` (`integration.sh`,
`inner.sh`): the baseline and the idle exit, User=/PrivateTmp/ProtectSystem, enable,
disable, mask, socket activation, sd_notify, polkit refusal for non-root, the manager's
restart. `SKIP_INTEGRATION=1` runs only the unit tests.

`bash tests/hydra-systemd-system/vm-test.sh` (as root in WSL, after a build): the same
manager in QEMU on an overlay of the pool, four boots (baseline and greeter time; without
the manager; `tools/services/install-services.sh` with avahi, cups, chrony and docker;
after a reboot), then `tools/test_session.py login`. The W25S lines of each boot go to
`scratch/w25s/vm-PHASE.txt`.

## Coverage

`python tools/host_coverage.py` builds every crate with LLVM coverage (`-C
instrument-coverage`, into `<crate>/target/cov`), runs the tests and reports line coverage per
kernel file and per subsystem; a file several crates compile counts with its best number.
Options: `--files` (one line per file), `--filter src/lx`, `--crates host-t30`, `--json
out.json`, `--no-build` (re-read the last run). It needs the rustup component `llvm-tools`.

At the end of the test wave (2026-11-20): 95.0 % of the kernel's code lines (54,488 of
57,351); every file with code is compiled into a crate; only `fs/bootfs.rs`,
`arch/boot_services.rs` and `fs/firstboot.rs` are under 70 %, the rest of each being UEFI
firmware code. Before the wave: 13.8 %.

## System tests

The regression suite boots the ISO in QEMU (KVM in WSL) on an overlay of the pool and runs
the C test programs of `tests/linux/` inside the Ubuntu chroot: `scratch/suite_kvm.sh 2`
(85 tests), `scratch/suite_q35.sh 2 iommu "--iommu"` (with VT-d), `scratch/suite_loop.sh
TREE N` (N runs, with a task dump if a run stalls). The harness is `tools/hydra_run.py`.

Login sessions (wave 18, 18-A): `python tools/test_session.py [autolock shutdown logout login]`
boots the NUC's setup (SDDM autologin with a locked start, control-group directories left by
an earlier boot) on a pool overlay and checks, from the Hydra console, that the desktop's
processes are in their session's scope (`/proc/N/cgroup`, `cgroup.procs`), that the polkit KDE
agent runs and a `pkexec` from the desktop gets its password dialog (the test types the
password), and that KDE's Restart, Shut Down and Log Out finish; `login` does the same after a
normal SDDM login. The guest side is `tools/session/session_check.sh`, served to the guest over
QEMU's user network. About 25 minutes for all four cases.
