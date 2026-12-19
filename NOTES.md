# Notes for the lead (shared-file changes by groups)

## w18-d (18-D, pointer-lag lock rework)

Files outside 18-D's own area that 18-D changed (all small, marked `w18-d`):

- `src/arch/syscall.rs`: at the end of a system call (and in `reap_retired`), the deferred
  open-file releases (`fs::fd::run_released`) and truncation unmappings
  (`compat::linux::mm::run_pending_zaps`) are done.
- `src/ipc/service.rs`: `is_io_endpoint`, `nonio_window_held_by_other`, window spin-waiters
  (`nonio_waiter_other`) for the scheduler; `hold_window_as` registers its waiters.
- `src/fs/fd.rs`: `OpenFile` behind `sync::YieldLock`; its `Drop` queues the file-server
  release (`Released`) instead of calling the server under the caller's locks.
- `src/compat/linux/mm.rs`: page lists behind `YieldLock`, `page_cached`, deferred `unmap_past`
  after truncations, `shrinking()`.
- Type changes `spin::Mutex<Mm|FdTable|OpenFile>` -> `crate::sync::YieldLock<..>` in
  `compat/linux/{extra,ptrace,userfaultfd,vfs,execve}.rs`, `ipc/screen.rs`, `lx/{mod,fileh}.rs`,
  `task/{mod,tcb,scheduler}.rs`, and the host test crates' fakes (host, t26, t29, t30, t31,
  t32, t33: a `sync` module with `src/sync/ylock.rs`).
- `tools/ptrlat/ptrlat.py`: skips records broken by the console's echo.
- `src/ipc/service.rs` (call_once_opts): a hand-off caller woken while its call is still on
  the stack blocks again (`STRAY_WAKES`); merged with 18-B's `note_slow_handoff` (both kept).
- `src/compat/linux/blockdev.rs`: `BlockFile::drop`'s flush runs via `fs::fd::after_close`
  (end of the system call, after the descriptor table) inside `blockdev::queued_io` (18-B's
  request).
- `src/compat/linux/{extra,limits}.rs`: logs (first 16 / 8) of threads raised to high
  priority and of refused real-time requests; `prof.rs`: `linux prof waits show` prints the
  lock rework's counters.
- Host crates t26, t28, t30: stubs `blockdev::queued_io` (t26 did not build after the 18-B
  merge), `fs::fd::after_close`, `waits_in_handoff`, `task::CURRENT_SYSCALL`.
- Review 1: `src/compat/linux/mod.rs` (clone/fork call `scheduler::clone_prepare` before and
  `finish_clone` after `spawn_clone_prepared`), `src/admin/{proto,linux}.rs` +
  `userland/drivers/hydra-shell/src/linux.rs` (`linux prof ioexempt on|off|all|urgent`,
  `PROF_IOEXEMPT` = 11), `src/lx/mod.rs` (comment), host-t29 fakes (`spawn_clone_prepared`,
  `clone_prepare`, `finish_clone`), host-t32 stub `current_is_urgent`.

## w19-c (19-C, screen after a warm restart)

Own area: `src/arch/{power,acpi_s5,igfx_off,igfx_probe}.rs`, `src/video/{gop,gop_connect}.rs`.
Docs: `docs/restart-screen.md` (findings, knobs, NUC test over SSH, the no-GOP mode-set plan).
Small changes outside it (marked `w19-c`):

- `src/arch/mod.rs`: `pub mod igfx_off`.
- `src/arch/trial.rs` (review 1): `feeder_restart()` (the feeder's own restart does not read the
  restart test file).
- `tools/hydra_run.py`: `--gop late`.
- `tools/test_power.py`: cases `shell-reboot-late`, `shell-reboot-efi`, `shell-reboot-headless`
  (optional 4th tuple element: more log lines to check).
- `tests/host-w18-c/src/tests.rs`: `GopTest` literals get `late: false`.
- New host crate `tests/host-w19-c`.
- Deploy/NUC: nothing outside the kernel (no packages, no scripts). The restart test file is
  `/run/hydra/restart-test` (root writes it with `sudo tee`).

## w19-b (19-B, udev control socket, hydra-shot, host name)

Files outside 19-B's own area that 19-B changed (small, marked `w19-b`):

- `userland/drivers/display-server/src/kms.rs`: Hydra's own DRM call `NR_HYDRA_SCREEN_SHOT`
  (0xF0, `CAP_SYS_ADMIN`): the scanout (linear or X-tiled, with the cursor) as RGB, written
  in 512 KiB parts; allowed on the render node too. `main.rs`: DRM minor 250 opens a file
  like a render node (never master) on every device, for hydra-shot. Host tests in
  `tests/host-w14-v/src/gpu_tests.rs`.
- `src/lx/magic.rs`: a `/sys/devices/**/uevent` node reopened write-only through
  `/proc/self/fd/N` (systemd 259's `udevadm trigger`) opens the kernel's uevent request
  device (`devices::uevent_file`) instead of the pool file; host-t30 stub `uevent_file`.
- `Makefile`: `esp/bin/hydra-udev-control.elf` (from `userland/hydra-udev/`).
- New suite test `tests/linux/udevctl_test.c` (esp/bin/udevctl.elf, root): for
  `scratch/run_suite.py` add `udevctl` to EXTRA_TESTS and a line like devnull's run with
  `echo hydra|sudo -S`.
- Review 1: `src/compat/linux/vfs.rs` (Landlock check before the by-path uevent open),
  `src/lx/magic_rules.rs` (`uevent_reopen_flags`, host tests in host-w13-kw).

## w20-k (20-K, BitLocker: device mapper and dm-crypt)

New: `src/compat/linux/dm/` (device mapper, dm-crypt), `docs/bitlocker.md`,
`tests/host-w20-k`, `tests/linux/dm_test.c`, `tools/bitlocker/`. Files outside 20-K's own
area that 20-K changed (small, marked `w20-k`):

- `src/compat/linux/mod.rs`: `pub mod dm` (uefi only).
- `src/compat/linux/chardev.rs`: char 10:236 opens `/dev/mapper/control` (`dm::control_open`).
- `src/compat/linux/blockdev.rs`: block major 253 opens `dm::open`; `/proc/partitions` rows of
  dm devices (`dm::partition_rows`).
- `src/compat/linux/devices.rs`: `block_tree`'s stale-entry sweep keeps `dm-*` in
  `/sys/block` and `/sys/class/block`; `populate` writes `/dev/mapper/control` and removes the
  records of dm devices that no longer exist (`dm_boot_tree`); `push_fs` takes `ID_FS_USAGE`
  from `fsprobe::usage` (crypto for BitLocker/LUKS); new section: the dm devices' sysfs, /dev,
  udev records and uevents (`dm_write`, `dm_unwrite`, `dm_unwrite_links`, `dm_announce`).
- `src/compat/linux/fsprobe.rs`: BitLocker probe (`bitlocker`, `bitlocker_metadata`), `usage`.
- `src/compat/linux/fuse.rs`, `userland/drivers/vfs-server/src/mtab.rs` (`fuseblk_dev`):
  `/dev/dm-N` is 253:N in mountinfo (udisks2 matches mounts by device number).
- `userland/drivers/lx-proc/src/procfs/{path,mod}.rs`: `/proc/devices` lists
  `253 device-mapper`; new `/proc/misc` (`229 fuse`, `236 device-mapper`; libdevmapper reads it).
- `Cargo.toml`: `aes` 0.8 (zeroize) and `sha2` 0.10 (no default features); `Cargo.lock`.
- `.cargo/config.toml`: `[target.x86_64-unknown-uefi] rustflags = ["--cfg", "aes_force_soft"]`
  (the aes crate's AES-NI code does not build for the soft-float kernel target: LLVM "Do not
  know how to split the result of this operator"). A `RUSTFLAGS` environment variable would
  replace it.
- `tests/host-t28/src/lib.rs`: a `compat::linux::dm` stub (blockdev/chardev/devices call it).
- New suite test `tests/linux/dm_test.c` (esp/bin/dm.elf: `gcc -O1 -w -pthread dm_test.c -o
  dm.elf` in the Ubuntu root; root, uses the suite's blank second disk like blockdev): for
  `scratch/run_suite.py` add `dm` to EXTRA_TESTS and a line like udevctl's:
  `cmds.append("linux chroot /ubuntu /usr/bin/bash -c 'cd /tmp;cat dm.elf>dm;chmod 755 dm;echo hydra|sudo -S ./dm>dm.out 2>&1;echo \"== dm rc=$?\";grep -a FAIL dm.out;tail -1 dm.out'")`
  (It writes 1-3 MiB into the disk, raw; blockdev blanks the disk's start before it partitions
  it, so either order works.)
