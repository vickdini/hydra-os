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
