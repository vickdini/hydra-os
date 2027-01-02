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

## w19-a (19-A, NUC bugs: EBADF, killed X clients, KDE Restart)

Files outside 19-A's own area that 19-A changed (marked `w19-a`):

- `src/compat/linux/mod.rs`: `dispatch_linux_syscall` normalizes 32-bit arguments
  (`argnorm::normalize`, new file `src/compat/linux/argnorm.rs`) before `lx::forward` and the
  local handlers, and puts the caller's registers back afterwards (`argnorm::restore`).
- `src/lx/mod.rs`: `fast_entry` uses the normalized frame; `call_and_wait`/`wait_for`: a thread
  retired while it waits for a forwarded call's answer gives the call up (`give_up`,
  `DIRECT_LXWAIT` on the direct switch).
- `src/task/{tcb,scheduler}.rs`: `Task::lx_wait`; `retire_task` wakes such a thread (Blocked,
  or Ready after a signal's wake-up) instead of making it Dead where it sat
  (`LX_WAIT_UNWOUND` counts them); `direct_call` takes the `DIRECT_LXWAIT` hint bit.
- Host crates: t29 (dispatch test, argnorm tests), t30 (`compat::linux::argnorm` via #[path],
  `frame_args`/`set_frame_args`, scheduler stub `DIRECT_LXWAIT`, fake `Task::lx_wait`/`retired`
  in world.rs), t31 (scheduler tests).
- Std suite: tests/linux/argcut_test.c, hupkill_test.c, wakelost_test.c (esp/bin/argcut.elf,
  hupkill.elf, wakelost.elf, built with `gcc -O1 -w [-pthread]`); the lead's
  scratch/run_suite.py needs their three lines (see 19-A's scratch/run_suite.py).
- Review 1: `schedule()` clears `lx_wait` when the current task is picked again and
  `wait_for` after its yield (M1); `direct_call` does not park a retired caller (M2);
  more 32-bit arguments in argnorm (M3: pipe2, eventfd(2), epoll_create(1), inotify_init1,
  timerfd_create, memfd_create, getrandom, pidfd_open, kill/tkill/tgkill, wait4,
  rt_sigaction/rt_sigprocmask, madvise, futex op/val/val3, clock_*, prctl/arch_prctl,
  prlimit64, umount2; mprotect's prot and mount's flags are `unsigned long` in Linux and
  stay); a file's release (FUSE_OP_RELEASE kernel call) is never given up (L1); a call
  being served when its caller gave up is marked `ABANDONED`, its answer frees it (L2).
- Partial fix (L4): only waits for a forwarded call's answer are unwound when the thread is
  retired. Threads blocked elsewhere (futex, kernel pipes, poll/epoll in the kernel, wait4,
  nanosleep, `SYS_SVC_*` hand-off waits) still die where they sit, as before: whatever
  their kernel stack holds stays held (for poll and futex waits the hupkill test checks
  that the socket is still closed).
- Review 2: an answer (or a later completion) to an `ABANDONED` request frees it without a
  direct switch or wake; `client_of` treats an abandoned caller as gone (ESRCH for the
  service's memory, descriptor and identity calls); a direct call made while serving a
  request whose caller gave up or no longer exists is refused with EINTR (`dcall::identity`:
  it would carry no identity, uid 0). Checked (L3): the services' descriptor installs that
  fail (ESRCH) free what they made: lx-ipc's unix sockets (socket, socketpair, accept puts the
  connection back in the queue), pipes/FIFOs (`forget`), eventfd, and lx-net's inet sockets
  (`closed` + `free`); the others (signalfd, timerfd, pidfd, mqueue, netlink, packet,
  vfs-server's FUSE, linux-server) were not audited one by one.

## w20-w (20-W, Wi-Fi step W1: RTL8821CU bring-up and passive scan)

New: `userland/drivers/wifi-rtw88/` (the driver, BSD-3 port of rtw88, see its THIRD-PARTY.md),
`src/ipc/firmware.rs`, `tests/host-w20-w/`, `tools/wifi/rtw88_gen.py`. Shared files changed
(small, marked `w20-w`):

- `src/ipc/protocol.rs`: `ENDPOINT_WIFI` 0x39, `MSG_WIFI_*` 0xB201..0xB203/0xB2FF,
  `WIFI_STATE_*`, `USBDEV_SIGNAL_WIFI`, `RTW8821CU_IDS`, `SYS_FIRMWARE` 75.
- `src/ipc/service.rs`: one more service slot (24) for `ENDPOINT_WIFI`.
- `src/ipc/mod.rs`: `mod firmware` (uefi only). `src/arch/syscall.rs`: `SYS_FIRMWARE` dispatch.
- `src/task/supervisor.rs`: `wifi_driver` descriptor after usbnet, started on usb-driver's
  signal (or boot word `wifi` / fw_cfg `opt/hydra/wifi`; `nowifi` disables); USB_DEV client
  right for the Wi-Fi service; usb-driver signal hook.
- `src/admin/proto.rs`, `src/admin/mod.rs`, `src/admin/net.rs`: `ADMIN_NET` op `NET_WIFI`.
- `userland/drivers/hydra-rt/src/sys.rs`: `sys::firmware(name, buf)`.
- `userland/drivers/usb-driver/src/usbdev.rs`: signal `USBDEV_SIGNAL_WIFI` when an RTL8821CU
  is added.
- Review 1: `MSG_USBDEV_CONTROL` `args[3]` = timeout in ms (0: 2000 as before, capped at 2000;
  `protocol.rs` doc, usb-driver `usbdev.rs`); usbnet-driver passes 0 (unchanged). Review 2:
  only the low 32 bits (the kernel stamps the caller above them), decoded by
  `protocol::usbdev_control_timeout_ms` (tested in host-w20-w).
- Review 2: boot word `rtwlatepause` (`supervisor.rs` `wifi_args`: driver argument
  `late-pause`): TX queues paused after the firmware download (a test knob for the NUC).
- `userland/drivers/hydra-shell/src/{main.rs,net.rs}`: `wifi [status|scan]` (aliases iw, iwlist).
- `userland/drivers/Cargo.toml`: member `wifi-rtw88` (adds ruzstd 0.7.3, MIT, to Cargo.lock).
- Host crates: `tests/host-t31/build.rs` (stand-in `wifi-rtw88` ELF), `tests/host-t31/tests/supervisor.rs`
  (service list + Wi-Fi wiring), `tests/host-t32/src/lib.rs` (`ipc::firmware` stub).
- Deploy: `apt install linux-firmware-realtek` in the pool's Ubuntu root (absent now);
  the decompressed rtw8821c_fw.bin must hash to the value in `fw::KNOWN`
  (linux-firmware 20260319). The driver ELF is built into the kernel (include_bytes), no ESP file.

## w21-w (21-W, Wi-Fi step W2: 802.11 station, wlan0)

Shared files changed (small, marked `w21-w`):

- `src/ipc/protocol.rs`: `ENDPOINT_WIFI_NET` 0x3A (the Wi-Fi driver's network card,
  net-server's `wlan0`), `NOTIFY_NIC3` 64, `NETS_WLAN0_INDEX` 4, `MSG_WIFI_CONNECT` 0xB204,
  `MSG_WIFI_DISCONNECT` 0xB205, `WIFI_STATE_CONNECTING` 4 / `WIFI_STATE_CONNECTED` 5,
  `WIFI_CONF_NAME` / `WIFI_CONF_MAX` (the settings file through `SYS_FIRMWARE`).
- `src/ipc/service.rs`: service slot 25 `ENDPOINT_WIFI_NET` with primary `ENDPOINT_WIFI`;
  `forward_irq` keeps up to two targets (`irq_forward2`): the USB driver's interrupt now wakes
  usbnet-driver and the Wi-Fi driver.
- `src/task/supervisor.rs`: `forward_irq(INPUT_DEV, WIFI)`, `allow_client(WIFI_NET,
  NET_SERVER)`, signal hook `net::client::on_wifinet_signal`; net-server gets `wifi=1` when
  the Wi-Fi driver already runs (a net-server restart).
- `src/net/client.rs`: `on_wifinet_signal` (notifies net-server with `NOTIFY_NIC3`); the ARP
  list names `wlan0`.
- `src/ipc/firmware.rs`: `SYS_FIRMWARE("@wifi.conf")` reads `/etc/hydra/wifi.conf` of the
  Ubuntu root (plain file, at most 4 KiB; logged once when it appears).
- `src/admin/proto.rs`, `src/admin/net.rs`, `src/admin/mod.rs`: `NET_WIFI` ops
  `WIFI_OP_CONNECT` 3 (input: the SSID, put in the driver's window, `args[0]` its length) and
  `WIFI_OP_DISCONNECT` 4; `net::wifi(op, input)`.
- `userland/drivers/hydra-shell/src/{net.rs,main.rs}`: `wifi connect SSID` (waits for the
  association, Ctrl+C stops waiting) and `wifi disconnect`.
- `userland/drivers/net-server/src/{nic.rs,iface.rs,main.rs}`: third card `wlan0` (`WLAN0`,
  `HOTPLUG` list); the usb0-only checks are per hot-plug card; `wlan0`'s window is attached
  when the Wi-Fi driver first rings (it starts after net-server) or at start with `wifi=1`.
- `userland/drivers/lx-net/src/{packet.rs,sockopt.rs}`: `SO_BINDTODEVICE` takes `wlan0`.
- Host crates: `tests/host-t31` (`on_wifinet_signal` stub, Wi-Fi wiring asserts),
  `tests/host-w16-n` (route choice with three cards).
- `src/task/supervisor.rs` `wifi_args`: boot words `rtwnoampdu`, `rtwfixrate`,
  `rtwlowpower` become the driver arguments `no-ampdu`, `fix-rate`, `low-power` (test knobs).
- `tools/wifi/rtw88_gen.py`: also emits `BB_PG` (power by rate) and `TXPWR_LMT` (limits) into
  the driver's `tables.rs` (regenerated; `regs.rs` unchanged).
- `tests/host-w20-w/src/lib.rs`: builds `txpower.rs` too (the chip keeps the efuse's TX power
  table).

Own files: `userland/drivers/wifi-rtw88` (W2: `txpower.rs`, `join.rs`, `sta.rs`, `link.rs`,
`data.rs`, `reorder.rs`, `main.rs`/`chip.rs`/`txdesc.rs`/`ieee80211.rs`/`scan.rs` additions,
`THIRD-PARTY.md`), `tests/host-w21-w`, `docs/wifi-plan.md` section 11.

Driver notes: usb-driver's `MSG_USBDEV_POLL` with no room (`args[1]` 0) takes no IN transfer,
so the bulk OUT retry loop loses no received frame; the poll's records are copied before
frames are handled (sending reuses usb-driver's window). Register transfers answer waiting
requests only during the bring-up now (`BRINGUP`): afterwards the main loop answers them
(else a register write could answer net-server's requests with `-EAGAIN`).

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
  `/dev/dm-N` (and in the kernel `/dev/mapper/NAME`) is 253:N in mountinfo (udisks2 matches
  mounts by device number).
- Review 1, the initial namespace's fuseblk mounts: `src/ipc/protocol.rs` `LxNs0Fuse`'s `pad`
  is now `blk` (the source's block device, `stat` encoding, 0: none), filled by vfs-server's
  `mountcalls::fuseblk_source` (walk of the source, links followed); `src/lx/fileh.rs` passes
  it to `fuse::ns0_record` (new last argument); `fuse::Ns0Mount` has `blk` and `blk_dev()`,
  used by `ns0_mountinfo_text`, `fuse::dev` and `mount::vfs_table`. Host tests: t26
  (`fuse_left.rs`), t30 (`lx_fileh.rs`, the `ns0_record` stub).
- Review 1: `src/compat/linux/proc.rs` `fatal_signal_pending()` (SIGKILL pending: dm's wait
  on a suspended device); `src/compat/linux/blockdev.rs` `BLKPG` delete/resize of a partition
  a dm table maps is `EBUSY` (`dm::holds`; t28's dm stub has `HELD`/`holds`).
- `userland/drivers/lx-proc/src/procfs/{path,mod}.rs`: `/proc/devices` lists
  `253 device-mapper`; new `/proc/misc` (`229 fuse`, `236 device-mapper`; libdevmapper reads it).
- `Cargo.toml`: `aes` 0.8 (zeroize) and `sha2` 0.10 (no default features); `Cargo.lock`.
- `.cargo/config.toml`: `[target.x86_64-unknown-uefi] rustflags = ["--cfg", "aes_force_soft"]`
  (the aes crate's AES-NI code does not build for the soft-float kernel target: LLVM "Do not
  know how to split the result of this operator"). A `RUSTFLAGS` environment variable or a
  `build.rustflags` setting replaces it: `dm/crypt.rs` then stops the kernel build with a
  `compile_error!` (add `--cfg aes_force_soft` to them).
- `tests/host-t28/src/lib.rs`: a `compat::linux::dm` stub (blockdev/chardev/devices call it).
- New suite test `tests/linux/dm_test.c` (esp/bin/dm.elf: `gcc -O1 -w -pthread dm_test.c -o
  dm.elf` in the Ubuntu root; root, uses the suite's blank second disk like blockdev): for
  `scratch/run_suite.py` add `dm` to EXTRA_TESTS and a line like udevctl's:
  `cmds.append("linux chroot /ubuntu /usr/bin/bash -c 'cd /tmp;cat dm.elf>dm;chmod 755 dm;echo hydra|sudo -S ./dm>dm.out 2>&1;echo \"== dm rc=$?\";grep -a FAIL dm.out;tail -1 dm.out'")`
  (It writes 1-3 MiB into the disk, raw; blockdev blanks the disk's start before it partitions
  it, so either order works.)

## w21-u (21-U, USB sticks on plug-in; one entry for an unlocked encrypted stick)

New: `tools/automount/` (`install-automount.sh`, `hydra-media-open`, `kde-plug-test.sh`,
`plug-check.sh`), `docs/usb-plug-in.md`, `src/compat/linux/dm/claim.rs`. Changed (small,
marked `w21-u`):

- `src/compat/linux/devices.rs`: `cleartext_hidden`; `dm_props` adds `UDISKS_IGNORE=1` for
  `CRYPT-LUKS*`/`CRYPT-BITLK*`/`CRYPT-TCRYPT*` mappings (Dolphin lists the container only;
  its eject locks). Host test in host-t28 `tests/devices.rs`.
- `src/compat/linux/dm/mod.rs` (20-K review LOW 1): `PARTS` guard + `part_guard()`;
  `load` re-checks the devices a table maps (`claim::recheck`: disks under the guard, mapped
  devices under `DEVS`) and stores the table before letting the guard go.
  A vanished or changed backing device fails with `ENODEV` (Linux `dm_get_device`), too
  small with `EINVAL`; `claim::part_of` = minor % 16 (SCSI and NVMe 259).
  `src/compat/linux/blockdev.rs`: `BLKPG` takes the guard around `dm::holds` and the change;
  `BLKRRPART` takes it too and returns `EBUSY` while a partition of the disk is mapped.
  Host tests: host-w20-k `claim_tests.rs` (new), host-t28 (dm stub `part_guard`, `GUARD`,
  `ASKED_UNGUARDED`; `tests/blockdev.rs` checks BLKPG and BLKRRPART ask under the guard).
  `tools/automount/test_hydra_media_open.py`: host unittest of the helper's decisions (not
  in `host_tests_all.py`; run `python tools/automount/test_hydra_media_open.py`).
- Deploy (pool, outside the kernel): run as root in the Ubuntu root
  `bash tools/automount/install-automount.sh` (from a directory holding `hydra-media-open`;
  no packages: python3-dbus, python3-gi, xdg-open are there). It writes
  `/etc/xdg/kded_device_automounterrc`, `/etc/xdg/kded5rc` (`[Module-device_automounter]
  autoload[$i]=true`), `/etc/xdg/hydra-media-openrc`, `/usr/local/bin/hydra-media-open`,
  `/etc/xdg/autostart/hydra-media-open.desktop`. Takes effect at the next login.
  `--remove` undoes it. It writes or deletes only files carrying its first-line mark.
- `.gitattributes`: `tools/automount/** text eol=lf` (the helper has no `.sh` name).
- 20-K's `tools/bitlocker/kde-test.sh` / `kde-check.sh`: with the cleartext entries hidden
  the stick keeps its Places position (clicks 88 584; Safely Remove by its eject button
  143 584 instead of the context menu); prep turns automount on plug-in off for its user.
  Passed (KDE-TEST OK) on this branch. It still needs `esp/bin/kdechk.chk` = a copy of
  `tools/bitlocker/kde-check.sh` (esp/ is not in git).

## w21-p (21-P, application probe: docs/apps-probe.md)

Three small kernel fixes found by the probe (all marked `w21-p`):

- `src/compat/linux/vfs.rs` (`fcntl` `F_GETFL` on a device descriptor): returns the open's
  access mode where the device keeps it (`CharDevice::lock_access`), not O_RDWR for every
  device. Electron's main process (VS Code, Antigravity) checks that `/proc/<pid>/status`
  descriptors are read-only and stopped with SIGTRAP (a Chromium CHECK) on O_RDWR.
- `src/compat/linux/vfs.rs` (`fstatfs` on a device descriptor): a `/proc` or `/sys` snapshot
  descriptor reports its file system's magic (`fs_magic` of its path), as `statfs` by path
  does. systemctl printed "/proc/ is not mounted" (systemd's `proc_mounted()` checks an
  `O_PATH` descriptor of `/proc/`).
- `src/lx/procsnap.rs`: `access_of(acc)` and `ProcSnap::lock_access` (the open's mode).
- `src/task/exec.rs` + `src/compat/linux/mm.rs` (`inode_source`): `ElfSource::far_interp`,
  the `PT_INTERP` path when it lies past the 64 KiB head (Antigravity's 370 MB `agy` keeps
  it near the end of the file). The kernel loaded such a program as a static one, without
  ld.so, and it jumped to address 0 (`fsbase` 0). linux-server already read such a path
  (`execplan::Interp::At`); only the kernel's loader did not. `ElfSource` gained a field: a
  new constructor must fill it (`exec::load_far_interp`).
- Review 1: `ElfBinary::interp_path` (`src/task/elf.rs`) no longer returns a path cut at the
  end of the bytes given (a `PT_INTERP` straddling the 64 KiB head is read whole through
  `far_interp`). The loader checks the path by Linux's rules (`exec::interp_from`: 2 to 4096
  bytes, last byte NUL, file long enough; else ENOEXEC), and `inode_source` fails with the
  read's errno (EIO for a short read) instead of loading the program as a static one.
- Review 2: the short-read errno is negative (`-EIO`), as the read's own errors.
  `userland/drivers/linux-server/src/execplan.rs` gained `Interp::Bad` and `interp_bytes`
  (same rules as the kernel: 2 to 4096 bytes, last byte NUL, non-empty path), and
  `exec.rs` fails such an exec with ENOEXEC before any lookup. Tests:
  `tests/host-w7-41/tests/execplan.rs` (`malformed_interpreter_paths_are_bad`,
  `the_first_interpreter_counts`; the bad-length cases now expect `Bad`) and
  `tests/host/tests/exec.rs` (`the_first_interpreter_counts`).
- Known limit (review 1 L6): devices that keep no access mode (the default
  `CharDevice::lock_access`, e.g. `/dev/null` opened O_RDONLY) still report O_RDWR to
  `F_GETFL`.
- Tests: `tests/host/tests/exec.rs` (`interpreter_path_past_the_leading_bytes_is_read`,
  `interpreter_path_straddling_the_head_end_is_read_whole`,
  `malformed_interpreter_paths_are_refused`, `far_interpreter_read_errors_fail`;
  `tests/host/tests/elf.rs` `interp_path_out_of_file_is_none` now expects None for a
  straddling path),
  `tests/host-t26/tests/vfs_fds.rs` (`fcntl_getfl_of_devices_shows_the_access_mode`,
  `fstatfs_of_proc_devices_says_proc`), `tests/host-w10-7b2/src/tests.rs`
  (`access_of_the_open_mode`).

## w22-c (22-C, the kernel's path and attribute cache: docs/path-cache-design.md)

The kernel answers `stat`, `lstat`, `newfstatat` (also `AT_EMPTY_PATH` on a pool
descriptor), `statx`, `access`/`faccessat`/`faccessat2` (existence and read checks),
`readlink`/`readlinkat` from tables vfs-server fills, on the lock-free path; open
references linger 2 s after the last close. Switches: hydra-shell `linux pcache
off|on|stats|flush|reset|linger off|linger on`, boot words `lx.pcache=off`, `lx.linger=off`.

New files: `src/lx/pcache.rs` (kernel glue), `src/lx/pcache_core.rs` (tables, walk,
encoders; also compiled into vfs-server and `tests/host-w22-c`),
`userland/drivers/vfs-server/src/pcfill.rs` (records a walk's steps and sends them),
`tests/linux/statbench.c` (`esp/bin/statbench.elf`), `tests/linux/pcstorm_test.c`
(`esp/bin/pcstorm.elf`): build both with `gcc -O1 -w -pthread -o esp/bin/X.elf
tests/linux/X.c && strip esp/bin/X.elf` (WSL).

Shared files changed (all marked `wave22 22-C`):
- `src/ipc/protocol.rs`: `LX_CALL_PCFILL` (LxCall flag bit 9; the call's 32-bit cache
  generation rides in flag bits 32..63 when it is set), `LX_FH_PCACHE` = 96 (SYS_LX_OBJ op),
  `LX_PC_*` sub-operations.
- `src/lx/fileh.rs`: `fast()` tries the cache first for the path calls above;
  `kernel_changed()` forgets in the cache and gives back a lingering reference.
- `src/lx/mod.rs` (modules, boot words, vfs-server offline -> cache emptied), `src/lx/obj.rs`
  (op 96, vfs-server's host only), `src/lx/copy.rs` (fault-free user string read / write).
- `src/fs/zfs/mod.rs`: open-reference linger (`linger_*`, `ZfsServer::open_ref`/`release`).
  `src/fs/tmem.rs`: `maybe(ino)` (lock-free filter check).
- `src/admin/proto.rs` (`PROF_PCACHE` = 12), `src/admin/linux.rs`,
  `src/compat/linux/prof.rs` (`linux prof show` prints the cache and linger lines),
  `userland/drivers/hydra-shell/src/linux.rs` (`linux pcache ...`).
- vfs-server: `cache.rs` (every forget also tells the kernel), `walk.rs` (`Backend::step`
  hook: a walk's steps, negative ones too), `calls/ctxt.rs` (Walker records steps,
  attributes, link targets when the kernel asked), `calls/served.rs` (`plain_for_all`),
  `main.rs` (`serve` sends the records after each call), `notify/mod.rs`
  (`publish_watch`: a new watch sets its bit in the kernel's map instead of rebuilding the
  map from every watch; for 22-S: IN_OPEN goes through the same map, nothing else changed).
- Host-test stubs: `tests/pcache_stub.rs`, `tests/linger_stub.rs`, `tests/pcfill_stub.rs`,
  `tests/tmem_stub.rs` (`maybe`), included by host, host-t29/t30/t33/t34, host-w10-v2,
  host-w11-f, host-w12-ck, host-w7-43, host-w7-71; host-t33's fd/zfs_client tests switch
  the linger off (they count releases).

Fixed in the follow-up (shared file `src/compat/linux/mm.rs`, `sys_mmap` only): a
`MAP_SHARED|MAP_ANONYMOUS` page first touched after `fork` was a private zero page in each
process (the area was plain anonymous memory; `Mm::fork` shares only pages already
present). Such a mapping is now backed by its own memory object (a `MemFd`, as Linux's
`shmem_zero_setup`), named `/dev/zero (deleted)` in `/proc/<pid>/maps`. Linux behaviour that
follows: `MADV_DONTNEED` keeps the contents, growing it with `mremap` gives SIGBUS past the
original size, userfaultfd registration on it is refused (EINVAL; Linux needs
UFFD_FEATURE_MISSING_SHMEM). Tests: `tests/linux/shanon_fork_test.c` (esp/bin/shanon.elf,
"SHANON ok"), host `mm_syscalls::shared_anonymous_memory_stays_shared_across_fork`.

Follow-up, also shared: `src/compat/linux/vfs.rs` `getdents64` makes one zfs-server request
per call (an empty answer is the end; the second "anything left?" request went) and skips
the attribute request for handles opened as directories. `src/lx/pcache_core.rs` skips
writes of unchanged entries; `linux pcache stats` shows fill calls and their time.
`statbench` has `miss N` and `paths P...` modes. Workload profile and next steps:
`docs/path-cache-design.md` section 7.

Review round 1 (shared files): vfs-server `notify/mod.rs` `publish_watch` sets
`LX_NOTIFY_FAN` (and `FAN_ANY`) for masks that want IN_OPEN, and a changed mask on an
existing watch republishes the map; `calls/change.rs` rmdir also gives back the removed
directory's lingering reference (GONE); `src/fs/client.rs` `sync()`/`snapshot()` call
`linger_flush()` first (shutdown, sync, trial/admin commits, snapshots) and txgd calls
`linger_expire()` every 5 s; `src/fs/zfs/mod.rs` keeps the references and the linger under
one lock order (OPEN_REFS then LINGER), entries expire after 2 s at the next open/close or
tick. `tests/linger_stub.rs`: `linger_expire`. `tests/linux/pcerrno_test.c`
(esp/bin/pcerrno.elf, "PCERRNO ok"): errno order of cache answers. Details: design doc 7.6.

Review round 2 (shared files): `src/fs/client.rs` `ZfsClient::sync()` no longer flushes the
linger (fsync/fdatasync/syncfs, `write_file_by_path`); new `sync_flush()` (flush, then
commit) for `NR_SYNC` (`src/compat/linux/vfs.rs`), admin `FS_SYNC` (`src/admin/storage.rs`),
the watchdog-history commit (`src/arch/trial.rs`) and snapshots; new `sync_final()`
(`linger_stop()`: lingering off for good, then flush and commit) for the shutdown commit
(`src/arch/power.rs`). `tests/linger_stub.rs`: `linger_stop`. vfs-server `notify/mod.rs`:
a changed watch mask also goes through `publish_watch` (bits only added). Design doc 7.7.

## w22-f (22-F, Wi-Fi step W3: WPA2-PSK)

Shared files changed (small, marked `w22-f`):

- `src/ipc/protocol.rs`: `WIFI_STATE_NEED_KEY` 6; `MSG_WIFI_CONNECT` `args[1]` = the
  passphrase's length (it follows the SSID in the driver's window), answer `-EKEYREJECTED`
  for a bad one; `WIFI_CONF_NAME` doc (`psk=`, result bit 32 = the file is private).
- `src/ipc/firmware.rs`: `@wifi.conf` reports bit 32 when the file belongs to root with no
  group/other permission bits and `/etc/hydra` is root's and not group/other writable (the
  driver uses `psk=` only then; review 2: also `/ubuntu` and `/ubuntu/etc`, bits 33..35
  give the reason, a symbolic link is not read); the node that was checked is the one read
  (review 1 L7);
  the kernel's copy is wiped.
- `src/admin/net.rs`, `src/admin/mod.rs`, `src/admin/proto.rs`: `WIFI_OP_CONNECT` input =
  SSID then passphrase (`args[2]` the SSID's length), passphrase length 8..=64 checked, both
  copied to the driver's window; the admin input buffer is wiped after `NET_WIFI`, the
  window's passphrase bytes after the call whatever its outcome (review 1 L6).
- `src/task/supervisor.rs` `wifi_args`: boot word `rtwswcrypto` → driver argument
  `sw-crypto` (software CCMP).
- `userland/drivers/hydra-shell/src/net.rs`: `wifi connect "SSID"` asks the passphrase
  without echo on `NEED_KEY` (3 tries), wipes it; `editor.rs` `read_input` keeps its line in
  one never-reallocated buffer and zeroes erased characters (review 1 L6).
- `tests/host-w21-w`: builds the new driver modules; the open-network pick test expects the
  WEP refusal text instead of "W3"; `Reorder::<Vec<u8>>` (the reorder buffer is generic now);
  `Plan::conf_due` has a `need_key` argument.

Own files: `userland/drivers/wifi-rtw88` (`crypto.rs`, `eapol.rs`, `rand.rs`, `sec.rs`;
`link.rs`, `sta.rs`, `chip.rs`, `reorder.rs`, `main.rs`, `data.rs` (A-MSDU checks),
`plan.rs` (`from_conf`, `rejoin_in`) changes; `THIRD-PARTY.md`),
`tests/host-w22-f`, `docs/wifi-plan.md` section 12.

Deploy: nothing new in the pool (W1's `linux-firmware-realtek`). `/etc/hydra/wifi.conf` with
`psk=` must be `root:root 0600`.

## w22-e (22-E, password field's eye button)

No shared files changed. New: `tools/inputdiag/` (NUC recorder `eye-diag.sh` / `nuc-eye-diag.sh`,
`evrec.py`, `eye-summary.py`; VM test `eye-vm-test.sh` + `eye_check.py`) and
`docs/input-diagnostics.md`. Nothing for the pool deploy; the NUC needs only python3,
kdialog and hydra-shot (all present).

## w22-s (wave 22, group 22-S: systemd user units, small device files, no KDE donation message)

- `userland/hydra-logind/hydra-systemd-user.c` rewritten on top of the new unit-file
  library `userland/hydra-logind/sdunit.h`: the user's systemd units run at login
  (`default.target`, `graphical-session.target` from the desktop's autostart) and stop
  when the last session ends; `systemctl --user` over `$XDG_RUNTIME_DIR/systemd/private`
  and the session bus. KDE's scopes work as before (manager `Version` still "249"). See
  `docs/systemd-user-units.md`. Test-only environment variable
  `HYDRA_SYSTEMD_USER_USERS_DIR` (another users directory).
- `userland/hydra-logind/hydra-power`: `systemctl --user enable|disable|reenable|mask
  --now` as two steps (systemctl ignores `--now` without systemd), and `systemctl --user
  status UNIT` adds the unit's recent output.
- `userland/hydra-logind/hydra-journalctl` → `/usr/local/bin/journalctl` (devices.rs):
  `journalctl --user -u UNIT` reads the unit's log; everything else execs the real one.
- `userland/hydra-logind/hydra-logind.c`: at a user's last session end `cg_kill_tree` no
  longer signals groups named `*.service` (was: only `dbus.service` skipped). The user's
  units (`app.slice/NAME.service`) are stopped by their manager (ExecStop=, stop signal);
  15 s later `sweep_units` SIGKILLs what is left of them (and of the groups below them)
  unless the user logged in again; the sweep table grows (no user's sweep is dropped).
  Before, hydra-logind's SIGTERM raced the manager and units never saw their ExecStop=.
- `src/compat/linux/devices.rs`: writes `/etc/xdg/autostart/hydra-graphical-session.desktop`,
  `/etc/xdg/plasma-workspace/shutdown/hydra-graphical-session-end.sh`,
  `/usr/local/bin/journalctl`; `input_devices_text` / `input_device_record` for
  `/proc/bus/input/devices`.
- `src/ipc/protocol.rs`: `LX_PX_T_INPUTDEV = 11` (`LX_PX_TEXT`), served in
  `src/lx/procx.rs`; lx-proc (`procfs/path.rs`, `procfs/mod.rs`): `File::InputDevices`
  (identity code 62, the last free one before the directories), `bus` and `bus/input`
  directories (through `MORE_SYS`), `bus` in `/proc`'s listing.
- lx-proc: `creat` (85) under `/proc` is an open with `O_CREAT|O_WRONLY|O_TRUNC`
  (`path::open_flags`), no longer the making of a name (it answered EEXIST). Root cause of
  Chromium/Electron's "Failed to adjust OOM score of renderer: File exists (17)":
  `base::WriteFile` writes `/proc/<pid>/oom_score_adj` with `creat`.
- `src/compat/linux/hwinfo.rs`: PCI `config` files are 0444 (were 0400 since the wave15 GD
  review): a user's pcilib (Chromium's GPU information) could not open them. They hold
  the first 64 bytes copied at boot (review 1: what Linux gives non-root readers; one file
  cannot answer by reader, so root sees 64 too, without the capability list).
  `tests/host-w15-d` expects 0444 and 64 bytes.
- `src/compat/linux/process.rs`: `PR_SET_PTRACER` (Yama) answers 0; `PR_GET_SECUREBITS`
  (27, setpriv) answers SECBIT_KEEP_CAPS from the keep-caps flag; `PR_SET_VMA` /
  `PR_SET_VMA_ANON_NAME` (Electron, glibc) answers 0 without keeping the name; an unknown
  `prctl` option is named once in the kernel log ("lx: prctl option N ... first asked by
  EXE").
- inotify `IN_OPEN` (22-C owns the notify core; small change):
  `userland/drivers/vfs-server/src/notify/logic.rs` `IN_OPEN`, `in_wants_open`,
  `in_from_file`; `notify/mod.rs` `publish` sets `LX_NOTIFY_FAN` while an inotify watch
  wants `IN_OPEN`, and `dispatch` turns the kernel's `FAN_OPEN` file events into `IN_OPEN`
  for watches on the file and on its directory. Cost: while such a watch exists, opens take
  the kernel's path (as with a fanotify group); KDE, GLib, Qt, libuv and @parcel/watcher do
  not ask for `IN_OPEN` (`inotifywait` without `-e` does).
- `tools/kde-donate/install-no-donate.sh`: `[Module-donationmessage] autoload=false` block
  in `/etc/xdg/kded5rc` (marked, idempotent, `--remove`), for the deploy.
- `.gitattributes`: `userland/hydra-logind/hydra-journalctl` LF. `Makefile`:
  hydra-systemd-user depends on `sdunit.h`, built with `-Wno-format-truncation`.
- Tests: `tests/hydra-systemd-user/run.sh` (WSL root: `sdunit_test.c`, and
  `integration.sh` with systemctl 259 in `/opt/u2604`), `tests/hydra-systemd-user/vm-test.sh`
  (KDE on an overlay), `tests/host-w9-n` (`in_open_from_file_events`), `tests/host-w13-kw`
  (`proc_bus_input_devices`, `creat_is_an_open`), `tests/host-w7-40` (identity round trip),
  `tests/host-w15-d` (config mode).
- `tests/linux/cgdeleg.c` (shared suite test): its "unknown method" probe calls `Dump`
  (`ListUnitsFiltered` is now answered); `esp/bin/cgdeleg.elf` rebuilt (`gcc -O1 -w -pthread`
  in the Ubuntu root): copy it at merge.

## w23-r (23-R, IPv4 routing, neighbours, bound devices, per-card counters: docs/net-routing.md)

- net-server: new routing table `rtable.rs` (derived DHCP/kernel routes per card with
  NetworkManager metrics eth0 100 / usb0 101 / wlan0 600, user routes, longest prefix +
  metric, `linkdown` second tier) and route record `rtrec.rs`; `iface.rs` (`TABLE`,
  `resolve_next`, `send_ipv4_via`, `default_card` from the table), `stack.rs` (sends and
  sources through the table, socket hints, `is_local` checks every card), `main.rs`
  (`card_route`, `route_request`). Root cause of "No such device" for
  `ip route add ... dev wlan0`: `NET.route()` (virtual network) refused card indexes.
- Shared: `src/ipc/protocol.rs` (`MSG_NETS_ROUTES2` 0x9068, `NETS_ROUTE2_RECORD`,
  `MSG_NETS_ROUTE_GET` 0x9069, `MSG_NETS_SOCK_ROUTE` 0x906A; `MSG_LX_PROC_NET` codes 4
  dev, 5 route, 6 arp). `MSG_NETS_TCP_CONNECT`: `args[1]` bits 16..48 the bound address,
  `args[2]` bits 32..64 the device index (both 0 before: unchanged behaviour).
- Shared: `src/lx/mod.rs` `proc_net_text_in`: `/proc/net/{dev,route,arp}` go to lx-net.
- Shared: `src/net/client.rs` `IfEntry` + `iflist()` (`MSG_NETS_IFLIST` in the kernel's
  window); `src/compat/linux/rtnetlink.rs`: the kernel's `/proc/net/dev` fallback and the
  interface ioctls cover every interface (were lo + eth0 only: `if_nametoindex("wlan0")`
  failed), SIOCGIFCONF lists addressed ones only, addressless SIOCGIFADDR → EADDRNOTAVAIL,
  SIOCGIFTXQLEN (0x8942) answers 1000 (`ip addr` printed "ioctl(SIOCGIFTXQLEN) failed").
  `tests/host-t27/src/fake.rs`: fake `IfEntry`/`iflist`.
- lx-net: `rtroute.rs` (pure encodings), `rtnl.rs` (RTM_NEW/DEL/GETROUTE, `ip route get`,
  RTM_GETNEIGH dump, `/proc/net`), `netc.rs` (includes `rtrec.rs` by `#[path]`: linux-server
  builds it too), `netjournal.rs` (extended route records), `inet.rs`/`sockopt.rs`
  (SO_BINDTODEVICE / IP_UNICAST_IF reach net-server; unprivileged first bind as Linux ≥ 5.7;
  ENODEV for unknown names).
- Tests: `tests/host-w23-r` (23), VM `tests/linux/netroute_test.c` → `esp/bin/netroute.elf`
  with `scratch/w23r_net.sh` (e1000 + usb-net on 10.0.3.0/24, QMP `set_link`).
- Review 1 (23-R): `rtrec.rs` byte 27 bit 2 `R_RESOLVED`: net-server writes the route as
  kept/deleted back over an extended `MSG_NETS_ROUTE` record; lx-net's journal keeps it
  (via-only routes replay; deletes cancel the exact addition; a replace replaces the
  earlier addition of its key). rtable: `shadow` keys (a replaced derived route stays out
  while the replacement is there, back when it is deleted),
  user routes first among equal keys, `pending` replayed routes of absent cards (60 s
  grace, `card_came`/`drop_pending`), src must be the route's card's, cached sorted view,
  `lookup_from` leaves a linkdown card. net-server: `lease_changed` only when the lease's
  address/mask/gateway changed; `MSG_NETS_ROUTE_GET` no longer enters (creates) a
  namespace's stack. lx-net: RTA_* shorter than 4 bytes → EINVAL, rtm_type other than
  unspec/unicast/blackhole/unreachable/prohibit → EOPNOTSUPP (> RTN_MAX EINVAL); an
  unresolvable SO_BINDTODEVICE name → ENODEV. VM test phases `keep`/`kept` around
  `service restart net-server`.
- Review 2 (23-R): net-server writes a second record after the kept one (the user route a
  REPLACE replaced, `R_RESOLVED`, else zeros; the data area is 64 bytes now); lx-net's
  `Journal::push_replacing` drops exactly that route's addition and keeps the replace as a
  plain `NLM_F_CREATE` (prepend) addition (the review-1 "same key" guess is gone).
  rtable: REPLACE of a user route replaces the first of its key without a shadow; shadow
  only for a derived (or no) route and only on success; the same route twice is EEXIST;
  `pending` keeps the request's flags and `card_came(cards, c)` runs the add (a replace
  keeps its shadow); `drop_pending` counts, net-server logs drops; the 60 s grace also
  starts at the first pending route (`PENDING_SEEN`). rtroute: `attrs_strict` (EINVAL for
  a truncated/short attribute, as `nla_parse`) for requests, IPv4 attributes exactly 4
  bytes, `bound_dev` (a failed interface list is its error, asked again; a missing name
  ENODEV, remembered). netc: `iflist_checked`. `ip route get`: the cards' addresses read
  before NET's lock (net-server is single-threaded; no path takes NET under an interface
  lock). Known limits documented in docs/net-routing.md (deleted DHCP route after a restart
  before DHCP; same lease after a link flap).

## w23-d (23-D, readdir-plus: docs/path-cache-design.md section 8)

A directory listing (the kernel's `getdents64`) asks zfs-server for each entry's attributes
and inline link targets with the names (`FS_READDIR_PLUS` = 0x3127), and the kernel keeps
names and attributes in 22-C's path cache, so the `lstat`/`statx`/`access` calls after a
listing are hits. Switches: hydra-shell `linux pcache plus off|on|N` (N: entries of a
directory that get attributes; 0 = default, an eighth of the attribute table), boot word
`lx.pcplus=off`; `linux pcache off` still switches everything off.

Own area: `src/lx/pcache.rs`, `src/lx/pcache_core.rs`, zfs-server (`serve.rs`,
`zfs/zpl.rs` `getattrs_link`, `zfs/dmu.rs` `peek_dnodes`: a listing's dnodes a block at a
time, outside the dnode cache), `docs/path-cache-design.md`. Shared files changed (small,
marked `wave23 23-D` / `w23-d`):
- `src/fs/zfs/fsproto.rs`: `FS_READDIR_PLUS`, `PLUS_*`, `dirent64_len`, `PlusEntry`,
  `ATTR_WIRE`, `Writer::room`/`plus_entry`, `Reader::plus_entry` (also compiled by
  zfs-server, vfs-server and host crates; no existing encoding changed).
- `src/fs/zfs/mod.rs`: `ZfsServer::readdir_plus`. `src/fs/client.rs`: `ZfsClient::readdir_plus`,
  `ZfsClient::lookup_in`.
- `src/compat/linux/vfs.rs`: `getdents64` uses readdir-plus when the cache wants the
  listing, and asks zfs-server only for the entries the caller's buffer takes; the packing
  moved into `getdents64_out` (unchanged otherwise).
- `src/admin/linux.rs`, `src/admin/proto.rs` (`PROF_PCACHE` sub-ops 7/8/9),
  `userland/drivers/hydra-shell/src/linux.rs` (`linux pcache plus ...`).
- Tests: `tests/host-w22-c/src/tests_plus.rs` (new module), `tests/host-w8-z/src/replay_tests.rs`
  (readdir-plus tests appended), `tests/linux/plusstorm_test.c` (new VM test,
  `esp/bin/plusstorm.elf`: `gcc -O1 -w -pthread -o esp/bin/plusstorm.elf
  tests/linux/plusstorm_test.c && strip esp/bin/plusstorm.elf` in WSL; copy it at merge),
  `tools/lxbench/w23bench.sh` (the measurement scenarios; copied to `esp/bin/w23bench.elf`
  for VM runs only, not needed in the deploy).
- Host stand-ins for the new names: `tests/pcache_stub.rs` (`PLUS`, `set_plus_max`,
  `ListTok`, `listing_begin` = None, `listing_fill`), `tests/host-t26/src/lib.rs`
  (`lx::pcache` = the stub), `tests/host-t26/src/fake/zfs_client.rs` (`readdir_plus` =
  ENOSYS), `tests/host-t30/src/lib.rs` (real `fsproto.rs`/`types.rs` under `fs::zfs`, a
  `ZfsClient::lookup_in` stub, `fuse::is_fuse`/`ns0_snapshot`).
- `scratch/run_suite.py` (not in git): add `plusstorm` to `EXTRA_TESTS` and the line
  `linux chroot /ubuntu /usr/bin/bash -c 'cd /tmp;cat plusstorm.elf>plusstorm;chmod 755
  plusstorm;timeout 300 ./plusstorm /tmp/psd 8 1 >plusstorm.out 2>&1;echo "== plusstorm
  rc=$?";grep -a FAIL plusstorm.out|head -5;tail -1 plusstorm.out'`.
- zfs-server `zfs/zpl.rs` (bug found by plusstorm, pre-existing): `write` and a size
  `setattr` of a symbolic link give `EINVAL`, `readlink` of an inline target longer than the
  dnode's bonus gives `EIO` instead of panicking. Cause: an open by name (vfs-server's lookup)
  and the kernel's `FS_OPEN_REF` are two requests; a file unlinked in between is freed, its
  object number (LIFO free list) goes to the next create, here a symbolic link, and the new
  descriptor appends to it (target size 254 > 216-byte bonus -> zfs-server panic). The race
  itself (a descriptor on a reused object number; regular files too) stays open: it needs
  the dnode `generation` checked at `FS_OPEN_REF` (vfs-server open + kernel handle install);
  see docs/path-cache-design.md 8.10.
- Deploy/NUC: nothing outside the kernel image (zfs-server and the kernel go together in
  it; a kernel with an older zfs-server falls back to plain listings).
- The `FS_OPEN_REF` generation check (descriptor on a reused object number) is **open**,
  planned as a group of its own (docs/path-cache-design.md 8.10).

### Review 1 (w23-d)
- M1 zfs-server `serve.rs` `FS_READDIR_PLUS`: `max` capped by the reply window and the
  entries cut by their wire size (`fsproto::plus_entry_len`) before any attribute is read
  (a 1 MiB buffer listed ~43k entries and read their dnodes under the lock to send ~1k);
  `serve::PLUS_ATTRS_READ` counter; host test
  `readdir_plus_with_a_huge_budget_stops_at_the_window`.
- L1 `src/fs/zfs/mod.rs`, `src/compat/linux/vfs.rs`: a FUSE directory answers the kernel's
  own `fsproto::PLUS_NOT_HERE` (plain listing that time); only the server's -38 turns
  readdir-plus off.
- L2 shared file `src/fs/zfs/fsproto.rs`: `CGROUP_FILES`, `is_cgroup_file`, `is_pts_number`,
  `may_serve`, `served_under` are one source; `userland/drivers/vfs-server/src/calls/served.rs`
  re-exports them and its `plain_for_all` uses `served_under`; `src/lx/pcache_core.rs`
  re-exports them; `tests/host-w22-c/src/lib.rs` and `userland/drivers/vfs-server/src/main.rs`
  (which compiles `pcache_core.rs` too) get `fs::zfs::fsproto`; the host test checks
  served.rs keeps no list of its own.
- L3 `src/lx/pcache.rs`: the mount generation is read again after the FUSE mount-point
  snapshot; moved -> listing refused.
- L5 `src/fs/zfs/mod.rs`: the entry count is capped by the reply length.

## w23-n (23-N, Wi-Fi step W5: the network applet; docs/wifi-plan.md 13)

Own area: `userland/hydra-nm/` (the NetworkManager stand-in), `userland/drivers/wifi-rtw88`,
`src/compat/linux/wifictl.rs` (new), `tests/hydra-nm/`, `tests/host-w23-n/`,
`tools/network-applet/`, `docs/wifi-plan.md`. Shared files changed (marked `w23-n`):

- `src/ipc/protocol.rs`: `MSG_WIFI_INFO` (0xB206) and `MSG_WIFI_LIST` (0xB207) after the w21-w block.
- `src/compat/linux/mod.rs`: `pub mod wifictl;` (uefi only); `chardev.rs`: minor 251 of major 1
  opens `wifictl` (`/dev/hydra-wifi`, root with CAP_NET_ADMIN).
- `src/compat/linux/devices.rs`: installs `/usr/libexec/hydra-nm` (from `/bin/hydra-nm.elf`),
  `/usr/share/dbus-1/system.d/hydra-nm.conf`, `/etc/polkit-1/rules.d/60-hydra-nm.rules`, and
  `/usr/share/polkit-1/actions/org.freedesktop.NetworkManager.policy` only when
  `/usr/sbin/NetworkManager` is absent.
- `userland/hydra-logind/hydra-session`: starts hydra-nm (nice, background, log
  `/run/hydra-nm/log`) only when `/usr/lib/x86_64-linux-gnu/libnm.so.0` exists, i.e. after
  `tools/network-applet/install-plasma-nm.sh`; nothing changes on an image without it.
- `Makefile`: `NMSTANDIN := esp/bin/hydra-nm.elf` in `userland` and `build`.
- `.gitattributes`: LF for `userland/hydra-nm/**`, `tests/hydra-nm/**`, `tools/network-applet/**`.
- `tests/host-t28/src/lib.rs`: a `wifictl` stub; `tests/host-w22-f/src/tests.rs`: the
  "followed: not read again" assertion now expects the w23-n rule (a conf-sourced target's
  file is read again every `CONF_TICKS`).

### w23-n Review 1

Round-1 review (3 high, 6 medium, 7 low), all fixed; docs/wifi-plan.md 13.9. Shared files
changed in this round:

- `userland/hydra-logind/hydra-session`: hydra-nm now runs under a small restart loop (1 s
  doubling to 60 s, reset after 5 minutes of running); exit 0 (stopped) or 3 (the bus name is
  taken: another hydra-nm) end the loop. Restarts are noted in `/run/hydra-nm/log`.
- Own files only otherwise: `userland/hydra-nm/{hydra-nm.c,nmcore.h}` (signature checks,
  canonical uuids, safe keyfile words, polkit for ClearSecrets/Save/RequestScan/RefreshRateMs,
  owners and visibility, quota, agent rules, pending ops by id, uid cache, log 0600 + cap,
  `--test-polkit` for tests on a private bus only), `userland/drivers/wifi-rtw88/src/{plan.rs,
  main.rs}` (a changed wifi.conf counts after two equal reads; PMK cleared when the file's key
  goes; a bad `psk=` reported once per text), `tools/network-applet/install-plasma-nm.sh`,
  `tests/hydra-nm/{security.sh,agent.c,nmcore_test.c,integration.sh}`, `tests/host-w23-n`.

### w23-n Review 2

Round-2 review (2 medium, 8 low), all fixed; docs/wifi-plan.md 13.10. Shared files changed:

- `userland/hydra-logind/hydra-session`: the hydra-nm supervisor is now the function
  `start_hydra_nm` (top of the file), also run alone as `hydra-session --start-hydra-nm` (the
  install script uses it); exit 3 (name taken) is retried 5 times before the loop gives up;
  hydra-nm now exits 4 when the bus goes, so it is restarted (exit 0 = SIGTERM only).
- Own files otherwise: `userland/hydra-nm/hydra-nm.c` (NameOwnerChanged only from the bus;
  test switches only with `-DHYDRA_NM_TEST`; reserved/in-use uuids one answer; MAX_CONN 128,
  users' total 96; at most 16 polkit waits per sender), `userland/drivers/wifi-rtw88/src/
  plan.rs` (first wifi.conf read confirmed; `connect` clears a pending text),
  `tools/network-applet/install-plasma-nm.sh`, `tests/hydra-nm/{run.sh,integration.sh,
  security.sh,agent.c,flood.c}`, `tests/host-w23-n`.

## w23-u (wave 23, group 23-U: USB stick speed, BitLocker entry)

- `src/fs/blockdev.rs` (own: removable-disk write path): `write_buffered` gathers a Linux
  program's writes to a USB disk (no pool) in runs (`src/fs/wbuf.rs`, pure logic, host crate
  `tests/host-w23-u`); `read_at` sees them and reads ahead; `write_at`, `flush`,
  `flush_nowait` (and so `flush_all`/`sync`) write them first; `blk-writeback` task writes
  runs older than 1 s; `write_report` logs a written device's close; requests to the USB
  driver at most 240 KiB (`io_max`). Disks of other drivers: unchanged paths.
- `src/compat/linux/blockdev.rs`: `BlockFile::direct` (`O_DIRECT|O_SYNC|O_DSYNC`) else
  `write_buffered`; the close logs `write_report`; `BLKDISCARD`/`BLKSECDISCARD` on a removable
  disk `EOPNOTSUPP` (-95).
- `src/compat/linux/dm/mod.rs`: a mapping's writes to a disk use `write_buffered` (its
  flush/close/fsync already call `blockdev::flush`).
- `tests/host-t28` (shared): fake `blockdev::write_buffered`/`write_report`; test
  `removable_disks_refuse_discard`.
- fusefat **hydra4** (`tools/usbdrives/fusefat/apply.py`, `build-fusefat.sh`): no `O_SYNC`,
  fsync handler, unmount syncs. Deploy (pool AND NUC): `install-usb-drives.sh --deb
  fusefat_0.3+dfsg-1build2hydra4_amd64.deb d5bdcc59fc8a26cee3c220e64fd664632c7de2c4337a3c0cddc03b9538769d9e`
  (deb built in a throwaway overlay of /opt/u2604: `scratch/build_fff.sh`; copy in
  E:\os-140\scratch\w23pay).
- Tests: `tools/usbdrives/usb-speed-test.sh [slow|fast]` (VM), `tools/usbdrives/speed-check.sh`
  (guest / NUC, erases the stick). docs/usb-drives.md section 8.
- Power-off (udisks2 `PowerOff`, Dolphin's eject; docs/usb-drives.md 8.1):
  `src/ipc/protocol.rs` `MSG_BLOCK_EJECT` 0x2009 (shared, new label); usb-driver
  (`storage.rs` arm, `main.rs` `eject_pending`/`ejected_ports`/`power_off_pending`/
  `port_ejected`); `src/fs/blockdev.rs` `eject`;
  `src/compat/linux/blockdev.rs` CDROMEJECT + SG_IO START STOP UNIT (LoEj) / SYNCHRONIZE
  CACHE / PREVENT ALLOW (`diag::eject`; Solid calls udisks2 Eject, not PowerOff);
  `src/compat/linux/hwinfo.rs` USB device
  `remove` file (0200) + `usb_disk_at`; `src/compat/linux/devices.rs` `remove_file`;
  `src/compat/linux/vfs.rs` open hook next to the `uevent` one (shared);
  `userland/drivers/vfs-server/src/calls/rules.rs` `uevent_write` also takes `remove`
  (shared; test in `tests/host-w10-v1` change.rs).
- Host fakes (shared): `tests/host-t28` fake `blockdev::eject` + 2 eject tests; `tests/host-t33` task shim
  `sleep_until_ns`/`exit` (blockdev's writeback code).
- `tools/automount/kde-plug-test.sh` logs in on the console again after the SDDM login (its
  PLUGCHK lines were lost) and checks "after eject: USB disks 0" (`plug-check.sh`).
- NUC: `tools/usbdrives/nuc-w23u.sh HOST install|speed /dev/sdX SERIAL|BYTES|info`.
- `tools/usbdrives/install-usb-drives.sh` installs `eject` too (udisks2's Eject runs it; it was
  missing, so Dolphin's eject left the stick powered). VM test `tools/usbdrives/usb-eject-test.sh`.
- Review 1 (23-U):
  - H1: `wbuf::Need::TooBig`. A write bigger than a run drains the runs, then goes through `write_direct`; it used to drain forever. Host test `big_unaligned_writes_go_straight`.
  - M1: `src/arch/power.rs` (shared): `flush_disks` (task `disk-flush`, 15 s at most) runs before the pool commit at power-off and restart. hydra-logind reaches it through reboot(2).
  - M2: CDROMEJECT and the SG_IO 0x1B eject / 0x35 cache flush need a writable fd or CAP_SYS_RAWIO (`diag::ioctl` takes `write`).
  - M3: usb-driver `port_ejected` is also cleared on CSC. A hub port is documented as forgotten only.
  - M4: `blockdev::target` and `wb_eligible` refuse an ejected USB disk (ENODEV).
  - L1: an earlier write error is kept when a drain stops on EAGAIN.
  - L3: WbDisk entries are freed at eject and when a disk is gone (empty runs).
  - L5: eject timeouts are 10 s + 5 s.
  - L6: `io_count` only runs for USB disks (no IOSTAT lock on the pool path; the WB lock was already skipped there).
  - L8: `speed-check.sh DEV|- SERIAL|SIZE [MIB]` never picks a disk itself and refuses a non-USB, mounted, swap, ESP, Hydra/ZFS-labelled or pool-labelled disk. `nuc-w23u.sh speed` needs the serial or size.
  - Memory: `WB_ALL` = 12 MiB across all USB disks.
- Review 2 (23-U):
  - M1: `usb_rescan` marks every disk in `EJECTED` as gone before the diff, so a stick plugged in again before the post-eject rescan never pairs with the powered-off entry. usb-driver `disk_dev` hides a disk whose slot is in `eject_pending` (not listed, not served). Host test (t33) `a_stick_plugged_in_again_before_the_rescan_is_a_new_disk`.
  - M2: `blockdev::eject` drains with the run held, pushes the id into `EJECTING` before `MSG_BLOCK_EJECT` (rolled back on failure), and the driver call goes through `with_target_as(.., eject=true)`. `target` and `wb_eligible`/`wb_hold` refuse an ejecting disk (ENODEV, nothing gathered). Non-empty runs dropped at eject or on a disk change are logged. Host test (t33) `writes_while_a_stick_is_powered_off_fail_instead_of_being_lost`.
  - L: `src/arch/power.rs` (shared) `FLUSH_STATE` idle/running/given-up: a timed-out flush is not waited for again; one that finished starts anew (t32 test extended). `src/arch/trial.rs` (shared): the feeder's own restart calls `tco::reload_long()` before `power::reboot()`.
  - L: SG_IO 0x35 on a powered-off disk answers 0 (`blockdev::powered_off`, t28 fake added).
  - L: past `WB_ALL` the oldest disk's runs are drained (`wb_try_hold`, no waiting); otherwise the writer's own. Host test (t33) `past_the_shared_limit_the_oldest_sticks_writes_go_out`.
  - L: `speed-check.sh [--force]` refuses a disk where `blkid -p` finds a file system/signature or a `-FVE-FS-` BitLocker signature (its own SPEEDFAT/SPEEDEXF excepted); `nuc-w23u.sh HOST speed DEV EXP [--force]`. Documented in docs/usb-drives.md §8.

## w24-w (wave 24, group 24-W: WPA3-SAE, PMF, hydra-nm access points; docs/wifi-plan.md 13.11 and 14)

- Owned: `userland/drivers/wifi-rtw88` (new `kdf.rs`, `sae.rs`, `pmf.rs`; `eapol.rs`, `link.rs`, `sta.rs`, `crypto.rs`, `ieee80211.rs`, `ctl.rs`, `main.rs`, `sha256.rs`), `userland/hydra-nm`, `tests/hydra-nm` (new `wpa3.sh`), `docs/wifi-plan.md`.
- New dependency: RustCrypto `p256` 0.13 (MIT/Apache-2.0, `default-features = false`, features `arithmetic`, `hash2curve`, `expose-field`; it was already in the offline cargo cache). `userland/drivers/Cargo.lock` updated.
- Shared files:
  - `src/task/supervisor.rs` `wifi_args`: the boot words `rtwnosae` and `rtwnopmf` are passed to the driver as `no-sae` and `no-pmf`.
  - `userland/drivers/hydra-shell/src/net.rs`: `wifi connect` also prints the `pmf:` and `sae:` lines of the status.
  - Older host crates `tests/host-w21-w`, `host-w22-f`, `host-w23-n`: their `lib.rs` also builds `kdf`/`sae`/`pmf` (the link uses them), their `Cargo.toml` gets `p256`; host-w23-n `tests.rs` gets `..ctl::Info::default()`.
- The driver's policy is a global (`eapol::set_policy`). Its default is the old WPA2 behaviour, and `main.rs` sets the full policy at start unless a knob turns part of it off. Host tests that join WPA3 set `Policy::FULL` themselves.
- New host crate `tests/host-w24-w`, 32 tests: vectors, plus a scripted WPA3 access point in `link_tests.rs`.
- Found by those tests: an SAE failure reached the link after the station had forgotten its BSS, so a transition network never fell back to PSK. `Link::sae_join` now keeps the BSSID and the transition flag.
- Deploy: the kernel, because the driver is built into it. Also `hydra-nm.elf`. No packages.
- Review 1 (24-W):
  - SAE→PSK fallback: only after no answer or status 13/77, never on MFPR or `Link::sae_strict` SSIDs (`note_bss` from every beacon in main.rs), 5 minutes (`SAE_FALLBACK_MS`). The residual risk is in wifi-plan 14.1.
  - `sae::FailKind`: only a bad confirm is wrong-password evidence. Invalid commits are ignored; up to 4 commits are answered (`MAX_PEERS`).
  - Message 3 RSNXE and group management cipher checked (`eapol::parse_rsnxe`, `Supplicant::ap_rsnxe`).
  - `mgmt_rx_pn` is reset on a pairwise rekey.
  - `link::secret_key`: the SAE password is kept for 1..=128 bytes, `Psk::psk_ok`.
  - Fresh SA Query IDs (`sa_ids`).
  - `crypto::ccmp_check_decrypted` for chip-decrypted management frames.
  - Host tests: host-w24-w 41.
- Review 2 (24-W):
  - SAE never wipes the password: a failure backs off; after 2 bad-confirm joins `pw_doubt=1` and hydra-nm asks a registered agent (REQUEST_NEW).
  - A bad confirm is a hint only with exactly 1 valid commit and none evicted. When full, the oldest commit is evicted. Confirms for a repeated commit are sent again at most once per 100 ms.
  - `StrictSet`: 1024 hashes, LRU on hearing, pinned entries (PMF required, Transition Disable) never evicted.
  - Transition Disable KDE (`eapol::parse_td_kde`, `Out::TransitionDisable`, `td=1`). hydra-nm turns the saved wpa-psk profile into sae (`nm_td_key_mgmt`). The fake driver has a `trans-td` mode.
  - The RSNXE mismatch logs both values (`Out::Note`).
  - `pmf::SA_IDS_MAX` comes from the retry timing (const assert).
  - hydra-nm changes: `nmcore.h` (winfo td/pw_doubt, act_view pw_doubt, fake td) and `hydra-nm.c` (asked_doubt, the profile rewrite).
## w24-t (wave 24, group 24-T: Bluetooth step 1; docs/bluetooth-plan.md)
- New: `userland/drivers/bt-hci` (the Bluetooth service on ENDPOINT_BT 0x3B: USB HCI transport,
  Realtek epatch download, host stack + mgmt, L2CAP, fake controller), `userland/drivers/lx-net/src/bt.rs`
  (AF_BLUETOOTH sockets), `src/compat/linux/rfkill.rs` (/dev/rfkill 10:242), `tools/bluetooth/install-bluetooth.sh`,
  `tests/host-w24-t` (32 tests; the real firmware test uses `$HYDRA_BT_FW` or ignored `scratch/w24t/fw/`).
- Shared files:
  - `src/ipc/protocol.rs`: block "w24-t" (ENDPOINT_BT 0x3B, USBDEV_SIGNAL_BT 2, BT_SIGNAL_*, NOTIFY_LX_BT 128,
    MSG_BT_* 0xB301..0xB308 + 0xB3FF, BT_OP_*, BT_FIRMWARE_DIR, LX_OBJ_KIND_BT 77); the `USBDEV_F_CLAIMED` doc
    now says "every data function claimed" (composite devices).
  - `src/ipc/service.rs`: SERVICES 25 -> 26 (ENDPOINT_BT).
  - `src/ipc/firmware.rs`: ENDPOINT_BT may read names under `rtl_bt/` only; wifi.conf stays Wi-Fi only.
  - `src/task/supervisor.rs`: "bt_driver" descriptor (always started at boot; boot words nobt/btfake/btanyfw,
    fw_cfg opt/hydra/btfake), USBDEV_SIGNAL_BT in on_usbdev_signal, on_bt_signal hook (lx-net notify, rfkill).
  - `src/lx/mod.rs`: MOVED_FAMILIES (31, LXS_NET). `src/lx/magic.rs`: LX_OBJ_KIND_BT in both socket-kind matches.
  - `src/compat/linux/{mod,chardev,devices}.rs`: `rfkill` module, 10:242 open, `bt_tree`/`refresh_bt_tree`
    (/sys/class/bluetooth/hci0, /sys/class/rfkill/rfkill0, made/removed with the controller).
  - usb-driver (owned by 24-T this wave): `udesc.rs` functions/all_claimed/has_bt/control_allowed_shared,
    `main.rs` Device.funcs, `usbdev.rs` (BT doorbell, CLAIMED flag, shared-device control rule).
  - lx-net `socket.rs`/`netsvc.rs`/`main.rs`: dispatch of family 31 and LX_OBJ_KIND_BT to `bt.rs`.
  - `userland/hydra-logind/hydra-session`: `start_bluetoothd` + `--start-bluetoothd` (after start_hydra_nm).
  - `userland/drivers/Cargo.toml`: member bt-hci (dependency ruzstd 0.7.3, no default features).
- Deploy: new kernel; then `tools/bluetooth/install-bluetooth.sh` as root in the Ubuntu root (needs the network).
- Host crates (shared): `tests/host-t28` rfkill stub (10:242, state), `tests/host-t31` stubs (rfkill::changed,
  service::SIGNAL_GONE/notify, svc::online), bt-hci stand-in ELF in build.rs, supervisor test lists bt_driver;
  `tests/host-t30` lx route tests use AF_ALG (38) as the unrouted family (31 now goes to lx-net).
- Review 1 (shared files): `src/compat/linux/devices.rs` `rfkill_node` (/dev/rfkill 0664 root + uaccess udev
  record c10:242 + /sys/dev/char/10:242, made at populate; `bt_tree` no longer touches the node),
  `src/compat/linux/rfkill.rs` (EBADF for writes on read-only files), `hydra-session` `start_bluetoothd`
  (/run/bluetooth 0700 root, pid lock), `tests/host-t28` test `rfkill_node_is_roots_and_tagged_for_the_seat`.
  Deploy: rerun `install-bluetooth.sh` for the adapter `Name=`.
- Review 2 (shared files): `src/compat/linux/devices.rs` `BOOTED` (only the boot's first populate gives seat
  nodes back to root; `node_kind`), `tests/host-t28/tests/devices_boot.rs` (own binary), `hydra-session`
  supervisor lock (atomic takeover, /proc cmdline pid check); `tools/bluetooth/test-bluetooth-scripts.sh` (root,
  WSL ok) tests the lock and Name=.
## w24-b (wave 24, group 24-B: boot-file import, kwin_wayland SIGSEGV hunt)

- Boot-file import (docs/boot-files.md): `src/fs/bootlist.rs` (new, pure logic: the listing
  loop with retries, lenient `EFI_FILE_INFO` reading, FILES.TXT, merging, 8.3 aliases,
  CRC-32, the report lines), `src/fs/bootfs.rs` `FwDir` (raw `EFI_FILE_PROTOCOL.Read`, spare
  buffer below 4 GiB, test switch), `src/fs/client.rs` `read_boot_files` (listing + FILES.TXT,
  per-file checks) and `READ_REPORT` (printed by `import_boot_files`). Host tests
  `tests/host-t33/tests/bootlist.rs`; VM test `tools/bootfiles/bootfiles-test.sh`.
- Shared: `src/arch/bootopts.rs` `number(key)` (new; boot word `bootfiles-failat=K`);
  `tests/host-t33/src/lib.rs` stub `bootopts::number`; `Makefile` build: one line runs
  `tools/bootfiles/files_txt.py esp/bin` (writes `esp/bin/FILES.TXT`, git-ignored like the
  rest of esp/bin) before the image copy.
- NUC: `tools/remote/nuc-bootfiles-check.sh` (runs on the machine as root; BOOTFILES-OK/BAD).
- `src/compat/linux/proc.rs` (shared-ish): `fault_code_refs` after a fatal fault's register and
  stack lines: `[linux]   code ref REG|sp+OFF ADDR = FILE+OFFSET` for registers and stack
  words (first 2 KiB) that point into executable file mappings.
- `src/memory/frame_allocator.rs` (shared-ish): `POISON_FREE` (boot word `poisonfree`, off by
  default): freed frames are filled with `POISON` past the free-list link and checked when the
  free list hands them out again (`[memdebug] frame ... written after it was freed`, counters
  `POISON_HITS`/`POISON_CHECKS`); `src/main.rs` (shared) sets it after the takeover (`tests/host-t34` stub `set_poison_free`). Host test
  t32 `poisoned_free_frames_catch_writes_after_free`.
- Review 1 (24-B): `bootlist::merge` keeps the listing's spelling for a wanted listed name and
  drops a listed 8.3 alias of a FILES.TXT name; `next_size` capped (`MAX_TRIES` = 4);
  FILES.TXT/FILES.TXT.new never listed as boot files; `files_txt.py` writes LF;
  `docker/Dockerfile` (shared) installs python3; `proc.rs` stack reads only after
  `is_user_range`; new `tools/remote/nuc-stage-bin.sh HOST [IMG|DIR]` stages \bin and writes
  FILES.TXT from the partition's exact \bin afterwards.
- Review 2 (24-B): `bootlist::merge_noted` drops a listed 8.3 alias only at the FILES.TXT
  file's size (logged); `BootFile::keep_pool` (shorter than FILES.TXT: an existing pool copy is
  kept; t33 test `a_cut_off_boot_file_keeps_the_pool_copy`, the t33 BootFile literals got the
  field); `tools/remote/nuc-stage-bin.sh` + new `stage-bin-remote.sh` (detached, lock, mount and
  space checks, per-run checked backup, atomic FILES.TXT with read-back, repair on failure).
## w24-o

Wave 24 group 24-O: open/unlink object-number reuse (docs/path-cache-design.md section 9).

- Shared hot files:
  - `src/ipc/protocol.rs`: appended `LxFhDesc::gen` and `LxVfsExecOut::gen` (both structs
    grow by 8 bytes at the end); `fh_gen_pack`/`fh_gen_unpack` (generation bits in the free
    bits of the `LX_REDIR_FH` answer); `LX_CALL_NOCACHE = 1 << 10` (an `LxCall::flags` bit);
    `LX_EXEC_PLAN_GENS = 16`. No new message numbers.
  - `src/fs/zfs/fsproto.rs`: `ESTALE`, `GEN_MASK`, `gen_word`, `gen_ok`; `FS_LOOKUP` reply data
    = generation; `FS_OPEN_REF (ino, generation)` answers the generation (16-byte form only).
  - `src/fs/client.rs` (24-B's file; only `ZfsClient::open_ref_gen` next to `open_ref`).
  - `src/compat/linux/vfs.rs` (`open_path` retry, O_TRUNC after the reference),
    `src/compat/linux/execve.rs` (`GenHold`, retry on ESTALE), `src/compat/linux/prof.rs` and
    `src/admin/linux.rs` (one more summary line).
  - `src/fs/fd.rs` (`OpenFile::new_checked`), `src/fs/zfs/mod.rs` (OPEN_REFS and linger
    keep the generation, `open_ref_gen`, `STALE_OPENS`), `src/lx/fileh.rs` (FH_GEN slot,
    stash word 6, `sweep`, `forward_again`, `stale_summary`), `src/lx/xplan.rs`,
    `src/lx/pcache_core.rs` + `pcache.rs` (24-bit generation in name and attr entries; fill
    records +4 bytes each).
  - vfs-server: `be.rs`, `cache.rs`, `zfs.rs`, `walk.rs` (`Backend::fresh`, `RESTEP_MAX`),
    `calls/{ctxt,make,mod,open}.rs`, `pcfill.rs`, `xfile.rs`. linux-server: `exec.rs`.
    zfs-server: `serve.rs`, `durable.rs`, `zfs/zpl.rs`.
- Host fakes and stubs (shared): `tests/linger_stub.rs` (`STALE_OPENS`), `stale_summary`
  stubs in `tests/host`, `host-t29`, `host-t33`, `host-t34`; `OpenFile::new_checked` in
  `host-t26` and `host-t30` (`STALE_GEN`, `Rec::open_gens`); `host-t30` `percpu::CPU` (settable);
  `host-t33` fakefs `FS_OPEN_REF` checks the generation; `host-w7-71` fake `restep` (`fresh`).
- The new VM test: `tests/linux/reusestorm_test.c` -> `esp/bin/reusestorm.elf` (built in WSL:
  `gcc -O1 -w -pthread -o esp/bin/reusestorm.elf tests/linux/reusestorm_test.c && strip
  esp/bin/reusestorm.elf`). For `scratch/run_suite.py`: `"reusestorm"` in the extra list and
  the line after plusstorm's (`./reusestorm /tmp/rsd 5`).
- Wire compatibility: an older vfs-server answers generation 0 (no check); old 8-byte
  `FS_OPEN_REF` log records replay to answer 0. Kernel, zfs-server, vfs-server and
  linux-server ship together in the image anyway.
- NUC: `tools/remote/nuc-w24o.sh HOST [SECS] [MODE]` copies esp/bin/reusestorm.elf and runs it in
  ~/w24o (no person needed).
- Review 1 (docs/path-cache-design.md 9.5), more shared files:
  - `src/ipc/protocol.rs`: `LX_KCALL_FIFO` now takes `(ino, flags, generation)`; the
    vfs-server FIFO redirect to lx-ipc carries the generation in its tail. No new numbers.
  - `userland/drivers/lx-ipc/src/pipe.rs`: FIFOs are kept by `(ino, generation)`
    (`Pipe::gen`; the persisted record gets the generation after the peer word, and older
    records read 0).
  - `src/lx/fileh.rs` `chdir_in` (generation check), `src/compat/linux/vfs.rs` (`STALE_OPEN`
    sentinel), vfs-server `calls/cwd.rs`, `cache.rs` (`forget_if_stale`), `be.rs`, `walk.rs`
    (`ENOENT` after `RESTEP_MAX`; `Backend::gone`: a getattr `ENOENT` right after the lookup looks again), `calls/ctxt.rs`.
  - Host fakes: `host-t30` `ZfsClient::open_ref_gen`/`release` + `Rec::released`;
    `host-t26` `fake::fd::REFUSE_CHECKED`.
  - reusestorm has a `fifo` mode (in `all`; `nuc-w24o.sh` accepts it).

## w25-s

Group 25-S (wave 25): systemd system units (docs/systemd-system-units.md). Shared files:
- `src/ipc/protocol.rs`: `LX_PSNAP_W_HOSTNAME` (6) and `LX_PSNAP_W_DOMAINNAME` (7), the next
  two snapshot write kinds (after `LX_PSNAP_W_MAXUSERNS` 5).
- `src/lx/procsnap.rs` (`mech_write`: the two kinds), `src/compat/linux/extra.rs`
  (`uts_write`: `CAP_SYS_ADMIN`, the writer's UTS namespace), new `src/lx/uts_rules.rs`
  (`uts_value`, pure; `pub mod uts_rules` in `src/lx/mod.rs`).
- lx-proc `procfs/path.rs`: `File::Uts(bool)` for `/proc/sys/kernel/{hostname,domainname}`,
  identity code 63 (`UTS_CODE`, `[63, domain, 0, 0]`), `MORE_SYS` grows to 5; `procfs/mod.rs`
  (`write_kind`, `make`, `size_of`). `tests/host-w7-40` "codes that name nothing" now uses
  `[63, 2, 0, 0]`. New host crate `tests/host-w25-s`.
- `Makefile`: `$(SYSUSER)` also depends on `userland/hydra-logind/sdsystem.h`.
- `userland/hydra-logind/hydra-session` (`start_systemd_system`, `--start-systemd-system`),
  `hydra-power` (real systemd only without the marker `/run/hydra-systemd/manager`; system
  `status` shows `/var/log/hydra-systemd/UNIT.log`), `hydra-journalctl` (`-u` for system
  units). `tests/hydra-power/run.sh` has 4 more cases.
- The user manager (`hydra-systemd-user.c`, `sdunit.h`) is shared with the system mode:
  `tests/hydra-systemd-user/run.sh` must still pass (it does: 94 + 101).
- The new VM test: `tests/linux/w25s_uts_test.c` -> `esp/bin/w25suts.elf` (in WSL: `gcc -O1 -w
  -o esp/bin/w25suts.elf tests/linux/w25s_uts_test.c && strip esp/bin/w25suts.elf`; copy it
  at merge). For `scratch/run_suite.py`: `"w25suts"` in `EXTRA_TESTS` and the line before dm's
  (`echo hydra|sudo -S ./w25suts`).
- 24-T: bluetoothd now gets the host name from `/proc/sys/kernel/hostname` (install-bluetooth's
  `Name =` line in main.conf is no longer needed, harmless).
- Review 1: `uts_write(domain, data, off)` takes the file offset (`procsnap.rs` passes and
  moves `Text::pos` for the two kinds); `uts_rules.rs` grows `uts_apply`, `uts_may_write`,
  `UTS_LEN`. lx-proc `procfs/mod.rs`: others' opens for writing of the two files are
  `EACCES`. hydra-session's supervisor holds `/run/hydra-systemd/supervisor.lock` (flock).
  `tests/host-t29` `uts_names_through_proc_sys_kernel` covers offsets and UTF-8.

## w25-w

Wave 25, group 25-W: PMKSA caching and Wi-Fi step W6 (power save, roaming, country rules, Bluetooth coexistence, driver restart recovery); docs/wifi-plan.md section 15, docs/wifi-chips.md (survey).
- Shared files changed (each marked `w25-w`):
  - `src/ipc/protocol.rs`: `MSG_WIFI_COUNTRY = 0xB208` (after `MSG_WIFI_LIST`).
  - `src/compat/linux/wifictl.rs`: request `K` (3 bytes, 2 alphanumerics) → `MSG_WIFI_COUNTRY`.
  - `src/task/supervisor.rs`: `wifi_args` boot words `rtwlps`, `rtwnoroam`, `rtwnopmksa`, `rtwcoexwonly`.
  - `tests/host-w21-w`, `host-w22-f`, `host-w23-n`, `host-w24-w` `src/lib.rs`: `#[path]` modules `pmksa`, `regd`, `roam`, `lps` (the driver's link uses them); `host-w20-w` only `regd`. `host-w23-n` `tests.rs` `info_lines`: the INFO text has `country=00` and `coex=wifi-only` now.
  - wifi-rtw88 `Chip::mailbox` moved from `join.rs` to `chip.rs` (coex.rs calls it, and host-w20-w builds coex.rs without join.rs).
- New: `tests/host-w25-w` (29 tests), `tests/hydra-nm/restart.sh` (run by integration.sh), `tools/wifi/hydra-wifi-req.sh` (one `/dev/hydra-wifi` request from a root shell, for SSH on the NUC).
- Driver-only (owned): `userland/drivers/wifi-rtw88` (`pmksa.rs`, `regd.rs`, `roam.rs`, `lps.rs` new; coex, link, sta, eapol, join, txdesc, txpower, scan, ctl, main changed; THIRD-PARTY.md rows for `ps.c`/`ps.h`, `regd.c`/`regd.h` and the new coex/fw parts). hydra-nm: `nmcore.h` (INFO words, crda parsing, fake restart/country), `hydra-nm.c` (rejoin after a driver restart, country from `/etc/default/crda`, `--crda FILE`, SIGUSR2 in fake mode).
- Deploy: the kernel (driver embedded) and `hydra-nm.elf`. No packages. LPS is off by default (boot word `rtwlps`).
- Review 1 (25-W):
  - A failed cached-PMKSA join ends a roam: `roaming` and `reassoc_from` are cleared in `pmksa_miss`, and `connect()` clears `roaming` unless `roam_to` set `reassoc_from`.
  - PMKSA strikes: the first failure keeps the entry for one retry. The cache uses fixed slots that are wiped in place.
  - `Chip::tx_drained` runs before a background-scan channel (at most 100 ms; otherwise no scan).
  - After a roam, the gateway is checked with ARP: no answer means a new generation and a fresh DHCP lease (`Link::lease` from snooped DHCP ACKs, `link::dhcp_ack`).
  - hydra-nm retries the country request with back-off (5 s doubling up to 5 min) and records it only on success or EBUSY.
  - regd.rs and THIRD-PARTY.md now agree on where the channel rules come from (wireless-regdb reading).
  - Shared test file: `tests/host-w20-w/src/model.rs` has `tx_stuck`, and FIFOPAGE free counts read as drained.
- Review 2 (25-W):
  - `Bus::wait_out` is a new Bus method: UsbBus counts accepted bulk OUT transfers and the OUT completions of every `MSG_USBDEV_POLL`; the counts reset per adapter. The host model has `out_pending`/`out_waits`.
  - `tx_drained` waits for the completions, then needs 2 empty polls after a 20 ms step.
  - The gateway check is an RFC 5227 probe that must be answered from the router's MAC. `Lease` has `gw_mac`; ACKs need a snooped request xid; `dhcp_ack` validation is stricter.
  - A roam without a lease takes a new generation. A pmksa_miss without a passphrase drops the BSSID's entries (`Cache::remove_bssid`).

## w25-t (wave 25, group 25-T: Bluetooth step 2; docs/bluetooth-plan.md 5b)
- New in bt-hci (owned): `sdp.rs`, `peer.rs` (fake headset A2DP sink/AVRCP TG, fake phone A2DP source), `rfcomm.rs` +
  `rfhost.rs` (RFCOMM sockets), `rfpeer.rs` + `obex.rs` (fake phone OPP), `smp.rs` + `smpcrypto.rs` (SMP; `p256`
  crate, arithmetic feature), `lehost.rs` (LE central, ATT sockets, SMP, LTK/IRK), `lepeer.rs` (fake LE keyboard).
  Vendor hooks on the fake controller: 0xFCF0 phone pushes a file, 0xFCF1 headset volume, 0xFCF2 keyboard types.
  lx-net `bt.rs` (owned): RFCOMM, TIOCOUTQ/MSG_ERRQUEUE/SO_TIMESTAMPING, BT_SECURITY getsockopt with key size.
- New kernel files: `src/compat/linux/uhid.rs` (/dev/uhid 10:239 for bluetoothd's HID over GATT) and
  `uhid_xlate.rs` (pure; uses usb-driver's `hid.rs` by `#[path]`, so a change there must still build in the kernel
  and in tests/host-w25-t).
- Shared files:
  - `src/ipc/protocol.rs`: block "w25-t" (BT_K_RFCOMM 3).
  - `src/compat/linux/mod.rs` (`uhid`, `uhid_xlate` after rfkill), `chardev.rs` (10:239 open, `// w25-t`),
    `devices.rs` (`uhid_node`: /dev/uhid 0600 root, /sys/devices/virtual/misc/uhid, /sys/class/misc/uhid,
    /sys/dev/char/10:239).
  - `tests/host-t28/src/lib.rs`: stub `uhid` module (MINOR, RDEV, open -> error) for chardev.rs.
  - `tests/host-w24-t`: lib.rs includes smp/smpcrypto/lepeer, Cargo `p256`; `pairing_fails_for_absent_device` now
    expects CONNECT_FAILED for the LE sensor (LE pairing exists now).
  - `userland/hydra-logind/hydra-session` (shared with 25-S): `start_bluetoothd` only: the lock records the boot
    (`boot` = boot_id) and a lock of another boot is stale (/run outlives reboots on Hydra; bluetoothd did not start
    after a restart); takeovers judged under `/run/bluetooth/hydra-supervisor.take` (the move-and-put-back could give
    two supervisors; a stale .take is cleared and that start goes on). Review 2: the stale .take is claimed by `mv`
    to `.take.<pid>` first (one winner); a lock without `boot` (old script) is stale when its pid file predates
    this boot (mtime < now - uptime - 5).
  - `userland/drivers/usb-driver/src/hid.rs` (review 1, m6): `lo.saturating_add(i)`, `MAX_FIELDS` 1024, Push depth
    32 (descriptors from /dev/uhid are untrusted).
- Deploy: new kernel + drivers; rerun `tools/bluetooth/install-bluetooth.sh` (adds bluez-obexd,
  libspa-0.2-bluetooth, WirePlumber drop-in `/etc/wireplumber/wireplumber.conf.d/90-hydra-bluetooth.conf`,
  and the session-bus override `/usr/local/share/dbus-1/services/org.bluez.obex.service` starting obexd through
  the wrapper `/usr/lib/hydra-bluetooth/obexd`: without irmc/pbap while evolution-source-registry is missing).
- New host tests: `tests/host-w25-t` (cargo test, in host_tests_all); `tools/bluetooth/test-bluetooth-scripts.sh`
  (root, WSL ok) gained the lock cases.
## w25-l

Live session copied into RAM (wave 15 group 15-R's feature; audit, background copy, notice, VM test).
Design and measurements: `docs/live-toram.md`.

- Shared files changed:
  - `src/compat/linux/devices.rs`: `refresh_toram()` (uefi only, `// w25-l` markers) rewrites
    `/run/hydra/toram`; it is called by `fs::toram::follow` while a background copy runs.
  - `src/fs/zfs/fsproto.rs`: `TORAM_MODE_PARTIAL`, `TS_BACKGROUND`, `TS_DONE_MS` (`wave25 GL`).
- Full mode now copies in the background after zfs-server registers; boot word `toram_wait`
  copies before the desktop, as 15-R did. Install mode is unchanged (before the desktop).
- `userland/hydra-live/hydra-live-hint` stays running during a background copy and sends the
  Plasma notification "You can now remove the USB stick".
- VM test: `tools/live-toram/toram_vm.sh` (stick image under /opt/u2604/tmp only).
- Review 1: `devices.rs` `Tree::file_bytes_replace` (w25-l markers) writes `/run/hydra/toram`
  as `.toram.new` + rename, both at boot (`boot_flag_files`) and on refresh; host-t28's fake
  got `rename` and a settable `fs::toram` stub (`tests/devices_toram.rs`). `fsproto.rs`:
  `TS_STICK_GONE`. usb-driver (`storage.rs` `readopt_pool`, `main.rs` field `pool_part`): the
  pool view goes back to a re-inserted stick with the same pool partition GUID and size.
  `tools/build-image/toram-list.sh`: desktop paths for install mode (next stick build).
- Review 2: `src/task/supervisor.rs` `usb_args()` adds the word `live` on a live stick boot
  (`bootdisk::live_stick`); usb-driver re-adopts a pulled pool stick only then, with the same
  partition GUID, size and serial (`identity.rs` `PoolStick`, `may_readopt`; host-w16-m test).
  `fsproto.rs`: `TS_STICK_ID` (152): zfs-server's `toram::stick_id` (label + uberblock ring
  hash) for a restarted server. `devices.rs` `file_bytes_replace`: on a failed write or
  rename, `.toram.new` is unlinked and the file written in place. `toram-list.sh`: gdbus,
  notify-send, PyQt6 QtDBus.
- Merge: the lead should run IREP (installer e2e) as usual; 25-L ran the installer after a stick
  pull in `toram_vm.sh INSTALL=1` instead (IREP writes into E:\os\scratch).
## w26-n

AF_UNIX datagram sockets as Linux has them (lx-ipc), `/dev/log`, `/sys/class/net`. Design:
`docs/unix-dgram.md`.

- lx-ipc `unix.rs`: `State::Dgram` (`// w26-n` markers): every datagram socket has its own
  box (a connection record, queue 0) kept like connections (wave9 GX3: socket record state 3);
  sendto/sendmsg/sendmmsg with addresses, connect/AF_UNSPEC, autobind, SCM_CREDENTIALS (the
  kernel's IDs; claims checked as Linux, EPERM), SCM_RIGHTS, Linux's send-buffer accounting
  (`truesize`) and `max_dgram_qlen` 512, MSG_PEEK/TRUNC/DONTWAIT, SO_SNDBUF/SO_RCVBUF,
  poll bits, shutdown, ECONNREFUSED/ENOTCONN after the peer closed, EPERM `unix_may_send`.
  Streams: sendto/sendmsg with an address now EOPNOTSUPP unconnected and EISCONN connected
  (Linux; was ENOTCONN / EOPNOTSUPP); seqpacket ignores the address (Linux).
- Shared files changed:
  - `src/lx/mod.rs` `kernel_first`: also `sendto` with a destination (takes the frame).
  - `src/lx/xexec.rs` `sock_call`: also 44 (as connect).
  - `src/compat/linux/unix.rs` `server_call`: 44/46/307 to path names resolve the node
    (`send_to_path`, `sendmmsg_paths`: one sendmsg a message), lx-ipc redirects them here.
  - `src/compat/linux/devices.rs` (uefi only): `net_sysfs_task` (started by `populate`,
    polls `net::client::iflist` every 3 s) writes `/sys/class/net/IF` →
    `../../devices/virtual/net/IF` with ifindex, mtu, flags, operstate, address, uevent and
    `statistics/*` placeholders; removes interfaces gone.
  - `src/lx/info.rs` + `src/lx/procx.rs`: `LX_INFO_PROCX` with request 0 and `LX_PX_TEXT`
    from linux-server's host: `/proc/net/dev` (`procx::net_dev`) only.
  - linux-server `pseudo/sys.rs` `File::NetStat` + `pseudo/mod.rs` `net_dev_text`: the
    16 counters of `/proc/net/dev` served as `/sys/class/net/IF/statistics/X`.
  - lx-proc `procfs/path.rs`: `sys/net/unix/max_dgram_qlen` = 512.
  - vfs-server `calls/served.rs` `served`: opens of
    `/sys/devices/virtual/net/IF/statistics/X` go to linux-server (through the
    `/sys/class/net/IF` link: LX_REDIR_TEXT).
  - Host tests: host-t30 `unit/lx_mod_objs.rs` (`kernel_first` takes the frame; sendto
    cases), host-w7-40 `net_statistics_files`, host-w10-v2 `served` cases.
  - `userland/hydra-logind/hydra-systemd-user.c`: comment only (the notify socket's
    self-test now passes: Type=notify waits for READY=1).
- New test: `tests/linux/unixdgram_test.c` + `unixdgram_expect.h` (Linux's answers, WSL
  root). Merge: build `gcc -O1 -w -o esp/bin/unixdgram.elf tests/linux/unixdgram_test.c &&
  strip esp/bin/unixdgram.elf` (the header next to the .c), and in scratch/run_suite.py add
  "unixdgram" to EXTRA_TESTS and the line
  `cmds.append("linux chroot /ubuntu /usr/bin/bash -c 'cd /tmp;cat unixdgram.elf>unixdgram;chmod 755 unixdgram;echo hydra|sudo -S timeout 300 ./unixdgram>unixdgram.out 2>&1;echo \"== unixdgram rc=$?\";grep -a FAIL unixdgram.out;tail -1 unixdgram.out'")`.
- VM test: `tests/unix-dgram/vm-test.sh [main after]` (overlay, one VM).
- Review 1 (shared files):
  - `src/compat/linux/vfs.rs`: `make_socket_node`/`socket_node_for_connect` answer
    `(ino, gen_word)`; `may_write_socket`: root without CAP_DAC_OVERRIDE by mode bits/ACLs.
  - `src/lx/mod.rs`: `call_obj_node(nr, args, dev, ino, gen)` (gen in `LxCall::fh_off`;
    `call_obj_ino` calls it with 0); `src/compat/linux/unix.rs` uses it, and a lookup error
    of a send goes to lx-ipc as a negative ino (stream: EISCONN/EOPNOTSUPP first).
  - vfs-server `xfile.rs` `sock`: MAKE/CHECK write the node's generation word to the dcall
    answer buffer (8 bytes, when given); CHECK of root without CAP_DAC_OVERRIDE -> KERNEL.
  - vfs-server `calls/served.rs`: all calls on `.../statistics/X` (not only opens) go to
    linux-server; linux-server `pseudo/mod.rs` answers their stat (4096 bytes, one inode
    for both paths) and access, `pseudo/sys.rs` `NET_STATS_ZERO` (the other 8 files: 0).
  - `src/compat/linux/devices.rs`: `net_sysfs_task` rewrites only changed interfaces and
    removes all after two empty lists in a row.
  - lx-ipc: arena caps (`BOX_MAX` 1 MiB a box, `UID_DGRAM_MAX` 16 MiB a user,
    `DGRAM_MAX` 48 MiB in all), one-at-a-time wakeups, path names keyed by (ino, gen),
    abstract names by the socket's `LxCall::net_ns` (socket record: `ns` appended, path
    address kind 3 with gen). `LxCall::caps` are the init-namespace effective caps (0
    inside a user namespace) except `LX_NET_CAPS`: the claim check's CAP_SYS_ADMIN/
    SETUID/SETGID are init-namespace caps (Linux checks the socket's user namespace,
    the initial one for every socket here).
  - For 26-K (netns): abstract names are per `net_ns` already (0 for all until 26-K fills
    it for `socket`); `call_obj_ino`/`call_obj_node` do not set `net_ns` (path names need
    none). `/proc/net/dev` and `/sys/class/net` statistics read the first namespace only
    (`procx::net_dev` -> `proc_net_text_in("dev", 0)`; `net_sysfs_task` lists the host's
    interfaces): per-namespace views are 26-K's.
- Tests: `unixdgram` 176 cases (+ `unixdgram_expect_nobody.h`: the run as nobody compares
  with Linux's nobody results). Merge: rebuild esp/bin/unixdgram.elf from the new source
  (both headers next to the .c).
- Review 2: lx-ipc `dgquota.rs` (new, pure; `mod dgquota` in lx-ipc `main.rs`): the arena
  caps (privileged senders past the unprivileged 48 MiB up to 64 MiB); the datagram record
  keeps its quota user and cost (appended to the segment trailer). New host crate
  `tests/host-w26-n`. unixdgram's flood now uses three uids (rebuild esp/bin/unixdgram.elf).
## w26-p

Suspend to RAM (ACPI S3) and idle blanking (wave 26, group 26-P). Design and results:
`docs/sleep-power.md`; VM test `tests/sleep/vm-sleep.sh` (modes shell, fault, iommu, kde).

- Shared files changed (all with `w26-p` markers):
  - `src/ipc/protocol.rs`: `MSG_POWER_SUSPEND` 0x6A01, `MSG_POWER_RESUME` 0x6A02,
    `MSG_POWER_REPLY` 0x6A0F, `SYS_POWER` 88 (`POWER_OP_STATE`, `POWER_OP_WAIT`,
    `POWER_PHASE_*`), after the w25-w block.
  - `src/compat/linux/process.rs`: `reboot(2)` passes its 4th argument; Hydra command
    `0x48595300` (suspend; the argument: test words, `probe`).
  - `src/arch/syscall.rs`: `SYS_POWER` arm. `src/admin/{mod,proto,system}.rs`: `POWER_SUSPEND` (3).
  - `src/task/scheduler.rs` (`can_run`: the sleep task on CPU 0 only, parked CPUs run their
    idle task only; `idle_task_entry` parks), `src/task/supervisor.rs` (`SLEEP_HOLD`,
    `sleep_drivers`, `after_sleep`, `restart_after_sleep`; the watchdog sweep skipped while held).
  - `src/arch/smp.rs`: the trampoline is always allocated (also with one CPU: the S3 wake
    uses it); `AP_STACK_TOP`; shootdowns stop waiting for a CPU whose `LIVE` went false;
    parking, `prepare_wake`, `resume_aps`, `ap_resume_main`, MTRR save/apply.
    `sync_tsc_to_bsp` / `TSC_SKEW` (an AP's time stamp counter set to the boot CPU's after
    the wake).
  - `src/ipc/screen.rs`: `redraw_after_sleep` (the display server's picture again after S3).
  - `src/arch/mod.rs`: `sleep` is kernel only; host builds get a stub `sleep` module
    (`is_sleep_task` false, `sys_power` 0, `suspend` -EOPNOTSUPP).
  - Host crates: `tests/host-t31` (stub `arch::acpi_s5::is_sleep_driver`), `tests/host-t32`
    (`entry_df.rs`: `arch/sleep.rs` in the assembly file list; `hydra_s3_wake` begins with
    `cli; cld`).
  - `src/arch/{acpi_s5,power,pit,rtc,gdt,iommu,mouse,mod}.rs`: small additions at the end.
  - `userland/drivers/hydra-rt/src/sys.rs`: `power_state`, `power_wait`, `is_power`,
    `power_reply`, `PowerGate`.
  - Drivers: ahci, ata, nvme, e1000, usb (xHCI), usbnet, wifi-rtw88, bt-hci, hda, virtio-gpu,
    intel-gpu: the sleep messages. display-server `kms.rs`: DPMS off blanks the firmware
    framebuffer when there is no GPU driver. hydra-shell: `suspend [fail=DRIVER] [nos3]`.
  - `userland/hydra-logind/hydra-logind.c`: inhibitor locks, CanSuspend/Suspend/
    SuspendWithFlags/Sleep, PrepareForSleep, BlockInhibited/DelayInhibited/PreparingForSleep.
    `70-hydra-power.rules`: `suspend-multiple-sessions` for the local administrator.
  - `tools/services/install-services.sh`: `powerdevil` (powerdevil + upower).
- New: `src/arch/sleep.rs`, `tests/host-w26-p`, `tests/sleep/`, `docs/sleep-power.md`.
- Review 1 (shared files):
  - `src/ipc/protocol.rs`: `LX_TIMER_ARM_CLOCK` (4: a server timer that also fires when the
    clock was set); `LxVvar.slept_ns` appended (the vDSO page; `CLOCK_BOOTTIME`).
  - `src/arch/vdso.rs` + `userland/vdso/vdso.c` (rebuilt `vdso.so`): `slept_ns`;
    `CLOCK_BOOTTIME`/`_ALARM` = monotonic + slept.
  - `src/compat/linux/mod.rs`: `clock_gettime` 7/9 count the sleep. `process.rs`:
    `clock_nanosleep` REALTIME-absolute and BOOTTIME follow their clock
    (`sleep_until_clock`). `ptimer.rs`: `Base`, `base_now`, `mono_deadline`, `CLOCK_SET`,
    `clock_was_set` (absolute wall-clock and boot-time POSIX timers recomputed). `extra.rs`:
    `clock_was_set` after every `rtc::set_now`.
  - `src/lx/timer.rs`: `on_clock` set, `clock_was_set` (fires those timers now).
  - `userland/drivers/lx-ipc/src/timerfd.rs`: own-clock targets, `TFD_TIMER_CANCEL_ON_SET`.
  - `src/arch/rtc.rs`: `slept_ns`, `boot_ns`, `wall_now_ns`. `src/arch/power.rs`:
    `going_down`. `src/video/console.rs`: `blank_for_sleep`. `src/ipc/screen.rs`:
    `redraw_after_sleep(repaint)` bumps the generation only (no console in between).
  - Host crate stubs: `tests/host` and `tests/host-t31` (`rtc::slept_ns`), `tests/host-t27`
    (`rtc::wall_now_ns`/`boot_ns`, `lx::timer::clock_was_set`), `tests/host-t29` (`rtc`,
    `ptimer::{Base, base_now, mono_deadline, CLOCK_SET, clock_was_set}`).
  - New: `tests/hydra-logind/` (C tests of the sleep logic), `tests/sleep/w26p-clock.c`.
- Review 2 (shared files):
  - `src/ipc/protocol.rs`: `LX_TIMER_CLOCK_GEN` (5: the clock-set generation; passed back in
    bits 8.. of `LX_TIMER_ARM_CLOCK`); `LxSysInfo.slept_ns` appended (`src/lx/info.rs`:
    `SYS_INFO_V1` = size - 24; `tests/host-w7-40` size check updated).
  - `src/lx/timer.rs`: `CLOCK_GEN` (moved on in `clock_was_set`; an arm with an old one is
    due at once). `userland/drivers/lx-ipc/src/timerfd.rs`: the generation, the record keeps
    the own-clock target and `CANCEL_ON_SET` (optional trailing fields).
  - New `src/compat/linux/clockjump.rs` (plain sums; `pub mod` in `compat/linux/mod.rs`,
    `#[path]` into lx-ipc and `tests/host-w26-p`). `process.rs`: `SLEEP_TARGETS` (restarted
    clock sleeps), `sysinfo` uptime with the sleep. `lx-proc` `/proc/uptime` with the sleep.
  - `src/ipc/screen.rs`: `redraw_later` (5 s after a wake left black). Drivers ahci, nvme:
    `SUSPEND_BUDGET_MS`/`WAKE_BUDGET_MS` (a `BUDGET_END` every `Deadline` stops at);
    `acpi_s5::driver_sleep_limits` mirrors them (host test reads the driver sources).
## w26-d

Printing (docs/printing.md), the live stick's install button after a pull, app probe
(docs/apps-probe.md, wave 26 section).

- Shared files changed (all marked `w26-d`):
  - `src/ipc/protocol.rs`: block `w26-d begin/end` after w25-w: `ENDPOINT_USB_LP` 0x3C,
    `MSG_USBLP_*` 0xB401..0xB409, 0xB4FF, `USBLP_RECORD`, `USBLP_SIGNAL_LIST`.
  - `src/ipc/service.rs`: `Service::new(ENDPOINT_USB_LP)`, `SERVICES` 26 → 27.
  - `src/task/supervisor.rs`: `USB_PRINTER_ELF`, `usb_printer_args` (boot word `nousblp`),
    descriptor "usb_printer", `allow_client(USB_DEV, USB_LP)`, signal hook `usblp::on_signal`;
    review 1: `usb_args` passes `nousblp` on to usb-driver.
  - `src/compat/linux/mod.rs`: `pub mod usbfs;` and (uefi) `pub mod usblp;`.
  - `src/compat/linux/chardev.rs`: major 189 tries `usblp::open_usbfs` first; major 180 →
    `usblp::open_lp`.
  - `src/compat/linux/hwinfo.rs`: `Entry::NodeGid(path, rdev, gid, mode)`; the USB part adds
    `usblp::usb_printer_entries`.
  - `src/compat/linux/devices.rs`: the `NodeGid` arm of `hwinfo_tree`; `pub fn usb_rewrite()`.
  - `userland/drivers/Cargo.toml`: member `usb-printer`.
  - usb-driver: `main.rs` (a device whose printer interface usb-printer will take skips
    storage/HID set-up; review 1: by `lpclass::drivable`, usb-printer's `class.rs` included by
    `#[path]`, and arg `nousblp`), `udesc.rs` `printer_request`, `usbdev.rs` (GET_DEVICE_ID allowed).
  - net-server: `l2dst.rs` (new), `main.rs` `mod l2dst`, `iface.rs` (`fixed_mac` before ARP,
    ARP miss cache); review 1: ARP without waiting (`ARP_PENDING`, `send_to_hop`,
    `answered_arp` from `stack.rs`'s ARP input, `arp_tick` in `main.rs`'s background round,
    `wait_ticks` short while frames wait), `resolve_mac`/`resolve_next` and `nic::receive_one`
    gone (only the old ARP wait used them).
  - `src/compat/linux/usblp.rs` includes `userland/drivers/usb-printer/src/class.rs` by `#[path]`
    (the device ID length rule shared with the driver).
  - lx-net `netlink.rs`: `SO_PASSCRED` remembered on netlink sockets; route answers then carry
    `SCM_CREDENTIALS` (avahi ignored netlink data without them: no interfaces, no mDNS).
- New: `userland/drivers/usb-printer`, `src/compat/linux/{usbfs,usblp}.rs`,
  `tools/printing/{install-printing.sh,fake_usb_printer.py}`, `tests/host-w26-d`, `docs/printing.md`.
- Deploy: run `tools/printing/install-printing.sh` on the pool and on the NUC (over SSH).
- `tests/host-t31`: `usb-printer` stand-in ELF (build.rs), `compat::linux::usblp::on_signal`
  stub, `usb_printer` in the expected service list (after `bt_driver`).
- `tools/live-toram/toram_vm.sh`: in full mode the "Install Hydra" click goes to
  `INSTALL_CLICK_FULL` (686 486; the window's text is a line longer there).
- Review 1 open item (mine): a printer not taken by usb-printer was seen twice (cause not
  proven; every silent path now logs and retries, review 2 included usb-driver-driven
  printers: docs/printing.md, Tests). Review 2: TCP connects to an absent next hop fail with
  `EHOSTUNREACH` after 1 s (net-server `stack::hop_unreachable` from `iface::arp_tick`), UDP
  sends to it get `EHOSTUNREACH` for 2 s (`send_ip_result`).
- Open items for other owners: mDNS needs multicast receive/loopback and separate IPv4/IPv6
  binds on 5353 (network stack); `bash -i` under sudo's pty hangs and `timeout` around it never
  ends (tty job control/signals); after a net-server restart old listening sockets return
  ENETDOWN forever (cupsd logged ~130 lines/s). Details: docs/printing.md, docs/apps-probe.md §11.


## w26-k

Group 26-K (wave 26): containers step 1 (docs/containers-step1.md): nf_tables in net-server,
the packet path (NAT, forwarding), bridges, per-thread network namespaces, namespace pins,
Docker's hello-world. Shared files and what changed in them:
- `src/ipc/protocol.rs`: `MSG_NETS_NFT` 0x9070, `MSG_NETS_NFT_MORE` 0x9071, `MSG_NETS_FWD`
  0x9072 (range 0x9070..=0x907F is 26-K's), `NETS_LINK_BRIDGE` 4 (IFLIST: master at byte 116),
  `LX_INFO_TASK_NSFD` (1 << 62), `LX_PSNAP_W_IPFWD` 8, `LX_PX_T_IPFWD` 12, `LX_NOTE_NETFWD` 15.
- `src/lx/procsnap.rs`: the write kind is read with four bits (`& 0xF`, was `& 7`: kind 8).
- `src/compat/linux/ns.rs` (end: w26-k block; `ns_of`, `split`, `is_ns_file`, `sys_unshare`,
  `sys_setns` thread-aware), `proc.rs` (`has_thread`, `thread_exited` -> `ns::thread_gone`,
  the exit's netns-gone check also asks `net_held_extra`), `src/task/scheduler.rs` (one line
  after `on_spawn`: `ns::inherit_thread_net`), `src/lx/mod.rs` (`ident`: the thread's own net
  namespace), `mount.rs` (bind of a namespace file = pin; `PIN_GUARD`, `pins_sweep_all` after
  umount2/collect/put_table), `fs.rs` (ns file stat), `src/lx/magic.rs` (`task/<tid>/ns`),
  `info.rs` (`LX_INFO_TASK_NSFD`), `procx.rs` (`LX_PX_T_IPFWD`), `vfs.rs` (`fchown` and
  `fchmod` of pipes, sockets and memfds: `fchown_anon`), `mount.rs` `pins_sweep_all` (only
  mount namespaces with live processes hold pins: `ip netns exec` leaves dead ones),
  `execve.rs` (`memfd_exec`: execveat(AT_EMPTY_PATH) of a memfd and exec of
  `/proc/self/fd/N` naming one, as runc re-executes its sealed copy), `cgroup.rs` (`stat`:
  st_dev of the pool, as the cgroup directories: runc's openat2 RESOLVE_NO_XDEV got EXDEV),
  `proc.rs` (`write_oom_score_adj`: the text ends at a NUL, runc's nsexec writes "0\0"),
  `mod.rs` + `mount.rs` (`open_tree_plain`: open_tree without OPEN_TREE_CLONE is an O_PATH
  openat, forwarded: the kernel's own open gave the pool's /proc directory, not lx-proc's
  root), `src/lx/fileh.rs` (`LX_FH_CWDPATH` with `cap`'s high half = fd + 1: that
  descriptor's path; `proc_dirfd_call`: readlinkat(fd, "") of an lx-proc link descriptor; `fast()` sends
  calls on an lx-proc link descriptor to lx-proc: `at_proc_link`), `src/lx/procsnap.rs`
  (`ident_of` with `ident[1] == 1`: also a pool cwd or descriptor, its path: lx-proc's
  `relative_mount`), `mount.rs` (`served_node`) + `vfs.rs` (`open_path_once`: an open that the
  kernel's walk cannot finish below a named mount served elsewhere falls back to the served
  node: runc's openat2(rootfs, "/dev/pts", RESOLVE_IN_ROOT) after mounting devpts).
- lx-proc `procfs/mod.rs`: `relative_mount` (`mount_shown` for a relative path: the name of a
  mount below the caller's cwd or dirfd is where it is mounted, e.g. `<rootfs>/proc`, as
  runc compares after re-opening the mount point).
- runc/Docker run (later commits): `src/compat/linux/ns.rs` (`THREAD_FS`: `unshare(CLONE_FS)` in a
  thread, then `setns(CLONE_NEWNS)` joins alone; `keep_opath_ns`: O_PATH descriptors keep the
  mount namespace a process leaves; `NETREF_BASE` + `net_ref`: an opened `ns/net` file keeps
  the namespace it named at open), `src/lx/magic.rs` (ns files opened as
  `/proc/<NETREF+n>/ns/net`, shown by their name; `snapshot_name_inward`: a /proc snapshot
  re-opened through its link in a PID namespace), lx-proc `policy.rs` (unshare(CLONE_FS) in a
  thread goes to the kernel), lx-proc `path.rs` (`fs`, `irq`, `.empty` dirs, `sysrq-trigger`,
  `.null`, `sys/kernel/cap_last_cap`), vfs-server `ktab.rs` (`below_proc`, `PROC_EMPTY`,
  `PROC_NULL`: tmpfs and /dev/null masks below /proc served by name).
- With w26-n: `LxCall::net_ns` is the calling thread's network namespace (`src/lx/mod.rs`
  `ident`), so abstract unix names are per network namespace now. /proc/net/dev and
  /sys/class/net/*/statistics still show the first namespace only (step 2).
- lx-proc `procfs/mod.rs`: `open_link` (O_PATH | O_NOFOLLOW of a magic link or of
  self/thread-self: a descriptor of the link, was ELOOP).
- vfs-server `mountcalls.rs`: `fd_link_path` (a mount target or source named
  `/proc/self/fd/N` is the descriptor's file: runc mounts on its O_PATH handles; before, the
  mount covered the namespace's /proc).
- lx-proc `procfs/path.rs`: `Link::Ns(kind, tid)` (was `Ns(kind)`), `task/<tid>/ns/*`,
  `File::IpForward` = identity `[63, 2, 0, 0]` (`host-w7-40` and `host-w25-s` now use
  `[63, 3, 0, 0]` as "names nothing"), `MORE_SYS` 6; STATIC: `sys/kernel/threads-max`,
  `sys/kernel/keys/{root_maxkeys,root_maxbytes,maxkeys,maxbytes}` (dockerd reads them),
  `ip_forward` no longer in STATIC; `ino_of` of the /proc root is 1 (runc checks it);
  `task/<tid>/{fd,fdinfo,fd/N,fdinfo/N,cwd,exe,root}` and the thread directory lists them
  (runc opens `/proc/thread-self/fd/` with openat2).
- lx-net: `netlink.rs` (`NETLINK_NETFILTER`; a netlink socket's calls use the socket's
  namespace, `s.ns`), new `nfnl.rs`, `netc.rs` (end: `nft`, `ip_forward`; `IfRec.master`),
  `rtnl.rs` (`IFLA_MASTER`, `IFLA_NET_NS_FD`, bridges), `main.rs` (`LX_NOTE_NETFWD`).
- net-server: new `nft/` and `fwd.rs`; `main.rs` (the three messages, IFLIST master, link op 5
  = master, `fwd::gc` in the timer round), `stack.rs` (`link_input(.., iif, ttl)`,
  `port_used`, `handle_ip` pub(crate), the hooks in `send_ip_on` and the card input),
  `netns.rs` (INBOX carries the link end and TTL; `link_push`; `nft::ns_gone`), `vnet.rs`
  (`KIND_BRIDGE`, `master`, veth pairs die with a namespace; epair ends come back).
  `tests/host-w13-fx` `namespace_gone`: epair comes back, a veth pair is deleted.
- vfs-server: `mountcalls.rs` (a bind of `/proc/<who>/[task/<tid>/]ns/<kind>` is the kernel's:
  `calls::KERNEL`), `calls/open.rs` (a FIFO of a pool tree in a non-initial mount namespace
  opens through lx-ipc as in the first one: containerd's `/proc/self/fd/N` re-open of an
  O_PATH FIFO got EIO).
- Host test stubs for the new kernel functions: `tests/host/src/lib.rs`,
  `tests/host-t26/src/fake/linux.rs`, `tests/host-t30`, `tests/host-t31`.
- `tools/services/install-services.sh docker`: also writes `/usr/local/sbin/hydra-docker-start`,
  drop-ins `docker.service.d/hydra.conf` and `containerd.service.d/hydra.conf`, and
  `/etc/docker/daemon.json` (native snapshotter, cgroupfs) when missing. Docker is NOT installed
  on the pool by default.
- New host crate `tests/host-w26-k` (recorded iptables-nft/nft sessions, evaluation, NAT, the
  packet path); VM test `tests/containers/vm-docker.sh` (phases base, units, docker, runc).
- Review 1 (shared files): `src/lx/mod.rs` `fill_ctx` and `src/lx/fileh.rs` `fill` take a
  thread's own mount namespace (`ns::thread_mnt`; root and cwd its root);
  `src/compat/linux/mount.rs` `current_ns_id` too, `served_source_in` says whether a path is
  the kernel's; `src/lx/info.rs` `Caller.tid` (procx `LX_PX_T_IPFWD` by the reading thread);
  `src/compat/linux/memfd.rs` `MemFd.noexec` and `mod.rs` memfd_create (MFD_NOEXEC_SEAL);
  `execve.rs` memfd exec refused for noexec memfds and under app control; net-server
  `stack.rs` card input: fragments skip the hooks; `fwd.rs` routes by source; `nft/`
  limits (hops, loops through maps, budget, reads need CAP_NET_ADMIN); `vnet.rs` `ns_gone`
  through `delete`; lx-net `rtnl.rs` deletes a new link whose IFLA_MASTER fails.
  `tests/containers/m1.sh` removed; the phases run only under `vm-guest.sh` (W26K_GUEST).
- Review 2 (shared files): `src/compat/linux/mount.rs` `collect` and `pins_sweep_all` keep
  every live mount namespace (`ns::live_mntns`, thread-held ones too); `src/lx/fileh.rs`
  `reroot` also moves THREAD_FS roots (`ns::thread_reroot`); `src/compat/linux/vfs.rs` refuses
  typed `/proc/.../ns/` names with kernel-made numbers; `mod.rs` memfd_create gives EINVAL for
  MFD_EXEC|MFD_NOEXEC_SEAL; `ns.rs` setns drops the SCHEDULER guard before the match, `ns_of`
  applies a thread's override only for a thread id, unshare(CLONE_NEWNS) in a thread with its own
  fs state gives EINVAL; net-server `nft/` budget gives namespace 0 its own share (others
  capped at MAX_RULED_NS 256 ruled namespaces), cost-lowering batches always pass, loop/depth
  check once per batch (gotos do not count), unreferenced anonymous sets swept; `ct.rs`
  evicts 64 non-assured entries at once, 1024 slots reserved for local connections, untracked
  protocols are not dropped, a connection gone between hooks drops the packet. Stubs:
  `tests/host-t26/src/fake/linux.rs` `live_mntns`, `tests/host-t30` `thread_reroot`.

## w27-m

Multicast, mDNS (Avahi, `.local` names), sockets surviving a net-server restart, network
printers by DNS-SD. Design, restart decision, test network and results:
`docs/net-discovery.md`.

- net-server: new `mcast.rs` (pure: memberships, IGMPv3/v2 + MLDv2/v1 reports and queries,
  Linux's delivery and bind-sharing rules), `ip6.rs` (pure: link-local, neighbours, ICMPv6,
  UDP on the link), `mcnet.rs` (glue, reports timer, transmit queue lengths). Shared files
  changed (`// w27-m` markers):
  - `stack.rs`: `UdpSock` has a bind rule, memberships and TTL; `udp_bind`, `udp_mcast`,
    `udp_setopt`, `udp_deliver` (every joined socket / best unicast socket), `udp_close`
    drops memberships; `send_ip_result`'s firewall-hooked path returns `fwd::output`'s
    result (EHOSTUNREACH when ARP failed, as Linux).
  - `fwd.rs`: `output` returns `Result<(), i64>`, `transmit` returns whether the frame went
    (other callers ignore it).
  - `main.rs`: handlers for 0x9080..=0x9084; the interface list records carry the
    transmit queue length at bytes 120..124; `LINK_SET` op 6 = txqlen; `LINK_ADD` forgets
    stale queue lengths. `netns.rs` `drop_ns` calls `mcnet::ns_gone`.
- `src/ipc/protocol.rs`: w27-m block 0x9080..=0x908F (`MSG_NETS_UDP_BIND/_MCAST/_SETOPT/
  _RECV2/_SEND2` + kinds/flags). RECV2's first reply word is `destination | length << 32`
  (a destination in the high half made 224.x/255.x replies negative = errors).
- lx-net: new `mcopt.rs` (pure option/cmsg codecs); `inet.rs` (multicast options, cmsgs,
  sendmsg control, SO_BROADCAST, sharing options also after bind, sockets made again after
  `NOTIFY_LX_NET_GONE`: `revive_due` from `netsvc.rs`, `net_gone` from `socket.rs`; TCP
  connections ECONNRESET), `netc.rs` (new requests, IfRec.txqlen), `sockopt.rs` defaults,
  `rtnl.rs` IFLA_TXQLEN (get and NEWLINK set), SIOCGIFTXQLEN/SIOCSIFTXQLEN (CAP_NET_ADMIN).
- Kernel: `src/net/client.rs` `iflist_in(ns)` + `IfEntry.txqlen`;
  `src/compat/linux/rtnetlink.rs` 0x8942 by name in the caller's namespace (ENODEV);
  `tests/host-t27/src/fake.rs` stub. Wi-Fi: `wifi-rtw88/src/mac.rs` opens the multicast
  hash (REG_MAR all ones). `tools/hydra_run.py --tap IFNAME` (e1000 on a tap).
- Host tests: new crate `tests/host-w27-m` (33 tests).
- New test `tests/linux/mcast_test.c` + `mcast_expect.h` (Linux's answers, WSL2 root, 128
  cases). Merge: `gcc -O1 -w -o esp/bin/mcast.elf tests/linux/mcast_test.c && strip
  esp/bin/mcast.elf`, and in scratch/run_suite.py add "mcast" to EXTRA_TESTS and (before the
  dm line) `cmds.append("linux chroot /ubuntu /usr/bin/bash -c 'cd /tmp;cat mcast.elf>mcast;chmod 755 mcast;timeout 200 ./mcast>mcast.out 2>&1;echo \"== mcast rc=$?\";grep -a FAIL mcast.out;tail -1 mcast.out'")`.
- VM test: `tests/discovery/vm-discovery.sh [base] [disc|quick]` as root in WSL (tap LAN in
  netns `w27m`; peer.py; ippeveprinter from Ubuntu's cups-ipp-utils extracted to
  /opt/u2604/root/w27m/peer, see the script head). Keeps the base overlay
  /root/pool/os155disc-base.qcow2 (in /opt/u2604) between runs (removed at the end of 27-M).
- Deploy: nothing new to install; avahi-daemon, libnss-mdns and cups-browsed stay opt-in
  through `tools/printing/install-printing.sh` (26-D). New binaries only (net-server, lx-net,
  Wi-Fi driver inside the kernel image).
- Review 1: shared files touched again: net-server `fwd.rs` (`local_accept`,
  `local_accept6`), `nft/eval.rs` (`hook6`: input chains of ip6/inet tables for IPv6 on the
  link), `stack.rs` (`udp_port_bound`, PKTINFO source check), `tests/linux/fxnetns_test.c`
  (the DELLINK check accepts ENODEV when the pair already went with the child's namespace,
  which w26-k's `vnet.rs ns_gone` does asynchronously after `waitpid`, and waits up to 1 s
  for the link to be gone). Merge: rebuild `esp/bin/fxnetns.elf` (`gcc -O1 -w -o
  esp/bin/fxnetns.elf tests/linux/fxnetns_test.c && strip esp/bin/fxnetns.elf`).
- Review 2: shared files touched again: `src/ipc/protocol.rs` (`NETS_SEND2_TTL`: the
  send header's TTL byte is the message's own, 0 included), net-server `nft/eval.rs` (`Pkt`
  has `v6: Option<(src, dst)>`: IPv6 header for payload loads, nfproto/protocol/l3proto
  ipv6; every `Pkt { .. }` needs `v6: None`, done in `nft/path.rs` and
  `tests/host-w26-k/src/tests.rs`, which also has the new test
  `inet_ruleset_sees_ipv6_as_ipv6`), `nft/rules.rs` (`in6` flag, `on_input6()`), `nft/mod.rs`
  (`local_hooks(ns)`), `fwd.rs` (`local_accept` forgets the connection of a dropped packet,
  `local_accept6` takes the real IPv6 addresses), `tests/linux/fxnetns_test.c` (a second
  pair fxv2/fxv3 is deleted while the child holds its namespace: gone at once in both;
  rebuild `esp/bin/fxnetns.elf` as above). mcast test now 128 cases (`loop6.cmsg_hops0`,
  `loop6.cmsg_hops-1`): rebuild `esp/bin/mcast.elf`.
- The session test's autolock case passed every desktop check, but "QEMU exited on its
  own" was NO (hydra_run waits 1 s after `[power] Restarting (`; not compared with a base).
## w27-c

Wave 27 group 27-C (containers step 2: the create-stage stall, seccomp, cgroup controllers,
overlayfs, app sandboxes). Design and results: `docs/containers-step2.md`.

Shared files edited:
- `src/ipc/protocol.rs`: `LxTaskInfo.seccomp` carries the filter count above the mode byte
  (`src/lx/info.rs` fills it, lx-proc `procfs/text.rs` prints `Seccomp_filters:`;
  `tests/host-w7-40` updated).
- `src/compat/linux/proc.rs` `seccomp_kill_thread` (KILL_THREAD ends only the thread while
  others are left); stubs in `tests/host/src/{fake,lib}.rs` (also `task::exit`), `tests/host-t33`.
- `src/ipc/protocol.rs`: `FUSE_OP_OVERLAY = 26` (kernel -> vfs-server FUSE kcall: lower layers'
  object numbers as input, upper and work in a[2]/a[3] -> connection number).
- `src/compat/linux/mod.rs` `do_clone`: `cgroup::may_clone()` (pids.max) after the fork checks.
- `src/compat/linux/ns.rs`: `ns_of` is `pub(super)`; `plan_new` calls `cgroup::ns_made` for
  CLONE_NEWCGROUP; `sys_unshare`: a thread with THREAD_FS state that unshares CLONE_NEWNS gets
  a mount namespace of its own (`mount::copy_ns_for_thread`), the process stays (Moby's
  chrootarchive for overlay2 moved the whole dockerd before).
- `src/compat/linux/mount.rs`: `overlay_mount` (fstype "overlay" in a non-initial namespace),
  `copy_ns` split into `copy_table` + `copy_ns_for_thread`; includes
  `userland/drivers/vfs-server/src/overlay.rs` as `overlay_rules` for option parsing.
- `src/compat/linux/fuse_svc.rs` `overlay`; `src/compat/linux/admin.rs` FS_TYPES "overlay"
  (`tests/host-t33/tests/admin.rs` updated).
- `src/compat/linux/cgroup.rs`, `cgroup_rules.rs` (controllers), `src/fs/zfs/fsproto.rs`
  CGROUP_FILES (26 names, same order as `cgroup_rules::FILES`), `src/arch/idt.rs` (memory.max
  check after a resolved user fault while `cgroup::MEM_LIMITED`), `src/lx/procx.rs`
  LX_PX_CGROUP (`shown_path_for`), `src/compat/linux/fs.rs` (/proc cgroup, `Seccomp_filters:`),
  `src/compat/linux/proc.rs` `thread_count`, `own_thread_sig`; `src/compat/linux/seccomp.rs`
  `filters_of`, verifier checks.
- futex: `futex::forget_task` in `retire_task`/`bury_current` (the stall).
- `src/lx/fileh.rs` LX_FH_CHDIR: a thread in its own mount namespace changing to that
  namespace's root is a no-op (the process's cwd stays); LX_FH_CHROOT and `vfs.rs` sys_chroot
  call `ns::thread_chroot` first (a thread with THREAD_FS state chroots only itself).
- `src/compat/linux/ns.rs` `sys_unshare`: CLONE_NEWNS in a multi-threaded process implies
  CLONE_FS (Linux); `thread_chroot`, `thread_reroot` matches by root object.
- `src/compat/linux/vfs.rs`: `user_cstr_max`; execve argument strings up to MAX_ARG_STRLEN
  (32 pages, E2BIG beyond).
- vfs-server: `overlay.rs` (pure overlay logic, also built by `tests/host-w27-c`),
  `fuse/internal.rs` (the overlay as an internal FUSE daemon over zfs requests), `fuse/mod.rs`
  (`Conn.internal`, `overlay_locked`, FUSE_OP_OVERLAY), `mountcalls.rs` (overlay mounts go to
  the kernel), `calls/served.rs` (`in_real_cgroup`: a container's /sys/fs/cgroup files).
- Host tests edited: `tests/host-w10-v2`, `tests/host-w13-sa`, `tests/host-t26` (stubs, mount
  test expectations), `tests/host-t29`, `tests/host-t30`, `tests/host-t32`, `tests/host-w9-fuse`
  (stubs), `tests/host-t33`; new crate `tests/host-w27-c` (cgroup rules, overlay). VM tests:
  `tests/containers/{runcloop,dockerloop,cgroups,overlay,dockerovl,pivot,ovlpivot,runcovl,runcseq}.sh`, `runcseq.py`, `pivotthread.c`, `vm-sandbox.sh` +
  `sandbox-check.sh`; `tests/linux/seccomptest.c` (esp/bin/seccomptest.elf, copy at merge).
- Review round 1 (shared files): `src/task/scheduler.rs` (`ns::inherit_thread_fs` after
  `inherit_thread_net`; `clone_prepare` gives a fork of a thread with its own fs state that
  thread's root/cwd), `src/memory/vm.rs` (`current_mm_key`; `prefault_current` calls
  `cgroup::note_populated`), `src/compat/linux/mod.rs` (`cgroup::syscall_end` after
  `ioacct::syscall_done` while `MEM_LIMITED`; `cgroup::clone_done` in `do_clone`),
  `src/compat/linux/proc.rs` (`Process.sigsys_threads`; exit status SIGSYS when the last
  thread was a KILL_THREAD victim), `src/compat/linux/mount.rs` (overlay mount needs a real
  CAP_SYS_ADMIN, not a userns one; write+search on upper/work), `src/compat/linux/seccomp.rs`
  (TSYNC under one scheduler lock), `src/lx/fileh.rs` (thread cwd for threads with own fs
  state), vfs-server `fuse/wire.rs` (`RENAME2`), stubs `tests/host-t29` (cgroup
  `clone_done`/`syscall_end`/`MEM_LIMITED`), `tests/host-t30` (`ns::thread_chdir`/`thread_cwd`),
  `tests/host-t31` (`ns::inherit_thread_fs`).

## w27-a

Power, wave 27 (group 27-A): the Intel display's bring-up after S3, the sleep test over SSH
(`hydra-sleep-test`, RTC wake, the display check and its safety net), the ACPI tables in
sysfs. Design and results: `docs/sleep-power.md` section 12.

- Shared files changed (all with `w27-a` markers):
  - `src/ipc/protocol.rs`: `MSG_POWER_DISPLAY` 0x6A03 (after the w26-p block; the 0x6A0x
    power range).
  - `src/arch/acpi_s5.rs`: `SleepOptions.{rtc_wake, display_check, display_fail}` (words
    `rtcwake=S`, `displaycheck=S`, `displayfail[=once]`), `DisplayFail`, `PM1_RTC`, the RTC
    alarm sums (`alarm_after`, `rtc_encode/decode`, `rtc_hour_encode/decode`), the display
    check's steps (`DisplayAnswer`, `display_answer`, `DisplayNext`, `display_next`).
  - `src/arch/sleep.rs`: the boot log written before the drivers' suspend and after the wake,
    the RTC alarm and RTC_EN around S3 (`platform_sleep` takes `rtc_wake`), the display
    check task (`display_check_start`, `display_check_task`; `CHECKING` refuses a new sleep
    meanwhile; it may call `power::reboot`).
  - `src/arch/rtc.rs`: `alarm_in`, `alarm_off` (CMOS alarm registers, AIE).
  - `src/arch/hwsnap.rs`: `capture_acpi` (in `capture_firmware`), `acpi_tables`.
  - `src/compat/linux/hwinfo.rs`: `acpi_table_names`, `acpi_entries` (`/sys/firmware/acpi/tables/*`,
    root only), called from `entries`.
  - `userland/drivers/intel-gpu`: new `resume.rs`, `watch.rs`; `main.rs` (snapshot at start,
    `bring_up`, `watch_poll`, `display_state`, `MSG_POWER_DISPLAY`, hot plug through the watch).
  - `tools/remote/root/usr/local/sbin/hydra-sleep-test` (new), `tools/remote/install-remote.sh`
    (chmod list), `tools/remote/nuc-sleep-test-install.sh` (new).
  - `tests/sleep/vm-sleep.sh`: modes `rtc`, `net`; the tag from the tree's name; the wait for
    the shell's `suspend` answer is `SHELL_DONE` (it matched usb-printer's "error -110").
- New: `tests/host-w27-a` (resume/watch against host-w14-i's register model, the words and sums).
- Review 1 (also with `w27-a` markers): `src/arch/power.rs` (`reboot_unattended`: no live-stick
  prompt on the safety net's restart), `src/arch/bootlog.rs` (`write_out`: the boot partition
  missing for a moment is a later try, not a stop; the same partition on a new disk entry is
  written there), `userland/hydra-logind/hydra-logind.c` (`sleep_words` deletes
  `/run/hydra/sleep-words` after reading it), `resume::bring_up` + `resume::Driver` (the
  bring-up as one host-tested sequence), `watch::moved_to`, `Watch::{take_set, mode_set_done}`,
  `acpi_s5::{display_answer_of, DISPLAY_CHECK_MIN_S}`.
- Review 2: `Verdict::NoSink` / `DisplayAnswer::NoSink` (status 3: a DisplayPort sink not answering
  is waited for, then counted as no monitor; never a restart), `bootlog::boot_partitions`
  (one disk with the boot partition's GUID, else no log writes; a new disk entry is looked up
  afresh).
## w27-f

Wave 27 group 27-F (NUC findings: Bluetooth, Docker, image decode, relogin, job control,
obexd, docker-start stdin; docs/nuc-fixes-w27.md). Shared files changed:
- `src/ipc/protocol.rs`: `USBDEV_REGION`, `usbdev_region(caller)` (each USB device protocol
  client uses its own 64 KiB part of usb-driver's window: Wi-Fi's transfers overwrote
  bt-hci's commands and descriptors); `LX_TTY_JOBSIG` (8, tty-server's SIGTTIN/SIGTTOU check
  of a background caller of a pty).
- usb-driver `usbdev.rs`/`udesc.rs` (the caller's part of the window, one-packet interrupt IN
  buffers, CLEAR_FEATURE(ENDPOINT_HALT) on a re-claim of a configured device without
  alternate settings); every usbdev client (bt-hci, wifi-rtw88, usbnet-driver, usb-printer)
  addresses its own part (`usbdev_region(ENDPOINT_...)`, caps `USBDEV_REGION`).
- `src/memory/vm.rs`: `handle_fault_as(.., around)`: anonymous fault-around (`ANON_AROUND`
  = 32 pages ahead of a forward walk, in the same page table, only real user faults:
  `handle_current_fault`), no remote TLB shootdown for an entry that held no frame
  (`local_flush`); counters `AROUND_PAGES`/`AROUND_NS`/`AROUND_ALLOC_NS`.
- `src/compat/linux/prof.rs`: the fault-around line in `linux prof show`, reset with the rest.
- `src/compat/linux/perf.rs` `faults_ahead`: pages mapped ahead count as page faults.
- `src/compat/linux/wifictl.rs`: request `B` on 1:251 = bt-hci's MSG_BT_STATUS text
  (`tools/bluetooth/hydra-bt-status.sh`).
- `src/compat/linux/proc.rs` `thread_ignores_or_blocks`; `src/lx/proc.rs` `pgrp_orphaned`;
  `src/lx/console.rs` `LX_TTY_JOBSIG`; tty-server `background()` for pty slave reads and the
  terminal-changing ioctls.
- zfs-server `commitstat.rs` (commit/flush timing lines); `tests/host-w8-z`, `tests/host-w15-r`
  include it.
- `MSG_BLOCK_WRITEV` (0x200A, `src/ipc/protocol.rs`): vectored writes, READV's table;
  ahci-driver serves it (queued WRITE FPDMA, `readv(.., write)`), the other block drivers
  answer ENOSYS; zfs-server `Vdev::write_runs` / `Spa::write_blocks` use it (falls back to
  single writes for good on ENOSYS).
- `tools/hydra_run.py --disk-opts` (extra -drive options for the pool: `cache=none`,
  `throttling.iops-total=...`); `tests/containers/vm-docker.sh` passes `VM_HARGS`.
- New host crate `tests/host-w27-f`; `tests/host/tests/vm.rs` fault-around tests. Other new
  tests: `tests/bluetooth/obexd_wrapper_test.sh`, `tests/zfs/writev_vm.sh` (+ `writev_files.py`),
  `tests/containers/dockertime.sh` (vm-docker.sh phase `dockertime`), `tools/test_session.py
  relogin`. `scratch/run_suite.py` (not in git) gets `ptyjob` (line in the report).
- New test ELFs to copy into esp/bin at merge: `ptyjob.elf` (tests/linux/ptyjob_test.c, built
  on Ubuntu 20.04: `gcc -O1 -w -o ptyjob.elf ptyjob_test.c -lutil`), `imgdecode.elf`
  (tests/linux/imgdecode_test.c, built in the 26.04 chroot with `-lpng`).
- Install-side scripts: `tools/rdp/root/etc/xdg/plasma-workspace/env/hydra-rdp.sh` (LockOnStart
  only for the RDP autologin), `tools/services/install-services.sh` (docker daemons get
  </dev/null), `tools/bluetooth/install-bluetooth.sh` (obexd wrapper start backoff).
- Review round 1: ahci-driver `recover_queued` (COMRESET after a failed queued batch, then
  no queueing for the rest of the request), batches of at most `ncq_slots` runs, checked
  bounds arithmetic; boot word `noncqwrite` and fw_cfg `opt/hydra/ahci` (`failq=N`, test
  hook) passed by `src/task/supervisor.rs` `ahci_args()`; `tools/hydra_run.py --ahci-test`.
  `src/ipc/service.rs` profiler counts MSG_BLOCK_WRITEV (DISK_OTHER, block total).
  `LX_TTY_JOBSIG` answers 2 for a caller in a PID namespace (no check, as Linux's mismatched
  pgrp case); tty-server: TOSTOP on slave writes, TCSBRK/TCSBRKP/TIOCSBRK/TIOCCBRK/TIOCSETD
  are terminal-changing. `src/memory/vm.rs`: no fault-around while a cgroup memory limit is
  set (`cgroup::MEM_LIMITED`). wifi-rtw88/usbnet-driver `poll` drains IN backlog (up to 8
  rounds). usb-driver `udesc::in_buffer` whole packets for any mps, `in_stride` for the
  queue slot; deploy usb-driver together with all its clients.
- Review round 2: `MSG_BLOCK_READV`/`WRITEV` `args[2]` = the caller's deadline (uptime
  ticks; `src/ipc/protocol.rs` doc), set by zfs-server's `service::call` shim (60 s less
  5 s); ahci-driver answers ETIMEDOUT past it and never touches the window after it
  (`CALLER_END`, `window_open`); a port stops queueing a kind after 2 failed batches;
  test hooks `failqrep`, `lateq=N` (supervisor.rs passes them); `tests/zfs/writev_vm.sh`
  modes plain/failq/failqrep/lateq/all. usb-driver endpoints keep their real packet size
  (was raised to 8). wifi-rtw88/usbnet stop draining at half their receive queue.

## w28-u

Wave 28 group 28-U: the Hydra updater (`docs/updater.md`). Shared-file changes, all small:
- `src/fs/bootlist.rs`: the kernel stamp (`KSTAMP`, an 80-byte `HYDRA-KSTAMP-01:` block
  `tools/updater/kstamp.py` fills in the packaged copy), `parse_kstamp`, `choose_bin_dir`,
  `in_bin_dir`; `src/fs/client.rs` `read_boot_files` takes the boot files from
  `\hydra\kbin\ID` for a stamped kernel whose directory has a FILES.TXT (else `\bin`, as
  before), `BOOT_BIN_DIR`; `src/arch/trial.rs` `after_pool` writes `/run/hydra/kernel-stamp`
  (id, version, bootbin), and `BROKEN_TEST_KERNEL` (only when built with
  `HYDRA_TEST_BROKEN_KERNEL` set: a panic 20 s into the boot, the VM test's broken kernel).
  Host tests in `tests/host-t33/tests/bootlist.rs`.
- `tools/remote/root/usr/local/libexec/hydra-remote-start`: `plasmashell` counts as a trial's
  sign of life (autologin has no greeter); starts `hydra-update boot` when installed.
- `tools/remote/test/trial-disk.py --all-bin` (every file of BINDIR, FILES.TXT too).
- `tools/host_tests_all.py` also runs `tools/*/test/test_*.py` (the updater's and the
  remote desktop's Python tests), one line each.
- `.gitattributes`: `tools/updater/** text eol=lf`.
- New: `tools/updater/` (build-packages.sh, make-repo.sh, make-test-key.sh, kstamp.py,
  version.sh, nuc-migrate.sh, root/ = hydra-tools' own files, test/).
- The manual NUC tools are unchanged; an unstamped `bootx64.efi` still uses `\bin`.
- Review 1: `tools/bluetooth/install-bluetooth.sh` and `tools/services/install-services.sh`
  take `HYDRA_NO_APT=1` (hydra-update's refresh: with packages missing they end with
  `HYDRA-BLUETOOTH SKIPPED` / `HYDRA-SERVICES SKIPPED` and install nothing). The broken test
  kernel is best built with `CARGO_TARGET_DIR=target-broken` (build-packages.sh refuses it
  without `HYDRA_PACKAGE_BROKEN_TEST_KERNEL=1`).
## w28-v

28-V: /dev/net/tun, policy routing, WireGuard (wireguard-go), OpenVPN, Tor mode, kill switch
(`docs/vpn.md`).
- Shared files: `src/ipc/protocol.rs` (block "w28-v begin/end": MSG_NETS_TUN_* 0x90A0..0x90A5,
  MSG_NETS_RULE 0x90A6, MSG_NETS_EGRESS 0x90A7, NETS_LINK_TUN/TAP, LX_OBJ_KIND_TUN 78; doc of the
  mark in MSG_NETS_ROUTE_GET `args[0]` bits 32..64, MSG_NETS_SOCK_ROUTE `args[3]`,
  MSG_NETS_TCP_CONNECT `args[1]` bits 48..64 + `args[2]` bits 16..32);
  `src/compat/linux/chardev.rs` (10:200 to lx-net), `src/compat/linux/devices.rs` (`tun_node`:
  /dev/net/tun + sysfs misc/tun), `src/compat/linux/mod.rs` (syscall 16: SIOCGIFHWADDR on a tun
  fd goes to lx-net), `src/compat/linux/rtnetlink.rs` (an isolated namespace's own links from
  `iflist_in`; tun ARPHRD_NONE), `src/lx/obj.rs` (`current_kind`), `src/lx/mod.rs`
  (`dev_open_to` passes the opener's net namespace), `Makefile` (`VPNCTL` =
  esp/bin/hydra-vpnctl.elf in `userland`/`build`), `.gitattributes` (`tools/vpn/*` LF),
  `tests/host-w23-r` (numbered tables now parse; 253/255 refused).
- net-server: new `tun.rs`, `policy.rs`, `egress.rs`; vnet.rs (tun/tap links, route tables),
  netns.rs, stack.rs (marks, route MSS, INBOUND_MARK on accepted TCP), main.rs. lx-net: new
  `tun.rs`, `rtrule.rs`; inet.rs (SO_MARK, Tor redirect, SO_ORIGINAL_DST, SIOCSIFMTU/
  SIOCSIFFLAGS), rtnl.rs (RTM_*RULE, tun links), rtroute.rs (tables, RTA_MARK), netc.rs,
  netsvc.rs, socket.rs.
- New host crate `tests/host-w28-v`. New ELFs for esp/bin at merge: `tun_test.elf`
  (tests/linux/tun_test.c, `gcc -O1 -w -pthread`, stripped) and `hydra-vpnctl.elf` (make).
  `scratch/run_suite.py` (not in git) gets the `tun_test` line (in the report).
- Install-side: `tools/vpn/install-vpn.sh` (packages wireguard-tools wireguard-go openvpn tor
  tor-geoipdb; tools to /usr/local; polkit rule), `tools/vpn/nuc-install-vpn.sh HOST`.
- Review 1: `src/lx/mod.rs` `call_obj_node` (an `ioctl` on a network service's object carries
  the caller's net namespace and its capabilities over it, `LX_OBJ_FLAGS_NSCAPS`: TUNSETIFF in
  `unshare -Urn`). lx-net: new `gso.rs` (split_gso with header-length checks), netc.rs (the
  egress record kept and set again after a net-server restart), tun.rs, inet.rs (UDP connect
  under the kill switch). net-server: egress.rs (no LAN DNS, `lan_ok`), tun.rs (`martian`,
  `clamp_mss`), netns.rs (martians dropped from tuns, RULES reaped), mcnet.rs (multicast under
  the policy), fwd.rs (proto/port of forwarded packets, MSS clamp). Install-side: new
  `tools/vpn/hydra-vpn-import`, `hydra-vpn-resolve` (mark 0x48595253), the unit
  `hydra-vpn-boot.service` (recorded after the unit baseline), a narrower polkit rule
  (passwordless only for a fixed command list; imports need an administrator),
  `/var/lib/hydra-vpn` (700).
- Review 2: the `call_obj_node` change is limited to `LX_OBJ_KIND_TUN` objects; lx-net bt.rs
  checks its capabilities over the first namespace (`cap_over(cx, .., 0)`); netc.rs
  `egress_adopt` (at start) and the policy before the journal; net-server egress.rs
  (`RESOLVE_MARK` DNS only, `lan_ok(mark, port)`), tun.rs (odd-offset MSS), netns.rs (own
  source addresses dropped from tuns). Install-side: `tools/vpn/hydra-vpn-notify` +
  `/etc/xdg/autostart/hydra-vpn-notify.desktop`; `/run/hydra-vpn.lock`, `/run/hydra-vpn.gen`.
  New test file `tests/vpn/import_fuzz.py`.
## w28-s

usbfs for every USB device, isochronous transfers, USB audio as ALSA card 1
(docs/usbfs.md).

- Shared files touched (small edits, each marked `w28-s`): `src/ipc/protocol.rs`
  (`usbdev_region` parts 4 = `ENDPOINT_USBFS` 0x7E, a pseudo endpoint, and 5 =
  `ENDPOINT_LX_SOUND`; `USBDEV_WINDOW_PAGES` 128; `MSG_USBDEV_XFER/REAP/CANCEL/CLEAR_HALT/
  CLAIMS` 0xB10A..0xB10E; `USBDEV_SIGNAL_URB` 4, `USBDEV_SIGNAL_PLUG` 8; `NOTIFY_USB_XFER`
  1<<20), `src/ipc/service.rs` (`window_pages`: the USB_DEV window is 128 pages;
  `usbfs_caller` stamps the kernel's usbfs calls as `ENDPOINT_USBFS`),
  `src/compat/linux/chardev.rs` (major 189 opens go to `usbdevfs::open` after usblp's),
  `src/compat/linux/devices.rs` (`usbdevfs::refresh_if_stale()` before the tree is written),
  `src/compat/linux/hwinfo.rs` (`xhci_slots` public, `usb_disk_places`, the generic USB
  entries merged into the USB part), `src/compat/linux/usblp.rs` (`printer_places`),
  `src/compat/linux/mod.rs`, `src/compat/linux/snd.rs` (`proc_text` adds card 1),
  `src/task/supervisor.rs` (`on_usbdev_signal` -> `usbdevfs::on_signal`; the sound service
  is a USB_DEV client and starts with an xHCI controller even without HDA).
- New: `src/compat/linux/usbgen.rs` (pure), `src/compat/linux/usbdevfs.rs`,
  `userland/drivers/usb-driver/src/{isoch,xfer}.rs`, `userland/drivers/sound-server/src/
  {uac,usbaudio}.rs` (sound-server also includes usb-driver's `isoch.rs`), lx-proc
  `/proc/asound/card1/*` names (`procfs/path.rs` ASOUND and NAMED_DIRS appended).
- usb-driver: isochronous alternate settings are claimable now; deploy usb-driver, the
  kernel and sound-server together (the window grew, part 5 is new).
- sound-server: `Engine::rates`/`Params::rates` (card 1 offers only the device's rates);
  `Obj` records carry the card; without an HDA card it stays up (card 1 only).
  `pcm::Hw::filled` (default no-op; HDA unchanged): the engine tells a controller that
  copies the frames itself how far the program wrote; card 1's position is the bytes
  played (PipeWire's stream no longer runs dry: 58 xruns in 24 s before, 1 in 9 s after).
- Host tests updated for the new names: `tests/host-w7-40` (/proc/asound has 24 files now,
  the first unused identity is 24), `tests/host-t31` builds `supervisor.rs` (the xHCI check
  is `cfg(target_os = "uefi")`), `tests/host-w8-s` (a test for `Hw::filled`).
- New host crate `tests/host-w28-s` (31 tests).
- New test ELFs to copy into esp/bin at merge: `usbfs.elf` (tests/linux/usbfs_test.c, built
  on Ubuntu 20.04: `gcc -O1 -w -o usbfs.elf usbfs_test.c -lm`), `usbfs_libusb.elf`
  (tests/linux/usbfs_libusb.c, built in the 26.04 chroot: `gcc -O1 -w -o usbfs_libusb.elf
  usbfs_libusb.c -lusb-1.0`). `scratch/run_suite.py` (not in git): `usbfs` in EXTRA_TESTS,
  `usbfs:list` in the loop (prints "SKIP no USB controller" in the suite's VM).
- Review round 1: `src/ipc/protocol.rs` adds `NOTIFY_USB_PLUG` 1<<21 (the kernel tells the
  sound service a USB device came or went). usb-driver `main.rs`: a composite device's HID
  interfaces are driven here and its others offered (`Device.native`,
  `isoch::native_ifaces`; was: any HID interface made the whole device internal), the
  kernel's doorbell also after each `background` pass; `usbdev.rs`: `claim_check`, usbfs
  class/vendor device requests refused while another driver shares the device, alternate 0
  on release, ESIT per endpoint; `xfer.rs`: iso packets > ESIT `-EMSGSIZE`, ring room from
  the controller's dequeue index. Kernel usbfs: queued (not hand-off) calls to usb-driver
  except inside poll, 16 MiB URB budget, per-thread synchronous bulk, node permissions as
  Ubuntu's (root 0664; plugdev + uaccess only for MTP/PTP/ADB/smart cards), card 1
  announce by full-list compare. sound-server: `lock.rs` `YLock::try_lock`; card 1 state
  as atomics, `ST_DISCONNECTED` (pcm.rs), card-1 waiters stepped outside WAITERS.
  `tests/host-w28-s` has 36 tests, `tests/host-w8-s` 2 more; `esp/bin/usbfs.elf` rebuilt
  (`unplug`, `wav ... RATE`, EMSGSIZE check).
- Review round 2: kernel usbfs `wait_some` always sleeps or reaps (a blocking REAPURB spun
  in the kernel and hung the VM), only usb-driver's absence is ENODEV, a failed list keeps
  the list, claims given back at every last close, `UsbGen.dropped`, atomic budget; usb-
  driver recovers every halted endpoint per reap; `uac::pick` shared by the kernel's
  `audio_card` and sound-server; sound-server card 1 runs in its own thread
  (`card1_thread`, `WAITERS1`): the main thread makes no USB call; DISCONNECTED kept until
  close (`Engine::drain_result`); `present()` checks vendor/product and our claim;
  `esp/bin/usbfs.elf` adds `reapblock`. host-w28-s 37 tests, host-w8-s pcm 23.
## w28-f

Wave 28 group 28-F: the NUC's session of 2026-12-26 (f8bd66a6): the wired network dead after
an S3 wake, Docker broken after a boot, a parent never woken after its child's SIGKILL, and
small items. Root causes and evidence: `docs/nuc-fixes-w28.md`.

Shared-file changes (small):
- `src/ipc/protocol.rs`: MSG_POWER_SUSPEND doc only (args[0] 3 = the `rxdead=` test; the
  network drivers answer requests at once while the machine is suspending). No new numbers.
- `src/arch/sleep.rs`: POWER_OP_WAIT logs (8 times at most) a task that waits for the wake
  inside a hand-off call (`[sleep] task N (endpoint E) waits for the wake inside a hand-off
  call ...`).
- `src/arch/acpi_s5.rs`: suspend word `rxdead=NAME` (`SleepOptions::rx_dead`, test code 3).
- `src/arch/syscall.rs`: SYS_WRITE of a service (driver/server) to fd 0-2 also goes to the
  kernel log ring (`admin::klog`), so `dmesg` shows `[intel-gpu]`, `[e1000-driver]`, ...
  lines (item 5). `src/compat/linux/admin.rs`: KLOG_SIZE 64 KiB -> 256 KiB.
- `userland/drivers/hydra-rt/src/sys.rs`: `power_wait_serving(endpoint, reply_label, name)`:
  a suspended driver's wait for the wake that answers requests (EAGAIN) instead of sleeping
  on them; used by wifi-rtw88, bt-hci and usbnet-driver after their suspend reply.
- `userland/drivers/net-server/src/nic.rs` (28-V also edits net-server): no link polls and
  no refresh calls to drivers while the machine is suspending (`suspending()`).
- e1000-driver: answers requests during suspending without waiting (RECEIVE empty, GET_MAC,
  others EAGAIN), receive-path watchdog `rxwatch.rs` (re-init, PHY power cycle on PCH, back-
  off 30 s/2 min/10 min/30 min), `rx_state()` register dump, `rxdead` test hook.
- intel-gpu: no DDI E on Haswell ULT/ULX (pci id 0x0Axx) or with SFUSE_STRAP bit 6 (CRT fused off): port E's
  buffer translation is not written on wake (`resume::ddi_e_present`, `Snapshot::no_ddi_e`).
- `tools/services/install-services.sh` docker: hydra-docker-start uses its own containerd
  socket `/run/hydra-docker/containerd.sock`, stops any other containerd (logged in
  `/var/log/hydra-docker/start.log`), the unit's `--containerd=` is replaced;
  containerd.service keeps its drop-in (a mask made the manager stop docker.service in the
  VM). Re-run `install-services.sh docker` on the NUC (`tools/remote/w28f-nuc-install.sh`).
- Tests: `tests/linux/killwait_test.c` (new test ELF `killwait.elf`, build on Ubuntu 20.04:
  `gcc -O1 -w -o killwait.elf killwait_test.c -lutil`; copy into esp/bin at merge;
  `scratch/run_suite.py` gets `killwait`), `tests/linux/ptyjob_test.c` sudo case picks the
  first uid 1000+ user (else `nobody`, else skipped; rebuilt `ptyjob.elf`),
  `tests/containers/bootdocker.sh` + `vm-bootdocker.sh`, `tests/sleep/vm-sleep.sh` modes
  `w28net` and `w28kill`, host crate `tests/host-w28-f`, a test in `tests/host-w27-a`.
- Review round 1:
  - `userland/drivers/hydra-rt/src/lib.rs`: `Server::serve_after` + `SERVE_AFTER` label (a
    call of the handler after each reply, for work that must not delay the caller);
    e1000-driver uses it: the watchdog's re-init runs after the reply. Re-inits: tries 2-3
    with the PHY power cycle (under the PHY semaphore, logged done/blocked), gaps 30 s,
    2 min, 10 min, 30 min, 30 min, then it gives up until a frame comes in.
  - `userland/drivers/net-server/src/main.rs` (+ `iface.rs` `mac()`): the wake probe: for
    2 min after each wake an ARP request for the default gateway once a second on the wired
    card, until it receives a frame (an idle machine sends nothing the watchdog could
    judge).
  - `src/task/supervisor.rs`: before restarting a service that stopped answering, the task
    dump (first 3 times per boot, via `keyboard::TASK_DUMP_REQUESTED`).
  - `src/compat/linux/admin.rs`: the klog's line-start flag is `mid_line` (false at boot,
    correct for an all-zero static); `Klog::copy` copies in two slices.
  - intel-gpu: SFUSE_STRAP bit 6 (not 7) for the CRT fuse.
  - hydra-docker-start: flock on `/run/hydra-docker/start.lock`; refuses (rc 1, nothing
    touched) while a dockerd or its containerd runs; stops only Docker's containerds (others
    are logged and left alone); `/run/runc` no longer removed; links
    `/run/containerd/containerd.sock` to its socket when free.
  - Tests: killwait fails a wakeup seen >1.5 s late and has SIG_DFL variants (rebuilt
    `killwait.elf`); bootdocker.sh dumps diagnostics on FAIL; vm-bootdocker.sh exits 1 on a
    FAIL boot and takes `PRE_FILE=`; vm-sleep `w28net` (b) is idle now.
- Review round 2:
  - `src/memory/heap.rs`: `heap::unlocked_now()` (no size-class or linked-list heap lock
    held); `src/arch/idt.rs`: the timer tick's task dump (keyboard or supervisor request)
    runs only then (it allocates; a lock held by the interrupted code never comes free).
  - net-server wake probe: 1/s for 2 min, then every 4 s up to 90 min (until a frame).
  - e1000: the watchdog's register dump is logged after the reply too.
  - hydra-docker-start: processes in other PID namespaces are skipped; `/run/containerd`
    is kept while a containerd lives.
  - killwait: wait4-dfl/any-dfl in normal runs and in `hold` (24 cases); rebuilt
    `killwait.elf`.

## w29-w (wave 29, group 29-W: WPA3 cross-checked against hostapd 2.11; docs/wifi-plan.md 16)

- The brief's SAE/PMF/transition/hydra-nm items were already in the tree (24-W, 25-W) but
  never ran against a real access point. New: an access point made of hostapd 2.11's own
  SAE and authenticator code (`tools/wifi/hostap-peer/`, Hydra's harness; hostapd is
  downloaded and SHA-256-checked by `tools/wifi/hostap-interop.sh` into the WSL disk, never
  copied into the tree) and `tests/host-w29-w` (hostapd-made vectors always; 13 live joins
  of the driver's link are `#[ignore]`d: `cargo test -- --ignored` with `HYDRA_HOSTAP_PEER`).
- Bugs found and fixed (driver only):
  - `link.rs`: EAPOL-Key message 2 now repeats our RSNXE (H2E joins of hostapd access points
    were disconnected with reason 2 after message 2).
  - `eapol.rs` `parse_td_kde`: the Transition Disable KDE is 50-6F-9A:0x20 (WFA), not
    00-0F-AC:0x20.
  - Review 1: `link.rs` applies Transition Disable only on a link that used SAE (a WPA2-PSK
    link logs "... not applied"); test `w29_transition_disable_on_a_psk_link_is_not_applied`
    in host-w24-w.
- Test files changed outside the new crate: `tests/host-w24-w/src/link_tests.rs` and
  `tests/host-w25-w/src/link_tests.rs` (their scripted AP expects the RSNXE in message 2;
  the TD KDE uses the WFA selector).
- No shared hot files changed (no protocol numbers, no hydra-nm change).
- Deploy: the kernel (the driver is built into it). No packages, no hydra-nm change.

## w29-n

Wave 29 group N (docs/nuc-fixes-w29.md): NUC follow-ups. Shared files changed:

- `src/arch/rtc.rs`: `write_utc(secs)` (the CMOS clock written in UTC: SET bit, BCD or
  binary, 12/24 h, weekday, the century register only when the FADT names one) and
  `sync_rtc()` (the RTC brought to the wall clock when more than 2 s off; not with the boot
  word `rtcwrite=off`, not when `/ubuntu/etc/adjtime` says LOCAL); `boot_words`,
  `set_century_reg`; the 12-hour read of 12 AM fixed. `src/arch/acpi_s5.rs`:
  `civil_from_unix`, `rtc_needs_write`, `adjtime_says_local`, `fadt_century`.
  `src/arch/power.rs`: the FADT's CENTURY field passed on. `src/lx/mod.rs`: the boot words
  to `rtc::boot_words`.
- `src/compat/linux/extra.rs`: clock_settime, settimeofday and adjtimex (ADJ_SETOFFSET, or
  ADJ_STATUS) call `rtc::sync_rtc` only while the NTP status lacks STA_UNSYNC (Linux's
  11-minute-mode rule). `tests/host-t29/src/arch.rs`: the fake's `sync_rtc`.
- e1000-driver: the PCH (I217/I218) resume sequence ported from Intel's BSD-3-Clause shared
  code (FreeBSD's e1000_ich8lan.c; the notice is in main.rs), run on every wake and on
  watchdog re-inits with the PHY power cycle; OEM bits only with SW_CONFIG, never with
  management firmware or blocked PHY resets; the receive registers logged at the wake and
  10 s later; a replug after a wake re-inits (`rxwatch::Replug`); stalled transmits count
  for the watchdog. net-server: unchanged.
- tools/remote: hydra-trial (per-boot records with start time and the watchdog's last
  reset, `note-boot`, status from them, the history bounded to 500 lines),
  hydra-remote-start (boot ID on the trial-up line, `note-boot` after sshd under
  `timeout 10`); tools/updater: hydra-update's log lines in local time with the offset.
- Tests: tests/host-w29-n (new crate), tools/remote/test/test_hydra_trial.py, LogClock in
  tools/updater/test/test_hydra_update.py, vm-sleep mode `w29net` (a second card, replug,
  lsusb behind a hub), tools/lxbench/greeter.sh + greeter.py (the login screen's start).
- NUC scripts: tools/remote/w29n-nuc-install.sh, tools/remote/w29n-login-measure.sh.
- Review 2: all of e1000-driver's PCH code checked against and aligned with FreeBSD's Intel
  shared code (the older wave-11/28 parts that cited Linux included; the table and what is
  still not matched in docs/nuc-fixes-w29.md section 2); `userland/drivers/e1000-driver/THIRD-PARTY.md`
  (Intel's BSD-3 notice, the files and functions used); no PHY reset with FEXTNVM.SW_CONFIG
  (the NVM's LCD configuration is not ported); host-t30/host-t32 stubs for the rtc changes.
  hydra-trial: the arming lines carry the boot ID (the arming boot's late record is skipped by
  it), a cancel after a recorded boot keeps the verdict, last-boot written after the record.
- Review 3: e1000 `src/pchseq.rs` (the PHY-reachable sequence as plain logic, host-tested in
  tests/host-w29-n): never leaves the MAC forced to SMBus; PHY reset skipped only with
  SW_CONFIG and a non-zero EXTCNF_SIZE. hydra-remote-start: a trial's `trial-ok` needs the
  network proven (inbound ssh connection or the default gateway's ping answer;
  `/etc/hydra/remote/trial-net-proof` = off drops it); src/arch/trial.rs: comment and log text only.

## w29-a

Wave 29 group 29-A (big apps step 1: user-namespace capabilities across execve, Chromium /
Electron sandbox, VS Code, apps probe; `docs/apps-probe-w29.md`).

- execve in a user namespace (`src/compat/linux/execve.rs`, `src/task/tcb.rs`
  `Caps::on_exec_as`, `src/compat/linux/ns.rs` `exec_user_ns`): the root rules apply to the
  uid that maps to 0 in the caller's user namespace (no map or an identity map: no root);
  caps gained under no_new_privs are cut to the old permitted set; set-id bits count only
  when the file's owner is mapped (else ignored, as Linux); file capabilities apply in a
  user namespace as namespace caps. Before, every execve in a namespace dropped to the
  plain uid rules (a namespace's root lost all caps after exec).
- Namespace ownership (`ns.rs` `NS_OWNER`, `note_owners`, `caps_over(tid, ns_id)`): which
  user namespace created each mount/UTS/IPC/cgroup namespace; a namespace's caps count
  only over namespaces its user namespace (or a child of it) owns. Users:
  `mount.rs` (`admin_ns`, FUSE), `src/lx/fileh.rs` (LX_FS_MNTADMIN only with CAP_SYS_ADMIN
  over the caller's mount ns), `extra.rs` (`uts_write`), `src/lx/procsvc.rs` (LXP_UTS_SET).
- Shared: `src/ipc/protocol.rs` `LxTaskInfo` gained `caps: [u64; 3]` (effective, permitted,
  bounding) at its end, filled in `src/lx/info.rs`: kernel and lx-proc must be deployed
  together. `/proc/<pid>/status` shows CapInh/CapPrm/CapEff/CapBnd/CapAmb (lx-proc
  `procfs/text.rs`, kernel `fs.rs`).
- `capget` (`process.rs`) answers for the pid in the header (as the caller's PID namespace
  numbers it), ESRCH for an unknown one; before, always the caller.
- Host-test fakes: host-t26 (`Caps` fields, `with_task_mut`, `ns::caps_over`), host-t30
  (`ns::caps_over`), host-t29/t31/w7-40 new asserts.
- New test `tests/linux/usernsexec_test.c` → `esp/bin/usernsexec.elf` (`gcc -O1 -w`, Ubuntu
  20.04); run as root: `sudo ./usernsexec` → `USERNSEXEC PASS: 0 failure(s)`. The run_suite
  line is in os-165 `scratch/run_suite.py` (EXTRA_TESTS `usernsexec`, `sudo
  ./usernsexec`).
- `tests/apps/vm-apps.sh` + `apps-check.sh`: VM test (base overlay with VS Code, a Chromium
  snapshot, onedrive, rclone, JRE, Antigravity; one run boot, synced to the guest via
  `--prompt 'W29A SYNC'`). `tools/apps/install-vscode.sh`: VS Code from Microsoft's APT
  repository (needs the user's OK on the NUC).
- Review 1 (`docs/userns-caps-audit.md`: every capability check classified, machine vs
  namespace): lx-proc `setrlimit`/`prlimit` take CAP_SYS_RESOURCE of the initial user
  namespace (`Task::has`); kernel `limits.rs` `cap()` (nice, real-time scheduling, mlock,
  RLIMIT_NPROC, ioprio) and `efivars.rs` `admin()` use `Caps::has`; anonymous-inode fchown
  ignores namespace CAP_CHOWN; `sys_setns` needs CAP_SYS_ADMIN over the owner of each
  joined mount/UTS/IPC/cgroup/PID namespace (`may_join_owned`; `NS_OWNER` records PID
  namespaces too) and ptrace read access for a pidfd target, also after lx-proc's
  approval; set-ID bits in a namespace dropped unless owner and group are both mapped;
  capget of a negative pid EINVAL.
- Shared: `src/ipc/protocol.rs` `LX_INFO_TASK_CAPS` (word bit 61) and `LX_TASK_INFO_V1`:
  the kernel writes `LxTaskInfo`'s `caps` tail only to callers that ask (lx-proc procfs);
  others (lx-net `rtnl.rs`, lx-proc `fbsd.rs`, any service built before w29-a) get the old
  size, never an overrun. Deploy kernel + lx-proc + lx-net together (one drivers build).
  `src/lx/info.rs`: `out` replaced by `out_task`.
- `tools/apps/install-vscode.sh`: key fingerprint pinned (BC52 8686 B50D 79E3 39D3 721C
  EB3E 94AD BE12 29CF), keyring built in a temp dir and moved, 0644, debconf
  `code/add-microsoft-repo false` (no second vscode.sources).
- `usernsexec.elf` rebuilt (cases "machine resources from a namespace's root",
  "rejoining namespaces made outside"): copy into esp/bin at merge.
- Review 2: `sys_setns` always needs CAP_SYS_ADMIN over each joined namespace's owner
  (lx-proc's approval no longer skips it); CLONE_NEWUSER into the caller's own user
  namespace is EINVAL with any other kinds (kernel and lx-proc `setns`); "is a pidfd" comes
  from the same table look as the target; `after_clone` records the owner of a PID
  namespace made by clone. lx-ipc `unix.rs` and lx-net `inet.rs`: SO_SNDBUFFORCE /
  SO_RCVBUFFORCE refused with `LX_OBJ_FLAGS_NSCAPS`. Host tests (host-t29) updated: an
  approval is no capability, NEWUSER into one's own namespace EINVAL. usernsexec.elf
  rebuilt (cases "no-op CLONE_NEWUSER in setns", "nsenter into clone(NEWUSER|NEWPID|NEWNS)").
## w29-p
Per-app VPN routing + hydra-nm WireGuard/OpenVPN (docs/vpn.md "Per-app VPNs", "KDE network settings").
- lx-net (shared with nobody this wave): new `src/appns.rs` (per-namespace TCP redirection
  table, original destinations keyed by client address+port); `tun.rs` private ioctls
  `HYDRA_TUNSETNSREDIR` 0x400854F2 / `HYDRA_TUNGETNSREDIR` 0x800854F3, `tor_target` for
  namespaces != 0, `note_orig/orig_dst/peer_of` take the client address, `mark_for` gives
  Tor's user `TOR_MARK` whenever the policy lists that mark; `inet.rs` three call sites;
  `main.rs` `LX_NOTE_NETNS` also clears the redirection. No net-server change, no new IPC
  message numbers (protocol.rs untouched).
- `userland/hydra-vpn/hydra-vpnctl.c`: `nsredir IP:PORT|off|show` (rebuild esp/bin/hydra-vpnctl.elf).
- tools/vpn: `hydra-vpn-tunnels` (sourced by hydra-vpn), `hydra-vpn-hold`, `-exec`, `-appup`,
  `-run` (+ `.desktop`, Dolphin service menu); `hydra-vpn` tunnel/run/enter/apps and
  `APP_MARK` 0x48594150 in every policy; switch "Per-app tunnels"; install-vpn.sh installs
  them, extends the polkit rule (enter/tunnel without password) and unpacks
  network-manager-openvpn's import plugin only.
- tools/hydra_run.py: `--pcap FILE` (QEMU filter-dump of the user-network card).
- hydra-nm (shared with 29-W, Wi-Fi parts untouched): new `userland/hydra-nm/nmvpn.h`
  (included from nmcore.h), all edits in `/* w29-p */` blocks. Shared functions touched (small
  hooks): nmcore.h keyfile_parse/keyfile_write/nmc_wipe/struct nmconn; hydra-nm.c ifaces_of,
  primary_act, conn_type_name, conn_available_on, props_active, props_of, InterfacesRemoved
  (struct announced), append_settings, struct sin/sin_wipe, parse_settings, apply_settings,
  act_end, refresh, main loop/options, handle_manager ActivateConnection, op_decided
  (ACTIVATE/DEACTIVATE/DELETE/CLEAR). Makefile: nmvpn.h in the hydra-nm.elf dependencies.
- Tests: host crate `tests/host-w29-p`; `tests/hydra-nm/vpn.sh` (+ nmcore_test t_w29p_vpn;
  run.sh checks the shipped build has no --vpn-tool); VM `tests/vpn/vm-vpn.sh apps`.
- Review 1: hydra-nm's copies are `nm-NAME` with a `# written by hydra-nm for connection UUID`
  first line (hydra-vpn cmd_import refuses to replace anything else); VPN activation needs
  settings.modify.system; `tunnel add/remove` ask an administrator (polkit); non-root
  `tunnel list` (pid_is: /proc status+cmdline, exe as root); kept-aside menu entries;
  `--cwd`; the tunnel's DNS folder `/run/hydra-vpn/apps/NAME/dns`; single-instance checks and
  per-tunnel browser profiles; Tor SocksPolicy; SPDX lines on the new files.
- Review 2: `hydra-vpn wg|openvpn forget nm-NAME UUID` (hydra-nm queues it on Delete and on a
  kept-name change: VJ_FORGET jobs); same kept name refused at activation; VPN deactivation and
  deleting the running VPN need modify.system; `run` finds the program past `env` (prog_index),
  matches soffice.bin, checks the invoker under sudo, Firefox without `--no-remote`;
  hydra-vpn-exec handles stub-resolv.conf; wireguard-go started with `setsid`.
- Review 3: forgets in their own slot (`vfj`, not `vj`; exit 3 = its VPN still runs, retried
  after the next job); hydra-vpn `forget` takes only the lock (no generation bump, boot-failed
  kept) and saves `LAST=blocked` with the kill switch on or the card blocked; the connected
  VPN's kept name cannot change; same kept name: the copy's UUID owner wins, else every user's
  connection, other connections named only to callers who may see them (test option
  `--vpn-copies WGDIR OVDIR`); wireguard-go LOG_LEVEL=error unless /run/hydra-vpn-wg-verbose.
- Review 4: per-app OpenVPN `--persist-tun`, the device check in tunnel_up_p WireGuard's only;
  vfj.wait_gen taken at the forget's start; vpn_forget_cancel drops queued forgets on a
  rename back and at activation (activation refused while a matching forget runs); the copy's
  owner in vpn_name_blocker only with the same type and kept name.

## w30-u (wave 30, group 30-U: USB webcams, UVC + V4L2 `/dev/video0`; docs/uvc.md)

- New service `userland/drivers/video-server` (uvc.rs, v4l2.rs pure; usbcam.rs, main.rs;
  intr.rs/lock.rs copies of the sound service's): Linux service `LXS_VIDEO` = 13 (`LXS_NAMES[13]`
  "video", was "s13"), endpoint `ENDPOINT_LX_VIDEO` = 0x3F, object kind `LX_OBJ_KIND_V4L2` = 90,
  usb-driver window part 6 (`usbdev_region`), character major 81. FailObjects restart class.
- Shared files touched (small, in `w30-u` lines/blocks): `src/ipc/protocol.rs` (the constants
  above), `src/ipc/service.rs` (one Service entry, table 27 -> 28), `src/lx/svc.rs`
  (DEFAULT_ENDPOINTS 12 -> 13), `src/lx/dcall.rs` (rank 3 for LXS_VIDEO),
  `src/task/supervisor.rs` (VIDEO_SERVER_ELF, `video_server_args`, descriptor after the sound
  service, `allow_client(USB_DEV, LX_VIDEO)`, signal hook), `src/compat/linux/mod.rs` (`pub mod
  v4l2dev`), `src/compat/linux/usbgen.rs` (`#[path] mod uvc`, GETDRIVER "uvcvideo"),
  `src/compat/linux/usbdevfs.rs` (doorbell notifies the video service; `v4l2dev::entries` after
  `sound_entries` in the tree; `v4l2dev::announce` in `announce`), `userland/drivers/Cargo.toml`
  (member). New kernel file `src/compat/linux/v4l2dev.rs` (node 0660 root:video + udev record
  `c81:0` with seat/uaccess, `ID_V4L_CAPABILITIES=:capture:`, sysfs video4linux, uevents).
- Tests: host crate `tests/host-w30-u` (34); `tests/linux/v4l2_test.c` -> `esp/bin/v4l2.elf`
  (`v4l2 list|capture N FILE [DEV] [FMT] [WxH]|absent`; not in run_suite.py: QEMU has no UVC
  device). Install/check on the NUC: `tools/camera/install-camera.sh [--check] [--ffmpeg]`.
- Not proven anywhere but on a real camera: the stream (transfers, bandwidth, probe answers,
  frame timing). The host tests prove the parsing, assembly and ioctl logic only.
- Other crates' tests updated for the new service: `tests/host-t30/unit/lx_svc.rs` (id 13 has
  a host now), `tests/host-t31` (stand-in `video-server` ELF in build.rs, `video_server` in
  the supervisor's list).
- Review 1 (Sonnet): pump on `NOTIFY_USB_XFER` (the thread's 1 ms sleep is a 10 ms tick);
  `NEXT_CTRL|NEXT_COMPOUND`; `G/S/TRY_EXT_CTRLS`; a lost iso packet or failed bulk transfer
  makes the frame bad; bulk transfers sized to the payload's rest; bulk stop by CLEAR_HALT;
  a stream usb-driver stops taking fails `DQBUF` with `EIO`.
- Review 2 (lead's Sonnet): all alternates refused claims alternate 0 again (`uvc::claim_alt`;
  if that fails too the control interface is released and both are claimed afresh); the
  camera counts as gone when usb-driver's epoch (`MSG_USBDEV_EVENTS`) changed
  (`uvc::still_there`, in `present()`: plug and the 200 ms stall check); bulk position moves
  only for a transfer taken; `REQBUFS` drops the old queue before allocating; frame and
  payload sizes in u64, at most 64 MiB (`uvc::FRAME_MAX`).
- usb-driver (review 2, `w30-u` blocks): configuration descriptors are read whole, up to
  `wTotalLength` (64 KiB): `Xhci::read_config` (main.rs; a page or less as before, longer
  into a 32-page DMA buffer made once, `long_buf`, at a place `udesc::long_at` picks so the
  one data TRB crosses no 64 KiB boundary), `Xhci::control_buf` (control_ms with the data
  stage's address). Used by enumeration, `config_with_value` (claims) and
  `MSG_USBDEV_DESCRIPTOR` type 2 (window checked for the real length). `CONTROL_MAX` (4096)
  for clients' own control requests is unchanged; the other clients (bt-hci, wifi-rtw88,
  usbnet, usb-printer, sound-server) still cut their copies at 4096; the kernel's usbfs
  takes the whole. `udesc::config_total`/`long_at`/`LONG_PAGES` are tested in host-w30-u.
- Review 3: `read_config` takes a block of its own per read from `udev.pool` (`DmaPool::give`
  is `pub(crate)` now) and gives it back on every path (a nested request during the wait,
  another device's long read, never shares it); no memory for it: the first page, logged;
  a head stating < 9 bytes or of another type: the stated length (within a page), logged.
  The other clients take whole configurations too (`.min(USBDEV_REGION)`: sound-server
  usbaudio, usbnet-driver, usb-printer, wifi-rtw88, bt-hci; their parsers walk by slice
  length, as for the 4096-byte cut before). V4L2 buffers: at most 256 MiB in all
  (`BUFFERS_MAX_BYTES`, fewer buffers for large frames).
## w30-d (30-D, display: the late monitor; the lock screen's background)

Docs: `docs/late-screen.md` (the late monitor: cause, design, VM tests, NUC plan),
`docs/login-background-w30.md` (the lock screen's background: measurements, fix, NUC plan).
Own area: `userland/drivers/intel-gpu/src/dark.rs` (new), `src/video/late.rs` (new), host crate
`tests/host-w30-d` (new), `tools/remote/w30d-login-background.sh` (new). Shared files changed
(small, marked `w30-d`):

- `src/ipc/protocol.rs`: `SYS_SCREEN` operations `SCREEN_LATE_FB` (7) and `SCREEN_LATE_SHOW`
  (8), the Intel display driver's (ENDPOINT_GPU_DEV), after `SCREEN_KICK`.
- `src/ipc/screen.rs` (`sys_screen`): the two operations go to `video::late` before the
  display-service check.
- `src/video/mod.rs` (`pub mod late`, uefi only), `src/video/gop.rs` (`install_late`).
- `src/arch/igfx.rs`: `wanted()` no longer refuses a start without a GOP framebuffer; args
  `gmadr=` (BAR 2) and `noscreen`; `gmadr()`, `resave_planes()`. With the driver running on a
  headless start, `igfx_probe::start`'s automatic probe is skipped (the driver logs the
  evidence itself: `[intel-gpu] dark start: ...`).
- `src/arch/boot_services.rs`: `screen_came()` (clears HEADLESS).
- `src/admin/boot.rs`: `HELD_FOR_SCREEN`, `late_display_pending`, `after_late_screen`,
  `wait_late_display` (the desktop held back only for the missing screen starts when it
  comes).
- `src/task/supervisor.rs`: `ALL_STARTED` (end of `start_all`), `wait_all_started`,
  `start_late(name)`.
- `src/main.rs`: `video::late::start_test()` before `admin::boot::run()`.
- `userland/drivers/intel-gpu/src/main.rs`: the dark start (`dark_start`, `dark_try`,
  `GopFb`), `aux_of`/`gmbus_pin`/`hdmi_limit` moved into `dark.rs`, the registration skipped
  when the dark start registered.
- `src/arch/pat.rs`: `alias_wc_late` (SMP-safe, direct map only, `LATE_LOCK`, clflush), for
  `gop::install_late`; SAFETY notes of `split_slot`/`wc_range` name it.
- `tools/hydra_run.py`: `--late-screen SECS` (fw_cfg `opt/hydra/latescreen`).
- `tools/lxbench/greeter.sh`: `BG=lock-fast`, `BG=lock-color`, `GWAIT`.
- Deploy/NUC: the kernel (boot files, `nuc-stage-bin.sh`); the lock screen's pictures by
  `tools/remote/w30d-login-background.sh install` (pool side, as root).
## w30-a

ACPI AML interpreter (wave 30, group 30-A; design `docs/aml.md`).
- New: `src/arch/aml/` (the interpreter, plain logic behind `aml::Host`),
  `src/arch/acpi_aml_policy.rs` (the region policy, boot words, button decisions),
  `src/arch/acpi_aml.rs` (the kernel's "acpi" task, `KHost`, `before_sleep`/`after_wake`),
  `tests/host-w30-a` (ASL programs compiled with iasl, committed `.aml`; firmware dumps in the
  ignored `tables/NAME/`, `fetch-tables.sh`).
- Shared files, small additions in their own functions: `src/main.rs` (one line,
  `arch::acpi_aml::start()` after `igfx_probe::start()`); `src/arch/mod.rs` (the three modules
  and a host stub); `src/arch/power.rs` (`set_s5_types`, `set_s3_types`: the interpreter's
  `\_S5`/`\_S3`, used when the byte search found none; when they differ the byte search's
  are kept and both logged); `src/arch/sleep.rs` (`busy()`, and two calls:
  `acpi_aml::before_sleep(3)` just before `hydra_s3_save`, `acpi_aml::after_wake(3)` in the
  `if slept` block after `mouse::after_sleep()`, i.e. after `bochs_restore`; both do nothing
  without `aml.pts`); `src/arch/boot_services.rs` (one call after the memory-map mark:
  `acpi_aml::note_boot_map(...)`, the UEFI map's (type, start, pages),
  copied for the memory policy); `src/compat/linux/evdev.rs` and input-server `xlate.rs`
  (E0 5E -> KEY_POWER 116, advertised on the keyboard); `tests/host-t34` (stub
  `acpi_aml::start`), `tests/host-t28` (key capability string with 116).
- Review round 1: `frame_allocator.rs` is no longer touched (memory is allowed by UEFI type,
  not by asking the allocator); ports 0x64/0x92 and SLP_EN writes refused; aligned accesses
  only; a 40 KiB stack bound in the interpreter.
- Review round 2: ECAM (MCFG) memory accesses under the PCI rules, SLP_EN for a PM1 block in
  memory space, field sizes and region bounds checked before access, every maker paid from the
  budget, packages dropped without recursion (`value::PkgRef` is a newtype now).
- Review round 3: the power button's event enable is set again at every poll (a wake may
  clear it), and cleared while a driver has the SCI's line (`ipc::service::irq_line_claimed`,
  a small addition to `src/ipc/service.rs` between w30-a markers; irq_register is unchanged:
  refusing the line could break a device whose only interrupt shares it); PM1b's button
  status read too; a zero-length field at a region's end allowed.
- Known limits (hostile firmware only, all bounded by the step/time limits): string copies
  and Match's operand copies are not charged to the budget; a package literal is charged
  after its elements are built (each element is bounded by the 1 MiB size cap); a package
  that holds a reference to itself (Index self-reference) is an Rc cycle and leaks.
- Boot words: `aml=off`, `aml.ini`, `aml.pts` (implies `aml.ini`; default off), `aml.log`,
  `aml.button=off`.
## w30-k

Kernel fixes of wave 30 group 30-K (reusestorm hang, SCHEDULER/BKL lock order, SIGKILL on
terminal reads, SIGTERM of threaded programs, host-t26 flake). Shared files touched:

- `src/task/scheduler.rs`: `SchedLock` records the CPU holding it (`held_here`, `owner`;
  the guard is `SchedGuard`). Lock order documented there: the BKL before SCHEDULER; code
  holding SCHEDULER never waits for the BKL. `can_run` no longer holds a service-window
  holder back because another task holds a window (two holders held each other back: the
  reusestorm hang). `dump_tasks` prints the ready tasks held back and the lock-order count.
- `src/arch/idt.rs`: a kernel-mode trap taken while this CPU holds SCHEDULER without the BKL
  never waits for the BKL. Device IRQs, MSIs and #DB are handled; other local APIC vectors
  are acknowledged and dropped (spurious: nothing); a fault (#PF, #GP, #UD...) prints
  `[lockorder] FATAL: kernel fault V (error E) on cpu N under the scheduler lock: rip cr2
  rsp; cpu stopped` (serial, boot log, and on screen: the console is shown and only
  tried; the log is marked F_PANIC) and stops that CPU (before, it deadlocked silently). Each such trap is
  reported as `[lockorder] ...` with a short stack on the serial port, boot log and kernel
  log (`dmesg`); the first 16 are printed, `LOCKORDER_SEEN` counts all. 29-A's hang had the
  ABBA shape this prevents, but which trap it took is not known: a repeat now leaves a line.
- `src/arch/smp.rs`: `bkl_enter` with SCHEDULER held reports `[lockorder] bkl_enter under the
  scheduler lock`.
- `src/compat/linux/proc.rs`: Linux's kill_orphaned_pgrp at a process exit: a group the exit
  orphans that has a stopped member gets SIGHUP and SIGCONT from the kernel (si_code
  SI_KERNEL; `groups_this_exit_may_orphan`, `hup_orphaned_stopped_groups`); with `linux trace
  on` a `[signal] group N orphaned ...` line. One orphaned-group rule, `group_orphaned_in`
  (init does not count, as on Linux), also behind `lx::proc::pgrp_orphaned` (the terminals'
  background-read EIO).
- `src/lx/console.rs`: a background read of the console from an orphaned group gives EIO
  (as tty-server's pseudo-terminals since w27-f), no SIGTTIN.
- `tools/hydra_run.py`: `--stall-dump` also sends the QEMU `nmi` (the kernel's task dump;
  `HYDRA_STALL_NMI=0` turns it off); the per-CPU register split no longer shifts CPUs.
- Host test fakes: host-t31 `window_held_by_other` as the kernel's (any other holder), an
  `idt::LOCKORDER_SEEN` mirror; host-t32 stub `Scheduler::held_here`.
- New test programs: `tests/linux/ttykill_test.c` (esp/bin/ttykill.elf; SIGKILL/EINTR/stop
  on console and pty reads, sudo's prompt under `timeout -s KILL`), `tests/linux/sigthreads_test.c`
  (esp/bin/sigthreads.elf; SIGTERM/SIGKILL of a process whose threads block in read, futex,
  nanosleep, poll, epoll_wait, recv, accept, sigtimedwait, TUN read).
- Note: Ubuntu 26.04's `timeout` is uutils 0.8, which (unlike GNU) leaves SIGTTIN at its
  default: `timeout CMD` (no `--foreground`) around a command that prompts on the terminal
  stops with it and never times out, on Linux too. Use `timeout --foreground` or `sudo -n`.
- Known, not changed by w30-k: the NMI task dump needs the BKL, so a BKL deadlock gives no
  dump (the `[lockorder]` lines and `--stall-dump`'s register dump remain); a call handoff
  can still hold back a window holder (only the window rule was the reusestorm hang);
  default-action SIGTSTP/SIGTTIN/SIGTTOU sent to an already orphaned group are not
  discarded (Linux drops them).
## w30-n

Wave 30 group 30-N: NUC follow-ups (docs/nuc-fixes-w30.md). Shared files touched (small,
own functions, `w30-n` comments):
- `src/ipc/protocol.rs`: `LxTaskInfo.faults: [u64; 4]` at the end (after `caps`),
  `LX_INFO_TASK_FAULTS = 1 << 60` (next to NOMEM 63, NSFD 62, CAPS 61), `LX_TASK_INFO_V1`
  = size - 24 - 32, `LX_TASK_INFO_V2` = size - 32 (a caller without bit 60 gets the old
  bytes); `LX_SND_USB_RATES = 6` (LX_OBJ_SND sub-op).
- `src/fs/zfs/fsproto.rs`: `FS_SLEEP_HOLD = 0x3128`, `FS_SLEEP_RELEASE = 0x3129`,
  `SLEEP_HOLD_MAX_S = 180` (kernel only: zfs-server refuses them from vfs-server).
- Kernel: `task/mod.rs` (`CURRENT_FAULTS`, note_faults/note_major_fault/pending_faults/
  take_faults), `task/tcb.rs` (`faults: [u64; 2]`), `task/scheduler.rs` (drain at the
  switch and in retire_task, `thread_faults`, `process_faults`), `arch/idt.rs` (#PF count),
  `memory/vm.rs` (fault-ahead count, major = read-ahead of a page not cached),
  `compat/linux/proc.rs` (dead_faults/child_faults, fault_counts, thread_faults_exited),
  `compat/linux/process.rs` (getrusage ru_minflt/ru_majflt), `lx/info.rs` (out_task tail),
  `compat/linux/usbdevfs.rs` (uac2_report, readings in audio_card, announce's card_was),
  `ipc/sound.rs`, `fs/client.rs` (sync waits on EAGAIN, sleep_hold/sleep_release),
  `fs/zfs/mod.rs`, `arch/sleep.rs` (commit_task holds, release_pool at finish),
  `task/supervisor.rs` (e1000 `bar1=`, `lcdcfg=1` with boot word `e1000lcd=on`, BAR1 grant).
- Services: zfs-server (`sleephold.rs`, server.rs sync, serve.rs, durable.rs), lx-proc
  (asks bit 60, stat fields 10-13), sound-server (uac.rs readings, usbaudio.rs reports,
  probe at start), e1000-driver (`pchnvm.rs`, wake-up register access, proxy, LCD config).
- Deploy together: kernel + lx-proc + zfs-server + sound-server + e1000-driver (an old
  lx-proc on a new kernel still works: V2; a new lx-proc on an old kernel asks again without bit 60: 0 faults).
- Tests: `tests/linux/faultcount_test.c` (esp/bin/faultcount.elf, run_suite.py), host-w8-z
  (sleep hold), host-w28-s (UAC2 readings), host-w29-n (NVM reads), host-w7-40 (layout),
  test_hydra_trial.py (old-format records); VM `tests/sleep/vm-sleep.sh w30pool`.
- Review 2: while held, writes also wait before the intent log's generation would be full
  (`sleephold::HELD_LOG_MARGIN` 256 KiB, `durable::room`, `zil::Log::room`), so a kill during
  a hold loses nothing; `FS_SLEEP_RELEASE` no longer counts as a self-committing request (no
  commit without a hold). Kernel `ZfsServer::write`'s wait ends for a task with SIGKILL
  pending (EINTR or the part written). Found (pre-existing): a kernel write keeps the
  caller's user buffer as a raw slice across file-server calls; a kernel-mode fault on it
  (another thread unmapped it) is not EFAULT: `idt.rs` kills the task in the middle of the
  kernel (`kill_or_signal` -> `terminate_current` + `schedule`, no unwinding), which would
  leave the server's window guard and any lock it holds taken. Fixed only for the window the
  hold's waits open: after a wait the chunks are copied with `lx::copy::read_user` (EFAULT)
  and given to the page cache one by one. The narrow window without a wait remains as before
  (all multi-chunk kernel writes, and FUSE writes).

### w30-n review 3

- `ZfsServer::write` uses `vm::is_user_range` for the buffer (the old `< 0x8000_0000_0000`
  test called the late path's identity-mapped kernel heap "user": write_back from mm.rs
  lost mmap'd data to EFAULT); the fatal-signal check is read once per refusal.
- fd.rs IO_ERRORS has -14 "Bad address"; writev breaks on a short write; FS_SETXATTR is
  gated like FS_WRITE while held; the release log says "write request(s) refused".
- Known, not fixed (pre-existing, widened by the 20 ms waits): the OpenFile/FdTable locks
  are held across the waits, so every fd operation of that process blocks during a hold;
  the O_APPEND race between opens of one file is wider; a zfs-server restart during a hold
  loses the hold (the new instance starts unheld) and its recover() commits.
- VM test `tests/sleep/vm-sleep.sh w30late` (`--high late`): a shared mapping's last unmap 8 s
  into a hold with 1064 write requests refused waits 8 s for the release; after a power-off
  and a new boot all 1024 pages hold the final value (`tests/sleep/w30n-mmap.c`). The old
  check was not run for comparison.
## w30-p

Wave 30 group 30-P (per-app VPN: the start menu, new connections, three tunnel bugs; docs/vpn.md
"Start menu, new connections, NEWNYM (wave 30, group 30-P)").
- Tools: `tools/vpn/hydra-vpn-run` rewritten (the chooser: an active tunnel or a new
  connection; `--exec-of` reads an entry by the Desktop Entry Specification: field codes,
  Flatpak/Snap, Terminal=true, refusals); new `tools/vpn/hydra-vpn-run-kickeraction.desktop`
  (installed to `/usr/share/plasma/kickeractions/`: Kickoff, Kicker, Dashboard and their search
  results; no KDE package patched); `hydra-vpn-tunnels`: `tunnel new|keep|newnym`, `run --new
  SPEC [--keep NAME]`, the reaper (`hydra-vpn reap NAME`), `$RUN/new/NAME`, a stuck per-app
  OpenVPN counted as broken (`HYDRA_VPN_OVPN_STUCK`, 90 s), daemons revived in the same
  namespace; `hydra-vpn tor newnym`; `hydra-vpn-switch` "New Tor identity" and "Keep it";
  `install-vpn.sh` (kickeraction, polkit: `tunnel newnym` and `tor newnym` password-free, the
  login note), `nuc-install-vpn.sh` (NUC-VPN-NOTE line).
- Shared file: vfs-server `notify/logic.rs` + `notify/mod.rs` (`/* w30-p */`-marked): after the
  kernel's notes ring lost records (`lost_events`), an inotify instance gets `IN_Q_OVERFLOW`
  only if one of its events could come through the ring and its watched pool inodes do not
  look as they did (`Inotify::loss_check`/`may_have_lost`, `Loss`, `Look`); before, every
  instance got one, which ends wireguard-go's UAPI listener (and its per-app tunnel). The
  log line `[vfs-server] notify: kernel records lost; ...` says how many were spared.
- net-server: new `src/tcpseq.rs` (RFC 6528 initial sequence numbers, the RFC 9293 SYN-SENT
  reset of an ACK not for our SYN, a random first ephemeral port per new stack), used in
  `stack.rs` (`tcp_connect_hint`, the listener's SYN-ACK, `Input` SYN-SENT, `alloc_port`,
  `Saved::fresh`, `iss_secret`). Cause: docs/vpn.md (bug 4).
- Tests: host `tests/host-w30-p` (tcpseq.rs), `tests/host-w9-n` (+2: ring loss checks); VM
  `tests/vpn/vm-vpn.sh w30rep w30` (vm-guest.sh `phase_w30rep`, `phase_w30`; host captures
  `w30_capture`/`w30_check`).
- Review 1: vfs-server `restore_watch` counts a taken-back watch as a directory's, a re-add
  keeps the first look, at most 256 looks per ring loss (`LOSS_LOOKS`), BTreeSet check;
  net-server `tcpseq.rs` SipHash-2-4 ISNs/port starts with a per-boot key from RDRAND
  (`iss_secret`, fallback TSC jitter + clock + addresses, `key_from`), incoming RSTs by RFC
  5961 3.2 (`rst_action`: exact RCV.NXT resets, in-window challenge ACK, else dropped;
  SYN-SENT only with an ACK of our SYN); hydra-vpn-tunnels: new connections' store name
  `NAME.ID` for profiles and Tor data (`tunnel_store`, `/var/lib/hydra-vpn/store` when kept),
  the reaper counts programs in every namespace the connection had (`new_procs`, nslist),
  revive without `ready`, `tunnel add` refuses a live new connection's name, Tor caches
  copied as debian-tor without following links; `python3 -I` in tools/vpn.
- Review 2: the id store moved to `/var/lib/hydra-vpn-store` (755/644, install-vpn.sh moves
  round 1's `/var/lib/hydra-vpn/store`); ids for every new name (`store_id_make`: `tunnel
  add`, `new --keep`, `keep`; removed with `tunnel remove`); `umask 022` in hydra-vpn,
  hydra-vpn-appup, resolvconf, install-vpn.sh; `/run/hydra-vpn.lock` and `reap.lock` 600
  (a user could flock them through a read-only descriptor and stall commands or keep a
  reaper from starting: cheap fix, done); new_procs checks holders with pid_is only.
  Pre-existing, not changed (net-server): an RST in TIME-WAIT ends it (ECONNRESET-style;
  RFC 1337 would ignore it: cheap, a state check in `input`), no challenge ACK for an
  in-window SYN on a synchronized connection (RFC 5961 4.2: cheap, one more branch in
  `input` beside rst_action), challenge ACKs not rate-limited (RFC 5961 7: needs a
  per-stack counter).
- Review 3: ids only for names not defined yet (a redefined w29 tunnel keeps NAME); the
  caller's umask kept (`CALLER_UMASK`) and given to the program (`enter --umask`, checked
  octal; applied just before the exec, after hydra-vpn's own files); `new --keep` writes the
  id before the definition; a store file that is no 16-hex id is made again.
  The reaper counts a start only until it sees a program after it (`seen`), so a connection
  goes ~6 s after its last program (was up to 26 s: the w30 check waited 30 s).

## w31-m

Wave 31 group 31-M (maintenance: docs pass, flaky tests, small TCP items, the power button,
the notes ring).
- Docs pass (e964d2ef): net-routing, updater section 3, wifi-plan, printing, bluetooth-plan,
  personality-design, steam-plan (facts only), microkernel-plan, systemd-*-units,
  tools/build-wine.sh header; headers of intel-gpu and ahci-driver main.rs,
  src/compat/linux/ns.rs and fs.rs, power.rs `reboot()`; sleep-power, remote-access,
  restart-screen, feature-gaps, nuc-fixes-w29, STATUS.md, book ch. 5 and 15 (wave-30 areas).
  Comment lines only in code files.
- net-server TCP (`tcpseq.rs` `seg_action`, `Phase`, `SegAct`, `ChallengeLimit`;
  `stack.rs` `input(seg, challenge)`, `Stack::challenge`): RFC 1337 (an RST in TIME-WAIT is
  dropped), RFC 5961 4.2 (a SYN in a synchronized state or TIME-WAIT gets a challenge ACK),
  RFC 5961 7 (challenge ACKs per stack: a random 500..1499 a second, Linux's scheme). Host
  tests in `tests/host-w30-p` (+3).
- Notes ring (`src/lx/mod.rs` `note_fschange_to`, `LAST_FSC`; `src/lx/fileh.rs`
  `kernel_changed`, `NOTES_MERGED`, "notes N (merged M)" in the summary): a change note for
  an object whose last note is still unread (above the tail) is not posted again. vfs-server
  logs `[vfs-server] notes ring: N entries lost; in it: fschange ...` on a loss
  (`svcrt::notes::census`, hydra-rt). Cause (VM): dpkg's status file in 4 KiB writes, one
  note per write: the 4096 entries were all FSCHANGE of one inode. Host test
  `repeated_changes_of_one_object_share_an_unread_note` (host-t30).
- Flaky host tests: host-t28 (dm stub state per thread), host-w28-s (URB memory budget lock
  in the tests), host-t30 (test lock in 5 lx_fileh tests), host-w22-c (the racing tests wait
  for their threads). tests/linux/pseudofs.c: number-led lines compared by form (rebuild
  esp/bin/pseudofs.elf: `gcc -O1 -w -pthread`, as the file says).
- Suite: `tools/hydra_run.py --prompt-strict`; scratch/run_suite.py (`--prompt-strict
  --prompt-timeout 900`), scratch/lead_check.sh, suite_kvm.sh, suite_kvm_x.sh count
  `== NAME rc=N` anywhere in a line (grep -o). Same arguments as before.
- Power button: new `tools/power-button/install-power-button.sh` (opt-in, not run on the
  pool); `tools/services/install-services.sh powerdevil` removes its files.
- Shared files: src/lx/mod.rs (one function and a static, `// w31-m` marked), src/lx/fileh.rs,
  hydra-rt svcrt.rs (`census`), vfs-server main.rs (`take_notes` log line). No protocol
  numbers taken; src/compat/linux/{mod,devices,chardev}.rs not touched.
- Review 1:
  - net-server TIME-WAIT now follows Linux's default (`tcp_rfc1337=0`), not RFC 1337:
    - an RST at exactly RCV.NXT ends TIME-WAIT, with no error for the app; any other RST is dropped;
    - a SYN without ACK above RCV.NXT ends it and goes to the listeners (`SegAct::Reuse`, like Linux's `TCP_TW_SYN`);
    - other SYNs get a challenge ACK.
  - Challenge ACKs are limited in two ways:
    - per connection: one per 500 ms (`conn_challenge_ok`, `TcpConn::last_challenge`, like Linux's `tcp_invalid_ratelimit`);
    - per stack: the random 500..1499 a second, now salted with a random value for each stack (`ChallengeLimit::salt`, `stack_salt`: RDRAND or a count and the TSC, hashed under the ISS secret). A program in another namespace can no longer work out this stack's allowance.
    - Linux 6.x has only the per-socket limit; its global limit is per namespace and off by default. Hydra keeps both.
  - Host tests: +2 in host-w30-p (12).
  - install-services.sh removes the power-button shortcut only once powerdevil is installed.
  - The power-button helper:
    - asks again only when the call was not delivered (UnknownObject, UnknownMethod, ServiceUnknown), never after NoReply;
    - takes `flock -n` on `$XDG_RUNTIME_DIR/hydra-power-button.lock`.
  - pseudofs: the number-form check applies only to uptime and loadavg (loadavg less than 1.0 apart); all other files are compared exactly again.
  - The host-t28 guard stub asserts that the guard is not taken while held.
  - scratch/run_suite.py writes `suite_<tag>_expected_<smp>.txt`. The new scratch/suite_count.sh counts a test without a result as a failure (used by lead_check, suite_kvm, suite_kvm_x).
- Review 2:
  - The TIME-WAIT reuse happens only where a listener covers the port (`tw_syn_action`); otherwise the SYN gets a challenge ACK and TIME-WAIT stays.
  - The reusing connection's ISS is the clock's if it is above the old SND.NXT, else SND.NXT + 65537 (`reuse_iss`, as Linux's `tcp_tw_isn`).
  - `tcp_close` of a connection that is already Closed sends nothing.
  - The allowance hash is `tcpseq::allowance_rand(key, sec, salt)`, used by stack.rs and tested directly.
  - Host tests: +3 in host-w30-p (15).
  - The power-button helper needs a usable XDG_RUNTIME_DIR (otherwise it logs and exits), and dbus-send runs with `9>&-`.
  - pseudofs: a loadavg value may also lose a digit.
  - Suite scripts:
    - suite_kvm.sh and suite_kvm_x.sh clear the old results before the chroot;
    - lead_check.sh deletes the old log and expected list before wsl and exits 1 on failed or missing tests, failed host tests, or no count;
    - suite_count.sh keeps a failure when a name is reported twice.
## w31-s

Encrypted disks: kernel keyring keys in dm-crypt (LUKS2, udisks2), AES-NI, discards (TRIM/UNMAP).
- Keyring keys: a crypt table's key may be `:<size>:logon:<desc>` or `:<size>:user:<desc>`
  (`dm/table.rs` `parse_keyring_key`, `KeyringKey`); `dm/mod.rs` build_table asks lx-sec for
  the payload with the loading task's credentials and keyrings (`lx/sec.rs` `kernel_key`,
  new `MSG_LX_KEY_PAYLOAD` 0xA00A: args as MSG_LX_PROC_KEYS, type and description in the
  window's text area, the payload back there; the window range is wiped after the copy). A
  missing, revoked or other-user key is `ENOKEY`; a size that differs from the table's is
  `EINVAL`. The status line shows the keyring name (Linux does the same).
- lx-sec: key payloads in a `Payload` newtype wiped on drop; add_key/update wipe the copied-in
  argument page (`hydra-rt` svcrt `Cx::wipe_in`); the kept-state write wipes the old half and
  reserves its buffer up front (no copies left by reallocation); `kernel_key` searches the
  caller's thread, process, session and user keyrings and returns only logon/user payloads.
- LUKS probe: `fsprobe.rs` `luks` (TYPE=crypto_LUKS, USAGE=crypto, version, UUID, LUKS2
  label); without it udisks2 called a LUKS partition "not an encrypted device". NVMe
  partition records now take `usage()` too (was always `filesystem`).
- Key lifetime: a thread keyring goes within about 2 s of its thread's end: lx-sec's
  main loop (`keys::prune_threads`, at most once a second; the loop wakes at least once a second) asks the kernel whether each
  thread-keyring owner lives (`SYS_LX_PROC_INFO` with a tid, `hydra_rt::sys::lx_thread_alive`).
  When a mapped device is removed (DM_DEV_REMOVE, or a deferred one done by the last closer,
  with the closer's uid; not one done by `retry_deferred`) the
  `cryptsetup:...` logon keys named by its crypt targets, owned by the remover's uid, are
  invalidated unless another table still names them (new `MSG_LX_KEY_DROP` 0xA00B,
  `keys::drop_volume_key`): cryptsetup 2.8.4 leaves the LUKS2 volume key in the activating
  thread's keyring, and udisksd's workers live on.
- Review 1: the first design (a kernel list of threads that made key calls and a
  thread-end note, `LX_NOTE_THREAD_EXIT`) never worked: the subscribe mask dropped the note,
  and the key calls take `lx::fast_entry`, which did not mark threads. Review 2 then found the
  fixed list could fill or leak slots (a killed thread's late key call); it is gone, with the
  note, in favour of lx-sec asking about its few thread-keyring owners (above). dm.elf
  `thread_keyring` (a key a thread put in its thread keyring is seen by it, then gone with
  ENOKEY after its end while the process lives; failed on the old kernels) and `key_storm`
  (3 x 100 threads in key calls ended by exit_group, then `thread_keyring` again);
  `SYS_LX_PROC_INFO` with a tid in arg 2 says whether that thread lives
  (`proc::thread_alive`, `hydra_rt::sys::lx_thread_alive`), lx-sec's `restore()` drops kept
  thread keyrings of dead threads; the drop at device remove skips keys another table names
  and has no administrator override; a failed discard probe is remembered as "none" only
  for EOPNOTSUPP/ENOSYS. Shared files: `src/arch/syscall.rs` (proc_info's third argument);
  `src/lx/svc.rs` is back to its original mask.
- AES-NI (`dm/aesni.rs`, new): AESENC/AESDEC/AESKEYGENASSIST/AESIMC through inline asm that
  names xmm registers only in the template (the UEFI target is soft-float: no xmm clobbers
  can be declared; every block clears xmm0-15 at its end and never blocks). XTS (4 blocks at
  a time, tweak doubling in SSE2), CBC decrypt 4-wide, CBC encrypt, ECB for ESSIV/Elephant.
  Safe because every trap/interrupt saves the full FPU state (idt.rs stubs), syscall entry
  saves the user's, and the scheduler swaps it per task; no asm block spans an IPC or a wait.
  CPUID.1 ECX bit 25 (+ SSE2); boot word `aesni=off` forces the software AES. Elephant's
  diffusers rewritten without a modulo in the inner loops (~3.5x).
- Discards: new `MSG_BLOCK_DISCARD` 0x200B (`[block, count, 0, unit]`, count 0 = ask: reply
  args[1] = most blocks per request; `EOPNOTSUPP` without; drivers that do not know it answer
  `ENOSYS`). ahci-driver: ATA DATA SET MANAGEMENT/TRIM (IDENTIFY 169 bit 0, LBA48), 64
  ranges of at most 65535 sectors per command. usb-driver: SCSI UNMAP (INQUIRY version 5+,
  RC16 LBPME, VPD B2 LBPU, VPD B0 limits; most sticks have none). Kernel `fs/blockdev.rs`
  `discard_max`/`discard` (probed at scan, cached per disk id; the pool's blocks refused
  `EBUSY`; queued write-back of the range dropped first), `compat/linux/blockdev.rs`
  BLKDISCARD on disks and partitions (was zeroes written on non-removable disks; now
  `EOPNOTSUPP` without TRIM, as Linux), BLKSECDISCARD `EOPNOTSUPP`; dm: BLKDISCARD and
  discard limits as Linux (every target must take them; crypt only with `allow_discards`).
  There is no fstrim: every block-device file system here is FUSE and vfs-server sends no
  FUSE_IOCTL (FITRIM); ZFS pool TRIM not done either.
- Shared files touched: `src/ipc/protocol.rs` (MSG_LX_KEY_PAYLOAD 0xA00A and MSG_LX_KEY_DROP
  0xA00B after LX_PROC_KEYS_TEXT_MAX; MSG_BLOCK_DISCARD 0x200B before BLOCK_READV_MAX);
  `src/compat/linux/devices.rs` (sd `block_tree` and `dm_tree`: queue/discard_granularity,
  discard_max_bytes, new discard_max_hw_bytes from the probed limits; the NVMe partition
  record's ID_FS_USAGE; marked `// w31-s`); `src/lx/mod.rs` (`proc_info`'s tid);
  `src/compat/linux/proc.rs` (`thread_alive`);
  `userland/drivers/hydra-rt/src/svcrt.rs` (`Cx::wipe_in`); `src/fs/blockdev.rs` and
  `src/lx/sec.rs` (blocks between `w31-s begin/end`); host-t28 fakes (`discard_max*`,
  `discard`, dm `discard_max_bytes`).
- Results (VM, KVM): LUKSCHK PASSED with AES-NI and without (`-cpu host,-aes`); speeds and
  details in `docs/bitlocker.md` "LUKS, AES-NI and discards".
- Tests: host `tests/host-w31-s` (FIPS-197 appendix B/C, IEEE 1619 XTS vectors 1-4 and 10,
  AES-NI = software for all 12 dm-crypt ciphers, the fallback, keyring key lines; `speed` is
  an ignored benchmark: `cargo test --release -- --ignored speed --nocapture`), host-w20-k
  (aesni included), host-t28 (discards), the LUKS probe in host-w31-s; suite `dm.elf` (keyring key from the thread keyring,
  wrong size and revoked key refused, logon key unreadable, unlink from the thread keyring); VM `tools/luks/luks-test.sh
  [aes|noaes] [luks|speed|trim|all]` (WSL root; guest side `tools/luks/luks-check.sh`, copied
  to `esp/bin/lukschk.chk`).
- Also: `tools/luks/luks-kde-test.sh` (+ `luks-kde-check.sh`, `esp/bin/lukskde.chk`): Dolphin
  with a LUKS2 stick and a LUKS1 partition, as tools/bitlocker/kde-test.sh.
## w31-g

Wave 31 group 31-G (GPU rendering on Haswell: sync files, fairness, hangs, the default
switch; the Vulkan plan; docs/intel-render-design.md §7, docs/vulkan-plan.md).
- intel-gpu (own files): `engine.rs` scheduler (tickets in 256 status-page slots at HWS
  0x800, per-context queues, classes + round robin, dependencies, ring depth 2 contended /
  8 alone, 2 s watchdog while another context waits, reset replays the innocent in-ring
  batches, drops and bans the guilty), `render.rs` (`finish_ticket`, `HangReason`),
  `selftest.rs` (`run_quick`: no hang, 50 batches), `main.rs` (EXEC deps, CTX op 3
  priority, HWS answer with the ticket table, `renderquick`, `MSG_GPU_I915_STATE`, hang and
  totals lines).
- display-server (own files): `i915.rs` sync files/syncobj descriptors, FENCE_IN/OUT,
  fence arrays, implicit sync across contexts, priorities, DMA-BUF sync-file ioctls, ban log;
  `gpu.rs` ticket slots, deps, priority; `main.rs` sync descriptors (kind 88), poll looks
  every 1 ms while one waits; `kms.rs` `Env` trait: new default methods `install_syncfile`,
  `install_syncobj`, `syncfile_slot`, `pid`, `nice` (other servers' Env impls unaffected).
- Shared file `src/ipc/protocol.rs` (w31-g-marked): `LX_OBJ_KIND_SYNCFILE = 88`,
  `MSG_GPU_I915_STATE = 0xB087` with `GPU_I915_UP/CHECKED/PASSED`; doc comments of
  `MSG_GPU_I915_EXEC`/`HWS`/`CTX`/`WAIT` (tickets, deps, priority op).
- Shared file `src/compat/linux/devices.rs`: only the comment line of
  `/etc/xdg/plasma-workspace/env/hydra-kwin-gl.sh` (the default gate writes the marker too).
- Kernel: `src/arch/igfx.rs` **`INTELRENDER_DEFAULT` (false)**, `RenderWords`,
  `render_words_with`, words `intelrender=on`/`=off` (safe mode = off), arg `renderquick`,
  host `render_offered` stub; `src/admin/gltest.rs` `default_gate`/`decide`/`gate_line`;
  `src/admin/boot.rs` calls `default_gate` after `run_if_asked`.
- Tests: `tests/host-w14-r` (+15: sync, fairness, watchdog, replay, quick check),
  `tests/host-w14-i` (+1 and one extended, words), `tests/host-t34` (igfx.rs compiled in; +1 gate test in
  `tests/admin_boot.rs`).
- To turn GPU rendering on by default: `INTELRENDER_DEFAULT = true` in `src/arch/igfx.rs`
  (and the assert in `tests/host-w14-i/src/igfx_tests.rs`).
- Review 1 (8 findings fixed): per-context ticket cap `PER_CTX_MAX` 48 + the plain classes'
  share `MAX_OUTSTANDING` 192, tickets skip busy slots, `Err::Again` = EAGAIN after 20 ms
  (Mesa's intel_ioctl repeats it; a waiter counts as contention for 50 ms); ctx_free keeps
  the image (`Grave`) until the switch away, no wait, no reset; vm_free waits for its own
  batches only (`quiesce_vm`, hang detector, 8 s); `quiesce`/`park` gone; round robin per
  class; reset reads finished tickets after GDRST, skips finished jobs; SET_DOMAIN and
  GEM_WAIT wait for every ticket of a buffer; SYNCOBJ_WAIT with an absolute deadline;
  display-server kicks the screen thread when sync files start to wait; intel-gpu looks at
  the ring and hangs after every request; `shut_down` (S3, failed start check) finishes
  every ticket and releases forcewake; banned check after make_room; gate asks for at most
  20 s in all. Tests: host-w14-r +8 (67).
- Open (cheap, not done): FENCE_OUT's descriptor is installed after the batch was queued
  (EMFILE then fails an ioctl whose batch runs: reserving needs an Env "uninstall");
  a dropped batch's fence reads as success (Linux signals -EIO on it: needs an error
  per ticket); WAIT_FOR_SUBMIT on a shared syncobj nothing submitted yet answers ETIME at
  once (a wait would hold the KMS lock the submitter needs).
- Pre-existing, not changed (review 3: the waits are fixed, see below): the KMS lock is held through GPU waits (up to 60 s in 20 ms
  slices of the driver call); a DMA-BUF descriptor's poll is always ready; check_restart
  drops the syncobjs' fences but keeps their objects and references (a leak until close);
  `Ctx.innocent` stays 0 by design (innocent batches run again; comment in engine.rs).
- Review 2 (8 findings fixed): `make_room` answers `Err::Again` at once (one prune and
  one pump; `ROOM_WAIT_US` gone), display-server sleeps 1 ms after an EAGAIN with the KMS
  lock free (`I915::backoff`, `Kms::take_i915_backoff`, main.rs `drm_call`); the slot test
  keeps its batch really waiting (fails without the skip); `forget` stops and resets the
  engine first (`stop_engine`), then finishes tickets, then frees (kept if the reset did
  not finish; `shut_down` returns whether it stopped); suspend and a new display-server
  free the shadows after the stop; the reset's guilty one is the head recorded before the
  stop (nobody if it ended), finished jobs set `ran`; `Engine::new` releases forcewake,
  the ring and its allocations on failure (`bring_up`); `wait_all` has one deadline
  (closing files keep `wait_each`, 5 s per ticket); a failed vm_free keeps the space's
  buffers (`kept_vms`, retried in `reap_closing`). Tests: host-w14-r +5 (71); model:
  `runs_on_writes`, `freed_live`, `batch_gates`.

- Review 3 (8 findings fixed): a driver restart forgets the kept spaces
  (`check_restart`: `kept_vms.clear()`); `reap_closing` retries one kept space per look
  with a non-waiting free (`I915Hw::vm_try_free`, `MSG_GPU_I915_VM` op 2, engine
  `vm_free_now`: `Err::Again` while a batch of it is in the ring), drops it on ENOENT and
  checks for a restart on other errors; `Ctx::ran` is set only when a later batch of
  another context finished (`Engine::last_done`, `note_done`; reset and `forget` clear
  it); `Engine::new` takes the forcewake request back when no acknowledgement came; the
  give-up trade-off (tickets finish even if the reset did not; display-server may free its
  own buffers then) is written in `forget` and docs/intel-render-design.md; EAGAIN (and
  EDEFER) do not count in `stats.errors`; one display-server worker backs off at a time
  (main.rs `BACKING_OFF`, the other yields); the wait_all/wait_each comments fixed.
  The pre-existing KMS-lock wait is fixed for programs' calls: GEM_WAIT, SET_DOMAIN and
  syncobj WAIT end with `kms::EDEFER` (not an errno, never reaches a program) when the
  caller can wait outside (`Env::defer_wait`, `Env::started_ns` keeps the deadline from
  the call's first run); main.rs `drm_call` waits in the driver without the lock
  (`gpu::wait_ticket`, the old `I915Dev::wait` loop) and runs the call again; a wait
  error other than ETIME (a restart) runs it once more with the old wait under the lock.
  Closing files still wait under the lock (`wait_each`, 5 s per ticket, pre-existing).
  Tests: host-w14-r +4 (75).
- Review 4 (8 findings fixed): display-server has 4 workers (`src/task/supervisor.rs`
  `display_server_args`: `workers=4`; main.rs default 4, `WORKERS`), at most workers-1
  wait outside the KMS lock (`WAITING`, held by the call's `CxEnv` until it ends; none
  left: EAGAIN at once, the worker yields). The runs again wait for the first run's
  ticket sets (`Env::kept_waits`/`keep_waits`, `I915::kept_sets`/`handed_over`; a
  restart since: none). The loop is `kms::call_with_waits` (host-tested): 20 ms slices,
  `LX_CALL_INTERRUPTED` read from the worker's page between them (EINTR), ESTALE runs
  the call again, other errors are the answer; the driver's run is taken under the lock
  (`kms::Defer::run`, `gpu::wait_ticket(t, ms, run)`). A guilty context's batch began at
  a reset, so the context before it counts as saved (`note_done(guilty)`; `start` no
  longer clears `last_done`, `forget` does). Statistics: a deferred wait counts once in
  `waits`, a run again not in `ioctls` (`Env::again`). Tests: host-w14-r +5 (80):
  vm_free_now Again, the context before a hung one, a syncobj destroyed or fenced again
  during the wait, a restart during it, the call loop with fakes; the syncobj check in
  the round-3 test asserts one outcome.

### w31-g follow-ups before intelrender can be the default (lead, review 5)
- Up to 3 deferred waiters each send back-to-back 20 ms MSG_GPU_I915_WAIT calls; intel-gpu serves one at a time, so the compositor's EXEC/cursor calls can queue ~60 ms. Poll the status page (hw.done) with short sleeps instead, calling the driver only now and then.
- intel-gpu dying during a deferred GEM_WAIT/SET_DOMAIN answers EIO/ENODEV; run it once more under the lock instead.
- The WAITING cap and its release have no host test; display-server's BACKING_OFF comment still says "the other one".
- From 31-M's review: with a full backlog a reusing SYN still ends TIME-WAIT; tcp_recv can send a window ACK from a Closed connection.
## w31-r

Wave 31 group 31-R: web remote desktop (WebRTC screen stream), `docs/webrtc-stream.md`.
- New: `tools/webrtc/` (hydra-webrtc, hydra-webrtc-session, hydra-webrtc-server, the page,
  install-webrtc.sh, make-payload.sh, nuc-install.sh, test/test_server.py, test/vm_test.py,
  test/vm-guest.sh). Nothing in the kernel, the RDP path or the shared hot files.
- Shared file touched: `.gitattributes` (`tools/webrtc/** text eol=lf`).
- PyGObject 3.56 / GStreamer 1.28.2 traps (Ubuntu 26.04), both seen as crashes in the VM:
  webrtcbin's `ice-agent` is a floating GstObject, so reading the property from Python frees
  it under webrtcbin (`keep_ref` adds the missing reference); a promise reply read through a
  temporary (`p.get_reply().get_value("offer")`) crashes in gst_sdp_message_copy (keep the
  reply in a variable).
- A viewer's new tee branch sent a RECONFIGURE upstream, and pipewiresrc disconnected from
  KWin's stream and connected again: dropped at the pad that feeds pipewiresrc (videoconvert's
  sink) once negotiated; a source pad flags itself for renegotiation before its own probes.
- GStreamer lessons for streaming a damage-driven screen: no leaky queue after the encoder
  (gaps the RTX resender never saw), key frames by time (frame counts are minutes apart), no
  videorate (it holds each frame until the next), rtcp-fb nack/pli in the RTP caps plus
  `do-nack` on the transceiver, libnice `upnp` off for LAN-only use.
- KDE's portal (xdg-desktop-portal-kde 6.6) takes NotifyPointerAxisDiscrete's steps as a
  scroll distance (1 step = 1/8 Konsole line) and ignores NotifyPointerAxis.
- webrtcbin sometimes (about 1 in 8 in the VM, never with its debug log) connects but never
  sends; the server re-starts such a viewer after 6 s through the data channel.
- Security review round 1: PAM flags 0x8001 (PAM_SILENT|PAM_DISALLOW_NULL_AUTHTOK); no
  service for an account without a password (`passwd -S`, checked at start, each login and
  every 60 s; an /etc/shadow change ends all sessions); per-address login limit plus a slow
  global throttle that lets known addresses through, a bounded PAM queue (429); 32
  connections at most and 30 s per request; log lines rate-limited and the log capped at
  1 MiB (one old copy); the portal permission is granted only around Start (KDE keeps the
  session working after it is deleted, checked in the VM).
- Security review round 2: the global login throttle takes turns per address key (a line;
  only the front gets the next try; a busy refusal gives the try back); tries being checked
  count against the limit; known addresses count by their full address; 4 of the 32
  connections kept for known addresses; the answer's SDP: control characters refused, lines
  stripped, candidates matched by a strict RFC 8839 regex, the same kept lines fed to
  add-ice-candidate; the portal start keeps its half-built session local and defers stops
  asked for meanwhile (Portal requests pump the main loop); the token is checked again under
  the viewers' lock; the idle time counts from the last viewer leaving; viewers of a login
  past 12 h dropped; the server and the session script take hydra-webrtc.log.lock to rotate.
- Security review round 3: "a= candidate:" lines (GstSdp skips the space) filtered too,
  the candidate regex ASCII only; a password that is not UTF-8 text or holds NUL is a 400
  before the limits, and only a busy refusal gives a try back (errors count as failures);
  all link-local addresses share one place in the login line, a place silent for 15 s holds
  no one up, 1024 places per class; the 429 says when to try again.

### w31-r follow-ups (lead, review 4)
- The 429 says "try again in about N s" with N >= 20, but the place is only kept while the user retries within 15 s: under a constant fe80 flood a user retrying every 20-30 s never gets a turn. Tell the user to retry every 10 s, or let the page retry by itself.
- 1024 private addresses of one class that ask only while no try is free hold that class's places without spending tries; new users of the class are refused meanwhile.

## w31-q

Wave 31 group 31-Q: Steam stage S4 (Proton, Windows games), `/dev/ntsync`.

- `/dev/ntsync` (misc 10:125, mode 0666): `src/compat/linux/ntsync_core.rs` (the object and
  wait state machine, no kernel types; host tests `tests/host-w31-q`, 26) and
  `src/compat/linux/ntsync.rs` (the device: ioctls of `linux/ntsync.h`, written from the uAPI
  header and Documentation/userspace-api/ntsync.rst, no Linux driver code). Signalling is
  done on the waker's side like Linux: a release/set/unlock/kill hands objects to waiters in
  FIFO order, wait-all waiters first, all under the instance lock, so a wait-all takes its
  objects atomically; each waiter sleeps on its own WaitQueue. Abandoned mutexes (MUTEX_KILL)
  give EOWNERDEAD; alert = index count; REALTIME timeouts converted through the RTC offset.
  Log: `[ntsync] instance N opened by pid P` and on close `... closed: W waits, S slept`.
- Shared files touched: `chardev.rs` (trait default `ntsync_obj()`; `open()` arm for minor
  125), `mod.rs` (`pub mod ntsync; pub mod ntsync_core;`), `devices.rs` (`ntsync_node`:
  /dev node, /sys/devices/virtual/misc/ntsync, /sys/dev/char/10:125, /sys/class/misc link),
  `tests/host-t28` (ntsync stub), `tests/host-t30` (alloc_fd_limit, limits::nofile_of stubs).
- RLIMIT_NOFILE bug (found with Wine: wineserver "recvmsg: Too many open files", Windows
  programs killed): descriptors a service installs for its client (SCM_RIGHTS through
  lx-ipc `LX_OBJ_GIVE`, `LX_OBJ_INSTALL`, lx-proc snapshots, vfs-server `LX_FH_INSTALL`) were
  capped by the service's own soft limit (1024), not the client's. Now
  `FdTable::alloc_fd_limit` (`src/fs/fd.rs`) with `limits::nofile_of(client)`
  (`src/compat/linux/limits.rs`) in `src/lx/{obj,procsnap,fileh}.rs`; the limit is read
  before the fd table lock. VM test `tests/linux/nofile_test.c` (fds above 2000 by open,
  socketpair, SCM_RIGHTS and ntsync; EMFILE at the soft limit). The hard limit 524288 is
  the wave-16 default (`NOFILE_HARD`).
- Steam Linux Runtime 4 (pressure-vessel) needed two path fixes, both found by strace in the
  VM and checked against Linux 5.15 with `tests/linux/opath_test.c`:
  - O_PATH: Linux's open/openat keep only O_CLOEXEC, O_DIRECTORY and O_NOFOLLOW beside
    O_PATH (capsule-capture-libs opens directories `O_RDWR | O_PATH | O_DIRECTORY`; Hydra
    said EISDIR). Masked in vfs-server `calls/open.rs`, lx-proc `procfs/path.rs`
    (`open_flags`), kernel `vfs::open_path` (`opath_flags`); openat2 refuses the extra flags
    (EINVAL, `recent.rs`).
  - readlinkat(fd, "") reads the link an `O_PATH | O_NOFOLLOW` descriptor is (ENOENT for
    another file): vfs-server `calls/stat.rs` `readlink`, kernel `vfs::readlink_at`.
    pressure-vessel said `"/lib64" is not a directory (type 0o120000)`.
  - rename, link, symlink, mkdir, rmdir, unlink, mknod (and their `*at` forms) with a path
    through the caller's *own*
    `/proc/{self,thread-self,<pid>}/fd/N/rest` are made again as the `*at` call relative to
    descriptor N (`src/compat/linux/magic2.rs`, hooked in `mod.rs`
    `dispatch_linux_syscall` before `lx::forward`; `lx::fast_entry` (`src/lx/mod.rs`) sends
    these numbers (`magic2::NUMBERS`, 14) to the locked path; rule host-tested in `tests/host-w31-q`).
    vfs-server saw `/proc` for one side and said EXDEV: pressure-vessel's `Unable to rename
    "/proc/self/fd/22/from-host/bin/pressure-vessel-unruntime.T4F903" ...: Invalid
    cross-device link`.
- Proton's Wine: every child process died at its first syscall (`SIGSYS ... si_syscall=
  __NR_arch_prctl` in strace; Wine: `Couldn't start services.exe: error 731`). Proton's ntdll
  installs a seccomp filter that allows syscalls from above 0x7000_0000_0000 only (and the
  old preloader range); its `wine-preloader` is a static PIE (ET_DYN, vaddr 0, no
  PT_INTERP), which Linux loads in the mmap area (high) but Hydra loaded at PIE_BASE
  (0x5555_5555_4000). `src/task/exec.rs`: a PIE without an interpreter is mapped like an
  interpreter (top-down mmap area); PIEs with PT_INTERP stay at PIE_BASE.
- Proton's 32-bit programs (WoW64) then looped forever on `c0000005 at ntdll.so+0x49a8c`
  (`mov %edx,%fs`, edx 0xfffb): a 64-bit program's `int $0x80` (Wine's
  `set_thread_area(-1)` for the 32-bit %fs selector) was refused with ENOSYS for any task
  with a seccomp filter, and Proton's children inherit its filter. `ldt::int80` now lets
  the filters judge it as Linux does (AUDIT_ARCH_I386, the whole 64-bit IP:
  `seccomp::check_ia32`/`ia32_data` take a u64 IP); the first failures are logged
  (`[linux] int $0x80 call N ... of a 64-bit program at ...`). Host test
  `int80_under_seccomp_filter` (host-t29). Touches `src/arch/idt.rs` (one call line).
  Such a trapped call's SIGSYS reports `si_arch` AUDIT_ARCH_I386 (`SigSender::arch`,
  `proc::force_seccomp_sigsys_i386`).
- Review round 1:
  - A thread killed (retired) while asleep in an ntsync wait was set dead where it sat: its
    waiter entry stayed (the next set/unlock went to it and was lost, a mutex could end up
    owned by it) and the descriptors its wait held leaked with the instance. The wait now
    sleeps with `task::wait::wait_ns_unwinding` (marked `lx_wait` in the lock it blocks
    in), `retire_task` wakes such a task (also from `Sleeping`), and the wait loop leaves
    on `current_retired()`, cancelling its entry. `ntsync_test` `t_killed_waiter`.
  - A static PIE's brk starts at PIE_BASE (Linux: ELF_ET_DYN_BASE), not just below the stack.
  - magic2 redirects only when `/proc` at the caller's root is procfs (`statfs` f_type).
  - tools/steam/proton-build: Proton commit and SDK manifest digest pinned, python3 -I,
    whiteouts kept inside the root, meant for a disposable WSL instance; install-proton.sh
    unpacks the runtime and copies Proton aside and moves them into place.
- Review round 2: `t_killed_waiter` passed without the fix (SIGKILL of a single-threaded
  process wakes the sleeper through its signal); `t_retired_thread_waiter` has the waiter a
  second thread, ended by its process's exit_group and by an execve (de_thread), which only
  the retire wakes. With `Sleeping` taken out of `retire_task`'s wake it fails (the event
  lost, the mutex owned 7/1, the instance never closed); with it, it passes. The wake also
  clears `event_wait`/`wake_ns`. pull-sdk.sh says plainly that GNU tar writes through
  symbolic links already in the root (the whiteouts are confined, the extraction is not):
  disposable instance only; its layer markers name the image digest; install-proton.sh
  removes its temporary directory on failure.
- Tools: `tools/steam/install-proton.sh` (SLR4 from repo.steampowered.com, SHA-256 checked;
  Proton from a directory; `/usr/local/bin/hydra-proton`), `tools/steam/s4-test.sh`,
  `tools/steam/wintests/` (our own GPL-3.0 D3D9/D3D11 demos and synctest, mingw-w64).
