# NUC fixes, wave 30 (group 30-N)

Follow-ups from the NUC session of 2026-12-29/30 and items left open by wave 29. For each:
the root cause, what the tests prove (host, VM) and what only the NUC can show, and what the
NUC needs (boot files only, or a pool-side script).

## 1. hydra-trial status on records from before wave 29 (7c35132e)

**Root cause (proven by test).** An arming written by hydra-trial older than wave 29 has no
`boot=` on its install/reboot line, and its trial boot wrote an old-format `trial up` line
(no `boot=`) and no per-boot record. The per-boot records begin later (on the NUC: the first
boot after `w29n-nuc-install.sh`, a normal boot). `status` judged the old arming by the first
boot record after it, which is a later boot and not the boot after the arming.

**Fix.** An arming without `boot=` whose first later boot record is not itself a trial is
read as the old records say: an old-format `trial up` line before the first boot record gives
`last trial: REACHED sshd or the login screen (...; an old-format record: the arming at ...
UTC is from before per-boot records)`. With no such line the output is `last trial: UNKNOWN:
the arming at ... is from before per-boot records (hydra-trial older than wave 29) and no
trial up line follows it; the boot records begin later (first: ...)`, plus the still-armed
line when BootNext still points at the trial. A trial=1 first record and every arming with
`boot=` are judged as before.

**Test.** `tools/remote/test/test_hydra_trial.py` (21 tests). The new
`test_nuc_2026_12_29_old_records_before_install` covers REACHED (old format), UNKNOWN, a
trial=1 first boot, and a new arming after old records. The fixtures' armings now carry
`boot=`, as the current script writes them.

**NUC.** Pool-side: hydra-trial is in `/usr/local/sbin` on the pool (the usual
`install-services.sh`/`nuc-stage-bin.sh` copy from `tools/remote/root`). No boot files.

## 2. e1000 (PCH, I217/I218): the power items left by 29-N

Ported only from FreeBSD's BSD-3-Clause e1000 shared code (`sys/dev/e1000/e1000_ich8lan.c`).
The notice is in `src/main.rs` and in the new `src/pchnvm.rs`, and
`userland/drivers/e1000-driver/THIRD-PARTY.md` lists each function. No Linux e1000e code is
used. The resume path that works on the NUC (5/5 S3 cycles with the receive path back) is
unchanged except for the additions below, each behind the existing checks, with the register
logging kept.

- **Proxy ("Disable Proxy" of `e1000_resume_workarounds_pchlan`).** Without management
  firmware, after the I217_MEMPWR write, `I217_PROXY_CTRL` (`BM_PHY_REG(800, 70)`) = 0. Page
  800 is the wake-up page: it is reached by the shared code's wake-up register access
  (`e1000_enable/disable_phy_wakeup_reg_access_bm`, `e1000_access_phy_wakeup_reg_bm`: page
  769 reg 17 enable bit, page 800, address opcode 0x11, data opcode 0x12), now
  `Nic::wuc_phy`. Log: the `resume (PCH): ...` line has `PROXY_CTRL 0 (written)`,
  `not written (page 800 not reached)`, or `(firmware, or no MEMPWR)`.
- **ULP enable at suspend.** Not applicable. The shared code enables ULP at suspend only for
  wake-on-LAN (FreeBSD `em_enable_wakeup`/`e1000_enable_ulp_lpt_lp` with `wufc != 0`).
  Hydra arms no wake-up, so as there nothing is done. ULP *disable* at resume was already
  ported (29-N).
- **`e1000_sw_lcd_config_ich8lan` (needs BAR1).** The NVM's GbE region is now readable
  through BAR1's flash registers (`src/pchnvm.rs`: `e1000_init_nvm_params_ich8lan`, the bank
  detect, `e1000_read_nvm_ich8lan` and the flash-cycle functions; read only, the driver
  never writes the NVM). The supervisor maps BAR1 (4 KiB) for the PCH model when BAR0 is
  32-bit and BAR1 page-aligned (`bar1=` argument). At start:
  `[e1000-driver] NVM flash (BAR1): GbE region at 0x..., N words a bank, bank B valid;
  FEXTNVM.SW_CONFIG on|off, extended configuration N entr(ies)`.
  29-N skips the PHY reset when SW_CONFIG is set and the NVM has an extended configuration.
  That stays the default, and the log now gives the region's size: `no PHY reset (FEXTNVM.
  SW_CONFIG with an NVM extended configuration: the NVM region has N PHY register write(s);
  boot word e1000lcd=on loads it)`. With the boot word `e1000lcd=on` (`\hydra\options.txt`)
  the PHY is reset and the configuration loaded as the shared code does (the SMBus address,
  `e1000_write_smbus_addr`, the LED configuration and the region's PHY writes, under the
  semaphore): `PHY reset, NVM extended configuration: N of N PHY register write(s) done`.
  Opt-in, because the reset path is what changed behaviour on the NUC before.
- **Noted, not changed.** `__e1000_write_phy_reg_hv` maps page 768 to page-select 0. The
  driver's `hv_phy` writes `768 << 5` for its existing HV registers (`HV_OEM_BITS`). The new
  code (`hv_phy_sc`) follows the shared code. The old path works on the NUC and was left
  alone.

**Tests.** Host: `tests/host-w29-n` (19 tests, 4 new). A fake flash with W1C status bits
covers the region and bank, word reads, an FCERR retry, and the extended-configuration walk.
The VM's e1000 is an 82540EM (not PCH): the VM suite only proves the 8254x path is
unchanged. **Only the NUC can show** the BAR1 reads, the proxy write and the LCD load.

**NUC.** Boot files: `e1000-driver` and the kernel (supervisor: BAR1 grant). Optional boot
word `e1000lcd=on`.

## 3. UAC2 card 1: announced by the kernel, skipped by the service

**Root cause (from the code, docs/usbfs.md section 2).** The kernel's `audio_card` picks card
1 with `uac::pick`, but for UAC2 it cannot read the rates (a class request on the
AudioControl interface, which only the sound service claims). It took a UAC2 device as
usable while the service, which reads the rates, skipped it when the rates could not be read
or none were usable. So card 1 was announced (udev, `/proc/asound/cards`) and opening it
played on the next device or failed with `ENODEV`.

**Fix.** The service reports each UAC2 device's reading to the kernel
(`LX_OBJ_SND`/`LX_SND_USB_RATES`, handle and rate mask with a READ bit; empty = could not
be read). `audio_card` applies the readings before `uac::pick` (`uac::apply_reports`). When
a reading changes card 1, the kernel logs `[usbfs] card 1: the sound service's reading of
device N changes it (..)` and announces the card again. The service probes at its start
(card 1's plug flag starts set) and on every plug change. Readings of devices that are gone
are dropped, and a new usb-driver drops all.

**Tests.** Host: `tests/host-w28-s` (38 tests). The new
`uac2_readings_make_the_kernels_card_1_the_services` covers a device left out, a device
given its read rates, and the next device becoming card 1. VM: the suite's `usbfs_test
audio` (QEMU's usb-audio is UAC1, unchanged path). No UAC2 device in QEMU: **the UAC2 path
is host-tested only.**

**NUC.** Boot files: kernel + sound-server.

## 4. No pool write while the machine sleeps

**Root cause (from the code).** The sleep path committed the pool, then suspended the
drivers. zfs-server kept serving: a Linux `fsync`/`sync` before the CPUs were parked, the txg
daemon's `FS_SYNC_IF_DIRTY`, or the intent log's full-log commit could start a commit after
"the last sync". That commit could even run while AHCI was being suspended or before it was
resumed.

**Fix.** `FS_SLEEP_HOLD` (0x3128) commits and holds. From then on every commit is refused
with EAGAIN while changes are pending (`ZfsServer::sync`), `FS_SYNC_IF_DIRTY` does nothing,
and the intent log's own commits (log full, dirty-block threshold) wait too: the log keeps describing the changes since the held commit. A change that no longer fits in the log while held turns the log off until the next commit, as a failed commit does: the change is then in RAM only until the release. The kernel's `ZfsClient::sync` waits 20 ms outside the
server's window and asks again (up to 190 s), so a Linux `sync` blocks until the wake.
`finish()` sends `FS_SLEEP_RELEASE` (0x3129) first, which commits the waited changes as the
next TXG. A hold never released ends after 180 s (logged). Only the kernel may send the two
requests (vfs-server gets -1). Writes outside the pool (the boot log on the ESP) are not
held. docs/sleep-power.md section 2, step 2.

**Tests.** Host: `tests/host-w8-z` (41 tests, 2 new). A hold leaves the RAM disk
byte-identical through syncs, and the release commits as TXG N+1. A kill during a hold loses
nothing (replay from the log). An unreleased hold expires. VM: `tests/sleep/vm-sleep.sh
w30pool` (QEMU/KVM, q35, 2 CPUs). A Linux loop appends to a pool file and fsyncs it every
~0.1 s through 2 cycles. Cycle 1 is a normal sleep: held at TXG #N, released at #N (nothing
pending). Cycle 2 has the disk's suspend 4 s late (`slowsuspend=ahci_driver:4000`): held at
#102665, the writer's fsync refused 193 times (one fsync, retried every 20 ms for ~4 s),
released as #102666 = N+1. So no TXG reached the disk in between. Run 6 gave #102655, 196
refusals and #102656. The writer's longest gap was ~9 s (the sleep), and every line was there.
The shell mode (2 cycles) and the suite passed as before. An earlier version of the test used
`sync(2)`, which also flushes the block devices (`blockdev::flush_all`, a queued call to the
disk driver). With the disk's suspend 4 s late, the writer sometimes waited there with
nothing pending on the pool, so 0 refusals, still TXG N at the release. The test now uses
fsync.

**NUC.** Boot files: kernel + zfs-server.

## 5. /proc/PID/stat page faults (fields 10-13) and getrusage

**Root cause.** No fault was counted: the kernel had no per-task counter, and lx-proc printed
0.

**Fix.** A per-CPU counter (`task::CURRENT_FAULTS`, all and major) is counted in the #PF path
(every resolved fault) and in `vm.rs` (the pages faulted ahead). It is drained into the
outgoing task's `Tcb.faults` at the context switch and at exit. Major faults are page-ins
that had to read the backing file (a read-ahead of a page not cached). The process view sums
the live threads, the exited threads (`dead_faults`) and the waited-for children
(`child_faults`). `LxTaskInfo` gets a `faults` tail after `caps`, given only to callers that
set bit 60 (`LX_INFO_TASK_FAULTS`), so an old lx-proc gets the bit-61 layout. A new lx-proc
on an old kernel asks again without the bit. `getrusage` fills `ru_minflt`/`ru_majflt`
(SELF, THREAD, CHILDREN).

**Tests.** `tests/linux/faultcount_test.c` (`esp/bin/faultcount.elf`, in `run_suite.py`).
256 pages touched give a minflt delta of at least 256 in `/proc/self/stat` and in
`RUSAGE_SELF`/`RUSAGE_THREAD`. It also checks the thread's own `task/TID/stat`, that an
exited thread's faults are kept, and that a waited child's 512 pages show in `cminflt` and
`RUSAGE_CHILDREN`. majflt is info only. Host: `tests/host-w7-40` (the layout and versions).
VM (suite and `vm-sleep.sh w30pool`): `minflt 170 -> 499` (+329 for 256 pages: the stat
read's own faults too), RUSAGE_SELF +257, RUSAGE_THREAD +259, task stat +260, the exited
thread's kept, `cminflt 0 -> 524` for the child's 512 pages, a 512-page file mapping gave
minflt +480 and majflt +32 (the read-ins). `FAULTCOUNT PASS: 0 failure(s)`.

**NUC.** Boot files: kernel + lx-proc (+ `faultcount.elf` in esp/bin).

## Review round 1

- **A hold outliving a given-up sleep (bug).** `commit_pool` gave up after 30 s while its
  task could still be in the cache flush; that task then took a hold nobody released (no
  commit for up to 180 s, and a power-off in that window waited only 30 s). Now each
  sleep's commit has a number (`COMMIT_GEN`); a sleep that gives up marks it
  (`ABANDONED_GEN`); the task checks before the hold (then only a plain commit: `[sleep]
  the given-up sleep's pool commit: a plain commit, no hold`) and after it (it releases its
  own hold: `... hold (TXG #N) released by its commit`); no new sleep starts while an
  earlier commit task runs. Power-off and restart (`ZfsClient::sync_final`) always send
  `FS_SLEEP_RELEASE` first (`[power] the pool was still held (a sleep's hold): released,
  TXG #N`; without a hold zfs-server answers 0). Test words `slowcommit=MS` and `keephold`;
  VM `tests/sleep/vm-sleep.sh w30hold`: (a) `slowcommit=35000`: given up at 30 s,
  `pool release: no hold (it had ended)`, at 35 s `the given-up sleep's pool commit: a plain
  commit, no hold`, a shell write+sync right after took ~4 s; (b) `keephold`, a Linux file
  write, the shell's `poweroff`: `[zfs-server] sleep hold released: ... committed as TXG
  #102521`, `[power] the pool was still held (a sleep's hold): released, TXG #102521`,
  `[power] Powering off.`. (While a hold is stuck, every fsync waits: `sudo` too, which
  syncs its timestamp file; hence the shell's poweroff in the test.)
- **Dirty data while held.** Writes are refused with EAGAIN once the dirty data reaches
  `HELD_DIRTY_FACTOR` (4) times `DIRTY_SYNC_THRESHOLD` while held; the kernel's
  `ZfsServer::write` gives its window back and asks again every 20 ms (≤ 190 s), vfs-server's
  FUSE-internal write likewise. The release line counts them (`N write(s) waited for the
  dirty-data cap`).
- **Snapshot while held:** EAGAIN before anything changes.
- **e1000 `wuc_phy`:** the wake-up enable register is restored after every failed step from
  the enable write on (also when selecting page 800 fails).
- **Fault counts:** the exited threads' counts are read under the scheduler's lock (a
  thread's exit moves them there under that lock), a retired thread still running elsewhere
  is no longer counted twice, and `getrusage` reads this CPU's pending counts with
  interrupts off (no task switch between the two reads).
- **UAC2:** a refused AudioControl claim (libusb holding it) is not reported as a reading.

## Review round 2

- **The intent log while held:** a write also waits (EAGAIN) when the log's generation
  has less room than the write plus 256 KiB (`HELD_LOG_MARGIN`): writes never fill the
  log while held (review 3: setxattr values wait the same way; other small records share
  the margin), so it never switches off and a zfs-server kill during a hold loses no
  acknowledged write (host test `a_held_write_waits_before_the_log_would_switch_off`,
  through the FS_WRITE path: more than 16 MiB taken, then EAGAIN, the log on, a kill and
  replay give every acknowledged byte back). A release without a hold commits nothing.
- **A killed writer:** the kernel's wait ends when SIGKILL is pending (EINTR, or the part
  written).
- **The caller's buffer after a wait:** copied chunk by chunk with the user-copy routine
  (an unmapped buffer is EFAULT, not a kernel-mode fault; NOTES.md "w30-n" review 2).
- **e1000 `wuc_phy`:** register 17 is restored only when page 769 was selected again.

## Review round 3

- **Kernel buffers on the late higher-half path:** the write retry tells a caller's buffer
  from a kernel one with `vm::is_user_range` (the heap sits at its identity address there,
  below the old `0x8000_0000_0000` line), so an mmap write-back is not lost to EFAULT.
- **EFAULT** now reads "Bad address" in the I/O error table; **writev** stops after a short
  write; **setxattr** values wait while held like writes do.
- **The release line** counts refused write requests (each retry, for the dirty-data cap
  or the log margin).
- Host tests: the kernel retry loop (three EAGAINs, then the write; a fatal signal ends it
  with EINTR); the restarted-server test resets the hold first.
