# Sleep (suspend to RAM, ACPI S3) and idle blanking

Wave 26, group 26-P. Before this wave Hydra could only power off and restart (docs/feature-gaps.md
§4). This document is the design of suspend to RAM and what was built from it: the kernel's
S3 path, the driver protocol, logind's `Suspend` (KDE's Sleep entry and `systemctl suspend`),
and idle blanking. The VM test is `tests/sleep/vm-sleep.sh`; its numbers are at the end.

Files: `src/arch/sleep.rs` (the sleep, kernel only), `src/arch/acpi_s5.rs` (its plain logic,
host-tested in `tests/host-w26-p`), `src/arch/smp.rs` (parking and restarting the other CPUs),
`src/arch/{power,pit,rtc,gdt,iommu,mouse}.rs` (small additions), the drivers under
`userland/drivers/*`, `userland/hydra-logind/hydra-logind.c` (Inhibit, Suspend).

## 1. Triggers

| Who | Path |
|---|---|
| KDE's Sleep entry (application launcher, the Leave screen) | libkworkspace asks logind `CanSuspend` (the entry shows on "yes"), then calls `Suspend(true)` |
| `systemctl suspend` | systemctl calls logind's `SuspendWithFlags` |
| `busctl`/`dbus-send ... Suspend` | the same logind method |
| Hydra shell `suspend [fail=DRIVER] [nos3]` | the admin call `ADMIN_POWER` with `POWER_SUSPEND` (3) |

logind enters the sleep with Hydra's `reboot(2)` command `0x48595300` (`CMD_HYDRA_SUSPEND`,
`src/compat/linux/process.rs`); the fourth argument is a string of test words (below). The
call returns after the wake: 0, or `-EBUSY` (a driver refused, a CPU did not park: the sleep
was given up and everything runs on), `-EOPNOTSUPP` (no S3 on this machine) or `-EIO` (the
pool could not be committed). The word `probe` only asks whether S3 is possible: logind's
`CanSuspend` answers "na" when it is not.

Test words (`acpi_s5::SleepOptions`, also the shell command's arguments; logind reads them
from `/run/hydra/sleep-words` when that file is root's and not writable by others):

- `fail=NAME`: driver NAME (a supervisor name such as `ahci_driver`) is asked to refuse its
  suspend: the abort path's test.
- `nos3`: everything but S3 itself (drivers suspended and resumed, the other CPUs parked and
  started again), as Linux's `pm_test=platform`.
- `probe`: no sleep; 0 when S3 is possible.

## 2. The kernel's sleep, step by step

`arch::sleep::suspend` starts a kernel task "sleep" at real-time priority, pinned to CPU 0
(the scheduler's `can_run` keeps it there), and waits for it. The task (`run`):

1. **The watchdog is held** (`supervisor::SLEEP_HOLD`): no heartbeat sweep while a driver may
   hold a request until the wake. The hardware watchdog's feeder sees sweeps as usual.
2. **The pool is committed and held** (`ZfsClient::sleep_hold`: `FS_SLEEP_HOLD`, at most
   30 s; a failure gives up with `-EIO`; a zfs-server without the request: a plain commit).
   logind syncs the Linux side's files before it calls the kernel. (w30-n) From this
   commit until the wake **no pool write reaches the disk**: zfs-server's `sleephold`
   refuses every commit (`EAGAIN`; the kernel's `ZfsClient::sync` waits outside the
   server's window and asks again, so an `fsync` or `sync` in a Linux program that still
   runs until the CPUs are parked blocks until the wake), its txg daemon's
   `FS_SYNC_IF_DIRTY` does nothing, and the intent log's full-log commit is put off (the
   log is kept RAM, not disk). `finish()` releases the hold first (`FS_SLEEP_RELEASE`, a
   task `sleep-release`, ≤ 30 s): the waited changes are committed as the next TXG. A
   hold never released ends by itself after 180 s (`SLEEP_HOLD_MAX_S`, logged). Logs:
   `[sleep] pool committed (TXG #N) and held: no pool write until the wake`,
   `[zfs-server] sleep hold: committed TXG #N, ...`, `[zfs-server] sleep hold released: K commit
   request(s) refused meanwhile, the changes meanwhile committed as TXG #N+1`, `[sleep] pool released
   (TXG #M)`. Writes outside the pool (the boot log on the ESP, the next step) are not
   held. **Data written after this commit** is in RAM (and in the kept intent log) only
   until the commit after the wake: a machine that never wakes (power lost in S3, a failed
   resume and a long press of the power button) loses it, as it would lose anything
   written after the last commit on a crash.
3. **The drivers are suspended**, one by one, in this order (`acpi_s5::suspend_order`):
   the USB function drivers (Bluetooth, Wi-Fi, USB network) first because they work through
   the USB driver, then network, sound, the display, the USB host driver, and the disks last.
   Each gets `MSG_POWER_SUSPEND` and has its time limit to answer `MSG_POWER_REPLY [0]`
   (section 3: 25 s for AHCI, 27 s for NVMe, 15 s for the others).
4. **The other CPUs are parked** (`smp::park_others`): `PARK` is set, the scheduler gives them
   only their idle task, the idle loop calls `park_this_cpu`: interrupts off, TLB requests
   served, `LIVE` cleared (shootdowns no longer wait for it), LAPIC timer masked, `wbinvd`,
   `hlt` for good. 2 s at most, else the sleep is given up.
5. **The platform, interrupts off** (`platform_sleep`):
   - saved: the PIC masks and edge/level registers, the boot CPU's LAPIC registers, the MTRRs,
     the configuration space of every PCI function (all 256 buses: header, capabilities,
     the MSI-X tables below 4 GiB), QEMU's Bochs display mode (DISPI registers);
   - the screen is cleared to black (`video::console::blank_for_sleep`: the firmware's
     framebuffer), so that it wakes showing nothing of the session (review 1);
   - bus mastering is turned off on every function but bridges (`acpi_s5::sleep_command`):
     a driver that missed the protocol still cannot DMA;
   - the CPU state (`save_cpu`: CR0/3/4, EFER, PAT, XCR0, FS/GS/kernel GS bases, the
     SYSCALL MSRs, TSC_AUX) and the callee-saved registers (`hydra_s3_save`);
   - the waking code: the AP trampoline (`smp::prepare_wake`, two pages below 1 MiB, always
     allocated now) with `hydra_s3_wake` as its 64-bit entry and a 16 KiB wake stack;
   - ACPI mode (`power::acpi_mode`: SMI_CMD ← ACPI_ENABLE, wait for SCI_EN), the FACS waking
     vector (32-bit field; the 64-bit one cleared), PM1 status cleared, the power button's
     enable bit set, GPE0 status cleared;
   - `wbinvd`, then PM1a/PM1b control: SLP_TYP from `\_S3` (the first named package in the
     DSDT, `acpi_s5::sleep_types`), then SLP_EN.
6. **The wake.** The firmware starts at the waking vector in real mode
   (CS = vector >> 4). The trampoline goes to long mode with a copy of the kernel's top page
   table, as for an AP at boot, and calls `hydra_s3_wake`: the GS base first (per-CPU data),
   then `s3_restore` (EFER, PAT, CR4, XCR0, CR0, the GDT with the TSS's busy bit cleared
   (`acpi_s5::tss_not_busy`, `gdt::reload_after_sleep`), the IDT, the MSRs, CR3), then the
   saved registers: `hydra_s3_save` returns 1 and `platform_sleep` goes on.
7. **The platform again:** LAPIC registers (xAPIC mode again: `smp::after_wake_bsp`), the
   boot CPU's MTRRs (set again if the firmware left others), the clock (section 4), the PIC
   (the SCI's line kept masked: the SCI is not delivered; since wave 30 the kernel's "acpi"
   task polls the power button instead, `docs/aml.md` section 6) and PIT, PM1a/PM1b and GPE0/GPE1 status
   cleared, the wall clock, **the IOMMU** (section 5) **before** PCI configuration (bridges
   first, D0, the header dwords 0x3C down to 0x10, then 0x0C, the PCIe control registers,
   MSI, the command register, the MSI-X entries and control): bus mastering comes back only
   with translation on; if the IOMMU does not resume, every device but bridges stays without
   bus mastering (a loud `[sleep] IOMMU did not resume` line; never DMA untranslated). Then
   the Bochs mode, EHCI hand-off, PS/2 keyboard and mouse. **Nothing is printed before PCI is back**: the
   kernel console draws into the display's memory BAR, whose decoding S3 turned off; in the
   VM each write to it trapped and one log line cost 20 s.
8. **The other CPUs are started again** (`smp::resume_aps`): INIT-SIPI into
   `ap_resume_main` on each CPU's saved idle stack: first its time stamp counter is set to
   the boot CPU's (section 5), then CR4/XSAVE/CR0, the MTRRs, PAT, GDT/TSS, IDT,
   `syscall::init`, x2APIC, LAPIC registers and timer, then its idle task.
9. **The drivers are resumed** in the opposite order (section 3); the display server is
   asked to draw its whole picture again (`ipc::screen::redraw_after_sleep`: the screen
   generation moves on, the state stays "shown", so the kernel console is never put on the
   screen of a locked machine). When logind said the screen locker had not confirmed the lock
   (the word `unlocked`, section 6), nothing is asked: the screen stays black until the
   session draws a new picture, or 5 s at most (review 2: then it is asked all the same,
   `screen::redraw_later`, so the screen never stays black for good). When S3 failed after
   the screen was blanked, the picture is asked for again too. (Review 2: timers on the
   wall clock and `CLOCK_BOOTTIME` work their deadlines out again (section 4) as soon as
   the other CPUs run, before the drivers' resume, not seconds after it.) The phase goes back to running, the watchdog's counters start over, and one line sums it up:
   `[sleep] RESUMED N: to sleep X ms (...); firmware's wake F ms, back in B ms (...); asleep S s`.

What runs where during the sleep: user programs keep their state in RAM; nothing is
stopped or frozen as Linux's freezer does: all CPUs but the boot one are parked and the
boot one runs only the sleep task with interrupts off, so no program runs. Timers that were
due during the sleep fire after it (on the monotonic clock they were not due yet; see below).

## 3. The driver protocol

Messages (`src/ipc/protocol.rs`, range 0x6A0x): `MSG_POWER_SUSPEND [test, delay]`,
`MSG_POWER_RESUME`, both answered with `MSG_POWER_REPLY [status]`. `SYS_POWER` (88):
`POWER_OP_STATE` (the phase: running, suspending, resuming; and the count of sleeps) and
`POWER_OP_WAIT` (waits while the phase is "suspending", at most 120 s).

A driver's suspend stops its device's DMA and interrupts before it answers 0. It may refuse
with a negative errno (its device is busy, or a disk's cache flush failed: -EIO; the test
codes in `args[0]`: 1 every driver refuses with -16 (`fail=NAME`), 2 the disk drivers act as
if their first cache flush failed (`flushfail=NAME`); `args[1]`: the AHCI driver waits that
many ms before it suspends (`slowsuspend=NAME:MS`, the late-answer test)). The kernel's
decision (`acpi_s5::sleep_goes_on`):

| Answer | The sleep |
|---|---|
| suspended (0) | goes on |
| refused, or no answer in its time limit | **is given up**: the drivers already suspended are resumed, `-EBUSY`, logged as `[sleep] ABORTED: NAME did not suspend (...)`; a driver that did not answer gets its resume too (below) |
| an unknown label (an old driver) | goes on only for a driver without DMA of its own (the USB function drivers); for any other it is given up: never asleep with DMA running |

**Requests while suspended.** The kernel does not hold requests back (a gate in the IPC path
deadlocked against the hand-offs between services). A driver that gets a request while
suspended calls `power_wait()`, which returns when the machine is back, and then resumes
itself before it serves the request. The kernel's `MSG_POWER_RESUME` that follows finds it
running and is answered 0.

**Time limits** (review 2; `acpi_s5::driver_sleep_limits`). The kernel waits for each
driver's answer longer than the driver's own work can take. The disk drivers bound that
work by a budget for the whole message, all disks together (`SUSPEND_BUDGET_MS`,
`WAKE_BUDGET_MS` in their sources: every command and register wait within the message ends
by the budget's end; a host test checks the kernel's limits against these constants):

| Driver | Suspend: its budget / the kernel's limit | Resume: its budget / the kernel's limit |
|---|---|---|
| ahci | 20 s (the flushes within the first 12 s: one not done by then refuses the sleep; the spin-downs (`STANDBY IMMEDIATE`) until 18 s; the ports' stops the rest) / 25 s | 30 s (the links, the disks' spin-up) / 35 s |
| nvme | 22 s (the flushes within 8 s, the normal shutdown at most 10 s, the disable the rest) / 27 s | 30 s (the enable, CAP.TO bounded by it, the I/O queues) / 35 s |
| the others | register writes / 15 s | / 30 s |

A driver that did not answer in time (the sleep is given up as "no answer") may have
suspended all the same, or still be at it: it gets `MSG_POWER_RESUME` with its suspend and
resume limits together (it is queued behind the suspend the driver is still doing), and is
started afresh if that does not come either (the USB drivers, started afresh on every
resume, are restarted at once). Its late `MSG_POWER_REPLY` to the suspend goes nowhere:
the service layer matches an answer to its request (a request given up stays "abandoned"
until it is answered, then the answer is dropped), so it cannot be taken for the answer to
a later message. (A driver that answers its late suspend before the resume arrives would
also resume itself at its next request: `power_wait` returns at once.)

**Resume.** Either the driver resumes (0), or it is started afresh
(`supervisor::restart_after_sleep`: not counted against its restart limit; the kernel waits
for it to register). A driver whose resume fails is started afresh too.

| Driver (service) | Suspend | Resume |
|---|---|---|
| ahci-driver (`ahci_driver`) | each disk's write cache flushed (a failure refuses the sleep, -EIO), STANDBY IMMEDIATE to every disk (heads parked; a failure only logged), port interrupts off, every port stopped (ST, FRE), HBA interrupts off | HBA taken again; per port the SATA link waited for (SSTS.DET 3, at most 2 s; else start's COMRESET), port started, interrupts on |
| ata-driver (`ata_driver`) | write caches flushed | each channel's soft reset; the next command sets drive select, DMA and interrupts again |
| nvme-driver (`nvme_driver`) | every namespace flushed (a failure refuses the sleep, -EIO), a normal shutdown (CC.SHN 01 until CSTS.SHST complete, at most 10 s), controller disabled (CC.EN 0) | enabled with new admin and I/O queues (the MSI-X entry is the kernel's restored one) |
| e1000-driver (`net_driver`) | interrupts masked, receive and transmit off | the start's `init` again (rings, MAC, link), interrupts on |
| usb-driver, xHCI (`usb_driver`) | event ring drained, controller halted (RS 0, HCH) | **started afresh**: a full new enumeration (also after `nos3`: a halted controller that ran on lost keystrokes) |
| usbnet, wifi-rtw88, bt-hci | answer, then wait (`power_wait`): no USB transfers while asleep | **started afresh** (their devices are new devices after the USB driver's enumeration) |
| hda-driver (`sound_driver`) | streams and command rings stopped, controller held in reset | **started afresh** (the codec set-up is the start's) |
| virtio-gpu (`gpu_driver`) | answers (no command is sent while asleep, so no DMA) | after S3 started afresh; display-server replays its resources to a new driver |
| intel-gpu (`intel_gpu`) | display interrupts off, the shown surface noted, pipe disabled; the render engine (opt-in) is given up | w27-a: the GTT entries again, then the whole bring-up of section 12 (what S3 lost of the firmware's set-up, LCPLL, power well, buffer translations, hot plug, the DP++ adapter, the mode set, a check; once more on failure), interrupts on; answers 0 also when the display did not come back (the watch and the display check go on) |

The kernel's own devices: the PIT, PIC, LAPIC, PS/2 controller, EHCI hand-off, the IOMMU and
the Bochs display mode are restored by `platform_sleep` itself. COM1 keeps working in the VM
(the firmware sets it up); on the NUC there is no serial port in use.

## 4. Clocks

| Clock | Over a sleep |
|---|---|
| `CLOCK_MONOTONIC` (and `uptime`, the kernel's timers) | **does not count the sleep**, as Linux. The TSC is reset by the wake (always in QEMU; on real hardware it may or may not be): the clock's anchor is set again at the wake (`pit::resume_clock`): the value it had just before S3, the TSC read again, the vDSO's copy published |
| `CLOCK_BOOTTIME` (and `_ALARM`) | **counts the sleep**, as Linux: monotonic + the time asleep (`rtc::slept_ns`, the same step as the wall clock's), in `clock_gettime`, the vDSO (`[vvar]`'s new `slept_ns`), timerfds, POSIX timers and `clock_nanosleep`; review 2: also `/proc/uptime` (lx-proc, `LxSysInfo.slept_ns`) and `sysinfo`'s uptime, as Linux's |
| `CLOCK_REALTIME` | **moves on by the time asleep**: the battery clock (CMOS) is read before and after, its difference less what the monotonic clock counted between the two readings (`acpi_s5::wall_step_ns`; whole seconds) is added to the wall clock's offset (`rtc::after_sleep`), and the vDSO's copy published |

**Timers across a jump of the wall clock or a wake** (review 1; Linux's `clock_was_set`).
Deadlines are kept on the monotonic clock; a timer whose time is on another clock keeps that
time too and works the monotonic deadline out again whenever that clock jumped
(`compat::linux::ptimer::clock_was_set`: after a wake, and after `settimeofday`,
`clock_settime`, `adjtimex(ADJ_SETOFFSET)`):

| Timer | On which clock |
|---|---|
| `clock_nanosleep(CLOCK_REALTIME, TIMER_ABSTIME)` | the wall clock: the sleeper waits on `ptimer::CLOCK_SET` too and looks again |
| `clock_nanosleep(CLOCK_BOOTTIME)`, absolute or relative | `CLOCK_BOOTTIME` |
| `timer_settime(CLOCK_REALTIME, TIMER_ABSTIME)` | the wall clock (its periods too) |
| `timer_create(CLOCK_BOOTTIME)` | `CLOCK_BOOTTIME` |
| timerfd `CLOCK_REALTIME`/`_ALARM` with `TFD_TIMER_ABSTIME`, any `CLOCK_BOOTTIME`/`_ALARM` | lx-ipc arms them with `LX_TIMER_ARM_CLOCK`: the kernel fires them early when the clock jumped (`lx::timer::clock_was_set`) and lx-ipc works the deadline out again |
| timerfd with `TFD_TIMER_CANCEL_ON_SET` | a read gets `ECANCELED` once after the wall clock jumped (a wake counts, as on Linux); watched also with no expiry to come |
| relative `CLOCK_REALTIME`, any `CLOCK_MONOTONIC` | the monotonic clock, as Linux (they do not count the sleep) |

A timer whose time passed while asleep fires at the wake. Review 2: a sleep interrupted by
a signal and restarted continues toward its time on its own clock (`SLEEP_TARGETS`, also
for a relative `CLOCK_BOOTTIME` sleep); a timerfd taken back by a restarted lx-ipc
(`restore`) keeps its own-clock time and `CANCEL_ON_SET` (in its record; older records
without them restore as before); the gap between lx-ipc reading the clock and arming its
kernel timer is closed by a generation (`LX_TIMER_CLOCK_GEN`, passed back with
`LX_TIMER_ARM_CLOCK`: a clock set in between fires the timer at once and lx-ipc works its
deadline out again). The sums are `compat/linux/clockjump.rs` (host-tested, shared with
lx-ipc). `/proc/stat`'s `btime` stays the wall clock less the monotonic uptime (process
start times are monotonic here).

## 5. CPU details

- **APs offline, then back:** section 2 steps 4 and 8. A CPU that does not park in 2 s gives
  the sleep up (`[sleep] ABORTED: CPUs ... did not park`).
- **LAPIC, IOAPIC, MSI:** Hydra uses no IOAPIC (legacy PIC for IRQ 0/1/12, MSI/MSI-X for
  devices). The LAPIC's SVR, LINT0/1, error and TPR registers are saved and rewritten; the
  wake starts in xAPIC mode, so `X2APIC_CPUS` is cleared and each CPU switches to x2APIC again
  as at boot. MSI and MSI-X are part of the PCI restore.
- **IOMMU (VT-d):** `iommu::resume` per enabled unit: translation off if the firmware left it
  on, faults cleared, the fault interrupt masked, the root table address written and set,
  the write buffer, context and IOTLB caches flushed, translation on. The page tables are in
  RAM and kept.
- **Time stamp counters:** the wake resets every CPU's TSC, but not at the same moment (the
  APs start later, by INIT-SIPI). Programs read the TSC through the vDSO on any CPU, so the
  APs must agree with the boot CPU: `smp::sync_tsc_to_bsp` (the start of `ap_resume_main`)
  compares the AP's counter with one the boot CPU publishes just after the SIPI and, when
  they differ by 3 million cycles (about 1 ms) or more, sets it with `IA32_TSC_ADJUST` (or
  `IA32_TSC` without it). Logged as `[sleep] CPU n: its time stamp counter was ... cycles off the boot CPU's`. In
  QEMU/KVM the skew stayed below the limit (no line); on real hardware the firmware may keep
  the counters running in S3.
- **MTRRs and PAT:** saved before; the APs apply the saved MTRRs on resume (the firmware sets
  the boot CPU's).

## 6. logind

`hydra-logind` (`userland/hydra-logind/hydra-logind.c`) gained:

- **Inhibitor locks** as systemd's: `Inhibit(what, who, why, mode)` keeps its end of a pipe
  and hands the caller the other; closing it (or exiting) releases the lock. `ListInhibitors`,
  and the properties `BlockInhibited` and `DelayInhibited`, list them. Delay locks only on
  `sleep` and `shutdown`. KDE's screen locker takes a delay lock on `sleep`. **Limits**
  (review 1): 64 locks in all, at most 8 per user, 16 for root and for the active session's
  user, and the last 32 slots only for those two: no other user can use up the slots the
  screen locker needs.
- **`CanSuspend`** (and `CanSleep`): "na" when the kernel says there is no S3, else polkit's
  answer for `org.freedesktop.login1.suspend` (or `suspend-multiple-sessions` when other
  users are logged in; `70-hydra-power.rules` gives the local administrator that one, as
  for restart and power off).
- **`Suspend(interactive)`, `SuspendWithFlags(flags)`, `Sleep(flags)`**: kernel support, no
  sleep already in progress, no other user's block lock on `sleep` (root ignores block
  locks), polkit; then `PrepareForSleep(true)` and `PreparingForSleep` = true. The main loop
  waits until no delay lock on `sleep` is left (the screen locker has locked the screen and
  released its lock) or 5 s (`InhibitDelayMaxUSec`), syncs (at most 5 s), calls the kernel,
  and after the wake sends `PrepareForSleep(false)` (KDE's screen locker takes its delay lock
  again). As systemd, the sleep goes on after 5 s even with a delay lock left; when it is
  the **active session's own** (its screen locker did not lock in time), logind adds the
  word `unlocked` for the kernel: the screen was blanked before S3 and stays black after the
  wake until the session draws a new picture (no repaint of the old one), at most 5 s
  (review 2). Review 2: only the **screen locker's own** delay lock counts (KDE's
  kscreenlocker takes it as "Screen Locker"; also by the taker's program: ksmserver,
  kwin_wayland, the greeter), not powerdevil's or an application's. KDE's locker
  locks as soon as it runs, but a frame of the desktop before it cannot be ruled out without
  the compositor's help (open item; with intel-gpu the scan-out buffer is the session's
  own and comes back with the mode set, section 9).
- **One sleep at a time** (review 1): a `Suspend` while a sleep is being prepared, or
  within 2 s after a wake (calls queued while logind was in the kernel's suspend), gets
  `OperationInProgress`; one that polkit authorizes while a sleep began is refused the
  same way. The kernel refuses a second concurrent suspend (`EBUSY`) and any suspend once a
  shutdown or restart was announced (`power::going_down`). If the firmware does not sleep
  after SLP_EN, the kernel gives up after 3 s (feeding the hardware watchdog meanwhile;
  review 2: firmware may take that long to power down). The 2 s of `OperationInProgress`
  start only after a sleep that happened (review 2: a refused or failed one leaves the
  next request free).
- **`systemctl suspend` needs the system manager.** systemctl checks `/run/systemd/system`
  before it talks to logind; that directory exists only while wave 25's system manager
  (`hydra-systemd-user --system`) runs, which is when `/etc/hydra/systemd-system.conf` says
  `Manager=on` or when system units are enabled. Without it: "System has not been booted with
  systemd as init system". KDE's Sleep and `busctl`/`dbus-send` calls to logind work either
  way. For machines where `systemctl suspend` should work, set `Manager=on` (or install a
  unit, for example `install-services.sh powerdevil`, which enables `upower`).
- `CanHibernate`, `CanHybridSleep`, `CanSuspendThenHibernate`: "na". `Hibernate` and the
  others: unknown method.

**Lid and power button.** logind's `HandlePowerKey`, `HandleLidSwitch` and friends stay
"ignore" (`hydra-logind.c`, the manager's properties): hydra-logind acts on no key. KDE
(powerdevil, when installed) takes block locks on the keys and handles them itself through
the key events it gets from KWin. Since wave 30 (`docs/aml.md` section 6) the power button
is such a key event: the kernel's "acpi" task (`src/arch/acpi_aml.rs`) polls the button's
status every 200 ms and passes a press on as E0 5E / E0 DE, which input-server makes
`KEY_POWER` (116) on the keyboard's event device (`aml.button=off`: not watched). Without
powerdevil a press is only a key event nobody acts on, unless the power-button shortcut
below is installed. In S3 the power button wakes the
machine (fixed event, PWRBTN_EN set before sleeping). Still missing: the SCI interrupt, the
lid (`_LID`), `_PRW` wake GPEs and the other ACPI notifications. `_PTS`/`_WAK` run only with
the boot word `aml.pts` (section 12.6).

**The power button without powerdevil (wave 31, group 31-M).**
`tools/power-button/install-power-button.sh` (root, in the Ubuntu root; `--remove` takes it
away; from the next login) writes `/usr/share/kglobalaccel/org.hydra.powerbutton.desktop`,
a service shortcut of KDE's shortcut daemon (kglobalacceld, inside KWin) on the key
"Power Off" (Qt's name of KEY_POWER), and `/usr/local/libexec/hydra-power-button`, which
calls `org.kde.LogoutPrompt.promptAll` on the session bus: the logout screen Ctrl+Alt+Del
opens (Sleep, Restart, Shut Down, Log Out, Cancel). Nothing else changes: no daemon, no idle
action, logind's `HandlePowerKey` stays "ignore", and Sleep on that screen is what it was on
Ctrl+Alt+Del's (off where a polkit rule says so, as on the NUC). Each press adds a line to
`/run/user/UID/hydra-power-button.log` ("logout screen asked (call N)"). With powerdevil
installed the script writes nothing (powerdevil handles the key, and `install-services.sh
powerdevil` removes the shortcut). Findings in the VM (QEMU `system_powerdown` in a KDE
session, 2027-01-01): kglobalacceld loads no component from a file with `NoDisplay=true`
(the file has the form of Plasma's own touchpad shortcuts); with a fire-and-forget
`dbus-send` the first press after a login showed nothing (2 of 2) while a second press
did, so the helper waits for the answer (`--print-reply`) and asks again if a call was not
delivered (UnknownObject, UnknownMethod or ServiceUnknown; at most 5 times; review 1: never
after NoReply, and one press at a time under `flock -n` in `$XDG_RUNTIME_DIR`). In the VM
every press got its answer on the first call: 3 of 4 presses showed the screen (the first of a session included); the
fourth, 8 s after Cancel, did not (the screen's program was still exiting; Ctrl+Alt+Del
behaves the same). Not in the pool yet: the user decides.

## 7. Idle: dimming and blanking

On Plasma, idle handling is powerdevil's: it watches KWin's idle time (the
`ext-idle-notify` protocol), dims the screen through the backlight, turns the screen off with
KWin's DPMS (`org_kde_kwin_dpms`, which KWin turns into the DRM connector's `DPMS` property),
and may suspend after a longer idle time. Hydra's display server already had the DPMS
property; with a GPU driver it turns scan-out off. New: with only the firmware's framebuffer
(QEMU's standard VGA, any machine without a GPU driver) DPMS off clears the framebuffer to
black, and DPMS on redraws.

What powerdevil needs and what Hydra has:

| powerdevil needs | Hydra |
|---|---|
| the `powerdevil` package (not in the pool) | `tools/services/install-services.sh powerdevil` installs it with `upower` (the pool already has `upower`) and enables `upower.service` |
| UPower on the system bus (battery, AC, lid state; powerdevil does not start without it) | `upower` runs as a system unit (wave 25's `hydra-systemd-user --system`); no batteries or AC adapters are listed (`/sys/class/power_supply` is empty) |
| logind `CanSuspend`/`Suspend`, inhibitors | this wave |
| KWin's idle timeout and DPMS | yes (KWin) and the DRM DPMS property (display-server) |
| `/sys/class/backlight` for dimming | **none**: no backlight driver (the NUC drives an external monitor anyway; DDC/CI brightness is not done). Dimming does nothing; turning the screen off works |
| a power button key event | `KEY_POWER` since wave 30 (section 6, `docs/aml.md`) |

## 8. Where S3 is not possible

`CanSuspend` says "na" and the shell's `suspend` says why when: the DSDT has no `\_S3`
package (QEMU with `disable_s3=1`, its default for the pc and q35 machines; some servers),
there is no PM1a control register, no FACS, or no memory below 1 MiB for the waking code.
s2idle (suspend to idle) and hibernation are not built: S3 is available on the target NUC
(Haswell, 2014) and in QEMU with `-global ICH9-LPC.disable_s3=0` (q35) or
`-global PIIX4_PM.disable_s3=0` (pc).

## 9. Risks on real hardware (the NUC)

- **No AML is run by default: the main NUC risk.** No `_PTS`/`_WAK` unless the boot word
  `aml.pts` is given (wave 30's interpreter, `docs/aml.md`; default off until the NUC test),
  no `_PRW` wake setup. Firmware that relies on `_PTS`/`_WAK` (fan, LEDs, embedded
  controller, chipset set-up the BIOS expects the OS to ask for) may misbehave or not wake.
  On the NUC's Haswell board the power button wakes through the PM1 fixed event, which
  needs no AML.
- **Low memory**: the waking code sits in the two start-up pages below 1 MiB the kernel
  took from UEFI as `LOADER_CODE` (`smp::low_pages`, below 0x9F000): the frame allocator only
  uses `CONVENTIONAL` memory, so nothing in Hydra reuses them, and firmware keeps its own S3
  data in reserved/ACPI NVS memory. The "entering S3" line logs the waking vector, the FACS
  version and flags, and how many MSI-X entries were not saved (tables above 4 GiB, or past
  32 entries).
- **Status after the wake**: PM1a/PM1b and GPE0/GPE1 status are cleared; the SCI's PIC line
  stays masked; the boot CPU's MTRRs are set again if they differ.
- **The display** (w27-a: see section 12; the first NUC S3 of 2026-12-25 left the monitor
  dark): intel-gpu must set the mode again after S3 (written, not tested: no
  Haswell in the VM). If the screen stays black after the wake, SSH still works
  (`[intel-gpu] resumed` / `resume:` lines in the log); `service restart intel_gpu` in the Hydra shell or a restart
  brings it back.
- **The hardware watchdog** (trial boots): the TCO timer stops in S3 and the feeder goes on
  after the wake; a trial boot should not be suspended.
- **Recovery** if the machine does not wake: a long press of the power button (4 s) powers
  it off; at the next start choose the previous kernel in the boot menu.

## 10. Results (QEMU/KVM, q35, 2 CPUs, the pool on AHCI, e1000, xHCI with keyboard, tablet and a USB stick)

`tests/sleep/vm-sleep.sh MODE...` (WSL, root; an overlay on the pool, deleted at the end;
QEMU `-global ICH9-LPC.disable_s3=0`, woken with QMP `system_wakeup` 3 s after QEMU reports
"suspended"). Modes: `shell` (the Hydra shell's `suspend`, first one `nos3` cycle), `fault`
(`fail=ahci_driver`, then a good cycle), `iommu` (the same with `--iommu`), `kde` (a Plasma
session; `tests/sleep/vm-guest.sh` runs in it: odd cycles login1 `Suspend(true)` from
plasmashell's cgroup as the desktop user, which is KDE's Sleep entry's call, even cycles
`systemctl suspend` with the system manager on). Each cycle checks: a pool file written,
synced and read; ping 10.0.2.2; the USB stick listed; keyboard input (shell: a command typed
through QMP echoed; kde: key events on the keyboard's event device and tablet events,
injected through QMP, on the pointer's); kde also: the screen locker locked
(`kscreenlocker_greet`) before the sleep went on, and two screendumps (colours counted).

Results, 2026-12-23, final build (the host also ran other groups' VMs; the larger numbers in
a column are under that load):

| Mode | Cycles | To sleep (RESUMED line) | of it: platform save | Firmware wake | Back (wake to running) | Host: request to "suspended" / wake to RESUMED |
|---|---|---|---|---|---|---|
| shell | nos3 + 5/5 PASS | 560-1880 ms (unloaded runs earlier: 404-481 ms) | 475-1691 ms | 121-212 ms | 1183-1885 ms (unloaded 917-1077 ms) | 1.2-2.9 s / 1.6-2.3 s |
| fault | abort + 1 good: PASS | `[sleep] ABORTED: ahci_driver did not suspend (Refused); resuming the others`; the status stays running, all checks ok; the next cycle sleeps and wakes | | | | |
| iommu | 2/2 PASS | 745-1166 ms | 619-1048 ms | 148-203 ms | 1570-1848 ms | |
| kde | 5/5 PASS (3 KDE Sleep, 2 systemctl) | 503-605 ms (pool commit 76-92 ms) | 363-434 ms | 106-111 ms | 920-1181 ms | request to PrepareForSleep(false): 5.8-7.2 s, of which 3 s asleep by the test's choice |

Where the time goes: the platform save is mostly the configuration space of all 256 PCI
buses (QEMU traps each access); the pool commit is short (the Linux side synced first);
the drivers take 35-110 ms together. The wake: OVMF's S3 path ~110 ms, then PCI restore and
the drivers' resume (the xHCI enumeration is the longest: the USB devices come back about
1 s after the RESUMED line).

Observed and explained:

- The wall clock follows the host across the sleep to the second (`CLOCK` lines before and
  after each shell cycle; whole seconds from the battery clock, so it may drift by up to
  1 s per sleep). `uptime` (monotonic) does not count the time asleep.
- KDE: right after the first wake the screendump can be black (1 colour) for a moment; 3 s
  later it shows the lock screen (2400 colours). Later cycles show the lock screen at once.
- `systemctl suspend` prints "Failed to set wall message, ignoring": hydra-logind has no
  `SetWallMessage`; harmless.
- `CanSuspend` as the desktop user: "yes"; KDE asked it itself at login (logind log).
  The screen locker's delay lock is released after `PrepareForSleep(true)` (logind log);
  `ListInhibitors` counted 2 delay locks before the first cycle (UPower's "Pause device
  polling" and the screen locker's) and 1 after every wake: the test never unlocks, and
  KDE's locker holds its delay lock only while the screen is unlocked (it is taken again
  at the unlock). Unlocking between cycles is the NUC plan's step 7 (a person).

After review 1 (same VM, 2026-12-23):

| Mode | Result |
|---|---|
| shell | 5/5 PASS: to sleep 387-945 ms, firmware wake 106-173 ms, back 918-1363 ms |
| fault | PASS: `fail=ahci_driver`, `fail=usb_driver` (a second driver) and `flushfail=ahci_driver` (the flush fails: -EIO, Refused) each abort with the status running and all checks ok; the good cycle after them sleeps and wakes |
| clock | PASS, 30 s asleep: absolute nanosleep, POSIX timer and timerfd on CLOCK_REALTIME fire 0-1 ms late, a CLOCK_BOOTTIME timer 1 ms late; a `TFD_TIMER_CANCEL_ON_SET` read returns ECANCELED at the wake; a CLOCK_MONOTONIC timer fires 29.6 s late (it does not count the sleep, as on Linux); BOOTTIME - MONOTONIC = the time asleep |
| kde | 5/5 PASS + double: two Suspends at once give one `PrepareForSleep(true)` and one OperationInProgress; a Suspend right after the wake: OperationInProgress. The first screendump after the first wake is black (the frame buffer blanked before S3), later ones show the lock screen |

After review 2 (same VM, 2026-12-23): shell 5/5 (to sleep 387-463 ms, firmware wake
103-108 ms, back 897-944 ms); clock PASS (realtime nanosleep 0 ms late, timerfd 1,
boottime 1, POSIX timer 7, ECANCELED at the wake, monotonic 30.6 s late); kde 5/5 +
double PASS; fault: the three aborts as before, then `slowsuspend=ahci_driver:4000`:
`suspend ahci_driver: Suspended (4018 ms)`, slept and woke; `slowsuspend=ahci_driver:30000`:
`suspend ahci_driver: NoAnswer (25008 ms)`, `ABORTED`, `resumed ahci_driver (late, 4996
ms)` (its resume queued behind the late suspend), all checks ok, then a good cycle.
Suites: std 120/120, `--iommu` 120/120, host crates 89/89 (3941 tests), logind C tests 27/27.

Boot time (to the Hydra shell, `[boottime] ... shell`, KVM, 2 CPUs, alternating runs on
one host): base 1e4c399e 4046, 3928, 4028, 4000, 4150 ms; this wave 3992, 3833, 5356 (a
loaded moment), 4048, 4033 ms: the same. Suites: std 120/120, `--iommu` 120/120, host
crates 89/89 (3932 tests).

Not done in the VM: powerdevil's idle blanking (powerdevil is not in the pool; the DPMS path
in the display server is what it would use, section 7); hibernation and s2idle (section 8).

## 11. The NUC test plan (over SSH; the first real S3 needs a person at the screen)

Deploy: the new kernel (`bootx64.efi`) and the ESP's `\bin\hydra-logind.elf` (the kernel
installs it into the Linux side at boot); nothing else changes on the pool. Optional, from
an SSH shell on the running system: `sudo bash tools/services/install-services.sh powerdevil`
(KDE's power management: screen off after idle) and `Manager=on` in
`/etc/hydra/systemd-system.conf` (for `systemctl suspend`).

| Step | Who | Command / what to see |
|---|---|---|
| 1. S3 available | SSH | `busctl call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager CanSuspend` → `"yes"` (as the desktop user; "na" = no `\_S3`, stop here) |
| 2. Abort path | SSH | `echo fail=ahci_driver \| sudo tee /run/hydra/sleep-words; busctl call ... Suspend b false` → an error; the log shows `[sleep] ABORTED`; the desktop runs on; then `sudo rm /run/hydra/sleep-words` |
| 3. Everything but S3 | SSH | `echo nos3 \| sudo tee /run/hydra/sleep-words`, Suspend again → `[sleep] BACK (no S3)`; check USB keyboard/mouse, network, disk; remove the file |
| 4. **First real S3** | **person at the screen** | KDE: application launcher → Leave → Sleep. The screen locks, then goes dark, the power LED blinks/goes off. Wait 10 s, press the power button briefly. Expected: the lock screen within a few seconds; unlock; keyboard, mouse, network (SSH reconnects), the USB stick in Dolphin |
| 5. If the screen stays black after the wake | SSH (if it answers) | the `[sleep]` and `[intel-gpu] resumed` / `resume:` lines in the boot log (`\logs\bootNNN.txt` on the EFI partition, rewritten every 20 s); then `service restart intel_gpu` in the Hydra shell, or a restart |
| 6. If it does not wake at all | **person** | hold the power button 4 s (off), start again and choose the **previous kernel** in the boot menu; bring the stick/ESP log back |
| 7. Five cycles | person (power button) or SSH + person | `systemctl suspend` from SSH (with `Manager=on`), power button to wake, 5 times; the RESUMED lines give the numbers |
| 8. Idle blanking | person | with powerdevil installed: System Settings → Power Management → turn off screen after 1 min; wait; the monitor goes to standby; a key brings it back |

Not tested anywhere yet: intel-gpu's resume (no Haswell display in the VM), the TSC
behaviour of real firmware, the NUC's firmware without `_PTS`/`_WAK`. (2026-12-25: the NUC's
first S3 woke with no picture; section 12 has the cause, the fix and the new test.)

## 12. Wave 27 (27-A): the display after S3, the sleep test, the ACPI tables

### 12.1 The NUC's first real S3 (2026-12-25) and its cause

The user chose Sleep in KDE and pressed the power button 10 s later. The boot log (rescued
from memory after a forced power-off) showed the whole kernel path working: drivers
suspended, `entering S3`, `platform back` (8 PCI functions restored, woken by the power
button), `resume ahci_driver`, `resume intel_gpu (49 ms)`, the network link back. KWin kept
drawing (`[intel-gpu] 60s: presents N, flips N`), USB, keyboard and network worked. The
monitor (port C: HDMI through the NUC's Mini DisplayPort socket and a type 2 DP++ adapter)
stayed without signal, and its hot plug line went off and on for minutes
(`hot plug: monitors on ports 110 -> 100`, `100 -> 110`).

**Cause (from the code and the hardware's documented behaviour; only the NUC can confirm
which register mattered):** S3 powers the display engine off and the UEFI firmware does not
run its GOP driver on an S3 resume, so everything GOP had set up at the cold start is at its
reset value after the wake. w26-p's resume only wrote the GTT and made a mode set, which
writes the pipeline's own registers (WRPLL, port clock, DDI_BUF_CTL, transcoder timings and
function, pipe, plane) and nothing else. Left out:

- the **DDI buffer translations** (DDI_BUF_TRANS, the voltage swing and pre-emphasis of each
  DDI port): zero after reset, i.e. no usable output swing: the pipe runs (the frame counter
  moves, flips complete, the driver saw nothing wrong) but the port drives no signal the
  monitor locks to. A monitor without signal drops its hot plug line, wakes, looks again:
  the flapping of the log. This is the most likely cause;
- the **power well request** (HSW_PWR_WELL_CTL2; the driver asked for it only at its start);
- the **VGA plane** disable (VGACNTRL's reset value turns the VGA plane on over pipe A);
- the **watermarks and the display arbiter** (a plane with watermark 0 underruns);
- clock gating and chicken bits, the PCH reset handshake, the hot plug detect set-up.

The hot plug handling made it no worse (an HDMI line coming back only re-read the EDID), but
also could not help: no mode set followed, and the driver had no way to say "no picture".

**Proven in the VM:** the kernel side (the RTC wake, the display check, the re-init and
restart paths, the log writes), the driver's logic against the register model (host
tests). **Only the NUC can show:** that the restored registers bring the picture back, and
which ones S3 really lost (step 1's line lists them).

### 12.2 The bring-up after S3 (intel-gpu: `resume.rs`, `Drv::bring_up`)

At its first start the driver reads the firmware's set-up while GOP's picture is on the
screen (`resume::snapshot`: the registers of `resume::KEEP` and the buffer translations of
ports A-E; `[intel-gpu] firmware set-up saved for the resume: ...`). On `MSG_POWER_RESUME`
(and on the display check's re-init) it runs these steps, in the order Linux's i915 uses on
resume (read for the order only), each logged as `[intel-gpu] resume (try N): resume step K
NAME: ...` with its register values:

| Step | What | Why |
|---|---|---|
| 1 state after S3 | PWR_WELL_BIOS/DRIVER, LCPLL_CTL (and the firmware's), D_COMP, SFUSE_STRAP, SDEISR; every saved register that differs (`NAME now was old`); the ports whose buffer translations differ (`(all 0)`) | one NUC try tells exactly what S3 lost |
| 1b PCH reset handshake | NDE_RSTWRN_OPT's handshake bit on | first, as i915's display core init does (review 1) |
| 2 LCPLL | locked, CDCLK from it: nothing; else power-down not allowed, PLL on, lock waited for (5 ms), CDCLK back from FCLK | the WRPLL's reference and CDCLK come from it; CDCLK's frequency is left (the PCU's mailbox would be needed; logged if it differs from the firmware's) |
| 3 power well | the driver's request, waited for (20 ms) | transcoders A-C and DDI B-E are in it; S3 lost GOP's request and the driver's |
| 4 saved set-up | every `KEEP` register that differs written back (status bits never), the VGA plane off and the PCH reset handshake on in any case | VGA plane, watermarks, arbiter, clock gating, chicken bits, SHOTPLUG_CTL, the raw clock: what the mode set does not write |
| 5 DDI buffer translations | ports B-E: the firmware's saved table (its swing for this board's VBT), else the Haswell PRM's defaults (9 DisplayPort levels, HDMI at 800 mV / 0 dB); read back: the current port's table wrong is logged loudly (`PORT C'S TABLE READ BACK WRONG`) and the try counts as failed (one more), but the mode set is still made and a pipeline that runs counts as running (review 2: a false mismatch must not leave the screen dark or restart the machine) | without them the port drives no usable signal |
| 6 hot plug detect | SHOTPLUG_CTL's enables for B-D, old status cleared | |
| 7 DP++ adapter (HDMI on C/D) / DP sink | the type 2 adapter's TMDS output enable (I2C 0x40, offset 0x20) read and turned on if off; for DisplayPort the DPCD read again (`no sink answers on AUX` noted) | the adapter lost power in S3 |
| 8 mode set | the stale pipeline off, then the full mode set of the current mode on the current port with the surface shown at the suspend (DisplayPort: link training); an X-tiled picture gets its tiling and offset back after it | |
| 9 check | PIPECONF's state, frames counted in 50 ms, the scan line moving, the port's buffer active (DDI_BUF_CTL not idle), the plane on | what the driver can see (HDMI gives no feedback from the monitor) |

A failed step 2/3/5 or a failed check: the whole sequence once more after 200 ms
(`resume::bring_up`, host-tested with the register model: the order, the retry, the stuck
buffer translations, DisplayPort without a sink). The end: `[intel-gpu] resume: the
pipeline runs in N ms (T tries); monitors on ports ..., before ..., port C has its
monitor` (or `FAILED ...`, or `no DisplayPort sink answers`). The monitors are compared with
the state before the sleep: a monitor moved to another port while asleep gets the picture
there (review 1). The driver answers 0 either way: a driver started afresh after S3 finds
no pipeline running and exits, so it would leave the screen dark for good; the hot plug
watch and the kernel's display check go on from the logged state (and the kernel counts a
display driver gone after the wake as a failure: 12.4). The PRM's default buffer
translations are used when the snapshot found the port's table all zero.

### 12.3 Hot plug: debounced, bounded (`watch.rs`)

The current port's hot plug edges go to a watch: a mode set (step 7-9 of the table for the
current mode) only after the line came back and stayed up 1 s, at most 3 of them; the count
starts over only after 60 s without an edge. When the budget is spent and the line still
goes off and on: `[intel-gpu] display: the monitor's hot plug line keeps going off and on
after the mode sets ...` and no more mode sets (no loop) until the line has been quiet for
60 s (a replug later, or the line up and steady: the budget is whole again; review 1).
DisplayPort's training after a replug goes the same way (it was immediate before), and so
do its retrainings after a lost link. Which kind of link the port has now (a DP sink on
AUX or HDMI) and its EDID are read at the debounced mode set, not on every edge. Every
mode set (display-server's, a reset, a retraining) records its outcome, so the state never
goes stale. Each edge: `hot plug: monitors on ports ... port C edges N since the last
start/resume, mode sets M`.

The display's state (`MSG_POWER_DISPLAY` 0, `[intel-gpu] display state: ...` when it changes):
**Ok** (pipe ok and the line up and steady for 3 s), **NoMonitor** (the line down and steady
3 s: switched off or unplugged, not a failure), **Pending**, **Failed** (the budget spent with
the line still flapping, or the pipe not running 2 s after the start/last mode set). A
DisplayPort mode set that failed with no sink answering on AUX (a monitor switched off or
slow to wake) is never Failed: **NoSink** (code 3), or NoMonitor once the line is down and
steady. The link check asks a silent sink for its DPCD again every 2 s and trains the link
once it answers; while it is silent nothing is retrained and no budget is spent. The kernel
waits for NoSink until its window ends, then counts it as no monitor: no re-init and never
a restart for a sink that does not answer (review 2). A spent budget ends when the line is
down and steady for 3 s (unplugged after flapping: NoMonitor) or up and quiet for 60 s;
retrainings follow the same 60 s rule. After a failed mode set the plane's surface reads 0:
later mode sets show the surface saved at the suspend, never graphics address 0.

### 12.4 The display check and its safety net (kernel, `arch/sleep.rs`)

Test words (also for `hydra-sleep-test`):

- `rtcwake=S` (1..86399): the battery clock's alarm (seconds, minutes, hours; date alarm "any
  day"; status B's AIE) is set just before S3 and RTC_EN is set in PM1 enable next to the
  power button's: the alarm wakes the machine. After the wake both are off again;
  `platform back: ...; RTC alarm was set for HH:MM:SS: woken by the RTC alarm` (RTC_STS).
- `displaycheck=S` (5..600; less counts as 5: Ok needs 3 s steady): after the drivers'
  resume a kernel task asks intel-gpu every second for the display's state. Ok / no
  monitor / no display driver to ask (VMs): `[sleep] display check: OK ...`. Not within S s
  (or Failed): `the display did not come back within S s (...): one full re-init`
  (`MSG_POWER_DISPLAY` 1: the whole bring-up), then S s more (a failure after the re-init
  also waits for the end of them); still not: `[sleep] display check: still no display S s
  after the re-init (...): RESTARTING the machine` and the restart (pool commit, the boot
  log written, at most 10 s for the check's own write; no "remove the stick" prompt in a
  live session: nobody is at the dark screen). intel-gpu there before the sleep and gone
  after it (it ended, or the supervisor started it afresh and the fresh one found no
  pipeline) is a failure, not "nothing to check" (`... is gone now ...`; review 1). A new
  sleep is refused while the check runs, up to the safety net's restart (review 2).
- `displayfail` / `displayfail=once`: the check acts as if the display did not come back,
  every time (the restart path's test) or only the first time (the re-init path's).

The boot log on the EFI partition (`\logs\bootNNN.txt`) is now also written right after
the pool commit before the drivers suspend (a machine that never wakes leaves everything up
to `suspending to RAM`; the `entering S3` line itself comes after the disks are suspended
and stays in the memory log, which the next warm start saves), after the display check
(not before it: a disk slow after the wake must not hold the check up) and before a
safety-net restart. The log writer no longer stops for good when the boot stick is
missing for a moment after the wake (the USB driver restarting): it writes again later, to
the stick's new disk entry when the partition (its GUID, start and size) is the same and
on exactly one disk; there the log file is looked up afresh (its FAT read again, written
from its start). Sticks written from the same image share the GUID: with more than one such
disk present the log is not written at all (review 2).

### 12.5 `hydra-sleep-test` (the lead's test over SSH)

`sudo hydra-sleep-test [--check S] [--fail once|always] [--logind] [--nos3] [--shot]
[--words "..."] [SECONDS]` (`tools/remote/root/usr/local/sbin/hydra-sleep-test`; on a
machine: `tools/remote/nuc-sleep-test-install.sh HOST`, or the remote payload). Default:
20 s asleep, `--check 30`. It calls the kernel's suspend directly (`reboot(2)` with Hydra's
suspend command and the words `rtcwake=SECONDS displaycheck=S ...`), which works while
polkit forbids sleeping (the NUC's `49-hydra-no-sleep.rules`); KDE is then not told
(no `PrepareForSleep`, the screen locker does not lock: the session shows as before the
sleep). `--logind` goes through logind's `Suspend` instead (needs polkit's yes; KDE locks
first). After the wake it waits for the display check's line (at most 2 S + 60 s), prints
the cycle's `[sleep]` and `[intel-gpu]` lines (dmesg), the wake reason, `display check: ...`
and `RESULT: PASS|FAIL`, and appends everything to `/var/log/hydra-sleep-test.log` and
`\logs\sleeptst.txt` on the EFI partition (written before the sleep too, then synced).
`--shot`: `hydra-shot` pictures before and after (`/var/lib/hydra-sleep-test/*.png`),
compared. Exit status 0 on PASS. PASS needs the kernel log to show this cycle's end
(`[sleep] RESUMED` after S3, `[sleep] BACK` with `--nos3`): logind answers before the
kernel sleeps, so its answer alone proves nothing. With `--logind` the words file
(`/run/hydra/sleep-words`) is removed when the tool ends in any way, and hydra-logind
deletes it once it has read it: words left behind never reach the next ordinary sleep.
Once logind accepted the Suspend an interrupted tool first waits (20 s at most) for logind
to consume the words, so the sleep never starts without its alarm (review 2).
`--check` is 0 (no check) or 5..600. (Review 1.)

### 12.6 ACPI tables and AML

The kernel keeps a copy of every ACPI table (the XSDT's, the DSDT, the FACS) from the boot
(`hwsnap::capture_acpi`, `[hwsnap] ACPI: N tables`) and the Linux side has them as Linux
does, root only: `/sys/firmware/acpi/tables/{DSDT,FACP,SSDT1,...}`. The dump for the AML work:
`sudo tar -C /sys/firmware/acpi -cf - tables | ...` over SSH (or `acpidump` /
`iasl -d` from `acpica-tools` on the host). **Not built in this wave: the AML interpreter**
for `\_PTS(3)`, `\_SST`, `\_WAK(3)` and the GPE methods: it needs the NUC's DSDT first
(nothing in the tree had it; it can now be dumped as above), then a bounded subset (step
and time limits, unknown opcodes refused, the method skipped). Section 9's risk stays:
the NUC's S3 worked without `_PTS`/`_WAK` (it slept and woke by the power button).

**w30-a:** the interpreter exists now (`docs/aml.md`): `\_S5`/`\_S3` are read through it
(used when the byte search finds none; when both find them and they differ, the byte
search's are kept and both logged), `\_PTS(3)`/`\_SST`/`\_WAK(3)` run around S3 with the boot
word `aml.pts` (default off until the NUC test), and the power button reaches Linux as
KEY_POWER.

### 12.7 Results (QEMU/KVM, q35, `disable_s3=0`, as in section 10)

`tests/sleep/vm-sleep.sh` (the tag is now the tree's name, so two trees do not share
overlays) has two new modes:

- `rtc`: two cycles `suspend rtcwake=6` with no `system_wakeup` from the host: both woken by
  the RTC alarm (in S3 about 4.8-6.1 s, `platform back: ...; RTC alarm was set for HH:MM:SS:
  woken by the RTC alarm`), the shell checks (pool write+sync+read, ping, USB stick, keyboard)
  ok after each (typed only once the shell echoes again: a 5 s service stall after the
  wake once ate the keys); then `sudo hydra-sleep-test 6 --check 10` end to end inside the Linux side:
  `RESULT: PASS` (asleep about 6 s; the display check says `no display driver to ask (the
  firmware framebuffer)`, as a VM has no intel-gpu).
- `net` (`--allow-reboot`): `hydra-sleep-test 6 --check 5 --fail once`: `one full re-init`,
  `re-init done`, then OK: PASS, the shell checks ok after it; `--fail always`: `still no
  display 5 s after the re-init ...: RESTARTING the machine`, `[power] restart plan: ...`, and
  the machine booted to the shell again: PASS.

The existing modes after the change: `shell` 5/5 cycles (+ nos3), `iommu` (`--iommu`) 2/2,
`fault` all cases (refusals, flush failure, 4 s and 30 s late answers; the wait for the
shell's answer no longer takes usb-printer's `error -110` while the xHCI is down for it).
Host tests: `tests/host-w27-a` 15 (the bring-up's step order and register values against
the register model, LCPLL relock, buffer translation choice, the watch's debounce, budget
and verdicts, a stopped pipeline seen by the check, a GMBUS write NAKed without a device,
the new boot words, the alarm time and CMOS encodings, the display check's decisions).

What a VM cannot show: intel-gpu's bring-up itself (QEMU has no Haswell display); it is
tested against the register model only.

### 12.8 The NUC test plan (27-A)

Deploy: the new kernel (`bootx64.efi`) and the ESP's `\bin\intel-gpu.elf` (the usual deploy
and `nuc-stage-bin.sh`); the test tool from the host: `tools/remote/nuc-sleep-test-install.sh
-k KEY HOST` (ends `SLEEP-TEST-INSTALL-OK`). Sleep stays off for KDE (the polkit rule);
the test does not need it.

| Step | Who | Command / what to see |
|---|---|---|
| 1. Snapshot taken | SSH | `sudo dmesg \| grep 'firmware set-up saved'` → `... N registers, buffer translations of port C kept` (`all 0` = GOP left them zero: the PRM's defaults are used) |
| 2. Without S3 | SSH | `sudo hydra-sleep-test --nos3` → `RESULT: PASS` (drivers suspend and resume, the display check answers) |
| 3. **First S3 with the RTC alarm** | SSH + **person watching the monitor** | `sudo hydra-sleep-test 20 --check 30 --shot`: the screen goes dark, the machine wakes by itself after 20 s; the person says whether the picture came back and when |
| 4. If it does not wake in 60 s | **person** | the power button briefly; the tool goes on (`woken by ...` names the button) |
| 5. Five cycles | SSH (+ person for the picture) | `for i in 1 2 3 4 5; do sudo hydra-sleep-test 20 --check 30 \|\| break; done` |
| 6. ACPI tables for the AML work | SSH | `ssh ... 'sudo tar -C /sys/firmware/acpi -cf - tables' > nuc-acpi.tar` |

The outcomes of step 3:

- `RESULT: PASS`, `display check: OK, the picture is out and steady` and the person sees
  the picture: the fix works. Step 1's line `resume step 1 state after S3: ...` names the
  registers S3 lost.
- `display check: ... one full re-init` then OK: the first bring-up was not enough, the
  second was: read `resume (try N): resume step 9 check:` of both.
- PASS in the log but the person sees no picture: the pipeline runs but the monitor does not
  lock (HDMI gives no feedback): compare step 5's buffer translations and step 7's DP++
  line with the cold start's; the hot plug lines (`port C edges N ..., mode sets M`) show
  whether the monitor keeps looking.
- `RESTARTING the machine`: the safety net; the machine boots again by itself. Then
  `sudo tail -60 /var/log/hydra-sleep-test.log` (the same text is in `\logs\sleeptst.txt` on
  the EFI partition) and the previous start's boot log, `\logs\bootNNN.txt` on the EFI partition (the newest but
  one; `hydra-trial log` only finds trial boots' logs).
- No wake and no SSH: the person holds the power button 4 s; the boot log of that start
  ends at `suspending to RAM`.

Lines to read (`sudo dmesg`, `/var/log/hydra-sleep-test.log`, `\logs\sleeptst.txt`):
`[sleep] suspending to RAM ... rtcwake=20 displaycheck=30`, `[sleep] platform back: ...
woken by the RTC alarm`, `[intel-gpu] resume (try 1): resume step 1 state after S3: ...`,
`... resume step 5 DDI buffer translations: ...`, `... resume step 9 check: OK|FAILED ...`,
`[intel-gpu] resume: the pipeline runs in N ms; ... port C has its monitor`,
`[intel-gpu] display state: ...`, `[sleep] display check: ...`, `RESULT: PASS|FAIL`.

### 12.9 Turning sleep back on on the NUC

Only after step 3-5 passed with the picture back (the lead decides with the user). The NUC's
`/etc/polkit-1/rules.d/49-hydra-no-sleep.rules` answers NO to `org.freedesktop.login1.suspend*`,
`hibernate*` and `hybrid-sleep*`. To turn sleep on, over SSH:

```
sudo mv /etc/polkit-1/rules.d/49-hydra-no-sleep.rules /root/49-hydra-no-sleep.rules.off
busctl call org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager CanSuspend
```

polkit reads its rules directory again when it changes; `CanSuspend` (as the desktop user)
must say `"yes"`. If KDE's Leave menu still has no Sleep, log out and in (or restart). Then
section 11's step 4 (KDE → Sleep, the power button) with a person. To turn it off again:
`sudo mv /root/49-hydra-no-sleep.rules.off /etc/polkit-1/rules.d/49-hydra-no-sleep.rules`.
