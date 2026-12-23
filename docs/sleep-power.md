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
2. **The pool is committed** (`ZfsClient::sync`, at most 30 s; a failure gives up with
   `-EIO`). logind syncs the Linux side's files before it calls the kernel. **Data written
   after this commit** (by programs that still run until the CPUs are parked in step 4) is
   in RAM only until the next commit after the wake: a machine that never wakes (power
   lost in S3, a failed resume and a long press of the power button) loses it, as it would
   lose anything written after the last commit on a crash.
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
   (the SCI's line kept masked: no AML answers it) and PIT, PM1a/PM1b and GPE0/GPE1 status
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
| intel-gpu (`intel_gpu`) | display interrupts off, pipe disabled; the render engine (opt-in) is given up | the GTT entries of every resource written again, the same mode set again on the same port, interrupts on (untested: NUC) |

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
"ignore": Hydra has no AML interpreter, so no lid device (`_LID`), no `_PRW` wake GPEs and no
power button notifications reach programs. KDE (powerdevil, when installed) takes block
locks on the keys and handles them itself through the key events it gets from KWin; with no
key event for the ACPI power button, pressing it does nothing while the machine runs. In S3
the power button wakes the machine (fixed event, PWRBTN_EN set before sleeping).
Missing, for a later wave: an ACPI event path (SCI interrupt, fixed power button to a key
event `KEY_POWER` on an input device, lid through AML), `_PTS`/`_WAK` methods.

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
| a power button key event | none (section 6) |

## 8. Where S3 is not possible

`CanSuspend` says "na" and the shell's `suspend` says why when: the DSDT has no `\_S3`
package (QEMU with `disable_s3=1`, its default for the pc and q35 machines; some servers),
there is no PM1a control register, no FACS, or no memory below 1 MiB for the waking code.
s2idle (suspend to idle) and hibernation are not built: S3 is available on the target NUC
(Haswell, 2014) and in QEMU with `-global ICH9-LPC.disable_s3=0` (q35) or
`-global PIIX4_PM.disable_s3=0` (pc).

## 9. Risks on real hardware (the NUC)

- **No AML is run: the main NUC risk.** No `_PTS`/`_WAK`, no `_PRW` wake setup. Firmware
  that relies on `_PTS`/`_WAK` (fan, LEDs, embedded controller, chipset set-up the BIOS
  expects the OS to ask for) may misbehave or not wake; there is no AML interpreter in
  Hydra and none is built in this wave. On the NUC's Haswell board the power button wakes
  through the PM1 fixed event, which needs no AML.
- **Low memory**: the waking code sits in the two start-up pages below 1 MiB the kernel
  took from UEFI as `LOADER_CODE` (`smp::low_pages`, below 0x9F000): the frame allocator only
  uses `CONVENTIONAL` memory, so nothing in Hydra reuses them, and firmware keeps its own S3
  data in reserved/ACPI NVS memory. The "entering S3" line logs the waking vector, the FACS
  version and flags, and how many MSI-X entries were not saved (tables above 4 GiB, or past
  32 entries).
- **Status after the wake**: PM1a/PM1b and GPE0/GPE1 status are cleared; the SCI's PIC line
  stays masked; the boot CPU's MTRRs are set again if they differ.
- **The display**: intel-gpu must set the mode again after S3 (written, not tested: no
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
behaviour of real firmware, the NUC's firmware without `_PTS`/`_WAK`.
