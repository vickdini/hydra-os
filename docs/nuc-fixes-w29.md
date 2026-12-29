# NUC fixes, wave 29 (group 29-N)

The lead's NUC sessions of 2026-12-28/29 (boot 009: the sleep run with a dead wired network
after wake 2; two trial armings; the login screen's slow background; small items). For each:
what the logs show, what the VM proves, what only the NUC can show, the fix and its test.

## 0. Boot 009 ran the old kernel, not wave 28

The sleep failure of boot 009 says nothing about wave 28's safety net (28-F's wake probe and
receive-path watchdog): the kernel of that boot was the old default kernel (f8bd66a6, wave
27), not the wave-28 trial. The markers in its log:

- No line of 28-U's boot-file check (`[boot] boot files: this kernel's own ...` or `an
  unstamped kernel`): only the older `... 266 listed`.
- No line of 28-F's intel-gpu change (`[intel-gpu] no DDI E on this GPU (device 0x0a26)`):
  port E still logged `E defaults (20 written, READ BACK WRONG)` as before wave 28.
- `[boot] image: \EFI\hydra\hydra.efi` (the default entry), and `hydra-trial status` said
  `BootCurrent 0002`.
- `/dev/bus/usb/001/` was empty: the old kernel has no usbfs for the devices usb-driver
  drives itself (28-S added it).
- No `[e1000-driver] RECEIVE PATH DEAD` or wake-probe line: neither existed in that kernel.

What boot 009 does show about the old driver (and still useful): in wake 2 the e1000 was
woken early by a request (`hand-off call to 0x28 ... took 1040 ms`, `resumed net_driver (0
ms)`), its init ran between intel-gpu's resume steps 4 and 5; afterwards `rx 799` stood
still with `rx ring head 0 tail 255 next 0` (the hardware never wrote a descriptor) while
tx counted on; a later cable replug (link down, link up, the K1 workaround) did not help,
because that driver did not re-init on a replug. This is the known pre-wave-28 failure.
The next NUC run is on packaged 0.28.1 (wave 28 code, now the default kernel), plus the
hardening below once wave 29 is installed.

## 1. hydra-trial status said REACHED for a trial that never ran

### What the NUC showed

The first arming (`nuc-push.sh`: install, then `hydra-trial reboot`) worked: BootCurrent
0003, `\EFI\hydra\trial.efi`. The second arming used `nuc-push.sh -n` (install only:
BootNext=0003), then a power-off and a cold start by the user. The firmware started Boot0002
(the old kernel), yet `hydra-trial status` said `last trial: REACHED sshd or the login screen
(2026-12-29 09:09:13 trial up (sshd) \EFI\hydra\trial.efi)` and its trial log showed `[trial]
the trial boot is up ... after 6 s`.

### Root cause (from the script and the history, proven by test)

- The history had no per-boot records: `status` judged "the last trial" as "a `trial up`
  line after the last `reboot into the trial` line". `-n` writes no reboot line, so the
  pairing found arming 1's reboot line and arming 1's `trial up` line: REACHED.
- The trial log shown is "the newest boot log containing `[trial] trial boot`", which was
  arming 1's boot, not the current one.
- Nothing in the record came from the kernel's own identity of the running boot.

Why the firmware did not take BootNext on that cold start is not in any log (the old tooling
recorded nothing per boot). The new records answer it next time (below).

### Fix (8ed43dfd)

- `hydra-trial note-boot` (run by hydra-remote-start at every start, after sshd has been
  started and under `timeout 10`, so a hanging efibootmgr cannot lock a headless machine
  out): once per boot ID (`/proc/sys/kernel/random/boot_id`) a history line `boot id=...
  current=BootNNNN next=BootNNNN|none trial=0|1 image=\EFI\hydra\... start=UNIXTIME
  lastreset=watchdog|other kernel=...`: BootCurrent and BootNext as the firmware left them,
  when the boot began, whether the chipset watchdog caused the restart before it, and the
  kernel's own identity (`/run/hydra/boot-image`, the watchdog's trial flag,
  `/run/hydra/kernel-stamp` checked against boot-image: a stamp more than 2 s older than
  boot-image is a previous boot's).
- The `trial up` line carries `boot=<boot ID>`.
- `status` (review 1 corrections included): the arming is the last `install` or `reboot into
  the trial` line after the last install (a second `hydra-trial reboot` arms again; the sha
  and entry are the last install's); a `cancel` after it disarms (`CANCELLED`). Boot records
  of boots that began before the arming (a late note-boot) are skipped. The first boot record
  after the arming decides:
  - a trial boot: REACHED only if a `trial up` line has the same boot ID, else "did NOT come
    up" (or "this boot (not up yet)");
  - a normal boot with BootNext still the trial entry: `NOT STARTED`, "the firmware did not
    use it";
  - a normal boot with BootNext gone: "did NOT come up (it left no record), or BootNext was
    cleared without it running": a trial that stops before hydra-remote-start leaves no
    record of its own. `lastreset=watchdog` in that record adds "the chipset watchdog caused
    the restart before that boot: the trial most likely ran and hung"; otherwise
    `hydra-trial log` shows the trial's boot log, if it wrote one.
  The running kernel line is the kernel's own (`running kernel: IMG, a TRIAL/normal boot,
  stamp ...`), then `firmware: BootCurrent N ("label")`, with a WARNING when the two
  disagree. Histories from before w29-n still get the old answer (no records to judge by).
- The history keeps its last 500 lines once it passes 600.
- Test: `tools/remote/test/test_hydra_trial.py` (12 cases: the 2026-12-29 NUC scenario
  (arming 1 good, arming 2 with `-n`, a cold start into Boot0002 -> NOT STARTED, "the
  firmware did not use it"), a trial that crashed before its record (watchdog or not), a
  second `hydra-trial reboot` whose trial crashed (not REACHED from the first), cancel, a
  late record of the boot that armed).

## 2. e1000 after S3: hardening (a526e3ae)

The coordinator's direction: boot 009's dead receive path is the known pre-wave-28 bug;
make the next NUC run on wave-28/29 code give clear data, with the safety net tested next to
a second card.

### The resume sequence for the PCH LAN (I217/I218)

**Source (corrected in review 1).** The first version said "written from the datasheets".
That was not true: I wrote the sequence from memory, and that memory is of Intel's e1000
code as it appears in Linux's e1000e (GPL-2) and in Intel's BSD-licensed shared code (the
two share register names, values and step order), so it could not count as clean. The
sequence is now a port of Intel's BSD-3-Clause shared code as FreeBSD carries it
(`sys/dev/e1000/e1000_ich8lan.c` and `.h`, `e1000_regs.h`, `e1000_hw.h`, `e1000_defines.h`:
`e1000_resume_workarounds_pchlan`, `e1000_init_phy_workarounds_pchlan`,
`e1000_disable_ulp_lpt_lp`, `e1000_post_phy_reset_ich8lan`, `e1000_oem_bits_config_ich8lan`),
with Intel's copyright and licence notice kept in `userland/drivers/e1000-driver/src/main.rs`
above the constants. Ported: on every wake, and on watchdog re-inits that ask for the PHY
power cycle (`rxwatch::PHY_CYCLE_TO`; the others no longer run it), `pch_resume()` does:

1. ULP off (`e1000_disable_ulp_lpt_lp(force)`), skipped as there for I217-LM/V and
   I218-LM2/V2 (0x153A, 0x153B, 0x15A0, 0x15A1; the NUC's I218-V is 0x1559): with management
   firmware (FWSM.FW_VALID) ME is asked through H2ME to undo ULP and its ULP_CFG_DONE awaited;
   without, LANPHYPC toggled, SMBus mode off in the PHY (CV_SMB_CTRL, forcing the MAC to
   SMBus for 50 ms if the PHY does not answer) and the MAC, K1 on (HV_PM_CTRL), the ULP set-up
   cleared and committed (I218_ULP_CONFIG1, START), FEXTNVM7's DISABLE_SMB_PERST cleared, a
   PHY reset and 50 ms.
2. The PHY made reachable: MAC to SMBus and 50 ms, then a LANPHYPC toggle unless PHY resets
   are blocked, then the MAC out of SMBus.
3. Unless blocked: a PHY reset, then 10 ms and the host wake-up bit cleared
   (BM_PORT_GEN_CFG).
4. I217/I218 (the shared code's `e1000_phy_i217`): automatic LPI off; without management
   firmware the SMBus release kept off (I217_MEMPWR); the multicast table's reset bit
   cleared (I217_CGFREG).

After the init, `pch_oem_bits()` (`e1000_oem_bits_config_ich8lan` for D0) writes the PHY's
GBE-disable and LPLU bits from PHY_CTRL only when FEXTNVM.SW_CONFIG says the PHY's
configuration is software's, and (review 1) never with management firmware running or PHY
resets blocked.

Not ported: the automatic PHY configuration gate, the MDIO retry switch, the slow-MDIO path
(pre-Lynx Point only) and the I217_PROXY_CTRL write on page 800 (it needs the wake-up
register access path, which this driver does not have). The PHY-reachable check is a
simplified `e1000_phy_is_accessible_pchlan` (the PHY ID registers read back).

Older parts of the driver (wave 11 and 28-F: `toggle_lanphypc`, the PHY wake-up at start,
the K1 workaround, the "hardware bits") say in their comments that they do "what Linux
e1000e does". They are not w29-n's work and were not reviewed here; their provenance should
be checked the same way.

The VM's e1000 (82540EM) is not a PCH part: these steps run only on the NUC. **Whether they
fix the NUC's dead receive path only the NUC can show.**

### Logging

- At every wake: `[e1000-driver] resumed: link ...`, `[e1000-driver] resume (PCH): <the
  steps done>` (PCH only), `[e1000-driver] resume: RCTL .. RDBA .. RDLEN .. RDH .. RDT ..
  CTRL .. CTRL_EXT .. STATUS ..`.
- 10 s after the wake: `[e1000-driver] 10 s after the wake: N frame(s) received since, link
  ...; <receive registers, RAH0, IMS, the counters since the last count>`.
- A transmit timeout: `transmit timed out (TDH .. TDT ..; n so far)` (3 per boot); stalled
  transmits now count as frames out for the watchdog.

### Replug after a wake (correction to docs/nuc-fixes-w28.md)

The wave-28 driver did not re-init the adapter when the cable was plugged in again (it only
logged the link and ran the K1 workaround). Now a link down then up after a wake, with no
frame received since that wake, re-inits the adapter once per wake: `the link came back (a
replug) and nothing came in since the wake: re-initialising the adapter after this request`,
then `re-init after the replug done: link ...; <registers>`. The rule is
`rxwatch::Replug` (host tests in tests/host-w29-n).

### What the VM proves (`tests/sleep/vm-sleep.sh w29net`, all PASS)

The VM has a second network card next to the e1000, as the NUC's Wi-Fi: QEMU's usb-net
(usb0: up, DHCP, never a lease) behind a USB hub with a keyboard and a mouse.

- lsusb lists 8 devices, among them the keyboard and the mouse behind the hub that
  usb-driver drives itself; `/dev/bus/usb/001/` has their nodes; `ip link`: lo eth0 usb0.
- (b) An idle S3 cycle with the receive filter shut after the wake (`rxdead=net_driver`):
  `10 s after the wake: 0 frame(s) received since` (RCTL 0x4000006: the test's shut
  filter), the wake probe's ARP requests on eth0 (13 frames out in 15 s) despite usb0, then
  `RECEIVE PATH DEAD: nothing comes in (13 frame(s) sent, none received in 15 s, link up)`,
  `re-initialising the adapter (try 1)`, `receive path back after 1 re-init(s)`. Pool,
  ping, the USB stick and the keyboard work after it. So the probe and the watchdog act
  with a second card present.
- (c) Replug: the same shut filter, then QEMU's `set_link e1000.0 off` 4 s after the wake and
  `on` 3 s later: the replug lines above, the re-init, `10 s after the wake: 1 frame(s)
  received since`, no RECEIVE PATH DEAD (the watchdog was not needed). Everything works
  after it.
- Not reproducible in the VM: the PCH resume steps, the I218's K1/ULP/SMBus states, and the
  real failure. Only the NUC can show whether its receive path comes back by itself after
  the PCH sequence, through the replug, or only through the watchdog's re-init.

## 3. The battery clock and hydra-update.log (f6291d75)

### Root cause (NUC log, boot 009)

The NUC's battery clock (CMOS RTC) holds local time (CET); Hydra reads it as UTC. So every
boot starts an hour ahead until NTP steps the clock back: SDDM logged `[10:10:41]` at the
start and `[09:23:26]` at the power-off of the same boot, and the RTC alarm `09:13:14` was in
the RTC's frame. hydra-update logged with `gmtime` of the system clock, so `10:14:16 trial up`
(before the NTP step) was followed 28 s later by `09:14:44 promoted` (after it).

### Fix

- `/var/log/hydra-update.log`: each line in local time with its offset
  (`2026-12-29 10:14:16+0100`), like syslog; the state file keeps UTC. Test: LogClock in
  tools/updater/test/test_hydra_update.py.
- The kernel writes the RTC in UTC (review 1 rules):
  - only while the time is synchronised: adjtimex's status without STA_UNSYNC, as NTP
    clients (chrony, systemd-timesyncd) set it once they are in sync. Then a clock step
    (clock_settime, settimeofday, ADJ_SETOFFSET) or that status change writes the RTC when it
    is more than 2 s off. This is the rule of Linux's 11-minute mode. A plain `date -s` with
    no NTP client in sync is not written. Limitation: Hydra cannot tell an NTP client's
    `clock_settime` from another program's while the status says synchronised;
  - not when the installed system's `/etc/adjtime` says `LOCAL` (`timedatectl set-local-rtc
    1`): Hydra reads the RTC as UTC, so a local-time RTC is left alone (logged:
    `[rtc] the battery clock is N s off, but /etc/adjtime says LOCAL: not written`), and
    boots start off by the zone's offset until NTP answers, as before;
  - never with the boot word `rtcwrite=off`;
  - the century register only if the FADT names one (its CENTURY field), not by guessing
    from a non-zero CMOS byte 0x32.
  Log: `[rtc] the battery clock was N s ahead of the synchronised time: written in UTC` (3
  times per boot at most). After the first NTP sync on the NUC the RTC holds UTC, so later
  boots start with the right time.
  Also fixed: in 12-hour mode the RTC's 12 AM was read as hour 12 (now 0).
  Tests: tests/host-w29-n (civil date from Unix time, the 2 s rule, /etc/adjtime, the FADT
  century field, the 12-hour round trip).

## 4. Small items

### lsusb and the HID devices behind the hub

The NUC observation (lsusb and `/dev/bus/usb` without the keyboard 045e:082c and the
Logitech receiver 046d:c52b) came from the old kernel (section 0: no usbfs for usb-driver's
own devices before 28-S; boot 009's `/dev/bus/usb/001/` was empty). With wave-28 code the VM
lists HID devices behind a hub (w29net above: 8 devices, the hub's keyboard and mouse
among them, nodes 0644: read-only descriptors, interfaces in use not claimable). The NUC's
two devices are composite (keyboard plus an interface usb-driver leaves alone); they are
listed the same way (non-internal: their driven HID interfaces stay unclaimable, the others
claimable), which QEMU cannot emulate. No code change; the NUC check is in the test plan.

## 5. The login screen's background

### What the NUC shows, and which screen it is

The NUC has remote desktop and SDDM's autologin on (`hydra-rdp autologin on`): boot 009's
log has SDDM authenticating the user at once and starting the Plasma session
(`HELPER: Starting Wayland user session`) 0.3 s after its own start. So since the locked
start (w27-f, NUC 2026-12-25) the "login screen" at boot is **the screen locker's**
(`kscreenlocker_greet`, started by the session, `LockOnStart=true`), not SDDM's greeter. The
pre-scaled 1920x1080 PNG in breeze's `theme.conf.user` is SDDM's greeter background and does
not apply to it. The 3-5 s of 2026-12-25 were most likely SDDM's greeter; the 10 s now are
the screen locker, which starts in the middle of the whole desktop's start.

### What the VM measured (`tools/lxbench/greeter.sh`, 1280x800, 2 CPUs, KVM)

Screendumps every 0.5 s from `linux plasma`; every process's start and CPU time from /proc;
the GL drivers each one mapped; the kernel's profile (base run).

| run | the picture appears (s after `linux plasma`) | process | started at | its CPU (user + system) |
|---|---|---|---|---|
| SDDM's greeter, the pool as deployed (5120x2880 background) | 28.2 | sddm-greeter-qt6 | 9.7 s | 11.3 + 1.8 s |
| SDDM's greeter, second run | 24.5 | sddm-greeter-qt6 | 9.8 s | 9.7 + 1.2 s |
| the NUC's start (autologin, locked start) | 53.7 | kscreenlocker_greet | about 19 s | 19.3 + 1.5 s |
| the same with `QT_QUICK_BACKEND=software` | 72.9 | kscreenlocker_greet | about 17.5 s | 27.2 + 8.8 s |

(A run with the host busy compiling, not counted, took twice as long throughout.)

- In the NUC's start the screen locker starts about 7 s after KWin, with kded6 and
  plasmashell starting beside it, and needs 19 s of CPU before its first picture. Its
  drawing is software GL: KWin (KWIN_COMPOSE empty: remote desktop on), the screen locker
  and plasmashell map Mesa's libgallium (llvmpipe) and the screen locker and plasmashell
  also lavapipe (`libvulkan_lvp`); `/dev/dri` has `card0` only (no render node), so Mesa
  has no GPU driver to use, on the NUC as in the VM.
- Qt Quick's own software renderer is slower still (72.9 s): the GL path is not the
  problem by itself, the amount of drawing is (the lock screen's blur and the full-screen
  wallpaper).
- The kernel's part (base run): 4593 file-page faults read from the pool (8.5 s summed over
  all processes, 1.85 ms each on the VM's virtual disk; 5646 disk reads),
  29000 zero-page faults (2.6 s summed). Spread over two CPUs and several processes this is
  a few seconds of the 25-54 s; most of the time is the greeter's and the locker's own CPU
  work. Hydra's `/proc/PID/stat` reports 0 page faults per process (a gap noted here, not
  changed).
- The greeter's compiled-QML cache exists (`/var/lib/sddm/.cache/sddm-greeter-qt6/qmlcache`);
  the screen locker has none (it runs under its own seccomp filter, as on Linux).

### What remains (no fix in this wave)

The seconds go to drawing on the processor (no GPU rendering on Hydra yet: intel-gpu drives
the display, Mesa gets no render node) while the whole desktop starts. Linux's ~1 s is with
the GPU drawing. Ways forward, for the lead to choose:

1. GPU rendering for Mesa (a render node with intel-gpu: docs/intel-render-design.md): the
   real fix.
2. The NUC's setting: without remote desktop's GL switch (KWIN_COMPOSE=Q) KWin draws with
   QPainter (cheaper on the processor); remote desktop needs GL, so this is the user's
   choice.
3. A lighter lock screen at boot (no blur, a pre-scaled wallpaper of the screen's size in
   `kscreenlockerrc [Greeter][Wallpaper][org.kde.image][General] Image=`), or the locked
   start off (SDDM's greeter with its 1920x1080 picture instead).

The NUC measurement (`tools/remote/w29n-login-measure.sh`, read-only, over SSH right after a
boot, before the unlock) prints which login screen it was, every process's start and CPU
time, the GL drivers mapped, the render nodes, the pictures and their sizes, and the QML
caches, so the NUC's numbers can be put beside the VM's.

## 6. Installing on the NUC and the test plan

Boot files (kernel, e1000 driver): with the wave's package or `nuc-stage-bin.sh`, as usual.
Pool side: `tools/remote/w29n-nuc-install.sh` (hydra-trial, hydra-remote-start,
hydra-update; it records the current boot and prints `hydra-trial status`; ends with
`W29N-INSTALL-OK`). The next hydra tools package carries the same files.

1. Trial (no person needed, except the cold start): arm with `nuc-push.sh -n`, power off, the
   user cold-starts. Then `hydra-trial status`: either `last trial: REACHED ... boot XXXX`
   with `running kernel: \EFI\hydra\trial.efi, a TRIAL boot`, or `NOT STARTED` with "BootNext
   was still Boot0003 after that start: the firmware did not use it" (the firmware ignored
   BootNext on a cold start) or "it was used or cleared". `tail /var/lib/hydra-trial/history`
   shows the `boot id=... current=... next=...` records.
2. Clock: after the first NTP sync, `dmesg | grep '\[rtc\]'` shows `the battery clock was
   3600 s ahead of the synchronised time: written in UTC` once (nothing if `/etc/adjtime`
   says LOCAL, or with `rtcwrite=off`); the next boot's SDDM times match the
   local time from the start; new `/var/log/hydra-update.log` lines end in `+0100`.
3. Sleep (the user watches the screen: 3 cycles, `hydra-sleep-test 20 --check 30`; then 2
   idle cycles of 3 minutes each, nothing sent): after each wake in `dmesg`:
   `[e1000-driver] resume (PCH): ...`, `[e1000-driver] resume: RCTL ...`, and 10 s later
   `[e1000-driver] 10 s after the wake: N frame(s) received since ...`. N > 0: the path
   works. N = 0 and then `RECEIVE PATH DEAD` / `re-initialising the adapter (try 1)` /
   `receive path back after 1 re-init(s)`: the watchdog saved it (send the lead the RCTL,
   RDH/RDT and STATUS values of both lines). Also look for `transmit timed out` (the wake
   probe itself logs nothing; the watchdog's line counts its frames as sent).
4. Replug (the user at the machine, once, after a wake that shows N = 0, or on request):
   unplug the cable for 3 s and plug it in: `the link came back (a replug) and nothing came
   in since the wake: re-initialising the adapter` and `re-init after the replug done`.
5. Login screen (the user powers on; SSH right after the lock screen appears, before
   unlocking): `sudo bash w29n-login-measure.sh`; the user notes the seconds from the
   Plasma logo to the lock screen's picture.
6. lsusb: `lsusb; ls -l /dev/bus/usb/001/`: the keyboard (045e:082c) and the receiver
   (046d:c52b) behind the hub are listed, their nodes 0664 (or 0644).
