# The monitor switched on after the start (wave 30, group 30-D)

## The bug

The user: "if I turn on the NUC and later turn on the monitor, nothing appears on the screen. But if I turn the
monitor on before the NUC, Hydra appears." The NUC (i5-4250U, HD 5000) drives the monitor (Smart M50C, 1920x1080)
through its port C, a DP++ socket in HDMI mode with a type 2 adapter, over a KVM switch that also switches HDMI and
USB between the NUC and the user's PC.

## Cause

What the logs say (all NUC evidence, no new run):

- With the monitor on at the start the firmware's GOP driver lights it and the driver takes over that pipeline:
  `[intel-gpu] taking over: port C (Hdmi), transcoder 0, pipe 0, 1920x1080 (148500 kHz, firmware's) ...`. A KVM switch
  away and back later (`hot plug: monitors on ports 110 -> 100`, back to `110`) keeps the picture: the mode stays
  set, the watch (w27-a) re-sets it after the debounce.
- With no monitor seen at the start (wave 19's restart case, `docs/restart-screen.md`), the GOP driver **starts but
  makes no output**: `[gop] no screen at first look; ConnectController on 1 display controller(s) (1 ok); still no
  screen: headless start (no framebuffer console)`. A monitor that is off, or a KVM switch on the PC, is the same case
  for the firmware: no hot plug, no EDID at its one look.
- On such a start Hydra ran headless (w18-c): no framebuffer console, display-server ended at once (`[display] no
  screen`), the Intel display driver was not even started (`igfx::wanted()` refused a start without a framebuffer),
  and the desktop was held back. Nothing in the system could light a monitor later: the driver only took over the
  firmware's pipeline, and there was none.

So the dark screen is not a lost mode: there never was a mode, a framebuffer, a console or a desktop. That the
firmware gives no framebuffer at all with the monitor off is proven for the restart case (wave 19's logs); that
the same happens at a cold start with the monitor off is the most likely reading of the user's words, and the NUC
test below says it in its first line (`[gop] ...` and `[intel-gpu] dark start: ...`).

## What wave 30 changed

**The driver lights the monitor itself** (`userland/drivers/intel-gpu/src/dark.rs`, plain logic; host tests in
`tests/host-w30-d`). When no pipeline runs at its start (`dark_start` in `main.rs`):

1. It starts on a start without a screen too (the kernel passes `noscreen`, and `gmadr=` BAR 2, the aperture),
   registers at once (requests other than the supervisor's and the sleep's get `ENODEV`) and logs the evidence:
   `[intel-gpu] dark start: no picture (...); power well on; waiting for a monitor on ports BCD; SDEISR ...
   (monitors on ports 000, bits D C B), ... C Hdmi EDID none, ...`.
2. It watches the hot plug lines of ports B-D every 50 timer ticks (500 ms at 100 Hz; a line up 300 ms at the next look is a monitor), and every 10 s asks each
   port whose line is down for an EDID (a KVM switch may answer DDC while it hides HPD). Failed tries back off (2, 5,
   15, 30, 60 s): every hot plug try, and a probe that found a monitor but could not light it (a KVM answering DDC
   with HPD low would otherwise get two mode sets every 10 s); a probe of an empty port keeps its 10 s pace. A new
   hot plug edge starts over. A try logs its steps in full only at the 1st-4th, 8th, 16th, ... failure since the
   last edge (else one line: `dark: lighting port C failed again (steps not logged ...)`).
3. A monitor that answers: its kind (DisplayPort if a sink answers on AUX, else HDMI; the DP++ adapter's limit), its
   EDID, the mode: its preferred one (at least 50 Hz, else its largest mode that is), within the adapter's limit.
4. The framebuffer: on a start without a screen, memory from the kernel (`SYS_SCREEN` `SCREEN_LATE_FB`:
   contiguous, zeroed, out of the CPU's caches, kept for the whole boot), mapped at graphics address 0 where GOP puts
   its own; a start with a firmware framebuffer but no picture shows that one (a mode of its size).
5. The cold bring-up: the resume-after-S3 sequence (`resume::bring_up`, Haswell PRM vol 12's DDI mode set): PCH reset
   handshake, LCPLL, power well, the set-up registers (VGA plane off, and pipe A's watermarks where the firmware left
   0: `WM0_PIPE_A` 0x00783818 at 1080p, the NUC firmware's own value, scaled with the pixel clock for other modes;
   `WM_LINETIME_A` from the line time), the PRM's DDI buffer translations (the firmware wrote none), hot plug, the
   DP++ adapter's TMDS output on, WRPLL 1, DDI C's buffer, transcoder A's timings and DDI function, pipe A, the plane;
   then the check (pipe running, frames counted, buffer active), two tries.
6. `SCREEN_LATE_SHOW`: the kernel puts its console on the new screen (through the aperture, write-combining, as on
   GOP's framebuffer: `src/video/late.rs`, `gop::install_late`), saves the planes for the console
   (`igfx::resave_planes`), counts the start as one with a screen, and starts display-server (`supervisor::
   start_late`) and then the desktop the start held back (`admin::boot::after_late_screen`: SDDM, autologin, the
   locked session as on any start). A refused `SCREEN_LATE_SHOW` is retried up to 4 times, 500 ms apart (not after
   EBUSY, a late screen already shown, or ENXIO, a start with a screen).
7. The driver then goes on exactly as after a takeover of the firmware's picture (that pipeline is now its own):
   the EDID's modes, hot plug, the watch, S3, display-server's buffers.
8. A driver that dies between lighting the monitor and `SCREEN_LATE_SHOW`: its restart (still `noscreen`) finds the
   pipeline running; when the plane shows graphics address 0 and the first GTT entry points at the kernel's
   framebuffer memory (`SCREEN_LATE_FB` gives the same block again), it sends `SCREEN_LATE_SHOW` with the running
   mode (`[intel-gpu] dark: a picture lit by the driver before this one (WxH), not yet the kernel's screen: handing
   it over now`); otherwise the console stays off it (logged).

The kernel's side keeps at most 3 framebuffer blocks per boot (a larger monitor's request after a smaller one: the
smaller block stays out of use, the display may still scan it out), and makes the console's view write-combining
with an SMP-safe path (`pat::alias_wc_late`: the direct map only, under a lock, `clflush` instead of the boot path's
local `wbinvd`, then a TLB shootdown).

## Tests

- Host: `tests/host-w30-d` (16 tests): the mode choice (preferred, below 50 Hz, the adapter's limit, a firmware
  framebuffer's size), the framebuffer layout, the watermarks against the NUC firmware's, the plan (a line up at the
  start, the debounce, the backoff, a new edge, the probe rounds), the fused ports, HDMI/DisplayPort detection, the
  GTT entries at 0, and the whole cold bring-up on the register model (a display the firmware never touched, the
  Smart M50C's EDID on port C): the pipeline runs on transcoder A / pipe A / DDI C at 1920x1080 with surface 0, stride
  7680, and reads back as a takeover reads it; a pipe that does not run fails after two tries.
- QEMU (no Intel display): `tests/latescreen/vm-late.sh` boots without a screen (`--gop none`) for the desktop
  (`--no-cancel`) and, 40 s after the boot's end, makes QEMU's standard VGA a late screen through the same kernel path
  (fw_cfg `opt/hydra/latescreen`, `tools/hydra_run.py --late-screen SECS`): the console on it, display-server, the
  desktop held back. Results below.
- What only the NUC can prove: the Haswell sequence itself from cold (the register model reads back what is written;
  it cannot tell whether the PRM's buffer translations and the estimated watermarks give a clean picture), the
  firmware's state on a cold start with the monitor off, and the DP++ adapter.

### Results (2026-12-31)

- Host tests (`tests/host-w30-d`): 22/22 pass (16, plus 6 of review 1: probe backoff, empty-port pace, log rate, SHOW retry, the restarted driver's hand-over and its refusals). `tests/latescreen/bg-test.sh`: 20/20.
- QEMU (`bash tests/latescreen/vm-late.sh 40`, `--gop none`, standard VGA shown 40 s after the start):
  **10/10 checks pass**. The start runs headless (`[boot] no screen: this start runs headless`, the desktop
  held back with `[boot] the desktop starts when a monitor is lit`). 40 s later the console moves to the late
  framebuffer (`[video] late framebuffer at 0xc0000000 (4096000 bytes, 1280x800, ...): write-combining view`),
  `[late-screen] display-server started in 20 ms`, the held desktop starts
  (`[boot] the screen came after the start: starting the desktop held back for it`),
  `[display] serving /dev/dri/card0: 1280x800 (stride 1280, BGR), 60 Hz`, and SDDM's greeter session opens
  (`hydra-logind: session 1 for sddm (uid 101, greeter, ...)`). No panic. The last screendump shows the greeter's
  background on the late screen.
- The QEMU test goes through the kernel's half only (SCREEN_LATE_SHOW, console, display-server, desktop).
  The Intel half (hot plug, EDID, cold mode set) is covered by the host tests on the w14-i register model.
  Only the NUC can prove it on the real hardware.

## NUC test (the lead over SSH; one step needs the user at the screen)

Install: the kernel through `nuc-stage-bin.sh` as usual (boot files only; nothing in the pool for this part).

1. **User at the screen:** switch the KVM to the PC (or the monitor off). Then over SSH: `sudo reboot` (or a cold
   start by the user). Wait until SSH answers.
2. Over SSH, the start's lines:
   ```
   sudo dmesg | grep -a -E '^\[gop\]|^\[boot\] (no screen|the desktop starts when)|^\[intel-gpu\] dark'
   ```
   Expect `[gop] ... still no screen: headless start`, `[boot] no screen: ...`, `[boot] the desktop starts when a
   monitor is lit ...`, and `[intel-gpu] dark start: no picture (the firmware lit no monitor and gave no framebuffer:
   Hydra started without a screen); power well on; waiting for a monitor on ports BCD; ... monitors on ports 000 ...`.
   (If the first line is `[gop] the firmware had connected the screen`, the firmware lit the monitor after all: the
   KVM was not away at its look; repeat step 1.)
3. **User at the screen:** switch the KVM back to the NUC (or the monitor on). Within about a second the console's
   text should appear, then SDDM / the locked session as on a normal start (the desktop needs its usual time).
4. Over SSH:
   ```
   sudo dmesg | grep -a -E '^\[intel-gpu\] (dark|monitor on|lit)|^\[late-screen\]|^\[video\] late|^\[igfx\] planes saved again|^\[boot\] the screen came|^\[display\] serving'
   ```
   Expect, in order:
   - `[intel-gpu] dark: hot plug lines 000 -> 010 (bits D C B)`;
   - `[intel-gpu] dark: monitor on port C (hot plug): Smart M50C (256 EDID bytes), HDMI signalling, DP++ socket in HDMI
     mode, type 2 adapter, up to 300 MHz; lighting it with 1920x1080@60.000 Hz (148500 kHz)`;
   - `[late-screen] 8100 KiB of framebuffer memory at 0x... for the Intel display driver`, `[intel-gpu] dark:
     framebuffer 8294400 bytes at 0x..., mapped at graphics address 0, stride 7680`;
   - `[intel-gpu] dark: the firmware left pipe A's watermarks at 0: WM0_PIPE_A=0x783818 WM_LINETIME_A=0x...` (only
     if it did);
   - the steps `[intel-gpu] monitor on (try 1): resume step 1 ...` to `resume step 9 check: OK: pipe running, N
     frames, ...`;
   - `[intel-gpu] dark: port C lit in N ms (1 tries): 1920x1080 on transcoder 0, pipe 0`;
   - `[video] late framebuffer at 0xe0000000 (8294400 bytes, 1920x1080, 1920 pixels per line): write-combining view`,
     `[late-screen] the screen came after the start: 1920x1080 at 0xe0000000 ...`, `[igfx] planes saved again ...`;
   - `[intel-gpu] lit the monitor itself (w30-d), now serving: port C (Hdmi), transcoder 0, pipe 0, 1920x1080 ...`;
   - `[late-screen] display-server started in N ms`, `[display] serving /dev/dri/card0: 1920x1080 ...`,
     `[boot] the screen came after the start: starting the desktop held back for it`.
5. **User at the screen:** KVM away and back once more: the picture must come back as with a monitor on at the
   start (`[intel-gpu] hot plug: monitors on ports 010 -> 000`, back, `hot plug: port C up for 1000 ms: mode set 1 of
   3`).
6. Regression: a start with the monitor on (KVM on the NUC): `[intel-gpu] taking over: ...` as before, no `dark`
   lines.

What a failure looks like and what it tells: `dark: port C: hot plug line up, but no EDID answers` (the KVM gives
HPD without DDC: the probe line every 10 s tells more); `resume step 9 check: FAILED` with the pipe running but the
monitor dark (the buffer translations or the DP++ adapter: the step 5 and 7 lines); `the kernel refused the new
screen` (the driver's picture is lit but the console is not on it: the kernel's `[late-screen]` lines). In every case
SSH stays up (the start without a screen is unchanged until a monitor is lit).
