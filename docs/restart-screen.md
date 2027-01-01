# A screen after Hydra's restart (wave 19, group 19-C)

## The bug

The user's NUC (Core i5-4250U, Haswell HD 5000, HDMI on DDI C, a KVM switch to the monitor):

- a start from power-off finds the screen every time: `[gop] the firmware had connected the screen (no retry)`;
- after Hydra's restart (KDE Restart -> hydra-logind -> `reboot(2)` -> `power::reboot`), the next start had none:
  `[gop] no screen at first look; ConnectController on 1 display controller(s) (1 ok); still no screen: headless start (no framebuffer console); took 0 ms`.
  The old kernel did the same on 2026-12-18 (warm restart = no picture; BootNext trial starts often too).

## What the restart did (before wave 19)

`power::reboot` (18-C, wave 15 GU, wave 16 GP): pool commit, boot log, the other CPUs stopped, the Intel render
engine stopped (`igfx::render_stop`, only when Hydra started it), bus mastering off on every PCI function but bridges
and the display, then the resets in turn: port 0xCF9 full reset with the power cycle (0x0E: on the NUC first, since the
FADT's reset register is 0xCF9 with 0x06, the hard reset without the power cycle), the FADT's register, the keyboard
controller, 0xCF9 0x06, a triple fault.

The display was left **running** into the reset: plane, pipe A, transcoder A, DDI C's buffer (HDMI), its port clock
and WRPLL 1, as the firmware set them (the probe of 2026-12-07, `E:\hydra-nuc\logs-gpu-render-a`: `TRANS_DDI_FUNC_CTL_A
a0030000`, `DDI_BUF_CTL_C 80000000`, `PORT_CLK_SEL_DDIC 80000000`, `WRPLL_CTL1 b0160414`) or as Hydra's driver set them.
The HDMI link was cut by the reset itself.

## What is known, what is not

- The full reset (0x0E) asserts SLP_S3#/S4#/S5# for 3 to 5 s: the processor's graphics lose power as at a start from
  soft-off. Graphics registers cannot carry Hydra's state through that. What does carry over: the PCH's suspend well,
  the firmware's own variables and flags (its fast-boot path), and **the monitor's and the KVM switch's state**, which
  see an HDMI link that died mid-frame and comes back seconds later.
- `ConnectController ... (1 ok) ... took 0 ms`: a connect that succeeds at once means a driver already managed the
  controller, i.e. the firmware's GOP driver **had started** and made no output (no monitor seen when it looked: the
  hot-plug line low, no EDID). A second `ConnectController` does nothing in that state (18-C's retry could not help).
- Linux on such NUCs restarts through the FADT register (0xCF9 0x06, no power cycle) and gets the firmware's picture
  back; its i915 turns every pipe off first (`i915_driver_shutdown`: `intel_display_driver_shutdown`,
  `intel_encoder_shutdown_all`). That is the one difference Hydra could see from here.
- Which of these is the cause cannot be decided in a VM (no Intel display). Wave 19 therefore (1) does what Linux does,
  (2) makes the firmware look again, with time for the monitor, (3) records the evidence on every start without a
  screen, and (4) lets the lead try each reset method on the NUC over SSH without a rebuild.

## What wave 19 changed

1. **The display is turned off before the reset** (`src/arch/igfx_off.rs`, plain logic, host tests in
   `tests/host-w19-c`): for every transcoder whose pipe or DDI function is on: cursor and plane off, pipe off (waits up
   to 100 ms for it to stop), panel fitter off, DDI function off; then each port it used: DisplayPort transport off,
   buffer off (waits up to 10 ms for idle), transcoder and port clock to none; last the WRPLL/SPLL those ports used.
   Lock-free, no heap, bounded waits (delay-port reads), all-ones reads (device off) leave it alone. It runs in
   `power::reboot` after the render engine stop and the DMA sweep, and in `power::hard_reset`, on a Haswell display at
   00:02.0 whether Hydra's driver ran or the firmware's picture stayed. Serial line: `[power] display off: planes 0b001,
   transcoders 0b0001, ports 0b00100, PLLs 0b001 turned off`.
2. **Reconnect rounds** in the screen search (`src/video/gop.rs`, `gop_connect.rs`): when the first connect finds no
   screen, up to 3 rounds of wait (0.5, 1, 1.5 s: at most 3 s, only on a start without a screen), `DisconnectController`
   on the display controllers, `ConnectController` again. The line says `N reconnect round(s) (wait,
   DisconnectController, ConnectController), screen in round K`. Test word `gop=late` (fw_cfg `opt/hydra/gop=late`,
   `hydra_run.py --gop late`): the first connect does not count, so a round must find the screen.
3. **The display probe runs by itself on a start without a screen** on an Intel display (`igfx_probe::start`; boot
   word `noigfxprobe` turns that off): the `[igfx] probe begin ... probe end` block in the boot log with what the
   firmware left programmed, the hot-plug state (`sdeisr`), and the monitor's EDID over each GMBUS pin and AUX channel.
   That tells the next case apart: monitor answers DDC (the firmware chose not to drive it) or not (monitor/KVM side).
   Since wave 30 the probe is skipped whenever the Intel display driver runs, a start without a screen included
   (`[igfx] probe skipped: the Intel display driver runs`): the driver logs the same evidence (`[intel-gpu] dark
   start: ...`). Boot word `nointelgpu` gives the probe back.
4. **Restart test words** (`acpi_s5::RestartTest`, `power::restart_test`): root writes
   `/run/hydra/restart-test` (root-owned, in the root-only `/run/hydra`); the next restart reads it once, removes it,
   and logs `[power] restart test words: ...` and the plan `[power] restart plan: [...]; display ...` (both in the boot
   log, before `at_power`). Words: `reset=full|acpi|kbd|warm|efi` (tried first; the usual order follows;
   `efi` = the firmware's `ResetSystem(EfiResetCold)`, never used without the word: the firmware's code has no time
   limit) and `display=off|keep` (`keep`: as before wave 19). The same words among the boot words
   (`\hydra\options.txt`) apply to every restart (the file wins; `display=keep` also covers `hard_reset`).
   `hydra-trial install --test reset=acpi|... --test display=keep --test gop=late KERNEL.efi` puts them
   among a trial boot's words (its own restarts use them).

## NUC test (over SSH; no person needed unless it hangs)

Notes for the test file (review 1):
- the restart removes `/run/hydra/restart-test` **before** its pool commit: a restart that hangs or is cut before
  the commit leaves the file, and the **next orderly restart** uses it again (remove it by hand after a hang:
  `sudo rm -f /run/hydra/restart-test`); a crash or a power cut also leaves a file written but not yet used;
- the file is read in a task of its own, at most 3 s (`[power] ... not read within 3 s ...: the boot words only`),
  so a stuck file server never holds the restart; the trial feeder's own restart does not read it;
- when the 3 s wait gives up, a reader that finishes later leaves the file in place (its words were not used): the
  next orderly restart uses them;
- `power::reboot` turns the display off only when `stop_others` stopped every other CPU (else `[power] display left on`);
- `power::hard_reset` (panic, boot-log restart) turns the display off only when no other CPU runs (the
  configuration ports have no lock); with other CPUs running it leaves the display as it is.
- not handled by the display-off sequence: sprite planes (never enabled by Hydra) and an eDP panel's power
  sequencer/backlight (the NUC has none).

Each step: restart, wait until SSH answers, then look at the new boot's log.

```
# 1. the default: display off, then 0xCF9 full reset
sudo reboot
# (back up)
sudo dmesg | grep -a -E '^\[gop\]|^\[igfx\] (no screen|probe end|after:|edid)'
# the restart's own lines are in the previous start's boot log on the ESP (\logs\bootNNN.txt, the
# second-highest start number; mtools as in scratch/nuc_state.sh): grep -a '\[power\] restart'
```

`[gop] the firmware had connected the screen (no retry)` or `... screen in round K; screen found` = fixed for that
method. If still headless, the `[igfx]` block shows whether the monitor answered (an `edid gmbus-... valid` line) and
whether the firmware programmed anything (`ddi-func-a`, `ddi-c` registers).

Then, one at a time (each needs its own restart):

```
echo 'reset=acpi'           | sudo tee /run/hydra/restart-test && sudo reboot   # what Linux does (0xCF9 0x06)
echo 'reset=efi'            | sudo tee /run/hydra/restart-test && sudo reboot   # the firmware's cold reset
echo 'reset=warm'           | sudo tee /run/hydra/restart-test && sudo reboot
echo 'display=keep'         | sudo tee /run/hydra/restart-test && sudo reboot   # wave-18 behaviour, for comparison
```

Needs a person only if a restart does not come back within ~2 minutes (power button): most likely with `reset=efi`.
The KVM switch: a person can tell whether it switched to its other input during the restart (an auto-switching KVM
would explain "no monitor" at the firmware's look; the `[igfx]` EDID lines show it too).

## If GOP still does not come: Hydra's own mode set (the plan as it was; done in wave 30: `docs/late-screen.md`)

The driver already has the pieces (`userland/drivers/intel-gpu`: `modeset::enable` for HDMI through WRPLL 1 and
DisplayPort with link training, EDID parsing, GTT, the power well). Without a GOP picture:

1. kernel: `igfx::wanted()` also on a start without a framebuffer when the probe saw an EDID (18-C refused it; since
   wave 30 it starts the driver on any start without a screen, with `noscreen`);
2. intel-gpu: no `fb=` argument -> EDID over the GMBUS pin of the VBT's HDMI port (NUC: DDI C), preferred mode,
   power well, a framebuffer in stolen memory mapped at GTT offset 0 (where the GOP's was) or a DMA buffer, then
   `modeset::enable`;
3. a new message to the kernel with the framebuffer (physical address, size, mode): `gop::install` late, the console
   redrawn; then the desktop start that 18-C holds back on a start without a screen.

About 400-600 lines (kernel late install and boot-flow gating, the driver's no-GOP path), testable on the host against
the register model, verifiable only on the NUC. Worth doing once the probe shows the monitor answering DDC on a start
without a screen; if it does not answer, no mode set can help (the cause is the monitor or KVM side).
