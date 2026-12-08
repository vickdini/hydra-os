# NUC graphics tests (wave 14): checklists

Hydra is getting a real driver for the NUC's graphics (Intel HD 5000). The NUC is the only
machine with that graphics chip, so a few short runs on it are needed. Each run uses a small
**test kit** (a folder of about 10 MB): it puts a test version of Hydra onto your existing
Hydra USB stick, and takes it off again afterwards. **No new stick needs to be written**, and
the NUC's own disk is never touched.

You need: the Windows PC, the Hydra USB stick, the NUC with its monitor, keyboard and mouse.

## Run 1: reading out the graphics chip (about 25 minutes)

This run changes nothing on the screen. The test version of Hydra only *reads* how the
graphics chip is set up and asks the monitor for its description, and writes all of it
into its log on the stick.

### A. Put the test version on the stick (Windows PC, 5 minutes)

1. Unpack the kit `kit-gpu-run1.zip` into a folder (right-click > "Extract All").
2. Plug the Hydra stick into the PC. If Windows says a drive "needs to be formatted":
   **click Cancel. Never format it.**
3. In the kit folder, **right-click `hydra-test-kernel.cmd` > "Run as administrator"**, and
   confirm. A window shows `Hydra stick: disk ...`, then **"The test kernel is on the stick"**
   and **"Done"**. Press Enter to close it.
   - If it says "STOPPED: ...", take a photo or copy of the window and send it; stop here.
4. Eject the stick ("Safely remove") and unplug it.

### B. Start the NUC from the stick (about 10 minutes)

1. Note **which socket of the NUC the monitor cable is in**: HDMI or Mini DisplayPort (the
   NUC has one of each on the back), and the monitor's make and model (on its back or in its
   menu).
2. Plug the stick into the NUC, switch it on, press **F10** and choose the stick's **"UEFI"**
   entry, as usual. Let the start menu count down (entry 1 starts by itself).
3. The desktop appears as always. **Nothing should look different.**
4. Wait **2 minutes** without doing anything.
5. Then take the "You are trying Hydra" window by its title bar and **drag it around in
   circles for about 1 minute** (this measures how fast the screen is drawn today, to
   compare with the new driver later).
6. Open the start menu > **Shut Down**, and wait until the black screen says "Hydra has
   stopped". Press Enter (the NUC switches off).
7. **Only if you have a cable for the other socket** (HDMI if you used Mini DisplayPort, or
   the other way round; an adapter is fine): with the NUC switched off, move the monitor to
   the other socket and do steps 2 to 6 once more. Afterwards put the cable back where it was.

**If something goes wrong** (the screen stays black, the NUC freezes, or a red "KERNEL
PANIC" text appears): take a photo of the screen, wait one minute, hold the power button for
5 seconds to switch off, and go on with part C. Do not try again.

### C. Bring the logs back and remove the test version (Windows PC, 5 minutes)

1. Plug the stick into the PC.
2. In the kit folder, **right-click `read-hydra-logs.cmd` > "Run as administrator"**. It puts
   a folder and a zip file `hydra-logs-<date>.zip` on the Desktop.
3. Then **right-click `hydra-test-restore.cmd` > "Run as administrator"**. It says "The
   original Hydra kernel is back". The stick is now exactly as before the test.
4. Eject the stick ("Safely remove").
5. Send back: the **zip file**, which socket(s) you used (HDMI / Mini DisplayPort), the
   monitor's make and model, whether anything looked different from usual, and any photos.

## Run 2: the new graphics driver (about 35 minutes)

This run switches the new driver on. It also repeats run 1's read-out, so it works even if
run 1 was not done. Use the kit `kit-gpu-run2.zip`. Have paper or a phone ready for notes.

### A. Put the test version on the stick (Windows PC, 5 minutes)

As in run 1, part A, with `kit-gpu-run2.zip` (if run 1's test version is still on the
stick, the script simply replaces it).

### B. Start the NUC from the stick (about 25 minutes)

1. Note which socket the monitor cable is in (HDMI or Mini DisplayPort) and the monitor's
   make and model, as in run 1.
2. Start the NUC from the stick as usual (F10, the stick's "UEFI" entry).
3. **Watch the screen from the start menu on.** About half a minute later the screen may go
   black or flicker a few times for about 10 seconds, and once show a different picture size
   (bigger letters or black borders) for about 3 seconds. That is the driver's own test.
   **Note what you saw.** If the screen stays black for more than 2 minutes, see "If
   something goes wrong" below.
4. Log in as usual. **Does the desktop look as always** (sharp, the right size, the right
   colours)? Note anything odd.
5. Move the mouse pointer over the whole screen. Is it smooth? Does it flicker, jump or leave
   trails?
6. Wait **2 minutes** without doing anything. Then drag the "You are trying Hydra" window in
   circles for **about 1 minute**, as in run 1. Does it feel smoother, the same, or worse than
   usual?
7. Press **Ctrl+Alt+F1**: a black text screen should appear. Then press **Ctrl+Alt+F2**: the
   desktop should come back. Note if either did not work.
8. **Restart test (3 times):** press Ctrl+Alt+F1 (log in on the text screen if it asks, as
   usual), type `service kill intel_gpu after 15` and press Enter, then at once press
   Ctrl+Alt+F2. Within about 30 seconds the desktop may flicker once; it should stay usable.
   Do this **three times** in a row. Note whether the desktop stayed or came back each time.
9. **Cable test:** pull the monitor cable out of the NUC, wait 10 seconds, plug it back in.
   Does the desktop come back within about 10 seconds?
10. **Only if you have a cable for the other socket:** while the desktop runs, move the
    monitor to the other socket. Does the picture appear there within about 10 seconds?
    Then move it back.
11. Open the start menu > **Shut Down**, wait for "Hydra has stopped", press Enter.

**If something goes wrong** (the screen stays black, the NUC freezes, a red "KERNEL PANIC"
text): take a photo of the screen, wait one minute, hold the power button for 5 seconds, and
go on with part C. Do not try again.

### C. Bring the logs back and remove the test version (Windows PC, 5 minutes)

As in run 1, part C (`read-hydra-logs.cmd`, then `hydra-test-restore.cmd`, both "Run as
administrator"). Send back: the zip file, the socket(s), the monitor, your notes from steps
3 to 10, and any photos.

## Run 3: restarts and a resolution change (about 25 minutes)

Use the kit `kit-gpu-run3.zip`. This time there is no self test at the start (no black
screen, no big letters).

### A. Put the test version on the stick (Windows PC, 5 minutes)

As in run 1, part A, with `kit-gpu-run3.zip`.

### B. Start the NUC from the stick (about 15 minutes)

1. Start the NUC from the stick as usual and log in. Does the desktop look as always?
2. Drag the "You are trying Hydra" window in circles for **about 30 seconds**. Note how
   smooth it is (this is the comparison for step 3).
3. **Restart test (3 times):** press Ctrl+Alt+F1 (log in on the text screen if it asks),
   type `service kill intel_gpu after 15` and press Enter, then at once press Ctrl+Alt+F2.
   Wait 30 seconds. Then **drag the window in circles for 20 seconds**. Note each time:
   - did the screen go black or show the text screen at the kill (it should not)?
   - any white lines or other marks around the window?
   - as smooth as in step 2?
4. **Resolution change:** open the start menu > **System Settings** > **Display and
   Monitor** (or "Display Configuration"). Pick a smaller **Resolution** (for example
   1280 x 720) and click **Apply**. The screen may go black for a moment and then show
   the smaller picture. When KDE asks whether to keep it, click **Revert** (or wait 15
   seconds): the picture should go back to normal. Note what you saw. If nothing in the
   list can be chosen, or the page does not open, just note that.
5. Press **Ctrl+Alt+F1**, then **Ctrl+Alt+F2**: text screen, then desktop back?
6. Open the start menu > **Shut Down**, wait for "Hydra has stopped", press Enter.

**If something goes wrong** (the screen stays black for more than a minute, the NUC
freezes, a red "KERNEL PANIC" text): take a photo, wait one minute, hold the power button
for 5 seconds, and go on with part C. Do not try again.

### C. Bring the logs back and remove the test version (Windows PC, 5 minutes)

As in run 1, part C. Send back: the zip file and your notes from steps 1 to 5.

## Run 4: a short check of the final driver (about 10 minutes)

Use the kit `kit-gpu-run4.zip`. Like run 3, there is no self test at the start. This run also
tests the new versions of the put-on and take-off scripts.

### A. Put the test version on the stick (Windows PC, 3 minutes)

As in run 1, part A, with `kit-gpu-run4.zip`. If a test version from an earlier run is still
on the stick, the script replaces it. If the window says "STOPPED: ... BOOTX64.ORG is
damaged", take a photo, send it, and stop here (the stick is unchanged).

### B. Start the NUC from the stick (about 5 minutes)

1. Start the NUC from the stick as usual and log in. **Is the picture there**, and does the
   desktop look as always?
2. Drag the "You are trying Hydra" window in circles for **about 20 seconds**. Smooth?
3. **One restart:** press Ctrl+Alt+F1 (log in on the text screen if it asks), type
   `service kill intel_gpu after 15` and press Enter, then at once press Ctrl+Alt+F2.
   Wait 30 seconds, then drag the window again for 20 seconds. Did the picture stay, with
   no white lines, as smooth as before?
4. Press **Ctrl+Alt+F1**, then **Ctrl+Alt+F2**: text screen, then desktop back?
5. Open the start menu > **Shut Down**, wait for "Hydra has stopped", press Enter.

**If something goes wrong** (the screen stays black for more than a minute, the NUC
freezes, a red "KERNEL PANIC" text): take a photo, wait one minute, hold the power button
for 5 seconds, and go on with part C. Do not try again.

### C. Bring the logs back and remove the test version (Windows PC, 3 minutes)

As in run 1, part C (`read-hydra-logs.cmd`, then `hydra-test-restore.cmd`, both "Run as
administrator"). The restore window should say "The original Hydra kernel is back". Send
back: the zip file, your notes from steps 1 to 4, and a photo of any window that says
"STOPPED".

## Run A and A2: first 3D drawing on the graphics chip (about 20 minutes)

This run switches on the chip's 3D part for the first time. The test version first tests it
by itself, then runs a small drawing program, and writes everything into its log; only then
does the desktop start. **You do not need to judge anything on the screen**: just let it run
and note anything unusual. Use the kit `kit-gpu-render-a2.zip` (run A2 repeats run A, whose
drawing program did not start; the steps are the same).

### A. Put the test version on the stick (Windows PC, 3 minutes)

As in run 1, part A, with `kit-gpu-render-a2.zip`. This kit also adds a small test program
to the stick: the window says **"Test program added: hydra\test\i915gl.elf"** before "Done". If
it says "STOPPED: ...", take a photo, send it, and stop here.

### B. Start the NUC from the stick (about 10 minutes)

1. Start the NUC from the stick as usual (F10, the stick's "UEFI" entry).
2. After the start menu the screen may stay on the Hydra logo or show text lines starting
   with `[gltest]` for **up to 5 minutes**. That is the test; do not press keys. Then the
   desktop (or the login screen) appears as usual. Log in if it asks.
3. Does the desktop look **as always**? Note anything different (black or striped areas,
   flicker, windows that do not draw).
4. Wait **1 minute**, then open the start menu > **Shut Down**, wait for "Hydra has
   stopped", press Enter.

**If something goes wrong** (the screen stays black or frozen for more than 6 minutes, a red
"KERNEL PANIC" text): take a photo, wait one minute, hold the power button for 5 seconds,
and go on with part C. Do not try again.

### C. Bring the logs back and remove the test version (Windows PC, 3 minutes)

As in run 1, part C (`read-hydra-logs.cmd`, then `hydra-test-restore.cmd`, both "Run as
administrator"). The restore window should say "The original Hydra kernel is back" and
"Removed the test program hydra\test\i915gl.elf". Send back: the zip file, your notes from
step 3, and photos of anything unusual.

## Run B: the desktop drawn by the graphics chip (about 30 minutes)

This run first repeats the 3D test of runs A to A3 (with more detail in the log), then lets
the desktop itself be drawn by the graphics chip, if the test allows it. Use the kit
`kit-gpu-render-b.zip`. Have paper or a phone ready for notes.

### A. Put the test version on the stick (Windows PC, 3 minutes)

As in run A, part A, with `kit-gpu-render-b.zip`. The window says **"Test program added:
hydra\test\i915gl.elf"** before "Done".

### B. Start the NUC from the stick (about 20 minutes)

1. Start the NUC from the stick as usual (F10, the stick's "UEFI" entry).
2. As in run A, the screen may stay on the Hydra logo or show `[gltest]` lines for **up to
   5 minutes**; do not press keys. Then log in as usual.
3. Does the desktop look **as always**? Note anything different: black, striped or
   scrambled areas, flicker, windows that do not draw or draw late, a wrong mouse pointer.
4. Drag the "You are trying Hydra" window in circles for **about 1 minute**, as in run 2.
   Does it feel smoother, the same, or worse than usual?
5. Open **Konsole** from the start menu, type a few words, and open and close the start
   menu a few times. Do menus and text draw properly?
6. Open **Firefox** and go to `get.webgl.org`. Is there a spinning cube? Close Firefox.
7. Press **Ctrl+Alt+F1** (a black text screen), then **Ctrl+Alt+F2** (the desktop back).
   Note if either did not work.
8. **Restart test (3 times):** as in run 2 step 8: Ctrl+Alt+F1, type
   `service kill intel_gpu after 15`, Enter, at once Ctrl+Alt+F2. The desktop may flicker
   or go black for a moment; note each time whether it stayed or came back, and how long
   it took.
9. Leave the desktop alone for **5 minutes** (the log measures how busy it is).
10. Open the start menu > **Shut Down**, wait for "Hydra has stopped", press Enter.

**If something goes wrong** (the screen stays black or frozen for more than 6 minutes, a red
"KERNEL PANIC" text): take a photo, wait one minute, hold the power button for 5 seconds,
and go on with part C. Do not try again.

### C. Bring the logs back and remove the test version (Windows PC, 3 minutes)

As in run A, part C (`read-hydra-logs.cmd`, then `hydra-test-restore.cmd`, both "Run as
administrator"). Send back: the zip file, your notes from steps 3 to 8, and photos of
anything unusual.

## Run C: the desktop on the graphics chip, again, with restarts (about 30 minutes)

Run C repeats run B with the fixes for what run B found: the desktop must now survive the
restart test. Use the kit `kit-gpu-render-c.zip`. The steps are those of run B, part A to C,
with these changes in part B:

- Step 8 (restart test, 3 times): after each, wait until the desktop is back (up to 30
  seconds), then move a window a little. **Note whether the desktop came back each time,
  and whether it then looked and worked as before.**
- After step 8: if the login screen appeared instead of the desktop, log in again (password
  `live`) and note whether the desktop then stays.
- Step 3: note again whether the "Install Hydra" icon on the desktop shows its picture.

## For the developers

- The kit: `tools/nuc/make-test-kit.sh NAME "WORDS"` builds `kit-NAME/` and `kit-NAME.zip`
  (in `E:\hydra-nuc`) from the tree's `dist/x86_64/bootx64.efi`, with
  `hydra-test-kernel.cmd/.ps1`, `hydra-test-restore.cmd`, `read-hydra-logs.cmd/.ps1` and
  `test-words.txt`. The script finds the stick as `read-hydra-logs.ps1` does (a USB disk:
  partition 1 an EFI partition of at most 1 GB, partition 2 a Hydra pool partition), gives
  the EFI partition a drive letter for the moment (`Add-PartitionAccessPath`, `mountvol` as
  the fallback), keeps the original kernel as `\EFI\BOOT\BOOTX64.ORG` and the original
  `\hydra\options.txt` as `options.org` (`options.none` if there was none), copies the test
  kernel over `\EFI\BOOT\BOOTX64.EFI` (checked by SHA-256), appends the kit's words to
  `options.txt` and notes the kit in `\hydra\test-kernel.txt`. A second kit replaces only
  the kernel and the words (the originals stay kept); `-Restore` puts the originals back.
  `-TestRoot DIR -NoPause` runs it on a folder (no administrator rights needed).
- The kernel must fit the stick's pool: a kit kernel is built from a tree no older than the
  stick's own (the stick's userland in the pool is not changed by a kit).
- Run 1's word is `igfxprobe` (`src/arch/igfx_probe.rs`): a kernel task 5 s after the boot
  log's writer starts reads the Intel display's state and writes one `[igfx]` block into
  the boot log; `tools/nuc/igfx_parse.py LOG... [--out DIR]` decodes it.
- Run 2's words are `igfxprobe intelgpu=test`: the probe as in run 1, and the driver
  (`userland/drivers/intel-gpu`, service `intel_gpu`) with its self test before it registers
  (a full mode set to the firmware's mode, another EDID mode for 3 s, back). Read the
  `[intel-gpu]` lines (taking over, mode sets with their times, `test:` lines with frame
  counts, hot plug, the minute's `60s:` statistics: flips, flip wait, flush time),
  `[display]` (virtio-gpu line = the GPU path is used; its `60s` lines against run 1's copy
  times), `[igfx]` (planes saved, console takeovers) and the supervisor's restarts of
  `intel_gpu`. Without the words nothing of the driver runs (and never in VMs).
- Run 3's word is `intelgpu` (no self test). Since run 3: display-server flushes the CPU
  caches itself (`GPU_F_CPU_FLUSH`; `[display] 60s gpu flush:` lines give the time), a
  restarted driver keeps its predecessor's picture on the screen until display-server's
  next one (`[intel-gpu] restarted, keeping the picture on the screen`), the self test runs
  only at the first start, and the driver logs the link (`[intel-gpu] port C: HDMI
  signalling, DP++ socket ...` or `DisplayPort: DPCD ...`, a converter as a branch
  device) and retrains a DisplayPort link that drops.

- **Since 14-R the driver is on by default** on a Haswell display (the NUC's HD 5000): a
  stick built from 14-R or later needs no word for it. The word `nointelgpu` turns it off
  (the firmware framebuffer is used as before 14-I, and `igfxprobe` works again); safe mode
  (start menu entries 2 and 3) also turns it off. If the NUC's picture is wrong with a new
  stick, choose entry 2 (safe start), or add `nointelgpu` to `\hydra\options.txt` on the
  stick's EFI partition. VMs have no Intel display device, so nothing changes there.

- **Run A / A2 (14-R)**: words `intelrender=test gltest`, and the kit's `bin\i915gl.elf`
  (`KIT_BIN=esp/bin/i915gl.elf`). `hydra-test-kernel` puts it on the EFI partition as
  `\hydra\test\i915gl.elf`, notes it as `added:` in `test-kernel.txt`, and `-Restore`
  deletes it again. The kernel reads it from there while the firmware serves the boot
  volume (`gltest::stash`); it never goes into the pool. (Run A put it into `\bin`, whose
  files Hydra imports into the pool's `/bin`: on the NUC it was not imported, and a kit
  must not change the pool anyway.) `intelrender` starts the render engine in `intel_gpu`
  and offers the i915 render node; `=test` runs its self tests at the first start
  (`[intel-gpu] render test NAME: PASS|FAIL|INFO ...`, then `render tests: N failed`).
  `gltest` makes the console run the program twice in `/ubuntu` before the desktop
  (`src/admin/gltest.rs`); its output is in the log as `[gltest]` lines (`I915GL PASS
  <renderer>` or `I915GL FAIL ...`, Mesa's loader lines, the times). See
  `docs/intel-render-design.md`.

- **Run B (14-R)**: words `intelrender gltest kwingl`, `KIT_BIN=esp/bin/i915gl.elf`.
  `gltest` runs i915gl twice; besides the clears and draw tests it now checks every pixel of
  big read-backs (`[i915gl] big ...` lines: how many wrong, what they hold, which rows) and
  position-coded pictures (`[i915gl] pattern ...`: "x,y holds x',y'"). The gate
  (`[gltest] gate: ...`) turns KWin's OpenGL compositing on for this boot when both runs
  printed `I915GL BASIC PASS` (clears and draw on Haswell) and `kwingl` was given; the big
  and pattern results are reported but do not gate. `[gltest cpu] sN ...` lines are `top`
  samples of the desktop's processes every 10 s for 15 minutes. `[intel-gpu] render:
  swizzling was ...` gives the firmware's bit-6 swizzle settings (turned off since de91119f).
  `[display] i915 bind:` lines list the big buffers' addresses; the totals line has the
  buffers shown on the screen ("scanout buffers") and the flips that waited for drawing.
- **Run C (14-R)**: words and program as run B. New in the log: `[gltest again]` (the GL
  test's results 2 and 10 minutes later: run B's first copy was lost from the log file),
  `[i915gl] test mipmap`, `[display] i915: the driver restarted: ...` at each kill, and
  `[gltest] kwin_wayland died by a signal ...` if KWin still dies (new sessions then
  composite in software). The `[gltest cpu]` samples go into the log only.
