# The live session copied into RAM

*Wave 15 group 15-R built it (merge e219e3e5, 2026-12-09). Wave 25 group 25-L (2026-12-22)
audited it against the user's wish, tested it on top of waves 16 to 24, and added the full copy
in the background, the end-of-copy notification and the VM test. This page is the feature's
only design doc.*

## The user's wish (2026-11-24)

At a boot from the live stick, Hydra measures the RAM and picks a mode:

| RAM | Mode | Afterwards |
|---|---|---|
| 8 GB or more | **full**: every block the live pool uses goes into a RAM disk | the stick can be removed; Hydra says so |
| 4 to 8 GB | **install**: the installer's files go into RAM | the installer keeps working if the stick is pulled; the desktop still runs from the stick |
| under 4 GB | **off** | everything runs from the stick, as before |

The start menu can override the choice. The boot screen and the boot log say which mode was
picked and why.

## What 15-R built (still in place)

- **The choice** (`zfs-server/src/zfs/toram.rs`, `decide`, `install_fits`): it compares the
  pool's real size with the RAM, not fixed GB steps. `ram_mib` is the RAM the kernel can use,
  which is the machine's RAM less about 1 GiB.
  - **Full** when `ram_mib >= used + 512 MiB (the session's own writes) + 3072 MiB` (left for
    programs).
  - **Install** when `ram_mib >= 4096` and the install set plus 2304 MiB fit.
  - **Off** otherwise.

  The start menu's letters ask for a mode with tighter margins (2048 MiB and 1536 MiB):
  **M** copies everything, **I** copies the installer, **S** runs from the stick. The boot
  word `toram=full|install|off|auto` does the same, also through `\hydra\options.txt`.
- **The RAM disk** (`MemDisk`) has one table entry per pool block, pointing at a 4 KiB slot,
  and lives in two kept memory objects of zfs-server. So it survives a zfs-server restart,
  which finds the pool in RAM again (`ramdisk::resume`) after a check of the label and the
  newest uberblock.
  - Writes always go to RAM, never to the stick.
  - Freed blocks give their slot back.
  - A budget (`slot_limit`: the RAM less the margin) turns a full RAM disk into ENOSPC rather
    than an out-of-memory machine.
- **Which blocks are copied:** only the pool's allocated blocks, read from its space bitmap,
  not the whole stick. Install mode copies:
  - the pool's metadata: label, uberblocks, bitmap, the dnode array, every directory and
    symbolic link;
  - the objects under the installer's paths (`INSTALL_PATHS`);
  - the paths in `/opt/hydra-install/toram.list`, which `tools/build-image/toram-list.sh`
    writes at the image build: the installer's libraries, Qt plugins, Python, PAM, fonts,
    icons and so on.
- **The check before use:**
  - every block reachable from the uberblock is compared with the Fletcher-4 checksum in its
    block pointer;
  - every other copied block is read from the stick a second time and compared;
  - a failure leaves the pool on the stick, with the reason.
- **What the user sees:**
  - a line under the boot logo with the copy's progress, then the outcome;
  - `[zfs-server] toram:` and `[toram]` lines in the boot log;
  - `/run/hydra/toram` (mode, state, `stick_removable`, why);
  - the "You are trying Hydra" window, which says where Hydra runs from;
  - the boot log stops writing to a stick that was pulled while Hydra runs from RAM.
- **A pulled stick in install mode:** reads of files outside the set fail with EIO at once.
  The failure is logged once; the server never waits on a gone device.

## What was open (audit of 2026-12-22) and what 25-L did

| Gap | Fix |
|---|---|
| **The copy ran before zfs-server registered**, so before anything else started: the boot waited for the whole copy. On the 9.2 GB pool of today's stick that is 5 to 6 minutes in a VM. The brief asked to measure a background copy against it ("the user wants a fast start"). | **Full mode now copies in the background by default** (below). The boot word `toram_wait` keeps the old way. |
| **No notification when the stick can be removed.** The live window said so only if the copy had ended before the login, always the case with the old timing. | `hydra-live-hint` stays running while a background copy goes on. At its end it sends a Plasma notification, **"You can now remove the USB stick"**, or "Keep the USB stick in" if the copy was given up. Plasma 6 on Hydra shows it (screenshot of 2026-12-22). |
| **`/run/hydra/toram` was written once at boot** (`devices.rs`, `boot_flag_files`). It was only written again at the next device change: in the first test it changed only when the stick was pulled. | A kernel task (`fs::toram::follow`) writes it again every 3 s while a background copy runs, and once at its end (`devices::refresh_toram`). It now also carries `background`, `done`, `total`, `line`, `copy_ms`, `verify_ms`, `done_ms`. |
| **The thresholds assume a ~4.5 GB pool.** Today's stick pool uses **9.2 GB**: the diagnostics tools, Firefox and Wine, plus the 2.7 GB install image. So "full" needs about 12.8 GB of usable RAM, which means a 14 to 16 GB machine; a 12 GB machine gets install mode. The install set is **3.5 GB**, not ~1 GB: 2.7 GB of it is the install image the installer writes to the disk. So install mode by itself needs about 6 GB of usable RAM (a 7 to 8 GB machine). | Nothing changed: the choice already follows the pool's real size, and the numbers are measured. Making the stick smaller is a separate decision (see "Open"). |
| No VM test of the feature as a whole (15-R tested by hand). | `tools/live-toram/toram_vm.sh` (below). |

## The full copy in the background (25-L)

In `Background` (`zfs/toram.rs`) and `ramdisk::start_background`:

1. **The switch happens once, at the start, before zfs-server registers.** The pool moves onto
   a RAM disk that is *over* the stick, as in install mode:
   - a block not in RAM yet is read from the stick;
   - every write goes to RAM.

   Nothing has been served yet, so the switch is atomic. No later switch is needed: at the
   end, the disk only stops looking at the stick (`MemDisk::set_full`).
2. **Copy.** Between requests the server copies the blocks in use that are not in RAM, in runs
   of up to 1 MiB, in block order (`copy_from_lower`).
   - **Writes during the copy:** a block the session wrote is never overwritten by the copy.
     The table entry's top bit (`WRITTEN`) marks it, and stays set when the block is freed.
   - **Pace** (`main.rs`):
     - when no request came for 100 ms, one run, then a look for a request without waiting;
     - under a steady stream of requests, one run every 250 ms all the same;
     - the answer to a request is always sent before a step.

     The first version stepped 8 MiB at every gap between requests. It held the desktop back
     until the whole copy was done (login 424 s instead of 27 s).

     Under a steady load the copy gets one 1 MiB run every 250 ms, about **4 MiB/s**. A
     9 GB pool then takes **30 minutes or more**. In the VM runs the session was mostly idle
     after the desktop came up, so the copy ran near the stick's speed (283 s).
3. **Check.** The trees are followed from the newest uberblock, and each block is compared with
   its pointer's checksum. The pool moves on meanwhile, so:
   - a block the session wrote is trusted, and followed only if it still matches the pointer;
   - a block freed since is skipped;
   - if a block of the dnode array's tree moved on, the walk starts again from the newest
     uberblock once its stack is empty. Blocks already checked are not followed again, so
     such a pass is short. There are at most 64 passes.

   Every block in RAM that the walk did not reach and the session did not write is then read
   from the stick again and compared. A block is in RAM and not written only if it came from
   the stick, so this comparison is always valid.
4. **End.** A last sweep copies any block in use that is still missing (allocated after the
   copy passed it), reading it twice. Then the stick is released and the block cache shrinks.
   - The status page says `active`, and the kernel logs `[toram] the copy into memory is
     done after N ms: the USB stick can be removed`.
   - The desktop's notification follows within 3 s.
5. **The stick pulled during the copy** (review 1):
   - A read that fails is tried again only while the stick answers (its first block reads).
     When it does not, the copy stops at once and waits (`Step::Stalled`, `BgError::Gone`).
     So a pulled stick does not hold up zfs-server's answers or its supervisor ping.
   - Nothing in RAM is forgotten. The status page keeps `copying`, sets `TS_STICK_GONE=1`,
     and the line becomes "Put the USB stick back: Hydra is not yet wholly in memory".
   - The desktop's notice sends "Put the USB stick back", a notification that stays until
     closed. The kernel logs `[toram] the USB stick was pulled before Hydra was wholly in
     memory`.
   - Meanwhile, reads of blocks not in RAM fail at once (EIO), as in install mode.
   - zfs-server looks for the stick every 2 s. When it answers again, the copy goes on where it
     stopped, and the walk takes up the block it was at.
6. **A read error on a stick that answers:** tried again after 1, 2, 4 and 8 s. The fifth
   failure in a row gives the copy up:
   - the session goes on over the stick, in mode **partial**;
   - the blocks already copied stay in RAM (they are good: what failed was a read);
   - a write that finds no free slot takes the slot of such a block (`MemDisk::keep_clean`),
     and that block is then read from the stick again.
7. **A block that differs** from its checksum or from the stick, or no room in RAM:
   - given up as in 6, but the blocks only copied are forgotten (`drop_clean`): they cannot be
     trusted;
   - the session's writes stay in RAM;
   - the notification says to keep the stick in.

   The memory of forgotten slots is reused for writes, but it does not go back to the system.
8. **A zfs-server restart during the copy:** the status page says `copying` with
   `TS_BACKGROUND=1`. The restarted server resumes on the RAM disk over the stick (the session's
   writes and their `WRITTEN` marks are in the kept table) and starts the copy and check
   again. Blocks already in RAM are not read again.

9. **Knowing the stick again** (review 2). A stick that answers after a pull is read only if
   it is the pool's own:
   - **usb-driver** gives the pool view to a disk set up later only on a live stick boot (the
     supervisor's `live` word, from `bootdisk::live_stick`), and only when its pool partition
     has the same unique GUID, the same size and the disk the same serial number
     (`identity::may_readopt`). An installed system's pool on USB never moves to another
     disk, so a `dd` clone plugged in later is never written.
   - **zfs-server** keeps the stick's identity (`toram::stick_id`): FNV-1a of its label block
     and its whole uberblock ring, taken when the pool came to run on the RAM disk. The
     stick is never written in a copy mode, so the same stick gives the same value; a copy
     of it that was booted since (a newer uberblock), another pool, or a blank disk (no
     label) does not. The value is on the status page (`TS_STICK_ID`), so a restarted
     server takes back only the same stick; when it is not known, no stick is taken.
   - It is asked whenever reads were latched as failed and are to go on: the session's
     reads (every 1024th refused read), the copy's reads (`read_lower`), the copy's wait
     for the stick, the first step after *any* stall (a stick swapped during the 1 to 16 s
     wait after a failed read), and every 2 s anyway (`VERIFY_EVERY_MS`, 33 blocks).
   - The desktop's "Put the USB stick back" notice is replaced by "The USB stick is back"
     when it returns. Notifications go through Qt's D-Bus in the hint's own process first
     (`notify-send` and `gdbus` are programs read from the stick, which may be pulled just
     then), then `gdbus` or `notify-send` (5 s each); only the stay-until-closed ones have
     no timeout.
10. **RAM nearly full:** `/run/hydra/toram` is written as `.toram.new` and renamed over the
    old file. When the new file or the rename fails (ENOSPC), the new file is removed and the
    file is written in place, so the notice still learns that the stick can go.

The RAM disk's budget keeps room for the blocks still to copy (`MemDisk::set_reserve`), so the
session's writes cannot take the slots the copy needs.

**Writes in RAM mode are lost at power-off.** That is the live session's promise anyway ("Nothing
you do here is saved"). The stick's pool is never written in any copy mode.

## Measurements (QEMU/KVM, 2 vCPUs, the stick on emulated USB 3 xHCI over a qcow2 on the WSL disk; stick image of 2026-12-11, 9.2 GB in use)

Times are seconds from QEMU's start. "Desktop" is when Plasma was up: the live window's log
line, less the 15 s it waits after Plasma starts. The screenshots 30/60/90/120 s after the login
agree with it.

| Run | RAM (`ram_mib`) | Mode | Copy | Login | Desktop | Stick removable | After the pull |
|---|---|---|---|---|---|---|---|
| wait16 (`toram_wait`, as 15-R) | 16G (15295) | full, before the desktop | 9240 MiB in 135 s (68 MiB/s), check 2.6 s | 157 | ~169 | 154 | files, python3, konsole ok; desktop and Konsole ok |
| bg16c (default) | 16G (15295) | full, in the background | 9306 MiB, done after 283 s (copy 279 s, check 4.1 s, 1 pass) | 20 | ~39 | 297 | the same; "You can now remove the USB stick" at 297 s, before the pull (screenshot) |
| p90b (review 1: pulled at 90 %, back after 100 s) | 16G | full, background | pulled at 295 s; waited with "Put the USB stick back" (status file, kernel log, persistent notification); usb-driver gave the pool view back to the re-inserted stick; the copy went on at 395 s and was done at 427 s | 22 | | 427 | after the second pull: files, python3, konsole ok |
| p90d (review 2: pulled at 90 %, back after 100 s; the stick with a fixed USB serial number) | 16G | full, background | pulled at 251 s; usb-driver gave the pool view back (same partition, size, serial; `live` word); zfs-server took the stick back (label and uberblock ring); "The USB stick is back" replaced the "put it back" notice (Qt D-Bus, same id), and the end notice replaced that; done at 377 s. (p90c, without a fixed serial: QEMU gave the re-inserted stick another serial, usb-driver refused it, the copy kept waiting: as meant; the VM script now sets the serial) | 21 | | 377 | after the second pull: files, python3, konsole ok |
| bg16 (first pacing, fixed) | 16G | full, background | 330 s | 424 | | | the desktop was held back until the copy ended |
| inst12 | 12G (11199) | install | 3413 MiB in 74 s (46 MiB/s) | 96 | ~114 | (never: install mode) | python3 ok; files outside the set EIO (expected); **the desktop froze** (see below); installer not reachable |
| m8i (stick kept in) | 8G (7103) | install | 3413 MiB in 78 s | 99 | ~117 | (never) | not pulled: the installer installed to the blank disk in 232 s; the disk has 1 Hydra pool partition |
| m6i (`toram=install`, stick kept in) | 6G (5066) | install (forced: fits by 3 MiB with the menu's 1536 MiB margin) | 3413 MiB in ~75 s | 97 | | (never) | not pulled: installed in 212 s; 1 pool partition |
| m6 (auto, stick kept in) | 6G (5066) | off: "the installer's files (3527 MiB) do not fit into 5066 MiB of RAM with 2304 MiB left" | none | 106 | ~165 | (never) | not pulled; files, python3, konsole ok (another group's VM was booting on the host at the same time: slow) |
| m3 (auto, stick kept in) | 3G (3008) | off: "under 4096 MiB" | none | 25 | ~52 | (never) | not pulled; files, python3, konsole ok |

Each mode chooses its own trade:
- **Full in the background** gives a desktop 130 s sooner than the copy before the desktop
  (39 s against 169 s). The stick can be removed after 283 s instead of 154 s, because the
  copy only gets the time the session leaves it.
- **Copy before the desktop** (`toram_wait`): the desktop runs from RAM from its first second.
- **Install mode** costs 75 s before the desktop.

Off mode starts like a stick without this feature. A full copy in the background reaches the
desktop about as fast as off mode (39 s against 52 s at 3G).

### Install mode and a pulled stick: the desktop freezes

In install mode the live window and the boot line say "keep the USB stick in". When it is
pulled all the same (inst12), the screen stops changing within seconds: no clock, no clicks.
The session log then fills with KConfig's

    kf.config.core: Couldn't find a single line in "/usr/share/applications/org.kde.plasmashell.desktop" after reading 1572864 bytes.

(80 times in 15 minutes). A read of that file gets EIO at once, as it should (checked from the
console with bash `read`: `read error: Input/output error`). KConfig, though, retries a file it
cannot read, as 15-R noted for the installer's own files. The stick's removal event makes
Plasma look at its `.desktop` files, which are not in the install set, so KWin or plasmashell
spins.

15-R put every file the installer reads in the set, which is why the installer survives a pull
at its last page (IREP), but not the desktop's. This is not a 25-L regression: install mode
behaves the same at 78576c73.

**Review 1, measured without a stick build** (`toram_vm.sh` with `KEEP_STICK`, `REUSE_STICK`
and `CONSOLE_CMD`):
1. A boot in off mode appended paths to `/opt/hydra-install/toram.list` in the stick's pool:
   `/usr/share/applications`, `/usr/share/plasma`, `/usr/share/dbus-1`,
   `/usr/share/knotifications6`, `/usr/share/kglobalaccel`, `/usr/share/solid` and `/etc/xdg`.
   That is 28 MiB more; the set grew from 3527 to 3555 MiB.
2. A boot in install mode (12G) followed, then the stick was pulled. **The desktop went on**:
   - the clock moved and the live window closed;
   - the persistent notice "Keep the USB stick in" stayed up;
   - the session log had no KConfig loop.
3. **The installer runs after the pull** when it is started from the console as the live user:
   its window came up (screenshot `g4-inst2`).
   - The live window's "Install Hydra" button closed the window, but the installer did not
     appear in that run, and the console showed no error. The cause is not found yet.
     Review 2 looked again:
     - the click hit the button (screenshot `g4-before-install`);
     - the launcher is `/usr/bin/hydra-install` (a Python script), and the desktop file is in
       the install set;
     - in install mode the hint quit as soon as its window closed, and the installer's
       output went to /dev/null.

     The hint now logs the click, the installer's pid and its exit status in
     `~/.cache/hydra-live-hint.log`, and the installer's own output in
     `~/.cache/hydra-install-start.log`. It stays running until the installer ends, and it
     says so if the installer ended at once. The hint is built into the kernel
     (`devices.rs` writes it at boot), so these changes ship with it. The `toram-list.sh`
     additions (gdbus, notify-send, PyQt6 QtDBus) need the next stick build. After that,
     check the button after a pull on the NUC, or in `toram_vm.sh INSTALL=1 PULL_AT=...`.
   - Starting the installer *before* the pull, which is what install mode tells the user to
     do, works (m8i and m6i installed to the blank disk).

`tools/build-image/toram-list.sh` now lists these directories, plus `/usr/share/kservices6`,
`kservicetypes6` and `desktop-directories` where present. They ship with the next stick build.
Install mode now also says, on its boot line and in a notification that stays until closed,
that "the USB stick must stay in until the installer's last page".

### Wave 26 (26-D): "Install Hydra" after the pull in full mode

Run `inst16` (2026-12-23): `toram_vm.sh` with `INSTALL=1`, 16G, `toram=full`, the stick image
of 2026-12-11 with this tree's EFI partition (kernel w26-d; the live window comes from the
kernel). Full mode, background copy done at 605 s, the stick pulled, console checks ok
(python3, files, konsole).

- The script's click on "Install Hydra" did nothing: the screenshot before it shows that in
  full mode the window's text ("you can remove the USB stick now") is a line longer, so the
  button sits at y 486, and the script clicked at y 460 (the install-mode place), on the
  text. The window stayed, `~/.cache/hydra-live-hint.log` had no "clicked" line.
- Clicking the button itself (686 486), after the pull: the installer's window came up
  within 20 s, and the hint log says `Install Hydra clicked` then `installer started: pid 763`
  (`hydra-install-start.log`: only Mesa's software-rendering warnings). The installer ran
  to its end from RAM, with the stick gone: both read-back passes (`4096 reads + 0 writes`),
  `install_s` 712, and the blank disk then had 1 Hydra pool partition.

So with this tree the button works after the pull in full mode; the failure that was seen in
the VM was the test's click position. `toram_vm.sh` now clicks at `INSTALL_CLICK_FULL`
(default `686 486`) when the log says `live session: mode full`. If the button still does
nothing on real hardware, the hint log tells which side failed (no "clicked" line: the click
missed or the window was not the hint's; "clicked" without "started": the error is on the
next line; "ended: N" at once: the installer's own output is in `hydra-install-start.log`).
Sticks built before wave 25's review 2 have the old hint behaviour only if they boot their
own (old) kernel: the hint is written by the kernel at boot.

## The VM test

`tools/live-toram/toram_vm.sh NAME MEM [WORDS]`, in WSL as root (`INSTALL=1`, `PULL=0`
optional). It boots an overlay of a stick image with this tree's EFI partition and
`\hydra\options.txt` = WORDS, notes the copy and the login, and takes screenshots. It then pulls
the stick (QMP `device_del`) and checks:

- the console: `/run/hydra/toram`; `md5sum` of files outside the install set; python3;
  `konsole --version`; the live notice's log;
- the desktop: Konsole from the launcher (screenshots);
- with `INSTALL=1`: the installer's clicks of `scratch/inst6/instrep.sh` through to the two
  read-back passes, and the blank disk then holds a Hydra pool partition.

The base stick image must be under `/opt/u2604/tmp` (default `/opt/u2604/tmp/w25l/base-stick.img`,
only read). The script never touches the main pool.

## Open

- **The stick is big for RAM mode.** 9.2 GB is in use, 2.7 GB of it the install image. A
  16 GB machine copies everything; a 12 GB or 8 GB machine gets install mode (an 8 GB VM has
  `ram_mib` 7103 ≥ 3527 + 2304); a 6 GB one runs from the stick. Two ways
  to make the modes more useful:
  - full mode could leave the install image out of the copy, and the installer could ask for
    the stick back;
  - the install set could drop the image and keep only the installer's programs (about
    0.8 GB).

  Both are the user's call.
- **Install mode still copies before the desktop.** That is 73 s for 3.4 GB in a VM. It could
  use the same background machinery (a list of block runs instead of "every used block").
- A background copy given up keeps its memory until power-off.

## Deploy and NUC

**Deploy.** Nothing has to go onto the pool. The kernel carries `hydra-live-hint` (include_bytes)
and zfs-server is built into the kernel. A live stick gets the change with the next stick build
(`scratch/stick_lean.sh` needs no change: `toram-list.sh` and `live-inside.sh` are as 15-R left
them), or by copying the new `bootx64.efi` and `\bin` onto the stick's EFI partition (the stick's
pool is not changed). An installed NUC has no live mode, so the NUC itself only needs the new
kernel when the stick is used.

**NUC test plan.** The live session has no SSH, so steps 1 to 5 need a person at the screen.
The live user's own window and Plasma's notification are what is tested.

1. *(person)* With the stick (new kernel on its EFI partition) in, cold-start the NUC (power off
   first: the old kernel's warm restart has no GOP) and choose the stick (F10). Note the line
   under the logo. On 16 GB it says "Copying Hydra into memory in the background …"; on 8 GB
   it says "Copying the installer into memory", taking about 75 s.
2. *(person)* At the desktop, the "You are trying Hydra" window shows the copy's progress (full
   mode) or "the installer is in memory" (install mode). Note the time from power-on to the
   desktop.
3. *(person, full mode)* Wait for the notification "You can now remove the USB stick" (about 5
   minutes in a VM; on the NUC's USB 3 port probably less). Pull the stick. Open Dolphin,
   Konsole and Firefox, then the installer up to its summary page (Cancel there unless the
   internal disk may be wiped).
4. *(person, install mode)* Keep the stick in. Start the installer and stop at its summary
   page. **Do not pull the stick**: the desktop freezes (see above).
5. *(person)* Optional: start menu letters **S** (off), **I** (install) and **M** (full; on 8 GB
   it may refuse: "too little RAM"), each with a cold start.
6. *(SSH, afterwards)* Boot the installed Hydra, put the stick in and read its boot logs from the
   stick's EFI partition (`\logs\bootNNN.txt`). Look for the `[toram]` and `[zfs-server] toram:`
   lines: mode, why, copy and check times, "the copy into memory is done after N ms". After a
   pull the log stops at the removal; that is expected.
