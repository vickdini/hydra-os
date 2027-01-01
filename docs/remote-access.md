# Remote access and trial kernels

Wave 16, group 16-R. This lets the lead reach a Hydra machine (the user's NUC) over ssh and
boot test kernels on it without the user. If a test kernel panics, hangs or never comes up,
the machine goes back to the good kernel by itself.

All of it was tested in QEMU only (see "Tests" below). The NUC steps are in "First use on
the NUC".

## The parts

| Part | Where | What it does |
|---|---|---|
| sshd | Ubuntu's `openssh-server` in Hydra's Ubuntu root, own config `/etc/hydra/remote/sshd_config` | the only new network service; key only, one account, private addresses only |
| `add-lab-key` | `tools/remote/add-lab-key.sh`, installed as `/usr/local/sbin/add-lab-key` | turns remote access on: makes `hydra-lab`, its sudoers file and its key; `--remove` turns it off |
| `hydra-remote-start` | `/usr/local/libexec/` | started as root at every boot: sshd (only when enabled) and the trial-boot watcher |
| `hydra-trial` | `/usr/local/sbin/` | `install`, `reboot`, `status`, `promote`, `cancel`, `log` |
| `hydra-watchdog` | `/usr/local/sbin/` | `on`, `off`, `status`: the chipset watchdog on normal boots |
| `hydra-shot` | `/usr/local/sbin/` + `src/compat/linux/screen.rs` | `hydra-shot FILE.png`: a picture of the screen (login screen, desktop or console) |
| `hydra-remote-report` | `/usr/local/sbin/` | one text report: kernel, boot entries, watchdog, memory, disks, network, faults, logs |
| TCO watchdog driver | `src/arch/tco.rs` | native driver for the Intel chipset watchdog (ICH7 to 9-series PCH) |
| Trial boots and feeding | `src/arch/trial.rs` | boot words, the feeder task, `/run/hydra/watchdog`, `/run/hydra/boot-image` |
| UDP boot log | `src/arch/netlog.rs` + `tools/remote/logcollect.py` | the boot log, line by line, to a collector on the LAN, only when asked |
| Lead scripts | `tools/remote/nuc-push.sh`, `tools/remote/nuc-run.sh` | push and try a kernel; run a command |
| Installation | `tools/remote/install-remote.sh`, `make-payload.sh` | packages and files into the Ubuntu root (the lead runs it, like the other install scripts) |

## Installing it on a machine

1. Lead: `bash tools/remote/make-payload.sh OUT` gives `hydra-remote-files.tar.gz` and its
   SHA-256.
2. On the machine, as root in the Ubuntu root:
   `install-remote.sh hydra-remote-files.tar.gz SHA256`. It installs `openssh-server`,
   `openssh-sftp-server`, `rsync`, `mtools` and `efibootmgr`, with services kept from
   starting and systemd's ssh units removed. Then it unpacks the files. Nothing listens yet.
3. User, at the machine: `sudo add-lab-key /path/to/lab.pub`. This:
   - makes the `hydra-lab` system account (not shown on the login screen: SDDM `HideUsers`,
     AccountsService `SystemAccount`), with no password and the groups adm, video, render and input;
   - writes `/etc/sudoers.d/hydra-lab` (`hydra-lab ALL=(ALL:ALL) NOPASSWD: ALL`, mode 0440,
     checked with `visudo -c -f` before it is moved into place, then `visudo -c`);
   - installs the key, root-owned, at `/etc/hydra/remote/authorized_keys/hydra-lab`. Only the
     key type, the key and a cleaned comment are kept: options in the file are dropped,
     private keys are refused, and RSA keys must be at least 3072 bits;
   - creates `/etc/hydra/remote/enabled` and starts sshd;
   - prints the key fingerprint, the machine's addresses and the host key fingerprint. The
     lead compares the host key fingerprint on first contact.

   `sudo add-lab-key --remove` stops sshd and removes the key, the sudoers file, the login-screen files, `enabled`
   and the account.

## sshd

Started by `hydra-remote-start` at every boot, from the session script before the display
manager and from the kernel's console boot. It starts only when `/etc/hydra/remote/enabled`
exists. It checks the configuration with `sshd -t` first. It logs to `/var/log/hydra-sshd.log`
(LogLevel VERBOSE) and `/var/log/hydra-remote.log`.

Configuration (`tools/remote/root/etc/hydra/remote/sshd_config`):

- **Port and host key:** port 22, an ed25519 host key only.
- **Logins:** key only (`AuthenticationMethods publickey`). Password and
  keyboard-interactive logins are off, and PAM is off. Root may not log in.
- **One account:** `AllowUsers` lists only `hydra-lab`, and only from 10/8, 172.16/12,
  192.168/16, 169.254/16, 127/8, ::1, fe80::/10 and fc00::/7. On top of that,
  `Match Address` with every other address gives `DenyUsers *`.
- **Keys:** the key file is root-owned at `/etc/hydra/remote/authorized_keys/%u`, so the
  account cannot add keys itself.
- **No forwarding:** all forwarding is off (TCP, stream-local, agent, X11, tunnel), and
  `PermitListen` and `PermitOpen` are `none`.
- **Algorithms:** current ones only. Key exchange: mlkem768x25519, sntrup761x25519 and
  curve25519. Ciphers: chacha20-poly1305, AES-GCM and AES-CTR. MACs: SHA-2 with
  encrypt-then-MAC, and umac-128-etm. ssh-audit reports no failures or warnings.
- **Limits:** `MaxAuthTries 3`, `MaxStartups 40:30:80`, `MaxSessions 20`, client alive
  every 30 s with 4 misses allowed.
- **Files:** sftp uses internal-sftp; scp and rsync work.

## Trial kernels: `hydra-trial`

```
sudo hydra-trial install [--log-to HOST:PORT] [--wait S] [--watchdog-time S] [--test hang=S|panic=S|noup] KERNEL.efi
sudo hydra-trial reboot
sudo hydra-trial status
sudo hydra-trial promote
sudo hydra-trial cancel
sudo hydra-trial log [N]
```

- **install:**
  - Checks that the file is an x86-64 PE program and that the EFI partition has room.
  - Copies the file to `\EFI\hydra\trial.efi` on the boot disk's EFI partition, then reads
    it back and compares.
  - Makes a boot entry "Hydra trial" for it with the boot words
    `trial trialwait=S watchdogtime=S [logto=A.B.C.D:PORT] [test words]`. The entry is **not**
    in BootOrder.
  - Sets **BootNext** to it.
- **reboot:**
  - Sets BootNext again if needed.
  - Says what the pool risks (below) and writes a line to `/var/lib/hydra-trial/history`.
  - Runs `sync` and restarts.
- **status:**
  - Which image runs (`/run/hydra/boot-image`, from the kernel's loaded image path) and
    BootCurrent.
  - The watchdog (found, armed, feeding, last reset cause) and the entries.
  - Whether the last trial reached sshd or the login screen.
  - After a fallback: which `\logs\bootNNN.txt` holds the trial boot's log, and its
    `[watchdog]`, `[trial]` and panic lines.
- **promote:** only from a running trial boot that came up (`up=1`), and never automatic.
  - Only the kernel this boot started: at a trial boot's start `hydra-remote-start` keeps
    the installed kernel's SHA-256 in `/run/hydra/trial-booted`. If `trial.efi` was replaced
    since (`install` of another kernel during the trial), promote refuses.
  - Order, so that an interruption never leaves no good kernel:
    1. the current `hydra.efi` becomes `\EFI\hydra\previous.efi`;
    2. its entry "Hydra previous" is made (not in BootOrder; choose it in the firmware's boot
       menu);
    3. `\EFI\hydra\hydra.efi`, then `\EFI\BOOT\BOOTX64.EFI`, are replaced.
  - Each file is written under a `.NEW` name, read back and compared, then renamed over
    the old one (the old one is renamed away to `.OLD` first, then deleted). The only
    window without `hydra.efi` is between two renames of one directory entry.
  - **After an interruption:** every `hydra-trial` command first tidies the EFI partition.
    A `hydra.efi`, `previous.efi` or `BOOTX64.EFI` that is missing while its `.OLD` is
    there gets the `.OLD` back (the state before that step). Leftover `.NEW` and `.OLD`
    files are deleted. Promote can then simply run again. Meanwhile the firmware still
    starts `\EFI\BOOT\BOOTX64.EFI`, which is replaced last.
  - **Run twice:** when `hydra.efi` already is this trial kernel, it says "already
    promoted" and changes nothing, so `previous.efi` keeps the kernel from before.
  - It stops if the "Hydra previous" entry cannot be made (`hydra.efi` not yet changed).
  - Removes the trial entry, then runs `sync`.
- **install** also ends with `sync`. Hydra's Linux layer has no page cache for `/dev/sdX`:
  each of mtools' writes (`-i /dev/sdX@@OFFSET`) reaches the disk driver before it
  returns. `sync` (`NR_SYNC`: the pool's commit plus `blockdev::flush_all`, the disks'
  cache flush) then empties the disk's own write cache.
- **cancel:** removes BootNext and the trial entry.
- **log:** shows the newest trial boot's log file from the EFI partition.

Why it falls back:

- **The firmware clears BootNext before it starts the entry.** So any restart after that
  starts BootOrder's first entry, the good "Hydra": a watchdog reset, the panic screen's
  restart, the trial's own restart, or the power button.
- **A trial boot arms the chipset watchdog.** It is fed only while the system is healthy
  (below).
- **Until it is up, it is fed only for `trialwait` seconds (600).** "Up" means root made
  `/run/hydra/trial-ok`. `hydra-remote-start` writes that file when sshd listens on port 22,
  the SDDM greeter or the desktop runs, and (w29-n) the network is proven: an inbound ssh
  connection, or the default gateway answers a ping (`echo off >
  /etc/hydra/remote/trial-net-proof` drops that part on a machine without network). See
  docs/nuc-fixes-w29.md section 1.
- **Without a watchdog** (or if it fails to reset), a trial that is not up restarts itself.

Variables written: only `Boot####` (the "Hydra trial" and "Hydra previous" entries, made
with `efibootmgr -C`, which does not add them to BootOrder, and removed with `-B`, which
also takes a removed entry's number out of BootOrder) and `BootNext`. BootOrder itself is
never edited.

### The test words (trial boots only)

| `--test` | boot word | what the trial kernel does |
|---|---|---|
| `panic=S` | `testpanic=S` | a kernel panic at S s of uptime |
| `hang=S` | `testhang=S` | at S s, every CPU stops with interrupts off: an NMI to the others, `cli; hlt` |
| `noup` | `testnoup` | ignores `/run/hydra/trial-ok`, as if it never came up |

On a normal boot the kernel ignores these words.

## The watchdog (TCO)

`src/arch/tco.rs`, written from Intel's ICH9 and 8-series (Lynx Point) datasheets.

- **Finding it:**
  - The LPC bridge at 0:31.0 (a list of known device IDs).
  - `PMBASE` from config 0x40, which must be decoded (0x44 bit 7). The TCO block is at
    `PMBASE + 0x60`.
  - `RCBA` from config 0xF0. GCS at `RCBA + 0x3410` holds the NO_REBOOT bit 5.
- **Arming:**
  - Clear NO_REBOOT, and check that it stayed clear.
  - Clear `TCO_EN` in `SMI_EN`, so the firmware's SMI handler cannot feed or stop the timer.
  - Set `TCO_TMR` to half the wanted time (the reset comes after the second expiry), in
    0.6 s ticks.
  - Reload, clear the status bits, clear TCO_HLT.
  - It refuses when the firmware locked the timer halted (`TCO_LOCK` with `TCO_HLT`).
- **Feeding:** a write to `TCO_RLD`.
- **Disarming:** the timer is halted and GCS (NO_REBOOT) and SMI_EN are put back as found.
  This happens:
  - before every orderly power-off;
  - before every orderly restart: `reboot`, `hydra-trial reboot`, the desktop's restart,
    a restart after `promote`;
  - at `hydra-watchdog off`.
- **Restarts that leave it running:** only these two, each with a long last reload (the
  largest start value, about 20 minutes to the reset):
  - a kernel panic's restart, and the boot log's own restart;
  - a trial that did not come up and restarts itself.

  These cover a restart that hangs: the chipset still resets the machine. The next start
  normally runs the good kernel, which is from this build. It halts or re-arms the timer
  right after `ExitBootServices`, before any driver starts (`trial::after_firmware`).
- **Risk with older kernels.** Does the timer keep running through the chipset's reset on
  the NUC's Lynx Point-LP? That is not verified; QEMU's ICH9 resets it. If it does keep
  running, then after one of the two restarts above the reset can still come within about
  20 minutes. It hits anything without this driver: an older `previous.efi`, a stick, or
  a long stay in the firmware's menus. Orderly restarts and power-offs never leave it
  running. Powering off (not restarting) always clears it.
- **On a normal boot** where the firmware left the timer running (QEMU, some BIOSes), it is
  halted.
- **A machine that cannot stay healthy:** after 3 watchdog resets in a row, each ending a
  normal boot, the kernel sets `/etc/hydra/watchdog` to `off` at the next start.
  - Example: `hydra-watchdog on` with a core service that stays faulted, such as `lx_net`
    with no supported network card. Without this the machine would be reset forever.
  - The boot log says `[watchdog] 3 watchdog resets in a row on normal boots:
    /etc/hydra/watchdog set to off`.
  - `hydra-watchdog status`, and so `hydra-remote-report`, shows "TURNED OFF by the
    kernel".
  - The count is kept in `/run/hydra/boot-history`. A trial's fallback reset does not
    count, and any start without a watchdog reset clears it. The boot word `watchdog=on`
    keeps it on.
- **The boot log** says whether it was found, whether it is armed, and the last reset cause.
  The cause comes from `TCO2_STS.SECOND_TO`, which survives the reset:
  - `[watchdog] TCO watchdog found (LPC 8086:9c43, TCOBASE ..., RCBA ...); the last restart was not a watchdog reset`
  - `[watchdog] armed: the machine resets 60 s after the last sign of health (TCO_TMR 50 ticks)`
  - `[watchdog] no watchdog: no Intel LPC bridge at 0:31.0 (...)` (QEMU's `pc` machine)

**When it is armed:** on every trial boot. On normal boots only after
`sudo hydra-watchdog on`. The setting is kept in the pool at `/etc/hydra/watchdog`, and the
kernel reads it at boot and every 30 s. The boot words `watchdog=on|off` override it.

**When it is fed:** a kernel task, `watchdog-feed`, runs every 2 s and feeds the watchdog
only if all of these hold (`trial::decide`):

- before the supervisor's first sweep: the boot is less than 300 s old;
- after it: the supervisor swept within the last 15 s;
- no core service has been dead, faulted, restarting or deaf to two heartbeats for 90 s in a
  row. The core services are zfs_server, vfs_server, linux_server, lx_proc, lx_sec, lx_ipc
  and lx_net;
- on a trial boot: it is up, or less than `trialwait` has passed.

For the supervisor and core-service reasons, feeding resumes when the system is healthy
again before the reset came (the log says `healthy again`). A trial that did not come up is
never fed again. A hang with interrupts off everywhere stops the feeding as well.

The feeding task does no file-server calls, so a stalled pool cannot starve it. A second
task, `watchdog-io`, does the file work: it looks for `trial-ok`, reads the setting and
writes the status file. It looks for `trial-ok` only after the boot removed the previous
boot's marker (`after_pool`), so an old marker never counts. The kernel writes its files in
`/run/hydra` only when `/run` and `/run/hydra` are root-owned directories that nobody else
can write.

## The UDP boot log

The trial kernel sends its boot log as UDP datagrams when started with
`logto=A.B.C.D:PORT` (`hydra-trial install --log-to`, or the boot word in
`\hydra\options.txt`).

- **Format:** one line per datagram, `HYDRA-LOG <boot id> <seq> <line>`. The boot id is
  random, 8 hex digits. The sequence number starts at 0.
- **Content:** the same text as `\logs\bootNNN.txt`, from the start of the boot, sent once
  the network is up.
- **Sending:** at most 200 lines every 300 ms, through net-server's UDP calls. Nothing is
  received.

On the lead's side: `python3 tools/remote/logcollect.py --port 5514 --dir LOGS` (Python 3.8,
no packages).

- It writes one file per boot, `LOGS/<UTC time>-<boot id>.log`.
- Gaps show as `[logcollect: N lines lost]`.
- By default it accepts datagrams only from the private and loopback networks. `--from NET`
  (may repeat) names the accepted sources instead.
- At most `--max-boots` (100) files are made per run, so made-up boot ids cannot fill the
  disk.
- It trusts the LAN. A machine there can still flood one boot's file with lines, or take
  the 100 files with made-up boot ids. This is accepted: the collector runs only while a
  trial is watched, and the files are only read.

Panics are best effort. The panic handler sends nothing itself: it runs with interrupts off,
and the network card is driven by ring-3 programs. In the QEMU test the test panic's text
did not arrive. It is in the trial's `\logs\bootNNN.txt`, which `hydra-trial status` and
`hydra-trial log` show from the good kernel.

## `hydra-shot`, `hydra-remote-report`, `hydra-watchdog`

- **`sudo hydra-shot FILE.png`:** a picture of what the screen shows, from one of two places,
  through device nodes it makes in a private directory:
  - While the login screen or a session shows: the display service's picture (wave 19,
    19-B): DRM character device 226:250, Hydra's call `NR_HYDRA_SCREEN_SHOT`
    (display-server's `kms.rs`): the framebuffer the compositor shows, linear or X-tiled,
    with the pointer. With a GPU (the Intel display, virtio-gpu) that buffer is what the
    display scans out; the firmware framebuffer keeps the boot logo (hydra-shot showed the
    logo instead of the desktop on the NUC before).
  - Otherwise (the console, the boot logo, an older display service): the kernel's screen
    device, character device 1:250 (`src/compat/linux/screen.rs`), a copy of the firmware
    framebuffer as a PPM.
  - Both need CAP_SYS_ADMIN. `HYDRA_SHOT_SOURCE=drm|fb` forces one source. Not with virgl
    (the picture is the host's).
  - hydra-shot writes the PNG with Python's zlib; the last line says which source it used.
  - spectacle in the session was tried first, but on Hydra it hangs in its GPU setup.
- **`hydra-remote-report [N]`:** read-only. Covers:
  - the kernel and image, boot entries and the watchdog;
  - the last trials, memory, disks, addresses, listening sockets and top processes;
  - sshd's log, and kernel log lines about faults and restarts;
  - the last boot log files.
- **`hydra-watchdog on|off|status`.**

## Lead scripts

```
tools/remote/nuc-run.sh  [-p PORT] [-k KEY] [-K KNOWN_HOSTS] HOST CMD...
tools/remote/nuc-push.sh [-p PORT] [-k KEY] [-K KNOWN_HOSTS] [-l LOGHOST:PORT] [-w WAIT_S] [-t TEST] [-n] HOST KERNEL.efi
```

The defaults are `~/.ssh/hydra-lab` for the key and `~/.ssh/hydra-lab.known_hosts`, or
`$HYDRA_LAB_KEY` and `$HYDRA_LAB_KNOWN_HOSTS`.

- **The host key:** recorded on first contact (`accept-new`). A changed host key is
  refused.
- **nuc-push:**
  - Sends the kernel through ssh's stdin and checks its SHA-256 on the far side.
  - Runs `hydra-trial install`, then `hydra-trial reboot`.
  - Waits until the machine answers again with a new boot id (trial, or good kernel after a
    fallback), then prints `hydra-trial status`.
  - It never promotes.

## Threat model

**Protected:** the machine and the user's data, against everyone except the holder of the
lab key.

**Who can get in:**

- Only someone holding the private half of the key the user installed with `add-lab-key`.
- Only from a private or link-local address (see sshd above).
- Without a key, nobody: no password login exists, and root cannot log in.
- With the key, the holder is root (`NOPASSWD: ALL`). That is the user's decision.
- The key should be kept only on the lead's machine. `add-lab-key --remove` revokes it at
  once.

**What listens:** only sshd on port 22. The UDP log is outgoing only, and only when a trial
asks for it. No other network service was added.

sshd listens on all addresses (no `ListenAddress`). The machine's address comes from DHCP
and changes, and a fixed `ListenAddress` would make sshd fail to start when it does. A
connection from a public address still reaches the key exchange, then is refused for every
account (`AllowUsers` with private sources, plus `Match Address ... DenyUsers *`). Behind a
home router's NAT, no public address can reach port 22 unless someone forwards it.

**The EFI partition and the kernel's log writer.** `hydra-trial` writes the EFI partition
with mtools while Hydra runs, and the kernel's boot log writer writes `\logs` at the same
time. This is safe:
- The kernel never changes the FAT or a directory. It only rewrites the data clusters of the
  pre-sized `\logs\bootNNN.txt` it found at boot.
- `hydra-trial` never writes `\logs`.
- The kernel's disk writes are 4 KiB read-modify-write blocks. The installer's and the
  stick's 512 MiB FAT32 has 4 KiB clusters and a data area aligned to 4 KiB, on a
  partition aligned to 1 MiB (checked with mkfs.fat), so every block holds one cluster of
  one file.
- `hydra-trial` reads back everything it writes.

**What the network sees:**

- ssh is encrypted.
- The UDP log is **plain text**. Anyone on the LAN can read it while a trial runs with
  `--log-to`. It holds the boot log (hardware, paths, service messages), not keys or
  passwords. Hydra writes no secrets to its boot log, but it is the user's LAN: the log is
  sent only when the lead asks for it.
- A forged UDP datagram can only add lines to the lead's collector files. `--from` limits
  that.

**Firmware variables:** only `Boot####`, `BootNext` and `BootOrder` are changed, all through
efibootmgr. No other variable is written: no Secure Boot keys, no `OsIndications`.

**Not covered:**

- a lead machine that is compromised;
- someone on the LAN who also holds the key;
- physical access.

## What a bad trial kernel can still break

The trial kernel runs with all of Hydra's power on the same disk. The fallback brings the
good kernel back; it does not undo writes.

- **The pool.** The trial boots the same Hydra pool, read-write. Hydra's pool has snapshots
  (Hydra shell, console only) but no rollback, and nothing a Linux program could call before
  the restart. So `hydra-trial reboot` takes no snapshot, and says so.
  - A trial with a file-server or driver bug can corrupt files or the pool.
  - Recovery: the good kernel, the Hydra shell (Ctrl+Alt+F1: `zfs verify`), and backups.
  - Keep a backup of anything important on the NUC before the first trials.
- **The EFI partition.** The trial kernel writes its boot log files to `\logs` (as every
  kernel does). A bad FAT writer could damage the EFI partition, including `hydra.efi`.
  Recovery then needs the install stick.
- **Firmware variables.** A bad kernel could in principle write any UEFI variable while
  boot services run. Hydra's kernel writes none.
- **Hardware.** A bad driver could program a device wrongly; a power cycle fixes that.
  Nothing writes flash, and no firmware updates run.
- **A hang that the watchdog cannot catch:**
  - The firmware may lock the TCO timer off (`TCO_LOCK` set while halted). Then the log
    says "not armed", and a hang needs the power button. A trial that is not up still
    restarts itself, as long as the kernel runs.
  - On 100-series and later chipsets the TCO block moved; there it is "no watchdog".
- **The first boot of a trial that disables networking** cannot be seen from the lead until
  it falls back. Its log is in `\logs` afterwards.

## Starts without a screen (wave 18, 18-C)

Found on the NUC on 2026-12-18: on 4 of 6 trial starts the firmware offered no
`GraphicsOutput` handle at all (its fast-boot path did not connect the graphics controller's
GOP driver, or the GOP driver found no display behind the KVM switch). Before wave 18 the
kernel then never left the firmware (`[!] Leaving the firmware failed: Hardware GOP
framebuffer driver not available.`): no driver started, the ZFS file server answered
`error -5`, and the boot stopped. sshd never came up.

Now:

- **Retry.** When the first look finds no output with a framebuffer, the kernel calls
  `ConnectController(handle, NULL, NULL, recursive)` on every PCI function of the display
  class (base class 0x03), then looks again. If the firmware has no display-class function at
  all (its PCI bus driver did not enumerate), it first connects the PCI root bridges without
  recursion (the bus driver only). It never connects any other device: a firmware USB, disk
  or network driver would set up a controller that Hydra's own driver takes over later
  (review 1). The boot log says what was connected and how long it took:
  `[gop] no screen at first look; ConnectController on 1 display controller(s) (1 ok);
  screen found; took N ms`, or `[gop] the firmware had connected the screen (no retry)`.
- **Headless.** With still no screen the start goes on without one: no framebuffer console
  (the console goes to the serial port and the boot log), display-server does not start,
  neither does the desktop (SDDM, KDE: the console boot's path, with remote access), and the
  pool, the network, sshd and the trial's watchdog feeding come up as usual. The boot log
  says `[boot] no screen: this start runs headless`. Since wave 30 (`docs/late-screen.md`)
  the Intel display driver does start (argument `noscreen`), watches for a monitor and
  lights it when one answers; then the console moves to it, display-server starts and the
  desktop held back for the missing screen starts (`[boot] the desktop starts when a
  monitor is lit`, `admin::boot::after_late_screen`).
- **Test words** (any boot; QEMU: `tools/hydra_run.py --gop VALUE`, fw_cfg `opt/hydra/gop`):
  `gop=disconnect` disconnects the display controllers' drivers before the first look (the
  retry must find the screen again), `gop=noretry` skips the retry, `gop=none` does both
  (a start with no screen on a machine that has one). `tools/hydra_run.py --gpu none` gives
  QEMU no display adapter at all.
- **On a trial:** `hydra-trial install --test gop=disconnect KERNEL.efi` (or
  `nuc-push.sh -t gop=disconnect HOST KERNEL.efi`) starts the trial with the word.
- **Tests (QEMU, 2026-12-18):** `--gpu none`: the std suite 107/110 (the 3 others need
  `/dev/dri/card0`: drmtest, gpu2d, fbsdrun's drm part), the network tests pass, and with a
  test key sshd answers 26 s after QEMU starts (retry: no display controller, still none). `--gop disconnect`: the retry finds the screen in
  104 ms and the desktop's display service serves it as usual. A normal start: `[gop] the
  firmware had connected the screen (no retry)`, nothing else changes. Host tests:
  `tests/host-w18-c`.

Reading the NUC's next log: a retry that connected the display controller (`1 ok`) but
still found no screen means the GOP driver found no display (the KVM switch on another
computer, the monitor off); a retry that found the screen means the firmware had not
connected it.

## Tests (QEMU)

The full logs are in the wave notes. In summary:

- **sshd**, pc machine with hostfwd:
  - login, a command, a pty (with /dev/tty), scp both ways, sftp;
  - 1 GiB rsync both ways, with checksums equal;
  - 20 parallel logins, and a killed session (its processes get SIGHUP);
  - refused: password, keyboard-interactive, root, another account, -L/-R forwarding;
  - refused: a source address outside the private ranges (a user network 192.0.2.0/24);
  - ssh-audit: no failures or warnings;
  - `sshd -T -C addr=...` gives `denyusers *` for public addresses.
- **Trials**, q35 with `-global ICH9-LPC.noreboot=off`, an AHCI disk laid out like an
  installed system (`tools/remote/test/trial-disk.py`), and a writable variable store:
  - a good trial with `--log-to` (collector file per boot);
  - `testpanic`, `testhang` (interrupts off on both CPUs) and `testnoup` each come back to
    the good "Hydra" entry by themselves;
  - `promote`, then a normal boot of the promoted kernel.
- **The `pc` machine** logs `no watchdog`.
- **Host tests:** `tests/host-w16-r` (the TCO arithmetic, boot words, the feeding decision,
  the image path, the status file, the log stream and datagram form).

## First use on the NUC

See the wave 16 report.

1. A new install stick with this build. Install on the NUC.
2. Run `install-remote.sh` with the payload, then `sudo add-lab-key lab.pub`. Note the
   printed fingerprints and addresses.
3. A stable address: a DHCP reservation for the NUC's MAC address in the router.
4. The first `nuc-push.sh` with the user watching. Check that the screen shows the trial and
   then the desktop, and that `hydra-trial status` agrees.
5. A forced hang (`nuc-push.sh -t hang=120 ...`) with the user watching. The NUC must
   restart on its own within about 3 minutes and come back on the good kernel. If it does
   not, the firmware locked the watchdog. The boot log says so, and remote trials must then
   wait for the user.
6. Does the timer survive the chipset's reset? Check this with the user watching:
   1. After a forced-hang trial (step 5), shut down from the desktop's menu.
   2. Start the NUC from a live stick of an older build, or one without the driver.
   3. Leave it more than 2 minutes in the firmware's boot menu, or at the stick's desktop.

   It must not reset by itself. If it does, write it down: an orderly shutdown failed to
   stop the timer.

   Then try a panic trial (`-t panic=60`). When the panic screen's restart comes, open the
   firmware's boot menu (F10) and stay there for 25 minutes.
   - A reset about 20 minutes after the panic: the timer survives the chipset's reset on
     this chipset, as allowed for above.
   - No reset: it does not.

   Write the answer down in this section.
