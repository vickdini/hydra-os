# Boot files: how the kernel imports `\bin` (w24-b)

At every boot, before it leaves the firmware, the kernel reads the programs of the boot
volume's `\bin` (the EFI partition on a disk, the El Torito image of the ISO) into memory and,
once the pool is mounted, imports them into the pool's `/bin` (`src/fs/client.rs`
`read_boot_files`, `import_boot_files`). Programs such as `/usr/libexec/hydra-nm` are then
installed from `/bin` (`src/compat/linux/devices.rs` `boot_binary`).

## 1. What went wrong on the NUC (2026-12-22)

The NUC's EFI partition held 257 files in `\bin`; the boot log said
`[boot] boot files: 54 unchanged, 0 compared with the pool, 1 imported`: 55 files. In directory
order, entries 1–55 have plain 8.3 names; entry 56, `fc_static.elf` (`FC_STA~1.ELF`), is the
first with a long-name (LFN) entry. Nothing from entry 56 on was imported, 8.3 names such as
`hydra-nm.elf` included. In OVMF every file was imported.

The listing was `while let Ok(Some(info)) = dir.read_entry(buf)`: the `uefi` crate's
`Directory::read_entry`. Its first error ended the loop, silently. That error can come from the
firmware (a status), or from the crate itself: since uefi 0.41 `FileInfo::from_uefi` looks for
the name's NUL only inside the size the firmware *reported*, and answers
`BAD_BUFFER_SIZE`/`BUFFER_TOO_SMALL` when it is not there. A FAT driver that reports the size
of the 8.3 entry (12 characters) and writes the long name (13 for `fc_static.elf`) fails exactly
there. Which of the two it is on the NUC, the next boot's log says (section 4).

## 2. What the kernel does now

Two sources, merged (`src/fs/bootlist.rs`, pure logic, host-tested in
`tests/host-t33/tests/bootlist.rs`):

1. **The firmware's listing of `\bin`**, read without the crate's `read_entry`:
   `bootfs::FwDir` calls `EFI_FILE_PROTOCOL.Read` itself and `bootlist::list` reads each
   `EFI_FILE_INFO` leniently (the name up to its NUL anywhere in the zeroed buffer). An entry
   whose read fails is tried again with a bigger buffer below 4 GiB: the size the firmware asked
   for on `EFI_BUFFER_TOO_SMALL`, else 4 KiB, then 8 KiB. Every failed read is recorded; an
   entry that fails all its tries (at most 4) is skipped, and the listing gives up only after 16 such
   entries in a row (or 8192 records).
2. **`\bin\FILES.TXT`**, written by the build (`tools/bootfiles/files_txt.py`, run by
   `make build` into `esp/bin` before it is copied to the image, so the ISO, the stick
   (`build-image.sh` copies `esp/bin`) and the NUC staging (`mcopy ::/bin/*` from
   `hydra.img`) all carry it). One line per file: `CRC32HEX SIZE NAME`. The kernel opens each
   listed file **by name**, so a broken listing does not matter. A file that cannot be opened by
   its long name is tried under its likely 8.3 aliases (`FC_STA~1.ELF` … `~4`), accepted only
   when size and CRC match FILES.TXT. A file whose size or CRC differs from FILES.TXT is still
   imported (it is what the partition holds) and logged.

The listing's files come first (directory order), then those only FILES.TXT names; names
compare without case (FAT). A listed file keeps the **listing's spelling** (so its pool path is
the one it always had: no reimport, no orphaned copy); only a listed name the filter refuses as
spelled (a firmware listing `HELLO.ELF`) is imported under FILES.TXT's spelling (`hello.elf`),
which before was not imported at all. A listed 8.3 alias without a FILES.TXT line of its own
(`FC_STA~1.ELF`, when the firmware cannot give the long name) of the same size as a FILES.TXT
file is dropped, because FILES.TXT's long name already brings that file in. `FILES.TXT` and a leftover `FILES.TXT.new` are never
boot files.

**Anything that writes `\bin` must write FILES.TXT afterwards**, from the `\bin` as it then is:
a file copied in later is not in FILES.TXT, and on a firmware whose listing breaks off (the
NUC) it would be lost again. `make build` does it for `esp/bin`; for a machine's EFI partition,
use `tools/remote/nuc-stage-bin.sh HOST [hydra.img|DIR]`. Its on-machine half
(`tools/remote/stage-bin-remote.sh`) runs as root detached from SSH (`setsid nohup`, log
`~hydra-lab/stage-bin/run-TIME/stage.log`), under a lock. It refuses a mounted partition and a
copy that does not fit, backs `\bin` up into `run-TIME/bin-TIME` (via `.part`, the count
checked) and prints the restore command, copies file by file, then reads the whole `\bin`
back and writes FILES.TXT from it (old files staged earlier included) as `FILES.TXT.new`,
renamed over `FILES.TXT` (`mren -o`), read back and compared, and compares every staged file
(`STAGE-BIN-OK`). If it fails or is stopped after the first write, it rewrites FILES.TXT from
what the partition then holds. Only a hard kill (power loss, SIGKILL) can leave a stale
FILES.TXT; the next run repairs it, and the kernel copes meanwhile: the listing still counts,
and a file shorter than its FILES.TXT size (a cut-off copy) is never imported over a pool
copy (`[boot] boot files: ... is shorter than FILES.TXT says ...: the pool copy ... is kept`).

A listed 8.3 alias without a FILES.TXT line is only taken for a FILES.TXT file when its size
matches that file's; another one (`FC_STA~2.ELF` of a new `fc_static_new.elf`) is imported
under its 8.3 name. Each drop is logged (`... taken as the 8.3 alias of ...`). The same filter as before: `*.elf`, `*.so`, `*.so.*`, `*.chk`,
plus the fixed list (`\etc\passwd`, `\bin\ld-hydra.so` → `/lib64`, ...).

## 3. Boot-log lines

Printed at the import (after the hardware takeover, so they reach `\logs\bootNNN.txt`, dmesg
and the serial log), all starting `[boot] boot files: `:

- one line per failed listing read (the first 9; then one line for the rest):
  `listing entry 56 try 1 (1024-byte buffer): status 0x8000000000000007` (or
  `EFI_BUFFER_TOO_SMALL, N bytes asked`, or `an unreadable record`);
- one line per file problem: `cannot open \bin\x.elf (status 0x...)`, `... opened as its 8.3
  alias ...`, `... differs from FILES.TXT: ...`;
- the summary: `N listed, M in FILES.TXT (K not listed), W wanted, R read, F failed (listing
  complete, X records)` — or `(LISTING STOPPED after X records, S skipped)`; without the file:
  `no FILES.TXT`. `N listed` counts every file the listing saw (FILES.TXT and a leftover `FILES.TXT.new` left out);
  `W wanted` the `\bin` files to import, `R read` those read.
- then, as before: `U unchanged, C compared with the pool, I imported (E manifest entries before)`.

Test switch: the boot word `bootfiles-failat=K` (load options or `\hydra\options.txt`) makes
every listing read fail after K good directory records (`.` and `..` count): the NUC's failure
in OVMF. The log then starts with `TEST SWITCH bootfiles-failat=K`.

## 4. What the NUC should show after the fix

With the w24-b kernel and `\bin` staged by `tools/remote/nuc-stage-bin.sh` (the lead's
`scratch/nuc_w24b_stage.sh` calls it),
after the next boot `scratch/nuc_w24b_check.sh` (it pipes `tools/remote/nuc-bootfiles-check.sh`
to the NUC over SSH; no one at the screen needed) prints this boot's lines and:

- `R read` equal to the ESP's wanted count (and `0 failed`), `/usr/libexec/hydra-nm` present,
  then `BOOTFILES-OK`;
- and one of:
  - `257 listed ... (listing complete, ...)` with no listing lines: the lenient reading of the
    record was the fix (the firmware's NUL lay past the reported size);
  - `listing entry 56 try N ...: status 0x...` lines: the firmware itself fails at the long
    name; the status and whether a bigger buffer helped are in those lines; FILES.TXT brought in
    the rest (`K not listed`).
  - `cannot open \bin\... (status 0x...)` lines would mean the firmware cannot open long names
    by path either; then `opened as its 8.3 alias` lines show the alias fallback at work.

## 5. Tests

- Host: `cd tests/host-t33 && cargo test --offline --test bootlist` (a fake firmware directory
  that fails at entry K, fails once, skips an entry, wants a bigger buffer, reports a short
  size, never ends; FILES.TXT parsing; merging; 8.3 aliases; CRC-32).
- VM: `bash tools/bootfiles/bootfiles-test.sh [K]` (WSL, root, after `make build`): the build's
  image plus 5 long-named files (260 + FILES.TXT), booted as an ISO on a pool overlay, once as
  it is and once with `bootfiles-failat=K` (default 55); both must import every file.
