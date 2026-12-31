# Hydra OS

A 64-bit microkernel operating system written in Rust for UEFI PCs. Hydra runs an
unmodified Ubuntu 26.04 user space with the KDE Plasma 6 desktop on top of its own kernel,
drivers and file system.

![Platform](https://img.shields.io/badge/platform-UEFI%20x86__64-blue)
![Language](https://img.shields.io/badge/language-Rust-orange)
![License](https://img.shields.io/badge/license-GPLv3-green)

---

## What Hydra is

- **A microkernel.** The kernel (`src/`) is a UEFI application (`BOOTX64.EFI`) with SMP
  scheduling, paging, IPC, IOMMU support, ACPI sleep and power-off, and a chipset watchdog.
  Device drivers and most system services are separate ring-3 programs
  (`userland/drivers/`), started and restarted by the kernel's supervisor.
- **Its own storage.** An OpenZFS-format pool served by the ring-3 `zfs-server`, with
  `vfs-server` in front of it for names, mounts and permissions.
- **A Linux layer.** Linux x86-64 programs run unmodified. The kernel takes the system call
  and keeps process identity; ring-3 services own the objects: files (`vfs-server`), `/proc`
  (`lx-proc`), pipes and Unix sockets (`lx-ipc`), Internet sockets and netlink (`lx-net`),
  keyrings and seccomp programs (`lx-sec`), and terminals (`tty-server`). Stand-ins replace
  the parts of systemd a desktop needs: `hydra-logind`, `hydra-systemd-user` (user and system
  units), `hydra-power`, `hydra-udev-control`, and `hydra-nm` for NetworkManager's D-Bus API.
- **Other personalities.** 32-bit Linux programs, FreeBSD programs (with Capsicum and
  jails), command-line macOS programs (Mach-O, a Mach IPC service), and Windows programs
  through Wine.

The design is described in the book (`book/`, *Hydra: Design and Implementation*) and in the
design notes in `docs/`. `docs/feature-gaps.md` lists what a standard Linux desktop has that
Hydra lacks. `GLOSSARY.md` fixes the terms the code and docs use. `STATUS.md` is a short
summary of the current state.

## Repository layout

```text
src/                 the kernel (Rust, no_std): arch, memory, task, ipc, fs, lx, compat/linux,
                     personality, net (adapter discovery), video (splash, console), shell
userland/drivers/    ring-3 drivers and services (a Cargo workspace, target x86_64-unknown-none)
userland/hydra-*     Linux-side programs installed into the Ubuntu root (C, Python, shell)
tools/               test harness (hydra_run.py), install scripts, updater, image builder
tests/               host unit-test crates (tests/host*) and C test programs (tests/linux)
esp/                 not in git: readme.txt and bin/ (the boot files for the EFI partition's \bin)
docs/                design notes, one or more per subsystem; docs/testing.md for the host tests and the suite
book/                the LaTeX book
```

## Building

Prerequisites: Rust (rustup) with the targets `x86_64-unknown-uefi` and
`x86_64-unknown-none`; for packaging, a Linux or WSL shell with `make`, `gcc`,
`libdbus-1-dev`, `mtools`, `dosfstools`, `xorriso` and Python 3.

`esp/` is git-ignored, so a fresh clone has none; `make build` stops with "esp/readme.txt is
missing" until it exists. Create it first (its text becomes `README.TXT` on the boot image):

```bash
mkdir -p esp/bin && echo "Hydra boot media" > esp/readme.txt   # once, after cloning
cargo build --release      # the kernel; build_drivers.rs builds userland/drivers first
make build                 # C userland into esp/bin, FILES.TXT, dist/x86_64/hydra.img and kernel.iso
```

`cargo build` writes `target/x86_64-unknown-uefi/release/hydra.efi`; the ring-3 drivers are
embedded in it as boot modules (`docs/build.md`). `make build` copies it to
`dist/x86_64/bootx64.efi`, writes `esp/bin/FILES.TXT` (the boot-file list the kernel checks
at start), and makes the FAT boot image (sized from its contents: at least 128 MiB, 32 MiB
free) and an El Torito UEFI ISO.

The kernel alone boots to its console shell. The desktop needs a Hydra pool disk with the
Ubuntu root on it; the image builder (`tools/build-image/build-image.sh`) makes the clean
install image and the live stick from an existing pool.

## Testing

- **Host unit tests:** kernel and driver source files compiled for the build machine with
  fakes for the hardware, in about a hundred crates under `tests/host*`.
  Run all with `python tools/host_tests_all.py`, or one crate from its own directory with
  `cargo test --offline`.
- **System tests:** `tools/hydra_run.py` boots Hydra headless in QEMU (OVMF, optionally with
  KVM and an IOMMU), types shell commands and captures the serial log. The regression suite
  runs the C programs of `tests/linux/` in the Ubuntu root on a throwaway overlay of the pool.
- Subsystem VM tests live in `tests/<name>/` (for example `tests/sleep`, `tests/vpn`,
  `tests/containers`, `tests/discovery`) and `tools/wifi/hostap-interop.sh`; each is described
  in its subsystem's design note (`docs/sleep-power.md`, `docs/vpn.md`,
  `docs/containers-step1.md`, `docs/wifi-plan.md`). `docs/testing.md` covers the host tests,
  the regression suite and the session tests.

## Running

- **QEMU:** `qemu.bat` / `qemu-kvm.bat` on Windows, or
  `qemu-system-x86_64 -bios /usr/share/ovmf/OVMF.fd -cdrom dist/x86_64/kernel.iso` on Linux.
  `python tools/hydra_run.py --help` lists the harness's VM options.
- **VirtualBox:** enable EFI in the VM settings and attach `dist/x86_64/kernel.iso`
  (`vbox.bat` automates it).
- **Real hardware:** boot the live stick, or copy `bootx64.efi` to `\EFI\BOOT\BOOTX64.EFI`
  and `esp/bin` to `\bin` of a FAT32 partition. Secure Boot must be off. The main test
  machine is an Intel NUC (Haswell i5, AHCI, I218 Ethernet, xHCI).

Boot words (kernel options) come from the boot entry's options, `\hydra\options.txt` on the
EFI partition and the start menu; each subsystem's design note lists its own.

## License

GPL-3.0 only; see [LICENSE](LICENSE). Code ported from BSD-licensed sources keeps its
notice, listed in the `THIRD-PARTY.md` file of the driver concerned
(`userland/drivers/e1000-driver`, `userland/drivers/wifi-rtw88`).
