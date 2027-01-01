# Hydra status

State of the tree at wave 29 (merge `3acc3620`, 2026-12-29). For the details of each
subsystem see its design note in `docs/`; for what is missing against a standard Linux
desktop, ranked by user impact, see `docs/feature-gaps.md`.

## Works

| Area | State | Notes |
|---|---|---|
| Kernel | SMP microkernel, UEFI boot, IOMMU, quiet boot screen | `src/` |
| Desktop | KDE Plasma 6 on Wayland, SDDM, Firefox, Chromium, VS Code | `docs/apps-probe-w29.md` |
| Linux layer | ring-3 services: vfs-server, lx-proc, lx-ipc, lx-net, lx-sec, tty-server | `docs/linux-services-design.md` |
| systemd parts | hydra-logind, hydra-systemd-user (user + system units), hydra-power, hydra-udev-control | `docs/systemd-system-units.md` |
| Storage | ZFS pool, AHCI with NCQ, NVMe, USB sticks (hot plug, eject), FUSE file systems | `docs/usb-drives.md` |
| Encryption | BitLocker drives (device mapper, dm-crypt, cryptsetup, udisks2) | `docs/bitlocker.md` |
| Graphics | Haswell display driver (on by default), render engine opt-in (`intelrender`), virtio-gpu | `docs/intel-render-design.md` |
| Sound | HDA analog output and capture; USB audio playback (card 1); Bluetooth A2DP | `docs/usbfs.md` |
| USB | xHCI, HID, mass storage, usbfs/libusb, printers, USB networking | `docs/usbfs.md`, `docs/printing.md` |
| Network | e1000/e1000e incl. I217-I219, several cards, routing table, mDNS/DNS-SD | `docs/net-routing.md`, `docs/net-discovery.md` |
| Wi-Fi | RTL8821CU: WPA2, WPA3-SAE, PMF, roaming; KDE network applet via hydra-nm | `docs/wifi-plan.md` |
| Bluetooth | RTL8821CU: BlueZ, A2DP, OBEX, LE HID | `docs/bluetooth-plan.md` |
| VPN | WireGuard, OpenVPN, Tor; kill switch; per-app tunnels ("Run through VPN...") | `docs/vpn.md` |
| Containers | namespaces, cgroup v2 controllers, seccomp-bpf, nf_tables, runc; Docker opt-in and experimental, shown in a VM | `docs/containers-step2.md` |
| Personalities | i386 Linux (part 1), FreeBSD (Capsicum, jails, Wine), macOS CLI programs | `docs/personality-design.md` |
| Power | suspend to RAM (S3): works in QEMU and on the test NUC (wave 29), off in the NUC's menu by choice; restart, power-off | `docs/sleep-power.md` |
| Updates | signed APT packages, trial boots with TCO watchdog and fallback, rollback | `docs/updater.md` |
| Live stick | installer, copy-to-RAM, diagnostics tools | `docs/live-toram.md` |
| Remote | SSH (keys only, private addresses), RDP via KRdp | `docs/remote-access.md`, `docs/remote-desktop.md` |

## Missing or partial (main items)

- Hardware beyond the NUC: GPUs other than Haswell, Wi-Fi chips other than the RTL8821CU,
  Ethernet other than Intel.
- ACPI beyond sleep: an AML interpreter exists since wave 30 (`docs/aml.md`: `_S5`/`_S3`,
  the power button as KEY_POWER, `_PTS`/`_WAK` only with `aml.pts`), but no lid, no
  battery, no backlight; no hibernation or s2idle; no CPU frequency scaling.
- GPU rendering by default, hardware Vulkan, video decoding; several monitors.
- Webcams: UVC as `/dev/video0` since wave 30 (`docs/uvc.md`), untested on a real camera;
  game controllers, SCO Bluetooth audio (headset microphones), HDMI audio.
- Encrypted system disk, TPM, Secure Boot; AppArmor/SELinux.
- Pool snapshots or boot environments for rollback; swap; a system journal.
- IPv6 beyond link-local; WPA-Enterprise.

## Build and test

```bash
mkdir -p esp/bin && echo "Hydra boot media" > esp/readme.txt   # once: esp/ is git-ignored
cargo build --release                 # kernel + ring-3 drivers (Windows or Linux)
make build                            # in WSL/Linux: C userland, boot image, ISO
python tools/host_tests_all.py        # all host unit-test crates
python tools/hydra_run.py --help      # boot in QEMU, type commands, read the serial log
```

`docs/testing.md` describes the host tests, the regression suite and the session tests. The
subsystem VM tests are in `tests/<name>/` (sleep, vpn, containers, discovery, ...) and are
described in each subsystem's design note.
