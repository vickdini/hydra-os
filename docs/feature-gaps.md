# Feature gaps: Hydra against a standard Linux desktop

Written 2026-12-19 (after wave 20, `ca55d434`) for the lead and the user. It lists what a desktop
user gets from **Ubuntu 26.04 Desktop** or **Fedora Workstation, KDE Plasma edition** (the
closest match, since Hydra runs KDE Plasma 6) that Hydra lacks, or has only in part. This is a
list, not a plan: sizes come from the plans in `docs/` where they give one; otherwise the size
is left open.

Each claim about what Hydra has cites a repo file. "NUC test, 2026-12-19" marks facts from the tests
on the NUC that are not written in the repo yet. "Untested" means the repo neither shows it
working nor rules it out.

**Columns.**
- **State:** *missing*, *partial* (what is missing is said), *planned* (doc and step), or
  *untested*.
- **Size:** agent-days from the cited plan; "—" if no plan gives one.
- **Impact:** how much a typical desktop user would miss it: **high**, **medium** or **low**.
  Impact is rated for a general user on general hardware. Where the NUC differs (for example,
  it has no battery), the row says so.

---

## Most important gaps (ranked by user impact)

1. **Wi-Fi you can connect to, and a network applet.** Wi-Fi is receive-only on one chip
   (RTL8821CU). NetworkManager and plasma-nm are not installed, so there is no KDE network
   icon, and no way to set Wi-Fi, a static address, DNS or a proxy from the desktop. Planned as
   W2–W5 in `docs/wifi-plan.md` §6, about 18–25 agent-days (W6, about 3–5 more, for roaming and
   power save).
2. **Hardware beyond the NUC.** The only GPU driver with mode setting is the Haswell one. The
   only Ethernet driver is Intel e1000/e1000e/PCH, so Realtek and other common cards are
   missing. Wi-Fi covers only the RTL8821CU, and touchpads and laptop ACPI are absent. On most
   other PCs Hydra boots to a firmware framebuffer and may have no network at all.
3. **GPU acceleration by default.** KDE composites in software, and OpenGL on the GPU is opt-in
   (boot word `intelrender`). There is no hardware Vulkan and no hardware video decoding, so
   browsers and video run on the CPU.
4. **Sleep and power management.** There is no suspend or hibernate. No ACPI events are handled
   (power button, lid, battery, AC, backlight), there is no CPU frequency scaling, and
   powerdevil is not installed.
5. **Bluetooth.** There is no driver, no BlueZ and no bluedevil, so no Bluetooth mice,
   keyboards, headphones or phones. No plan exists.
6. **Software updates and app store.** Nothing updates Hydra itself (kernel, drivers, Hydra
   tools). There is no update notifier for Ubuntu packages, no Snap, and Flatpak/Flathub is not
   set up. The Hydra Apps catalogue has 9 entries.
7. **systemd services.** systemd is not PID 1. Packages whose daemons start as systemd units
   (NetworkManager, CUPS, BlueZ, Docker, avahi, timesyncd) do not start by themselves. Each one
   needs a Hydra stand-in, as hydra-logind is for logind. User units (`systemctl --user`,
   OneDrive's `onedrive.service`) work since wave 22 (`docs/systemd-user-units.md`); system
   units do not.
8. **Printing and scanning.** There is no USB printer class, no usbfs I/O for libusb, and no CUPS
   or SANE set-up.
9. **Webcams and other audio.** USB isochronous transfers are not supported. That rules out
   webcams (UVC) and USB headsets and DACs. HDMI/DisplayPort audio is not driven, and
   Bluetooth audio does not exist.
10. **Install alongside Windows, encrypted system disk, Secure Boot.** The installer always
    erases the whole disk. The pool is not encrypted and there is no TPM support. Hydra is not
    signed for Secure Boot, so it must be turned off.

Runners-up: a second monitor (one pipe and one CRTC only), VPN and firewall, global IPv6,
network shares (SMB/NFS), swap, time sync (NTP), containers and KVM.

---

## 1. Graphics and displays

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| OpenGL on the GPU (desktop, browsers, apps) | **Partial.** The Haswell render engine and an i915-style render node for Mesa's crocus exist, but only with the boot word `intelrender`. KWin GPU compositing needs `gltest kwingl` as well. By default KDE composites in software (`docs/intel-render-design.md`, "merged state"). Missing: on by default, sync files across processes (`HANDLE_TO_FD`/sync files return EOPNOTSUPP), time slicing between contexts, blitter ring, graphics DMAR (same doc, §3–§4) | — | high |
| Vulkan on the GPU | **Missing.** Only software Vulkan: lavapipe, Steam stage S0 (`docs/steam-plan.md` §3; merge `1b556922`). Hardware Vulkan on Haswell (hasvk) needs a full i915 uAPI (`docs/driver-compat-plan.md` §5.4), and even then reaches only Vulkan 1.2/1.3, too old for DXVK (`docs/steam-plan.md` §4) | — | medium |
| Hardware video decode/encode (VA-API) | **Missing.** Needs the i965 VA driver and a fuller i915 uAPI on Haswell (`docs/steam-plan.md` §4) | — | medium |
| GPUs other than Intel Haswell | **Missing.** Mode-setting drivers: `intel-gpu`, Haswell (Gen 7.5) only (`userland/drivers/intel-gpu/src/main.rs` header), and `virtio-gpu` for VMs. Every other GPU gets the firmware framebuffer through a simpledrm-like device (`userland/drivers/display-server/src/kms.rs` header). AMD is planned as Steam stage S5. The user decided on 2026-12-10 to have native drivers only, with no GPL-2 lxdrv; the lxdrv-based estimate of 140–210 agent-days in `docs/driver-compat-plan.md` §8 will grow and has not been redone. NVIDIA is out of scope (`docs/steam-plan.md` §5) | S5: 140–210 (old lxdrv estimate) | high (any machine but the NUC) |
| Several monitors | **Missing.** intel-gpu always uses pipe A (`userland/drivers/intel-gpu/src/modeset.rs:7`). display-server's KMS has one CRTC and one connector (`kms.rs` header, `CRTC_ID`/`CONNECTOR_ID`) | — | medium |
| Display settings: resolution, refresh rate, rotation, scaling/HiDPI | **Partial.** intel-gpu offers the monitor's EDID modes (`intel-gpu/src/main.rs` header). Other GPUs get only the firmware's mode (`kms.rs` header). Rotation and fractional scaling are untested | — | medium |
| Atomic KMS, VRR, HDR | **Missing.** Atomic mode setting is refused (`kms.rs` header). HDR and VRR are out of scope until the AMD path exists (`docs/steam-plan.md` §5) | — | low |
| Night Color (gamma ramps) | **Probably missing.** The connector has no gamma properties, only DPMS, EDID and NON_DESKTOP (`kms.rs:1736`). Untested | — | low |

## 2. Sound

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Built-in analog sound (speakers, headphones) | **Partial.** `hda-driver` drives the first function group: one analog output and one capture path (`userland/drivers/hda-driver/src/main.rs` header). Underruns were reduced but not removed (`docs/display-input-design.md` §2.5). PipeWire gets no real-time threads because there is no RTKit (`src/compat/linux/devices.rs:1880`). plasma-pa is installed (NUC test, 2026-12-19) | — | medium |
| Microphone | **Partial.** The capture path exists in hda-driver (same header). Its use on the NUC is not documented | — | medium |
| HDMI/DisplayPort audio | **Missing.** hda-driver picks analog pins only (same header) | — | medium |
| USB audio (headsets, DACs) | **Missing.** Isochronous endpoints are refused (`userland/drivers/usb-driver/src/usbdev.rs:434`). USB audio waits for them (`docs/driver-compat-plan.md` §5.1) | — | medium |
| Bluetooth audio | **Missing.** There is no Bluetooth (§3) | — | medium |

## 3. Input, USB and other devices

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Bluetooth (mice, keyboards, headphones, phones) | **Missing.** No driver, no BlueZ, no bluedevil (NUC test, 2026-12-19). The user's Wi-Fi stick has Bluetooth on interfaces 0–1, left unclaimed (`docs/driver-compat-plan.md` §5.2). No plan or estimate | — | high |
| Webcams (UVC, V4L2) | **Missing.** No isochronous USB (`usbdev.rs:434`), no V4L2 | — | medium |
| Printers | **Missing.** No USB printer class and no usbfs I/O (next row). CUPS is not set up anywhere in the repo, and network (IPP) printing is untested | — | medium |
| Scanners (SANE) | **Missing.** SANE's USB back-ends need usbfs | — | low |
| libusb access to USB devices (usbfs) | **Missing.** `/dev/bus/usb/BBB/DDD` gives read-only descriptors (`src/compat/linux/chardev.rs:276`, `src/compat/linux/hwinfo.rs`). Without transfers, MTP, scanners, fingerprint readers, `adb`, firmware flashers and similar tools do not work | — | medium |
| Android phones over USB (MTP) | **Missing.** libmtp needs usbfs. USB tethering works (`userland/drivers/usbnet-driver`, `docs/wifi-plan.md` §9.3) | — | medium |
| Game controllers | **Missing.** No gamepads in usb-driver, no hidraw, uinput or `/dev/input/js*`. Planned as Steam stage S3 (`docs/steam-plan.md` §3) | S3: 15–22 | medium |
| Full USB HID (media keys, extra mouse buttons, tablets, odd keyboards) | **Partial.** Boot-protocol keyboards and a minimal pointer report parser (`userland/drivers/usb-driver/src/hid.rs` header) | — | medium |
| Touchpads and touchscreens (I2C-HID, multitouch) | **Missing.** No I2C or I2C-HID code and no multitouch evdev in the repo | — | low on the NUC, high on laptops |
| Fingerprint readers | **Missing.** No usbfs, no fprintd set-up | — | low |
| Thunderbolt / USB4 | **Missing.** Nothing in the repo | — | low |
| UAS disks; card readers with several slots | **Missing.** No UAS, one LUN per stick (`docs/usb-drives.md` §5) | — | low |
| SD card readers (PCI sdhci, rtsx) | **Missing.** Would need a native port, which was skipped unless the hardware is owned (`docs/driver-compat-plan.md` §5.3) | 6–12 each (lxdrv estimate) | low |
| Power off a USB drive after eject | **Missing.** There is no `/sys/.../remove` for USB devices, so udisks does not offer it (`docs/usb-drives.md` §5) | — | low |

## 4. Storage and file systems

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Plug-in behaviour (unlock prompt or Dolphin opening on insert) | **Partial, in progress (NUC test, 2026-12-19).** BitLocker unlock works (`docs/bitlocker.md`). Auto-mount is being added. On the NUC, an unlocked stick showed two Places entries, and ejecting the cleartext one only unmounted it (NUC test, 2026-12-19) | — | medium |
| ext4, Btrfs, XFS on external drives from Dolphin | **Partial.** FAT, exFAT and NTFS work through FUSE (`docs/usb-drives.md` §4). ext2/3/4 work through fuse2fs only in the diagnostics tools (`docs/diagnostics-d3.md` §"Foreign disks"). Btrfs and XFS are missing | — | medium |
| LUKS-encrypted drives | **Partial.** dm-crypt exists, but volume keys in the kernel keyring are refused, so udisks2's LUKS2 unlock is expected to fail. LUKS1 is untested (`docs/bitlocker.md`, "Limits") | — | medium |
| Fast disk encryption | **Partial.** AES is software only, about 20 MB/s per CPU. There is no AES-NI and no TRIM through dm-crypt (`docs/bitlocker.md`, "Limits") | — | medium |
| NVMe speed | **Partial.** The native driver uses one I/O queue with one command in flight (`userland/drivers/nvme-driver/src/main.rs` header) | — | low (the NUC uses AHCI) |
| Software RAID (mdraid), LVM | **Untested.** LVM sits on the device mapper, which exists now (`docs/bitlocker.md`). There is no md driver | — | low |

## 5. Power and laptops

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Suspend to RAM, hibernate | **Missing.** hydra-logind answers `na` to every `Can*` call except power-off, reboot and halt (`userland/hydra-logind/hydra-logind.c:2275`). Only ACPI S5 is implemented (`src/arch/acpi_s5.rs`) | — | high |
| ACPI events: power button, lid, AC, battery, thermal zones, fans | **Missing.** There is no AML interpreter: `acpi_s5.rs` searches the DSDT's bytes for `_S5_` only. A power-button press is not handled (`src/arch/power.rs` mentions the button only as a manual fallback) | — | high on laptops, medium on the NUC |
| Battery level | **Missing.** Only the diagnostics checkup reads it (`docs/diagnostics-d3.md` §"Checkup") | — | high on laptops |
| Screen backlight | **Missing.** Nothing in intel-gpu | — | high on laptops |
| CPU frequency scaling, power profiles | **Missing.** No cpufreq or P-state code. powerdevil and power-profiles-daemon are not installed (NUC test, 2026-12-19). CPU temperature is sampled (`src/arch/thermal.rs`) | — | medium |
| Idle screen blanking and dimming (powerdevil) | **Untested.** The connector has a DPMS property (`kms.rs:1736`), but nothing drives it while powerdevil is absent | — | medium |

## 6. Networking

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Wi-Fi connection (WPA2/WPA3) | **Planned.** W1 (receive and passive scan) is done (`docs/wifi-plan.md` §10). Still to come: W2 open networks (5–6), W3 nl80211 and WPA2 via wpa_supplicant (6–8), W4 WPA3-SAE (3–5), W6 power save, roaming and country rules (3–5) (`docs/wifi-plan.md` §6) | 17–24 | high |
| NetworkManager and the KDE network applet | **Planned** as W5 (`docs/wifi-plan.md` §6). Not installed today (NUC test, 2026-12-19). net-server does DHCP itself, so there is no desktop UI for static addresses, DNS, proxies or flight mode (rfkill is in W3) | 4–6 | high |
| Wi-Fi chips other than the RTL8821CU | **Missing.** Each chip is a new native port (user's decision of 2026-12-10). Intel iwlwifi, MediaTek and others have no driver | — per chip | medium |
| Ethernet cards other than Intel | **Missing.** e1000-driver covers 8254x, 82574 and PCH LAN (I217–I219) only (`userland/drivers/e1000-driver/src/main.rs` header). USB CDC-ECM/NCM/RNDIS work (`usbnet-driver`). Realtek r8169/r8125 and r8152 USB are missing | — | high on other PCs |
| VPN (WireGuard, OpenVPN, IPsec) | **Missing.** No `/dev/net/tun` or WireGuard anywhere in `src/` or the drivers | — | medium |
| Firewall (nftables/iptables, ufw/firewalld) | **Missing.** No netfilter. sshd and RDP limit themselves to private addresses (`docs/remote-access.md`, `docs/remote-desktop.md`) | — | medium |
| IPv6 | **Partial.** Only `::1` and the link-local address, carried internally as IPv4-shaped values and usable on this host only (`src/net/client.rs:92`, `userland/drivers/net-server/src/stack.rs:450`). No global addresses, SLAAC or DHCPv6 | — | medium |
| mDNS/DNS-SD (Avahi: `.local` names, printer and share discovery) | **Untested.** net-server has multicast code (`net-server/src/packet.rs`, `main.rs`). Avahi is not set up in the repo | — | low |
| Network shares (SMB, NFS) | **Partial/untested.** No kernel CIFS or NFS client. Dolphin's `smb://` goes through KIO in user space and is untested. A Samba server is untested | — | medium |

## 7. The desktop

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Power management UI (powerdevil: sleep, dimming, battery) | **Missing.** Not installed (NUC test, 2026-12-19). It would need §5 first | — | high |
| System-wide settings from System Settings (time zone, date and time, system locale, host name) | **Partial.** hydra-logind serves `org.freedesktop.locale1` read-only (`hydra-logind.c:21`). There is no `timedate1` or `hostname1`. The installer's first boot sets all of these (`userland/hydra-install/hydra-firstboot`) | — | medium |
| KDE Connect | **Missing.** Not installed (NUC test, 2026-12-19). It also needs LAN discovery and, for some features, Bluetooth | — | medium |
| Accessibility (Orca screen reader, AT-SPI) | **Untested.** Nothing in the repo | — | low for most, high for those who need it |
| Input methods (fcitx5/ibus for Chinese, Japanese, Korean) | **Untested.** Nothing in the repo | — | low |
| Keyboard layouts and languages | **Has.** The installer sets the keyboard layout, the language and Plasma's translations (`userland/hydra-install/hydra-firstboot`), and missing locales are generated (`hydra-locale-ensure`, merge `3c3789f1`) | — | — |
| Online accounts (KAccounts), cloud sync (Nextcloud, OneDrive clients) | **Untested.** Nothing in the repo | — | low |
| Screen lock | **Has.** Locks on idle as on Ubuntu (`src/compat/linux/devices.rs:772`). It cannot lock on resume, because there is no suspend | — | — |

## 8. Software

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Updates of Hydra itself (kernel, drivers, Hydra tools) | **Missing.** `hydra-trial` runs one-time trial kernels by hand (`docs/remote-access.md`). There is no signed Hydra package repository and no automatic update. A signed APT repository, A/B boots and automatic updates (steps I3–I5) are planned (2026-11-15 installer and updater plan), but not written up in `docs/` yet | — | high |
| Ubuntu package updates and an update notifier | **Partial.** apt works in the Ubuntu root (`userland/hydra-apps/hydra-apps` uses apt and dpkg). unattended-upgrades and a KDE update notifier are not set up | — | high |
| App store (Discover with PackageKit, Flathub, Snap) | **Partial.** Hydra Apps, a curated catalogue of 9 apps, Linux and Windows/Wine (`userland/hydra-apps/catalogue.json`), plus apt. Discover's back ends are untested. Snap is missing, since snapd needs systemd. Flatpak's kernel needs work (user namespaces, bubblewrap: `docs/steam-plan.md` §1/§5), but Flathub is not set up | — | high |
| Steam | **Partial.** S0 (lavapipe) and S1 groundwork are done (merge `1b556922`), and ia32 part 1 is done (merge `20c55347`; `tools/steam/install-steam.sh`). Still to come: S1 client (20–35), S2 ia32 (30–45), S3 native games and controllers (15–22) (`docs/steam-plan.md` §3) | S1–S3: 65–102 | medium |
| Proton (Windows games) | **Planned** as S4: `/dev/ntsync`, DXVK on lavapipe, WineD3D on the NUC (`docs/steam-plan.md` §3). DXVK games cannot run on the NUC's GPU at all (§4) | S4: 10–18 | medium |
| Containers (Docker, Podman) | **Missing.** No overlayfs (`src/compat/linux/mount.rs:27`), no cgroup controllers (`docs/system-monitor-applications.md`, "As built"), no netfilter, veth or bridges. Rootless Podman with fuse-overlayfs is untested | — | medium |
| Virtual machines (KVM, virt-manager, GNOME Boxes, VirtualBox) | **Missing.** No `/dev/kvm` and no VT-x support in `src/` | — | medium |
| Development tools | **Mostly has.** gdb and strace work through ptrace (`src/compat/linux/ptrace.rs`; `PTRACE_SYSEMU` not covered), and perf_event_open exists (`src/compat/linux/mod.rs`). Anything that loads Linux kernel modules (DKMS, v4l2loopback, the NVIDIA driver) cannot work by design | — | low |

## 9. Security

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Encrypted system disk (LUKS or TPM-backed, as in Ubuntu's installer) | **Missing.** The installer writes an unencrypted pool, zfs-server has no encryption, and there is no TPM code. dm-crypt now exists for external drives (`docs/bitlocker.md`) | — | high on laptops, medium on desktops |
| Secure Boot | **Missing.** Hydra is not signed, so Secure Boot must be off (`docs/nuc-checklist.md:41`). Hydra writes no Secure Boot keys (`docs/remote-access.md`, "Threat model") | — | medium |
| AppArmor / SELinux | **Missing**, with substitutes: Hydra's ABAC (`docs/abac.md`), Landlock, seccomp and namespaces (`docs/ia32-design.md:11`), and Capsicum and jails for FreeBSD programs (merge `5a268b9a`). Ubuntu's AppArmor profiles are not enforced | — | low |
| GPU DMA isolation | **Partial.** The graphics DMA remapping unit is left off, so a driver bug can point the GPU at any memory (`docs/intel-render-design.md` §3). Other devices get IOMMU domains | — | low |

## 10. System

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| systemd services (units, timers, `systemctl`) | **Missing by design.** PID 1 is not systemd. Stand-ins cover what KDE needs: hydra-logind for logind and polkit sessions (`userland/hydra-logind/`), hydra-systemd-user for app scopes (`docs/system-monitor-applications.md`), and hydra-power for `systemctl reboot`/`poweroff` (merge `44508fbc`). Plasma starts without systemd (`devices.rs`, `startkderc`). System daemons packaged as units do not start by themselves; user units do (wave 22, `docs/systemd-user-units.md`) | — | high |
| System log (journald, `journalctl`, KSystemLog) | **Missing.** No journal. The D-Bus session daemon logs to syslog only (`hydra-logind.c:1206`). Kernel lines go to the boot log (`docs/remote-access.md`, "The UDP boot log") | — | medium |
| Crash reports (core dumps, DrKonqi, apport/ABRT) | **Missing.** The kernel logs "(core dumped)" but writes no core file (`src/compat/linux/proc.rs:2436`) | — | low |
| Snapshots, rollback, backups (Timeshift, Btrfs/ZFS boot environments) | **Partial.** The admin shell can take a pool snapshot (`docs/shell-admin-interface.md`, `ADMIN_FS_OP`), and trial kernels fall back automatically (`docs/remote-access.md`). There is no user-facing snapshot or rollback tool and no boot environments (step I7 of the 2026-11-15 installer and updater plan) | — | medium |
| Swap, zram | **Missing.** swapon registers an area, but Hydra never pages out to it (`src/compat/linux/admin.rs:16`) | — | medium (low with the NUC's 16 GB) |
| Clock synchronisation (NTP) | **Missing.** No NTP client or timesyncd in the repo, so the clock comes from the RTC only | — | medium |
| Install alongside another system (dual boot) | **Missing.** The installer always erases the whole disk (`userland/hydra-install/hydra-install:4`) | — | medium |
| Remote desktop | **Partial.** RDP from Windows into KDE works. It has TLS only (no NLA), no sound, and one client at a time (`docs/remote-desktop.md`, "Open points") | — | low |
| Firmware updates (fwupd/LVFS) | **Missing.** Needs usbfs and capsule updates | — | low |
| Multi-user | **Has.** SDDM, several accounts, child accounts with screen time and a web filter (`docs/abac.md`). The web filter is untested in a browser (same doc) | — | — |

---

## Counts by category

| Category | Gaps listed (rows marked *has* not counted) |
|---|---|
| 1. Graphics and displays | 8 |
| 2. Sound | 5 |
| 3. Input, USB and other devices | 14 |
| 4. Storage and file systems | 6 |
| 5. Power and laptops | 6 |
| 6. Networking | 9 |
| 7. The desktop | 6 |
| 8. Software | 8 |
| 9. Security | 4 |
| 10. System | 9 |
| **Total** | **75** |

## Already comparable (for balance)

KDE Plasma 6 on Wayland with SDDM and Xwayland, Firefox, the KDE apps, polkit, multi-user
accounts with parental controls (`docs/abac.md`), the screen lock, USB drives with FAT, exFAT
and NTFS (`docs/usb-drives.md`), BitLocker drives (`docs/bitlocker.md`), analog sound, the
installer and first-boot set-up (`userland/hydra-install/`), Windows programs through Wine
(`userland/hydra-apps/`), RDP and SSH (`docs/remote-desktop.md`, `docs/remote-access.md`), a
diagnostics and rescue stick (`docs/diagnostics-d3.md`), and NVMe, AHCI and USB 2/3 storage.
