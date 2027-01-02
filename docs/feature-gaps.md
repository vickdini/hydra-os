# Feature gaps: Hydra against a standard Linux desktop

Written 2026-12-19 (after wave 20, `ca55d434`); updated 2026-12-31 for the tree after wave 29
(`3acc3620`). It lists what a desktop user gets from **Ubuntu 26.04 Desktop** or **Fedora
Workstation, KDE Plasma edition** (the closest match, since Hydra runs KDE Plasma 6) that
Hydra lacks, or has only in part. This is a list, not a plan: sizes come from the plans in
`docs/` where they give one; otherwise the size is left open.

Each claim about what Hydra has cites a repo file. "NUC test, 2026-12-19" marks facts from the
tests on the NUC that are not written in the repo. "Untested" means the repo neither shows it
working nor rules it out. Rows marked **Done (wave N)** were gaps in the first version and are
kept so the change is visible; they are not counted.

**Columns.**
- **State:** *missing*, *partial* (what is missing is said), *planned* (doc and step),
  *untested*, or *done*.
- **Size:** agent-days from the cited plan; "—" if no plan gives one.
- **Impact:** how much a typical desktop user would miss it: **high**, **medium** or **low**.
  Impact is rated for a general user on general hardware. Where the NUC differs (for example,
  it has no battery), the row says so.

---

## What changed since the first version (waves 21–29)

Wi-Fi with WPA2 and WPA3 and the KDE network applet (waves 21–25, 29); suspend to RAM (wave
26); Bluetooth with audio, file transfer and LE input (waves 24–25); USB printing, usbfs and
USB audio (waves 26, 28); system units through `hydra-systemd-user --system` (wave 25);
network discovery (wave 27); containers and Docker (waves 26–27, 29); VPN with per-app
tunnels (waves 28–29); the Hydra updater with trial boots (wave 28); USB drives on plug-in
(wave 21). Details are in the rows below.

## Most important gaps (ranked by user impact)

1. **Hardware beyond the NUC.** The only GPU driver with mode setting is the Haswell one. The
   only Ethernet driver is Intel e1000/e1000e/PCH, so Realtek and other common cards are
   missing. Wi-Fi and Bluetooth cover only the RTL8821CU, and touchpads and laptop ACPI are
   absent. On most other PCs Hydra boots to a firmware framebuffer and may have no network at
   all.
2. **GPU acceleration by default.** KDE composites in software, and OpenGL on the GPU is opt-in
   (boot word `intelrender=on`; wave 31 prepared it to become the default after a NUC test and the follow-ups in NOTES "w31-g follow-ups"). There is no hardware Vulkan and no hardware video decoding, so
   browsers and video run on the CPU.
3. **ACPI beyond sleep.** Suspend to RAM works (`docs/sleep-power.md`), and wave 30 adds an AML
   interpreter (`docs/aml.md`): the power button sends KEY_POWER (KDE acts on it with
   powerdevil installed, or with the opt-in `tools/power-button/install-power-button.sh` from wave 31, which opens the logout screen); the lid, battery and AC state, backlight and CPU frequency scaling are
   still missing, and the firmware's `_PTS`/`_WAK` run only with the `aml.pts` boot word. No hibernation or s2idle.
4. **Software updates and app store.** Hydra itself is now updated through signed APT packages
   with trial boots (`docs/updater.md`), but the public repository, key custody and Discover
   are not set up, automatic updates are off by default, there is no Snap, and Flathub is not
   set up. The Hydra Apps catalogue has 9 entries.
5. **Webcams and other audio.** UVC webcams work as `/dev/video0` (wave 30, `docs/uvc.md`) but are
   untested on real cameras. USB audio is playback only, without mixer controls. HDMI and
   DisplayPort audio are not driven. Bluetooth has no SCO, so headset microphones (HFP/HSP)
   do not work.
6. **Install alongside Windows, encrypted system disk, Secure Boot.** The installer always
   erases the whole disk. The pool is not encrypted and there is no TPM support. Hydra is not
   signed for Secure Boot, so it must be turned off.
7. **Snapshots and rollback.** A bad kernel falls back by itself, but there are no pool
   snapshots or boot environments to roll back the system or user data.
8. **systemd beyond units.** System and user units start (`docs/systemd-system-units.md`), but
   there are no timers, path or mount units, socket activation through the manager, or journal.
9. **IPv6.** Link-local only: no global addresses, SLAAC, DHCPv6 or TCP over IPv6.
10. **Several monitors.** One pipe and one CRTC only.

Runners-up: network shares (SMB/NFS), swap, KVM, game controllers, WPA-Enterprise.

---

## 1. Graphics and displays

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| OpenGL on the GPU (desktop, browsers, apps) | **Partial.** The Haswell render engine and an i915-style render node for Mesa's crocus exist. Wave 31 (31-G) added sync files and syncobjs across processes, a scheduler between contexts (the compositor first, turns, a 2 s watchdog), hang recovery that keeps the other programs' work, and a default switch (`INTELRENDER_DEFAULT` in `src/arch/igfx.rs`; boot words `intelrender=on`/`=off`; KWin on the GPU when the driver's start check passed). The default is still software until the NUC test passes and the NOTES "w31-g follow-ups" are done (`docs/intel-render-design.md` §7). Not needed by crocus: blitter ring, graphics DMAR (defence in depth only) | — | high |
| Vulkan on the GPU | **Missing.** Only software Vulkan: lavapipe, Steam stage S0 (`docs/steam-plan.md` §3; merge `1b556922`). Plan: `docs/vulkan-plan.md` (wave 31): hasvk on Haswell (timeline syncobjs, parser version, exec flags; Vulkan 1.2/1.3, too old for DXVK 3.x) 12–20 agent-days, Venus over virtio-gpu for VMs (needs a Linux GPU host) 15–25 | hasvk 12–20, Venus 15–25 | medium |
| Hardware video decode/encode (VA-API) | **Missing.** Needs the i965 VA driver and a fuller i915 uAPI on Haswell (`docs/steam-plan.md` §4) | — | medium |
| GPUs other than Intel Haswell | **Missing.** Mode-setting drivers: `intel-gpu`, Haswell (Gen 7.5) only, and `virtio-gpu` for VMs. Every other GPU gets the firmware framebuffer through `display-server` (`userland/drivers/display-server/src/kms.rs` header). AMD is planned as Steam stage S5. The user decided on 2026-12-10 to have native drivers only, with no GPL-2 lxdrv; the lxdrv-based estimate of 140–210 agent-days in `docs/driver-compat-plan.md` §8 will grow and has not been redone. NVIDIA is out of scope (`docs/steam-plan.md` §5) | S5: 140–210 (old lxdrv estimate) | high (any machine but the NUC) |
| Several monitors | **Missing.** intel-gpu always uses pipe A (`userland/drivers/intel-gpu/src/modeset.rs`). display-server's KMS has one CRTC and one connector (`kms.rs` header) | — | medium |
| Display settings: resolution, refresh rate, rotation, scaling/HiDPI | **Partial.** intel-gpu offers the monitor's EDID modes. Other GPUs get only the firmware's mode (`kms.rs` header). Rotation and fractional scaling are untested | — | medium |
| Screen after a monitor is switched on late, or after S3 | **Partial.** Hot-plug watch and a replayed bring-up after S3 exist in intel-gpu (`docs/sleep-power.md` §12). A monitor switched on after boot: wave 30 starts dark (no firmware framebuffer) and lights it when it appears (`docs/late-screen.md`), tested in QEMU, NUC test pending | — | medium |
| Atomic KMS, VRR, HDR | **Missing.** Atomic mode setting is refused (`kms.rs` header). HDR and VRR are out of scope until the AMD path exists (`docs/steam-plan.md` §5) | — | low |
| Night Color (gamma ramps) | **Probably missing.** The connector has no gamma properties, only DPMS, EDID and NON_DESKTOP (`kms.rs`). Untested | — | low |

## 2. Sound

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Built-in analog sound (speakers, headphones) | **Partial.** `hda-driver` drives the first function group: one analog output and one capture path (`userland/drivers/hda-driver/src/main.rs` header). Underruns were reduced but not removed (`docs/display-input-design.md` §2.5). PipeWire gets no real-time threads because there is no RTKit | — | medium |
| Microphone | **Partial.** The capture path exists in hda-driver (same header). Its use on the NUC is not documented | — | medium |
| HDMI/DisplayPort audio | **Missing.** hda-driver picks analog pins only (same header) | — | medium |
| USB audio (headsets, DACs) | **Partial (wave 28).** Card 1 in sound-server: UAC1/UAC2, 16-bit stereo playback at 44.1 or 48 kHz. No mixer controls, no capture, the feedback endpoint is not read (asynchronous devices click now and then), a UAC2 device whose rates cannot be read is skipped (`docs/usbfs.md` §2) | — | medium |
| Bluetooth audio | **Partial (wave 25).** A2DP and AVRCP through PipeWire's BlueZ plugin. No SCO/eSCO, so no HFP/HSP (headset microphones) and no LE audio (`docs/bluetooth-plan.md` §8) | — | medium |

## 3. Input, USB and other devices

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Bluetooth (mice, keyboards, headphones, phones) | **Partial (waves 24–25).** bt-hci with its own host stack on the RTL8821CU combo stick; BlueZ 5.85 and KDE's Bluetooth settings on top; A2DP, OBEX file transfer, LE keyboards and mice through `/dev/uhid` (`docs/bluetooth-plan.md`). Missing: other controllers (only 8821C firmware is accepted), SCO, LE peripheral role, ERTM, `/dev/uinput` | — | medium |
| Webcams (UVC, V4L2) | **Partial.** UVC 1.0–1.5 cameras are `/dev/video0` through `video-server` (V4L2 capture, mmap buffers; `docs/uvc.md`), tested only by host tests against a fake camera (QEMU has no USB camera), no real camera yet | — | medium |
| Printers | **Done (wave 26), partly untested.** Native USB printer class driver, `/dev/usb/lpN`, CUPS through usbfs; IPP Everywhere printers found through mDNS (`docs/printing.md`, `docs/net-discovery.md`). Missing: IPP over USB; real printers untested on hardware | — | low |
| Scanners (SANE) | **Untested.** usbfs now exists (`docs/usbfs.md`); SANE is not set up | — | low |
| libusb access to USB devices (usbfs) | **Done (wave 28).** `/dev/bus/usb/BBB/DDD` with control, bulk, interrupt and isochronous transfers for every device without a native driver (`docs/usbfs.md`) | — | — |
| Android phones over USB (MTP, adb) | **Untested.** usbfs exists and MTP/ADB devices get the `uaccess` tag (`docs/usbfs.md`); adb found no devices in the app probe (`docs/apps-probe.md` §11). USB tethering works (`usbnet-driver`) | — | medium |
| Game controllers | **Missing.** No gamepads in usb-driver, no hidraw, uinput or `/dev/input/js*`. Planned as Steam stage S3 (`docs/steam-plan.md` §3) | S3: 15–22 | medium |
| Full USB HID (media keys, extra mouse buttons, tablets, odd keyboards) | **Partial.** Boot-protocol keyboards, a minimal pointer report parser, media keys (merge `5f4a5b0c`) (`userland/drivers/usb-driver/src/hid.rs` header) | — | medium |
| Touchpads and touchscreens (I2C-HID, multitouch) | **Missing.** No I2C or I2C-HID code and no multitouch evdev in the repo | — | low on the NUC, high on laptops |
| Fingerprint readers | **Untested.** usbfs exists; fprintd is not set up | — | low |
| Thunderbolt / USB4 | **Missing.** Nothing in the repo | — | low |
| UAS disks; card readers with several slots | **Missing.** No UAS, one LUN per stick (`docs/usb-drives.md` §5) | — | low |
| SD card readers (PCI sdhci, rtsx) | **Missing.** Would need a native port, which was skipped unless the hardware is owned (`docs/driver-compat-plan.md` §5.3) | 6–12 each (lxdrv estimate) | low |
| Power off a USB drive after eject | **Done (wave 23).** Eject flushes and powers the stick off (`docs/usb-drives.md` §8.1). An ejected stick does not stay listed as an empty `sdX` | — | — |

## 4. Storage and file systems

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Plug-in behaviour (unlock prompt or Dolphin opening on insert) | **Done (wave 21).** Automount and Dolphin open on plug-in; encrypted sticks get the unlock dialog; an unlocked stick is one Places entry and its eject locks it (`docs/usb-plug-in.md`). Automount means hostile file systems reach the FAT/exFAT/NTFS parsers without a click (same doc, "Limits") | — | — |
| ext4, Btrfs, XFS on external drives from Dolphin | **Partial.** FAT, exFAT and NTFS work through FUSE (`docs/usb-drives.md` §4). ext2/3/4 work through fuse2fs only in the diagnostics tools (`docs/diagnostics-d3.md` §"Foreign disks"). Btrfs and XFS are missing | — | medium |
| LUKS-encrypted drives | **Done (wave 31).** LUKS1 and LUKS2 (Argon2id, PBKDF2) through cryptsetup and udisks2: volume keys from the kernel keyring, LUKS in the block probe, keys dropped at lock. Left: luksSuspend/Resume, FAT in LUKS2 with 4096-byte sectors (`docs/bitlocker.md`, "LUKS, AES-NI and discards") | — | low |
| Fast disk encryption | **Done (wave 31).** AES-NI for XTS/CBC/ESSIV/Elephant (~0.8-1.2 GB/s XTS in the VM, was ~20 MB/s); TRIM/UNMAP with BLKDISCARD, through dm-crypt with `allow_discards`. Left: fstrim (no FITRIM to the FUSE file systems), NVMe/IDE discards (`docs/bitlocker.md`) | — | low |
| NVMe speed | **Partial.** The native driver uses one I/O queue with one command in flight (`userland/drivers/nvme-driver/src/main.rs` header) | — | low (the NUC uses AHCI) |
| Software RAID (mdraid), LVM | **Untested.** LVM sits on the device mapper, which exists (`docs/bitlocker.md`). There is no md driver | — | low |

## 5. Power and laptops

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Suspend to RAM | **Done (wave 26), with limits.** ACPI S3 with a driver power protocol, processors parked and restarted, clocks across the sleep, logind inhibitors; KDE's Sleep works (`docs/sleep-power.md`). Works in QEMU and on the test NUC (wave 29: 5 of 5 cycles on 2026-12-30, picture back in about 2 s, wired network receiving without a re-init); off in the NUC's menu by choice (a local polkit rule). The firmware's `_PTS`/`_WAK` methods run only with `aml.pts` (wave 30, off by default); a trial boot should not be suspended; zfs-server's pool is held across the suspend since wave 30 (`docs/nuc-fixes-w30.md`) | — | — |
| Hibernate, s2idle | **Missing.** Not built; `CanHibernate` answers `na` (`docs/sleep-power.md` §6, §8) | — | medium |
| ACPI events: power button, lid, AC, battery, thermal zones, fans | **Partial (wave 30).** An in-kernel AML interpreter (`src/arch/aml/`, `docs/aml.md`) gives `_S5`/`_S3` and the power button (KEY_POWER to the session; KDE acts on it with powerdevil or the opt-in wave-31 `install-power-button.sh`, which opens the logout screen). Lid, AC, battery, thermal zones and fans are not handled yet; untested on the NUC | — | high on laptops, medium on the NUC |
| Battery level | **Missing.** `/sys/class/power_supply` is empty (`docs/sleep-power.md` §7). Only the diagnostics checkup reads it (`docs/diagnostics-d3.md` §"Checkup") | — | high on laptops |
| Screen backlight | **Missing.** No backlight driver, no DDC/CI (`docs/sleep-power.md` §7) | — | high on laptops |
| CPU frequency scaling, power profiles | **Missing.** No cpufreq or P-state code; power-profiles-daemon is not set up. CPU temperature is sampled (`src/arch/thermal.rs`) | — | medium |
| Idle screen blanking and dimming (powerdevil) | **Partial (wave 26).** `tools/services/install-services.sh powerdevil` installs powerdevil and upower; screen-off through DPMS works, dimming does nothing (no backlight) (`docs/sleep-power.md` §7) | — | medium |

## 6. Networking

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Wi-Fi connection (WPA2/WPA3) | **Done (waves 21–25, 29), one chip.** Open, WPA2-Personal and WPA3-Personal (SAE, H2E) with PMF, PMKSA caching, roaming within a network and regulatory domains, in the native RTL8821CU driver; cross-checked against hostapd 2.11 (`docs/wifi-plan.md` §11–§16). Missing: WPA-Enterprise, WPA1/TKIP pairwise, SAE-PK, groups 20/21, 802.11r/k/v, 40 MHz/VHT, transmit aggregation, DFS and 6 GHz; the PMKSA cache does not survive a driver restart | — | — (medium for Enterprise users) |
| NetworkManager and the KDE network applet | **Done (wave 23), partial.** `hydra-nm` answers NetworkManager's D-Bus API for plasma-nm and nmcli: devices, access points, saved connections, secret agents, VPN connections (`docs/wifi-plan.md` §13, `docs/vpn.md`). Missing: hotspot/AP mode, static IPv4, IPv6 settings, proxies, flight mode | — | medium |
| Wi-Fi chips other than the RTL8821CU | **Missing.** Each chip is a new native port (user's decision of 2026-12-10; survey in `docs/wifi-chips.md`). Intel iwlwifi, MediaTek and others have no driver | — per chip | medium |
| Ethernet cards other than Intel | **Missing.** e1000-driver covers 8254x, 82574 and PCH LAN (I217–I219) only (`userland/drivers/e1000-driver/src/main.rs` header). USB CDC-ECM/NCM/RNDIS work (`usbnet-driver`, one adapter at a time). Realtek r8169/r8125 and r8152 USB are missing | — | high on other PCs |
| Ethernet after S3 on PCH controllers | **Partial (waves 28–29).** A receive watchdog and the PCH resume sequence from FreeBSD's `e1000_ich8lan` (`docs/nuc-fixes-w29.md` §2); NVM-based PHY configuration and some I217 link settings are not ported; a card without a lease is not watched | — | low |
| VPN (WireGuard, OpenVPN, IPsec) | **Done (waves 28–30), except IPsec.** `/dev/net/tun`, policy routing, a fail-closed kill switch, WireGuard (wireguard-go), OpenVPN, a Tor mode, per-app tunnels (wave 30: "Run through VPN..." on any start-menu program, with a new Tor or VPN connection per run) and KDE's VPN settings through hydra-nm (`docs/vpn.md`). Missing: IPsec, kernel or native WireGuard, IPv6 and fragments through TUN, multi-queue TUN; the seconds of boot before the VPN unit runs are not covered; an lx-net restart forgets the Tor redirect of per-app tunnels | — | low |
| Firewall (nftables/iptables, ufw/firewalld) | **Partial (wave 26).** nf_tables in net-server (tables, chains, rules, sets, maps, conntrack, NAT), enough for Docker (`docs/containers-step1.md`). Missing: legacy iptables, `reject` (drops silently), ICMP RELATED and helpers, `conntrack -L`, fragment reassembly, `nft monitor`, flowtables; ufw and firewalld untested | — | medium |
| IPv6 | **Partial.** Link-local addresses, neighbour discovery and UDP, enough for mDNS (`docs/net-discovery.md`). No global addresses, SLAAC, DHCPv6, router advertisements or TCP over IPv6; `ip -6 route` is empty (`docs/net-routing.md`) | — | medium |
| Several network cards, routing | **Done (wave 23).** One table with NetworkManager's metrics, `ip route` and policy rules (`docs/net-routing.md`, `docs/vpn.md`). Missing: multipath, nexthop objects, writable neighbours | — | — |
| mDNS/DNS-SD (Avahi: `.local` names, printer and share discovery) | **Done (wave 27).** IGMP/MLD multicast, avahi and nss-mdns, DNS-SD browsing, IPP Everywhere through cups-browsed (`docs/net-discovery.md`); avahi is installed by `tools/printing/install-printing.sh`. Missing: per-group NIC filters, source-specific multicast; TCP connections do not survive a net-server restart | — | — |
| Network shares (SMB, NFS) | **Partial/untested.** No kernel CIFS or NFS client. Dolphin's `smb://` goes through KIO in user space and is untested. A Samba server is untested | — | medium |
| Clock synchronisation (NTP) | **Done (wave 25), opt-in.** chrony (default) or systemd-timesyncd through `tools/services/install-services.sh`; the RTC is written only while the clock is synchronised (`docs/nuc-fixes-w29.md`) | — | — |

## 7. The desktop

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Power management UI (powerdevil: sleep, dimming, battery) | **Partial (wave 26).** Opt-in through `install-services.sh powerdevil`; Sleep works; no battery, no dimming (§5) | — | medium |
| System-wide settings from System Settings (time zone, date and time, system locale, host name) | **Partial.** hydra-logind serves `org.freedesktop.locale1` read-only (`userland/hydra-logind/hydra-logind.c` header). There is no `timedate1` or `hostname1`. The installer's first boot sets all of these (`userland/hydra-install/hydra-firstboot`) | — | medium |
| KDE Connect | **Missing.** Not installed (NUC test, 2026-12-19). LAN discovery now exists (§6); it also needs, for some features, Bluetooth | — | medium |
| Accessibility (Orca screen reader, AT-SPI) | **Untested.** Nothing in the repo | — | low for most, high for those who need it |
| Input methods (fcitx5/ibus for Chinese, Japanese, Korean) | **Untested.** Nothing in the repo | — | low |
| Keyboard layouts and languages | **Has.** The installer sets the keyboard layout, the language and Plasma's translations (`userland/hydra-install/hydra-firstboot`), and missing locales are generated (`hydra-locale-ensure`, merge `3c3789f1`) | — | — |
| Online accounts (KAccounts), cloud sync (Nextcloud, OneDrive clients) | **Partial.** The OneDrive client reaches its sign-in step and rclone FUSE mounts work (`docs/apps-probe.md`); KAccounts is untested | — | low |
| Screen lock | **Has.** Locks on idle as on Ubuntu, and before a sleep: hydra-logind waits for the locker's delay lock (`docs/sleep-power.md` §6) | — | — |

## 8. Software

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Updates of Hydra itself (kernel, drivers, Hydra tools) | **Done (wave 28), not deployed publicly.** Four .deb packages in a signed static APT repository, kernels staged as trial boots and promoted after health checks, automatic fallback, rollback with pins, a desktop notifier (`docs/updater.md`). Open: hosting and key custody, key rotation, the AUTO default (off), no pool snapshots or boot environments (§10) | — | medium |
| Ubuntu package updates and an update notifier | **Partial.** apt works in the Ubuntu root; `hydra-update-notifier` reports available updates (`docs/updater.md` §6); `hydra-update auto on` upgrades daily. Discover is not set up | — | medium |
| App store (Discover with PackageKit, Flathub, Snap) | **Partial.** Hydra Apps, a curated catalogue of 9 apps, Linux and Windows/Wine (`userland/hydra-apps/catalogue.json`), plus apt. Discover needs PackageKit's daemon and is untested (`docs/updater.md` §6). Snap is missing, since snapd needs systemd as PID 1. Flathub is not set up | — | high |
| Steam | **Partial.** S0 (lavapipe) and S1 groundwork are done (merge `1b556922`), and ia32 part 1 is done (merge `20c55347`; `tools/steam/install-steam.sh`). Still to come: S1 client (20–35), S2 ia32 part 2 (30–45: `sysenter`, 32-bit vDSO, 32-bit ioctl translation, `docs/ia32-design.md` §7), S3 native games and controllers (15–22) (`docs/steam-plan.md` §3) | S1–S3: 65–102 | medium |
| Proton (Windows games) | **Partial (wave 31, S4).** Proton 11 runs in Steam Linux Runtime 4 without a Steam login (`tools/steam/install-proton.sh`, `hydra-proton`; Proton built from Valve's public source, `tools/steam/proton-build/`): `/dev/ntsync`, 32- and 64-bit programs, WineD3D on llvmpipe passes D3D9/D3D11, DXVK passes D3D9 (D3D11 aborts in DXVK itself, also on Linux). Left for S5: games through the Steam client (the user's login), a real GPU, an ntsync fast path; WineD3D on crocus untested on the NUC (`docs/steam-plan.md` §10) | S5 | medium |
| Containers (Docker, Podman) | **Partial (waves 26–27).** Network namespaces, veth and bridges, nf_tables NAT, cgroup v2 memory/pids/cpu controllers, seccomp-bpf, runc and Docker in a VM (`docs/containers-step1.md`, `docs/containers-step2.md`). Missing: overlayfs as Docker's storage (it exists in vfs-server but is "not for use yet"; Docker uses the native snapshotter), `memory.high`/`cpu.max` enforcement, cgroup freeze, seccomp USER_NOTIF, AppArmor, userns remap, IPv6 container networks. Docker is opt-in (`install-services.sh docker`, experimental); rootless Podman is untested | — | medium |
| Virtual machines (KVM, virt-manager, GNOME Boxes, VirtualBox) | **Missing.** No `/dev/kvm` and no VT-x support in `src/`; the Android emulator needs it (`docs/apps-probe.md` §11) | — | medium |
| Development tools | **Mostly has.** gdb and strace work through ptrace (`src/compat/linux/ptrace.rs`; `PTRACE_SYSEMU` not covered), perf_event_open exists, VS Code and the Android SDK work (`docs/apps-probe-w29.md`, `docs/apps-probe.md`). Anything that loads Linux kernel modules (DKMS, v4l2loopback, the NVIDIA driver) cannot work by design | — | low |

## 9. Security

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| Encrypted system disk (LUKS or TPM-backed, as in Ubuntu's installer) | **Missing.** The installer writes an unencrypted pool, zfs-server has no encryption, and there is no TPM code. dm-crypt exists for external drives (`docs/bitlocker.md`) | — | high on laptops, medium on desktops |
| Secure Boot | **Missing.** Hydra is not signed, so Secure Boot must be off (`docs/nuc-checklist.md`). Hydra writes no Secure Boot keys (`docs/remote-access.md`, "Threat model") | — | medium |
| AppArmor / SELinux | **Missing**, with substitutes: Hydra's ABAC (`docs/abac.md`), Landlock ABI 4, seccomp and namespaces with Linux's capability rules (`docs/userns-caps-audit.md`), and Capsicum and jails for FreeBSD programs (merge `5a268b9a`). Ubuntu's AppArmor profiles are not enforced; no Yama `ptrace_scope` (`docs/apps-probe-w29.md`) | — | low |
| Application sandboxes (browsers, Electron, Flatpak's bubblewrap) | **Done (waves 27, 29) for the probed apps.** Firefox's seccomp sandbox engages; Chromium reports itself adequately sandboxed and VS Code runs with its sandbox on (`docs/containers-step2.md` §6, `docs/apps-probe-w29.md`). Flatpak is untested | — | — |
| App control in ABAC | **Partial.** Programs started through an interpreter or by `ld.so` directly are not checked; the web filter is untested in a browser (`docs/abac.md`, "Known limits") | — | low |
| GPU DMA isolation | **Partial.** The graphics DMA remapping unit is left off, so a driver bug can point the GPU at any memory (`docs/intel-render-design.md` §3). Other devices get IOMMU domains | — | low |

## 10. System

| Feature | Hydra's state | Size | Impact |
|---|---|---|---|
| systemd services (units, timers, `systemctl`) | **Partial (waves 22, 25), by design without systemd as PID 1.** `hydra-systemd-user` runs user units and, with `--system`, system units on the system bus (`systemctl start/stop/enable/status`, polkit, sandbox directives enforced or logged) (`docs/systemd-user-units.md`, `docs/systemd-system-units.md`). Missing: timers, `Accept=yes` sockets, .path/.mount/.automount/.swap/.device units, `systemd-run`, D-Bus activation through the manager; many directives (PrivateDevices, PrivateNetwork, SystemCallFilter, MemoryMax) are logged, not enforced | — | medium |
| System log (journald, `journalctl`, KSystemLog) | **Missing.** No journal; `journalctl --user` is a wrapper over log files (merge `a8d8c301`). No syslog daemon is shipped, so `syslog(3)` messages to `/dev/log` are dropped unless something binds it (`docs/unix-dgram.md`). Kernel lines go to the boot log (`docs/remote-access.md`, "The UDP boot log") | — | medium |
| Crash reports (core dumps, DrKonqi, apport/ABRT) | **Missing.** The kernel logs "(core dumped)" but writes no core file | — | low |
| Snapshots, rollback, backups (Timeshift, Btrfs/ZFS boot environments) | **Partial.** The admin shell can take a pool snapshot (`docs/shell-admin-interface.md`, `ADMIN_FS_OP`); trial kernels fall back automatically and package versions can be rolled back (`docs/updater.md` §5). There is no user-facing snapshot tool and no boot environments, so a bad kernel can still damage the pool (`docs/remote-access.md`) | — | medium |
| Swap, zram | **Missing.** swapon registers an area, but Hydra never pages out to it (`src/compat/linux/admin.rs`) | — | medium (low with the NUC's 16 GB) |
| Install alongside another system (dual boot) | **Missing.** The installer always erases the whole disk (`userland/hydra-install/hydra-install`) | — | medium |
| Remote desktop | **Partial.** RDP from Windows into KDE works. It has TLS only (no NLA), no sound, and one client at a time; tested in QEMU only; the KRdp hold also holds back Ubuntu's security updates for KRdp (`docs/remote-desktop.md`, "Open points"). Wave 31 adds an opt-in browser stream over WebRTC (LAN only, one viewer, the user's password, `hydra-webrtc on`; `docs/webrtc-stream.md`), tested in QEMU only | — | low |
| Hardware watchdog | **Partial (wave 16).** The TCO timer of ICH7–ICH10 and the 5- to 9-series PCH, armed on trial boots or with `hydra-watchdog on`; 100-series and later chipsets have none, and firmware may lock it (`docs/remote-access.md`) | — | low |
| Firmware updates (fwupd/LVFS) | **Missing.** usbfs exists now; UEFI capsule updates do not | — | low |
| Multi-user | **Has.** SDDM, several accounts, child accounts with screen time and a web filter (`docs/abac.md`). The web filter is untested in a browser (same doc) | — | — |

---

## Counts by category

| Category | Gaps listed (rows marked *has* or *done* not counted) |
|---|---|
| 1. Graphics and displays | 9 |
| 2. Sound | 5 |
| 3. Input, USB and other devices | 11 |
| 4. Storage and file systems | 5 |
| 5. Power and laptops | 6 |
| 6. Networking | 6 |
| 7. The desktop | 6 |
| 8. Software | 7 |
| 9. Security | 5 |
| 10. System | 9 |
| **Total** | **69** |

Rows marked *done* that still list limits (Wi-Fi, the network applet, VPN, printers, suspend,
Hydra updates) are not counted; their limits are in the row. The first version counted 75.

## Already comparable (for balance)

KDE Plasma 6 on Wayland with SDDM and Xwayland, Firefox, Chromium and VS Code with their
sandboxes, the KDE apps, polkit, multi-user accounts with parental controls (`docs/abac.md`),
the screen lock, suspend to RAM, Wi-Fi with WPA3 and the KDE network applet (on the
RTL8821CU), Bluetooth audio and input (same stick), VPNs with a kill switch and per-app
tunnels, USB drives with FAT, exFAT and NTFS and automount (`docs/usb-drives.md`), BitLocker
drives (`docs/bitlocker.md`), USB printing and network printer discovery, analog and USB
sound, the installer and first-boot set-up (`userland/hydra-install/`), Hydra updates with
trial boots, Windows programs through Wine (`userland/hydra-apps/`), Docker (experimental),
RDP and SSH (`docs/remote-desktop.md`, `docs/remote-access.md`), a diagnostics and rescue
stick (`docs/diagnostics-d3.md`), and NVMe, AHCI and USB 2/3 storage.
