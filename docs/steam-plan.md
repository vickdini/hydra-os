# Plan: Steam on Hydra

Wave 15, group 15-P, 2026-12-09. This is a plan, not an implementation. It starts from the
lead's answers to the user, checks them against current sources and Hydra's code, and corrects
them where they are wrong. Probe results are in section 6. Sources are listed in section 9. It
goes with `docs/driver-compat-plan.md`, which covers the GPU driver side.

**What exists today (checked 2027-01-01; the plan below is the wave-15 text).**
- S0 and the start of S1 (wave 16, group 16-S): `tools/steam/install-steam.sh` installs
  lavapipe (`mesa-vulkan-drivers`, `vulkan-tools`) and Valve's `steam_latest.deb`
  launcher, adds no i386 architecture, and checks that `vulkaninfo` reports Vulkan 1.4.
  The 64-bit Steam client itself has not been brought up (S1's main part).
- S2 part 1 (wave 16, group 16-I): the ELF32 loader (`src/task/elf32.rs`), the `int $0x80`
  table (`src/compat/linux/ia32`), and `tools/personality/install-i386.sh` (i386 multiarch
  with `libc6`, `libgcc-s1`, `libstdc++6`, `zlib1g`). Part 2 (`sysenter`, the 32-bit vDSO,
  `compat_ioctl`, Mesa i386) is open (`docs/ia32-design.md` §7).
- S3: not started (no hidraw, uinput or gamepad code in the tree).
- The hard `RLIMIT_NOFILE` is 524288 since wave 16 (`src/compat/linux/limits.rs`
  `NOFILE_HARD`).
- The rows of sections 1 and 2 below are as of wave 15 unless marked.

**Summary.**
- **Steam's own client is now 64-bit** (stable since 2026-11-11) and runs inside a Steam
  Runtime container. Valve still **requires** 32-bit (multilib) libraries and drivers.
  - Hydra has almost **no 32-bit Linux support**: no ELF32 loader, and only 2 of about 400
    ia32 system calls.
  - That is the biggest gap the lead's list understated.
- **Several things the lead listed as needs already exist in Hydra:**
  - `futex_waitv` (Proton's fsync);
  - unprivileged user namespaces and bubblewrap;
  - seccomp-bpf with TSYNC (Chromium's sandbox; Firefox's sandbox already runs);
  - Xwayland (Wine's windows use it today).
- **Missing:**
  - ia32;
  - `/dev/ntsync`;
  - hidraw;
  - uinput;
  - gamepads in usb-driver;
  - hardware Vulkan (software Vulkan, lavapipe 1.4, already starts: probe P3);
  - a 32-bit graphics stack.
- **Vulkan and the NUC.**
  - Current Proton uses DXVK 3.x, which needs **Vulkan 1.4**.
  - The NUC's Haswell Vulkan driver (Mesa's hasvk) reports 1.2, or 1.3 on request, and lacks
    the needed extensions. So **the NUC cannot run DXVK games, whatever driver work we do.**
  - It can run the client, 2D and OpenGL native games, and older DirectX 9-11 games through
    Wine's OpenGL path (WineD3D on crocus).
- **Real gaming needs an AMD machine** and the whole driver environment (S4, about 140–210
  agent-days, shared with the driver plan).
- **Corrected stages:**

  | Stage | Agent-days |
  |---|---|
  | S0 software Vulkan check | 1–3 |
  | S1 client | 20–35 |
  | S2 ia32 | 30–45 |
  | S3 native games and controllers | 15–22 |
  | S4 Proton | 10–18 |
  | S5 real GPU | 140–210, shared |
  | S6 tuning | 10–20 |

---

## 1. What Steam needs today (checked against current sources)

| Need | Current state (December 2026) | Source |
|---|---|---|
| **32-bit** | The Steam client is a **64-bit application** since the stable update of 2026-11-11 (beta since 2026-10-15). It now runs inside a Steam Runtime container. But Valve's requirements still say "x86_64 systems must support multilib and have both 32-bit … and 64-bit … libraries and graphics drivers", and "64-bit-only x86_64 systems are **not supported**". Why: 32-bit native games, the 32-bit overlay library, the scout (1.0) runtime for old games, and Proton's 32-bit Unix side in its default mode. | README.beta.md; GamingOnLinux 2026-11-11 |
| **Other client requirements** | glibc ≥ 2.31; Linux ≥ 5.6; "ability to create new user and mount namespaces without special privileges"; pipewire-pulse or PulseAudio; X11 or **Xwayland**; a D-Bus session bus; "Vulkan drivers" and a Vulkan-capable GPU; a CPU with CMPXCHG16B and SSE3 | README.beta.md |
| **steamwebhelper (CEF/Chromium)** | 64-bit Chromium (CEF) for the store, library and overlay UI. Valve does not document its sandbox. Chromium on Linux uses the **user-namespace sandbox plus seccomp-bpf** when it can; the setuid helper is not shipped. Known escape hatches: `-no-cef-sandbox`, `-cef-disable-gpu`, `-cef-disable-gpu-compositing`. Steam's log notes "partially disabling sandbox until CEF supports clone3()". | Arch wiki "Steam/Troubleshooting"; steam-for-linux #10554 (secondary sources; marked uncertain) |
| **Steam Linux Runtime** | Containers started by **pressure-vessel**, which uses **bubblewrap**. Versions: 1.0 scout (old native games), 2.0 soldier (Proton 5.13–7), 3.0 sniper (Proton 8–10), **4.0 steamrt4 (Proton 11+, new native games)**. Same user-namespace needs as Flatpak. Setuid bwrap is only a fallback. | ValveSoftware/steam-runtime README and known-issues |
| **Proton kernel needs** | Proton 11 (stable since 2026-07; 11.0-3 current) is based on Wine 11. **esync is obsolete in Proton 11.** fsync uses **`futex_waitv`** (Linux 5.16), and Proton turns it off automatically if missing. **ntsync** (`/dev/ntsync`, mainline since Linux 6.14) is used when present (`PROTON_NO_NTSYNC` turns it off). Proton recommends a hard nofile limit of 524288. Wine's **new WoW64** (32-bit Windows programs on a purely 64-bit Unix side) is opt-in in Proton 11 on x86 (`PROTON_USE_WOW64=1`). | Proton README and FD wiki; GamingOnLinux; Collabora; mixed-news (search results) |
| **Steam Input** | `60-steam-input.rules` (steam-devices): `/dev/uinput` with `uaccess` (virtual Xbox and Deck pads), and **hidraw** nodes for Valve, Sony, Nintendo, 8BitDo, HORI and other pads, with `uaccess` and mode 0660. | ValveSoftware/steam-devices |
| **Overlay** | `gameoverlayrenderer.so` preloaded with `LD_PRELOAD`, 32- and 64-bit copies. Vulkan implicit layers `VK_LAYER_VALVE_steam_overlay_32/64` and `VK_LAYER_VALVE_steam_fossilize_32/64` (pipeline cache). The Vulkan layer hooks only xcb and xlib surfaces. | Steamworks Linux docs; steam-for-linux #11024 |
| **Anti-cheat** | Easy Anti-Cheat and BattlEye work under Proton when the developer turns Linux support on. Valve: "Kernel-space solutions are not currently supported and are not recommended." | Steamworks Proton docs |
| **Remote Play** | Hardware encode through VA-API (AMD and Intel) or NVENC. Falls back to software x264. A missing 32-bit VA driver has broken hardware encode before. | GamingOnLinux 2021; CachyOS forum (secondary) |
| **Mesa and Vulkan** | Mesa ≥ 25.3 refuses Vulkan on kernels older than 6.0 (Hydra reports 6.8.0-hydra) and expects explicit sync. hasvk (Haswell) is still maintained (new features in 26.2), but reports Vulkan 1.2 by default (1.3 only with a drirc switch). **DXVK 3.x needs Vulkan 1.4** with maintenance5/6, robustness2 and transform feedback (RADV ≥ 25.0, ANV ≥ 25.1). lavapipe (software Vulkan) implements 1.4. | Mesa 25.3/26.2 release notes; DXVK wiki "Driver support"; lavapipe talk 2025 |

---

## 2. Gap table: Steam's needs against Hydra

Status: **exists**, **partial** or **missing**. Paths are in this tree.

| Need | Status | Where / why |
|---|---|---|
| x86_64 syscalls Steam and Chromium use | **exists** (broad) | `src/compat/linux/mod.rs:321` `dispatch_linux_syscall`, and the services. `rseq` returns ENOSYS (glibc copes). Kernel release reported as 6.8.0-hydra (`types.rs:157`, `lx-proc/src/policy.rs:536`), which passes Steam's 5.6 and Mesa's 6.0 checks. |
| clone3, close_range, pidfd, memfd (+ seals), eventfd, timerfd, signalfd, inotify, io_uring, SCM_RIGHTS, `/dev/shm`, `/proc/self/exe` | **exists** | `mod.rs:2014` (clone3), `vfs.rs:3346`, `pidfd.rs`, `memfd.rs`, lx-ipc, vfs-server. Only `MFD_ALLOW_SEALING` is not enforced. |
| **ELF32 (i386) programs** | **missing** in wave 15; **exists** since wave 16 | Wave 15: `src/task/elf.rs` refused anything that is not ELFCLASS64 (probe P1, section 6). Since 16-I, `execve` loads an ELF32 file through `src/task/elf32.rs`. |
| **ia32 syscall table** (int 0x80, sysenter, 32-bit `syscall`) | **missing** in wave 15; `int 0x80` **exists** since wave 16 | Wave 15: only 243/244 (`set_thread_area`) for Wine. Since 16-I: `src/compat/linux/ia32` (`table.rs`, translators, i386 signal frames). `sysenter` and 32-bit `syscall` are still off: SYSENTER_CS is 0 and CSTAR returns ENOSYS (`src/arch/syscall.rs`). |
| Compat structure and ioctl translation (stat64, 32-bit signal frames, `compat_ioctl` for DRM, evdev, ALSA, sockets) | **missing** | Nothing exists. This is the long tail of ia32. |
| i386 userland in the Ubuntu chroot (`dpkg --add-architecture i386`, `libc6:i386`, Mesa i386) | **missing** in wave 15; base **exists** since wave 16 | `tools/personality/install-i386.sh` adds i386 and the base libraries; Mesa i386 and Steam's 32-bit list are not installed. Wine is built as new WoW64 (`tools/build-wine.sh` header), so it needs no i386 libraries. |
| 64-bit-mode segments for Wine (GDT 0x23, LDT, TLS) | **exists** | `src/arch/gdt.rs:89`, `ldt.rs`; tests `segtest.c`, `fsgsprobe.c`. |
| Unprivileged user namespaces | **exists** | `src/compat/linux/ns.rs:279,394`; `uid_map`/`gid_map`/`setgroups` (one-line form) in lx-proc. |
| Mount, PID, net, UTS, IPC namespaces; pivot_root; bind mounts; tmpfs | **exists**, PID **partial** | `mount.rs` (pivot_root :1028; propagation is always private). PID namespaces do not hide outside processes (`ns.rs:13-19`), and the first child is not PID 1 (probe P2b). No overlayfs. |
| bubblewrap, unprivileged | **exists** | Used by the FreeBSD and macOS launchers (`docs/personality-design.md:1032`). pressure-vessel-like flags: probe P2. |
| seccomp-bpf, TSYNC, TRAP, no_new_privs | **exists** | `src/compat/linux/seccomp.rs` (TSYNC :435-479). USER_NOTIF is missing; Chromium does not need it. No `AUDIT_ARCH_I386` (needed with ia32). |
| Chromium-style sandbox | **exists** for Firefox | Firefox's content processes run with seccomp plus user, PID and net namespaces (`book/chapters/07_linux_compatibility.tex:226`). Chromium itself has not been tested since Brave was dropped. |
| futex: WAIT_BITSET, robust lists, **futex_waitv**, futex2 | **exists** | `src/compat/linux/futex.rs:955` (`futex_waitv`); test `recent_test.c`. PI futexes are partial (no priority boost; REQUEUE_PI is missing). |
| **ntsync** (`/dev/ntsync`) | **missing** | No hits. Optional, because fsync works. |
| nofile limit 524288 | **missing** in wave 15 (hard limit 1024, probe); **exists** since wave 16 | `src/compat/linux/limits.rs`: soft 1024, hard `NOFILE_HARD` 524288. |
| **hidraw** | **missing** | No `/dev/hidraw*`. usb-driver passes no raw HID reports. |
| **uinput** | **missing** | No `/dev/uinput`. input-server has exactly 3 fixed evdev devices (`input-server/src/main.rs`, `src/compat/linux/evdev.rs:28`). |
| Gamepads (USB HID gamepads, XInput-style Xbox pads, Bluetooth) | **missing** | `usb-driver/src/hid.rs` handles boot keyboards, mice, tablets and media keys only. Xbox pads are not HID (vendor class, `xpad` in Linux). Bluetooth exists since wave 24 (`bt-hci` with Ubuntu's bluetoothd, `docs/bluetooth-plan.md`); Bluetooth pads have not been tried. |
| udev data and uevents, uaccess ACLs | **partial** | `/run/udev/data/*` written by the kernel (`devices.rs:540-630`); netlink uevents (`src/lx/uevent.rs`); per-seat ACLs exist for current devices. New nodes (hidraw, uinput) need records and ACLs. |
| Xwayland, D-Bus, PipeWire-Pulse | **exists** | Xwayland runs Wine's windows (NOTES.md, wave 8 notes); PipeWire, WirePlumber and pipewire-pulse autostart (`devices.rs:684`). |
| **Vulkan** | software **exists** (in a test overlay), hardware **missing** | Probe P3: lavapipe from `mesa-vulkan-drivers` reports Vulkan 1.4.354 with DXVK 3.x's extensions. Not on the pool yet (apt in an overlay); presenting to a window untested. |
| GPU drivers | **partial** | virtio-gpu (virgl GL in VMs), Intel Haswell display and crocus GL (14-I, 14-G work). No Vulkan-capable driver uAPI (hasvk needs more i915 uAPI and syncobjs; RADV needs amdgpu). |
| VA-API encode (Remote Play) | **missing** | Software x264 would work. |
| 32-bit graphics stack (Mesa i386, overlay 32) | **missing** | Follows from ia32. |

---

## 3. Stages, corrected

The lead proposed S1 client (25–40), S2 native games and controllers (15–20), S3 Proton on
lavapipe (10–15), S4 real GPU (100–150+) and S5 tuning. The corrected list adds S0 and a
separate ia32 stage, because ia32 is far larger than the lead assumed.

| Stage | What | Days | Test plan |
|---|---|---|---|
| **S0 Vulkan in software** | lavapipe in the chroot, `vulkaninfo`, `vkcube` on Wayland, dma-buf/sync_file paths Mesa expects; fix what breaks | **1–3** (P3 passed: `vulkaninfo` works; what is left is presenting to a window) | QEMU: `vulkaninfo --summary`, `vkcube --c 300` screenshot under KDE |
| **S1 Steam client (64-bit, no i386 first)** | Install the steam bootstrap in a test overlay, run the 64-bit client in its container (pressure-vessel, bwrap), steamwebhelper with its sandbox, login, store, library, downloads. Gaps to expect: Chromium sandbox details (`/proc` ns files, `clone` flags), pressure-vessel's `/proc/self/mountinfo` and bind-mount sets, PID-namespace hiding, Xwayland with GL, D-Bus portals. **First check if the client starts at all without i386 libraries** (unsupported by Valve). If the bootstrap insists on them, S2 comes before S1's end. | **20–35** | QEMU under KDE: login (needs a Steam account: user), store page renders, a free game downloads. Kill tests on lx-proc, vfs-server and display-server during a download. NUC: same, by the user. |
| **S2 ia32 Linux** | ELF32 loader; int 0x80, sysenter (vDSO `__kernel_vsyscall`) and compat-mode `syscall`; the 32-bit table (about 430 calls, most mapped onto the 64-bit ones with argument widening); 32-bit signal frames and `ucontext`; compat structures (stat64, iovec, msghdr, `timespec` and `time64` variants); `compat_ioctl` for DRM, evdev, ALSA, terminals and sockets; seccomp `AUDIT_ARCH_I386`; `personality()`, 3 GiB/4 GiB address limits; i386 multiarch in the chroot (Mesa, Vulkan loader, libc). | **30–45** | Host tests for each translation. QEMU: an i386 test set (the `tests/linux` programs built with `-m32`), `glxgears` i386, a 32-bit native game (for example a free Source game), `steam` with the officially required multilib |
| **S3 Native games and controllers** | Simple native Linux games through the Steam Runtime (soldier, sniper, steamrt4 containers). Controllers: usb-driver passes HID reports for a claimed gamepad interface (with 15-W's U1 USBDEV protocol, an `hid-server` or the input-server); `/dev/hidraw*`; `/dev/uinput` creating evdev devices in input-server; gamepad axes and buttons in evdev; `/dev/input/js*`; udev records and uaccess ACLs; Xbox (xpad-style) pads as a second step. | **15–22** | Host tests of HID report parsing and uinput device creation. QEMU: `usb-host` passthrough of a real pad is possible with KVM, or QEMU's emulated `usb-tablet`/`usb-kbd` for the plumbing; `evtest`, `jstest`. NUC: a Steam Controller or Xbox/PlayStation pad through Steam Input. |
| **S4 Proton** | Proton 11 in sniper/steamrt4, with `PROTON_USE_WOW64=1` for 32-bit Windows games (Hydra's Wine already works in new WoW64; this avoids S2 for Proton); fsync via `futex_waitv` (exists); `/dev/ntsync` in lx-ipc (a small char device: semaphores, mutexes, events, wait-any/wait-all; 5–8 of the days); nofile limit; DXVK on **lavapipe** (Vulkan 1.4, very slow); on the NUC, `PROTON_USE_WINED3D=1` over crocus GL. | **10–18** | Host tests of ntsync's wait-all semantics against Wine's own test list. QEMU: a small DX9/DX11 demo with DXVK on lavapipe (seconds per frame is fine; we test correctness). NUC: an old DX9 game through WineD3D. |
| **S5 Real GPU** | AMD machine, AMD-Vi, lxdrv base, DRM core, amdgpu, RADV in the chroot (64- and 32-bit), Vulkan implicit layers (overlay, fossilize), VA-API on VCN. See `docs/driver-compat-plan.md` section 8. | **140–210** (shared with the driver plan) | AMD machine: `vulkaninfo`, vkcube, a Proton DX11 and a DX12 (VKD3D) game, a native Vulkan game; IOMMU fault count 0; kill lxdrv-drm under a game. |
| **S6 Tuning** | Frame pacing, futex and scheduler latency, shader cache size, Remote Play VA-API encode, overlay hooks, large downloads on ZFS | **10–20** | Measured against the same AMD machine on SteamOS or Ubuntu (frame times with MangoHud). |

- **Totals:**
  - stages S0–S4, without a real GPU: **76–123 agent-days**;
  - with S5 and S6: **226–353**.
  - The lead's S1–S3 total of 50–75 was low, mainly because ia32 (30–45) was missing, and
    because the client now runs in a container from S1.
- **How S5 depends on the driver plan:**
  - S5 *is* the driver plan's DRM path, plus RADV.
  - Nothing in S0–S4 waits for it. All of S0–S4 runs on lavapipe or crocus and is needed
    anyway.
  - Do S0–S4 first. They show whether Steam is worth the GPU work before the 140+ days are
    spent.

---

## 4. Hardware advice

| Machine | What it shows | What it cannot show |
|---|---|---|
| **The NUC (i5-4250U, HD 5000 Haswell)** | Steam client, store, downloads, controllers, 2D and OpenGL native games, old DX9-11 games through WineD3D on crocus, Proton's correctness on lavapipe | Any DXVK or VKD3D game. DXVK 3.x needs Vulkan 1.4 with maintenance5/6, robustness2 and transform feedback (DXVK wiki). hasvk reports 1.2, or 1.3 on request, and its extension list was not checked here. So current DXVK almost certainly refuses it, even with a perfect Hydra driver. An old Proton with legacy DXVK (1.10.x needs only Vulkan 1.1) might run a few games: untested, and not worth planning for. Haswell VA-API encode needs the i965 VA driver and a fuller i915 uAPI. |
| **Cheap real test option: a mini PC with a Ryzen 7040/8040 (Radeon 780M, RDNA3)**, for example in the 350–500 EUR class | RADV Vulkan 1.4, DXVK 3.x and VKD3D, VCN hardware encode, AMD-Vi IOMMU. It is in SteamOS's own "AMD + NVMe" target, so it matches Steam Deck behaviour closely. One box, NUC-sized. | Discrete-GPU paths (large VRAM BAR, PCIe link management) |
| **A desktop with a Radeon RX 7600 (RDNA3, 8 GB)** | Same as above plus the discrete paths; more speed | — |
| Avoid | RX 6400 and 6500 XT (no hardware video encode, PCIe x4); NVIDIA (proprietary driver; nouveau/NVK is a separate, slower port) | |

**Recommendation:**
- Buy nothing yet.
- If S0–S4 go well and the user wants games, buy a Ryzen 780M mini PC. It also needs AMD-Vi
  support in Hydra (8–12 days, in the driver plan).

---

## 5. What will never work, or is out of scope

- **Kernel-level anti-cheat:** Riot Vanguard, FACEIT, EA Javelin's kernel mode, Ricochet's
  kernel driver and similar. They need a Windows kernel. Valve says kernel solutions are not
  supported under Proton. Games that use them fail on Steam Deck too.
- **Anything that fails on Steam Deck** fails here too: Deck "Unsupported" titles, games whose
  EAC or BattlEye Linux support is switched off by the developer, and DRM that checks for
  Windows-specific drivers.
- **NVIDIA's proprietary driver:** binary-only and built for the Linux kernel. It cannot run in
  lxdrv.
- **VR (SteamVR)** is out of scope: DRM leasing, direct mode and low-latency scheduling.
- **HDR and VRR** are out of scope until the AMD path is stable. They need KMS properties and a
  KWin setup tested on real displays.
- **Flatpak Steam** is possible in principle (Flatpak works), but not planned. Valve's native
  bootstrap is the reference.

---

## 6. Probes

Setup:
- Three short VM runs on 2026-12-09, about 22:55–23:10, after the lead's deploy.
- One at a time, through `vmslot`, each on a fresh overlay of the main pool (deleted
  afterwards).
- ISO built from this tree (base e219e3e5), KVM, 2 CPUs.
- Logs: `scratch/p15/os105-probe*.log` (not committed).

| Probe | Assumption tested | Result |
|---|---|---|
| P1 | A 32-bit "hello" ELF runs. The ELF is static and uses `int 0x80` write and exit; `tools/mkelf32.py` makes it, and it prints `HELLO32` on WSL's Linux. | **Fails, as the code says.** `./h32: cannot execute binary file: Exec format error`, rc 126. The ELF loader refuses ELFCLASS32. Confirms that ia32 (stage S2) starts from zero. |
| P2a | `bwrap --unshare-all --share-net --die-with-parent --new-session --ro-bind / / --dev /dev --proc /proc --tmpfs /tmp --tmpfs /run`, run as user hydra (unprivileged) | **Works.** Inside: `uid=1000`, `uid_map` `1000 0 1`. rc 0. |
| P2b | pressure-vessel-like layout: `--unshare-user --unshare-pid --unshare-ipc --unshare-uts`, `/usr` read-only, the `/lib`, `/lib64`, `/bin`, `/sbin` symlinks, `/etc` read-only, `--dev-bind /dev`, `--proc`, tmpfs `/run` and `/var`, `--cap-drop ALL`, `--setenv`, `--chdir` | **Works.** rc 0. But: `$$` inside was **66, not 1**, and `ps -e` saw 4 processes. PID namespaces do not give PID 1 to the first child, and do not hide outside processes (see `ns.rs:13-19`). pressure-vessel and Chromium's zygote may care. Item for S1. |
| P3 | Software Vulkan (lavapipe) works. `apt-get install mesa-vulkan-drivers vulkan-tools` in the overlay, then `vulkaninfo`. | **Works.** Device `llvmpipe (LLVM 22.1.2, 256 bits)`, driver llvmpipe, **apiVersion 1.4.354**, with `VK_KHR_maintenance5`, `VK_KHR_maintenance6`, `VK_EXT_robustness2` and `VK_EXT_transform_feedback`. That is the list DXVK 3.x needs. Mesa accepted Hydra's kernel (6.8.0-hydra). anv logged "Unable to open device" (no Intel GPU in the VM), which is harmless. Not tested: drawing to a window (vkcube under KDE). |
| side checks | — | `/usr/bin/Xwayland` and bubblewrap 0.11.1 are installed. The **hard nofile limit is 1024** (`ulimit -Hn`); Proton wants 524288 (S4 item, a one-line default). Kernel release 6.8.0-hydra. |

**What this changes:**
- S0 is mostly done already. lavapipe needs no Hydra work to *start*.
- S0's remaining risk is presenting to a Wayland or X window (dma-buf or shm swapchain).
- ia32 is confirmed missing.
- PID-namespace PID 1 is a new S1 item.

---

## 7. Recommended order (Steam and drivers together)

1. **S0** (software Vulkan) and **S1** (client, 64-bit, without i386 first).
2. **S2 ia32.** This is needed anyway for Valve's supported setup and for 32-bit native games.
3. **S3** (native games, controllers) and **S4** (Proton on lavapipe, ntsync).
4. **Decision point for the user:** buy AMD hardware?
   - If yes: AMD-Vi, then the lxdrv base and proof, then the DRM core, then amdgpu, then
     **S5** and **S6**.
   - Wi-Fi through lxdrv comes only after that, and only if more chips are needed. 15-W's
     native rtw88 route covers the user's stick.

---

## 8. Lead's assumptions: checked

| Assumption | Verdict |
|---|---|
| CEF sandbox for steamwebhelper | **Holds.** The pieces exist (user ns, seccomp TSYNC, Firefox's sandbox works). Chromium itself is untested. |
| Full 32-bit Linux support needed | **Holds, and it is bigger than thought.** The client is 64-bit now, but multilib is still required and Hydra's "ia32 work from the Wine waves" is only TLS/LDT for WoW64. No ELF32 loader, 2 of about 430 calls. A separate 30–45-day stage. |
| pressure-vessel (bwrap) containers | **Mostly exist** (unprivileged bwrap works). Now needed from S1, because the client itself runs in a container. |
| futex_waitv and ntsync for Proton | **futex_waitv exists.** ntsync is missing but optional (Proton falls back to fsync). esync is obsolete in Proton 11. |
| hidraw, uinput, udev | **Holds**: hidraw and uinput are missing, udev partial. Also missing: gamepad support in usb-driver. |
| Real Vulkan needs a GPU driver; Haswell only partial; AMD needed | **Holds, and stronger:** current DXVK needs Vulkan 1.4, so the NUC cannot run DXVK games at all. It can use WineD3D on GL. lavapipe gives correct but slow Vulkan 1.4 everywhere. |
| Kernel anti-cheat never | **Holds** (Valve's own words). EAC and BattlEye user-mode can work. |
| S1 25–40, S2 15–20, S3 10–15, S4 100–150+ | Corrected in section 3: S0 1–3, S1 20–35, **ia32 30–45 (new)**, controllers and games 15–22, Proton 10–18, real GPU 140–210, tuning 10–20. |

---

## 10. Stage S4 reached (wave 31, group 31-Q, 2027-01-01)

All numbers are from the QEMU/KVM test VM (4 vCPUs, 6 GB, shared with other groups' VMs, so
frame rates vary by up to 2x between runs), Xvfb with llvmpipe (GL) and lavapipe (Vulkan
1.4), Hydra's Wine 11.0 (new WoW64) and our own test programs (`tools/steam/wintests`,
GPL-3.0: a D3D9 and a D3D11 demo that read their first frame back and check it, and a Win32
synchronization test), 32- and 64-bit each.

**Done:**
- **`/dev/ntsync`** (misc 10:125, `src/compat/linux/ntsync.rs` + `ntsync_core.rs`), written
  from the uAPI header and the kernel's userspace-api document: semaphores, mutexes, events,
  wait-any, wait-all (atomic), mutex abandonment, alerts, timeouts. Host tests
  `tests/host-w31-q` (28); VM test `ntsync_test` passes; Linux 6.18's own selftest passes 10
  of 11 (the 11th checks `objs[3] == 0` where the test itself means `<=`, an upstream typo).
  Wine 11 uses it with no setting: `[ntsync] instance 1 opened by pid 79`, the wineserver
  holds 500-600 ntsync descriptors in a prefix start.
- **ntsync against wineserver synchronization** (synctest, round trips or hand-overs per
  second, 64-bit): event ping-pong 15 280 against 538; semaphore ring of 8 threads 31 096
  against 707; mutex, 8 threads 26 824 against 1 417; 5 philosophers (wait-all) 35 429 against
  1 084; 16 threads in pairs 22 601 against 1 673. 32-bit is similar. A real program: 7-Zip
  26.07's 32-bit `7zr b -mmt4` benchmark 1 802 MIPS with ntsync, 1 058 without.
- **Direct3D through Wine** (frames per second, ntsync on / off, WineD3D on llvmpipe):
  D3D9 64-bit 25 / 7, 32-bit 24 / 10; D3D11 (feature level 11_0) 64-bit 38 / 12, 32-bit 24 /
  20. Every readback correct.
- **DXVK 3.2.1 on lavapipe** (app-local DLLs): D3D9 and D3D11, 32- and 64-bit, every
  readback correct; D3D11 84-108 fps against WineD3D's 35-78; D3D9 about the same as
  WineD3D for 64-bit, slower for 32-bit (12-80 fps, very noisy). The first start in a new
  prefix once gave `DxvkSubmissionQueue: Timeout occured, GPU likely hung` and
  `VK_ERROR_DEVICE_LOST` (lavapipe compiling its first pipelines inside DXVK's timeout);
  later starts were fine.
- **RLIMIT_NOFILE**: the hard limit 524288 was already the default (wave 16), but
  descriptors that services install for a client (SCM_RIGHTS, lx-proc snapshots, vfs-server
  handles) were capped by the *service's* soft limit, 1024. The wineserver, which raises
  its own soft limit and receives every client's descriptors over SCM_RIGHTS, got `recvmsg:
  Too many open files` and killed Windows programs at random. Fixed (`alloc_fd_limit`,
  `limits::nofile_of`); `nofile_test` checks it.
- **Steam Linux Runtime 4 starts** (`SteamLinuxRuntime_4/run -- sh -c ...` prints `in: Steam
  Runtime 4 uid 1000 nofile 524288`). pressure-vessel, its container tool, needed three path
  fixes, each found by strace in the VM and checked against Linux with `opath_test`:
  - `open(dir, O_RDWR | O_PATH | O_DIRECTORY)`: Linux ignores the access mode (and O_CREAT,
    O_TRUNC, O_EXCL) with O_PATH; Hydra said `EISDIR` (`capsule-capture-libs: error: opening
    ".../vdpau": Is a directory`);
  - `readlinkat(fd, "")` on an `O_PATH | O_NOFOLLOW` descriptor of a symbolic link; Hydra
    said `ENOENT` (`"/lib64" is not a directory (type 0o120000)`);
  - rename, symlink (and link, mkdir, unlink, mknod) through its own
    `/proc/self/fd/N/...`: the file service saw a `/proc` name and said `EXDEV` / `EINVAL`
    (`Unable to rename "/proc/self/fd/22/from-host/bin/pressure-vessel-unruntime.T4F903" ...:
    Invalid cross-device link`). The kernel now makes such a call relative to descriptor N.
- User namespaces (`unshare -Ur`) and bubblewrap 0.11.1 work as the desktop user.
- Scripts: `tools/steam/install-proton.sh` (Steam Linux Runtime 4 from
  repo.steampowered.com, SHA-256 checked; Proton from a directory; `hydra-proton`) and
  `tools/steam/s4-test.sh` (checks, then every test program with ntsync on and off; last line
  `S4-TEST-DONE pass=P fail=F`). In the VM with Wine: `S4-TEST-DONE pass=15 fail=0`.

**Proton itself.** Valve publishes no Proton binary outside Steam (the GitHub releases of
ValveSoftware/Proton have no files). Agents do not log in to Steam, so 31-Q built
proton-11.0-3 from Valve's public source with Valve's public Proton SDK image
(`registry.gitlab.steamos.cloud/proton/steamrt4/sdk`, pulled anonymously). Proton's Wine
has ntsync (`PROTON_NO_NTSYNC=1` turns it off, then fsync on `futex_waitv`).
Proton needs no Steam client for this: `hydra-proton` sets `STEAM_COMPAT_DATA_PATH`,
`STEAM_COMPAT_CLIENT_INSTALL_PATH` (an empty directory is enough), `PROTON_USE_WOW64=1`
and runs `SteamLinuxRuntime_4/run -- proton waitforexitandrun PROGRAM`. It must *not* set
`SteamGameId`/`SteamAppId`: with them Proton's `steam.exe` sets up the Steam client and
asserts `steamclient_init unable to load native steamclient library` (that library comes
only with the Steam client, i.e. the user's login: S5). Two kernel fixes were needed:
- every Proton child died by SIGSYS at its first system call (`Couldn't start
  services.exe: error 731`): Proton's ntdll installs a seccomp filter that allows calls
  only from above 0x7000_0000_0000, and Hydra loaded Proton's `wine-preloader` (a static
  PIE: ET_DYN, no PT_INTERP) at PIE_BASE 0x5555_5555_4000. Linux puts such a file in the
  mmap area; Hydra now does too (`src/task/exec.rs`);
- every 32-bit (WoW64) program then looped on `c0000005 at ntdll.so+0x49a8c`
  (`mov %edx,%fs` with 0xfffb): Hydra refused a 64-bit program's `int $0x80` with ENOSYS for
  any task with a seccomp filter, so Wine's `set_thread_area(-1)` for the 32-bit `%fs`
  selector failed (Wine made 0xfffb of the unchanged entry -1). The filters now judge it as
  an i386 call, as Linux does (`ldt::int80`, `seccomp::check_ia32`).

Results in the VM (`s4-test.sh --proton --xvfb` and `--proton --wined3d --xvfb`, Proton
inside Steam Linux Runtime 4, frames per second over 10 s):

| program | Proton default (DXVK) | `--wined3d` (WineD3D on llvmpipe) |
|---|---|---|
| synctest 64 / 32, ntsync | PASS / PASS | PASS / PASS |
| synctest 64 / 32, fsync (`--no-ntsync`) | PulseEvent woke 0 (see below) | same |
| d3d9demo 64 / 32 | 105 / 71-83 fps, readback OK (first start in a prefix: 9) | 230 / 231 |
| d3d11demo 64 / 32 | fails: `*** stack smashing detected ***` | 225-226 / 210-236 |

- **D3D11 through Proton's own DXVK on lavapipe** aborts in native code (`*** stack
  smashing detected ***`) once DXVK starts its pipeline compiler. It is **not Hydra's**:
  the same Proton build and the same Mesa 26.2.4 lavapipe fail the same way on WSL2's
  Linux kernel; Hydra's Wine 11 with Proton's DXVK DLLs fails too, and Proton with DXVK
  3.2.1 next to the program works (119 fps, readback OK). With
  `DXVK_CONFIG="dxvk.enableGraphicsPipelineLibrary=False"` the first frame renders and
  reads back correctly. Lavapipe is software only; with a real Vulkan driver (RADV) this
  path is S5's test.
- **fsync** (`PROTON_NO_NTSYNC=1`, `futex_waitv`): everything passes except `PulseEvent`,
  which fsync makes a set and a reset that waiters miss (esync/fsync's documented limit;
  synctest now prints a NOTE for it there). fsync is much *faster* than Hydra's ntsync in
  these microbenchmarks (semaphore ring 680 000/s against 30 000/s, 16 threads 150 000/s
  against 26 000/s): Hydra's ntsync ioctls take the locked system-call path while futexes
  have a fast path. A game that is slow under ntsync may run faster with
  `hydra-proton --no-ntsync`; a fast path for ntsync is S5 work.
- Once (1 run of 6) synctest's 100 ms wait "timed out after 16 ms" by `GetTickCount`, which
  comes from the shared user data page the wineserver updates (it lags when the server is
  not scheduled); synctest now measures with the performance counter.

**The NUC.** DXVK cannot run there (hasvk is Vulkan 1.2/1.3 without what DXVK 3 needs), so
Proton games use `PROTON_USE_WINED3D=1` (`hydra-proton --wined3d`) on crocus GL. This waits
for group 31-G's crocus rendering; the test is `s4-test.sh --proton --wined3d` in the
desktop session (not `--xvfb`, which is software GL). In the VM, Proton's WineD3D passed
every D3D9/D3D11 program, 32- and 64-bit, with ntsync on and off.

**Installing** (pool or NUC, as root): Proton is not in the repository (1.4 GB built);
`tools/steam/proton-build/build-proton.sh WORK` builds it (hours) from the pinned commit of
the tag with the SDK image pinned by digest, and packs `WORK/proton-hydra-s4.tar.gz`; it
runs as root with the host's /dev and /sys bound into the image's root, so it belongs on a
disposable WSL instance. Or a built tarball is copied over. Then
`install-proton.sh --proton DIR/dist --wintests DIR` (DIR/*.exe are the test programs;
without them it installs mingw-w64 and builds them) installs Steam Linux Runtime 4 to
`/opt/steam-s4`, Proton, the test programs and `/usr/local/bin/hydra-proton`; its last
line is `PROTON-INSTALL-OK`. As the desktop user: `bash tools/steam/s4-test.sh --proton
--wined3d` (last line `S4-TEST-DONE pass=P fail=F`).

**Left for S5 and later:**
- A game from the user's Steam library through the Steam client's own Proton (needs the
  user's login, the 32-bit client pieces of S1/S2, and `steam-runtime` launch through
  `_v2-entry-point`); anti-cheat stays out of scope (section 5).
- Real GPU: RADV on an AMD machine (DXVK and VKD3D-Proton at full speed; D3D12 needs it).
- fsync's `futex_waitv` under load was only run through Proton's fallback path
  (`--no-ntsync`), not with a game.
- DXVK's first-start timeout on lavapipe (software only; not a Hydra bug).
- Proton's DXVK D3D11 on lavapipe (`stack smashing detected`, also on Linux): check with
  RADV; report upstream if it stays on lavapipe.
- A fast path for `/dev/ntsync` ioctls (today about 20x slower than fsync's futexes).

## 9. Sources (read 2026-12-09)

- **Steam client and requirements:**
  - https://github.com/ValveSoftware/steam-for-linux/blob/master/README.beta.md
  - https://github.com/ValveSoftware/steam-for-linux
  - https://gamingonlinux.com/2026/11/steam-update-for-november-11-brings-a-64bit-linux-client-steam-achievement-sets-and-more
  - https://www.gamingonlinux.com/2026/10/steam-beta-for-october-15-brings-a-64bit-linux-client-achievement-sets-and-more/
- **CEF sandbox (secondary sources):**
  - https://wiki.archlinux.org/title/Steam_runtime
  - https://github.com/ValveSoftware/steam-for-linux/issues/10554
- **Steam Runtime:**
  - https://github.com/ValveSoftware/steam-runtime
  - https://github.com/ValveSoftware/steam-runtime/blob/master/doc/steamlinuxruntime-known-issues.md
  - https://www.gamingonlinux.com/2025/11/valve-put-up-a-new-steam-linux-runtime-4-0-with-a-move-towards-64-bit/
- **Proton:**
  - https://github.com/ValveSoftware/Proton
  - https://github.com/ValveSoftware/Proton/wiki/File-Descriptors
  - https://gamingonlinux.com/2026/07/proton-11-0-1-officially-released-to-expand-windows-games-on-steamos-linux
  - https://www.gamingonlinux.com/2026/11/proton-11-0-3-is-out-now-bringing-lots-of-fixes-for-windows-games-on-steamos-linux/
  - https://mixed-news.com/en/?p=35773 (PROTON_USE_WOW64)
  - https://www.pcgamer.com/hardware/gaming-on-linux-just-got-a-bump-with-new-wine-11-improvements-thatll-make-for-a-better-proton-on-steamos-too/
- **ntsync and futex_waitv:**
  - https://www.gamingonlinux.com/2025/10/wine-10-16-released-with-fast-synchronization-support-using-ntsync/page=1/
  - https://fedoraproject.org/wiki/Changes/NTSYNC-Contained
  - https://collabora.com/news-and-blog/blog/2023/02/17/the-futex-waitv-syscall-gaming-on-linux
- **Steam Input:**
  - https://raw.githubusercontent.com/ValveSoftware/steam-devices/master/60-steam-input.rules
- **Overlay:**
  - https://partner.steamgames.com/doc/store/application/platforms/linux
  - https://github.com/ValveSoftware/steam-for-linux/issues/11024
- **Anti-cheat:** https://partner.steamgames.com/doc/steamdeck/proton
- **Remote Play:**
  - https://www.gamingonlinux.com/2021/11/valve-upgrades-remote-play-for-linux-in-the-latest-steam-client-beta
  - https://discuss.cachyos.org/t/arc-b580-steam-link-remote-play-streaming-unable-to-use-hardware-encoding/22866
- **Mesa and DXVK:**
  - https://docs.mesa3d.org/relnotes/25.3.0.html
  - https://docs.mesa3d.org/relnotes/26.2.0.html
  - https://gitlab.freedesktop.org/mesa/mesa/-/issues/6008
  - https://github.com/doitsujin/dxvk/wiki/Driver-support
- **SteamOS:** https://store.steampowered.com/steamos/buildyourown
- **Hardware:**
  - https://www.phoronix.com/review/amd-radeon-rx6400
  - https://www.tomshardware.com/news/amd-usd-199-rx-6500-xt-restricted-to-pcie-4-x4
