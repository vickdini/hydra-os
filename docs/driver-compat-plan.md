# Plan: foreign drivers on Hydra (a Linux driver environment)

Wave 15, group 15-P, 2026-12-09. This is a plan, not an implementation. It starts from the lead's
answers to the user, checks them against the code and against public sources, and corrects them
where they were wrong. Sources are listed at the end (section 10). An "agent-day" is one agent
working one day, as in the other plans.

**Summary.**
- **Linux drivers are the only foreign drivers worth supporting.** The way to do it is a ring-3
  "Linux driver environment" (short name: **lxdrv**). It is a separate program that compiles
  Linux driver sources mostly unchanged, against a small emulation of the kernel APIs those
  drivers call.
- **Copy Genode's DDE Linux design, not FreeBSD's LinuxKPI.**
  - DDE Linux compiles real Linux core code (USB, mac80211, DRM core) and generates stubs for
    everything else. It has followed Linux releases up to 6.18 with a small team.
  - LinuxKPI rewrites the GPL core subsystems from scratch, under a BSD licence. FreeBSD can do
    that only because it has its own net80211, USB stack and VM system. Hydra has none of these.
- **The licence question is sharper than the lead said.**
  - Hydra is **GPL-3.0** (`LICENSE`). Most Linux core code is **GPL-2.0-only**, and the two
    licences cannot be combined in one program.
  - So lxdrv must be a separate program that contains no GPL-3.0-only code, and it should be
    shipped as a separate file rather than embedded into the kernel image (section 4).
- **Corrected estimates:**
  - environment base, including the needed supervisor work: **45–65**;
  - first proof class: **8–12**;
  - Wi-Fi through mac80211: **20–30**;
  - DRM core: **30–45**;
  - i915 on top: **20–35**;
  - amdgpu on top: **45–75**.
- **Recommendation: don't start lxdrv for Wi-Fi alone.** 15-W's native rtw88 route (route a,
  27–37 days) is cheaper for one chip. lxdrv pays off only if the user wants **amdgpu**, meaning
  real gaming (see `docs/steam-plan.md`), or many Wi-Fi and USB chips.

---

## 1. Hydra's driver model today (what a foreign driver plugs into)

There is no generic driver framework. Each driver is a no_std Rust program built for one device
class. The kernel's supervisor does all the PCI work and hands each driver exactly one device.

### 1.1 Who does what

| Piece | Where | What it does |
|---|---|---|
| Build | `build_drivers.rs`, `userland/drivers/.cargo/config` | `cargo build` of the driver workspace. The target is `x86_64-unknown-none`, static, with image base 0x400000 and `panic=abort`. |
| Embedding | `src/task/supervisor.rs:39-138` | Every driver ELF is put into the kernel with `include_bytes!`. |
| Runtime | `userland/drivers/hydra-rt` | `_start`, a 1 GiB heap reservation, syscall wrappers (`sys.rs`) and `Server::register`/`serve`. It has **no libc and no C**. |
| Service runtime | `hydra-rt/src/svcrt.rs` | Worker threads for the Linux-facing services (vfs-server, lx-net and so on). It is not used by hardware drivers. |
| Supervisor | `src/task/supervisor.rs` | `ServiceDescriptor` (:166-221) holds name, endpoint, image, `args()`, `grants()` and `max_restarts` 10. The list in `supervisor_init` (:883-1062) is hard-coded. `launch` (:713) starts a driver only if `args()` found its device. The watchdog pings every second and runs `reincarnate` (:790) after a crash or 3 missed pings. |
| Restart ladder and kept state | `src/lx/restart.rs`, `hydra-rt/src/kept.rs` | Only for Linux services (`lx_svc != 0`). Hardware drivers keep no state across a restart. They get the same IOMMU domain and MSI line back. |

### 1.2 Device access primitives

| Need | Primitive | Notes |
|---|---|---|
| PCI config space | **none for drivers** | The kernel does everything in `src/arch/pci.rs`, called from the supervisor's `*_args`: bus mastering, MSI/MSI-X enable and quirks. A Linux driver reads config space constantly (`pci_read_config_*`, capabilities, PCIe link state, AER), so lxdrv needs a **new filtered config call**. |
| MMIO | `SYS_PHYSMAP` 21 (`service.rs:1974`) | Page-aligned, and only inside the supervisor's grants (BARs). |
| Port I/O | `SYS_IOPL` 20 + `hydra-rt/src/port.rs` | This sets IOPL=3 for the whole task: there is no per-port bitmap, so a driver could reach 0xCF8. That is fine for our own Rust drivers, but **not for lxdrv**, which must not get IOPL (section 6). |
| Interrupts | `SYS_IRQ_REGISTER` 23, `SYS_IRQ_WAIT` 29, `SYS_IRQ_ACK` 30 (`service.rs:2040-2346`) | 32 lines: 0-15 legacy PIC and 16-31 MSI. There is **one MSI vector per function**. `msix_line` gives only vector 0, and the driver writes the table entry itself. There is no IOAPIC/GSI routing and no interrupt remapping. amdgpu, NVMe and iwlwifi want several MSI-X vectors. |
| DMA memory | `SYS_DMA_ALLOC` 22 (contiguous, at most 16 MiB, returns vaddr and phys); `MemObj::dma` (`hydra-rt/src/mem.rs:90`, `src/lx/mem.rs:226`); `svc_grant` (lends a client's pinned pages) | No "map my arbitrary heap page for DMA" call exists. Linux's streaming DMA (`dma_map_single/sg`) needs it, or a heap that is DMA memory to begin with. |
| IOMMU | `src/arch/iommu.rs`, `src/arch/dmar.rs` | VT-d, one domain per endpoint (`attach` :703), identity-mapped (I/O address = physical address). Faults are polled every second. Without DMAR, or with `iommu=off`, everything still works but DMA is unrestricted. The graphics unit is left off, so **intel-gpu has no domain**. Testbench: `tools/iommu_dmakill.sh`, `tests/host-t32/tests/iommu_*.rs`. |
| Timers | `sleep_ms`, `uptime_ticks` (100 Hz), `clock`, timeouts on `irq_wait` and `svc_recv_notify` | 10 ms ticks are coarse. Linux drivers use `usleep_range`/`udelay` (microseconds): busy-wait on the TSC for short waits. |
| Threads | `SYS_THREAD_CREATE` 50 | Used by svcrt and display-server. |
| Firmware files | **none** | No `request_firmware`, and drivers have no file access. 15-W's plan reads `/lib/firmware` for rtw88. |

### 1.3 Class interfaces a foreign driver would serve

| Class | Endpoint and protocol | Client | Fit for lxdrv |
|---|---|---|---|
| Network card | `ENDPOINT_NET_DEV` 0x22, `MSG_NET_TRANSMIT/RECEIVE/GET_MAC/GET_STATUS/TRANSMIT_BATCH` (0x4001-0x4006). Frames go through the driver's 256 KiB window; the real contract is `e1000-driver/src/main.rs:21-31` (the comments in `protocol.rs:145-186` are stale). | net-server, **one card only** (`eth0`) | Good. lxdrv's `net_device` turns into this protocol. It needs 15-W's step N1 (a card list in net-server) to sit next to e1000. |
| USB device | **none yet.** usb-driver is one process (xHCI, hubs, HID, mass storage) and ignores other devices. 15-W's step **U1** (`docs/wifi-plan.md` on w15-w, 3-4 days) adds `MSG_USBDEV_*`: list devices, claim an interface, control transfers, bulk OUT, bulk IN queues kept full by usb-driver, hot-plug notes. | — | lxdrv implements Linux's `usb_submit_urb` on top of U1 and does **not** port Linux's xHCI driver. U1 must also offer interrupt endpoints (HID, CDC notify) and, later, isochronous ones (USB audio). |
| Block | `ENDPOINT_BLOCK_DEV` 0x21 (`MSG_BLOCK_*` 0x2001-0x2007), USB disk 0x27 | zfs-server | Possible, but there is little to gain (section 5.3). |
| Sound | `ENDPOINT_SOUND_DEV` 0x26 (`MSG_SND_*`) | sound-server | USB audio would be a later class. |
| GPU | `ENDPOINT_GPU_DEV` 0x33 (`MSG_GPU_*` 0xB001-0xB00B), served by virtio-gpu and intel-gpu | display-server (DRM/KMS uAPI, i915 uAPI for crocus) | **Poor fit for amdgpu.** Mesa's radeonsi and RADV talk to the amdgpu uAPI (GEM, contexts, BO lists, syncobjs, dma-fences). Section 5.4 explains why lxdrv should serve the DRM nodes itself. |

---

## 2. Design of the Linux driver environment (lxdrv)

### 2.1 Process model

**One lxdrv process per device, built per class.**
- The binaries are `lxdrv-net`, `lxdrv-wifi`, `lxdrv-drm`, ...
- Each one is the shared emulation layer plus the Linux sources of one class.

Why:

| Option | For | Against |
|---|---|---|
| One process for all foreign drivers | Least memory | One buggy driver takes down every device, and one IOMMU domain would have to cover all devices. |
| **One process per device, binary per class** (chosen) | Matches the supervisor's model (one endpoint, one domain, one restart counter per device). A Wi-Fi crash leaves the GPU running. The binary carries only the code it needs. | The shared layer is duplicated in memory. It is small (about 1-3 MB). |
| One process per driver module (DDE's "one driver per component") | Finest isolation | Linux drivers depend on cores (mac80211, DRM, TTM) that must share an address space with the driver anyway. |

- **Inside a process: cooperative tasks on one thread**, as in DDE's lx_kit.
  - Linux kthreads, workqueues, timers, IRQ handlers and the request path all become tasks
    of one scheduler that never preempts.
  - So spinlocks and `preempt_disable` become no-ops, and mutexes, completions and wait queues
    are task yields.
  - One host thread blocks in `irq_wait` or `svc_recv_notify`, and wakes the scheduler.
  - This removes a whole class of SMP bugs. The cost is a single core per device, which is fine
    for network and Wi-Fi.
  - For DRM, the scheduler would mostly wait on the GPU anyway. Mesa does the heavy work in the
    application's process.

### 2.2 How the Linux API maps onto Hydra

| Linux API | lxdrv implementation | Hydra primitive (new where marked) |
|---|---|---|
| `kmalloc`, `kzalloc`, `kmem_cache`, `vmalloc`, `alloc_pages`, `struct page` | A heap in **pinned DMA memory objects**. A `struct page` array covers the heap's physical ranges, which gives cheap `page_to_phys` and `virt_to_page`. | `MemObj::dma`. **New:** a larger DMA heap than 16 MiB per allocation, or many chunks; and a per-domain map call so the whole heap is visible in the device's IOMMU domain. |
| `dma_alloc_coherent`, `dma_map_single/sg/page`, `dma_pool`, `dma_buf` | Coherent memory comes from the heap. Streaming maps are free, because the heap is already mapped (identity IOVA). `dma_buf` becomes a shareable memory object. | **New:** `iommu_map_obj(domain, memobj)`. Without an IOMMU it is a no-op. |
| `ioremap`, `readl`, `writel`, `memcpy_toio` | `physmap` within the grants. Write-combining for GPU BARs. | `SYS_PHYSMAP`. **New:** a WC flag. |
| `pci_dev`, `pci_read/write_config_*`, `pci_enable_device`, `pci_set_master`, `pci_alloc_irq_vectors`, `pcie_capability_*` | A fake `pci_bus` with one device, built from the supervisor's description. Config accesses go to the kernel. | **New:** `SYS_PCI_CFG` for the granted function only. Writes are filtered: BARs, the MSI/MSI-X capability and bus-number registers are refused or emulated. **New:** several MSI-X vectors per function. |
| `request_irq`, `request_threaded_irq`, NAPI, tasklets, softirqs | An IRQ wakes the scheduler, which runs the handler task, then the thread task, then NAPI poll. | `irq_register`/`irq_wait`/`irq_ack`, plus multi-vector MSI-X. |
| `jiffies`, `timer_list`, `hrtimer`, `delayed_work`, `msleep`, `usleep_range`, `udelay`, `ktime_get` | Scheduler timers. `udelay` is a TSC busy-wait. | `clock`, the timeout on `svc_recv_notify`. Ten-millisecond ticks are fine for timers. |
| `workqueue`, `kthread`, `completion`, `wait_event`, `mutex`, `spinlock`, `rwsem`, `rcu` | Cooperative tasks. RCU becomes a grace period at each scheduler pass, as in DDE. | — |
| `request_firmware`, `firmware_request_nowait` | Asks the firmware broker (section 2.5). | **New** message to linux-server or vfs-server, or a supervisor-loaded blob. |
| `net_device`, `sk_buff`, ethtool | `ndo_start_xmit` and `netif_receive_skb` are bridged to `MSG_NET_*`. | net-server card list (15-W N1). |
| `cfg80211`, `mac80211`, nl80211 | The real Linux mac80211 and cfg80211, compiled in. nl80211 messages are relayed from lx-net. | 15-W's genl/nl80211 relay in lx-net, shared with route a. |
| `usb_driver`, `urb`, `usb_control_msg`, `usb_bulk_msg` | A Linux USB "host controller" whose transfers are `MSG_USBDEV_*` calls. | 15-W **U1**, plus interrupt and isochronous endpoints. |
| `drm_device`, GEM, TTM, `dma_fence`, `drm_syncobj`, `drm_sched`, KMS | The real Linux DRM core, compiled in. lxdrv serves `/dev/dri/cardN` and `renderDN` itself (section 5.4). | Chardev routing to a ring-3 server (as display-server does today). Memory objects for BO mmap. Fence fds as Hydra file handles. |
| sysfs, uevent, `dev_printk`, `module_param` | Attributes the driver registers are forwarded to linux-server's `/sys`, and uevents to `lx::hotplug`. Kernel log lines go to the boot log. | Existing `/sys` and uevent paths, plus new attribute messages. |
| `copy_to_user`/`copy_from_user` (ioctls) | Copies from the request window or memory object. | The existing service-call copy paths (`src/lx/copy.rs`). |

### 2.3 Which Linux to pin, and how upgrades work

- **Pin one LTS release: 6.18** (released 2025-11-30, EOL December 2028 per kernel.org).
  - 6.12 is also kept until December 2028, but FreeBSD's drm-kmod is already moving past it
    (6.13 and 6.14 under review), and Genode moved to 6.18.19 in release 26.05.
  - 6.18 has `ntsync` too, which matters only to the Steam plan.
- **Move once per LTS**, roughly every 1-2 years, not per release.
  - Expect about 10-20 % of the effort of first bring-up per move. That figure is Genode's
    experience: their release notes show yearly moves (5.x to 6.1 to 6.6 to 6.18) as
    single-release items.
  - Pull stable point releases (6.18.y) only for security fixes in the driver classes we use.
- **The stubs are generated**, as in DDE's `create_dummies`:
  - after each compile, a tool lists the symbols that are still unresolved;
  - it generates a stub that logs "lx_emul: unimplemented X" and stops the task;
  - real implementations are written only for stubs that are actually reached.
  - Genode reports that about 3 % of stubs need hand work.
  - This keeps an LTS move mostly mechanical.

### 2.4 Build

- **Sources.** A pinned, unmodified Linux tarball (or git tag) is fetched at build time into
  `target/lxdrv/linux-6.18.y`. It is never committed to Hydra's tree; this also helps the licence
  (section 4).
- **Configuration.** A fixed `.config` for each class. `make olddefconfig` and
  `make prepare` run once to produce `autoconf.h` and the generated headers. That is Linux's own
  build, run on the build host (WSL).
- **Kbuild subset.** We do **not** run Kbuild for the driver objects.
  - A script reads the class's `Makefile`s (or `make -n` output) and writes a file list plus
    flags.
  - The objects are then compiled with `gcc` or `clang -ffreestanding -mcmodel=kernel`-style
    flags.
  - The flags are `-mno-red-zone -fno-pic -mno-sse`, matching the Linux flags so inline asm and
    structure layouts stay the same.
- **Linking.**
  - The C objects are linked into a static archive.
  - The Rust part (hydra-rt syscalls, the cooperative scheduler, the IPC glue) is a no_std crate
    that calls `lx_emul_start()`.
  - Initcalls run in Linux's order, taken from `System.map` (DDE's `extract_initcall_order`).
  - **New:** hydra-rt must allow C: its `_start` already calls Rust `hydra_main`, so only a
    linker script that keeps `.initcall*`, `__ksymtab` and `__param` sections and a small C
    entry are needed.
- **Toolchain.** WSL's gcc is enough. Clang would make cross-builds easier. The image build
  (`make build`) gains a step `make lxdrv`, which is skipped when no class is enabled.
- **Where it lives.**
  - The glue goes in `userland/lxdrv/` with its own `LICENSE` (GPL-2.0, section 4).
  - The binaries go to `/lib/hydra/lxdrv/*.elf` on the pool and **are not** `include_bytes!`-ed
    into the kernel.

### 2.5 Firmware loading

- **Broker.** lxdrv asks linux-server, through a new message, for `/lib/firmware/<name>`.
  The answer is a read-only memory object.
  - Ubuntu's `linux-firmware` package already installs these files in the chroot pool.
  - Drivers that need firmware all start after the pool is mounted: Wi-Fi and GPU do, and
    boot-critical storage needs none.
- **Verification.**
  - The firmware's SHA-256 must be in a list built into lxdrv, taken from the pinned
    linux-firmware tag. The same rule appears in 15-W's plan.
  - An unknown hash is refused and logged, unless the admin turns on a boot word
    (`lxdrv.fw=any`).
  - Most devices also check the firmware signature themselves (Intel GuC/HuC, AMD PSP). rtw88
    does not.
- **Licence.** Blobs come under their own licences, listed in linux-firmware's `WHENCE` file.
  They are "redistributable, royalty-free", sometimes only for use with that hardware. Ship them
  as separate files, never inside a Hydra binary.

### 2.6 Compared with LinuxKPI and DDE Linux

| | FreeBSD LinuxKPI | Genode DDE Linux | Hydra lxdrv (proposed) |
|---|---|---|---|
| Where it runs | In the kernel, as kernel modules | Ring-3 component per driver | Ring-3 process per device |
| Linux core subsystems (USB, mac80211, DRM core) | **Rewritten** in BSD code (about 466 files, about 2 MB, in `sys/compat/linuxkpi`). Wi-Fi maps onto FreeBSD's own net80211. | **Real Linux sources** compiled unchanged; emulation only below them | Real Linux sources (copy DDE) |
| Driver sources | Only permissive or dual-licensed drivers: DRM drivers are MIT; iwlwifi, rtw88 and rtw89 are GPL-2.0 OR BSD-3 | Any | Any we choose; prefer dual-licensed ones |
| Versions | drm-kmod follows 6.12 LTS for FreeBSD 15.1; wireless at 6.19 in main | 6.6.47 (24.08), 6.18.19 (26.05) | 6.18 LTS |
| Missing symbols | Written by hand | Generated stubs (`create_dummies`) | Generated stubs |
| Concurrency | Real kernel threads and locks | Cooperative tasks (lx_kit) | Cooperative tasks |
| Known problems | "Several instabilities" left in i915 and amdgpu (FreeBSD status report Q2 2026); some Realtek Wi-Fi crashes | Intel display only (no 3D); it calls GPU 3D out of scope | Expect both |

**What to copy:**
- from DDE: the stub generator, the initcall ordering, the cooperative lx_kit model, the split
  between a C emulation layer and a host-language runtime, and the per-class driver programs;
- from LinuxKPI: their notes on which DRM and Wi-Fi paths need real behaviour (dma-fence
  timing, `io_mapping` for write-combined BARs, `vm_fault` for BO mmap), and their test lists.

**What not to copy:** LinuxKPI's in-kernel placement (no isolation) and its rewritten cores (too
much work without a net80211 of our own).

Also seen: NetBSD's rump kernels run unmodified *NetBSD* drivers in user space through a small
hypercall interface. That shows the same idea works, but it gives no Linux drivers. NetBSD's
Linux DRM import is stuck at Linux 5.6 (2021), a warning about how hard upgrades become when
the cores are rewritten.

---

## 3. What the environment does not do

- It does not support Rust-for-Linux drivers (nova, asahi). They would need the kernel `kernel`
  crate as well. Revisit later.
- No out-of-tree or binary modules: no NVIDIA proprietary driver and no ZFS-style modules.
  Hydra already has its own ZFS.
- No Linux block layer or SCSI midlayer in the first stages.
- No running of the drivers in a hidden full Linux VM. That was considered: it gives every
  driver at once, but the cost is a VMM, device pass-through, double scheduling and RAM. Hydra
  has no VMM.

---

## 4. Licence analysis

**This is not legal advice. These are points for the user to confirm, ideally with someone who
knows licences.**

1. **Hydra's licence** is the GNU GPL **version 3** (`LICENSE`; `README.md:216`).
2. **Linux's licence** is GPL-2.0 **only**, plus the syscall note, for the kernel as a whole and
   for most core files.
   - The DRM core and the DRM drivers (i915, amdgpu, display core) are mostly **MIT**.
   - iwlwifi, rtw88 and rtw89 are **GPL-2.0 OR BSD-3-Clause**, and mt76 is BSD-3-Clause-Clear.
   - mac80211, cfg80211, the USB core, xhci and e1000e are **GPL-2.0-only**.
   - All of this was checked against SPDX headers on Linux master.
3. **GPL-2.0-only and GPL-3.0 are incompatible.** Code under the two cannot be combined into
   one program that is distributed. This is the FSF's own position. So:
   - **lxdrv itself must be GPL-2.0** (or a licence compatible with it), because it links
     mac80211 and the USB core.
   - lxdrv **must not contain GPL-3.0-only Hydra code.** That includes hydra-rt as it stands,
     which is under the repository's GPL-3.0.
   - Fix: the user, as the copyright holder of Hydra's code, puts the parts lxdrv links
     (hydra-rt's syscall wrappers and the IPC message definitions) under a permissive licence,
     for example "GPL-3.0-or-later OR MIT". MIT code may then be linked into a GPL-2.0 program.
   - *To confirm:* that all of hydra-rt was written for this project, with no third-party
     GPL-3.0 code in it.
4. **Crossing the process boundary.**
   - The FSF's FAQ says pipes, sockets and command-line arguments are "communication mechanisms
     normally used between two separate programs". Programs that share an address space, or
     exchange complex data structures through shared memory, are probably one program.
   - lxdrv talks to net-server, usb-driver and display-server through IPC messages and windows
     of *frames, transfers and buffers*. That is the "separate programs" side, and the same as
     a Linux driver in a VM talking over virtio.
   - *To confirm:* that the DRM case, where lxdrv shares buffer memory with Mesa in the
     application, is also fine. It is the same situation as on Linux, where Mesa (MIT) talks to
     the GPL kernel through the syscall interface. The syscall note exists for exactly this.
5. **Distribution: keep it a separate file.**
   - Today every driver is `include_bytes!`-ed into the GPL-3.0 kernel image. Putting a
     GPL-2.0 binary inside that image makes a "combined work" argument easier.
   - Ship lxdrv binaries as separate files on the pool or ESP (`/lib/hydra/lxdrv/`), loaded
     by the supervisor. Offer their source, the pinned Linux tag plus our glue, next to them.
     That is a plain "aggregate" (GPL-3.0 section 5 and the FAQ).
6. **What Hydra must keep separate:**
   - `userland/lxdrv/` with its own `LICENSE` (GPL-2.0) and SPDX headers;
   - no Linux source in Hydra's git, fetched at build time instead;
   - the permissive runtime subset;
   - firmware as separate files under their `WHENCE` licences;
   - the written source offer for the binaries we ship (GPL-2.0 section 3).
7. **Alternative that avoids GPL-2.0 entirely.**
   - Use only MIT or dual-licensed drivers (i915, amdgpu, rtw88, iwlwifi) and rewrite the GPL
     cores, as FreeBSD does. Then lxdrv could be GPL-3.0 like the rest.
   - That costs a mac80211 replacement (15-W's route a already plans a small station layer)
     and a USB-core shim.
   - This is right **for Wi-Fi only** (it is in effect route a). It is wrong for DRM, where the
     DRM core is MIT anyway.
   - *Conclusion:* for DRM/amdgpu the licence is nearly easy. The DRM core and the drivers are
     mostly MIT. But `drivers/dma-buf` (dma-buf, dma-fence, sync_file), and some helpers, are
     GPL-2.0-only (to confirm file by file when pinning).
   - So lxdrv-drm is also GPL-2.0, unless those pieces (a few thousand lines) are rewritten
     under MIT, as LinuxKPI does.
   - Either way, the GPL-2.0 program stays separate from the GPL-3.0 system, as in points 3–6.

---

## 5. Classes, in order

The base (section 2) comes first. The estimates below are on top of it.

### 5.0 Base: 45–65 agent-days

The lead said 40–60. It goes up because the supervisor and kernel work was not counted:
- generic PCI device hand-off;
- `SYS_PCI_CFG`;
- several MSI-X vectors;
- the IOMMU map of a memory object;
- WC mappings;
- loading drivers from files instead of `include_bytes!`;
- the C-capable hydra-rt entry.

| Part | Days |
|---|---|
| Supervisor and kernel: generic PCI claim by ID table, `SYS_PCI_CFG` filter, multi-vector MSI-X, `iommu_map_obj`, WC physmap, ELF from file, host unit tests | 10–14 |
| Build: fetch, configure, file list from Kbuild, C flags, link with Rust, initcall order, stub generator | 8–12 |
| lx_emul core: memory and `struct page`, cooperative scheduler, timers, workqueues, locks, RCU, IRQ, printk, `device`/`driver`/`bus` model, sysfs bridge | 15–22 |
| PCI and DMA layer, firmware broker | 5–8 |
| Tests: host tests of the emulation (scheduler, timers, DMA bookkeeping) and an IOMMU dmakill run | 4–6 |
| Docs | 2–3 |

### 5.1 First proof class: a PCI network card, then a USB one (8–12)

The lead suggested a USB network adapter or USB audio first. **I suggest a PCI NIC first**:
**Linux e1000e**.
- QEMU has `-device e1000e` (82574).
- The NUC has an **I218-V**, which e1000e drives.
- So the same Linux driver can be tested on QEMU and on the NUC, and compared one-to-one with
  Hydra's own e1000 driver. That gives a fair measure of lxdrv's overhead.
- It exercises everything the base offers (config space, MSI-X, DMA rings, NAPI, `net_device`)
  without depending on 15-W's U1.
- Then, once U1 exists: **usbnet + cdc_ether** (QEMU `usb-net`; real CDC/ECM adapters) or
  **r8152** (the common Realtek USB 2.5 G adapters).
  - This proves the USB glue for 3–5 more days.
- USB audio waits for isochronous transfers in U1.

| Test | Where |
|---|---|
| Host tests: skb ring to `MSG_NET_*` frame packing, NAPI budget, timer wheel | host crate `tests/host-lxdrv` |
| QEMU `-device e1000e`: DHCP, `curl`, `iperf3` against the host, `service kill lxdrv-net` mid-transfer, IOMMU suite with `--iommu` and dmakill | VM |
| NUC: boot with `lxdrv.net=1` (native e1000 off), `iperf3` vs the native driver, VT-d faults = 0 | user run, checklist like `docs/nuc-checklist.md` |
| Budget | throughput within 10 % of native e1000; CPU per Mbit/s |

### 5.2 Wi-Fi: mac80211 + rtw88, compared with 15-W's route a (20–30 after 5.1)

**The user's adapter** (confirmed 2026-12-09; 15-W `docs/wifi-plan.md`, commit 75e424cb):
- It is USB `0bda:c820` rev 0200 (TP-Link Archer T2UB Nano, Realtek RTL8821CU).
- Wi-Fi is on interface 2 (`MI_02`) of a composite device; Bluetooth is on the interfaces
  before it.
- The ID is in Linux's `rtw8821cu` table (`drivers/net/wireless/realtek/rtw88/rtw8821cu.c`).

So both routes target the same chip family:
- **Route a** translates rtw88's 8821C code into Rust.
- **The lxdrv route** compiles `rtw88_core`, `rtw88_usb`, `rtw88_8821c` and `rtw88_8821cu`
  unchanged, plus mac80211 and cfg80211.
- Both need 15-W's U1 to claim **only interface 2**, leaving Bluetooth's interfaces unclaimed.
- If the user later wants this stick's Bluetooth, lxdrv could also host Linux `btusb` +
  `btrtl` on interfaces 0-1. That means a Bluetooth stack (BlueZ talks to the kernel over
  `AF_BLUETOOTH` HCI sockets) — a separate class, not estimated here.

| | 15-W route a (native Rust) | lxdrv route |
|---|---|---|
| Cost | 27–37 plus U1 and N1 | Base 45–65 + proof 8–12 + Wi-Fi 20–30, plus U1 and N1 |
| Chips | rtw8821c only; each further chip is a new translation | Any USB Wi-Fi in the pinned Linux: rtw88 family, mt76 USB, ath9k_htc; plus PCIe iwlwifi on NUCs and laptops |
| Licence | rtw88 dual-licensed, so it fits GPL-3.0 | GPL-2.0 lxdrv (mac80211) |
| Upkeep | Our own code | LTS moves |
| WPA3/SAE, roaming, regulatory | Small station layer; WPA through wpa_supplicant | Real mac80211/cfg80211, so everything wpa_supplicant expects |

- **Recommendation: keep route a for the user's one adapter.** Build lxdrv-wifi only if
  lxdrv already exists for the GPU (section 7).
- The nl80211 relay in lx-net and the net-server card list are needed by both routes. They are
  not wasted either way.
- **Tests:** host tests of the nl80211 relay; QEMU has no Wi-Fi device. `mac80211_hwsim`
  (a fake radio pair, compiled into lxdrv) gives a full WPA2 connect test in a VM. On the NUC,
  the user's RTL8821CU stick (15-W's checklist).

### 5.3 Storage extras (low priority, 6–12 each)

- Hydra already has AHCI, legacy ATA, NVMe (15-E, native) and USB mass storage (BOT).
- What lxdrv could add: UAS (fast USB disks), SD card readers (`rtsx_pci`, `sdhci`) and
  hardware RAID or HBA controllers (`megaraid_sas`, `mpt3sas`).
- That needs the Linux block layer and the SCSI midlayer bridged to `MSG_BLOCK_*`, which costs
  6–8 once, then 3–5 per driver.
- **Recommendation: skip unless the user owns such hardware.** A storage driver that starts
  after the pool is mounted cannot hold the pool anyway.
- **Tests:** QEMU `usb-uas`, `sdhci-pci` + `sd-card`, `megasas`.

### 5.4 DRM/KMS: the DRM core, then i915 and amdgpu

- **Architecture.**
  - lxdrv-drm serves the device nodes itself: `/dev/dri/cardN` and `renderDN`, routed by
    chardev major/minor to its endpoint, like display-server today.
  - Mesa then talks to the **real** Linux uAPI of that driver, and display-server need not
    learn amdgpu's uAPI.
  - display-server keeps the Hydra console and framebuffer roles. KWin uses the lxdrv card
    node directly, with KMS atomic.
- **Needed besides the core:**
  - BO mmap as memory objects mapped into the client;
  - fences and syncobjs as file descriptors, so `sync_file` and `drm_syncobj` work. Mesa ≥ 25.3
    needs explicit sync and a reported kernel of at least 6.0; Hydra reports 6.8.0;
  - dma-buf export and import between lxdrv and other processes (KWin, Xwayland, video);
  - the VRAM BAR mapped write-combined;
  - several MSI-X vectors.

| Part | Days | Notes |
|---|---|---|
| DRM core, GEM, TTM, dma-buf, dma-fence, syncobj, drm_sched, KMS atomic helpers; node serving; mmap | 30–45 | Shared by both drivers |
| **i915 on Haswell (NUC)** | 20–35 | Display and render. This competes with Hydra's native intel-gpu work (14-I, 14-G). Its value is a full i915 uAPI, which Mesa's **hasvk** (Vulkan) and crocus need. Today's native path covers what crocus needs. |
| **amdgpu** | 45–75 | About 1.3–1.5 M lines of non-generated code, plus 535 MB of generated register headers (Linux master). Firmware through the PSP; SMU power; display core (DC); KFD not needed. Needs an AMD machine. |

- The lead's "DRM 60–100+" matches **core + amdgpu = 75–120**. With i915 as well it is
  **95–155**.
- **Graphics IOMMU caveat.** Hydra leaves the Intel graphics DMA remapping unit off. An AMD
  card behind the main IOMMU gets a domain like any device. GPUs need large mappings (GTT,
  many GB), so `iommu_map_obj` must be fast and must handle big ranges.
- **Tests:**
  - host tests of fence and syncobj bookkeeping;
  - QEMU: no amdgpu device exists. QEMU's `virtio-gpu` gives the DRM core a first driver:
    Linux's own `virtio_gpu` driver, MIT/GPL. It makes a good first DRM-core test and can be
    compared with Hydra's native virtio-gpu (14-V).
  - NUC: i915 display and `vkcube` on hasvk;
  - an AMD machine: `vulkaninfo`, `vkcube`, then the Steam stages (steam plan S5).

---

## 6. Security

| Threat | Today | With lxdrv |
|---|---|---|
| Buggy driver crashes | The supervisor restarts it (10 times, then Faulted) | Same, per device. A crash of lxdrv-wifi leaves the rest alone. Linux drivers are not written to be restarted; the device needs a reset (FLR or a bus reset through the kernel) before each restart. **New:** a reset in `reincarnate`. |
| Rogue DMA | VT-d domain per endpoint, faults polled | Same, one domain per lxdrv process. The DMA heap is the only mapped memory. Fault → kill and restart. |
| **No IOMMU** (DMAR missing or off) | Everything works, DMA unrestricted (`iommu.rs:25-35`) | **Policy proposal:** lxdrv refuses to start without an active IOMMU domain for its device unless the admin opts in (`lxdrv.noiommu=1`), and the boot log says so. The NUC has VT-d. An AMD test machine needs AMD-Vi, and **Hydra has no AMD-Vi (AMD IOMMU) driver.** That is about 8–12 more days, and a precondition for running amdgpu safely. |
| Port I/O | `SYS_IOPL` gives the whole port range | Never give lxdrv IOPL. Legacy port access goes through a filtered call for the device's I/O BARs only. **New:** an I/O bitmap in the TSS, or emulation. |
| PCI config abuse | Not possible (no syscall) | `SYS_PCI_CFG` covers only the granted function. BAR, MSI and bus-number writes are refused or emulated. |
| Interrupt storms or spoofing | MSI to the BSP, no remapping | Rate-limit per line. Interrupt remapping (VT-d IR) would stop a device from forging MSIs. Hydra has none. Note it as a risk. |
| Malicious firmware | — | SHA-256 allow list (section 2.5). The device's own signature checks still apply (PSP, GuC). |
| Talking to the rest of the system | — | Only its class endpoint (`allow_client`), no file access except the firmware broker, no Linux syscalls. |

---

## 7. Windows and macOS drivers

- **Windows: NDIS only, and probably never.**
  - An "NDISulator" would load Windows `.sys` miniport drivers for network cards and Wi-Fi.
  - FreeBSD **removed** its ndis(4) in January 2021 (absent from 14.0). The reasons: it was
    i386 and amd64 only, had no 802.11n/ac drivers, rotted without a maintainer, and native
    drivers now exist.
  - ndiswrapper's last release was 1.63 in 2020.
  - Modern Windows Wi-Fi drivers are WDI/NetAdapterCx-based, not plain NDIS miniports, and
    depend on many more Windows kernel APIs.
  - It would be worth it only for a device with **no Linux driver at all** that the user must
    use. I know of no such device worth 30+ days.
- **macOS drivers: no.**
  - Kexts and DriverKit extensions target Apple's IOKit (C++).
  - Apple hardware on x86 is covered by Linux drivers.
  - Apple Silicon is not a Hydra target.
  - DriverKit drivers are signed for Apple's platforms only.
  - There is nothing to gain.

---

## 8. Recommended order (drivers)

1. **Now: no lxdrv.** Finish 15-W route a (Wi-Fi for the user's stick) with U1 and N1. Both are
   needed by lxdrv later anyway.
2. If the user wants **real gaming** (steam plan S5): an AMD test machine, then **AMD-Vi**
   (8–12), the **lxdrv base** (45–65), the **e1000e proof** (8–12), the **DRM core with
   Linux virtio_gpu as its first driver** (30–45), then **amdgpu** (45–75).
   - **Total about 140–210 agent-days.**
3. Wi-Fi through lxdrv (20–30) only after that, and only if more chips are needed.
4. i915 through lxdrv only if the native Intel work stalls.

---

## 9. Lead's assumptions: checked

| Assumption | Verdict |
|---|---|
| Linux drivers are the only foreign drivers worth it; NDIS only narrowly; macOS no | **Holds.** NDIS is weaker still: FreeBSD dropped it in 2021. |
| Source-level ring-3 environment; precedents LinuxKPI and DDE | **Holds,** but they are different models. Copy DDE (real cores, generated stubs, cooperative tasks). LinuxKPI rewrites the GPL cores. |
| Runs under the IOMMU domains and supervisor | **Partly.** Missing pieces: PCI config access for drivers, multi-vector MSI-X, IOMMU mapping of big memory objects, port I/O limits, device reset on restart, and **no AMD-Vi driver** for an AMD machine. |
| Base 40–60, mac80211 20–30, DRM 60–100+ | Base **45–65** (supervisor and kernel work added). mac80211 **20–30** holds. DRM: **core 30–45 + amdgpu 45–75**; **+ i915 20–35**. |
| Licence: GPL drivers in a separate process | **Not enough by itself.** Hydra is GPL-3.0 and mac80211/USB core are GPL-2.0-only, so lxdrv must be a GPL-2.0 program **without GPL-3.0-only code**: hydra-rt must be relicensed (permissive), and lxdrv shipped as a separate file. The DRM path is mostly MIT, except `drivers/dma-buf` (GPL-2.0-only). |
| Tracking LTS, performance, no IOMMU | **Holds.** Pin 6.18. No-IOMMU: refuse by default. |

---

## 10. Sources (read 2026-12-09)

- Hydra: `LICENSE`, `src/task/supervisor.rs`, `src/arch/iommu.rs`, `src/arch/pci.rs`,
  `src/task/service.rs`, `userland/drivers/hydra-rt`, `e1000-driver/src/main.rs`,
  `usb-driver/src/main.rs`, `src/ipc/protocol.rs`; 15-W `docs/wifi-plan.md` (branch w15-w).
- FreeBSD LinuxKPI and drm-kmod:
  - https://github.com/freebsd/drm-kmod
  - https://www.freebsd.org/status/report-2026-04-2026-06/drm-drivers/
  - https://www.freebsd.org/status/report-2026-01-2026-03/lkpi-wireless/
  - https://www.freshports.org/graphics/drm-612-kmod/
  - `sys/compat/linuxkpi` in https://github.com/freebsd/freebsd-src
- Genode DDE Linux:
  - https://genodians.org/skalk/2021-04-08-dde-linux-experiments-1
  - https://genode.org/documentation/release-notes/21.08
  - https://genode.org/documentation/release-notes/24.08
  - https://www.genode.org/documentation/release-notes/26.05
  - https://genode.org/about/licenses
- NetBSD:
  - https://man.netbsd.org/rumpkernel.7
  - https://nxr.netbsd.org/history/src/sys/external/bsd/drm2/i915/i915
- NDIS:
  - https://lists.freebsd.org/pipermail/dev-commits-src-all/2021-January/001757.html
  - https://lists.freebsd.org/pipermail/freebsd-arch/2020-December/020197.html
  - https://en.wikipedia.org/wiki/NDISwrapper
- Licences:
  - https://www.gnu.org/licenses/gpl-faq.html#MereAggregation
  - https://www.gnu.org/licenses/license-list.html (GPLv2-only vs GPLv3)
  - https://docs.kernel.org/process/license-rules.html
  - SPDX headers of the named files on torvalds/linux master
  - linux-firmware `WHENCE`: https://kernel.org/pub/scm/linux/kernel/git/tiwai/linux-firmware.git/tree/WHENCE
- LTS dates:
  - https://www.kernel.org/category/releases.html
  - https://phoronix.com/news/linux-6.18-lts-6.12-6.6-extend
- Mesa kernel floor: https://docs.mesa3d.org/relnotes/25.3.0.html
