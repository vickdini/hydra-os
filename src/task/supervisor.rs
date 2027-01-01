//! # Task Subsystem: Driver Supervisor (MINIX 3-Style Reincarnation Server)
//!
//! Starts the Ring 3 driver and server programs, watches them, and restarts them when they
//! crash or stop answering.
//!
//! ## Architectural Role & Design Rationale
//!
//! Drivers and system servers are separate programs: static native ELFs built from
//! `userland/drivers` and embedded in the kernel image as boot modules (the disk driver
//! cannot be loaded from the disk it drives). Each runs in Ring 3 in an address space of
//! its own and serves one endpoint ([`crate::ipc::service`]). The supervisor:
//!
//! 1. starts them when the kernel takes over the hardware (`start_all`), with the
//!    device memory each may map ([`crate::ipc::service::set_grants`]) and arguments
//!    describing its devices;
//! 2. checks every second that each is alive and answers a heartbeat
//!    ([`crate::ipc::protocol::MSG_SUPERVISOR_PING`]);
//! 3. restarts one that died or stopped answering, up to a limit, after which the service
//!    is marked faulted.
//!
//! A kernel caller whose driver died revives it on the spot (`revive`): the caller may
//! hold locks of its subsystem, so it cannot wait for the supervisor task to run.
//!
//! ## Concurrency & Safety
//!
//! The service table is a [`spin::Mutex`] held only for bookkeeping, never across a call to
//! a service or a wait.

use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;

use crate::ipc::protocol::{ENDPOINT_BLOCK_DEV, ENDPOINT_NET_DEV, ENDPOINT_NET_SERVER, ENDPOINT_ZFS_SERVER, MSG_SUPERVISOR_PING, MSG_SUPERVISOR_PONG};
use crate::ipc::service;
use crate::ipc::Message;
use crate::task::{is_task_alive, kill, TaskId};

/// The ATA disk driver program.
static ATA_DRIVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/ata-driver"));
/// The AHCI (SATA) disk driver program.
static AHCI_DRIVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/ahci-driver"));
/// The USB (xHCI and HID input) driver program.
static USB_DRIVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/usb-driver"));
/// The ZFS file server program.
static ZFS_SERVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/zfs-server"));
/// The e1000 network driver program.
static E1000_DRIVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/e1000-driver"));
/// The network server program (the protocols: Ethernet to TCP, DHCP, DNS).
static NET_SERVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/net-server"));
/// The Linux server program (wave 3: the Linux system calls moved out of the kernel).
static LINUX_SERVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/linux-server"));
// wave6 G24 begin
/// lx-sec (wave 6: keys and bpf, a Linux service of their own, `userland/drivers/lx-sec`).
static LX_SEC_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/lx-sec"));
// wave6 G24 end
// wave8 GX2 begin
/// lx-net (wave 8: Internet and netlink sockets, a Linux service of their own,
/// `userland/drivers/lx-net`).
static LX_NET_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/lx-net"));
/// lx-ipc (wave 8: Unix sockets, pipes, FIFOs, eventfd, timerfd, signalfd, pidfd, message
/// queues, System V; `userland/drivers/lx-ipc`).
static LX_IPC_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/lx-ipc"));
// wave8 GX2 end
// wave10 G7b-1 begin
/// lx-proc (wave 10: the process service, `userland/drivers/lx-proc`).
static LX_PROC_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/lx-proc"));
// wave10 G7b-1 end
// wave7 G7-1 begin
/// vfs-server (wave 7: the file service, `userland/drivers/vfs-server`).
static VFS_SERVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/vfs-server"));
// wave7 G7-1 end
// wave8 GD begin
/// display-server (wave 8: the display service, `userland/drivers/display-server`).
static DISPLAY_SERVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/display-server"));
// wave8 GD end
/// The sound driver program (Intel High Definition Audio).
// wave8 GI begin
/// input-server (wave 8: `/dev/input/event*`, `userland/drivers/input-server`).
static INPUT_SERVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/input-server"));
// wave8 GI end
// wave6 G19 begin
/// The test service (wave 6: a second Linux service, `userland/drivers/svc-test`).
static SVC_TEST_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/svc-test"));
// wave15 GO: mach-server (macOS Mach IPC, `userland/drivers/mach-server`)
static MACH_SERVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/mach-server"));
// wave6 G19 end
// wave8 GT begin
/// tty-server (wave 8: the terminals, `userland/drivers/tty-server`).
static TTY_SERVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/tty-server"));
// wave8 GT end
static HDA_DRIVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/hda-driver"));
// wave8 GS begin
/// The sound service (wave 8: the ALSA devices, `userland/drivers/sound-server`).
static SOUND_SERVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/sound-server"));
// wave8 GS end
/// w30-u: the video service (USB webcams as `/dev/video0`, `userland/drivers/video-server`).
static VIDEO_SERVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/video-server"));
// wave14 GV begin
/// The virtio-gpu driver (wave 14: `userland/drivers/virtio-gpu`).
static GPU_DRIVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/virtio-gpu"));

/// virtio-gpu driver: the adapter's register regions (the kernel reads its virtio
/// capabilities), its MSI-X line where it has one, bus mastering and its IOMMU domain.
/// Not started without a virtio-gpu adapter (`--gpu std`, the NUC).
fn gpu_args() -> Option<Vec<String>> {
    let (dev, caps, bars) = crate::arch::virtio_gpu::adapter()?;
    let mut args = crate::arch::virtio_gpu::args(&caps, &bars)?;
    crate::arch::iommu::attach(crate::ipc::protocol::ENDPOINT_GPU_DEV, "gpu_driver", &dev);
    crate::arch::pci::enable_bus_mastering(&dev);
    args.push(alloc::format!("dev={:02x}:{:02x}.{}", dev.bus, dev.device, dev.function));
    if crate::arch::iommu::active() {
        args.push(String::from("iommu=1"));
    }
    match service::msix_line(&dev) {
        Some((line, table, addr, data)) => {
            args.push(alloc::format!("irq={}", line));
            args.push(alloc::format!("msix={:#x}:{:#x}:{:#x}", table, addr, data));
        }
        None => crate::kprintln!("[supervisor] virtio-gpu {:02x}:{:02x}.{}: no MSI-X; its driver polls", dev.bus, dev.device, dev.function),
    }
    Some(args)
}

/// virtio-gpu driver: the pages of its register regions and of its MSI-X table.
fn gpu_grants() -> Vec<(u64, u64)> {
    let Some((dev, caps, bars)) = crate::arch::virtio_gpu::adapter() else { return Vec::new() };
    let mut g = crate::arch::virtio_gpu::grants(&caps, &bars);
    if let Some(cap) = crate::arch::pci::find_capability(&dev, 0x11) {
        let t = crate::arch::pci::pci_read_u32(dev.bus, dev.device, dev.function, cap + 4);
        let base = bars[(t & 7) as usize % 6];
        if base != 0 {
            let start = (base + (t & !7) as u64) & !0xFFF;
            crate::arch::virtio_gpu::add_range(&mut g, start, start + 0x1000);
        }
    }
    g
}
// wave14 GV end
// wave14 GI begin
/// The Intel display driver (wave 14: `userland/drivers/intel-gpu`), on the same endpoint
/// as the virtio-gpu driver (never both: each needs its own device).
static INTEL_GPU_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/intel-gpu"));

/// Intel display driver: by default with a Haswell display device (14-R); never in VMs,
/// never with `nointelgpu` or in safe mode.
fn intel_gpu_args() -> Option<Vec<String>> {
    crate::arch::igfx::args()
}

/// Intel display driver: its MMIO window (registers and global GTT).
fn intel_gpu_grants() -> Vec<(u64, u64)> {
    crate::arch::igfx::grants()
}
// wave14 GI end

/// Operational state of a supervised service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    /// Its process is running (and registered, once it has started up).
    Running,
    /// Being started again after a failure.
    Restarting,
    /// Failed too often; no longer restarted.
    Faulted,
    /// Not started (no hardware for it, or stopped by hand).
    Stopped,
}

/// How to start a service.
pub struct ServiceDescriptor {
    /// Service name (`service` command, process name).
    pub name: &'static str,
    /// Endpoint it serves.
    pub endpoint_id: u32,
    /// Program image.
    image: &'static [u8],
    /// Arguments after the program path, describing its devices (`None`: no device, the
    /// service is not started).
    args: fn() -> Option<Vec<String>>,
    /// Physical ranges it may map.
    grants: fn() -> Vec<(u64, u64)>,
    /// Its process.
    pub task_id: Option<TaskId>,
    /// Current state.
    pub state: ServiceState,
    /// Restarts since boot.
    pub restart_count: u32,
    /// Restarts allowed before the service is marked faulted.
    pub max_restarts: u32,
    /// Heartbeats missed in a row.
    pub unanswered_pings: u32,
    /// Heartbeats that may be missed before the service is restarted.
    pub max_unanswered_pings: u32,
    /// Tick of the last answered heartbeat.
    pub last_heartbeat_tick: u64,
    /// Wave 6 (Group 21): the Linux service id (`LXS_*`) this program serves, 0 for drivers
    /// and native servers. A Linux service's restarts follow its restart class and the
    /// ladder (`crate::lx::restart`).
    pub lx_svc: u8,
}

impl ServiceDescriptor {
    const fn new(
        name: &'static str,
        endpoint_id: u32,
        image: &'static [u8],
        args: fn() -> Option<Vec<String>>,
        grants: fn() -> Vec<(u64, u64)>,
    ) -> Self {
        Self {
            name,
            endpoint_id,
            image,
            args,
            grants,
            task_id: None,
            state: ServiceState::Stopped,
            restart_count: 0,
            max_restarts: 10,
            unanswered_pings: 0,
            max_unanswered_pings: 3,
            last_heartbeat_tick: 0,
            lx_svc: 0,
        }
    }

    /// Marks the service as Linux service `svc` with restart class `class` (the default; a
    /// boot word or QEMU's fw_cfg `opt/hydra/restart.<name>` may set another).
    fn linux_service(mut self, svc: u8, class: crate::lx::restart::RestartClass, name: &str) -> Self {
        self.lx_svc = svc;
        crate::lx::restart::configure(svc, class);
        crate::lx::restart::fw_cfg(svc, name);
        self
    }
}

/// The first AHCI SATA adapter (PCI class 01:06, programming interface 01) and its
/// register window (`ABAR`, BAR 5).
///
/// # Returns
///
/// `Some((device, abar))`, or `None` if there is no AHCI adapter with its window assigned.
fn ahci_adapter() -> Option<(crate::arch::pci::PciDevice, u64)> {
    use crate::arch::pci;
    pci::find_all_class(0x01, 0x06).into_iter().find_map(|dev| {
        if pci::pci_read_u8(dev.bus, dev.device, dev.function, 0x09) != 0x01 {
            return None; // a vendor-specific SATA interface, not AHCI
        }
        let abar = pci::bar_address(&dev, 5);
        (abar != 0).then_some((dev, abar))
    })
}

/// AHCI driver: the adapter's register window and, when the adapter can signal it as a
/// message, its interrupt line (bus mastering and MSI are set up here). Not started
/// without an adapter; the driver exits if no disk is attached to it, and the IDE driver
/// is started instead.
///
/// # Returns
///
/// `Some(Vec<String>)` with `abar=<phys>` and maybe `irq=<line>`, or `None`.
fn ahci_args() -> Option<Vec<String>> {
    let (dev, abar) = ahci_adapter()?;
    crate::arch::iommu::attach(ENDPOINT_BLOCK_DEV, "ahci_driver", &dev);
    crate::arch::pci::enable_bus_mastering(&dev);
    let mut args = alloc::vec![alloc::format!("abar={:#x}", abar)];
    args.extend(crate::arch::bootdisk::driver_arg());
    // w27-f: boot word `noncqwrite` (queued writes off); QEMU's fw_cfg opt/hydra/ahci words
    // for the driver's tests (`failq=N`, `failqrep`, `lateq=N`)
    if crate::arch::bootopts::say(&[b"noncqwrite"]) {
        args.push(alloc::string::String::from("noncqwrite"));
    }
    let mut cfg = [0u8; 64];
    if let Some(n) = crate::arch::fwcfg::read_file_into("opt/hydra/ahci", &mut cfg) {
        if let Ok(t) = core::str::from_utf8(&cfg[..n]) {
            args.extend(t.split_whitespace().filter(|w| w.starts_with("failq=") || *w == "failqrep" || w.starts_with("lateq=")).map(alloc::string::String::from));
        }
    }
    match service::msi_line(&dev) {
        Some(line) => args.push(alloc::format!("irq={}", line)),
        None => crate::kprintln!("[supervisor] AHCI adapter {:02x}:{:02x}.{}: no MSI; its driver polls", dev.bus, dev.device, dev.function),
    }
    Some(args)
}

/// AHCI driver: the pages holding its register window (on Intel adapters the window is
/// 2 KiB aligned, so it need not start a page).
///
/// # Returns
///
/// The granted `(base, length)` range, if there is an adapter.
fn ahci_grants() -> Vec<(u64, u64)> {
    ahci_adapter().map_or_else(Vec::new, |(_, abar)| {
        let start = abar & !0xFFF;
        let end = (abar + 0x1100 + 0xFFF) & !0xFFF;
        alloc::vec![(start, end - start)]
    })
}

// wave16 GN begin: the USB network class driver
/// The USB network class driver (CDC-ECM, CDC-NCM, RNDIS; `userland/drivers/usbnet-driver`).
static USBNET_DRIVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/usbnet-driver"));

/// usbnet-driver: started when the USB driver runs (it waits for an adapter there); not with
/// the boot word `nousbnet`. QEMU's `opt/hydra/usbnet` (`rndis`, `ecm`) picks the protocol of
/// an adapter that offers several (tests).
fn usbnet_args() -> Option<Vec<String>> {
    if crate::arch::bootopts::say(&[b"nousbnet"]) || !service::is_online(crate::ipc::protocol::ENDPOINT_INPUT_DEV) {
        return None;
    }
    let mut args = Vec::new();
    let mut cfg = [0u8; 16];
    if let Some(n) = crate::arch::fwcfg::read_file_into("opt/hydra/usbnet", &mut cfg) {
        if let Ok(v) = core::str::from_utf8(&cfg[..n]) {
            args.push(alloc::format!("prefer={}", v.trim()));
        }
    }
    Some(args)
}
// wave16 GN end

// w20-w begin: the Wi-Fi driver (step W1 of docs/wifi-plan.md)
/// The RTL8821CU Wi-Fi driver (`userland/drivers/wifi-rtw88`).
static WIFI_DRIVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/wifi-rtw88"));

/// usb-driver reported an RTL8821CU ([`on_usbdev_signal`]): the driver may start.
static WIFI_SEEN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// ... and has not been started for it yet ([`supervisor_tick`] starts it).
static WIFI_START: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// wifi-rtw88: started only once an RTL8821CU was plugged in (or with the boot word `wifi`,
/// or QEMU's `opt/hydra/wifi` for the tests), never with `nowifi`. A boot without the adapter
/// never runs it.
fn wifi_args() -> Option<Vec<String>> {
    if crate::arch::bootopts::say(&[b"nowifi"]) || !service::is_online(crate::ipc::protocol::ENDPOINT_INPUT_DEV) {
        return None;
    }
    let seen = WIFI_SEEN.load(core::sync::atomic::Ordering::Acquire);
    let mut cfg = [0u8; 8];
    let asked = crate::arch::bootopts::say(&[b"wifi"]) || crate::arch::fwcfg::read_file_into("opt/hydra/wifi", &mut cfg).is_some();
    // review 2: `rtwlatepause` pauses the TX queues only after the firmware download
    // (a test knob for real hardware)
    let late = crate::arch::bootopts::say(&[b"rtwlatepause"]);
    (seen || asked).then(|| {
        let mut v = if late { alloc::vec![String::from("late-pause")] } else { Vec::new() };
        // w21-w: the station's test knobs for real hardware
        for (word, arg) in [(&b"rtwnoampdu"[..], "no-ampdu"), (&b"rtwfixrate"[..], "fix-rate"), (&b"rtwlowpower"[..], "low-power"), (&b"rtwswcrypto"[..], "sw-crypto") /* w22-f */, (&b"rtwnosae"[..], "no-sae"), (&b"rtwnopmf"[..], "no-pmf") /* w24-w */, (&b"rtwlps"[..], "lps"), (&b"rtwnoroam"[..], "no-roam"), (&b"rtwnopmksa"[..], "no-pmksa"), (&b"rtwcoexwonly"[..], "coex-wifi-only") /* w25-w */] {
            if crate::arch::bootopts::say(&[word]) {
                v.push(String::from(arg));
            }
        }
        v
    })
}

/// usb-driver's doorbell on the USB device protocol's endpoint ([`USBDEV_SIGNAL_WIFI`]: an
/// RTL8821CU was set up). Runs in the signalling call: only flags here.
///
/// [`USBDEV_SIGNAL_WIFI`]: crate::ipc::protocol::USBDEV_SIGNAL_WIFI
pub fn on_usbdev_signal(bits: u64) {
    // (u64::MAX: usb-driver went away)
    if bits != u64::MAX && bits & crate::ipc::protocol::USBDEV_SIGNAL_WIFI != 0 {
        WIFI_SEEN.store(true, core::sync::atomic::Ordering::Release);
        WIFI_START.store(true, core::sync::atomic::Ordering::Release);
    }
    // w24-t: a Bluetooth HCI interface
    if bits != u64::MAX && bits & crate::ipc::protocol::USBDEV_SIGNAL_BT != 0 {
        BT_START.store(true, core::sync::atomic::Ordering::Release);
    }
    // w28-s: finished transfers and plugged devices for usbfs (and the driver's end)
    #[cfg(target_os = "uefi")]
    crate::compat::linux::usbdevfs::on_signal(bits);
}

/// Starts the Wi-Fi driver if an adapter was reported since the last look (the watchdog).
fn start_wifi_if_wanted() {
    if !WIFI_START.swap(false, core::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let started = SUPERVISOR.lock().start_service("wifi_driver");
    match started {
        Ok(id) => {
            await_registration(crate::ipc::protocol::ENDPOINT_WIFI, id);
        }
        Err(e) => crate::kprintln!("[supervisor] Wi-Fi driver not started: {}", e),
    }
}
// w20-w end

// w24-t begin: the Bluetooth service (step 1 of docs/bluetooth-plan.md)
/// The Bluetooth service (`userland/drivers/bt-hci`).
static BT_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/bt-hci"));
/// ... and the service has not been started for it yet ([`supervisor_tick`] starts it).
static BT_START: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// bt-hci: started at boot once the USB driver runs (without a controller it only looks at
/// usb-driver's device list once a second, so that bluetoothd finds the management
/// interface and waits for an adapter as on Linux), and again when usb-driver reports a
/// controller after it ended; `btfake` (QEMU: fw_cfg `opt/hydra/btfake`) starts it with its
/// fake controller for the tests (no USB); never with `nobt`. `btanyfw`: a Realtek patch
/// file with an unknown SHA-256 is sent too.
fn bt_args() -> Option<Vec<String>> {
    if crate::arch::bootopts::say(&[b"nobt"]) {
        return None;
    }
    let mut cfg = [0u8; 8];
    let fake = crate::arch::bootopts::say(&[b"btfake"]) || crate::arch::fwcfg::read_file_into("opt/hydra/btfake", &mut cfg).is_some();
    let mut v = Vec::new();
    if fake {
        v.push(String::from("fake"));
        return Some(v);
    }
    if !service::is_online(crate::ipc::protocol::ENDPOINT_INPUT_DEV) {
        return None;
    }
    if crate::arch::bootopts::say(&[b"btanyfw"]) {
        v.push(String::from("any-firmware"));
    }
    Some(v)
}

/// Starts the Bluetooth service if a controller was reported since the last look.
fn start_bt_if_wanted() {
    if !BT_START.swap(false, core::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let started = SUPERVISOR.lock().start_service("bt_driver");
    match started {
        Ok(id) => {
            await_registration(crate::ipc::protocol::ENDPOINT_BT, id);
        }
        Err(e) => crate::kprintln!("[supervisor] Bluetooth service not started: {}", e),
    }
}

/// The Bluetooth service's doorbell (or its end, `SIGNAL_GONE`): lx-net hears of its
/// sockets' news, the kernel of the adapter's (`/dev/rfkill`, `/sys/class/bluetooth`).
/// Runs in the signalling call.
fn on_bt_signal(bits: u64) {
    use crate::ipc::protocol::*;
    let gone = bits == service::SIGNAL_GONE;
    if (gone || bits & BT_SIGNAL_SOCKETS != 0) && crate::lx::svc::online(LXS_NET) {
        service::notify(crate::lx::svc::endpoint_of(LXS_NET), NOTIFY_LX_BT);
    }
    if gone || bits & BT_SIGNAL_RFKILL != 0 {
        crate::compat::linux::rfkill::changed(bits);
    }
}
// w24-t end

// w26-d begin: the USB printer class driver
/// The USB printer class driver (`userland/drivers/usb-printer`).
static USB_PRINTER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/usb-printer"));

/// usb-printer: started when the USB driver runs (it looks at usb-driver's devices once a
/// second while it has no printer); not with the boot word `nousblp`.
fn usb_printer_args() -> Option<Vec<String>> {
    if crate::arch::bootopts::say(&[b"nousblp"]) || !service::is_online(crate::ipc::protocol::ENDPOINT_INPUT_DEV) {
        return None;
    }
    Some(Vec::new())
}
// w26-d end

// wave15 GE begin: the NVMe driver
/// The NVMe driver program (wave15 GE, `userland/drivers/nvme-driver`).
static NVME_DRIVER_ELF: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/target/drivers/x86_64-unknown-none/release/nvme-driver"));

/// The first NVMe controller (PCI class 01:08, programming interface 02) and its register
/// window (BAR 0, 64-bit).
fn nvme_adapter() -> Option<(crate::arch::pci::PciDevice, u64)> {
    use crate::arch::pci;
    pci::find_all_class(0x01, 0x08).into_iter().find_map(|dev| {
        if pci::pci_read_u8(dev.bus, dev.device, dev.function, 0x09) != 0x02 {
            return None;
        }
        let bar0 = pci::bar_address(&dev, 0);
        (bar0 != 0).then_some((dev, bar0))
    })
}

/// NVMe driver: the register window, the boot partition, and the MSI-X vector the kernel
/// routed to it (bus mastering and the IOMMU domain are set up here). Not started without
/// a controller; with `nonvme` (boot word) it is left alone.
fn nvme_args() -> Option<Vec<String>> {
    if crate::arch::bootopts::say(&[b"nonvme"]) {
        return None;
    }
    let (dev, bar0) = nvme_adapter()?;
    crate::arch::iommu::attach(crate::ipc::protocol::ENDPOINT_NVME_DISK, "nvme_driver", &dev);
    crate::arch::pci::enable_bus_mastering(&dev);
    let mut args = alloc::vec![alloc::format!("bar0={:#x}", bar0), alloc::format!("dev={:02x}:{:02x}.{}", dev.bus, dev.device, dev.function)];
    args.extend(crate::arch::bootdisk::driver_arg());
    // The SATA/ATA driver already serves the pool: no pool view here (without a boot
    // partition the driver would take its first namespace for the pool)
    if has_pool_view(ENDPOINT_BLOCK_DEV) {
        args.push(String::from("nopool"));
    }
    match service::msix_line(&dev) {
        Some((line, table, addr, data)) => {
            args.push(alloc::format!("irq={}", line));
            args.push(alloc::format!("msix={:#x}:{:#x}:{:#x}", table, addr, data));
        }
        None => crate::kprintln!("[supervisor] NVMe controller {:02x}:{:02x}.{}: no MSI-X; its driver polls", dev.bus, dev.device, dev.function),
    }
    Some(args)
}

/// NVMe driver: the registers and doorbells (the first 8 KiB of BAR 0) and the page of its
/// MSI-X table.
fn nvme_grants() -> Vec<(u64, u64)> {
    let Some((dev, bar0)) = nvme_adapter() else { return Vec::new() };
    let mut g = alloc::vec![(bar0 & !0xFFF, 0x2000)];
    if let Some(cap) = crate::arch::pci::find_capability(&dev, 0x11) {
        let t = crate::arch::pci::pci_read_u32(dev.bus, dev.device, dev.function, cap + 4);
        let base = crate::arch::pci::bar_address(&dev, (t & 7) as u8);
        if base != 0 {
            let page = (base + (t & !7) as u64) & !0xFFF;
            if !(page >= bar0 && page < bar0 + 0x2000) {
                g.push((page, 0x1000));
            }
        }
    }
    g
}
// wave15 GE end

/// ATA driver: the primary channel's ports and, if the PCI IDE controller can bus-master,
/// its DMA registers (bus mastering is enabled here). It exits if there is no disk. Not
/// started when the AHCI driver already serves the disk endpoint.
///
/// # Returns
///
/// `Some(Vec<String>)` containing configuration flags (`"io=..."`, `"bm=..."`), or `None` if device absent.
fn ata_args() -> Option<Vec<String>> {
    if service::is_online(ENDPOINT_BLOCK_DEV) {
        return None;
    }
    let mut args = alloc::vec![String::from("io=0x1f0"), String::from("ctrl=0x3f6")];
    args.extend(crate::arch::bootdisk::driver_arg());
    if let Some(dev) = crate::arch::pci::find_class(0x01, 0x01) {
        let prog_if = crate::arch::pci::pci_read_u8(dev.bus, dev.device, dev.function, 0x09);
        let bar4 = crate::arch::pci::pci_read_u32(dev.bus, dev.device, dev.function, 0x20);
        if prog_if & 0x80 != 0 && bar4 & 1 != 0 && bar4 & !3 != 0 {
            crate::arch::iommu::attach(ENDPOINT_BLOCK_DEV, "ata_driver", &dev);
            crate::arch::pci::enable_bus_mastering(&dev);
            args.push(alloc::format!("bm={:#x}", bar4 & 0xFFFC));
        }
    }
    Some(args)
}

/// e1000 driver: the adapter's register window, family and interrupt: a message-signalled
/// one (MSI) where the adapter has it (82574, PCH), else its legacy line as the firmware
/// routed it. Not started without an adapter.
///
/// # Returns
///
/// `Some(Vec<String>)` containing base address, model and IRQ flags, or `None` if no adapter found.
fn e1000_args() -> Option<Vec<String>> {
    let a = crate::net::e1000::find_adapter()?;
    crate::arch::iommu::attach(ENDPOINT_NET_DEV, "net_driver", &a.dev);
    let mut args = alloc::vec![alloc::format!("bar0={:#x}", a.bar0), alloc::format!("model={}", a.model), alloc::format!("dev={:#x}", a.dev.device_id)];
    if crate::arch::iommu::dma_test_enabled() {
        // QEMU's opt/hydra/iommu=test: the driver accepts the rogue-DMA test request
        args.push(String::from("dma_test=1"));
    }
    // w30-n: a PCH adapter's flash registers (BAR1: the NVM), and the boot word that lets the
    // driver load the PHY's NVM configuration after a PHY reset (docs/nuc-fixes-w30.md)
    if let Some(b1) = e1000_flash_bar(&a) {
        args.push(alloc::format!("bar1={:#x}", b1));
        if crate::arch::bootopts::say(&[b"e1000lcd=on"]) {
            args.push(String::from("lcdcfg=1"));
        }
    }
    let msi = if a.model == "82540" { None } else { service::msi_line(&a.dev) };
    let irq = msi.unwrap_or(a.dev.irq_line);
    if msi.is_some() || (irq != 0 && irq < 16 && irq != 2) {
        args.push(alloc::format!("irq={}", irq));
    }
    Some(args)
}

/// net-server: always started (loopback works without a card); `nic=1` when the network
/// driver runs (net-server then takes frames from it directly).
fn net_server_args() -> Option<Vec<String>> {
    let mut args = Vec::new();
    if service::is_online(ENDPOINT_NET_DEV) {
        args.push(String::from("nic=1"));
    }
    // wave16 GN: the USB network driver (usb0, when an adapter is plugged in)
    if service::is_online(crate::ipc::protocol::ENDPOINT_USB_NET) {
        args.push(String::from("usbnet=1"));
    }
    // w21-w: the Wi-Fi driver's card (wlan0) when it already runs (a net-server restart);
    // otherwise net-server attaches it when the driver rings (NOTIFY_NIC3)
    if service::is_online(crate::ipc::protocol::ENDPOINT_WIFI_NET) {
        args.push(String::from("wifi=1"));
    }
    Some(args)
}

/// linux-server: always started; `workers=N` worker threads serve the forwarded calls.
fn linux_server_args() -> Option<Vec<String>> {
    Some(alloc::vec![String::from("workers=4")])
}

// wave6 G24 begin
/// lx-sec: always started (two workers); it exits by itself when no service id names its
/// endpoint (`lx.sec=linux`, `lx.sec=kernel`, `lx=kernel`).
fn lx_sec_args() -> Option<Vec<String>> {
    Some(alloc::vec![String::from("workers=2")])
}
// wave6 G24 end

// wave10 G7b-1 begin
/// lx-proc: two workers; not started when switched back to the kernel (`lx.proc=kernel`,
/// `lx=kernel`).
fn lx_proc_args() -> Option<Vec<String>> {
    split_out(crate::ipc::protocol::LXS_PROC, crate::ipc::protocol::ENDPOINT_LX_PROC).then(|| alloc::vec![String::from("workers=2")])
}
// wave10 G7b-1 end

// wave8 GX2 begin
/// lx-net: two workers; not started when `lx.net=linux` co-locates its pieces in
/// linux-server (no service id names its endpoint; it would exit at once, and the start
/// hand-off would wait for it in vain).
fn lx_net_args() -> Option<Vec<String>> {
    split_out(crate::ipc::protocol::LXS_NET, crate::ipc::protocol::ENDPOINT_LX_NET).then(|| alloc::vec![String::from("workers=2")])
}

/// lx-ipc: three workers (D-Bus and Wayland traffic); not started with `lx.ipc=linux` or
/// when switched back to the kernel.
fn lx_ipc_args() -> Option<Vec<String>> {
    split_out(crate::ipc::protocol::LXS_IPC, crate::ipc::protocol::ENDPOINT_LX_IPC).then(|| alloc::vec![String::from("workers=3")])
}

/// Whether Linux service `svc` runs in its own process on `ep`: not co-located in
/// linux-server, not switched back to the kernel (`lx.<name>=kernel`, `lx=kernel`).
fn split_out(svc: u8, ep: u32) -> bool {
    crate::lx::svc::endpoint_of(svc) == ep
}
// wave8 GX2 end

// wave7 G7-1 begin
/// vfs-server: always started (four workers; `cache=N` sets its caches' size). With
/// `lx.vfs=kernel` or `lx=kernel` it runs but gets no calls.
fn vfs_server_args() -> Option<Vec<String>> {
    Some(alloc::vec![String::from("workers=4")])
}
// wave7 G7-1 end

// wave8 GI begin
/// input-server: always started (two workers); it exits by itself when input is not
/// forwarded (`lx.input=kernel`, `lx=kernel`).
fn input_server_args() -> Option<Vec<String>> {
    Some(alloc::vec![String::from("workers=2")])
}
// wave8 GI end
// wave8 GD begin
/// display-server (four workers, w31-g review 4: GPU waits outside its lock take at most
/// three): not started when the kernel's `drm.rs` serves the display (`lx.display=kernel`,
/// `lx=kernel`); it would only exit again.
fn display_server_args() -> Option<Vec<String>> {
    Some(alloc::vec![String::from("workers=4")])
}
// wave8 GD end

// wave6 G19 begin
/// svc-test: always started (small: two workers); it exits by itself when no service id
/// names its endpoint (`lx.test=linux`).
fn svc_test_args() -> Option<Vec<String>> {
    Some(alloc::vec![String::from("workers=2")])
}

// wave15 GO begin
/// mach-server: always started (four workers; its waiting calls hold none).
fn mach_server_args() -> Option<Vec<String>> {
    Some(alloc::vec![String::from("workers=4")])
}
// wave15 GO end
// wave6 G19 end

// w30-u begin
/// The video service: started when there is an xHCI controller (a USB camera may be
/// plugged in now or later).
fn video_server_args() -> Option<Vec<String>> {
    #[cfg(target_os = "uefi")]
    let usb = !crate::compat::linux::hwinfo::xhci_slots().is_empty();
    #[cfg(not(target_os = "uefi"))]
    let usb = false;
    if !usb {
        return None;
    }
    Some(alloc::vec![String::from("workers=2")])
}
// w30-u end

// wave8 GT begin
/// tty-server: always started (two workers and its console thread); with `lx.tty=kernel` or
/// `lx=kernel` it runs but gets no calls and no keys.
fn tty_server_args() -> Option<Vec<String>> {
    Some(alloc::vec![String::from("workers=2")])
}
// wave8 GT end

/// e1000 driver: its 128 KiB register window.
///
/// # Returns
///
/// A vector of physical memory ranges `(base, length)` granted to the network driver.
fn e1000_grants() -> Vec<(u64, u64)> {
    crate::net::e1000::find_adapter().map_or_else(Vec::new, |a| {
        let mut g = alloc::vec![(a.bar0, 128 * 1024)];
        // w30-n: the PCH's flash register page
        if let Some(b1) = e1000_flash_bar(&a) {
            g.push((b1, 4096));
        }
        g
    })
}

/// w30-n: a PCH (Lynx Point) adapter's flash registers: BAR1, a memory BAR, when BAR0 is a
/// 32-bit one (else BAR1 would be BAR0's upper half). Its first page is the register set
/// (GFPREG, HSFSTS, HSFCTL, FADDR, FDATA0).
fn e1000_flash_bar(a: &crate::net::e1000::Adapter) -> Option<u64> {
    if a.model != "pch" {
        return None;
    }
    let d = &a.dev;
    let bar0 = crate::arch::pci::pci_read_u32(d.bus, d.device, d.function, 0x10);
    if (bar0 >> 1) & 3 == 2 {
        return None;
    }
    let b1 = crate::arch::pci::bar_address(d, 1);
    (b1 != 0 && b1 & 0xFFF == 0).then_some(b1)
}

/// The first xHCI USB host controller (PCI class 0C:03, programming interface 30) with
/// its register window (BAR 0, often 64-bit) and the window's size.
///
/// # Returns
///
/// `Some((device, base, length))`, or `None`.
fn xhci_controller() -> Option<(crate::arch::pci::PciDevice, u64, u64)> {
    use crate::arch::pci;
    pci::find_all_class(0x0C, 0x03).into_iter().find_map(|dev| {
        if pci::pci_read_u8(dev.bus, dev.device, dev.function, 0x09) != 0x30 {
            return None; // UHCI, OHCI or EHCI
        }
        let base = pci::bar_address(&dev, 0);
        let len = (pci::bar_size(&dev, 0) + 0xFFF) & !0xFFF;
        (base != 0 && len != 0).then_some((dev, base, len))
    })
}

/// The xHCI window's grant, computed once (sizing a BAR briefly turns off its decoding,
/// which must not happen while the driver runs).
static XHCI: spin::Once<Option<(crate::arch::pci::PciDevice, u64, u64)>> = spin::Once::new();

/// USB driver: the xHCI controller's register window and its MSI line. On Intel chipsets
/// of the 7 to 9 series (Panther Point, Lynx Point) the USB ports start out routed to the
/// EHCI controllers; they are switched to the xHCI one here, as Linux does
/// (`usb_enable_intel_xhci_ports`), or the keyboard and mouse would not appear on it.
///
/// # Returns
///
/// `Some(Vec<String>)` with `mmio=<phys> len=<bytes>` and maybe `irq=<line>`, or `None`.
fn usb_args() -> Option<Vec<String>> {
    use crate::arch::pci;
    let (dev, base, len) = (*XHCI.call_once(xhci_controller))?;
    crate::arch::iommu::attach(crate::ipc::protocol::ENDPOINT_INPUT_DEV, "usb_driver", &dev);
    pci::enable_bus_mastering(&dev);
    if dev.vendor_id == 0x8086 && matches!(dev.device_id, 0x1E31 | 0x8C31 | 0x9C31 | 0x8CB1 | 0x9CB1) {
        let (b, d, f) = (dev.bus, dev.device, dev.function);
        // USB 3 SuperSpeed enables (USB3_PSSEN) from their mask (USB3PRM), then the
        // USB 2 port routing (XUSB2PR) from its mask (XUSB2PRM)
        pci::pci_write_u32(b, d, f, 0xD8, pci::pci_read_u32(b, d, f, 0xDC));
        pci::pci_write_u32(b, d, f, 0xD0, pci::pci_read_u32(b, d, f, 0xD4));
        crate::kprintln!("[supervisor] Intel xHCI: USB ports switched from EHCI (routing {:#x})", pci::pci_read_u32(b, d, f, 0xD0));
    }
    let mut args = alloc::vec![alloc::format!("mmio={:#x}", base), alloc::format!("len={:#x}", len)];
    // Where the pool is: the boot partition when the kernel came from a disk (the USB
    // driver serves the pool view if that partition is on a USB disk); otherwise, with
    // no ATA or SATA disk, the first USB disk holding a pool
    match crate::arch::bootdisk::driver_arg() {
        Some(a) => args.push(a),
        None if !service::is_online(ENDPOINT_BLOCK_DEV) => args.push(String::from("pool=usb")),
        None => {}
    }
    // w25-l review 2: a live stick boot (the driver gives a pulled and re-inserted stick its
    // pool view back only then: an installed system's pool never moves to another disk)
    if crate::arch::bootdisk::live_stick() {
        args.push(String::from("live"));
    }
    if let Some(line) = service::msi_line(&dev) {
        args.push(alloc::format!("irq={}", line));
    } else if let Some((line, table, addr, data)) = service::msix_line(&dev) {
        args.push(alloc::format!("irq={}", line));
        args.push(alloc::format!("msix={:#x}:{:#x}:{:#x}", table, addr, data));
    } else {
        crate::kprintln!("[supervisor] xHCI controller: no MSI; its driver polls");
    }
    // w26-d: no printer class driver (`nousblp`): the driver then drives a printer's HID
    // and storage interfaces itself
    if crate::arch::bootopts::say(&[b"nousblp"]) {
        args.push(String::from("nousblp"));
    }
    // wave18 GB: test words for the driver from QEMU only (`-fw_cfg
    // name=opt/hydra/usb-test,string=slowsetup=20000`: every USB disk set up after start-up
    // takes 20 s longer, as a stick slow to answer its first commands)
    let mut t = [0u8; 64];
    if let Some(n) = crate::arch::fwcfg::read_file_into("opt/hydra/usb-test", &mut t) {
        args.extend(core::str::from_utf8(&t[..n]).unwrap_or("").split_whitespace().map(String::from));
    }
    Some(args)
}

/// USB driver: the controller's register window.
///
/// # Returns
///
/// The granted `(base, length)` range, if there is a controller.
fn usb_grants() -> Vec<(u64, u64)> {
    XHCI.call_once(xhci_controller).map_or_else(Vec::new, |(_, base, len)| alloc::vec![(base, len)])
}

/// The first High Definition Audio controller (PCI class 04:03) with a codec that can
/// play analog sound, and its register window (BAR 0, 16 KiB). Intel's HDMI-only audio
/// controllers (on the processor, next to the chipset's) are skipped.
fn hda_controller() -> Option<(crate::arch::pci::PciDevice, u64)> {
    use crate::arch::pci;
    const HDMI_ONLY: [u16; 6] = [0x0A0C, 0x0C0C, 0x0D0C, 0x160C, 0x2807, 0x2808];
    pci::find_all_class(0x04, 0x03).into_iter().find_map(|dev| {
        if dev.vendor_id == 0x8086 && HDMI_ONLY.contains(&dev.device_id) {
            return None;
        }
        let base = pci::bar_address(&dev, 0);
        (base != 0).then_some((dev, base))
    })
}

/// The controller found once (sizing BARs must not happen while the driver runs).
static HDA: spin::Once<Option<(crate::arch::pci::PciDevice, u64)>> = spin::Once::new();

/// Sound driver: the controller's register window (bus mastering enabled here). On
/// Intel chipsets the controller's DMA must snoop the processor caches (Linux clears the
/// "no snoop" bit of the device control register 0x78 for the same reason): the ring
/// buffers are ordinary cached memory.
///
/// # Returns
///
/// `Some(Vec<String>)` with `mmio=<phys>`, or `None` without a controller.
fn hda_args() -> Option<Vec<String>> {
    use crate::arch::pci;
    let (dev, base) = (*HDA.call_once(hda_controller))?;
    crate::arch::iommu::attach(crate::ipc::protocol::ENDPOINT_SOUND_DEV, "sound_driver", &dev);
    pci::enable_bus_mastering(&dev);
    if dev.vendor_id == 0x8086 {
        let (b, d, f) = (dev.bus, dev.device, dev.function);
        let devc = pci::pci_read_u16(b, d, f, 0x78);
        if devc & (1 << 11) != 0 {
            pci::pci_write_u16(b, d, f, 0x78, devc & !(1 << 11));
        }
        // wave11 GG begin
        // TCSEL (0x44) bits 2:0: traffic class 0, as Linux does for every Intel controller
        // (a firmware that leaves another class makes the controller's DMA stall: no
        // answers from the codecs, clicks)
        let tcsel = pci::pci_read_u8(b, d, f, 0x44);
        if tcsel & 7 != 0 {
            let word = pci::pci_read_u32(b, d, f, 0x44);
            pci::pci_write_u32(b, d, f, 0x44, word & !7);
        }
        // Power state D0 (the firmware may have put the controller to sleep)
        let mut power = 0;
        if let Some(pm) = pci::find_capability(&dev, 0x01) {
            let pmcsr = pci::pci_read_u16(b, d, f, pm + 4);
            power = pmcsr & 3;
            if power != 0 {
                pci::pci_write_u16(b, d, f, pm + 4, pmcsr & !3);
                crate::arch::pit::sleep_ms(10);
            }
        }
        crate::kprintln!(
            "[supervisor] HDA {:04x}:{:04x} at {:02x}:{:02x}.{}: no-snoop {}, traffic class {}, power state D{}{}",
            dev.vendor_id,
            dev.device_id,
            b,
            d,
            f,
            if devc & (1 << 11) != 0 { "was on: off" } else { "off" },
            if tcsel & 7 != 0 { "was set: 0" } else { "0" },
            power,
            if power != 0 { ": now D0" } else { "" }
        );
        // wave11 GG end
    }
    let sub = pci::pci_read_u32(dev.bus, dev.device, dev.function, 0x2C);
    crate::compat::linux::snd::set_controller(
        base,
        alloc::format!("0000:{:02x}:{:02x}.{}", dev.bus, dev.device, dev.function),
        dev.vendor_id,
        dev.device_id,
        sub,
    );
    let mut args = alloc::vec![alloc::format!("mmio={:#x}", base)];
    // wave13 G13C: QEMU's opt/hydra/iommu=test: the driver accepts the rogue-DMA test request
    if crate::arch::iommu::dma_test_enabled() {
        args.push(String::from("dma_test=1"));
    }
    Some(args)
}

// wave8 GS begin
/// The sound service: started when the sound driver described a card. The kernel asks the
/// driver about the card first (`snd::probe`): the service takes it from there.
fn sound_server_args() -> Option<Vec<String>> {
    // (the card is asked for by `start_all` before this, without the supervisor's lock: a
    // restart while the driver itself restarts finds it known from that first probe)
    // (w28-s: or an xHCI controller: a USB audio device is card 1, plugged now or later)
    #[cfg(target_os = "uefi")]
    let usb = !crate::compat::linux::hwinfo::xhci_slots().is_empty();
    #[cfg(not(target_os = "uefi"))]
    let usb = false;
    if crate::compat::linux::snd::card().is_none() && !usb {
        return None;
    }
    Some(alloc::vec![String::from("workers=3")])
}
// wave8 GS end

/// Sound driver: the controller's 16 KiB register window.
fn hda_grants() -> Vec<(u64, u64)> {
    HDA.call_once(hda_controller).map_or_else(Vec::new, |(_, base)| alloc::vec![(base & !0xFFF, 0x4000)])
}

/// Whether the block driver on `endpoint` serves a pool view (unit 0 answers its size).
fn has_pool_view(endpoint: u32) -> bool {
    use crate::ipc::protocol::{MSG_BLOCK_GET_SIZE, MSG_BLOCK_REPLY};
    if !service::is_online(endpoint) {
        return false;
    }
    let _window = service::hold_window(endpoint);
    matches!(
        service::call(endpoint, Message::with_args(MSG_BLOCK_GET_SIZE, [0; 4]), service::CALL_TIMEOUT_TICKS),
        Ok(r) if r.label == MSG_BLOCK_REPLY && r.args[0] == 0 && r.args[1] > 0
    )
}

/// ZFS file server: no arguments; it finds the pool through the disk driver.
///
/// # Returns
///
/// An empty argument vector wrapped in `Some`.
fn zfs_args() -> Option<Vec<String>> {
    // The block cache: an eighth of the RAM, between 128 MiB and 512 MiB (the server's
    // heap is 1 GiB). 128 MiB held less than Firefox maps at every start
    let ram = crate::memory::frame_allocator::FRAME_ALLOCATOR.lock().total_usable_memory();
    let blocks = (ram / 8 / 4096).clamp(32 * 1024, 128 * 1024);
    let mut args = alloc::vec![alloc::format!("cache_blocks={}", blocks)];
    if let Some(id) = crate::arch::bootdisk::new_guid_id() {
        args.push(alloc::format!("new_guid={:x}", id));
    }
    // The pool on a USB disk: the ATA/SATA driver has no pool view (no disk, or the boot
    // disk is a USB stick) and the USB driver has one
    if !has_pool_view(ENDPOINT_BLOCK_DEV) && has_pool_view(crate::ipc::protocol::ENDPOINT_USB_DISK) {
        args.push(String::from("disk=usb"));
        crate::fs::zfs::POOL_ON_USB.store(true, core::sync::atomic::Ordering::Release);
    }
    // wave15 GE: the pool on an NVMe disk (no ATA/SATA or USB disk has its view)
    else if !has_pool_view(ENDPOINT_BLOCK_DEV) && has_pool_view(crate::ipc::protocol::ENDPOINT_NVME_DISK) {
        args.push(String::from("disk=nvme"));
    }
    // wave15 GR: a live boot from the stick: the pool may be copied into RAM (toram=...,
    // ram_mib=...; nothing for an installed system or the ISO)
    args.extend(crate::fs::toram::zfs_words(crate::arch::bootdisk::live_stick(), crate::arch::bootopts::words().text(), ram >> 20));
    Some(args)
}

/// No device memory (port I/O and its own DMA buffers only).
///
/// # Returns
///
/// An empty vector of memory grants.
fn no_grants() -> Vec<(u64, u64)> {
    Vec::new()
}

/// Telemetry of one service (`service status`).
#[derive(Debug, Clone)]
pub struct ServiceSnapshot {
    /// Service name.
    pub name: &'static str,
    /// Endpoint it serves.
    pub endpoint_id: u32,
    /// Its process.
    pub task_id: Option<u64>,
    /// Current state.
    pub state: ServiceState,
    /// Restarts since boot.
    pub restart_count: u32,
    /// Heartbeats missed in a row.
    pub unanswered_pings: u32,
}

/// The supervised services.
pub struct Supervisor {
    services: Vec<ServiceDescriptor>,
}

impl Supervisor {
    /// An empty supervisor (services are added by [`supervisor_init`]).
    pub const fn new() -> Self {
        Self { services: Vec::new() }
    }

    /// Looks up the index of a service descriptor by name.
    ///
    /// # Arguments
    ///
    /// * `name` - Service name to search for.
    ///
    /// # Returns
    ///
    /// `Ok(usize)` index within `services`.
    ///
    /// # Errors
    ///
    /// Returns static string error if name is not found.
    fn index(&self, name: &str) -> Result<usize, &'static str> {
        self.services.iter().position(|s| s.name == name).ok_or("Service not found")
    }

    /// Starts service `idx`'s program (a previous instance must be gone).
    ///
    /// # Arguments
    ///
    /// * `idx` - Service index in `services`.
    ///
    /// # Returns
    ///
    /// The newly spawned [`TaskId`].
    ///
    /// # Errors
    ///
    /// Returns static string error if spawning or argument retrieval fails.
    fn launch(&mut self, idx: usize) -> Result<TaskId, &'static str> {
        let svc = &mut self.services[idx];
        let args = (svc.args)().ok_or("no device for this service")?;
        service::set_grants(svc.endpoint_id, (svc.grants)());
        let path = alloc::format!("/drivers/{}", svc.name);
        let mut argv: Vec<&str> = alloc::vec![path.as_str()];
        argv.extend(args.iter().map(|a| a.as_str()));
        let id = crate::task::spawn_service(svc.name, svc.image, &argv, svc.endpoint_id)?;
        svc.task_id = Some(id);
        svc.state = ServiceState::Running;
        svc.unanswered_pings = 0;
        svc.last_heartbeat_tick = crate::arch::pit::ticks();
        Ok(id)
    }

    /// Stops service `idx`'s process, if any, and forgets its registration.
    ///
    /// # Arguments
    ///
    /// * `idx` - Service index in `services`.
    fn retire(&mut self, idx: usize) {
        let svc = &mut self.services[idx];
        let old = svc.task_id.take();
        // wave7 GB begin: the whole old process goes, and only its own registration
        // Its process: the first thread's id is the process id (`spawn_service`; task ids are
        // never reused), so it is known even when that thread already exited and was reaped
        // while other threads of the process still run
        let old_tgid = old.map(|o| x86_64::instructions::interrupts::without_interrupts(|| crate::task::SCHEDULER.lock().with_task_mut(o, |t| t.tgid).unwrap_or(o.0)));
        if let (Some(old), Some(tgid)) = (old, old_tgid) {
            // Every thread of it ends (not only the first one: its other threads would keep
            // serving, keep their interrupt lines, or register the endpoint again), and every
            // interrupt line one of them claimed is let go (also one whose thread already
            // exited and was reaped). A thread still running on another CPU dies when it
            // leaves the kernel; meanwhile it can neither register nor claim a line (both
            // refuse a retired thread)
            x86_64::instructions::interrupts::without_interrupts(|| crate::task::SCHEDULER.lock().kill_group(tgid));
            crate::task::close_retired();
            service::release_irqs(old.0);
            service::release_irqs_of_process(tgid);
        }
        // Only its own registration: another service may serve the endpoint (the AHCI and
        // IDE drivers offer the disk endpoint; starting the one that stood back must not
        // take the disk away from the other). Any thread of its own process may have
        // registered. The registration is cleared only if it is still the one looked at
        // (another driver may register between the look and the clearing); none at all:
        // nothing to clear (requests queued meanwhile wait for the new instance)
        loop {
            let server = service::server_of(svc.endpoint_id);
            if server == 0 {
                break;
            }
            let foreign = x86_64::instructions::interrupts::without_interrupts(|| {
                crate::task::SCHEDULER
                    .lock()
                    .with_task_mut(TaskId(server), |t| t.state != crate::task::TaskState::Dead && Some(t.tgid) != old_tgid)
                    .unwrap_or(false)
            });
            if foreign || service::unregister_if(svc.endpoint_id, server) {
                break;
            }
        }
        // wave7 GB end
    }

    /// Replaces service `idx`'s process with a new one, unless it failed too often.
    ///
    /// # Arguments
    ///
    /// * `idx` - Service index in `services`.
    ///
    /// # Returns
    ///
    /// The newly restarted [`TaskId`].
    ///
    /// # Errors
    ///
    /// Returns static string error if maximum restarts reached or launch fails.
    fn reincarnate(&mut self, idx: usize) -> Result<TaskId, &'static str> {
        self.retire(idx);
        let svc = &mut self.services[idx];
        // A Linux service: the ladder may have given it up (a third crash within 30 s of a
        // restart; decided when its endpoint went, in `retire`)
        if svc.lx_svc != 0 && !crate::lx::restart::may_restart(svc.lx_svc) {
            svc.state = ServiceState::Faulted;
            crate::lx::restart::start_failed(svc.lx_svc); // wave11 GK (review 2)
            crate::kprintln!("[supervisor] '{}' crashed three times within 30 s of its restarts; not restarting it (its calls fail with EIO)", svc.name);
            return Err("restart ladder: given up");
        }
        if svc.restart_count >= svc.max_restarts {
            svc.state = ServiceState::Faulted;
            if svc.lx_svc != 0 {
                crate::lx::restart::start_failed(svc.lx_svc); // wave11 GK (review 2)
            }
            crate::kprintln!("[supervisor] '{}' failed {} times; not restarting it", svc.name, svc.restart_count);
            return Err("restart limit reached");
        }
        svc.restart_count += 1;
        svc.state = ServiceState::Restarting;
        // wave11 GK: gone during its first start (never online): still its first start for
        // its callers (they wait, counted from this start), not a restart for the ladder
        if svc.lx_svc != 0 && crate::lx::restart::starting(svc.lx_svc) {
            crate::lx::restart::first_start(svc.lx_svc);
        }
        // wave11 GK (review 2): a failed launch ends a first start's wait too
        let id = match self.launch(idx) {
            Ok(id) => id,
            Err(e) => {
                let lx = self.services[idx].lx_svc;
                if lx != 0 {
                    crate::lx::restart::start_failed(lx);
                }
                return Err(e);
            }
        };
        let svc = &self.services[idx];
        crate::kprintln!("[supervisor] restarted '{}' as process {} (restart {}/{})", svc.name, id.0, svc.restart_count, svc.max_restarts);
        Ok(id)
    }

    /// Telemetry of all services.
    ///
    /// # Returns
    ///
    /// Vector of [`ServiceSnapshot`] structures describing all services.
    pub fn snapshots(&self) -> Vec<ServiceSnapshot> {
        self.services
            .iter()
            .map(|s| ServiceSnapshot {
                name: s.name,
                endpoint_id: s.endpoint_id,
                task_id: s.task_id.map(|t| t.0),
                state: s.state,
                restart_count: s.restart_count,
                unanswered_pings: s.unanswered_pings,
            })
            .collect()
    }

    /// Starts a stopped service by name (`service start`).
    ///
    /// # Arguments
    ///
    /// * `name` - Service identifier string.
    ///
    /// # Returns
    ///
    /// The running [`TaskId`].
    ///
    /// # Errors
    ///
    /// Returns static string error if service is unknown or launch fails.
    pub fn start_service(&mut self, name: &str) -> Result<TaskId, &'static str> {
        let idx = self.index(name)?;
        if let Some(id) = self.services[idx].task_id {
            if is_task_alive(id) {
                return Ok(id);
            }
        }
        self.retire(idx);
        if self.services[idx].lx_svc != 0 {
            crate::lx::restart::started_by_hand(self.services[idx].lx_svc);
        }
        self.launch(idx)
    }
}

/// Global supervisor.
pub static SUPERVISOR: Mutex<Supervisor> = Mutex::new(Supervisor::new());

/// Registers the system's services (they start at [`start_all`]).
pub fn supervisor_init() {
    let mut sup = SUPERVISOR.lock();
    if sup.services.is_empty() {
        // The disk first: everything else may need files. An AHCI adapter with a disk
        // takes the disk endpoint; the IDE driver starts only if it did not
        sup.services.push(ServiceDescriptor::new("ahci_driver", ENDPOINT_BLOCK_DEV, AHCI_DRIVER_ELF, ahci_args, ahci_grants));
        sup.services.push(ServiceDescriptor::new("ata_driver", ENDPOINT_BLOCK_DEV, ATA_DRIVER_ELF, ata_args, no_grants));
        // wave15 GE: the NVMe disks, before the file server (the pool may be on one)
        sup.services.push(ServiceDescriptor::new("nvme_driver", crate::ipc::protocol::ENDPOINT_NVME_DISK, NVME_DRIVER_ELF, nvme_args, nvme_grants));
        // The USB driver before the file server: the pool may be on a USB disk (the
        // driver serves the USB disks next to its input endpoint)
        sup.services.push(ServiceDescriptor::new(
            "usb_driver",
            crate::ipc::protocol::ENDPOINT_INPUT_DEV,
            USB_DRIVER_ELF,
            usb_args,
            usb_grants,
        ));
        // The file server imports the pool through the disk driver
        sup.services.push(ServiceDescriptor::new("zfs_server", ENDPOINT_ZFS_SERVER, ZFS_SERVER_ELF, zfs_args, no_grants));
        service::allow_client(ENDPOINT_BLOCK_DEV, ENDPOINT_ZFS_SERVER);
        service::allow_client(crate::ipc::protocol::ENDPOINT_USB_DISK, ENDPOINT_ZFS_SERVER);
        service::allow_client(crate::ipc::protocol::ENDPOINT_NVME_DISK, ENDPOINT_ZFS_SERVER); // wave15 GE
        sup.services.push(ServiceDescriptor::new("net_driver", ENDPOINT_NET_DEV, E1000_DRIVER_ELF, e1000_args, e1000_grants));
        // wave16 GN begin: the USB network class driver: the USB device protocol's only client
        // (the USB driver's interrupt wakes it), and net-server's second card
        sup.services.push(ServiceDescriptor::new("usbnet_driver", crate::ipc::protocol::ENDPOINT_USB_NET, USBNET_DRIVER_ELF, usbnet_args, no_grants));
        service::allow_client(crate::ipc::protocol::ENDPOINT_USB_DEV, crate::ipc::protocol::ENDPOINT_USB_NET);
        service::forward_irq(crate::ipc::protocol::ENDPOINT_INPUT_DEV, crate::ipc::protocol::ENDPOINT_USB_NET);
        service::allow_client(crate::ipc::protocol::ENDPOINT_USB_NET, ENDPOINT_NET_SERVER);
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_USB_NET, crate::net::client::on_usbnet_signal);
        // wave16 GN end
        // w20-w: the Wi-Fi driver, a client of the USB device protocol, started when
        // usb-driver reports an adapter (its doorbell)
        sup.services.push(ServiceDescriptor::new("wifi_driver", crate::ipc::protocol::ENDPOINT_WIFI, WIFI_DRIVER_ELF, wifi_args, no_grants));
        service::allow_client(crate::ipc::protocol::ENDPOINT_USB_DEV, crate::ipc::protocol::ENDPOINT_WIFI);
        // w21-w begin: the USB driver's interrupt wakes it too (transfers finished), and its
        // network card (wlan0) is net-server's: net-server calls it, its doorbell rings
        // net-server (NOTIFY_NIC3)
        service::forward_irq(crate::ipc::protocol::ENDPOINT_INPUT_DEV, crate::ipc::protocol::ENDPOINT_WIFI);
        service::allow_client(crate::ipc::protocol::ENDPOINT_WIFI_NET, ENDPOINT_NET_SERVER);
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_WIFI_NET, crate::net::client::on_wifinet_signal);
        // w21-w end
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_USB_DEV, on_usbdev_signal);
        // w24-t begin: the Bluetooth service, a client of the USB device protocol (woken by
        // the USB driver's interrupt), started when usb-driver reports a controller; lx-net
        // calls it for the AF_BLUETOOTH sockets, its doorbell rings lx-net and /dev/rfkill
        sup.services.push(ServiceDescriptor::new("bt_driver", crate::ipc::protocol::ENDPOINT_BT, BT_ELF, bt_args, no_grants));
        service::allow_client(crate::ipc::protocol::ENDPOINT_USB_DEV, crate::ipc::protocol::ENDPOINT_BT);
        service::forward_irq(crate::ipc::protocol::ENDPOINT_INPUT_DEV, crate::ipc::protocol::ENDPOINT_BT);
        service::allow_client(crate::ipc::protocol::ENDPOINT_BT, crate::ipc::protocol::ENDPOINT_LX_NET);
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_BT, on_bt_signal);
        // w24-t end
        // w26-d begin: the USB printer class driver, a client of the USB device protocol (it
        // polls usb-driver on a timer: no forwarded interrupt); the kernel is its client
        // (usblp.rs), its doorbell (a printer came or went) rewrites the device files
        sup.services.push(ServiceDescriptor::new("usb_printer", crate::ipc::protocol::ENDPOINT_USB_LP, USB_PRINTER_ELF, usb_printer_args, no_grants));
        service::allow_client(crate::ipc::protocol::ENDPOINT_USB_DEV, crate::ipc::protocol::ENDPOINT_USB_LP);
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_USB_LP, crate::compat::linux::usblp::on_signal);
        // w26-d end
        // The network protocols, after the card's driver: net-server uses the driver
        // directly (its window, its interrupt as a notification) and the kernel's socket
        // layer is net-server's client (woken through the doorbell hook)
        sup.services.push(ServiceDescriptor::new("net_server", ENDPOINT_NET_SERVER, NET_SERVER_ELF, net_server_args, no_grants));
        service::allow_client(ENDPOINT_NET_DEV, ENDPOINT_NET_SERVER);
        service::forward_irq(ENDPOINT_NET_DEV, ENDPOINT_NET_SERVER);
        service::set_signal_hook(ENDPOINT_NET_SERVER, crate::net::client::on_signal);
        // Wave 5 (step 3): linux-server is net-server's second client (Internet sockets)
        service::allow_client(ENDPOINT_NET_SERVER, crate::ipc::protocol::ENDPOINT_LINUX_SERVER);
        // The Linux server (wave 3): the Linux system calls the kernel forwards
        // (`crate::lx`); its going away runs the crash policy (the endpoint's hook)
        crate::lx::init();
        // (wave 6: Linux service 1; EndLinux, the user's decision 6, while it hosted pieces
        // with unkept state. wave10 G10-C: it hosts none any more — `/sys` files, exec's front
        // half, the test calls — so a crash fails only its own calls in flight and its open
        // `/sys` files: FailObjects)
        sup.services.push(
            ServiceDescriptor::new("linux_server", crate::ipc::protocol::ENDPOINT_LINUX_SERVER, LINUX_SERVER_ELF, linux_server_args, no_grants).linux_service(
                crate::lx::restart::SVC_LINUX,
                crate::lx::restart::RestartClass::FailObjects,
                "linux",
            ),
        );
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_LINUX_SERVER, crate::lx::on_signal);
        // wave6 G24 begin: lx-sec (keys and bpf): its going away fails only its own calls in
        // flight and its bpf objects; keys calls wait for the restart (Transparent, Group 21)
        sup.services.push(
            ServiceDescriptor::new("lx_sec", crate::ipc::protocol::ENDPOINT_LX_SEC, LX_SEC_ELF, lx_sec_args, no_grants).linux_service(
                crate::ipc::protocol::LXS_SEC,
                crate::lx::restart::RestartClass::Transparent,
                "sec",
            ),
        );
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_LX_SEC, crate::lx::on_signal_for::<{ crate::ipc::protocol::ENDPOINT_LX_SEC }>);
        // wave6 G24 end
        // wave10 G7b-1 begin: lx-proc (the process service): it keeps nothing of its own (the
        // identity data are the kernel's), so a restart is invisible: its calls wait for it
        // (Transparent), a call cut by the crash is sent again when it is idempotent
        sup.services.push(
            ServiceDescriptor::new("lx_proc", crate::ipc::protocol::ENDPOINT_LX_PROC, LX_PROC_ELF, lx_proc_args, no_grants).linux_service(
                crate::ipc::protocol::LXS_PROC,
                crate::lx::restart::RestartClass::Transparent,
                "proc",
            ),
        );
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_LX_PROC, crate::lx::on_signal_for::<{ crate::ipc::protocol::ENDPOINT_LX_PROC }>);
        // wave10 G7b-1 end
        // wave8 GX2 begin: lx-net (net-server's client for Internet sockets: its connections
        // live in net-server, so a restart adopts them: Transparent) and lx-ipc (pipes and
        // Unix sockets fail on a restart: FailObjects; programs live)
        sup.services.push(
            ServiceDescriptor::new("lx_net", crate::ipc::protocol::ENDPOINT_LX_NET, LX_NET_ELF, lx_net_args, no_grants).linux_service(
                crate::ipc::protocol::LXS_NET,
                crate::lx::restart::RestartClass::Transparent,
                "net",
            ),
        );
        service::allow_client(ENDPOINT_NET_SERVER, crate::ipc::protocol::ENDPOINT_LX_NET);
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_LX_NET, crate::lx::on_signal_for::<{ crate::ipc::protocol::ENDPOINT_LX_NET }>);
        sup.services.push(
            ServiceDescriptor::new("lx_ipc", crate::ipc::protocol::ENDPOINT_LX_IPC, LX_IPC_ELF, lx_ipc_args, no_grants).linux_service(
                crate::ipc::protocol::LXS_IPC,
                // wave9 GX3 begin: pipe and socket buffers and the tables are kept objects:
                // a restart takes them back (a second crash within 30 s: FailObjects)
                crate::lx::restart::RestartClass::Transparent,
                // wave9 GX3 end
                "ipc",
            ),
        );
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_LX_IPC, crate::lx::on_signal_for::<{ crate::ipc::protocol::ENDPOINT_LX_IPC }>);
        // wave8 GX2 end
        // wave7 G7-1 begin: vfs-server, the file service: zfs-server's second client (zfs-server
        // attaches vfs-server's window, where its requests sit); its going away fails only its
        // own calls in flight, later calls wait for the restart (7-6 refines this)
        sup.services.push(
            ServiceDescriptor::new("vfs_server", crate::ipc::protocol::ENDPOINT_VFS_SERVER, VFS_SERVER_ELF, vfs_server_args, no_grants).linux_service(
                crate::ipc::protocol::LXS_VFS,
                crate::lx::restart::RestartClass::Transparent,
                "vfs",
            ),
        );
        service::allow_client(crate::ipc::protocol::ENDPOINT_VFS_SERVER, ENDPOINT_ZFS_SERVER);
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_VFS_SERVER, crate::lx::on_signal_for::<{ crate::ipc::protocol::ENDPOINT_VFS_SERVER }>);
        // wave7 G7-1 end
        // wave14 GV begin: the virtio-gpu driver, before the display service (its only
        // client, which finds it at its start and draws through it)
        sup.services.push(ServiceDescriptor::new("gpu_driver", crate::ipc::protocol::ENDPOINT_GPU_DEV, GPU_DRIVER_ELF, gpu_args, gpu_grants));
        service::allow_client(crate::ipc::protocol::ENDPOINT_GPU_DEV, crate::ipc::protocol::ENDPOINT_DISPLAY_DEV);
        // wave14 GV end
        // wave14 GI begin: the Intel display driver (same endpoint; only one of the two has a
        // device), also before the display service
        sup.services.push(ServiceDescriptor::new("intel_gpu", crate::ipc::protocol::ENDPOINT_GPU_DEV, INTEL_GPU_ELF, intel_gpu_args, intel_gpu_grants));
        // wave14 GI end
        // wave8 GD begin: the display service: its going away shows the console at once and
        // fails its objects (the desktop session ends; SDDM comes back after the restart)
        sup.services.push(
            ServiceDescriptor::new("display_server", crate::ipc::protocol::ENDPOINT_DISPLAY_DEV, DISPLAY_SERVER_ELF, display_server_args, no_grants).linux_service(
                crate::ipc::protocol::LXS_DISPLAY,
                crate::lx::restart::RestartClass::FailObjects,
                "display",
            ),
        );
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_DISPLAY_DEV, crate::lx::on_signal_for::<{ crate::ipc::protocol::ENDPOINT_DISPLAY_DEV }>);
        // wave8 GD end
        // wave6 G19 begin: the test service (a second Linux service; its going away fails
        // only its own calls and objects)
        sup.services.push(ServiceDescriptor::new("svc_test", crate::ipc::protocol::ENDPOINT_SVC_TEST, SVC_TEST_ELF, svc_test_args, no_grants).linux_service(
            crate::ipc::protocol::LXS_TEST,
            crate::lx::restart::RestartClass::Transparent, // wave6 G21: the kill tests' Transparent service
            "test",
        ));
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_SVC_TEST, crate::lx::on_signal_for::<{ crate::ipc::protocol::ENDPOINT_SVC_TEST }>);
        // wave6 G19 end
        // wave15 GO begin: mach-server (macOS Mach IPC): it keeps nothing, so a restart fails
        // its calls in flight and the rights programs held (FailObjects); new calls wait for it
        sup.services.push(
            ServiceDescriptor::new("mach_server", crate::ipc::protocol::ENDPOINT_MACH_SERVER, MACH_SERVER_ELF, mach_server_args, no_grants).linux_service(
                crate::ipc::protocol::LXS_MACH,
                crate::lx::restart::RestartClass::FailObjects,
                "mach",
            ),
        );
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_MACH_SERVER, crate::lx::on_signal_for::<{ crate::ipc::protocol::ENDPOINT_MACH_SERVER }>);
        // wave15 GO end
        // wave8 GI begin: the input service (`/dev/input/event*`, fed by the kernel's raw input
        // ring): Transparent, so programs' event-device descriptors survive one crash
        sup.services.push(
            ServiceDescriptor::new("input_server", crate::ipc::protocol::ENDPOINT_INPUT_SERVER, INPUT_SERVER_ELF, input_server_args, no_grants).linux_service(
                crate::ipc::protocol::LXS_INPUT,
                crate::lx::restart::RestartClass::Transparent,
                "input",
            ),
        );
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_INPUT_SERVER, crate::lx::on_signal_for::<{ crate::ipc::protocol::ENDPOINT_INPUT_SERVER }>);
        // wave8 GI end
        // wave8 GT begin: tty-server, the terminals: its going away fails its pty objects
        // (the programs on them end) and its calls in flight; new calls wait for the restart;
        // the console prints straight away meanwhile (decision 12, design 3.6)
        sup.services.push(ServiceDescriptor::new("tty_server", crate::ipc::protocol::ENDPOINT_TTY_SERVER, TTY_SERVER_ELF, tty_server_args, no_grants).linux_service(
            crate::ipc::protocol::LXS_TTY,
            // wave13 GFC: Transparent: a restart takes the pseudo-terminals back from its kept
            // records (settings, window size, session, foreground group, ends); a second
            // crash within 30 s drops to FailObjects (the ladder)
            crate::lx::restart::RestartClass::Transparent,
            "tty",
        ));
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_TTY_SERVER, crate::lx::on_signal_for::<{ crate::ipc::protocol::ENDPOINT_TTY_SERVER }>);
        // wave8 GT end
        sup.services.push(ServiceDescriptor::new(
            "sound_driver",
            crate::ipc::protocol::ENDPOINT_SOUND_DEV,
            HDA_DRIVER_ELF,
            hda_args,
            hda_grants,
        ));
        // wave8 GS begin: the sound service (the ALSA devices), after the sound driver it
        // uses directly (its window, `MSG_SND_*`); Transparent: its objects are adopted by
        // the new instance, a crash is a gap in the sound
        sup.services.push(
            ServiceDescriptor::new("sound_server", crate::ipc::protocol::ENDPOINT_LX_SOUND, SOUND_SERVER_ELF, sound_server_args, no_grants).linux_service(
                crate::ipc::protocol::LXS_SOUND,
                crate::lx::restart::RestartClass::Transparent,
                "sound",
            ),
        );
        service::allow_client(crate::ipc::protocol::ENDPOINT_SOUND_DEV, crate::ipc::protocol::ENDPOINT_LX_SOUND);
        // w28-s: USB audio (card 1) through usb-driver's device protocol
        service::allow_client(crate::ipc::protocol::ENDPOINT_USB_DEV, crate::ipc::protocol::ENDPOINT_LX_SOUND);
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_LX_SOUND, crate::lx::on_signal_for::<{ crate::ipc::protocol::ENDPOINT_LX_SOUND }>);
        // wave8 GS end
        // w30-u begin: the video service (USB webcams, docs/uvc.md); FailObjects: a crash
        // makes the open camera files fail (ENODEV), programs open the camera again
        sup.services.push(
            ServiceDescriptor::new("video_server", crate::ipc::protocol::ENDPOINT_LX_VIDEO, VIDEO_SERVER_ELF, video_server_args, no_grants).linux_service(
                crate::ipc::protocol::LXS_VIDEO,
                crate::lx::restart::RestartClass::FailObjects,
                "video",
            ),
        );
        service::allow_client(crate::ipc::protocol::ENDPOINT_USB_DEV, crate::ipc::protocol::ENDPOINT_LX_VIDEO);
        service::set_signal_hook(crate::ipc::protocol::ENDPOINT_LX_VIDEO, crate::lx::on_signal_for::<{ crate::ipc::protocol::ENDPOINT_LX_VIDEO }>);
        // w30-u end
    }
}

/// Waits (letting only process `id` run) until it registers as a server of `endpoint` or
/// gives up; for kernel callers that may hold locks.
///
/// # Arguments
///
/// * `endpoint` - IPC endpoint ID to await registration on.
/// * `id` - Expected server [`TaskId`].
///
/// # Returns
///
/// `true` if service registered and is online before deadline, `false` otherwise.
fn await_registration(endpoint: u32, id: TaskId) -> bool {
    // Generous: the file server imports the pool before it registers
    let mut deadline = crate::arch::pit::ticks() + 6000;
    // wave15 GR begin: the file server may copy a live stick's pool into RAM before it
    // registers: woken twice a second for its progress (the line under the boot logo), and
    // waited for as long as the copy goes on (60 s without progress: the old limit)
    let watch = endpoint == ENDPOINT_ZFS_SERVER;
    // wave15 GR end
    while !service::is_online(endpoint) && is_task_alive(id) && crate::arch::pit::ticks() < deadline {
        let until = if watch { deadline.min(crate::arch::pit::ticks() + 50) } else { deadline }; // wave15 GR
        // wave15 GR: the poll's short waits end quietly
        let handed = x86_64::instructions::interrupts::without_interrupts(|| {
            let mut sched = crate::task::SCHEDULER.lock();
            if watch { sched.begin_handoff_quiet(id.0, until) } else { sched.begin_handoff(id.0, until) }
        });
        if !handed {
            return false;
        }
        crate::task::yield_now();
        // wave15 GR begin
        if watch {
            if let Some((line, copying)) = crate::fs::toram::poll() {
                if !line.is_empty() {
                    crate::video::splash::boot_line(&line);
                }
                if copying {
                    deadline = deadline.max(crate::arch::pit::ticks() + 6000);
                }
            }
        }
        // wave15 GR end
    }
    // wave15 GR begin: the outcome in the boot log, and its line under the logo
    if watch && service::is_online(endpoint) {
        if let Some(line) = crate::fs::toram::after_start() {
            crate::video::splash::boot_line(&line);
        }
    }
    // wave15 GR end
    service::is_online(endpoint)
}

/// Starts every service that has a device, after the hardware takeover (system calls and
/// the timer work from then on), waits for each to register, and starts the watchdog.
pub fn start_all() {
    supervisor_init();
    let count = SUPERVISOR.lock().services.len();
    for idx in 0..count {
        // wave8 GS begin: the sound service takes the card the kernel asks the driver about
        // (a blocking call: never with the supervisor's lock held)
        if SUPERVISOR.lock().services[idx].name == "sound_server" {
            crate::compat::linux::snd::probe();
        }
        // wave8 GS end
        let t0 = crate::arch::pit::uptime_ms(); // wave11 GG: each service's start time (the NUC's boot)
        // wave11 GK begin: a Linux service's first start: its callers wait for it to come
        // online (a call made before it registered or claimed its numbers), and it is not a
        // restart (`lx::restart::first_start`)
        let lx = SUPERVISOR.lock().services[idx].lx_svc;
        if lx != 0 {
            crate::lx::restart::first_start(lx);
        }
        // wave11 GK end
        let launched = {
            let mut sup = SUPERVISOR.lock();
            let name = sup.services[idx].name;
            let endpoint = sup.services[idx].endpoint_id;
            sup.launch(idx).map(|id| (name, endpoint, id)).map_err(|e| (name, e))
        };
        match launched {
            Ok((name, endpoint, id)) => {
                if await_registration(endpoint, id) {
                    crate::kprintln!("[supervisor] started '{}' (process {}, endpoint {:#x}) in {} ms", name, id.0, endpoint, crate::arch::pit::uptime_ms().saturating_sub(t0));
                } else if !is_task_alive(id) {
                    // It found no device (a disk adapter without a disk): not restarted,
                    // and another service may take the endpoint
                    let mut sup = SUPERVISOR.lock();
                    sup.retire(idx);
                    sup.services[idx].state = ServiceState::Stopped;
                    crate::lx::restart::start_failed(lx); // wave11 GK: its callers stop waiting
                    crate::kprintln!("[supervisor] '{}' (process {}) exited without registering: no device", name, id.0);
                } else {
                    crate::lx::restart::start_failed(lx); // wave11 GK (review 2): callers stop waiting
                    crate::kprintln!("[supervisor] '{}' (process {}) did not register", name, id.0);
                }
            }
            Err((name, e)) => {
                crate::lx::restart::start_failed(lx); // wave11 GK
                crate::kprintln!("[supervisor] not starting '{}': {}", name, e)
            }
        }
    }
    crate::arch::usb_input::start();
    crate::compat::linux::snd::start();
    crate::task::spawn("supervisor", watchdog_task, crate::task::TaskPriority::Normal);
    ALL_STARTED.store(true, core::sync::atomic::Ordering::Release); // w30-d
}

// w30-d begin: a service started after the boot (the late screen's display-server)
/// [`start_all`] went through every service.
static ALL_STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Waits until [`start_all`] went through every service (a later start of one of them must
/// not race its first).
pub fn wait_all_started() {
    while !ALL_STARTED.load(core::sync::atomic::Ordering::Acquire) {
        crate::task::sleep_ms(100);
    }
}

/// Starts service `name` (one that ended at the boot: display-server without a screen) and
/// waits for it to register: whether it did.
pub fn start_late(name: &str) -> bool {
    let started = {
        let mut sup = SUPERVISOR.lock();
        let ep = sup.index(name).map(|i| sup.services[i].endpoint_id);
        ep.and_then(|ep| sup.start_service(name).map(|id| (ep, id)))
    };
    match started {
        Ok((ep, id)) => await_registration(ep, id),
        Err(e) => {
            crate::kprintln!("[supervisor] '{}' not started late: {}", name, e);
            false
        }
    }
}
// w30-d end

/// Called by a kernel client whose service has no live server: restarts it and waits for
/// it to register. Returns whether the service is back.
///
/// # Arguments
///
/// * `endpoint` - IPC endpoint identifier of the missing service.
///
/// # Returns
///
/// `true` if service was successfully revived and is online, `false` otherwise.
pub fn revive(endpoint: u32) -> bool {
    // An endpoint served by another service's process (the USB disks): that service
    let endpoint = service::primary_of(endpoint);
    let restarted = {
        let mut sup = match SUPERVISOR.try_lock() {
            Some(s) => s,
            None => return false, // the supervisor itself is restarting it
        };
        // Several services may offer an endpoint (the AHCI and IDE disk drivers): the one
        // that was started
        let Some(idx) = sup.services.iter().position(|s| s.endpoint_id == endpoint && s.state != ServiceState::Stopped) else { return false };
        if sup.services[idx].state == ServiceState::Faulted || sup.services[idx].state == ServiceState::Stopped {
            return false;
        }
        if let Some(id) = sup.services[idx].task_id {
            if is_task_alive(id) && service::server_of(endpoint) == id.0 {
                return true; // alive and registered: nothing to do
            }
            // wave8 GZ begin: alive but not registered yet: it is starting up (zfs-server
            // imports the pool and replays its intent log before it registers). Killing it
            // would only start that again (and burn its restarts): wait for it instead. A
            // process that hangs before registering is left to a deliberate restart, as
            // the watchdog leaves it ("still starting up").
            if is_task_alive(id) {
                drop(sup);
                return await_registration(endpoint, id);
            }
            // wave8 GZ end
        }
        sup.reincarnate(idx).ok()
    };
    restarted.map_or(false, |id| await_registration(endpoint, id))
}

/// Checks every service once: restarts dead ones, pings live ones.
pub fn supervisor_tick() {
    let services: Vec<(usize, u32, Option<TaskId>, ServiceState)> = SUPERVISOR
        .lock()
        .services
        .iter()
        .enumerate()
        .map(|(i, s)| (i, s.endpoint_id, s.task_id, s.state))
        .collect();
    // A Linux server worker that died alone ends the whole server (restarted below)
    crate::lx::watch();
    start_wifi_if_wanted(); // w20-w
    start_bt_if_wanted(); // w24-t
    for (idx, endpoint, task, state) in services {
        if state != ServiceState::Running {
            continue;
        }
        let Some(id) = task else { continue };
        if !is_task_alive(id) {
            // A kernel caller may have revived it meanwhile (`revive`): then it is not
            // this process any more, and nothing is to be done
            if SUPERVISOR.lock().services[idx].task_id != Some(id) {
                continue;
            }
            crate::kprintln!("[supervisor] service on endpoint {:#x} (process {}) died", endpoint, id.0);
            let restarted = SUPERVISOR.lock().reincarnate(idx);
            if let Ok(id) = restarted {
                await_registration(endpoint, id);
            }
            continue;
        }
        if !service::is_online(endpoint) {
            continue; // still starting up
        }
        // wave11 GK begin: a Linux service registered but not online yet (its first start:
        // it claims its numbers and takes back its kept state first) is not pinged: on a slow
        // machine its start took longer than three heartbeats, and the watchdog restarted it
        // (its first start counted as a restart). Bounded: after `START_WAIT_MS` from its
        // start it is an ordinary service again (its callers stopped waiting).
        let (lx, launched) = {
            let sup = SUPERVISOR.lock();
            (sup.services[idx].lx_svc, sup.services[idx].last_heartbeat_tick)
        };
        if lx != 0 && crate::lx::restart::starting(lx) {
            let freq = crate::arch::pit::frequency_hz().max(1);
            if crate::arch::pit::ticks().saturating_sub(launched) < crate::lx::restart::START_WAIT_MS * freq / 1000 {
                continue;
            }
            crate::kprintln!("[supervisor] service on endpoint {:#x} (process {}) is not online {} s after its start", endpoint, id.0, crate::lx::restart::START_WAIT_MS / 1000);
            crate::lx::restart::start_failed(lx);
        }
        // wave11 GK end
        let seq = crate::arch::pit::ticks();
        // A queued call: the watchdog holds no locks, and a heartbeat waits behind the
        // requests the driver already has (a busy driver is not a hung one)
        let answered = match service::call_once_mode(endpoint, Message::with_args(MSG_SUPERVISOR_PING, [seq, 0, 0, 0]), 100, service::CallMode::Queued) {
            Ok(reply) => reply.label == MSG_SUPERVISOR_PONG && reply.args[0] == seq,
            Err(_) => false,
        };
        let hung = {
            let mut sup = SUPERVISOR.lock();
            let svc = &mut sup.services[idx];
            if answered {
                svc.unanswered_pings = 0;
                svc.last_heartbeat_tick = seq;
                false
            } else {
                svc.unanswered_pings += 1;
                svc.unanswered_pings >= svc.max_unanswered_pings
            }
        };
        if hung {
            crate::kprintln!("[supervisor] service on endpoint {:#x} (process {}) stopped answering", endpoint, id.0);
            // w28-f (review 1): the tasks' states before the restart (the first 3 times per
            // boot; the timer tick writes the dump, as for the keyboard's request, only when no
            // heap lock is held), so a service hung in a call without a deadline of its own
            // shows where it waits
            static HUNG_DUMPS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
            if HUNG_DUMPS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 3 {
                crate::kprintln!("[supervisor] the tasks before the restart of endpoint {:#x}:", endpoint);
                crate::arch::keyboard::TASK_DUMP_REQUESTED.store(true, core::sync::atomic::Ordering::Relaxed);
                for _ in 0..20 {
                    if !crate::arch::keyboard::TASK_DUMP_REQUESTED.load(core::sync::atomic::Ordering::Relaxed) {
                        break;
                    }
                    crate::task::sleep_ms(10);
                }
                // (not written in time: dropped, so no dump comes later at random)
                crate::arch::keyboard::TASK_DUMP_REQUESTED.store(false, core::sync::atomic::Ordering::Relaxed);
                crate::task::sleep_ms(10);
            }
            let restarted = SUPERVISOR.lock().reincarnate(idx);
            if let Ok(id) = restarted {
                await_registration(endpoint, id);
            }
        }
    }
}

/// The watchdog: one sweep per second.
fn watchdog_task() {
    loop {
        crate::task::sleep_ms(1000);
        // w26-p: no sweep while a sleep is in progress (a suspended driver may hold a request
        // until the wake, and would miss its heartbeats)
        if SLEEP_HOLD.load(core::sync::atomic::Ordering::SeqCst) {
            // (the hardware watchdog's feeder and the late-sweep note see a sweep: the sleep
            // is no hang)
            LAST_SWEEP_MS.store(crate::arch::pit::uptime_ms().max(1), core::sync::atomic::Ordering::Relaxed);
            continue;
        }
        // Descriptors of processes that died without a system call to close them (a fault)
        crate::task::close_retired();
        supervisor_tick();
        note_health(); // wave16 GR
        // DMA the IOMMU blocked since the last look
        crate::arch::iommu::poll_faults();
    }
}

// wave16 GR begin: what the hardware watchdog's feeder (`arch::trial`) asks
/// The services the system cannot run without (the file server and the Linux layer): one
/// that is dead, faulted, being restarted or not answering its heartbeats counts against
/// the system's health.
const CORE_SERVICES: [&str; 7] = ["zfs_server", "vfs_server", "linux_server", "lx_proc", "lx_sec", "lx_ipc", "lx_net"];
/// Uptime (ms) at the end of the last sweep (0: none yet).
static LAST_SWEEP_MS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Uptime (ms) since which a core service has been unwell without a break (0: all well).
static CORE_BAD_SINCE_MS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// wave18 GB: a gap between two sweeps' ends that is logged (a sweep sleeps a second, then
/// pings every service, each at most a second).
const SWEEP_LATE_MS: u64 = 5000;

/// Records the sweep's end and whether every core service was well in it.
fn note_health() {
    use core::sync::atomic::Ordering::Relaxed;
    let now = crate::arch::pit::uptime_ms().max(1);
    let bad = SUPERVISOR.lock().services.iter().filter(|s| CORE_SERVICES.contains(&s.name)).any(|s| match s.state {
        ServiceState::Running => s.task_id.is_none_or(|id| !is_task_alive(id)) || s.unanswered_pings >= 2,
        ServiceState::Restarting | ServiceState::Faulted => true,
        ServiceState::Stopped => false,
    });
    if !bad {
        CORE_BAD_SINCE_MS.store(0, Relaxed);
    } else if CORE_BAD_SINCE_MS.load(Relaxed) == 0 {
        CORE_BAD_SINCE_MS.store(now, Relaxed);
    }
    // wave18 GB: a sweep far behind its second (the watchdog task did not run, or a heartbeat
    // waited): said at once, not only after the hardware watchdog's 15 s
    let last = LAST_SWEEP_MS.load(Relaxed);
    if last != 0 && now.saturating_sub(last) > SWEEP_LATE_MS {
        crate::kprintln!("[supervisor] sweep {} ms after the last (every 1000 ms expected)", now - last);
    }
    LAST_SWEEP_MS.store(now, Relaxed);
}

/// The supervisor's health for the hardware watchdog: (uptime ms of the last sweep, 0 when
/// none ran yet; uptime ms since which a core service is unwell, 0 when all are well).
pub fn health() -> (u64, u64) {
    use core::sync::atomic::Ordering::Relaxed;
    (LAST_SWEEP_MS.load(Relaxed), CORE_BAD_SINCE_MS.load(Relaxed))
}
// wave16 GR end

/// Telemetry of all services.
///
/// # Returns
///
/// A vector of [`ServiceSnapshot`] items for all registered services.
pub fn get_service_snapshots() -> Vec<ServiceSnapshot> {
    SUPERVISOR.lock().snapshots()
}

/// Restarts a service by name (`service restart`).
///
/// # Arguments
///
/// * `name` - Service name to restart.
///
/// # Returns
///
/// The new process [`TaskId`].
///
/// # Errors
///
/// Returns static string error if service is unknown or reincarnation fails.
pub fn restart_service_by_name(name: &str) -> Result<TaskId, &'static str> {
    let (idx, endpoint) = {
        let sup = SUPERVISOR.lock();
        let idx = sup.index(name)?;
        (idx, sup.services[idx].endpoint_id)
    };
    let id = {
        let mut sup = SUPERVISOR.lock();
        sup.services[idx].restart_count = 0; // a deliberate restart resets the failure count
        // A Linux service: not a crash for the ladder
        if sup.services[idx].lx_svc != 0 {
            crate::lx::restart::deliberate(sup.services[idx].lx_svc);
        }
        sup.reincarnate(idx)?
    };
    await_registration(endpoint, id);
    Ok(id)
}

/// Kills a service's process by name, as a crash would (`service kill`); the watchdog
/// restarts it.
///
/// # Arguments
///
/// * `name` - Service name to kill.
///
/// # Returns
///
/// The [`TaskId`] of the terminated process.
///
/// # Errors
///
/// Returns static string error if service is unknown or not currently running.
pub fn kill_service_by_name(name: &str) -> Result<TaskId, &'static str> {
    let sup = SUPERVISOR.lock();
    let svc = &sup.services[sup.index(name)?];
    let id = svc.task_id.ok_or("Service is not running")?;
    let _ = kill(id);
    Ok(id)
}

// w26-p begin: sleep (S3), `arch::sleep`
/// The watchdog's sweeps wait while a sleep is in progress.
pub static SLEEP_HOLD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The hardware drivers running now that the sleep talks to (`acpi_s5::is_sleep_driver`):
/// (name, endpoint, process).
pub fn sleep_drivers() -> Vec<(&'static str, u32, TaskId)> {
    SUPERVISOR
        .lock()
        .services
        .iter()
        .filter(|s| s.state == ServiceState::Running && crate::arch::acpi_s5::is_sleep_driver(s.name))
        .filter_map(|s| s.task_id.filter(|t| is_task_alive(*t)).map(|t| (s.name, s.endpoint_id, t)))
        .collect()
}

/// After a sleep: the heartbeat counts start over (the sweeps were held), so that no
/// driver is restarted for the time it spent suspended.
pub fn after_sleep() {
    let now = crate::arch::pit::ticks();
    for s in SUPERVISOR.lock().services.iter_mut() {
        s.unanswered_pings = 0;
        s.last_heartbeat_tick = now;
    }
}

/// Restarts driver `name` after a sleep (its resume failed, or it is one that starts
/// afresh); waits for its registration. Returns whether it runs again.
pub fn restart_after_sleep(name: &str) -> bool {
    let restarted = {
        let mut sup = SUPERVISOR.lock();
        match sup.index(name) {
            Ok(i) => {
                let ep = sup.services[i].endpoint_id;
                let r = sup.reincarnate(i).map(|id| (ep, id));
                // (a planned restart: not counted against its limit)
                if r.is_ok() {
                    sup.services[i].restart_count = sup.services[i].restart_count.saturating_sub(1);
                }
                r
            }
            Err(e) => Err(e),
        }
    };
    match restarted {
        Ok((ep, id)) => await_registration(ep, id),
        Err(e) => {
            crate::kprintln!("[sleep] could not restart '{}': {}", name, e);
            false
        }
    }
}
// w26-p end
