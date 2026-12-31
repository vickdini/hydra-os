//! # Hydra USB driver (xHCI host controller, HID input devices, hubs, USB disks)
//!
//! Drives one xHCI USB host controller from Ring 3, in an address space of its own: its
//! registers are the device memory the supervisor granted (PCI `BAR0`), its rings and
//! contexts DMA memory this driver allocates. It enumerates the devices on the root ports
//! and behind USB hubs ([`hub`]) and runs:
//! - HID devices: keyboards (boot protocol), mice (boot protocol) and pointers described by
//!   their report descriptor (tablets such as QEMU's `usb-tablet`, which report absolute
//!   positions);
//! - USB mass storage (sticks, card readers, USB disks): Bulk-Only Transport with SCSI
//!   commands ([`storage`]).
//!
//! The supervisor starts it with `mmio=<phys> len=<bytes>` and, when the kernel routed the
//! controller's message-signalled interrupt (MSI) to it, `irq=<line>`.
//!
//! One process owns the controller, so it serves its endpoints through one request queue
//! (the kernel queues the requests of all of them on the input endpoint):
//! - [`ENDPOINT_INPUT_DEV`]: `MSG_INPUT_READ` services the controller's event ring
//!   (finished interrupt transfers carry HID reports and hub status changes; port changes
//!   plug devices in and out) and returns the input since the last request as 8-byte
//!   records in that endpoint's window (see the protocol). The kernel's USB input task asks
//!   whenever the controller interrupts, and a few times a second regardless.
//! - [`ENDPOINT_USB_DISK`]: the block protocol of the disk drivers (`MSG_BLOCK_*`, 4 KiB
//!   blocks, data in that endpoint's window), with `args[3]` naming the USB disk (0, 1,
//!   ...); `MSG_BLOCK_LIST` describes the disks present (see the protocol).
//!
//! wave17 GB: input never waits for a disk. A USB stick may take seconds for a command (a
//! slow write, a cache flush, a transfer that times out and is recovered); while this driver
//! waits for the controller ([`Xhci::pause`], [`Xhci::nap`]) it also takes the requests that
//! arrive ([`Xhci::pump`]): input requests and the supervisor's heartbeat are answered at
//! once (the HID reports go on arriving through the event ring meanwhile), the others (a
//! disk request, the USB device protocol's) wait until the current request is done
//! ([`Xhci::deferred`]). The kernel wakes this driver's receive on its interrupt
//! (`NOTIFY_IRQ`), so a wait for the controller is as short as with `irq_wait`.
//!
//! Keyboard lights (wave 12, CK): the kernel's state comes with each `MSG_INPUT_READ`
//! (`args[0]`, [`INPUT_READ_LEDS`]); every boot keyboard whose lights show something else
//! gets the 1-byte output report in a HID `SET_REPORT` ([`Xhci::set_leds`]).
//!
//! Limits: keys do not auto-repeat in the Hydra console
//! (desktops repeat keys themselves); USB Attached SCSI (UAS) is not used (UAS disks also
//! offer Bulk-Only Transport, which is); LUN 0 only.

#![no_std]
#![no_main]

extern crate alloc;

mod hid;
mod hub;
mod identity; // wave16 GM
mod nest; // wave18 GB
mod ports; // wave15 GU
mod udesc; // wave16 GN
// w26-d: the printer class driver's interface rules (which printer interface it takes)
#[allow(dead_code)]
#[path = "../../usb-printer/src/class.rs"]
mod lpclass;
mod usbdev; // wave16 GN
#[allow(dead_code)] // (the kernel uses the rest: compat/linux/usbdevfs.rs)
mod isoch; // w28-s
mod xfer; // w28-s
mod storage;

use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

use hydra_rt::protocol::{ENDPOINT_INPUT_DEV, ENDPOINT_USB_DISK, INPUT_READ_LEDS, MSG_BLOCK_REPLY, MSG_INPUT_READ, MSG_INPUT_REPLY};
use hydra_rt::protocol::{MSG_SUPERVISOR_PING, MSG_SUPERVISOR_PONG, RECV_POLL}; // wave17 GB
use hydra_rt::protocol::ENDPOINT_USB_DEV; // wave16 GN
use hydra_rt::protocol::{USBDEV_SIGNAL_PLUG, USBDEV_SIGNAL_URB}; // w28-s
use hydra_rt::protocol::{MSG_POWER_REPLY, MSG_POWER_RESUME, MSG_POWER_SUSPEND}; // w26-p
use hydra_rt::{println, sys, Message, Server, WINDOW_SIZE};
use alloc::collections::VecDeque; // wave17 GB

hydra_rt::entry!(main);

// Capability registers
const CAP_CAPLENGTH: usize = 0x00;
const CAP_HCSPARAMS1: usize = 0x04;
const CAP_HCSPARAMS2: usize = 0x08;
const CAP_HCCPARAMS1: usize = 0x10;
const CAP_DBOFF: usize = 0x14;
const CAP_RTSOFF: usize = 0x18;

// Operational registers
const OP_USBCMD: usize = 0x00;
const OP_USBSTS: usize = 0x04;
const OP_CRCR: usize = 0x18;
const OP_DCBAAP: usize = 0x30;
const OP_CONFIG: usize = 0x38;
const OP_PORTSC: usize = 0x400;

const CMD_RS: u32 = 1 << 0;
const CMD_HCRST: u32 = 1 << 1;
const CMD_INTE: u32 = 1 << 2;
const STS_HCH: u32 = 1 << 0;
const STS_HSE: u32 = 1 << 2;
const STS_EINT: u32 = 1 << 3;
const STS_CNR: u32 = 1 << 11;
/// wave11 GG: host controller error (an internal error; the controller halted).
const STS_HCE: u32 = 1 << 12;

const PORT_CCS: u32 = 1 << 0;
const PORT_PED: u32 = 1 << 1;
const PORT_PR: u32 = 1 << 4;
const PORT_PP: u32 = 1 << 9;
const PORT_PRC: u32 = 1 << 21;
/// Connect status change (w23-u review 1: a stick pulled and plugged in again between two
/// looks at a powered-off port).
const PORT_CSC: u32 = 1 << 17;
/// The status-change bits (write 1 to clear): CSC, PEC, WRC, OCC, PRC, PLC, CEC.
const PORT_CHANGES: u32 = 0x00FE_0000;
/// Bits that must be written as 0 to leave a port as it is: PED (writing 1 disables the
/// port), PR, LWS, the change bits and WPR.
const PORT_WRITE_ZERO: u32 = PORT_PED | PORT_PR | (1 << 16) | PORT_CHANGES | (1 << 31);

// Interrupter 0 (runtime registers + 0x20)
const IR_IMAN: usize = 0x20;
const IR_IMOD: usize = 0x24;
const IR_ERSTSZ: usize = 0x28;
const IR_ERSTBA: usize = 0x30;
const IR_ERDP: usize = 0x38;
const IMAN_IP: u32 = 1 << 0;
const IMAN_IE: u32 = 1 << 1;
const ERDP_EHB: u64 = 1 << 3;

// TRB types
const TRB_NORMAL: u32 = 1;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_LINK: u32 = 6;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_DISABLE_SLOT: u32 = 10;
const TRB_ADDRESS_DEVICE: u32 = 11;
const TRB_CONFIGURE_EP: u32 = 12;
const TRB_EVALUATE_CONTEXT: u32 = 13;
const TRB_RESET_EP: u32 = 14;
const TRB_STOP_EP: u32 = 15;
const TRB_SET_TR_DEQUEUE: u32 = 16;
const TRB_EV_TRANSFER: u32 = 32;
const TRB_EV_COMMAND: u32 = 33;
const TRB_EV_PORT: u32 = 34;

const TRB_CH: u32 = 1 << 4;
const TRB_IOC: u32 = 1 << 5;
const TRB_IDT: u32 = 1 << 6;
const TRB_ISP: u32 = 1 << 2;

const CC_SUCCESS: u32 = 1;
const CC_SHORT_PACKET: u32 = 13;
const CC_STALL: u32 = 6;

/// TRBs per ring: one page of 16-byte TRBs, the last a link back to the start.
const RING_TRBS: usize = 256;
/// Interrupt transfers kept queued per HID endpoint.
const REPORTS_QUEUED: usize = 8;
/// Bytes per report buffer.
const REPORT_BUF: usize = 512;
/// Most devices handled (hubs and the devices behind them included).
const MAX_DEVICES: usize = 32;

const PAGE: usize = 4096;
/// wave12 CK: how long a keyboard has to take its lights (SET_REPORT, in an input request).
const SET_REPORT_MS: u64 = 150;
/// wave18 GB: the longest wait for a request between looks at the controller (ticks of 10 ms).
const IDLE_TICKS: u64 = 50;

/// wave18 GB: ticks spent serving requests nested in waits ([`Xhci::serve_nested`]), in all.
static NESTED_TICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// A time limit in milliseconds, measured with the 100 Hz uptime clock. wave18 GB: time spent
/// on nested requests while it runs does not count (review 1 M1: a command or transfer of the
/// waiting work timed out because a nested request took seconds).
struct Deadline(u64, u64);

impl Deadline {
    fn after_ms(ms: u64) -> Self {
        Self(sys::uptime_ticks() + ms.div_ceil(10) + 1, NESTED_TICKS.load(core::sync::atomic::Ordering::Relaxed))
    }
    fn expired(&self) -> bool {
        let nested = NESTED_TICKS.load(core::sync::atomic::Ordering::Relaxed).saturating_sub(self.1);
        sys::uptime_ticks() >= self.0 + nested
    }
}

/// Physically contiguous DMA memory.
#[derive(Clone, Copy)]
struct Dma {
    virt: *mut u8,
    phys: u64,
}

impl Dma {
    /// `pages` zeroed pages.
    fn alloc(pages: usize) -> Result<Self, &'static str> {
        let (virt, phys) = sys::dma_alloc(pages * PAGE).map_err(|_| "no DMA memory")?;
        unsafe { core::ptr::write_bytes(virt, 0, pages * PAGE) };
        Ok(Self { virt, phys })
    }

    /// The memory `off` bytes in.
    fn at(&self, off: usize) -> Dma {
        Dma { virt: unsafe { self.virt.add(off) }, phys: self.phys + off as u64 }
    }

    fn w32(&self, off: usize, v: u32) {
        unsafe { (self.virt.add(off) as *mut u32).write_volatile(v) }
    }

    fn r32(&self, off: usize) -> u32 {
        unsafe { (self.virt.add(off) as *const u32).read_volatile() }
    }

    fn w64(&self, off: usize, v: u64) {
        self.w32(off, v as u32);
        self.w32(off + 4, (v >> 32) as u32);
    }

    fn bytes(&self, off: usize, len: usize) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.virt.add(off), len) }
    }

    #[allow(clippy::mut_from_ref)]
    fn bytes_mut(&self, off: usize, len: usize) -> &mut [u8] {
        unsafe { core::slice::from_raw_parts_mut(self.virt.add(off), len) }
    }
}

/// A producer ring of TRBs (command ring or transfer ring) in one page.
struct Ring {
    mem: Dma,
    enq: usize,
    cycle: bool,
}

impl Ring {
    fn new(mem: Dma) -> Self {
        Self { mem, enq: 0, cycle: true }
    }

    /// Appends a TRB (its cycle bit written last, so the controller never sees half of
    /// it); returns its physical address, which the completion event names.
    fn push(&mut self, param: u64, status: u32, control: u32) -> u64 {
        let off = self.enq * 16;
        self.mem.w64(off, param);
        self.mem.w32(off + 8, status);
        fence(Ordering::SeqCst);
        self.mem.w32(off + 12, (control & !1) | self.cycle as u32);
        let at = self.mem.phys + off as u64;
        self.enq += 1;
        if self.enq == RING_TRBS - 1 {
            // Link back to the start, toggling the cycle state (TC); a TD that goes on
            // past the link keeps its chain through it (CH)
            let off = self.enq * 16;
            self.mem.w64(off, self.mem.phys);
            self.mem.w32(off + 8, 0);
            fence(Ordering::SeqCst);
            self.mem.w32(off + 12, TRB_LINK << 10 | (control & TRB_CH) | 1 << 1 | self.cycle as u32);
            self.cycle = !self.cycle;
            self.enq = 0;
        }
        at
    }

    /// Where the next TRB goes, with the cycle state (for Set TR Dequeue Pointer).
    fn dequeue_pointer(&self) -> u64 {
        self.mem.phys + (self.enq * 16) as u64 | self.cycle as u64
    }
}

/// What an interrupt IN endpoint is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HidKind {
    Keyboard,
    BootMouse,
    /// A pointer described by its report descriptor.
    Pointer,
    /// A hub's status change endpoint (a bitmap of the ports that changed).
    HubStatus,
}

/// One interrupt IN endpoint (a HID interface's, or a hub's) and its state.
struct HidIf {
    kind: HidKind,
    dci: u32,
    ring: Ring,
    /// Report buffers, [`REPORTS_QUEUED`] of [`REPORT_BUF`] bytes.
    bufs: Dma,
    /// The TRB address queued for each buffer.
    queued: [u64; REPORTS_QUEUED],
    report_len: usize,
    layout: Option<hid::Layout>,
    prev_keys: [u8; 8],
    failed: bool,
    /// wave12 CK: the interface number (a keyboard's `SET_REPORT` names it).
    iface: u8,
    /// wave12 CK: the lights last sent to this keyboard (`None`: nothing yet, so a keyboard
    /// plugged in, or a restarted driver, gets the current state).
    leds_sent: Option<u8>,
    /// wave12 CK: media keys (the consumer page) in this interface's reports, and those down.
    consumer: Option<hid::Consumer>,
    prev_consumer: Vec<u16>,
}

/// A device in a slot.
struct Device {
    slot: u32,
    /// Root port it is reached through (1-based).
    port: u32,
    /// Route string: the hub port at each tier below the root port, 4 bits each (0 for a
    /// device on a root port).
    route: u32,
    /// Hubs between it and the root port.
    depth: u32,
    speed: u32,
    /// Slot of the hub it is attached to (0: a root port) and the hub's port.
    parent: u32,
    parent_port: u32,
    /// Transaction translator for a low or full speed device behind a high speed hub:
    /// the hub's slot and port (0: none).
    tt_slot: u32,
    tt_port: u32,
    /// Output device context, input context, EP0 ring, control buffer (one page each).
    mem: Dma,
    ep0: Ring,
    hids: Vec<HidIf>,
    /// Hub state, if it is a hub.
    hub: Option<hub::Hub>,
    /// Mass storage state, if it is a USB disk.
    msd: Option<storage::Msd>,
    /// Vendor and product IDs.
    vendor: u16,
    product: u16,
    // wave16 GN begin: the USB device protocol (`usbdev.rs`)
    /// Its handle there (0: not set up yet).
    handle: u32,
    /// Driven here (hub, HID, disk): not claimable.
    internal: bool,
    /// The configuration set (0: none), how many the device has, class/subclass/protocol,
    /// bcdDevice.
    cur_config: u8,
    num_configs: u8,
    dclass: [u8; 3],
    bcd: u16,
    /// Interfaces other drivers claimed.
    claims: Vec<usbdev::Claim>,
    // wave16 GN end
    /// w24-t: its functions (first configuration, alternate settings 0).
    funcs: Vec<udesc::Func>,
    /// w28-s review 1: the interfaces driven here (a composite device's HID ones; all of a
    /// hub's or a disk's): never claimable by other drivers.
    native: Vec<u8>,
}

const DEV_OUT_CTX: usize = 0;
const DEV_IN_CTX: usize = PAGE;
const DEV_EP0_RING: usize = 2 * PAGE;
const DEV_CTL_BUF: usize = 3 * PAGE;
const DEV_PAGES: usize = 4;

/// A completed command: its TRB, completion code, slot.
#[derive(Clone, Copy)]
struct CmdDone {
    trb: u64,
    code: u32,
    slot: u32,
}

/// A completed transfer: slot, endpoint, TRB, completion code, bytes not transferred.
#[derive(Clone, Copy)]
struct XferDone {
    slot: u32,
    dci: u32,
    trb: u64,
    code: u32,
    residual: u32,
}

/// The controller.
struct Xhci {
    cap: *mut u8,
    op: *mut u8,
    rt: *mut u8,
    db: *mut u8,
    irq: Option<u8>,
    max_slots: u32,
    max_ports: u32,
    /// Context size: 32 or 64 bytes (HCCPARAMS1.CSZ).
    ctx: usize,
    /// DCBAA, command ring, event ring, event ring segment table (a page each).
    mem: Dma,
    cmd: Ring,
    ev_deq: usize,
    ev_cycle: bool,
    devices: Vec<Device>,
    /// wave18 GB: finished commands not yet looked at (a nested request's commands finish
    /// while the work it is nested in waits for its own: each waits for its TRB).
    cmds_done: Vec<CmdDone>,
    /// wave18 GB: the commands being waited for (a nested request's command inside another's
    /// wait): completions of any other command are stale (review 1 L1: one that timed out
    /// could match a later command at the same TRB once the command ring wrapped).
    cmd_waits: Vec<u64>,
    /// wave18 GB: finished transfers on default (control) endpoints, of any slot.
    ep0_done: Vec<XferDone>,
    /// Finished bulk transfers (USB disks) not yet looked at.
    bulk_done: Vec<XferDone>,
    /// Root ports with a status change to look at.
    port_changes: Vec<u32>,
    /// w23-u: disks to "power off" (`MSG_BLOCK_EJECT`), by slot: done between requests.
    eject_pending: Vec<u32>,
    /// w23-u: root ports disabled by such a power-off: their device is not set up again
    /// until it is unplugged (the port reports nothing connected).
    ejected_ports: Vec<u32>,
    /// Hubs (by slot) whose status change endpoint reported something.
    hub_changes: Vec<u32>,
    /// Input records not yet collected.
    out: Vec<[u8; 8]>,
    /// USB disks by number: the slot of the device (0: none).
    disks: [u32; storage::MAX_DISKS],
    /// Counts disk attachments (each disk records the value it got).
    disk_generation: u32,
    /// Where the pool is, if on a USB disk (`hydra_rt::blockunits`).
    units: hydra_rt::blockunits::Units,
    /// Generation of the pool's disk when it was chosen.
    pool_generation: u32,
    /// w25-l review: the pool's partition on a live stick (`live` word): a live stick pulled
    /// and put back gets its pool view again (`Xhci::readopt_pool`, `identity::may_readopt`).
    pool_part: Option<crate::identity::PoolStick>,
    // wave15 GU begin
    /// The Supported Protocol capabilities (which root ports are USB 3).
    protos: Vec<ports::Protocol>,
    /// Warm resets each root port may still have (index: port; refilled when a device
    /// connects there).
    warm_left: [u8; 256],
    /// Root ports that lost their device during setup ("disconnected during the reset"):
    /// looked at again until the deadline, and at most [`LOST_TRIES`] times.
    lost: Vec<(u32, Deadline, u8)>,
    /// Root ports lost during the first look (the settle wait waits for as many devices).
    lost_at_start: usize,
    // wave15 GU end
    /// wave16 GN: the USB device protocol's state (`usbdev.rs`).
    udev: usbdev::UsbDevState,
    // wave16 GM begin
    /// Serving requests (start-up is over): port changes are logged, the ports are looked at
    /// periodically.
    ready: bool,
    /// When the root ports are looked at next ([`Xhci::poll_ports`]).
    port_poll: Deadline,
    /// Failed setups of the device on each root port (index: port; cleared when it leaves).
    attach_fail: [u8; 256],
    /// Uptime tick from which each root port may get a warm reset again once its own are
    /// spent (see `ports::WARM_REFILL_MS`).
    warm_next: [u64; 256],
    /// The PORTSC value last logged for each root port.
    logged_sc: [u32; 256],
    // wave16 GM end
    // wave17 GB begin: requests taken while waiting (see the module documentation)
    /// Serving (the endpoints are registered): waits take requests too.
    serving: bool,
    /// Answering an input request or a heartbeat taken during a wait (no waits in it).
    pumping: bool,
    /// Requests taken during a wait that are served after the current one, in order.
    deferred: VecDeque<(u64, Message)>,
    // wave18 GB begin: requests served inside waits (`nest.rs`)
    /// What the driver is doing (what its waits are part of).
    work: nest::Work,
    /// The device slot that work uses (0: none).
    busy_slot: u32,
    /// Serving a request inside a wait (its own waits answer only input and heartbeats).
    nested: bool,
    /// The disk endpoint's window.
    disk_window: Option<*mut u8>,
    /// Requests served inside waits (for the log).
    nested_served: u64,
    // wave18 GB end
    /// The input endpoint's window (the records of an input request).
    input_window: *mut u8,
    /// Keyboard lights asked for by an input request answered during a wait (sent with the
    /// next input request served normally: a SET_REPORT needs the control endpoint).
    leds_pending: Option<u8>,
    /// Input requests answered during waits (for the log).
    pumped: u64,
    // wave17 GB end
    /// wave18 GB: test word `slowsetup=MS` (QEMU's `opt/hydra/usb-test`): a USB disk set up
    /// after start-up waits this long before its first SCSI command, as a stick slow to answer.
    test_setup_ms: u64,
    /// w26-p: halted for a system sleep (no register is touched until the resume)
    asleep: bool,
    /// w26-d: boot word `nousblp` (the kernel passes it on): no printer class driver runs,
    /// so a printer's HID and storage interfaces are driven here as any device's.
    nousblp: bool,
}

// wave15 GU begin
/// How often a root port that lost its device during setup is set up again.
const LOST_TRIES: u8 = 3;
/// How long such a port is watched for its device after the loss (normal operation; at
/// start the settle wait, [`ports::SETTLE_MS`], is used).
const LOST_WATCH_MS: u64 = 5000;
// wave15 GU end

const MEM_DCBAA: usize = 0;
const MEM_CMD_RING: usize = PAGE;
const MEM_EVENT_RING: usize = 2 * PAGE;
const MEM_ERST: usize = 3 * PAGE;
const MEM_PAGES: usize = 4;

/// Reads a 32-bit register.
fn rd(base: *mut u8, off: usize) -> u32 {
    unsafe { (base.add(off) as *const u32).read_volatile() }
}

/// Writes a 32-bit register.
fn wr(base: *mut u8, off: usize, v: u32) {
    unsafe { (base.add(off) as *mut u32).write_volatile(v) }
}

/// Writes a 64-bit register as two 32-bit halves, low first (allowed by the spec, and
/// what controllers without 64-bit register access need).
fn wr64(base: *mut u8, off: usize, v: u64) {
    wr(base, off, v as u32);
    wr(base, off + 4, (v >> 32) as u32);
}

/// Where a device sits, for the log: `port 3` or `port 3.2.1` (root port, then hub ports).
struct Location(u32, u32, u32);

impl core::fmt::Display for Location {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        write!(f, "port {}", self.0)?;
        for tier in 0..self.2 {
            write!(f, ".{}", (self.1 >> (4 * tier)) & 0xF)?;
        }
        Ok(())
    }
}

impl Xhci {
    fn portsc(&self, port: u32) -> u32 {
        rd(self.op, OP_PORTSC + (port as usize - 1) * 0x10)
    }

    fn set_portsc(&self, port: u32, v: u32) {
        wr(self.op, OP_PORTSC + (port as usize - 1) * 0x10, v)
    }

    /// Device `di`'s location, for the log.
    fn loc(&self, di: usize) -> Location {
        let d = &self.devices[di];
        Location(d.port, d.route, d.depth)
    }

    /// The device in `slot`.
    fn dev_of_slot(&self, slot: u32) -> Option<usize> {
        self.devices.iter().position(|d| d.slot == slot)
    }

    /// Takes the controller from the firmware (USB Legacy Support capability): the
    /// firmware may be emulating a PS/2 keyboard with it through SMIs.
    fn bios_handoff(&self) {
        let hcc = rd(self.cap, CAP_HCCPARAMS1);
        let mut off = ((hcc >> 16) as usize) * 4;
        for _ in 0..64 {
            if off == 0 {
                return;
            }
            let v = rd(self.cap, off);
            if v & 0xFF == 1 {
                if v & (1 << 16) != 0 {
                    wr(self.cap, off, v | 1 << 24); // OS owned semaphore
                    let d = Deadline::after_ms(1000);
                    while rd(self.cap, off) & (1 << 16) != 0 && !d.expired() {
                        sys::sleep_ms(5);
                    }
                    if rd(self.cap, off) & (1 << 16) != 0 {
                        println!("[usb-driver] the firmware did not release the controller; taking it anyway");
                        wr(self.cap, off, (rd(self.cap, off) & !(1 << 16)) | 1 << 24);
                    }
                } else {
                    wr(self.cap, off, v | 1 << 24);
                }
                // No more SMIs on USB events; clear the ones pending (write 1 to clear)
                let ctl = rd(self.cap, off + 4);
                wr(self.cap, off + 4, (ctl & !0x0000_E011) | 0xE000_0000);
                return;
            }
            let next = ((v >> 8) & 0xFF) as usize;
            off = if next == 0 { 0 } else { off + next * 4 };
        }
    }

    /// Stops and resets the controller.
    fn reset(&self) -> Result<(), &'static str> {
        wr(self.op, OP_USBCMD, rd(self.op, OP_USBCMD) & !(CMD_RS | CMD_INTE));
        let d = Deadline::after_ms(100);
        while rd(self.op, OP_USBSTS) & STS_HCH == 0 {
            if d.expired() {
                return Err("the controller does not halt");
            }
            sys::sleep_ms(1);
        }
        wr(self.op, OP_USBCMD, CMD_HCRST);
        // Some Intel controllers must not be read for a moment after the reset starts
        sys::sleep_ms(10);
        let d = Deadline::after_ms(1000);
        while rd(self.op, OP_USBCMD) & CMD_HCRST != 0 || rd(self.op, OP_USBSTS) & STS_CNR != 0 {
            if d.expired() {
                return Err("the controller reset does not finish");
            }
            sys::sleep_ms(1);
        }
        Ok(())
    }

    /// Sets up the data structures and starts the controller.
    fn start(&mut self) -> Result<(), &'static str> {
        let slots = self.max_slots.min(MAX_DEVICES as u32 + 1);
        wr(self.op, OP_CONFIG, (rd(self.op, OP_CONFIG) & !0xFF) | slots);
        // Scratchpad buffers: memory the controller keeps its own state in (none in QEMU;
        // real controllers ask for some and fail without them)
        let p2 = rd(self.cap, CAP_HCSPARAMS2);
        let scratch = ((p2 >> 21) & 0x1F) << 5 | (p2 >> 27) & 0x1F;
        if scratch > 0 {
            let arr = Dma::alloc(1)?;
            let pages = Dma::alloc(scratch as usize)?;
            for i in 0..scratch as usize {
                arr.w64(i * 8, pages.phys + (i * PAGE) as u64);
            }
            self.mem.w64(MEM_DCBAA, arr.phys);
        }
        wr64(self.op, OP_DCBAAP, self.mem.phys + MEM_DCBAA as u64);
        wr64(self.op, OP_CRCR, self.cmd.mem.phys | 1);
        // One event ring segment
        let erst = self.mem.at(MEM_ERST);
        erst.w64(0, self.mem.phys + MEM_EVENT_RING as u64);
        erst.w32(8, RING_TRBS as u32);
        wr(self.rt, IR_ERSTSZ, 1);
        wr64(self.rt, IR_ERDP, self.mem.phys + MEM_EVENT_RING as u64);
        wr64(self.rt, IR_ERSTBA, erst.phys);
        // At most one interrupt per 40 us (in 250 ns units), as Linux
        wr(self.rt, IR_IMOD, 160);
        wr(self.rt, IR_IMAN, IMAN_IP | if self.irq.is_some() { IMAN_IE } else { 0 });
        wr(self.op, OP_USBSTS, STS_EINT | STS_HSE);
        wr(self.op, OP_USBCMD, CMD_RS | if self.irq.is_some() { CMD_INTE } else { 0 });
        let d = Deadline::after_ms(100);
        while rd(self.op, OP_USBSTS) & STS_HCH != 0 {
            if d.expired() {
                return Err("the controller does not start");
            }
            sys::sleep_ms(1);
        }
        // Port power, where software controls it (HCCPARAMS1.PPC)
        if rd(self.cap, CAP_HCCPARAMS1) & (1 << 3) != 0 {
            for port in 1..=self.max_ports {
                let sc = self.portsc(port);
                if sc & PORT_PP == 0 {
                    self.set_portsc(port, (sc & !PORT_WRITE_ZERO) | PORT_PP);
                }
            }
            sys::sleep_ms(20);
        }
        Ok(())
    }

    fn ring_doorbell(&self, slot: u32, target: u32) {
        fence(Ordering::SeqCst);
        wr(self.db, slot as usize * 4, target);
    }

    /// Takes every event the controller posted; transfer events of HID endpoints become
    /// input records at once.
    fn drain_events(&mut self) {
        let ring = self.mem.at(MEM_EVENT_RING);
        let mut any = false;
        loop {
            let off = self.ev_deq * 16;
            let control = ring.r32(off + 12);
            if (control & 1 != 0) != self.ev_cycle {
                break;
            }
            let param = ring.r32(off) as u64 | (ring.r32(off + 4) as u64) << 32;
            let status = ring.r32(off + 8);
            self.ev_deq += 1;
            if self.ev_deq == RING_TRBS {
                self.ev_deq = 0;
                self.ev_cycle = !self.ev_cycle;
            }
            any = true;
            let code = status >> 24;
            let slot = control >> 24;
            match (control >> 10) & 0x3F {
                TRB_EV_COMMAND => {
                    // (wave18 GB: kept until their command's wait takes them; the oldest of a
                    // command that timed out goes)
                    if self.cmds_done.len() >= 32 {
                        self.cmds_done.remove(0);
                    }
                    self.cmds_done.push(CmdDone { trb: param, code, slot });
                }
                TRB_EV_TRANSFER => {
                    let dci = (control >> 16) & 0x1F;
                    let x = XferDone { slot, dci, trb: param, code, residual: status & 0xFF_FFFF };
                    if dci == 1 {
                        if self.ep0_done.len() >= 64 {
                            self.ep0_done.remove(0);
                        }
                        self.ep0_done.push(x); // wave18 GB
                    } else if self.is_usbdev_ep(slot, dci) {
                        self.usbdev_xfer(slot, dci, param, code, status & 0xFF_FFFF); // wave16 GN
                    } else if self.is_bulk(slot, dci) {
                        // Kept short: a disk waits for one transfer at a time (wave18 GB: two
                        // disks may wait at once, one of them nested)
                        if self.bulk_done.len() >= 256 {
                            self.bulk_done.remove(0);
                        }
                        self.bulk_done.push(x);
                    } else {
                        self.hid_report(slot, dci, param, code, status & 0xFF_FFFF);
                    }
                }
                TRB_EV_PORT => {
                    let port = (param >> 24) as u32 & 0xFF;
                    if !self.port_changes.contains(&port) {
                        self.port_changes.push(port);
                    }
                }
                _ => {}
            }
        }
        // Acknowledge: the dequeue pointer (clearing Event Handler Busy), then the
        // interrupt pending flags (write 1 to clear)
        if any {
            wr64(self.rt, IR_ERDP, (ring.phys + (self.ev_deq * 16) as u64) | ERDP_EHB);
        }
        wr(self.rt, IR_IMAN, rd(self.rt, IR_IMAN) | IMAN_IP);
        wr(self.op, OP_USBSTS, STS_EINT);
        self.kernel_doorbell();
    }

    /// w28-s: the kernel's doorbell: transfers of xfer.rs finished, devices came or went.
    /// Rung at the end of the controller's events and after each `background` pass (its
    /// port changes, handled after the events, may add or remove devices).
    fn kernel_doorbell(&mut self) {
        let bits = if core::mem::take(&mut self.udev.xfer_signal) { USBDEV_SIGNAL_URB } else { 0 } | if self.ready && core::mem::take(&mut self.udev.plug_signal) { USBDEV_SIGNAL_PLUG } else { 0 };
        if bits != 0 {
            sys::svc_signal(ENDPOINT_USB_DEV, bits);
        }
    }

    /// Whether endpoint `dci` of `slot` is a USB disk's bulk endpoint.
    fn is_bulk(&self, slot: u32, dci: u32) -> bool {
        self.devices.iter().any(|d| d.slot == slot && d.msd.as_ref().is_some_and(|m| m.dci_in == dci || m.dci_out == dci))
    }

    /// Waits for the next event or 10 ms: the interrupt if there is one, else a sleep.
    /// wave17 GB: while serving, requests that arrive meanwhile are taken ([`Xhci::pump`]).
    fn pause(&mut self) {
        if self.serving && !self.pumping {
            self.pump();
            return;
        }
        match self.irq {
            Some(irq) => {
                let _ = sys::irq_wait(irq, 1);
            }
            None => sys::sleep_ms(1),
        }
    }

    // wave17 GB begin
    /// [`Xhci::pause`] while serving: waits at most 10 ms for the controller's interrupt (the
    /// kernel raises `NOTIFY_IRQ` for this driver's receive) or a request. An input request
    /// or a heartbeat is answered at once; any other request waits in [`Xhci::deferred`].
    fn pump(&mut self) {
        // wave18 GB: a request kept earlier that may be served inside this wait now (the work
        // that held it back is over, and this one does not hold it back)
        if !self.nested {
            if let Some(i) = self.deferred.iter().position(|(_, m)| self.take_of(m) == nest::Take::Nested) {
                if let Some((id, msg)) = self.deferred.remove(i) {
                    self.serve_nested(id, msg);
                    return;
                }
            }
        }
        // The line is unmasked first: its next interrupt ends the receive below (an event the
        // caller has not seen yet raised one before, whose notification is still pending)
        // (review 1: without an interrupt only a look: the event ring is looked at again
        // after a yield, not after a whole tick of 10 ms)
        let wait = match self.irq {
            Some(irq) => {
                let _ = sys::irq_ack(irq);
                1
            }
            None => RECV_POLL,
        };
        let Ok((id, msg)) = sys::svc_recv_notify(ENDPOINT_INPUT_DEV, wait) else { return };
        if id == 0 {
            if self.irq.is_none() {
                sys::yield_now();
            }
            return; // the interrupt, or 10 ms
        }
        let label = msg.label as u32;
        match self.take_of(&msg) {
            nest::Take::Now => {
                self.pumping = true;
                if label == MSG_SUPERVISOR_PING {
                    let _ = sys::svc_reply(ENDPOINT_INPUT_DEV, id, &Message::new(MSG_SUPERVISOR_PONG as u64, [msg.args[0], 1, 0, 0]));
                } else {
                    // The reports that came since the caller last looked
                    self.drain_events();
                    let reply = self.input_reply(&msg);
                    let _ = sys::svc_reply(ENDPOINT_INPUT_DEV, id, &reply);
                    self.pumped += 1;
                }
                self.pumping = false;
            }
            nest::Take::Nested => self.serve_nested(id, msg), // wave18 GB
            nest::Take::Later => self.deferred.push_back((id, msg)),
        }
    }

    // wave18 GB begin: requests served inside waits (`nest.rs`)
    /// What a wait does with request `msg` now.
    fn take_of(&self, msg: &Message) -> nest::Take {
        let class = nest::class(msg.label as u32, MSG_INPUT_READ, MSG_SUPERVISOR_PING);
        let target = self.target_slot(msg);
        let hub = target.is_some_and(|s| self.dev_of_slot(s).is_some_and(|di| self.devices[di].hub.is_some()));
        nest::take(self.work, self.nested, class, nest::conflicts(self.busy_slot, target, hub))
    }

    /// The device slot request `msg` is for: `None` when it names none (a list, the events, a
    /// poll of the caller's claims), `Some(0)` when the device it names is not there.
    fn target_slot(&self, msg: &Message) -> Option<u32> {
        let label = msg.label as u32;
        match nest::class(label, MSG_INPUT_READ, MSG_SUPERVISOR_PING) {
            nest::Class::Disk => {
                if label == hydra_rt::protocol::MSG_BLOCK_LIST {
                    return None;
                }
                let word = if label == hydra_rt::protocol::MSG_BLOCK_READV { msg.args[1] } else { msg.args[3] };
                let (unit, _) = identity::split_unit(word);
                let disk = if unit == 0 { self.pool_disk() } else { Some((unit - 1) as usize) };
                Some(disk.and_then(|d| self.disks.get(d).copied()).unwrap_or(0))
            }
            nest::Class::UsbDev => self.usbdev_target(msg),
            _ => None,
        }
    }

    /// Serves `msg` inside the current wait, then goes back to it.
    fn serve_nested(&mut self, id: u64, msg: Message) {
        self.nested = true;
        self.nested_served += 1;
        let t0 = sys::uptime_ticks();
        self.serve(id, msg);
        // (the waiting work's deadlines are moved on by as long: review 1 M1)
        NESTED_TICKS.fetch_add(sys::uptime_ticks().saturating_sub(t0), core::sync::atomic::Ordering::Relaxed);
        self.nested = false;
    }

    /// Serves one request (input, heartbeat, disk, USB device protocol) and replies. The
    /// driver's own work (port changes, set-ups) is not done here but between requests
    /// ([`Xhci::background`]): a request never waits for another device's set-up.
    fn serve(&mut self, id: u64, msg: Message) {
        let label = msg.label as u32;
        // w26-p begin: system sleep
        if let Some(reply) = self.power_request(&msg) {
            let _ = sys::svc_reply(ENDPOINT_INPUT_DEV, id, &reply);
            return;
        }
        // w26-p end
        let class = nest::class(label, MSG_INPUT_READ, MSG_SUPERVISOR_PING);
        let before = (self.work, self.busy_slot);
        self.work = nest::Work::Request(class);
        self.busy_slot = self.target_slot(&msg).unwrap_or(0);
        let reply = match class {
            nest::Class::Heartbeat => Message::new(MSG_SUPERVISOR_PONG as u64, [msg.args[0], 1, 0, 0]),
            nest::Class::Input => {
                self.drain_events();
                // wave12 CK: the keyboard lights the kernel keeps (also those asked for by an
                // input request answered during a wait)
                if msg.args[0] & INPUT_READ_LEDS != 0 {
                    self.leds_pending = Some(msg.args[0] as u8 & 7);
                }
                if let Some(leds) = self.leds_pending.take() {
                    self.set_leds(leds);
                }
                if let Some(irq) = self.irq {
                    let _ = sys::irq_ack(irq);
                }
                self.input_reply(&msg)
            }
            nest::Class::Disk => match self.disk_window {
                None => Message::new(MSG_BLOCK_REPLY as u64, [(-19i64) as u64, 0, 0, 0]),
                Some(w) => {
                    let window = unsafe { core::slice::from_raw_parts_mut(w, WINDOW_SIZE) };
                    let reply = self.block_request(&msg, window);
                    if let Some(irq) = self.irq {
                        let _ = sys::irq_ack(irq);
                    }
                    reply
                }
            },
            // wave16 GN: the USB device protocol
            nest::Class::UsbDev => self.usbdev_request(&msg),
            nest::Class::Other => Message::new(MSG_INPUT_REPLY as u64, [(-38i64) as u64, 0, 0, 0]),
        };
        (self.work, self.busy_slot) = before;
        let _ = sys::svc_reply(ENDPOINT_INPUT_DEV, id, &reply);
    }

    /// The driver's own work between requests: the controller's state, plugged and unplugged
    /// devices (a set-up may take seconds: requests that arrive meanwhile are served inside
    /// its waits), failed interrupt endpoints restarted.
    fn background(&mut self) {
        if self.asleep {
            return; // w26-p: halted for a system sleep
        }
        let before = (self.work, self.busy_slot);
        self.work = nest::Work::Background;
        self.busy_slot = 0;
        self.housekeeping();
        (self.work, self.busy_slot) = before;
    }
    // wave18 GB end

    // w26-p begin: system sleep (docs/sleep-power.md)
    /// A sleep message, or any request while halted for a sleep: the reply, or `None` when
    /// the request is served as usual. A request while asleep waits until the machine is
    /// back (the kernel holds the other drivers meanwhile), then the controller runs again if
    /// it kept its state (no S3: `nos3`); after S3 it was reset: the request fails (-11, the
    /// caller retries) until the kernel's resume, which this driver answers with a failure so
    /// that it is started afresh (a full new enumeration).
    fn power_request(&mut self, msg: &Message) -> Option<Message> {
        let label = msg.label as u32;
        if label == MSG_POWER_SUSPEND {
            if msg.args[0] == 1 {
                println!("[usb-driver] suspend refused (test switch)");
                return Some(Message::new(MSG_POWER_REPLY as u64, [(-16i64) as u64, 0, 0, 0]));
            }
            let r = self.halt();
            if r == 0 {
                self.asleep = true;
            }
            return Some(Message::new(MSG_POWER_REPLY as u64, [r as u64, 0, 0, 0]));
        }
        if label == MSG_POWER_RESUME {
            let r = if !self.asleep || self.wake() { 0i64 } else { -5 };
            return Some(Message::new(MSG_POWER_REPLY as u64, [r as u64, 0, 0, 0]));
        }
        if !self.asleep {
            return None;
        }
        if label == MSG_SUPERVISOR_PING {
            return Some(Message::new(MSG_SUPERVISOR_PONG as u64, [msg.args[0], 1, 0, 0]));
        }
        sys::power_wait();
        if self.wake() {
            return None;
        }
        let reply_label = if nest::class(label, MSG_INPUT_READ, MSG_SUPERVISOR_PING) == nest::Class::Disk { MSG_BLOCK_REPLY } else { MSG_INPUT_REPLY };
        Some(Message::new(reply_label as u64, [(-11i64) as u64, 0, 0, 0]))
    }

    /// Stops the controller (no DMA after this): 0, or -5 if it does not halt.
    fn halt(&mut self) -> i64 {
        self.drain_events();
        wr(self.op, OP_USBCMD, rd(self.op, OP_USBCMD) & !(CMD_RS | CMD_INTE));
        let d = Deadline::after_ms(100);
        while rd(self.op, OP_USBSTS) & STS_HCH == 0 {
            if d.expired() {
                println!("[usb-driver] suspend: the controller does not halt");
                wr(self.op, OP_USBCMD, rd(self.op, OP_USBCMD) | CMD_RS | if self.irq.is_some() { CMD_INTE } else { 0 });
                return -5;
            }
            sys::sleep_ms(1);
        }
        println!("[usb-driver] suspended: controller halted");
        0
    }

    /// Runs the controller again if it kept its state (the device context array is still
    /// set); false after a reset (S3).
    fn wake(&mut self) -> bool {
        let want = self.mem.phys + MEM_DCBAA as u64;
        let lo = rd(self.op, OP_DCBAAP) as u64;
        let hi = rd(self.op, OP_DCBAAP + 4) as u64;
        if lo | hi << 32 != want {
            return false;
        }
        wr(self.op, OP_USBSTS, STS_EINT | STS_HSE);
        wr(self.op, OP_USBCMD, rd(self.op, OP_USBCMD) | CMD_RS | if self.irq.is_some() { CMD_INTE } else { 0 });
        let d = Deadline::after_ms(100);
        while rd(self.op, OP_USBSTS) & STS_HCH != 0 {
            if d.expired() {
                return false;
            }
            sys::sleep_ms(1);
        }
        self.asleep = false;
        println!("[usb-driver] resumed: controller running");
        true
    }
    // w26-p end

    /// Waits `ms` milliseconds; while serving, input requests are answered meanwhile.
    fn nap(&mut self, ms: u64) {
        if !self.serving || self.pumping {
            sys::sleep_ms(ms);
            return;
        }
        let d = Deadline::after_ms(ms);
        let mut looks = 0u32;
        while !d.expired() {
            self.drain_events();
            self.pump();
            // (without an interrupt the pump only looks, and yields: a wait that sleeps, not
            // spins; review 2: as the kernel's window wait, yielding first, and a tick of
            // 10 ms at a time only after a while)
            looks += 1;
            if self.irq.is_none() && looks > 256 {
                sys::sleep_ms(1);
            }
        }
    }

    /// The answer to an input request: the records collected since the last one (into the
    /// input window). Keyboard lights it asks for are noted ([`Xhci::leds_pending`]).
    fn input_reply(&mut self, msg: &Message) -> Message {
        if msg.args[0] & INPUT_READ_LEDS != 0 {
            self.leds_pending = Some(msg.args[0] as u8 & 7);
        }
        let n = self.out.len().min(WINDOW_SIZE / 8);
        if !self.input_window.is_null() {
            let w = unsafe { core::slice::from_raw_parts_mut(self.input_window, WINDOW_SIZE) };
            for (i, r) in self.out.drain(..n).enumerate() {
                w[i * 8..i * 8 + 8].copy_from_slice(&r);
            }
        }
        // wave16 GM: args[3] = 1 + the disk generation: the kernel looks at the USB disks
        // again when it changes (a disk plugged in or pulled out)
        Message::new(MSG_INPUT_REPLY as u64, [0, n as u64, self.devices.len() as u64, 1 + self.disk_generation as u64])
    }
    // wave17 GB end

    /// Issues a command and waits for its completion; returns the slot it reports.
    fn command(&mut self, param: u64, control: u32, ms: u64) -> Result<u32, &'static str> {
        self.command_code(param, control, ms).and_then(|(code, slot)| {
            if code == CC_SUCCESS {
                Ok(slot)
            } else {
                println!("[usb-driver] command {} failed: completion code {}", (control >> 10) & 0x3F, code);
                Err("command failed")
            }
        })
    }

    /// Issues a command and waits for its completion; returns its completion code and slot.
    fn command_code(&mut self, param: u64, control: u32, ms: u64) -> Result<(u32, u32), &'static str> {
        // wave18 GB: completions no wait is for are stale (review 1 L1)
        let waits = core::mem::take(&mut self.cmd_waits);
        self.cmds_done.retain(|c| waits.contains(&c.trb));
        self.cmd_waits = waits;
        let trb = self.cmd.push(param, 0, control);
        self.cmd_waits.push(trb);
        let r = self.command_wait(trb, ms);
        if let Some(i) = self.cmd_waits.iter().rposition(|&t| t == trb) {
            self.cmd_waits.remove(i);
        }
        r
    }

    /// The wait of [`Xhci::command_code`] for the command at `trb`.
    fn command_wait(&mut self, trb: u64, ms: u64) -> Result<(u32, u32), &'static str> {
        self.ring_doorbell(0, 0);
        let d = Deadline::after_ms(ms);
        loop {
            self.drain_events();
            // (wave18 GB: by its TRB: a nested request's commands finish in between)
            if let Some(i) = self.cmds_done.iter().position(|c| c.trb == trb) {
                let c = self.cmds_done.remove(i);
                return Ok((c.code, c.slot));
            }
            if rd(self.op, OP_USBSTS) & STS_HSE != 0 {
                return Err("host system error");
            }
            if d.expired() {
                return Err("command timed out");
            }
            self.pause();
        }
    }

    /// A control transfer on device `di`'s default endpoint; returns the bytes moved. The
    /// data is in the device's control buffer.
    fn control(&mut self, di: usize, req_type: u8, req: u8, value: u16, index: u16, len: u16) -> Result<usize, &'static str> {
        self.control_ms(di, req_type, req, value, index, len, 2000)
    }

    /// [`Xhci::control`] with a deadline of `ms` milliseconds (wave12 CK: the keyboard
    /// lights' SET_REPORT runs inside an input request and must not stall input for long).
    #[allow(clippy::too_many_arguments)]
    fn control_ms(&mut self, di: usize, req_type: u8, req: u8, value: u16, index: u16, len: u16, ms: u64) -> Result<usize, &'static str> {
        let buf = self.devices[di].mem.phys + DEV_CTL_BUF as u64;
        self.control_buf(di, req_type, req, value, index, len, ms, buf)
    }

    /// w30-u: [`Xhci::control_ms`] with the data stage at physical address `buf` (`len`
    /// bytes there, crossing no 64 KiB boundary: one TRB).
    #[allow(clippy::too_many_arguments)]
    fn control_buf(&mut self, di: usize, req_type: u8, req: u8, value: u16, index: u16, len: u16, ms: u64, buf: u64) -> Result<usize, &'static str> {
        let setup = req_type as u64 | (req as u64) << 8 | (value as u64) << 16 | (index as u64) << 32 | (len as u64) << 48;
        let input = req_type & 0x80 != 0;
        let slot = self.devices[di].slot;
        let ep0 = &mut self.devices[di].ep0;
        // Transfer type: 3 IN data stage, 2 OUT data stage, 0 none
        let trt = if len == 0 { 0 } else if input { 3 } else { 2 };
        ep0.push(setup, 8, TRB_SETUP << 10 | TRB_IDT | trt << 16);
        if len > 0 {
            // ISP: a short data stage reports its length (an event of its own)
            ep0.push(buf, len as u32, TRB_DATA << 10 | TRB_ISP | (input as u32) << 16);
        }
        // The status stage goes the other way (IN when there is no data stage)
        let status_in = len == 0 || !input;
        let trb = ep0.push(0, 0, TRB_STATUS << 10 | TRB_IOC | (status_in as u32) << 16);
        // (wave18 GB: this slot's completions only: another device's control transfer, nested
        // in this one's wait, finishes in between)
        self.ep0_done.retain(|x| x.slot != slot);
        self.ring_doorbell(slot, 1);
        let d = Deadline::after_ms(ms);
        let mut residual = 0;
        loop {
            self.drain_events();
            while let Some(i) = self.ep0_done.iter().position(|x| x.slot == slot) {
                let x = self.ep0_done.remove(i);
                match x.code {
                    CC_SUCCESS if x.trb == trb => return Ok(len as usize - residual as usize),
                    // A short data stage: the status stage completes after it
                    CC_SHORT_PACKET => residual = x.residual,
                    CC_SUCCESS => {}
                    code => {
                        // A stall halts the endpoint: reset it before the next request
                        self.recover_endpoint(di, 1);
                        return Err(if code == CC_STALL { "the device refused the request (stall)" } else { "control transfer error" });
                    }
                }
            }
            if d.expired() {
                self.stop_endpoint(di, 1);
                self.recover_endpoint(di, 1);
                return Err("control transfer timed out");
            }
            self.pause();
        }
    }

    // w30-u begin
    /// Configuration descriptor `index` of device `di`, whole (up to `wTotalLength`, 64 KiB:
    /// review 2 of w30-u, a webcam's runs past the control buffer's page). One page or less
    /// is read into the control buffer as before; longer ones into a DMA block of their own
    /// from the pool (review 3: [`udesc::LONG_PAGES`], given back after the read).
    fn read_config(&mut self, di: usize, index: u16) -> Result<Vec<u8>, &'static str> {
        self.control(di, 0x80, 6, 0x0200 | index, 0, 9)?;
        let head = self.devices[di].mem.bytes(DEV_CTL_BUF, 4);
        let stated = u16::from_le_bytes([head[2], head[3]]) as usize;
        let total = udesc::config_total(head);
        // (review 3: a head that is no configuration, or states less than 9 bytes: the
        // stated length is asked for as before, within the page)
        if total < 9 {
            println!("[usb-driver] {}: configuration {} states {} bytes (type {:#04x}): read as stated", self.loc(di), index, stated, head[1]);
            let got = self.control(di, 0x80, 6, 0x0200 | index, 0, stated.min(PAGE) as u16)?;
            return Ok(self.devices[di].mem.bytes(DEV_CTL_BUF, got).to_vec());
        }
        if total <= PAGE {
            let got = self.control(di, 0x80, 6, 0x0200 | index, 0, total as u16)?;
            return Ok(self.devices[di].mem.bytes(DEV_CTL_BUF, got).to_vec());
        }
        // (review 3: a buffer of its own per read: the wait below serves other requests,
        // maybe another device's long read, which must not share it; back to the pool on
        // every path. No memory for it: the first page only, as before w30-u)
        let buf = match self.udev.pool.take(udesc::LONG_PAGES) {
            Ok(b) => b,
            Err(e) => {
                println!("[usb-driver] {}: configuration {} has {} bytes, no memory to read it whole ({}): its first {} only", self.loc(di), index, total, e, PAGE);
                let got = self.control(di, 0x80, 6, 0x0200 | index, 0, PAGE as u16)?;
                return Ok(self.devices[di].mem.bytes(DEV_CTL_BUF, got).to_vec());
            }
        };
        let (virt, phys) = (buf.virt, buf.phys);
        let r = match udesc::long_at(phys, udesc::LONG_PAGES * PAGE, total) {
            None => Err("configuration too long"),
            Some(off) => self.control_buf(di, 0x80, 6, 0x0200 | index, 0, total as u16, 2000, phys + off as u64).map(|got| {
                // SAFETY: `buf` is this read's own DMA memory of LONG_PAGES pages, `off +
                // got` within it (got <= total, long_at checked off + total), written by
                // the controller and complete once the transfer finished
                unsafe { core::slice::from_raw_parts(virt.add(off), got.min(total)) }.to_vec()
            }),
        };
        // (after a timeout control_buf stopped the endpoint: the controller no longer
        // writes there)
        self.udev.pool.give(buf, udesc::LONG_PAGES);
        r
    }
    // w30-u end

    /// The ring of endpoint `dci` of device `di`.
    fn ring_of(&self, di: usize, dci: u32) -> Option<&Ring> {
        let d = &self.devices[di];
        if dci == 1 {
            return Some(&d.ep0);
        }
        if let Some(m) = d.msd.as_ref() {
            if m.dci_in == dci {
                return Some(&m.ring_in);
            }
            if m.dci_out == dci {
                return Some(&m.ring_out);
            }
        }
        if let Some(r) = self.usbdev_ring(di, dci) {
            return Some(r); // wave16 GN
        }
        d.hids.iter().find(|h| h.dci == dci).map(|h| &h.ring)
    }

    /// Stops an endpoint with a transfer still pending (one that timed out), so its
    /// dequeue pointer can be moved.
    fn stop_endpoint(&mut self, di: usize, dci: u32) {
        self.stop_endpoint_ms(di, dci, 1000);
    }

    // wave16 GN begin: the same with a deadline of `ms` (the device protocol's recovery runs
    // inside a client's poll and keeps them short)
    pub(crate) fn stop_endpoint_ms(&mut self, di: usize, dci: u32, ms: u64) {
        let slot = self.devices[di].slot;
        let _ = self.command_code(0, TRB_STOP_EP << 10 | dci << 16 | slot << 24, ms);
    }
    // wave16 GN end

    /// Brings a halted (or stopped) endpoint back: Reset Endpoint, then its dequeue
    /// pointer moved past whatever was left on the ring. Returns whether the endpoint was
    /// halted (Reset Endpoint succeeded).
    fn recover_endpoint(&mut self, di: usize, dci: u32) -> bool {
        self.recover_endpoint_ms(di, dci, 1000) // wave16 GN
    }

    /// wave16 GN: [`Xhci::recover_endpoint`] with a deadline of `ms` per command.
    pub(crate) fn recover_endpoint_ms(&mut self, di: usize, dci: u32, ms: u64) -> bool {
        let slot = self.devices[di].slot;
        let halted = matches!(self.command_code(0, TRB_RESET_EP << 10 | dci << 16 | slot << 24, ms), Ok((CC_SUCCESS, _)));
        let Some(deq) = self.ring_of(di, dci).map(|r| r.dequeue_pointer()) else { return halted };
        let _ = self.command_code(deq, TRB_SET_TR_DEQUEUE << 10 | dci << 16 | slot << 24, ms);
        halted
    }

    /// Resets root port `port` (USB 2 ports need it to be enabled; USB 3 ones enable
    /// themselves when the link trains, and a reset does no harm).
    fn reset_port(&mut self, port: u32) -> bool {
        let sc = self.portsc(port);
        self.set_portsc(port, (sc & !PORT_WRITE_ZERO) | PORT_PR);
        let d = Deadline::after_ms(500);
        while self.portsc(port) & PORT_PRC == 0 {
            if d.expired() {
                return false;
            }
            self.pause(); // wave18 GB: requests are taken meanwhile
        }
        let sc = self.portsc(port);
        self.set_portsc(port, (sc & !PORT_WRITE_ZERO) | (sc & PORT_CHANGES));
        // Reset recovery time (USB 2.0 7.1.7.5: 10 ms) before the first request
        self.nap(10);
        self.portsc(port) & PORT_PED != 0
    }

    /// Sets up the device on root port `port`.
    fn attach(&mut self, port: u32) -> Result<(), &'static str> {
        if self.devices.iter().any(|d| d.port == port && d.depth == 0) {
            return Ok(());
        }
        // Debounce: the connection must last 100 ms (USB 2.0 7.1.7.3)
        self.nap(100); // wave17 GB: input goes on meanwhile
        if self.portsc(port) & PORT_CCS == 0 {
            self.note_lost(port); // wave15 GU
            return Err("disconnected again");
        }
        let usb3 = self.is_usb3(port); // wave15 GU
        // wave11 GG: up to three resets, as Linux retries (a device that is slow to come
        // up after its first reset, such as a USB Wi-Fi adapter switching modes, enables
        // after a later one); the port's status is logged when none worked
        let mut enabled = false;
        for (i, wait) in [0u64, 50, 200].into_iter().enumerate() {
            if wait > 0 {
                self.nap(wait); // wave17 GB
            }
            if self.portsc(port) & PORT_CCS == 0 {
                // wave15 GU: kept: a USB 3 device that fell back to USB 2 leaves its USB 2
                // port on the reset and connects on its SuperSpeed one; a device that only
                // dropped for a moment is set up again from the port changes
                self.note_lost(port);
                return Err("disconnected during the reset");
            }
            // wave15 GU: a USB 3 port's last try is a warm reset (as Linux's hub driver)
            let ok = if usb3 && i == 2 { self.warm_reset_port(port) } else { self.reset_port(port) };
            if ok {
                if i > 0 {
                    println!("[usb-driver] port {}: enabled after reset {}", port, i + 1);
                }
                enabled = true;
                break;
            }
        }
        if !enabled {
            println!("[usb-driver] port {}: PORTSC {:#010x} after 3 resets (speed {}, link state {})", port, self.portsc(port), (self.portsc(port) >> 10) & 0xF, (self.portsc(port) >> 5) & 0xF);
            return Err("the port does not enable after a reset");
        }
        let speed = (self.portsc(port) >> 10) & 0xF;
        // wave15 GU begin: a device came: this port's warm resets are refilled, and a device
        // that a port lost during setup has come back (here or on its SuperSpeed port)
        self.warm_left[port as usize & 0xFF] = ports::MAX_WARM_RESETS;
        let r = self.attach_device(port, 0, 0, speed, 0, 0, (0, 0));
        if r.is_ok() && !self.lost.is_empty() {
            // (only the entry this device recovers: an unrelated device, such as the hub on
            // another USB 2 port, does not end the wait for the lost one)
            let lost: Vec<(u32, bool)> = self.lost.iter().map(|l| (l.0, self.is_usb3(l.0))).collect();
            if let Some(i) = ports::recovered_entry(&lost, port, self.is_usb3(port)) {
                let from = self.lost.remove(i).0;
                if from == port {
                    println!("[usb-driver] port {}: recovered: the device that left it during setup is back", port);
                } else {
                    println!("[usb-driver] port {}: recovered: the device that left port {} during setup came back here (speed {})", port, from, speed);
                }
            }
        }
        r
        // wave15 GU end
    }

    // wave15 GU begin
    /// Whether root port `port` is a USB 3 one.
    fn is_usb3(&self, port: u32) -> bool {
        ports::is_usb3(&self.protos, port)
    }

    /// Remembers that root port `port` lost its device during setup (see `lost`; the tries
    /// are counted where the port is set up again, [`Xhci::retry_lost`]).
    fn note_lost(&mut self, port: u32) {
        if !self.lost.iter().any(|l| l.0 == port) {
            self.lost.push((port, Deadline::after_ms(LOST_WATCH_MS), 0));
        }
    }

    /// Warm-resets USB 3 root port `port` (PORTSC.WPR; xHCI 1.1 4.19.5.1): the link goes
    /// through RxDetect and trains again. Returns whether a device is connected and the port
    /// enabled afterwards.
    fn warm_reset_port(&mut self, port: u32) -> bool {
        let slot = &mut self.warm_left[port as usize & 0xFF];
        *slot = slot.saturating_sub(1);
        let sc = self.portsc(port);
        self.set_portsc(port, (sc & !PORT_WRITE_ZERO) | ports::WPR);
        // (short waits, at most about 460 ms in all: the settle wait stays bounded)
        let d = Deadline::after_ms(300);
        while self.portsc(port) & (ports::PRC | ports::WRC) == 0 {
            if d.expired() {
                break;
            }
            self.pause(); // wave18 GB
        }
        // (the device may take a moment to connect after the link trains)
        let d = Deadline::after_ms(150);
        while self.portsc(port) & PORT_CCS == 0 && !d.expired() {
            self.pause(); // wave18 GB
        }
        let sc = self.portsc(port);
        self.set_portsc(port, (sc & !PORT_WRITE_ZERO) | (sc & PORT_CHANGES));
        self.nap(10);
        let sc = self.portsc(port);
        sc & PORT_CCS != 0 && sc & PORT_PED != 0
    }

    /// Warm-resets USB 3 root port `port` stuck without a device (`ports::needs_warm_reset`),
    /// logging it; a device that connects is then set up.
    fn recover_port(&mut self, port: u32, sc: u32) {
        let pls = ports::link_state(sc);
        let ok = self.warm_reset_port(port);
        let after = self.portsc(port);
        if after & PORT_CCS != 0 {
            println!(
                "[usb-driver] port {}: recovered by a warm reset (link was {}, PORTSC {:#010x}); a device is connected",
                port,
                ports::link_name(pls),
                sc
            );
            if !ok || !self.devices.iter().any(|d| d.port == port && d.depth == 0) {
                if let Err(e) = self.attach(port) {
                    println!("[usb-driver] port {}: {}", port, e);
                }
            }
        } else {
            println!(
                "[usb-driver] port {}: warm reset (link was {}, PORTSC {:#010x}): no device (link now {}, {} left)",
                port,
                ports::link_name(pls),
                sc,
                ports::link_name(ports::link_state(after)),
                self.warm_left[port as usize & 0xFF]
            );
        }
    }

    /// Looks at every root port without a change event: a stuck USB 3 port is warm-reset
    /// (not once `until` has passed) and, with `attach`, a device not set up yet is set up,
    /// unless its setup already failed in this wait (`failed`). Returns the USB 3 ports still
    /// stuck.
    fn scan_ports(&mut self, attach: bool, until: &Deadline, failed: &mut Vec<u32>) -> usize {
        let mut stuck = 0;
        for port in 1..=self.max_ports {
            let sc = self.portsc(port);
            let known = self.devices.iter().any(|d| d.port == port && d.depth == 0);
            match ports::decide(sc, self.is_usb3(port), known, self.warm_left[port as usize & 0xFF] > 0) {
                ports::Action::Attach if attach && !failed.contains(&port) => {
                    if let Err(e) = self.attach(port) {
                        println!("[usb-driver] port {}: {}", port, e);
                        failed.push(port);
                    }
                }
                ports::Action::WarmReset if !until.expired() => {
                    self.recover_port(port, sc);
                    if ports::decide(self.portsc(port), true, false, self.warm_left[port as usize & 0xFF] > 0) == ports::Action::WarmReset {
                        stuck += 1;
                    }
                }
                _ => {}
            }
        }
        stuck
    }

    /// After the first look at the ports: when a device left its port during setup (the
    /// stick after the routing switch from EHCI: it comes back on its SuperSpeed port), or a
    /// USB 3 port is stuck, waits up to [`ports::SETTLE_MS`] (plus at most one warm reset,
    /// about 2.5 s in all) for the lost devices to come back, warm-resetting stuck USB 3
    /// ports, as Linux waits after `usb_enable_intel_xhci_ports`. Only a device that
    /// recovers a lost port ends the wait (`ports::recovered_entry`).
    fn settle(&mut self) {
        let lost = self.lost_at_start;
        let first = self.lost.first().map_or(0, |l| l.0);
        let d = Deadline::after_ms(ports::SETTLE_MS);
        let mut failed = Vec::new();
        // (with nothing lost only the stuck USB 3 ports: a device that failed its setup is
        // not tried again at every start)
        let mut stuck = self.scan_ports(lost > 0, &d, &mut failed);
        let mut waited = false;
        while ports::keep_settling(self.lost.len(), stuck, d.expired()) {
            waited = true;
            sys::sleep_ms(20);
            self.drain_events();
            // (port events are looked at by the scan below, which remembers failed setups)
            self.port_changes.clear();
            stuck = self.scan_ports(lost > 0, &d, &mut failed);
        }
        if waited && lost > 0 && !self.lost.is_empty() {
            // Nothing came for a lost device: the USB 3 ports' states, for the log
            let mut line = alloc::string::String::new();
            for port in (1..=self.max_ports).filter(|&p| self.is_usb3(p)) {
                let sc = self.portsc(port);
                let _ = core::fmt::Write::write_fmt(&mut line, format_args!(" {}:{:#x}({})", port, sc, ports::link_name(ports::link_state(sc))));
            }
            println!("[usb-driver] no device came back within {} ms after port {} lost one; USB 3 ports:{}", ports::SETTLE_MS, first, line);
        }
        // Lost ports are watched a little longer in normal operation
        for l in self.lost.iter_mut() {
            l.1 = Deadline::after_ms(LOST_WATCH_MS);
        }
    }

    // wave16 GM begin
    /// A root port's status change being handled (`known`: a device is set up there): logged
    /// in normal operation (once per distinct status: the NUC's front USB 3 port, 2026-12-11,
    /// showed nothing at all for a stick), its failure count cleared when the device left,
    /// and a USB 3 port whose warm resets are spent gets one more when something happened on
    /// it (a connection, a link or cold-attach change), at most once per 5 s.
    fn note_port_change(&mut self, port: u32, sc: u32, known: bool) {
        let i = port as usize & 0xFF;
        if sc & PORT_CCS == 0 {
            self.attach_fail[i] = 0;
        }
        let now = sys::uptime_ticks();
        if self.ready && self.warm_left[i] == 0 && sc & (ports::CSC | ports::PLC | ports::CAS) != 0 && now >= self.warm_next[i].saturating_sub(ports::WARM_REFILL_MS / 10 - 500) {
            self.warm_left[i] = 1;
            self.warm_next[i] = now + ports::WARM_REFILL_MS / 10;
        }
        if self.ready && self.logged_sc[i] != sc {
            self.logged_sc[i] = sc;
            println!(
                "[usb-driver] port {}{}: status {:#010x}: {}, {}, link {}, speed {}{}",
                port,
                if self.is_usb3(port) { " (USB 3)" } else { " (USB 2)" },
                sc,
                if sc & PORT_CCS != 0 { "connected" } else { "nothing connected" },
                if sc & PORT_PED != 0 { "enabled" } else { "disabled" },
                ports::link_name(ports::link_state(sc)),
                (sc >> 10) & 0xF,
                if known { ", device set up" } else { "" }
            );
        }
    }

    /// Normal operation, at most every `ports::POLL_MS`: every root port whose status asks
    /// for it (`ports::poll_wants`) is handled as if its Port Status Change Event had come. An
    /// event is raised only when a change bit goes from 0 to 1, so a change bit left set (by
    /// the firmware, the EHCI hand-over, a change during start-up) silences a port for good;
    /// a missed event or interrupt costs at most a second here. A stuck USB 3 port whose warm
    /// resets are spent gets one more every `ports::WARM_REFILL_MS`.
    fn poll_ports(&mut self) {
        if !self.port_poll.expired() {
            return;
        }
        self.port_poll = Deadline::after_ms(ports::POLL_MS);
        let now = sys::uptime_ticks();
        for port in 1..=self.max_ports {
            let sc = self.portsc(port);
            if sc == u32::MAX {
                return; // (the controller is gone: housekeeping's status check ends the driver)
            }
            let i = port as usize & 0xFF;
            let usb3 = self.is_usb3(port);
            let known = self.devices.iter().any(|d| d.port == port && d.depth == 0);
            if sc & PORT_CCS == 0 {
                self.attach_fail[i] = 0;
            }
            if !known && self.warm_left[i] == 0 && ports::needs_warm_reset(sc, usb3) && now >= self.warm_next[i] {
                self.warm_left[i] = 1;
                self.warm_next[i] = now + ports::WARM_REFILL_MS / 10;
            }
            if self.port_ejected(port, sc) {
                continue; // w23-u
            }
            if ports::poll_wants(sc, usb3, known, self.warm_left[i] > 0, self.attach_fail[i]) && !self.port_changes.contains(&port) {
                if self.logged_sc[i] != sc {
                    println!("[usb-driver] port {}: status {:#010x} changed without an event; looking at it", port, sc);
                }
                self.port_changes.push(port);
            }
        }
        if !self.port_changes.is_empty() {
            self.handle_port_changes();
        }
    }
    // wave16 GM end

    /// Normal operation: lost root ports whose device is connected again are set up again
    /// (at most [`LOST_TRIES`] times, until their deadline).
    /// Every retry counts, whatever its setup's result, so a port that keeps failing holds
    /// up input requests at most [`LOST_TRIES`] times.
    fn retry_lost(&mut self) {
        self.lost.retain(|l| !l.1.expired() && l.2 < LOST_TRIES);
        for i in 0..self.lost.len() {
            let port = self.lost[i].0;
            if self.portsc(port) & PORT_CCS != 0 && !self.port_changes.contains(&port) && !self.devices.iter().any(|d| d.port == port && d.depth == 0) {
                self.lost[i].2 += 1;
                self.port_changes.push(port);
            }
        }
    }
    // wave15 GU end

    /// Gives a device (its port already reset and enabled) a slot and sets it up: on root
    /// port `port`, at `route`/`depth` below it, behind hub slot `parent` port
    /// `parent_port` (0, 0 on a root port), with transaction translator `tt`.
    #[allow(clippy::too_many_arguments)]
    fn attach_device(&mut self, port: u32, route: u32, depth: u32, speed: u32, parent: u32, parent_port: u32, tt: (u32, u32)) -> Result<(), &'static str> {
        if self.devices.len() >= MAX_DEVICES {
            return Err("too many devices");
        }
        let slot = self.command(0, TRB_ENABLE_SLOT << 10, 1000)?;
        let mem = match Dma::alloc(DEV_PAGES) {
            Ok(m) => m,
            Err(e) => {
                let _ = self.command(0, TRB_DISABLE_SLOT << 10 | slot << 24, 1000);
                return Err(e);
            }
        };
        let ep0 = Ring::new(mem.at(DEV_EP0_RING));
        self.mem.w64(MEM_DCBAA + slot as usize * 8, mem.phys + DEV_OUT_CTX as u64);
        self.devices.push(Device {
            slot,
            port,
            route,
            depth,
            speed,
            parent,
            parent_port,
            tt_slot: tt.0,
            tt_port: tt.1,
            mem,
            ep0,
            hids: Vec::new(),
            hub: None,
            msd: None,
            vendor: 0,
            product: 0,
            // wave16 GN begin
            handle: 0,
            internal: false,
            cur_config: 0,
            num_configs: 0,
            dclass: [0; 3],
            bcd: 0,
            claims: Vec::new(),
            // wave16 GN end
            funcs: Vec::new(), // w24-t
            native: Vec::new(), // w28-s
        });
        let di = self.devices.len() - 1;
        // wave18 GB: requests served inside the set-up's waits are never for this device; a
        // long set-up is logged with what was served meanwhile
        let busy = core::mem::replace(&mut self.busy_slot, slot);
        let (t0, served, pumped) = (sys::uptime_ticks(), self.nested_served, self.pumped);
        let r = self.setup_device(di);
        self.busy_slot = busy;
        let ms = sys::uptime_ticks().saturating_sub(t0) * 10;
        if ms >= 2000 {
            println!(
                "[usb-driver] slot {}: the set-up took {} ms ({}); meanwhile {} input requests and {} disk or device requests were answered",
                slot,
                ms,
                if r.is_ok() { "done" } else { "failed" },
                self.pumped - pumped,
                self.nested_served - served
            );
        }
        if let Err(e) = r {
            self.detach(di);
            return Err(e);
        }
        // wave16 GN: other drivers learn of it (the device may have left during setup)
        if let Some(di) = self.dev_of_slot(slot) {
            self.usbdev_added(di);
        }
        Ok(())
    }

    /// Input context entry `i` (0: input control, 1: slot, 1 + DCI: endpoints).
    fn in_ctx(&self, di: usize, i: usize) -> Dma {
        self.devices[di].mem.at(DEV_IN_CTX + i * self.ctx)
    }

    /// Clears device `di`'s input context.
    fn clear_in_ctx(&self, di: usize) {
        unsafe { core::ptr::write_bytes(self.devices[di].mem.virt.add(DEV_IN_CTX), 0, PAGE) };
    }

    /// Writes device `di`'s slot context into its input context, with `entries` endpoint
    /// contexts (the highest DCI in use).
    fn write_slot_ctx(&self, di: usize, entries: u32) {
        let d = &self.devices[di];
        let mut dw0 = (d.route & 0xF_FFFF) | d.speed << 20 | entries << 27;
        let mut dw1 = d.port << 16;
        let mut dw2 = d.tt_slot | d.tt_port << 8;
        if let Some(h) = d.hub.as_ref() {
            dw0 |= 1 << 26 | (h.mtt as u32) << 25;
            dw1 |= h.ports << 24;
            dw2 |= h.think_time << 16;
        }
        let sl = self.in_ctx(di, 1);
        sl.w32(0, dw0);
        sl.w32(4, dw1);
        sl.w32(8, dw2);
        sl.w32(12, 0);
    }

    /// The device's configured endpoint contexts, highest DCI (for the slot context).
    fn max_dci(&self, di: usize) -> u32 {
        let d = &self.devices[di];
        let mut m = 1;
        for h in &d.hids {
            m = m.max(h.dci);
        }
        if let Some(s) = d.msd.as_ref() {
            m = m.max(s.dci_in).max(s.dci_out);
        }
        m.max(self.usbdev_max_dci(di)) // wave16 GN
    }

    /// Reads a string descriptor (English) as ASCII into `out`; returns its length.
    fn string_descriptor(&mut self, di: usize, index: u8, out: &mut [u8]) -> usize {
        if index == 0 {
            return 0;
        }
        let Ok(n) = self.control(di, 0x80, 6, 0x0300 | index as u16, 0x0409, 255) else { return 0 };
        let s = self.devices[di].mem.bytes(DEV_CTL_BUF, n);
        let end = n.min(s.first().copied().unwrap_or(0) as usize);
        let mut len = 0;
        for ch in s.get(2..end).unwrap_or(&[]).chunks_exact(2) {
            if len == out.len() {
                break;
            }
            let c = u16::from_le_bytes([ch[0], ch[1]]);
            out[len] = if (0x20..0x7F).contains(&c) { c as u8 } else { b'?' };
            len += 1;
        }
        len
    }

    /// Addresses the device, reads its descriptors and starts what it offers: a hub, a
    /// USB disk or HID interfaces.
    fn setup_device(&mut self, di: usize) -> Result<(), &'static str> {
        let (slot, speed) = (self.devices[di].slot, self.devices[di].speed);
        // The first packet size for the default endpoint, by speed (full speed devices
        // say theirs in the device descriptor's first 8 bytes)
        let mps0: u32 = match speed {
            2 => 8,   // low speed
            1 => 8,   // full speed: 8 until known
            3 => 64,  // high speed
            _ => 512, // SuperSpeed
        };
        self.clear_in_ctx(di);
        let ctrl = self.in_ctx(di, 0);
        ctrl.w32(4, 0b11); // add the slot and EP0
        self.write_slot_ctx(di, 1);
        let ep0 = self.in_ctx(di, 2);
        ep0.w32(4, 3 << 1 | 4 << 3 | mps0 << 16); // 3 retries, control endpoint
        ep0.w64(8, self.devices[di].ep0.mem.phys | 1);
        ep0.w32(16, 8); // average TRB length
        let input = self.devices[di].mem.phys + DEV_IN_CTX as u64;
        self.command(input, TRB_ADDRESS_DEVICE << 10 | slot << 24, 3000)?;
        // The default endpoint's real packet size
        self.control(di, 0x80, 6, 0x0100, 0, 8)?;
        let b7 = self.devices[di].mem.bytes(DEV_CTL_BUF, 8)[7] as u32;
        let real = if speed >= 4 { 1u32 << b7.min(9) } else { b7 };
        if real != mps0 && real != 0 {
            ctrl.w32(0, 0);
            ctrl.w32(4, 0b10); // evaluate EP0
            ep0.w32(4, 3 << 1 | 4 << 3 | real << 16);
            self.command(input, TRB_EVALUATE_CONTEXT << 10 | slot << 24, 1000)?;
        }
        self.control(di, 0x80, 6, 0x0100, 0, 18)?;
        let dd: [u8; 18] = self.devices[di].mem.bytes(DEV_CTL_BUF, 18).try_into().unwrap();
        let (vendor, product) = (u16::from_le_bytes([dd[8], dd[9]]), u16::from_le_bytes([dd[10], dd[11]]));
        self.devices[di].vendor = vendor;
        self.devices[di].product = product;
        // wave16 GN begin
        self.devices[di].dclass = [dd[4], dd[5], dd[6]];
        self.devices[di].bcd = u16::from_le_bytes([dd[12], dd[13]]);
        self.devices[di].num_configs = dd[17];
        // wave16 GN end
        let class = dd[4];
        // The first configuration (w30-u: whole, past a page too)
        let conf: Vec<u8> = self.read_config(di, 0)?;
        self.devices[di].funcs = udesc::functions(&conf); // w24-t
        let found = hid::interfaces(&conf);
        let msd = storage::find_interface(&conf);
        // w26-d: a printer with a card reader or HID buttons is left whole to the printer
        // driver (usb-printer) when that driver will take its printer interface (one with a
        // bulk OUT endpoint, protocol 1-3, as `lpclass::drivable` says; not under `nousblp`):
        // a device is driven here whole or not at all (`internal`), so its storage and HID
        // interfaces are not driven then (else the printer were unreachable). Devices whose
        // printer interface usb-printer leaves alone (IPP over USB only, no bulk OUT, or
        // `nousblp`) keep their HID and storage functions here.
        let lp_ifs = lpclass::find_interfaces(&conf);
        let printer = !self.nousblp && lpclass::drivable(&lp_ifs).is_some();
        let (found, msd) = if printer && (!found.is_empty() || msd.is_some()) {
            println!("[usb-driver] {}: a printer: its HID and storage interfaces are left to the printer driver", self.loc(di));
            (Vec::new(), None)
        } else {
            // review 2: a printer interface on a device driven here (HID/storage): why
            if !lp_ifs.is_empty() && (!found.is_empty() || msd.is_some()) {
                let why = if self.nousblp { "boot word nousblp" } else { "no printer interface the printer driver takes (protocols 1-3 with bulk OUT)" };
                let protos: Vec<u8> = lp_ifs.iter().map(|p| p.protocol).collect();
                println!("[usb-driver] {}: has printer interface(s) (protocols {:?}) but is driven here as HID/storage: {}", self.loc(di), protos, why);
            }
            (found, msd)
        };
        println!(
            "[usb-driver] {}: device {:04x}:{:04x} (class {:#x}, speed {}), slot {}{}",
            self.loc(di),
            vendor,
            product,
            class,
            speed,
            slot,
            if class == 9 {
                ", hub"
            } else if msd.is_some() {
                ", mass storage"
            } else if !found.is_empty() {
                ", HID"
            } else {
                ""
            }
        );
        let config_value = conf.get(5).copied().unwrap_or(1);
        // wave16 GN: a hub, a disk or HID devices are driven here; the rest is offered to
        // other drivers (`usbdev.rs`)
        // w28-s review 1: a composite device with HID interfaces next to others (a headset's
        // buttons beside its audio) keeps those others claimable (isoch::native_ifaces)
        let ifnums: Vec<u8> = self.devices[di].funcs.iter().map(|f| f.iface).collect();
        let hidnums: Vec<u8> = found.iter().take(4).map(|f| f.number).collect();
        let (internal, native) = isoch::native_ifaces(class == 9 || msd.is_some(), &ifnums, &hidnums);
        self.devices[di].internal = internal;
        self.devices[di].native = native;
        if !internal && !hidnums.is_empty() {
            println!("[usb-driver] {}: HID interface(s) {:?} driven here; the others are offered to other drivers", self.loc(di), hidnums);
        }
        if class == 9 {
            return self.setup_hub(di, &dd, &conf, config_value);
        }
        // wave16 GN begin: a Wi-Fi stick in its "CD-ROM" mode: ejected, it comes back as the
        // network adapter
        if msd.is_some() && udesc::modeswitch(vendor, product) {
            if let Some(m) = msd {
                return self.eject_cdrom(di, m, config_value);
            }
        }
        // wave16 GN end
        if let Some(m) = msd {
            return self.setup_storage(di, &dd, m, config_value);
        }
        if found.is_empty() {
            // wave11 GH: say so (the log then names the device, e.g. a Wi-Fi adapter Hydra
            // has no driver for yet); wave16 GN: other drivers may claim it
            println!("[usb-driver] {}: device {:04x}:{:04x}: no Hydra driver for it; offered to other drivers", self.loc(di), vendor, product);
            return Ok(());
        }
        self.control(di, 0x00, 9, config_value as u16, 0, 0)?;
        self.devices[di].cur_config = config_value; // w28-s: the other interfaces' claims keep it
        // Each HID interface's interrupt IN endpoint
        self.clear_in_ctx(di);
        let mut add = 1u32;
        for f in found.iter().take(4) {
            let dci = (f.ep_addr as u32 & 0xF) * 2 + 1;
            let mem = Dma::alloc(2)?;
            let ring = Ring::new(mem);
            self.write_interrupt_ep(di, dci, f.interval, f.max_packet, ring.mem.phys);
            add |= 1 << dci;
            let kind = match (f.subclass, f.protocol) {
                (1, 1) => HidKind::Keyboard,
                (1, 2) => HidKind::BootMouse,
                _ => HidKind::Pointer,
            };
            self.devices[di].hids.push(HidIf {
                kind,
                dci,
                ring,
                bufs: mem.at(PAGE),
                queued: [0; REPORTS_QUEUED],
                report_len: (f.max_packet as usize & 0x7FF).clamp(8, REPORT_BUF),
                layout: None,
                prev_keys: [0; 8],
                failed: false,
                iface: f.number,
                leds_sent: None,
                consumer: None,
                prev_consumer: Vec::new(),
            });
        }
        let ctrl = self.in_ctx(di, 0);
        ctrl.w32(4, add);
        self.write_slot_ctx(di, self.max_dci(di));
        let input = self.devices[di].mem.phys + DEV_IN_CTX as u64;
        self.command(input, TRB_CONFIGURE_EP << 10 | slot << 24, 1000)?;
        // Class set-up: boot protocol for boot keyboards and mice, no idle repeats; a
        // report descriptor for the others
        for (i, f) in found.iter().take(4).enumerate() {
            let iface = f.number as u16;
            let kind = self.devices[di].hids[i].kind;
            if kind != HidKind::Pointer {
                // SET_PROTOCOL(boot); a device that refuses is already in it
                let _ = self.control(di, 0x21, 0x0B, 0, iface, 0);
            }
            // SET_IDLE(0): reports only on change (mice often refuse: harmless)
            let _ = self.control(di, 0x21, 0x0A, 0, iface, 0);
            if kind == HidKind::Pointer {
                let len = (f.report_desc_len as usize).clamp(1, PAGE);
                match self.control(di, 0x81, 6, 0x2200, iface, len as u16) {
                    Ok(n) => {
                        let desc = self.devices[di].mem.bytes(DEV_CTL_BUF, n);
                        let layout = hid::parse(desc);
                        // wave12 CK: media keys (a keyboard's second interface, or a report ID)
                        let consumer = hid::parse_consumer(desc);
                        if layout.is_none() && consumer.is_none() {
                            println!("[usb-driver] {}: interface {}: not a pointer; ignored", self.loc(di), iface);
                            self.devices[di].hids[i].failed = true;
                        }
                        self.devices[di].hids[i].layout = layout;
                        self.devices[di].hids[i].consumer = consumer;
                    }
                    Err(e) => {
                        println!("[usb-driver] {}: interface {}: no report descriptor: {}", self.loc(di), iface, e);
                        self.devices[di].hids[i].failed = true;
                    }
                }
            }
            let h = &self.devices[di].hids[i];
            println!(
                "[usb-driver] {}: interface {}: {}",
                self.loc(di),
                iface,
                match (h.kind, &h.layout) {
                    (HidKind::Keyboard, _) => "keyboard",
                    (HidKind::BootMouse, _) => "mouse",
                    (_, Some(l)) if l.absolute => "absolute pointer (tablet)",
                    (_, Some(_)) => "mouse (report protocol)",
                    _ if h.consumer.is_some() => "media keys (consumer page)",
                    _ => "unsupported",
                }
            );
        }
        self.start_interrupt_eps(di);
        Ok(())
    }

    /// Writes the input context of an interrupt IN endpoint (`interval` as the endpoint
    /// descriptor says it).
    fn write_interrupt_ep(&self, di: usize, dci: u32, interval: u8, max_packet: u16, ring: u64) {
        let speed = self.devices[di].speed;
        // Interval in 2^n * 125 us: full and low speed give milliseconds, high and
        // SuperSpeed an exponent
        let interval = if speed <= 2 {
            (31 - (interval.max(1) as u32 * 8).leading_zeros()).clamp(3, 10)
        } else {
            (interval.clamp(1, 16) as u32) - 1
        };
        let mps = max_packet as u32 & 0x7FF;
        let ep = self.in_ctx(di, 1 + dci as usize);
        ep.w32(0, interval << 16);
        ep.w32(4, 3 << 1 | 7 << 3 | mps << 16); // interrupt IN
        ep.w64(8, ring | 1);
        ep.w32(16, mps | mps << 16); // average TRB length, max ESIT payload
    }

    /// Queues the report transfers of device `di`'s interrupt endpoints.
    fn start_interrupt_eps(&mut self, di: usize) {
        let slot = self.devices[di].slot;
        for i in 0..self.devices[di].hids.len() {
            if !self.devices[di].hids[i].failed {
                for b in 0..REPORTS_QUEUED {
                    self.queue_report(di, i, b);
                }
                let dci = self.devices[di].hids[i].dci;
                self.ring_doorbell(slot, dci);
            }
        }
    }

    /// Queues a transfer for report buffer `b` of HID interface `hi` (the doorbell is rung
    /// by the caller).
    fn queue_report(&mut self, di: usize, hi: usize, b: usize) {
        let h = &mut self.devices[di].hids[hi];
        let buf = h.bufs.phys + (b * REPORT_BUF) as u64;
        let trb = h.ring.push(buf, h.report_len as u32, TRB_NORMAL << 10 | TRB_IOC | TRB_ISP);
        h.queued[b] = trb;
    }

    /// A finished interrupt transfer: its report becomes input records (or, from a hub, a
    /// note to look at its ports), and the buffer is queued again.
    fn hid_report(&mut self, slot: u32, dci: u32, trb: u64, code: u32, residual: u32) {
        let Some(di) = self.dev_of_slot(slot) else { return };
        let Some(hi) = self.devices[di].hids.iter().position(|h| h.dci == dci) else { return };
        let Some(b) = self.devices[di].hids[hi].queued.iter().position(|&t| t == trb) else { return };
        if code != CC_SUCCESS && code != CC_SHORT_PACKET {
            let h = &mut self.devices[di].hids[hi];
            if !h.failed {
                println!("[usb-driver] slot {} endpoint {}: transfer error {}; resetting the endpoint", slot, dci, code);
                h.failed = true;
                // Recovering issues commands, which drain events: done outside this
                // event (see `recover_failed`)
            }
            return;
        }
        let h = &self.devices[di].hids[hi];
        let len = h.report_len.saturating_sub(residual as usize);
        let mut report = [0u8; 64];
        let n = len.min(report.len());
        report[..n].copy_from_slice(h.bufs.bytes(b * REPORT_BUF, n));
        let report = &report[..n];
        match h.kind {
            HidKind::Keyboard => {
                let prev = h.prev_keys;
                let mut cur = [0u8; 8];
                cur[..n.min(8)].copy_from_slice(&report[..n.min(8)]);
                // Keyboard rollover error (all keys 0x01): no information
                if cur[2] != 1 {
                    hid::keyboard_changes(&prev, &cur, |code| self.out.push([1, code, 0, 0, 0, 0, 0, 0]));
                    self.devices[di].hids[hi].prev_keys = cur;
                }
            }
            HidKind::BootMouse => {
                if n >= 3 {
                    let dx = report[1] as i8 as i16;
                    let dy = report[2] as i8 as i16;
                    let wheel = if n >= 4 { report[3] } else { 0 };
                    let (x, y) = (dx.to_le_bytes(), dy.to_le_bytes());
                    self.out.push([2, report[0] & 7, x[0], x[1], y[0], y[1], wheel, 0]);
                }
            }
            HidKind::Pointer => {
                if let Some(rec) = h.layout.as_ref().and_then(|l| l.decode(report)) {
                    self.out.push(rec);
                } else if let Some(cur) = h.consumer.as_ref().and_then(|c| c.pressed(report)) {
                    // wave12 CK: media keys as the E0 codes of PS/2 laptop keyboards
                    let prev = core::mem::replace(&mut self.devices[di].hids[hi].prev_consumer, cur.clone());
                    hid::consumer_changes(&prev, &cur, |code| self.out.push([1, code, 0, 0, 0, 0, 0, 0]));
                }
            }
            HidKind::HubStatus => {
                if report.iter().any(|&b| b != 0) && !self.hub_changes.contains(&slot) {
                    self.hub_changes.push(slot);
                }
            }
        }
        if self.out.len() > WINDOW_SIZE / 8 {
            self.out.drain(..self.out.len() - WINDOW_SIZE / 8);
        }
        self.queue_report(di, hi, b);
        self.ring_doorbell(slot, dci);
    }

    // wave12 CK begin
    /// Sends the lights `leds` (Num 1, Caps 2, Scroll 4) to every boot keyboard whose last
    /// report differs: HID `SET_REPORT` (class request 0x21/0x09, an output report, ID 0)
    /// with the 1-byte boot report. A keyboard that refuses is not asked again until the
    /// state changes.
    fn set_leds(&mut self, leds: u8) {
        for di in 0..self.devices.len() {
            for hi in 0..self.devices[di].hids.len() {
                let h = &self.devices[di].hids[hi];
                if h.kind != HidKind::Keyboard || h.leds_sent == Some(leds) {
                    continue;
                }
                let iface = h.iface as u16;
                let report = hid::led_report(leds);
                self.devices[di].mem.bytes_mut(DEV_CTL_BUF, 1)[0] = report;
                let r = self.control_ms(di, hid::SET_REPORT_TYPE, hid::SET_REPORT, hid::SET_REPORT_OUTPUT, iface, 1, SET_REPORT_MS);
                match r {
                    Ok(_) => println!("[usb-driver] {}: interface {}: keyboard lights {:#04x} (SET_REPORT)", self.loc(di), iface, report),
                    Err(e) => println!("[usb-driver] {}: interface {}: keyboard lights {:#04x}: {}", self.loc(di), iface, report, e),
                }
                self.devices[di].hids[hi].leds_sent = Some(leds);
            }
        }
    }
    // wave12 CK end

    /// Resets the endpoints whose transfers failed and queues their reports again.
    fn recover_failed(&mut self) {
        for di in 0..self.devices.len() {
            for hi in 0..self.devices[di].hids.len() {
                let h = &self.devices[di].hids[hi];
                if !h.failed || (h.kind == HidKind::Pointer && h.layout.is_none() && h.consumer.is_none()) {
                    continue;
                }
                let dci = h.dci;
                self.recover_endpoint(di, dci);
                self.devices[di].hids[hi].failed = false;
                for b in 0..REPORTS_QUEUED {
                    self.queue_report(di, hi, b);
                }
                self.ring_doorbell(self.devices[di].slot, dci);
            }
        }
    }

    /// Forgets device `di` and frees its slot.
    fn detach(&mut self, di: usize) {
        self.usbdev_removed(di); // wave16 GN
        let d = self.devices.remove(di);
        // (wave18 GB: only a disk the kernel could see: one whose set-up failed never was)
        if d.msd.is_some() && self.disks.contains(&d.slot) {
            self.disk_generation = self.disk_generation.wrapping_add(1);
        }
        self.ep0_done.retain(|x| x.slot != d.slot);
        for disk in self.disks.iter_mut() {
            if *disk == d.slot {
                *disk = 0;
            }
        }
        self.bulk_done.retain(|x| x.slot != d.slot);
        self.hub_changes.retain(|&s| s != d.slot);
        // wave16 GN: the claims' memory is reused only once the slot is disabled (the
        // controller no longer touches it); a command that never finished leaves it unused
        let disabled = matches!(self.command_code(0, TRB_DISABLE_SLOT << 10 | d.slot << 24, 1000), Ok((CC_SUCCESS, _)));
        self.usbdev_detached(d.claims, disabled);
        self.mem.w64(MEM_DCBAA + d.slot as usize * 8, 0);
        // Its DMA memory stays allocated (there is no call to free it); a few pages
        // per unplug
    }

    // w23-u begin
    /// Whether root port `port` (status `sc`, read before its change bits were cleared)
    /// holds a device powered off by `MSG_BLOCK_EJECT`: left alone while something is
    /// connected; once nothing is (the stick was pulled), or the connection changed (review 1:
    /// pulled and plugged in again between two looks), the port is normal again.
    fn port_ejected(&mut self, port: u32, sc: u32) -> bool {
        let Some(i) = self.ejected_ports.iter().position(|&p| p == port) else { return false };
        if sc & PORT_CCS == 0 || sc & PORT_CSC != 0 {
            self.ejected_ports.swap_remove(i);
            println!("[usb-driver] port {}: the powered-off device was unplugged", port);
            return false;
        }
        true
    }

    /// The disks `MSG_BLOCK_EJECT` asked to power off (their cache flushed and the unit
    /// stopped already): a device on a root port gets its port disabled (USB 2: PED; USB 3:
    /// link suspended, U3) and is forgotten, as Linux's `remove` does; one behind a hub is
    /// (review 1) forgotten only: its hub port stays enabled and reports nothing new, so the
    /// device stays forgotten until a connect change on that hub port (pulled and plugged in
    /// again), or a restart of the driver or the hub; it is not powered down there.
    fn power_off_pending(&mut self) {
        while let Some(slot) = self.eject_pending.pop() {
            let Some(di) = self.dev_of_slot(slot) else { continue };
            let (port, route, depth) = (self.devices[di].port, self.devices[di].route, self.devices[di].depth);
            println!("[usb-driver] {}: powered off (eject): the device is forgotten until it is plugged in again", self.loc(di));
            if depth == 0 {
                let sc = self.portsc(port);
                if self.is_usb3(port) {
                    // PLS = 3 (U3, suspended) with the link state write strobe (LWS, bit 16),
                    // as Linux's hub_port_disable does for USB 3 ports: SS.Disabled would stop
                    // the port from seeing the stick come back after it is pulled and replugged
                    self.set_portsc(port, (sc & !PORT_WRITE_ZERO & !(0xF << 5)) | 1 << 16 | 3 << 5);
                } else {
                    self.set_portsc(port, (sc & !PORT_WRITE_ZERO) | PORT_PED); // (PED: write 1 to disable)
                }
                if !self.ejected_ports.contains(&port) {
                    self.ejected_ports.push(port);
                }
            }
            self.detach_tree(port, route, depth);
        }
    }
    // w23-u end

    /// Forgets the device at root port `port`, `route`/`depth`, and everything behind it
    /// (devices on a hub that went away), the farthest first.
    fn detach_tree(&mut self, port: u32, route: u32, depth: u32) {
        let mask = if depth == 0 { 0 } else { (1u32 << (4 * depth)) - 1 };
        loop {
            let found = self
                .devices
                .iter()
                .enumerate()
                .filter(|(_, d)| d.port == port && d.depth >= depth && d.route & mask == route & mask)
                .max_by_key(|(_, d)| d.depth)
                .map(|(i, _)| i);
            let Some(di) = found else { break };
            println!("[usb-driver] {}: device removed", self.loc(di));
            self.detach(di);
        }
    }

    /// Looks at the ports whose status changed: new devices are set up, removed ones
    /// forgotten; then the same for hub ports.
    fn handle_port_changes(&mut self) {
        while let Some(port) = self.port_changes.pop() {
            if port == 0 || port > self.max_ports {
                continue;
            }
            let sc = self.portsc(port);
            self.set_portsc(port, (sc & !PORT_WRITE_ZERO) | (sc & PORT_CHANGES));
            let known = self.devices.iter().any(|d| d.port == port && d.depth == 0);
            self.note_port_change(port, sc, known); // wave16 GM
            // w23-u: a powered-off device stays off until it is unplugged
            if self.port_ejected(port, sc) {
                continue;
            }
            // wave15 GU: the decision in `ports::decide` (a connect change with the port
            // disabled while a device is known: it was replaced; forget the old one first;
            // a USB 3 port that reports only a link change into Inactive or Compliance gets
            // a warm reset)
            let warm = self.warm_left[port as usize & 0xFF] > 0;
            match ports::decide(sc, self.is_usb3(port), known, warm) {
                ports::Action::Detach => self.detach_tree(port, 0, 0),
                ports::Action::Replace | ports::Action::Attach => {
                    if known {
                        self.detach_tree(port, 0, 0);
                    }
                    // wave16 GM: failures counted (the periodic look stops retrying)
                    let i = port as usize & 0xFF;
                    match self.attach(port) {
                        Ok(()) => self.attach_fail[i] = 0,
                        Err(e) => {
                            self.attach_fail[i] = self.attach_fail[i].saturating_add(1);
                            println!("[usb-driver] port {}: {}", port, e);
                        }
                    }
                }
                ports::Action::WarmReset => self.recover_port(port, sc),
                ports::Action::Nothing => {}
            }
        }
        while let Some(slot) = self.hub_changes.pop() {
            if let Some(di) = self.dev_of_slot(slot) {
                self.hub_service(di);
            }
        }
    }

    /// The driver's own work (wave18 GB: between requests, [`Xhci::background`]; before, every
    /// request from the kernel started with it): events taken, plugged and unplugged devices
    /// handled, failed interrupt endpoints restarted.
    fn housekeeping(&mut self) {
        // wave11 GG (NUC run 8): a controller that hit a host system error (a DMA the
        // IOMMU refused, a bus error) or an internal error has halted: nothing comes in any
        // more. The driver exits so the supervisor restarts it, which resets the controller
        // and finds the devices again (the kernel's clients retry their calls), instead of
        // leaving the keyboard and mouse dead.
        let sts = rd(self.op, OP_USBSTS);
        if sts != u32::MAX && sts & (STS_HSE | STS_HCE) != 0 {
            println!(
                "[usb-driver] controller error (USBSTS {:#x}: {}{}): restarting the driver to reset it",
                sts,
                if sts & STS_HSE != 0 { "host system error" } else { "" },
                if sts & STS_HCE != 0 { " host controller error" } else { "" }
            );
            sys::exit(1);
        }
        self.drain_events();
        // wave15 GU: ports that lost their device during setup are looked at again
        if !self.lost.is_empty() {
            self.retry_lost();
        }
        // wave16 GM: root ports whose change raised no event
        if self.ready {
            self.poll_ports();
        }
        if !self.eject_pending.is_empty() {
            self.power_off_pending(); // w23-u
        }
        if !self.port_changes.is_empty() || !self.hub_changes.is_empty() {
            self.handle_port_changes();
        }
        self.recover_failed();
    }
}

/// Value of a `key=<number>` argument (decimal or `0x` hex).
fn arg(args: &[&str], key: &str) -> Option<u64> {
    let v = args.iter().find_map(|a| a.strip_prefix(key)?.strip_prefix('='))?;
    match v.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    }
}

/// Driver entry point: takes over the controller, sets up the devices on its ports and
/// serves input and disk requests.
fn main(args: &[&str]) {
    let (Some(mmio), Some(len)) = (arg(args, "mmio"), arg(args, "len")) else {
        println!("[usb-driver] no controller given (mmio=... len=...)");
        return;
    };
    let cap = match sys::physmap(mmio, len as usize) {
        Ok(r) => r,
        Err(e) => {
            println!("[usb-driver] cannot map the registers at {:#x}: error {}", mmio, e);
            return;
        }
    };
    let caplen = rd(cap, CAP_CAPLENGTH) & 0xFF;
    let version = rd(cap, CAP_CAPLENGTH) >> 16;
    let p1 = rd(cap, CAP_HCSPARAMS1);
    let hcc = rd(cap, CAP_HCCPARAMS1);
    let mem = match Dma::alloc(MEM_PAGES) {
        Ok(m) => m,
        Err(e) => {
            println!("[usb-driver] {}", e);
            return;
        }
    };
    if hcc & 1 == 0 && mem.phys >= 0x1_0000_0000 {
        println!("[usb-driver] the controller reaches only 32-bit addresses and the DMA memory is above 4 GiB");
        return;
    }
    // MSI-X: the kernel enabled it with vector 0 masked; the table is in the register
    // window, so this driver writes the vector's message and unmasks it
    if let Some(spec) = args.iter().find_map(|a| a.strip_prefix("msix=")) {
        let parts: Vec<u64> = spec.split(':').filter_map(|p| u64::from_str_radix(p.trim_start_matches("0x"), 16).ok()).collect();
        match parts[..] {
            [table, addr, data] if table >= mmio && table + 16 <= mmio + len => {
                let entry = unsafe { cap.add((table - mmio) as usize) };
                wr(entry, 0, addr as u32);
                wr(entry, 4, 0);
                wr(entry, 8, data as u32);
                wr(entry, 12, 0); // unmasked
            }
            _ => println!("[usb-driver] MSI-X table outside the register window: interrupts unavailable"),
        }
    }
    let irq = arg(args, "irq").map(|i| i as u8).filter(|&i| sys::irq_register(i).is_ok());
    let mut hc = Xhci {
        cap,
        op: unsafe { cap.add(caplen as usize) },
        rt: unsafe { cap.add((rd(cap, CAP_RTSOFF) & !0x1F) as usize) },
        db: unsafe { cap.add((rd(cap, CAP_DBOFF) & !0x3) as usize) },
        irq,
        max_slots: p1 & 0xFF,
        max_ports: p1 >> 24,
        ctx: if hcc & (1 << 2) != 0 { 64 } else { 32 },
        mem,
        cmd: Ring::new(mem.at(MEM_CMD_RING)),
        ev_deq: 0,
        ev_cycle: true,
        devices: Vec::new(),
        cmds_done: Vec::new(),
        cmd_waits: Vec::new(),
        ep0_done: Vec::new(),
        bulk_done: Vec::new(),
        port_changes: Vec::new(),
        eject_pending: Vec::new(),
        ejected_ports: Vec::new(),
        hub_changes: Vec::new(),
        out: Vec::new(),
        disks: [0; storage::MAX_DISKS],
        disk_generation: 0,
        units: hydra_rt::blockunits::Units { pool: None },
        pool_generation: 0,
        pool_part: None,
        // wave15 GU begin
        protos: ports::protocols(hcc >> 16, |off| if off + 4 <= len as usize { rd(cap, off) } else { u32::MAX }),
        warm_left: [ports::MAX_WARM_RESETS; 256],
        lost: Vec::new(),
        lost_at_start: 0,
        // wave15 GU end
        // wave16 GN: the epoch tells clients a restarted driver's handles apart
        udev: usbdev::UsbDevState::new(unsafe { core::arch::x86_64::_rdtsc() } | 1),
        // wave16 GM begin
        ready: false,
        port_poll: Deadline(0, 0),
        attach_fail: [0; 256],
        warm_next: [0; 256],
        logged_sc: [0; 256],
        // wave16 GM end
        // wave17 GB begin
        serving: false,
        pumping: false,
        deferred: VecDeque::new(),
        work: nest::Work::Background,
        busy_slot: 0,
        nested: false,
        disk_window: None,
        nested_served: 0,
        input_window: core::ptr::null_mut(),
        leds_pending: None,
        pumped: 0,
        // wave17 GB end
        test_setup_ms: arg(args, "slowsetup").unwrap_or(0),
        asleep: false, // w26-p
        nousblp: args.contains(&"nousblp"),
    };
    println!(
        "[usb-driver] xHCI {}.{:02x} at {:#x}: {} ports, {} slots, {}-byte contexts, {}",
        version >> 8,
        version & 0xFF,
        mmio,
        hc.max_ports,
        hc.max_slots,
        hc.ctx,
        if irq.is_some() { "MSI interrupt" } else { "polled" }
    );
    hc.bios_handoff();
    if let Err(e) = hc.reset().and_then(|_| hc.start()) {
        println!("[usb-driver] {}", e);
        return;
    }
    // USB 3 links train on their own after the reset; give them a moment, then look at
    // every port with something connected
    sys::sleep_ms(50);
    for port in 1..=hc.max_ports {
        if hc.portsc(port) & PORT_CCS != 0 && !hc.port_changes.contains(&port) {
            hc.port_changes.push(port);
        }
    }
    hc.drain_events();
    hc.handle_port_changes();
    // Devices behind hubs that reported their ports while the others were set up
    hc.housekeeping();
    // wave15 GU: a device lost during setup (the routing switch from EHCI) or a stuck USB 3
    // port: wait for it before the pool is chosen
    hc.lost_at_start = hc.lost.len();
    hc.settle();
    hc.lost_at_start = 0;
    hc.choose_pool(args);
    // The disk endpoint first: once the input endpoint is registered the supervisor
    // starts the services that may use the disks
    hc.disk_window = match sys::svc_register(ENDPOINT_USB_DISK) {
        Ok(w) => Some(w as *mut u8),
        Err(e) => {
            println!("[usb-driver] cannot register on endpoint {:#x}: error {}; no USB disks", ENDPOINT_USB_DISK, e);
            None
        }
    };
    // wave16 GN: the USB device protocol (other drivers' devices), before the input
    // endpoint too (the supervisor starts usbnet-driver once that is registered)
    match sys::svc_register(ENDPOINT_USB_DEV) {
        Ok(w) => hc.udev.window = w as *mut u8,
        Err(e) => println!("[usb-driver] cannot register on endpoint {:#x}: error {}; no USB device protocol", ENDPOINT_USB_DEV, e),
    }
    let mut server = match Server::register(ENDPOINT_INPUT_DEV) {
        Ok(s) => s,
        Err(e) => {
            println!("[usb-driver] cannot register on endpoint {:#x}: error {}", ENDPOINT_INPUT_DEV, e);
            return;
        }
    };
    println!("[usb-driver] ready: {} device(s), {} disk(s)", hc.devices.len(), hc.disks.iter().filter(|&&s| s != 0).count());
    // wave16 GM begin: normal operation; the ports' status as start-up left it, for the log
    // (a port whose change bits stayed set raises no events: the periodic look takes it)
    hc.ready = true;
    {
        let mut line = alloc::string::String::new();
        for port in 1..=hc.max_ports {
            let sc = hc.portsc(port);
            hc.logged_sc[port as usize & 0xFF] = sc;
            let _ = core::fmt::Write::write_fmt(&mut line, format_args!(" {}{}:{:#x}", port, if hc.is_usb3(port) { "s" } else { "" }, sc));
        }
        println!("[usb-driver] ports (s: USB 3):{}", line);
    }
    // wave16 GM end
    // wave17 GB begin: the request loop (requests taken during a wait come first, in order)
    hc.input_window = server.window().as_mut_ptr();
    hc.serving = true;
    // wave18 GB: the driver's own work runs between requests, not inside them; the receive
    // ends at the controller's interrupt too (a port change is handled at once) and at least
    // every half second (the ports' periodic look)
    loop {
        hc.background();
        // w28-s review round 1: devices that came or went in `background`'s port changes
        hc.kernel_doorbell();
        let (id, msg) = match hc.deferred.pop_front() {
            Some(r) => r,
            None => {
                if let Some(irq) = hc.irq {
                    let _ = sys::irq_ack(irq);
                }
                match sys::svc_recv_notify(ENDPOINT_INPUT_DEV, IDLE_TICKS) {
                    Ok((0, _)) | Err(_) => continue,
                    Ok(r) => r,
                }
            }
        };
        hc.serve(id, msg);
    }
    // wave17 GB end
}
