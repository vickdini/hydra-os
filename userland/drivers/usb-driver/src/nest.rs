//! # Which request a wait serves at once (wave 18, group 18-B)
//!
//! usb-driver is one thread. Whenever it waits for the controller (a command, a transfer, a
//! device's settling time) it takes the requests that arrive meanwhile (`Xhci::pump`). wave 17
//! answered only input requests and the supervisor's heartbeat there and kept every other
//! request until the current work was done. The work may be long: the set-up of a stick that
//! does not answer its first SCSI commands took about 30 s on the NUC (2026-12-18), and all
//! that time the USB device protocol's client (usbnet-driver, and through it net-server) and
//! the kernel's disk requests (its hot-plug task's disk list, in a hand-off that stopped every
//! other kernel task) waited for it.
//!
//! Now a request may also be served *inside* the wait (nested), one at a time, when it cannot
//! disturb the work that waits:
//! - it uses another window than the waiting request (a disk request inside a USB device
//!   protocol request or the reverse; both inside the driver's own work, such as a device's
//!   set-up), so one window never holds two requests' data;
//! - it is not for the device the waiting work uses (its slot), nor, during the driver's own
//!   work, for a hub (whose control endpoint that work may be using);
//! - no request is being served nested already (its own waits answer only input and
//!   heartbeats).
//!
//! The rest waits as before, in order. Everything a nested request may touch on the
//! controller is keyed by its device (command completions by their TRB, control and bulk
//! completions by slot and endpoint), and nested requests never add or remove devices (only
//! the driver's own work does), so the waiting work's device indexes stay valid.

/// What a request is, by its label.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    /// `MSG_INPUT_READ`: answered from the records already collected.
    Input,
    /// The supervisor's `MSG_SUPERVISOR_PING`.
    Heartbeat,
    /// The disk protocol (`MSG_BLOCK_*`, the disk endpoint's window).
    Disk,
    /// The USB device protocol (`MSG_USBDEV_*`, its own window).
    UsbDev,
    /// Anything else (answered `ENOSYS`).
    Other,
}

/// The labels' ranges (`hydra_rt::protocol`): `MSG_INPUT_READ`, `MSG_SUPERVISOR_PING`, the
/// block protocol `0x2000..0x2010`, the USB device protocol `0xB101..=0xB1FE`.
pub fn class(label: u32, input_read: u32, ping: u32) -> Class {
    if label == input_read {
        Class::Input
    } else if label == ping {
        Class::Heartbeat
    } else if (0x2000..0x2010).contains(&label) {
        Class::Disk
    } else if (0xB101..=0xB1FE).contains(&label) {
        Class::UsbDev
    } else {
        Class::Other
    }
}

/// What the driver is doing while it waits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Work {
    /// Its own work: port changes, devices set up or removed, failed endpoints restarted.
    Background,
    /// Serving a request of this class.
    Request(Class),
}

/// What a wait does with a request that arrived.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Take {
    /// Answered at once (input, heartbeat).
    Now,
    /// Served now, inside the wait.
    Nested,
    /// Kept until the work that waits is done.
    Later,
}

/// The decision for a request of `class` arriving during `work`.
/// - `nested`: a request is already being served inside a wait;
/// - `conflict`: the request is for the device the work uses, or for a hub ([`conflicts`]).
pub fn take(work: Work, nested: bool, class: Class, conflict: bool) -> Take {
    match class {
        Class::Input | Class::Heartbeat => Take::Now,
        Class::Other => Take::Later,
        Class::Disk | Class::UsbDev => {
            // (an input request's own waits are a keyboard's lights, at most 150 ms, on
            // whichever keyboard: nothing is nested there)
            if nested || conflict || work == Work::Request(class) || work == Work::Request(Class::Input) {
                Take::Later
            } else {
                Take::Nested
            }
        }
    }
}

/// Whether a request for device slot `target` (`None`: it names no device; `Some(0)`: a
/// device that is not there) conflicts with work on slot `busy` (0: none); `target_is_hub`
/// says the target is a hub.
pub fn conflicts(busy: u32, target: Option<u32>, target_is_hub: bool) -> bool {
    match target {
        None | Some(0) => false,
        Some(t) => (busy != 0 && t == busy) || target_is_hub,
    }
}
