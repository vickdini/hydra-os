//! # Root port decisions (wave15 GU; plain logic, host-tested in `tests/host-w15-u`)
//!
//! NUC, 2026-12-08: after a warm restart the firmware ran the stick (a USB 3 card reader)
//! through EHCI, at high speed. The kernel then routes the ports to xHCI (XUSB2PR and
//! USB3_PSSEN, `task::supervisor`), and the driver's reset of the USB 2 port made the
//! device leave it (a USB 3 device that fell back to USB 2 tries SuperSpeed again on a
//! USB 2 reset), so it was "disconnected during the reset" and dropped. Its SuperSpeed
//! port's later state was not looked at: a USB 3 port whose link sits in Inactive or
//! Compliance shows no device (CCS 0) and
//! raises only a link state change, which the driver ignored; such a port needs a warm
//! reset (xHCI 1.1 section 4.19.5.1) before the device can connect.
//!
//! What lives here: which ports are USB 3 (the Supported Protocol capabilities), what a
//! port's status asks for, and when to stop waiting for a lost device.

use alloc::vec::Vec;

/// PORTSC: Current Connect Status.
pub const CCS: u32 = 1 << 0;
/// PORTSC: Port Enabled.
pub const PED: u32 = 1 << 1;
/// PORTSC: Port Power.
pub const PP: u32 = 1 << 9;
/// PORTSC: Connect Status Change.
pub const CSC: u32 = 1 << 17;
/// PORTSC: Warm Port Reset Change.
pub const WRC: u32 = 1 << 19;
/// PORTSC: Port Reset Change.
pub const PRC: u32 = 1 << 21;
/// PORTSC: Warm Port Reset (USB 3 ports only; write 1).
pub const WPR: u32 = 1 << 31;

// wave16 GM begin
/// PORTSC: Port Link State Change.
pub const PLC: u32 = 1 << 22;
/// PORTSC: Cold Attach Status (USB 3 ports): far-end terminations were seen while the port
/// was disconnected and it could not move on to Enabled; software must warm-reset it (Linux
/// reports such a port as being in Compliance mode, which its hub driver warm-resets).
pub const CAS: u32 = 1 << 24;
/// PORTSC: every change bit (CSC, PEC, WRC, OCC, PRC, PLC, CEC; write 1 to clear).
pub const CHANGES: u32 = 0x00FE_0000;
/// How often a root port whose device cannot be set up is tried again by the periodic look
/// (until its device leaves).
pub const MAX_ATTACH_TRIES: u8 = 3;
/// The periodic look at the root ports (normal operation): a missed Port Status Change Event
/// (a change bit that was still set, so no 0 -> 1 transition raised one) costs at most this.
pub const POLL_MS: u64 = 1000;
/// A USB 3 port stuck in Inactive/Compliance whose warm resets are spent gets one more at
/// most this often (and at once when its status changes: a device was plugged in).
pub const WARM_REFILL_MS: u64 = 30_000;

/// Whether the periodic look should handle root port status `sc` (as if a Port Status
/// Change Event had come): a change bit is set (its event may never have come), the
/// connection disagrees with what the driver knows (`known`: a device is set up there), or
/// an empty USB 3 port is stuck and may still be warm-reset. A port with a device that failed
/// its setup `failures` times is left alone until it changes.
pub fn poll_wants(sc: u32, usb3: bool, known: bool, warm_left: bool, failures: u8) -> bool {
    if sc & CHANGES != 0 {
        return true;
    }
    let present = sc & CCS != 0;
    if present != known {
        return !present || failures < MAX_ATTACH_TRIES;
    }
    !known && warm_left && needs_warm_reset(sc, usb3)
}
// wave16 GM end

/// Link states (PORTSC.PLS) that matter here.
#[allow(dead_code)] // (named in the host tests)
pub const PLS_DISABLED: u32 = 4;
#[allow(dead_code)]
pub const PLS_RX_DETECT: u32 = 5;
pub const PLS_INACTIVE: u32 = 6;
#[allow(dead_code)]
pub const PLS_POLLING: u32 = 7;
pub const PLS_COMPLIANCE: u32 = 10;

/// Most warm resets of one port before the driver gives up on it (until a device connects
/// there again).
pub const MAX_WARM_RESETS: u8 = 3;
/// How long the driver waits for a device that left its port during setup (or for a USB 3
/// port being recovered) to come back, as Linux waits after the EHCI to xHCI switch.
pub const SETTLE_MS: u64 = 2000;

/// The link state of a PORTSC value.
pub fn link_state(sc: u32) -> u32 {
    (sc >> 5) & 0xF
}

/// A link state's name, for the log.
pub fn link_name(pls: u32) -> &'static str {
    match pls {
        0 => "U0",
        1 => "U1",
        2 => "U2",
        3 => "U3",
        4 => "Disabled",
        5 => "RxDetect",
        6 => "Inactive",
        7 => "Polling",
        8 => "Recovery",
        9 => "Hot Reset",
        10 => "Compliance",
        11 => "Test Mode",
        15 => "Resume",
        _ => "reserved",
    }
}

/// Whether a USB 3 root port with status `sc` needs a warm reset before a device can
/// connect: its link is in Inactive or Compliance (as Linux's
/// `hub_port_warm_reset_required`). Other link states without a device (U0..U3, Recovery,
/// Resume) pass during a normal unplug and are left alone; RxDetect (an empty port),
/// Polling (training) and Disabled (no power, or SuperSpeed off there) are never stuck.
/// Only powered ports.
pub fn needs_warm_reset(sc: u32, usb3: bool) -> bool {
    usb3 && sc & PP != 0 && (matches!(link_state(sc), PLS_INACTIVE | PLS_COMPLIANCE) || sc & CAS != 0) // wave16 GM: CAS
}

/// What to do with a root port, from its status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Nothing changes.
    Nothing,
    /// A new device: reset the port and set it up.
    Attach,
    /// The known device is gone: forget it (and what was behind it).
    Detach,
    /// The known device was replaced (connect change, port disabled): forget it, then set
    /// up the new one.
    Replace,
    /// A USB 3 port stuck without a device (see [`needs_warm_reset`]).
    WarmReset,
}

/// What root port status `sc` asks for: `usb3` the port is a USB 3 one, `known` a device
/// is set up on it, `warm_left` warm resets this port may still have.
pub fn decide(sc: u32, usb3: bool, known: bool, warm_left: bool) -> Action {
    let present = sc & CCS != 0;
    if known {
        if !present {
            return Action::Detach;
        }
        if sc & CSC != 0 && sc & PED == 0 {
            return Action::Replace;
        }
        return Action::Nothing;
    }
    if present {
        return Action::Attach;
    }
    if warm_left && needs_warm_reset(sc, usb3) {
        return Action::WarmReset;
    }
    Action::Nothing
}

/// The ports of one Supported Protocol capability: major revision (2 or 3), first port
/// (1-based) and count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Protocol {
    pub major: u8,
    pub first: u32,
    pub count: u32,
}

/// The Supported Protocol capabilities (extended capability ID 2) in the list starting at
/// dword offset `xecp` (HCCPARAMS1 bits 31:16; 0: none), read with `rd` (a byte offset
/// from the capability registers). At most 64 capabilities are walked.
pub fn protocols(xecp: u32, rd: impl Fn(usize) -> u32) -> Vec<Protocol> {
    let mut out = Vec::new();
    let mut off = xecp as usize * 4;
    for _ in 0..64 {
        if off == 0 {
            break;
        }
        let v = rd(off);
        if v == u32::MAX {
            break;
        }
        if v & 0xFF == 2 {
            let ports = rd(off + 8);
            let (first, count) = (ports & 0xFF, (ports >> 8) & 0xFF);
            if first != 0 && count != 0 {
                out.push(Protocol { major: (v >> 24) as u8, first, count });
            }
        }
        let next = ((v >> 8) & 0xFF) as usize;
        off = if next == 0 { 0 } else { off + next * 4 };
    }
    out
}

/// Whether root port `port` (1-based) is a USB 3 port by `protos`.
pub fn is_usb3(protos: &[Protocol], port: u32) -> bool {
    protos.iter().any(|p| p.major >= 3 && port >= p.first && port < p.first + p.count)
}

/// The settle wait after the first look at the ports (see [`SETTLE_MS`]): whether to keep
/// waiting, given that `lost` root ports still wait for their device (entries
/// [`recovered_entry`] has not taken away: an unrelated device such as a keyboard or a hub
/// does not end the wait), `stuck` USB 3 ports still need a warm reset, and the wait is
/// `expired`.
pub fn keep_settling(lost: usize, stuck: usize, expired: bool) -> bool {
    !expired && (stuck > 0 || lost > 0)
}

/// Which entry of `lost` (root ports that lost their device during setup, each with
/// whether it is a USB 3 port, oldest first) a device just set up on root port `port`
/// (`usb3`: a USB 3 port) recovers: the entry of that same port; else, for a device on a
/// USB 3 port, the oldest lost USB 2 port (a USB 3 device that fell back to USB 2 leaves its
/// USB 2 port on the reset and comes back on its SuperSpeed port). A device on another USB 2
/// port (the NUC's hub on port 4, a keyboard) recovers nothing.
pub fn recovered_entry(lost: &[(u32, bool)], port: u32, usb3: bool) -> Option<usize> {
    if let Some(i) = lost.iter().position(|&(p, _)| p == port) {
        return Some(i);
    }
    if usb3 {
        return lost.iter().position(|&(_, u3)| !u3);
    }
    None
}
