// w24-t begin (the whole file)
//! # `/dev/rfkill` and the Bluetooth adapter's state (Bluetooth step 1, group 24-T)
//!
//! Character device 10:242, as Linux's rfkill core: each open file reads `struct
//! rfkill_event` records (8 bytes: `idx u32, type u8, op u8, soft u8, hard u8`): first an
//! `ADD` for each switch there is, then `ADD`/`DEL`/`CHANGE` as they come, went or changed
//! (blocking reads wait for one, `poll` says when one waits). Writing an event with op
//! `CHANGE` (one switch) or `CHANGE_ALL` (every switch of a type) sets the soft block.
//! The one switch is the Bluetooth adapter's (index 0, type `BLUETOOTH`, name `hci0`): its
//! state comes with the Bluetooth service's doorbell ([`changed`], the bits of
//! `BT_SIGNAL_RFKILL`), a soft block is sent to it (`MSG_BT_RFKILL`), which powers the
//! adapter off and refuses to power it on while blocked (as Linux does).
//!
//! Who may write (24-T review 1, M4): whoever opened it for writing, and the node is
//! 0664 root's: root, and the user of the active session, to whom hydra-logind gives the
//! node (its `uaccess` record, as udev and systemd-logind do on Ubuntu). A file opened
//! read-only cannot write (EBADF). bluetoothd and KDE's bluedevil (through BluezQt) read
//! it; BluezQt and `rfkill block bluetooth` write it.
//!
//! The adapter's `/sys/class/bluetooth/hci0` and `/sys/class/rfkill/rfkill0` entries are
//! rewritten by a kernel task when the state changes ([`super::devices::refresh_bt_tree`]).

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use spin::Mutex;

use super::chardev::CharDevice;
use crate::task::wait::{QueueRef, WaitQueue, WaitSet};

/// The device number.
pub const RDEV: u64 = super::chardev::makedev(10, 242);
/// The minor number.
pub const MINOR: u64 = 242;

const EINTR: i64 = -4;
const EAGAIN: i64 = -11;
const EINVAL: i64 = -22;
const ENODEV: i64 = -19;
const EIO: i64 = -5;

/// `RFKILL_TYPE_ALL`, `RFKILL_TYPE_BLUETOOTH`.
const TYPE_ALL: u8 = 0;
const TYPE_BLUETOOTH: u8 = 2;
/// `RFKILL_OP_ADD`, `DEL`, `CHANGE`, `CHANGE_ALL`.
const OP_ADD: u8 = 0;
const OP_DEL: u8 = 1;
const OP_CHANGE: u8 = 2;
const OP_CHANGE_ALL: u8 = 3;
/// `RFKILL_IOC_NOINPUT`, `RFKILL_IOC_MAX_SIZE`.
const IOC_NOINPUT: u64 = 0x5201;
const IOC_MAX_SIZE: u64 = 0x4004_5202;
/// Bytes of an event (`RFKILL_EVENT_SIZE_V1`; the extended one adds a byte of hard-block
/// reasons, sent once a program asked for it with `RFKILL_IOC_MAX_SIZE`).
const EVENT_V1: usize = 8;

/// The state the Bluetooth service last reported: bit 0 an adapter is there, bit 1 soft
/// blocked, bit 2 powered, bit 7 the word is valid; bits 8.. a change count.
static STATE: AtomicU64 = AtomicU64::new(0);
/// The open files' wait queue.
static WQ: spin::Once<Arc<WaitQueue>> = spin::Once::new();
/// The sysfs task runs (or is wanted again).
static TREE_TASK: AtomicBool = AtomicBool::new(false);
static TREE_AGAIN: AtomicBool = AtomicBool::new(false);

fn wq() -> &'static Arc<WaitQueue> {
    WQ.call_once(WaitQueue::new_shared)
}

/// The adapter's state now: (present, soft blocked, powered).
pub fn state() -> (bool, bool, bool) {
    let s = STATE.load(Ordering::Acquire);
    (s & 1 != 0, s & 2 != 0, s & 4 != 0)
}

/// The Bluetooth service's doorbell with `BT_SIGNAL_RFKILL` (bits 8..15 its state word,
/// see `bt-hci`), or its end (`SIGNAL_GONE`): readers are woken, the sysfs entries
/// rewritten. Runs in the signalling call: flags, a wake-up and a task.
pub fn changed(bits: u64) {
    let gone = bits == crate::ipc::service::SIGNAL_GONE;
    let word = if gone { 0x80 } else { (bits >> 8) & 0xFF };
    if word & 0x80 == 0 {
        return; // (no state with it)
    }
    let old = STATE.load(Ordering::Acquire);
    let st = word & 7;
    if old & 0x87 == st | 0x80 {
        return;
    }
    STATE.store(((old >> 8) + 1) << 8 | 0x80 | st, Ordering::Release);
    wq().wake_all();
    if TREE_TASK.swap(true, Ordering::AcqRel) {
        TREE_AGAIN.store(true, Ordering::Release);
    } else {
        crate::task::spawn("bt-sysfs", tree_task, crate::task::TaskPriority::Normal);
    }
}

fn tree_task() {
    loop {
        TREE_AGAIN.store(false, Ordering::Release);
        let (present, soft, _) = state();
        super::devices::refresh_bt_tree(present, soft);
        if !TREE_AGAIN.load(Ordering::Acquire) {
            TREE_TASK.store(false, Ordering::Release);
            if !TREE_AGAIN.load(Ordering::Acquire) || TREE_TASK.swap(true, Ordering::AcqRel) {
                break;
            }
        }
    }
    crate::task::exit();
}

/// One open file: what it has been told (the switch was announced, its soft state) and the
/// event size it reads.
struct Rfkill {
    st: Mutex<File>,
}

struct File {
    told: Option<bool>,
    size: usize,
    nonblock: bool,
    /// Opened for writing (`O_WRONLY` or `O_RDWR`).
    writable: bool,
}

/// Opens the device.
pub fn open(flags: u32) -> Result<Arc<dyn CharDevice>, i64> {
    Ok(Arc::new(Rfkill { st: Mutex::new(File { told: None, size: EVENT_V1, nonblock: flags & 0o4000 != 0, writable: flags & 3 != 0 }) }))
}

fn event(op: u8, soft: bool, size: usize) -> Vec<u8> {
    let mut e = alloc::vec![0u8; size];
    e[4] = TYPE_BLUETOOTH;
    e[5] = op;
    e[6] = soft as u8;
    e
}

impl Rfkill {
    /// The next event for this file, if one waits.
    fn next(&self, f: &mut File) -> Option<Vec<u8>> {
        let (present, soft, _) = state();
        match (f.told, present) {
            (None, true) => {
                f.told = Some(soft);
                Some(event(OP_ADD, soft, f.size))
            }
            (Some(_), false) => {
                f.told = None;
                Some(event(OP_DEL, false, f.size))
            }
            (Some(t), true) if t != soft => {
                f.told = Some(soft);
                Some(event(OP_CHANGE, soft, f.size))
            }
            _ => None,
        }
    }
}

/// Sets the adapter's soft block through the Bluetooth service.
fn set_block(on: bool) -> i64 {
    use crate::ipc::protocol::*;
    use crate::ipc::service;
    if !service::is_online(ENDPOINT_BT) {
        return ENODEV;
    }
    match service::call(ENDPOINT_BT, crate::ipc::Message::with_args(MSG_BT_RFKILL, [1, on as u64, 0, 0]), 300) {
        Ok(r) if r.label == MSG_BT_REPLY && (r.args[0] as i64) >= 0 => {
            // (its doorbell follows; the state is taken from the answer at once too)
            changed(BT_SIGNAL_RFKILL | (0x80 | (r.args[1] & 1) | (r.args[1] & 2) | (r.args[1] >> 1 & 4)) << 8);
            0
        }
        Ok(r) if r.label == MSG_BT_REPLY => r.args[0] as i64,
        _ => EIO,
    }
}

impl CharDevice for Rfkill {
    fn read(&self, buf: &mut [u8]) -> i64 {
        let mut waits = WaitSet::new();
        waits.add(QueueRef::Shared(wq().clone()));
        loop {
            waits.register();
            {
                let mut f = self.st.lock();
                if buf.len() < f.size.min(EVENT_V1) {
                    return EINVAL;
                }
                if let Some(e) = self.next(&mut f) {
                    let n = e.len().min(buf.len());
                    buf[..n].copy_from_slice(&e[..n]);
                    return n as i64;
                }
                if f.nonblock {
                    return EAGAIN;
                }
            }
            if super::proc::signal_pending() {
                return EINTR;
            }
            waits.wait(None);
        }
    }
    fn write(&self, data: &[u8]) -> i64 {
        if !self.st.lock().writable {
            return -9; // EBADF
        }
        if data.len() < EVENT_V1 {
            return EINVAL;
        }
        let (idx, ty, op, soft) = (u32::from_le_bytes([data[0], data[1], data[2], data[3]]), data[4], data[5], data[6] != 0);
        let ours = match op {
            OP_CHANGE => idx == 0 && (ty == TYPE_BLUETOOTH || ty == TYPE_ALL),
            OP_CHANGE_ALL => ty == TYPE_BLUETOOTH || ty == TYPE_ALL,
            _ => return EINVAL,
        };
        if !ours {
            // (another type or switch: none of those here)
            return if op == OP_CHANGE { ENODEV } else { data.len() as i64 };
        }
        if !state().0 {
            return if op == OP_CHANGE { ENODEV } else { data.len() as i64 };
        }
        let r = set_block(soft);
        if r < 0 {
            return r;
        }
        data.len() as i64
    }
    fn ioctl(&self, cmd: u64, arg: u64) -> i64 {
        match cmd {
            IOC_NOINPUT => 0,
            IOC_MAX_SIZE => {
                let mut b = [0u8; 4];
                if crate::lx::copy::read_user(arg, &mut b).is_err() {
                    return -14;
                }
                let n = u32::from_le_bytes(b) as usize;
                if n < EVENT_V1 {
                    return EINVAL;
                }
                self.st.lock().size = n.min(EVENT_V1 + 1);
                0
            }
            _ => -25,
        }
    }
    fn poll_events(&self) -> u32 {
        let f = self.st.lock();
        let (present, soft, _) = state();
        let pending = matches!((f.told, present), (None, true) | (Some(_), false)) || matches!(f.told, Some(t) if present && t != soft);
        0x104 | if pending { 0x41 } else { 0 } // POLLOUT | POLLWRNORM, POLLIN | POLLRDNORM
    }
    fn add_wait_queues(&self, waits: &mut WaitSet) {
        waits.add(QueueRef::Shared(wq().clone()));
    }
    fn rdev(&self) -> u64 {
        RDEV
    }
    fn path(&self) -> String {
        String::from("/dev/rfkill")
    }
    fn set_nonblock(&self, on: bool) {
        self.st.lock().nonblock = on;
    }
    fn nonblock(&self) -> bool {
        self.st.lock().nonblock
    }
}
// w24-t end
