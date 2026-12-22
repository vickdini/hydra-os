// w25-t begin (the whole file)
//! # `/dev/uhid`: user-space HID devices (Bluetooth step 2, group 25-T)
//!
//! Character device 10:239 (Linux's misc `uhid`), root's alone (0600, as on Ubuntu). Each
//! open file is at most one HID device: `UHID_CREATE2` makes it (its report descriptor read
//! by [`super::uhid_xlate`]), the file then reads `UHID_START` (with the numbered-report
//! flags) and `UHID_OPEN` (the system keyboard and pointer are always open), as bluetoothd's
//! HID-over-GATT profile waits for them before it sends reports; `UHID_INPUT2` reports
//! become the same input records as a USB keyboard's or mouse's (into the kernel's input
//! ring, so the session gets them as from any keyboard); `UHID_DESTROY` or the file's close
//! lets every held key go. Reads return whole `struct uhid_event`s (4376 bytes, fewer if
//! the buffer is smaller, as Linux); a blocking read waits for an event, `poll` says when
//! one waits; a file is always writable. Requests to the device (`UHID_OUTPUT` for LEDs,
//! `GET_REPORT`, `SET_REPORT`) are not made: Hydra has no HID drivers asking for them.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use spin::Mutex;

use super::chardev::CharDevice;
use super::uhid_xlate::{self as x, Device, Rec};
use crate::task::wait::{QueueRef, WaitQueue, WaitSet};

/// The device number.
pub const RDEV: u64 = super::chardev::makedev(10, 239);
/// The minor number (misc).
pub const MINOR: u64 = 239;

const EINTR: i64 = -4;
const EAGAIN: i64 = -11;
const EINVAL: i64 = -22;
const EOPNOTSUPP: i64 = -95;
const EALREADY: i64 = -114;

/// Events a file holds for its reader (more are dropped, as Linux's `UHID_BUFSIZE`).
const OUTQ_MAX: usize = 32;

struct File {
    dev: Option<Device>,
    outq: VecDeque<Vec<u8>>,
    nonblock: bool,
}

struct Uhid {
    st: Mutex<File>,
    wq: Arc<WaitQueue>,
}

/// Opens the device (root's: the node's mode says who may).
pub fn open(flags: u32) -> Result<Arc<dyn CharDevice>, i64> {
    Ok(Arc::new(Uhid { st: Mutex::new(File { dev: None, outq: VecDeque::new(), nonblock: flags & 0o4000 != 0 }), wq: WaitQueue::new_shared() }))
}

/// Hands records to the input ring (as the USB driver's: with interrupts off).
fn feed(recs: &[Rec]) {
    if recs.is_empty() {
        return;
    }
    x86_64::instructions::interrupts::without_interrupts(|| {
        for r in recs {
            match r[0] {
                1 => crate::ipc::input::push_scancode(r[1]),
                2 => crate::ipc::input::push_mouse(i16::from_le_bytes([r[2], r[3]]) as i32, i16::from_le_bytes([r[4], r[5]]) as i32, r[6] as i8 as i32, r[1]),
                3 => crate::ipc::input::push_abs(u16::from_le_bytes([r[2], r[3]]), u16::from_le_bytes([r[4], r[5]]), r[6] as i8, r[1]),
                _ => {}
            }
        }
    });
}

impl Uhid {
    fn queue(&self, f: &mut File, ev: Vec<u8>) {
        if f.outq.len() < OUTQ_MAX {
            f.outq.push_back(ev);
        }
        self.wq.wake_all();
    }
}

impl Drop for Uhid {
    fn drop(&mut self) {
        let recs = self.st.lock().dev.as_mut().map(|d| d.release_all()).unwrap_or_default();
        feed(&recs);
    }
}

impl CharDevice for Uhid {
    fn read(&self, buf: &mut [u8]) -> i64 {
        if buf.len() < 4 {
            return EINVAL;
        }
        let mut waits = WaitSet::new();
        waits.add(QueueRef::Shared(self.wq.clone()));
        loop {
            waits.register();
            {
                let mut f = self.st.lock();
                if let Some(e) = f.outq.pop_front() {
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
        let Some(ty) = x::event_type(data) else { return EINVAL };
        let ev = &data[..data.len().min(x::EVENT_SIZE)];
        let mut recs = Vec::new();
        {
            let mut f = self.st.lock();
            match ty {
                x::UHID_CREATE2 => {
                    if f.dev.is_some() {
                        return EALREADY;
                    }
                    let d = match Device::create2(ev) {
                        Ok(d) => d,
                        Err(e) => return e,
                    };
                    crate::kprintln!(
                        "[uhid] {} (bus {:#x}, {:04x}:{:04x}): {}{}{}",
                        String::from_utf8_lossy(&d.name),
                        d.bus,
                        d.vendor,
                        d.product,
                        if d.keyboard.is_some() { "keyboard " } else { "" },
                        if d.pointer.is_some() { "pointer " } else { "" },
                        if d.consumer.is_some() { "media keys" } else { "" }
                    );
                    let flags = d.start_flags();
                    f.dev = Some(d);
                    self.queue(&mut f, x::event(x::UHID_START, &flags.to_le_bytes()));
                    self.queue(&mut f, x::event(x::UHID_OPEN, &[]));
                }
                x::UHID_INPUT2 => {
                    let Some(d) = f.dev.as_mut() else { return EINVAL };
                    let Some(report) = x::input2(ev) else { return EINVAL };
                    recs = d.input(report);
                }
                x::UHID_DESTROY => {
                    let Some(mut d) = f.dev.take() else { return EINVAL };
                    recs = d.release_all();
                    crate::kprintln!("[uhid] {} gone ({} reports)", String::from_utf8_lossy(&d.name), d.reports);
                }
                x::UHID_GET_REPORT_REPLY | x::UHID_SET_REPORT_REPLY => {}
                _ => return EOPNOTSUPP,
            }
        }
        feed(&recs);
        data.len() as i64
    }

    fn poll_events(&self) -> u32 {
        let f = self.st.lock();
        0x104 | if f.outq.is_empty() { 0 } else { 0x41 } // POLLOUT | POLLWRNORM, POLLIN | POLLRDNORM
    }
    fn add_wait_queues(&self, waits: &mut WaitSet) {
        waits.add(QueueRef::Shared(self.wq.clone()));
    }
    fn rdev(&self) -> u64 {
        RDEV
    }
    fn path(&self) -> String {
        String::from("/dev/uhid")
    }
    fn set_nonblock(&self, on: bool) {
        self.st.lock().nonblock = on;
    }
    fn nonblock(&self) -> bool {
        self.st.lock().nonblock
    }
}
// w25-t end
