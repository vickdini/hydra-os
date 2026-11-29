//! # input-server: Hydra's input service (wave 8, Group I)
//!
//! Serves the Linux event devices `/dev/input/event0..2` (the keyboard, the relative mouse,
//! the absolute pointer) on its own endpoint ([`ENDPOINT_INPUT_SERVER`], service
//! [`LXS_INPUT`]), on the service runtime (`hydra_rt::svcrt`). Moved from the kernel's
//! `compat/linux/evdev.rs`, which stays as the switch back (`lx.input=kernel`, `lx=kernel`).
//!
//! - **Input** comes from the kernel's raw input ring (`src/ipc/input.rs`), a memory object
//!   this service maps (`SYS_LX_OBJ` [`LX_OBJ_INPUT_RING`]); the interrupt paths append to
//!   it and raise [`NOTIFY_INPUT`]. The main thread then translates the new records
//!   ([`xlate`]), appends the events to every open file's queue, completes waiting reads and
//!   sets the files' readiness words (`poll`/`epoll` in the kernel read them).
//! - **Opens** of character major 13 come here (`LX_SVC_CLAIM_MAJOR`); `read`, `write` and
//!   `ioctl` on the objects are forwarded here by descriptor.
//! - **Restart** (Transparent, `docs/linux-services-design.md` section 5): the new instance
//!   adopts the open files of the old one (their key is the device number; the revoked ones
//!   are listed in the kept state), so programs' descriptors keep working; input typed
//!   meanwhile waits in the kernel's ring.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use hydra_rt::protocol;
use hydra_rt::protocol::*;
use hydra_rt::svcrt::{self, objs, Answer, Cx, Event};
use hydra_rt::{println, sys, Message};

#[allow(dead_code)] // (the producer half is the kernel's)
#[path = "../../../../src/ipc/input_ring.rs"]
mod input_ring;
#[allow(dead_code)] // (some helpers serve the host tests)
mod xlate;

use input_ring::RingView;
use xlate::{Queue, Translator};

hydra_rt::entry!(main);

const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const ENOSYS: i64 = -38;
const ERESTARTSYS: i64 = -512;

/// Readiness: readable (`POLLIN | POLLRDNORM`).
const READABLE: u32 = 0x41;
/// Readiness of a revoked file (`POLLERR | POLLHUP`).
const GONE: u32 = 0x18;
/// Largest read served at once (bytes).
const READ_MAX: usize = 24 * 256;

/// A read waiting for events: its request, buffer and length.
struct Waiting {
    id: u64,
    buf: u64,
    len: usize,
}

/// One open event device.
struct File {
    dev: usize,
    queue: Queue,
    revoked: bool,
    reads: Vec<Waiting>,
}

/// Everything the workers and the main thread share.
struct State {
    tr: Translator,
    files: BTreeMap<u32, File>,
    /// Per device: the file that grabbed it (`EVIOCGRAB`), the only one that gets its events.
    grab: [Option<u32>; xlate::DEVICES],
    /// The ring's drop count already reported (`SYN_DROPPED`).
    drops: u64,
    /// The translator state last written to the kept state (what is held).
    saved: [u8; xlate::SAVED_LEN],
}

static STATE: spin::Mutex<State> =
    spin::Mutex::new(State { tr: Translator::new(), files: BTreeMap::new(), grab: [None; xlate::DEVICES], drops: u64::MAX, saved: [0; xlate::SAVED_LEN] });
/// Serializes whole pumps, the delivery of completed reads included (two reads of one
/// descriptor completed by two pumps keep their order).
static PUMP: spin::Mutex<()> = spin::Mutex::new(());
/// Where the ring is mapped.
static RING: AtomicU64 = AtomicU64::new(0);
/// Requests a signal interrupted before their read was waiting (the interrupt note can be
/// taken by another thread first); `read` answers them `ERESTARTSYS`. Under [`STATE`]'s lock.
static INTERRUPTED: spin::Mutex<Vec<u64>> = spin::Mutex::new(Vec::new());
/// Records translated since start.
static RECORDS: AtomicU64 = AtomicU64::new(0);

/// The kept-state area: record 0 lists the revoked files' slots (u32 each); record 1 holds
/// the translator's state (what is held: `Translator::save`).
static KEPT: spin::Mutex<Option<hydra_rt::kept::Kept>> = spin::Mutex::new(None);
const KEPT_LAYOUT: u32 = 1;
const KEPT_REC: usize = 512;

fn ring() -> Option<RingView> {
    let a = RING.load(Ordering::Acquire);
    // SAFETY: the ring object stays mapped for the life of the process
    (a != 0).then(|| unsafe { RingView::new(a as *mut u8) })
}

fn main(args: &[&str]) {
    // With lx.input=kernel (or lx=kernel) the kernel's own copy serves the devices: the
    // service registers (the supervisor waits for that) but serves nothing, as vfs-server
    // does with lx.vfs=kernel
    if sys::lx_obj(LX_OBJ_INPUT_CTL, 0, 0, 0) != Ok(1) {
        idle(args);
    }
    let handle = match sys::lx_obj(LX_OBJ_INPUT_RING, 0, 0, 0) {
        Ok(h) => h as u32,
        Err(e) => {
            println!("[input-server] no input ring: {}", e);
            sys::exit_group(1);
        }
    };
    let obj = hydra_rt::mem::MemObj::from_raw(handle);
    match obj.map(0, INPUT_RING_BYTES as u64, hydra_rt::mem::PROT_RW) {
        Ok(p) => {
            // SAFETY: just mapped, INPUT_RING_BYTES long, page aligned
            if !unsafe { RingView::new(p) }.valid() {
                println!("[input-server] the input ring is not set up");
                sys::exit_group(1);
            }
            RING.store(p as u64, Ordering::Release);
        }
        Err(e) => {
            println!("[input-server] cannot map the input ring: {}", e);
            sys::exit_group(1);
        }
    }
    let _ = obj.into_raw();
    let cfg = svcrt::Config { name: "input-server", endpoint: ENDPOINT_INPUT_SERVER, workers: svcrt::workers_arg(args, 2), subscribe: None };
    let mut svc = match svcrt::start(&cfg, serve) {
        Ok(s) => s,
        Err(e) => {
            println!("[input-server] cannot start: {}", e);
            sys::exit_group(1);
        }
    };
    svcrt::notes::init(svc.window().as_mut_ptr(), on_note);
    objs::init(svc.area, ENDPOINT_INPUT_SERVER);
    kept_init();
    let adopted = adopt_files();
    leds_from_kernel(); // wave12 CK
    if let Err(e) = svc.online() {
        println!("[input-server] cannot go online: {}", e);
        sys::exit_group(1);
    }
    if let Err(e) = sys::lx_svc(LX_SVC_CLAIM_MAJOR, 13, 0, 0) {
        println!("[input-server] cannot claim major 13: {}", e);
        sys::exit_group(1);
    }
    let (h, t, d) = ring().map_or((0, 0, 0), |r| r.counters());
    println!("[input-server] online: endpoint {:#x}, {} files adopted, ring {} appended / {} taken / {} dropped", ENDPOINT_INPUT_SERVER, adopted, h, t, d);
    // What waited in the ring during the restart, and the adopted files' readiness, at once
    pump();
    objs::flush();
    loop {
        match svc.recv(100) {
            Event::Request(id, _) => svc.reply(id, &Message::new(MSG_LX_REPLY as u64, [ENOSYS as u64, 0, 0, 0])),
            Event::Notify(_) | Event::Idle => {}
        }
        svcrt::notes::drain_all();
        pump();
        objs::flush();
    }
}

/// Input is the kernel's: registered and online, but no major claimed and no ring mapped,
/// so no call ever comes; answers the supervisor's heartbeats.
fn idle(args: &[&str]) -> ! {
    let cfg = svcrt::Config { name: "input-server", endpoint: ENDPOINT_INPUT_SERVER, workers: svcrt::workers_arg(args, 1).min(1), subscribe: None };
    let mut svc = match svcrt::start(&cfg, serve) {
        Ok(s) => s,
        Err(e) => {
            println!("[input-server] cannot start: {}", e);
            sys::exit_group(1);
        }
    };
    svcrt::notes::init(svc.window().as_mut_ptr(), on_note);
    objs::init(svc.area, ENDPOINT_INPUT_SERVER);
    let _ = svc.online();
    println!("[input-server] input is served by the kernel (lx.input=kernel): idle");
    loop {
        if let Event::Request(id, _) = svc.recv(0) {
            svc.reply(id, &Message::new(MSG_LX_REPLY as u64, [ENOSYS as u64, 0, 0, 0]));
        }
        svcrt::notes::drain_all();
    }
}

/// Translates the ring's new records, queues the events on the open files, completes the
/// reads that can be completed and updates readiness.
fn pump() {
    let Some(ring) = ring() else { return };
    if !ring.pending() {
        return;
    }
    let _p = PUMP.lock();
    let mut done: Vec<(u64, u64, Vec<u8>)> = Vec::new();
    let save = {
        let mut st = STATE.lock();
        let st = &mut *st;
        let mut out = xlate::per_dev();
        let mut now = 0;
        let n = ring.take(|r| {
            now = r.time;
            st.tr.feed(&r, &mut out)
        });
        RECORDS.fetch_add(n as u64, Ordering::Relaxed);
        // Records the kernel had to drop (a full ring): clients resynchronize
        let drops = ring.counters().2;
        if st.drops != u64::MAX && drops != st.drops {
            xlate::mark_dropped(&mut out, now);
        }
        st.drops = drops;
        deliver(st, &out, now, &mut done);
        // What is held, for a restarted instance (only when it changed)
        let cur = st.tr.save();
        (cur[..99] != st.saved[..99]).then(|| {
            st.saved = cur;
            cur
        })
    };
    if let Some(b) = save {
        if let Some(k) = KEPT.lock().as_mut() {
            k.put(1, &b);
        }
    }
    finish(done);
}

/// Appends the events in `out` to the files of their devices (a grabbed device's to its
/// grabber only), completes the reads that can be, sets readiness.
fn deliver(st: &mut State, out: &xlate::PerDev, now: u64, done: &mut Vec<(u64, u64, Vec<u8>)>) {
    for (slot, f) in st.files.iter_mut() {
        if f.revoked || out[f.dev].is_empty() || !xlate::receives(st.grab[f.dev], *slot) {
            continue;
        }
        f.queue.extend(&out[f.dev], now);
        complete_reads(f, done);
        objs::set(*slot, if f.queue.is_empty() { 0 } else { READABLE }, 0);
    }
}

/// Hands queued events to `f`'s waiting reads (collected in `done`: request, buffer, bytes).
fn complete_reads(f: &mut File, done: &mut Vec<(u64, u64, Vec<u8>)>) {
    while !f.queue.is_empty() && !f.reads.is_empty() {
        let w = f.reads.remove(0);
        let mut buf = alloc::vec![0u8; w.len.min(READ_MAX)];
        let n = f.queue.take(&mut buf);
        buf.truncate(n);
        done.push((w.id, w.buf, buf));
    }
}

/// Writes the collected read results and completes their calls (outside the lock).
fn finish(done: Vec<(u64, u64, Vec<u8>)>) {
    for (id, ptr, data) in done {
        let r = if data.is_empty() {
            0
        } else {
            match sys::lx_write(id, ptr, &data) {
                Ok(()) => data.len() as i64,
                Err(e) => e,
            }
        };
        let _ = sys::lx_complete(id, r);
    }
}

/// A notification from the kernel.
fn on_note(kind: u64, a: u64, b: u64, _c: u64) {
    match kind {
        LX_NOTE_CLOSE if b == LX_OBJ_KIND_EVDEV as u64 => {
            let slot = a as u32;
            let f = {
                let mut st = STATE.lock();
                for g in st.grab.iter_mut() {
                    if *g == Some(slot) {
                        *g = None;
                    }
                }
                st.files.remove(&slot)
            };
            // (only a slot this instance holds: a note about an old instance's object must
            // not free a slot that was given out again)
            if let Some(f) = f {
                for w in f.reads {
                    let _ = sys::lx_complete(w.id, EBADF);
                }
                if f.revoked {
                    kept_revoked(slot, false);
                }
                objs::set(slot, 0, 0);
                objs::free(slot);
            }
        }
        LX_NOTE_INTERRUPT => {
            let found = {
                let mut st = STATE.lock();
                let mut found = false;
                for f in st.files.values_mut() {
                    if let Some(i) = f.reads.iter().position(|w| w.id == a) {
                        f.reads.remove(i);
                        found = true;
                        break;
                    }
                }
                if !found {
                    // Its read may not be waiting yet: it looks here before it waits
                    let mut i = INTERRUPTED.lock();
                    if i.len() >= 64 {
                        i.remove(0);
                    }
                    i.push(a);
                }
                found
            };
            if found {
                let _ = sys::lx_complete(a, ERESTARTSYS);
            }
        }
        _ => {}
    }
}

/// Serves one forwarded call.
fn serve(c: &LxCall, page: *mut u8) -> Answer {
    svcrt::notes::drain_to(c.note_seq);
    let cx = Cx::from_call(c, page);
    let r = match c.nr {
        LX_KCALL_DEVOPEN => (open(&cx, c.dev, c.args[1]), 0),
        0 if c.obj != LX_OBJ_NONE => read(&cx),
        1 if c.obj != LX_OBJ_NONE => (write(&cx), 0),
        16 if c.obj != LX_OBJ_NONE => (ioctl(&cx), 0),
        _ => (ENOSYS, 0),
    };
    objs::flush();
    r
}

/// `open` of `/dev/input/event*` (device number `rdev`, open flags `flags`).
fn open(cx: &Cx, rdev: u64, flags: u64) -> i64 {
    let minor = (rdev & 0xFF) | ((rdev >> 12) & 0xFFF00);
    let Some(dev) = xlate::dev_of_minor(minor) else { return -6 }; // ENXIO
    // Input from before the open is not this file's
    pump();
    let slot = match objs::alloc() {
        Ok(s) => s,
        Err(e) => return e,
    };
    STATE.lock().files.insert(slot, File { dev, queue: Queue::new(), revoked: false, reads: Vec::new() });
    let name = alloc::format!("/dev/input/event{}", dev);
    match objs::install_keyed(cx, slot, LX_OBJ_KIND_EVDEV, flags as u32 & 0o2004000, 0o020660, name.as_bytes(), 0, rdev) {
        Ok(fd) => fd,
        Err(e) => {
            STATE.lock().files.remove(&slot);
            objs::set(slot, 0, 0);
            objs::free(slot);
            e
        }
    }
}

/// `read` of an event device: whole events; waits (answered later) when none are queued.
fn read(cx: &Cx) -> Answer {
    let slot = cx.c.obj as u32;
    let (ptr, len) = (cx.args[1], cx.args[2] as usize);
    if len < 24 {
        return (EINVAL, 0);
    }
    pump();
    let data = {
        let mut st = STATE.lock();
        let Some(f) = st.files.get_mut(&slot) else { return (EBADF, 0) };
        if f.revoked {
            return (ENODEV, 0);
        }
        if f.queue.is_empty() {
            if cx.nonblock() {
                return (EAGAIN, 0);
            }
            {
                let mut i = INTERRUPTED.lock();
                if let Some(k) = i.iter().position(|&x| x == cx.id) {
                    i.remove(k);
                    return (ERESTARTSYS, 0);
                }
            }
            f.reads.push(Waiting { id: cx.id, buf: ptr, len });
            return (0, LX_REPLY_PENDING);
        }
        let mut buf = alloc::vec![0u8; len.min(READ_MAX)];
        let n = f.queue.take(&mut buf);
        buf.truncate(n);
        objs::set(slot, if f.queue.is_empty() { 0 } else { READABLE }, 0);
        buf
    };
    match cx.copy_out(ptr, &data) {
        Ok(()) => (data.len() as i64, 0),
        Err(e) => (e, 0),
    }
}

// wave12 CK begin
/// Serializes changes of the keyboard lights (the state and the kernel call in one order).
static LEDS: spin::Mutex<()> = spin::Mutex::new(());
/// Largest part of a write looked at for `EV_LED` events (bytes: 170 events).
const WRITE_SCAN: usize = 24 * 170;

/// `write` of an event device: events injected. On the keyboard, `EV_LED` events (KWin's
/// and libinput's lights) go to the kernel, which drives the PS/2 and USB keyboards' lights
/// (Num and Caps Lock; Scroll Lock is the kernel's own, toggled by its key); everything else
/// is accepted and ignored. Whole events are taken.
fn write(cx: &Cx) -> i64 {
    let len = (cx.args[2].min(1 << 30) / 24 * 24) as usize;
    let dev = match STATE.lock().files.get(&(cx.c.obj as u32)) {
        None => return EBADF,
        Some(f) if f.revoked => return ENODEV,
        Some(f) => f.dev,
    };
    if dev == 0 && len > 0 {
        let buf = match cx.copy_in(cx.args[1], len.min(WRITE_SCAN)) {
            Ok(b) => b,
            Err(e) => return e,
        };
        let _l = LEDS.lock();
        // (from the kernel's: Scroll Lock is toggled there by its key)
        leds_from_kernel();
        let old = STATE.lock().tr.leds;
        let new = xlate::led_write(&buf, old);
        if new != old {
            STATE.lock().tr.leds = new;
            if let Err(e) = sys::lx_obj(LX_OBJ_INPUT_CTL, INPUT_CTL_SET_LEDS, new as u64, 0) {
                println!("[input-server] cannot set the keyboard lights: {}", e);
            }
        }
    }
    len as i64
}

/// The keyboard lights as the kernel keeps them (a new instance starts from them).
fn leds_from_kernel() {
    if let Ok(l) = sys::lx_obj(LX_OBJ_INPUT_CTL, INPUT_CTL_GET_LEDS, 0, 0) {
        STATE.lock().tr.leds = l as u8 & 7;
    }
}
// wave12 CK end

/// `ioctl` of an event device.
fn ioctl(cx: &Cx) -> i64 {
    let slot = cx.c.obj as u32;
    let (cmd, arg) = (cx.args[1], cx.args[2]);
    // (the state queries see what is already in the ring)
    pump();
    // wave12 CK: EVIOCGLED answers the kernel's lights (Scroll Lock is toggled there)
    if (cmd >> 8) & 0xFF == 0x45 && cmd & 0xFF == 0x19 {
        leds_from_kernel();
    }
    let answer = {
        let st = STATE.lock();
        let Some(f) = st.files.get(&slot) else { return EBADF };
        if f.revoked {
            return ENODEV; // as Linux: a revoked file answers nothing
        }
        xlate::ioctl(f.dev, cmd, &st.tr)
    };
    match answer {
        xlate::Answer::Val(v) => v,
        xlate::Answer::Out { data, cap, len } => {
            let n = cap.min(data.len());
            if n > 0 {
                if let Err(e) = cx.copy_out(arg, &data[..n]) {
                    return e;
                }
            }
            if len {
                n as i64
            } else {
                0
            }
        }
        xlate::Answer::Grab => {
            let mut st = STATE.lock();
            let Some(dev) = st.files.get(&slot).map(|f| f.dev) else { return EBADF };
            match xlate::grab(st.grab[dev], slot, arg != 0) {
                Ok(g) => {
                    st.grab[dev] = g;
                    0
                }
                Err(e) => e,
            }
        }
        xlate::Answer::Revoke => {
            // EVIOCREVOKE: the file stops working for good (logind on a session switch)
            let reads = {
                let mut st = STATE.lock();
                let Some(f) = st.files.get_mut(&slot) else { return EBADF };
                f.revoked = true;
                f.queue.clear();
                let (dev, reads) = (f.dev, core::mem::take(&mut f.reads));
                if st.grab[dev] == Some(slot) {
                    st.grab[dev] = None;
                }
                objs::set(slot, GONE, 0);
                kept_revoked(slot, true);
                reads
            };
            for w in reads {
                let _ = sys::lx_complete(w.id, ENODEV);
            }
            0
        }
    }
}

// ----------------------------------------------------------------------
// Restart support
// ----------------------------------------------------------------------

/// Maps and checks the kept state, before going online.
fn kept_init() {
    let size = hydra_rt::kept::Kept::size_for(2, KEPT_REC);
    match sys::lx_svc_kept(size) {
        Ok(p) => {
            // SAFETY: the kernel mapped `size` bytes at `p` for this process alone
            let (k, a) = unsafe { hydra_rt::kept::Kept::open(p, size, KEPT_LAYOUT, KEPT_REC) };
            if !a.fresh {
                println!("[input-server] kept state adopted ({} bad records)", a.bad_records);
            }
            *KEPT.lock() = Some(k);
        }
        Err(e) => println!("[input-server] no kept state: {}", e),
    }
}

/// The revoked slots in kept record 0 of `k`.
fn revoked_in(k: &hydra_rt::kept::Kept) -> Vec<u32> {
    k.get(0).map_or(Vec::new(), |b| b.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).filter(|&s| s != u32::MAX).collect())
}

/// The revoked slots listed in the kept state.
fn kept_revoked_list() -> Vec<u32> {
    KEPT.lock().as_ref().map_or(Vec::new(), revoked_in)
}

/// Adds (`on`) or removes slot `slot` from the kept list of revoked files (one lock across
/// the read and the write: revokes and closes on several threads do not lose each other's
/// changes). At most `KEPT_REC / 4` (128) revoked files are remembered across a restart.
fn kept_revoked(slot: u32, on: bool) {
    let mut g = KEPT.lock();
    let Some(k) = g.as_mut() else { return };
    let mut list = revoked_in(k);
    list.retain(|&s| s != slot);
    if on {
        list.push(slot);
    }
    list.truncate(KEPT_REC / 4);
    let mut rec = alloc::vec![0xFFu8; KEPT_REC];
    for (i, s) in list.iter().enumerate() {
        rec[i * 4..i * 4 + 4].copy_from_slice(&s.to_le_bytes());
    }
    k.put(0, &rec);
}

/// Forgets every kept revoked slot (nothing was adopted).
fn kept_revoked_clear() {
    if let Some(k) = KEPT.lock().as_mut() {
        k.put(0, &[0xFFu8; KEPT_REC]);
    }
}

/// A Transparent restart: the old instance's open files are taken again (slot, device from
/// the key, revoked from the kept list). Returns how many.
fn adopt_files() -> usize {
    let mut found: Vec<LxSvcObj> = Vec::new();
    let mut buf = [LxSvcObj::default(); 64];
    let mut start = 0u32;
    while let Ok(n) = sys::lx_svc_list(&mut buf, start) {
        if n == 0 {
            break;
        }
        found.extend_from_slice(&buf[..n]);
        start = buf[n - 1].slot + 1;
    }
    if found.is_empty() {
        kept_revoked_clear();
        return 0;
    }
    for o in &found {
        let minor = (o.key & 0xFF) | ((o.key >> 12) & 0xFFF00);
        if o.kind != LX_OBJ_KIND_EVDEV || xlate::dev_of_minor(minor).is_none() {
            let _ = sys::lx_svc_dead(o.slot);
        }
    }
    if sys::lx_svc_adopt().is_err() {
        kept_revoked_clear();
        return 0; // not a Transparent restart: the kernel makes them stale
    }
    let revoked = kept_revoked_list();
    let mut n = 0;
    let mut st = STATE.lock();
    for o in &found {
        let minor = (o.key & 0xFF) | ((o.key >> 12) & 0xFFF00);
        let Some(dev) = xlate::dev_of_minor(minor).filter(|_| o.kind == LX_OBJ_KIND_EVDEV) else { continue };
        if objs::reserve(o.slot) {
            let gone = revoked.contains(&o.slot);
            st.files.insert(o.slot, File { dev, queue: Queue::new(), revoked: gone, reads: Vec::new() });
            objs::set(o.slot, if gone { GONE } else { 0 }, 0);
            n += 1;
        } else {
            let _ = sys::lx_svc_dead(o.slot);
        }
    }
    // What was held when the old instance died: the adopted files see it let go (the old
    // instance's queued events are lost; a held key must not stay held in the client)
    let saved = KEPT.lock().as_ref().and_then(|k| k.get(1).map(|b| b.to_vec()));
    if let Some(t) = saved.as_deref().and_then(Translator::restore) {
        st.tr = t;
        if st.tr.any_held() {
            let now = sys::uptime_ticks() * 10_000_000;
            let mut out = xlate::per_dev();
            st.tr.release_all(&mut out, now);
            let mut done = Vec::new();
            deliver(&mut st, &out, now, &mut done);
            println!("[input-server] released what was held at the crash ({} events)", out.iter().map(|q| q.len()).sum::<usize>());
        }
        st.saved = st.tr.save();
    }
    drop(st);
    // Forget revoked slots that no longer exist
    for s in revoked {
        if !STATE.lock().files.contains_key(&s) {
            kept_revoked(s, false);
        }
    }
    n
}
