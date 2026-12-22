//! # wave15 GR: the RAM disk's memory and the status page
//!
//! The live session copied into RAM ([`crate::zfs::toram`] does the copy and its check):
//! here the server's side of it, which the host tests do not build.
//!
//! - **Memory:** two kept memory objects of this server (`TORAM_KEY_STATE`: the status page
//!   and the block table; `TORAM_KEY_DATA`: the slots, sparse, `LX_MEM_BIG`). They outlive
//!   this server: a restarted instance finds the pool in RAM again ([`resume`]) and never
//!   touches the stick for it.
//! - **The status page** (page 0 of the state object, layout in `fsproto.rs`): the kernel
//!   reads it for the line under the boot logo, the boot log and `/run/hydra/toram`.
//! - **The words** the kernel passes (`toram=auto|full|install|off`, `ram_mib=N`): only on a
//!   live stick. Without them nothing here runs.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::zfs::fsproto::*;
use crate::zfs::server::{ZfsServer, ZFS_SERVER};
use crate::zfs::spa::{self, Vdev};
use crate::zfs::toram::{self, Ask, MemDisk, Mode};
use hydra_rt::mem::{MemObj, PROT_RW};

/// What the kernel asked for.
#[derive(Clone, Copy, Default)]
pub struct Args {
    /// `toram=`: present on a live stick only.
    pub ask: Option<Ask>,
    /// `ram_mib=`: the RAM the kernel counted.
    pub ram_mib: u64,
    /// wave15 GR: `toram_fail=1` (the word `toram_fail` at the start menu): the copy fails on
    /// purpose once done (a test of its memory going back).
    pub fail: bool,
    /// wave25 GL: `toram_wait=1` (the boot word `toram_wait`): a full copy is made before
    /// this server registers (before the desktop), as before wave 25, not in the background.
    pub wait: bool,
}

impl Args {
    /// From the server's arguments.
    pub fn parse(args: &[&str]) -> Self {
        let mut a = Args::default();
        for w in args {
            if let Some(v) = w.strip_prefix("toram=") {
                a.ask = Ask::parse(v);
            }
            if let Some(v) = w.strip_prefix("ram_mib=").and_then(|v| v.parse().ok()) {
                a.ram_mib = v;
            }
            if *w == "toram_fail=1" {
                a.fail = true;
            }
            if *w == "toram_wait=1" {
                a.wait = true; // wave25 GL
            }
        }
        a
    }
}

/// The mapped status page (0: none yet).
static PAGE: AtomicU64 = AtomicU64::new(0);

/// A word of the status page.
fn set(off: usize, v: u64) {
    let p = PAGE.load(Ordering::Acquire);
    if p != 0 {
        // SAFETY: the page is mapped for the process's life; the kernel reads it
        unsafe { core::ptr::write_volatile((p as usize + off) as *mut u64, v) };
    }
}

/// A word of the status page.
fn get(off: usize) -> u64 {
    let p = PAGE.load(Ordering::Acquire);
    // SAFETY: as in `set`
    if p == 0 { 0 } else { unsafe { core::ptr::read_volatile((p as usize + off) as *const u64) } }
}

/// A text field of the status page (cut to fit, NUL-terminated).
fn text(off: usize, len: usize, s: &str) {
    let p = PAGE.load(Ordering::Acquire);
    if p == 0 {
        return;
    }
    let b = s.as_bytes();
    let n = b.len().min(len - 1);
    for i in 0..len {
        let c = if i < n { b[i] } else { 0 };
        // SAFETY: as in `set`
        unsafe { core::ptr::write_volatile((p as usize + off + i) as *mut u8, c) };
    }
}

/// The highest change count written (carried over a status page made again, so the kernel
/// never sees the counter go back).
static SEQ: AtomicU64 = AtomicU64::new(0);

/// The kernel sees a change.
fn bump() {
    let v = get(TS_SEQ).max(SEQ.load(Ordering::Relaxed)).wrapping_add(1);
    SEQ.store(v, Ordering::Relaxed);
    set(TS_SEQ, v);
}

/// Milliseconds of the wall clock.
fn now_ms() -> u64 {
    let (s, ns) = hydra_rt::sys::clock();
    s * 1000 + ns as u64 / 1_000_000
}

/// wave15 GR: the most pool blocks a RAM disk is resumed for, so its sizes cannot wrap
/// (wave25 GL: the slot numbers' 31 bits, 8 TiB: far past any machine's RAM).
const MAX_TOTAL_BLOCKS: u64 = toram::MAX_BLOCKS;

/// Bytes of the state object for `total` blocks.
fn state_bytes(total: u64) -> u64 {
    (TS_TABLE as u64 + total * 4 + 4095) & !4095
}

/// The open handles of the two kept objects, plus one (0: none): closed by [`drop_kept`],
/// so a given-up copy's memory really goes back (an open handle holds the object).
static STATE_HANDLE: AtomicU64 = AtomicU64::new(0);
static DATA_HANDLE: AtomicU64 = AtomicU64::new(0);
/// The data object's latest mapping (address, bytes), for [`import_failed`].
static DATA_MAP: (AtomicU64, AtomicU64) = (AtomicU64::new(0), AtomicU64::new(0));

/// The handle slot of kept object `key`.
fn handle_of(key: u64) -> &'static AtomicU64 {
    if key == TORAM_KEY_DATA { &DATA_HANDLE } else { &STATE_HANDLE }
}

/// Maps kept object `key` of `size` bytes (made now, or the old one when `existed`): its
/// address and size. The handle stays open (in [`handle_of`]) until [`drop_kept`].
fn map_kept(key: u64, size: u64, big: bool) -> Result<(*mut u8, u64, bool), i64> {
    let (obj, existed) = if big { MemObj::kept_big(key, size)? } else { MemObj::kept(key, size)? };
    let pages = obj.info().map(|(p, _, _)| p).unwrap_or(0);
    let len = pages * 4096;
    let addr = obj.map(0, len, PROT_RW)?; // (on an error `obj` drops: its handle closes)
    if key == TORAM_KEY_DATA {
        DATA_MAP.0.store(addr as u64, Ordering::Relaxed);
        DATA_MAP.1.store(len, Ordering::Relaxed);
    }
    let old = handle_of(key).swap(obj.into_raw() as u64 + 1, Ordering::AcqRel);
    if old != 0 {
        // (an earlier handle of the same key: one is enough, the mappings stay)
        drop(MemObj::from_raw((old - 1) as u32));
    }
    Ok((addr, len, existed))
}

/// Forgets kept object `key` and its mapping at `addr` (`len` bytes) and closes its handle:
/// its memory goes back.
fn drop_kept(key: u64, addr: *mut u8, len: u64) {
    let _ = hydra_rt::mem::unmap(addr, len);
    let _ = MemObj::unkeep(key);
    if key == TORAM_KEY_DATA {
        DATA_MAP.0.store(0, Ordering::Relaxed);
    }
    let h = handle_of(key).swap(0, Ordering::AcqRel);
    if h != 0 {
        drop(MemObj::from_raw((h - 1) as u32)); // (LX_MEM_CLOSE)
    }
}

/// A fresh status page (the state object made again for `total` blocks: the block table
/// zeroed): mapped and filled with what is known.
fn new_page(total: u64, guid: u64, ram_mib: u64) -> Result<(*mut u8, u64), i64> {
    // (an old one, of an earlier attempt or another size, goes first; the look itself may
    // make one, which goes too)
    if let Ok((a, l, _)) = map_kept(TORAM_KEY_STATE, 4096, false) {
        PAGE.store(0, Ordering::Release);
        drop_kept(TORAM_KEY_STATE, a, l);
    }
    let (addr, len, _) = map_kept(TORAM_KEY_STATE, state_bytes(total), false)?;
    PAGE.store(addr as u64, Ordering::Release);
    set(TS_MAGIC, TORAM_MAGIC);
    set(TS_SEQ, SEQ.load(Ordering::Relaxed));
    set(TS_TOTAL_BLOCKS, total);
    set(TS_POOL_GUID, guid);
    set(TS_RAM_MIB, ram_mib);
    if let Some(d) = spa::disk_info() {
        text(TS_MODEL, 64, &d.model);
        set(TS_DISK_SECTORS, d.sectors);
    }
    Ok((addr, len))
}

/// How a (re)started server finds things.
pub enum Resume {
    /// The pool is in RAM: run on this device.
    Ram(Vdev),
    /// An earlier instance ran from the stick (chosen, or the copy was given up): so does
    /// this one, without copying again.
    Stick,
    /// Nothing done yet (the first start): copy if asked.
    Fresh,
}

/// At start, before the pool is imported: a RAM disk an earlier instance of this server
/// left.
pub fn resume() -> Resume {
    let Ok((addr, len, existed)) = map_kept(TORAM_KEY_STATE, 4096, false) else { return Resume::Fresh };
    if !existed {
        // (made just now by the look: nothing to resume)
        drop_kept(TORAM_KEY_STATE, addr, len);
        return Resume::Fresh;
    }
    PAGE.store(addr as u64, Ordering::Release);
    if get(TS_MAGIC) != TORAM_MAGIC {
        PAGE.store(0, Ordering::Release);
        drop_kept(TORAM_KEY_STATE, addr, len);
        return Resume::Fresh;
    }
    // wave25 GL: a background copy cut short: the pool ran on the RAM disk already (the
    // session's writes are there): resumed over the stick, the copy taken up again
    let bg = matches!(get(TS_STATE), TORAM_ST_COPYING | TORAM_ST_VERIFYING) && get(TS_BACKGROUND) == 1 && get(TS_MODE) == TORAM_MODE_FULL;
    match get(TS_STATE) {
        TORAM_ST_ACTIVE => {}
        _ if bg => {}
        TORAM_ST_COPYING | TORAM_ST_VERIFYING => {
            // The copy was cut short (this server was stopped during it): its memory goes,
            // the pool stays on the stick
            if let Ok((a, l, true)) = map_kept(TORAM_KEY_DATA, 4096, true) {
                drop_kept(TORAM_KEY_DATA, a, l);
            }
            give_up("the copy was interrupted (the file server restarted during it)");
            return Resume::Stick;
        }
        _ => return Resume::Stick,
    }
    let total = get(TS_TOTAL_BLOCKS);
    let full = get(TS_MODE) == TORAM_MODE_FULL && !bg;
    // (a block count whose table and slots fit the address space, a budget within it;
    // wave15 GR review)
    let limit = get(TS_SLOT_LIMIT);
    if total == 0 || total > MAX_TOTAL_BLOCKS || limit == 0 || limit > total {
        let _ = MemObj::unkeep(TORAM_KEY_DATA);
        return abandon("the RAM disk's status page is damaged");
    }
    if len < state_bytes(total) {
        let _ = MemObj::unkeep(TORAM_KEY_DATA);
        return abandon("the RAM disk's table is too short");
    }
    let data = match map_kept(TORAM_KEY_DATA, total * 4096, true) {
        // (wave15 GR review: the slots must cover every block the table may name)
        Ok((d, l, true)) if l >= total * 4096 => (d, l),
        Ok((d, l, existed)) => {
            drop_kept(TORAM_KEY_DATA, d, l);
            return abandon(if existed { "the RAM disk's memory is shorter than its table" } else { "the RAM disk's memory is gone" });
        }
        Err(e) => {
            hydra_rt::println!("[zfs-server] toram: the RAM disk's memory cannot be mapped (error {})", e);
            let _ = MemObj::unkeep(TORAM_KEY_DATA);
            return abandon("the RAM disk's memory cannot be mapped");
        }
    };
    // SAFETY: both mappings are this process's for its life (or until `drop_kept`)
    let mut disk = match unsafe { MemDisk::resume((addr as usize + TS_TABLE) as *mut u32, data.0, total, full) } {
        Ok(d) => d,
        Err(e) => {
            drop_kept(TORAM_KEY_DATA, data.0, data.1);
            return abandon(e);
        }
    };
    disk.set_limit(limit);
    if !full {
        // The rest of the pool is on the stick (if it is still there)
        disk.set_lower(Some(Box::new(Vdev::stick(total))));
        // wave25 GL review 2: the stick the pool came from (not whatever answers now: none
        // when not known)
        let id = get(TS_STICK_ID);
        disk.set_ident(if id != 0 { Some(id) } else { None });
    }
    // The label in RAM must be this pool's, its newest uberblock sound
    if let Err(e) = disk.check_resume(get(TS_POOL_GUID)) {
        drop(disk);
        drop_kept(TORAM_KEY_DATA, data.0, data.1);
        return abandon(e);
    }
    // (what it holds now, not at the copy: the byte count the kernel shows; wave15 GR review)
    set(TS_RAM_BYTES, disk.held() * 4096);
    bump();
    set_ram_info(full);
    hydra_rt::println!(
        "[zfs-server] toram: the pool is in RAM ({} MiB in {} blocks): restarted on it{}{}",
        disk.held() * 4096 >> 20,
        disk.held(),
        if full { "" } else { ", the rest on the stick" },
        if bg { "; the background copy begins again" } else { "" }
    );
    RESUME_BG.store(bg, Ordering::Release);
    Resume::Ram(Vdev::mem(disk))
}

/// wave15 GR: the pool in RAM cannot be used again (`why`): the status page says so, and
/// this and every later start run from the stick (no copy, no retry of the RAM disk).
fn abandon(why: &str) -> Resume {
    let full = get(TS_MODE) == TORAM_MODE_FULL;
    hydra_rt::println!(
        "[zfs-server] toram: {}; the RAM disk is given up{}",
        why,
        if full { ": the pool can only run from the USB stick now (put it back in if it was removed)" } else { ", the pool runs from the stick" }
    );
    give_up(why);
    Resume::Stick
}

/// wave15 GR: the pool in RAM passed [`resume`]'s check but could not be imported: its
/// memory goes, and the pool runs from the stick from now on (never the RAM disk again).
pub fn import_failed() {
    let (a, l) = (DATA_MAP.0.load(Ordering::Relaxed), DATA_MAP.1.load(Ordering::Relaxed));
    if a != 0 {
        drop_kept(TORAM_KEY_DATA, a as *mut u8, l);
    } else {
        let _ = MemObj::unkeep(TORAM_KEY_DATA);
    }
    let _ = abandon("the pool in RAM cannot be imported");
}

/// The copy is given up: the status page says so (the pool runs from the stick).
fn give_up(why: &str) {
    // (the installer's files not fitting is no failure: Hydra runs from the stick as chosen)
    let no_room = why.starts_with(toram::NO_ROOM);
    set(TS_STATE, if no_room { TORAM_ST_OFF } else { TORAM_ST_FELL_BACK });
    if no_room {
        set(TS_MODE, TORAM_MODE_OFF);
    }
    text(TS_WHY, TS_TEXT_LEN, why);
    text(TS_LINE, TS_TEXT_LEN, &if no_room { String::from(toram::NO_ROOM_LINE) } else { toram::line(TORAM_ST_FELL_BACK, Mode::Off, 0, 0) });
    bump();
}

// wave25 GL begin: the full copy in the background
/// A restarted server found a background copy cut short ([`resume`]): [`after_resume`] takes
/// it up again.
static RESUME_BG: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// A background copy is going on ([`step`] has work).
static BG_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// The background copy and its report, between requests.
static BG: spin::Mutex<Option<(toram::Background, PageReport)>> = spin::Mutex::new(None);
/// When the background copy began (ms), for the time to the stick's release.
static BG_T0: AtomicU64 = AtomicU64::new(0);

/// Whether a background copy has work ([`step`]).
pub fn background() -> bool {
    BG_ON.load(Ordering::Acquire)
}

/// wave25 GL review: when the stalled copy tries again (ms; 0: not stalled), and the wait
/// after its last failed read of an answering stick.
static NEXT_TRY: AtomicU64 = AtomicU64::new(0);
static BACKOFF: AtomicU64 = AtomicU64::new(0);
/// The copy waits for the pulled stick (the line says so).
static STICK_GONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
/// The wait between looks for a pulled stick (ms).
const GONE_RETRY_MS: u64 = 2000;
/// The first and longest waits after a failed read of a stick that answers (ms).
const READ_RETRY_MS: u64 = 1000;
const READ_RETRY_MAX_MS: u64 = 16000;

/// wave25 GL review: whether the background copy is waiting (for the stick, or after a failed
/// read): nothing to do before [`NEXT_TRY`], so the server waits for requests instead of
/// looking for them in a loop.
pub fn waiting() -> bool {
    now_ms() < NEXT_TRY.load(Ordering::Relaxed)
}

/// wave25 GL review 2: the stick's identity on the status page (for a restarted server).
fn note_stick(server: &ZfsServer) {
    set(TS_STICK_ID, server.dmu.spa.vdev.mem_disk().and_then(|d| d.ident()).unwrap_or(0));
}

/// The line while the copy waits for the pulled stick.
const GONE_LINE: &str = "Put the USB stick back: Hydra is not yet wholly in memory";

/// After a restart on the RAM disk ([`resume`]): a background copy cut short begins again.
pub fn after_resume(server: &mut ZfsServer) {
    if !RESUME_BG.swap(false, Ordering::AcqRel) {
        return;
    }
    set_ram_info(false);
    let mut rep = PageReport { state: 0, mode: Mode::Full, logged: u64::MAX, fail: false };
    let bg = toram::Background::attach(server, &mut rep);
    set(TS_STICK_GONE, 0);
    text(TS_LINE, TS_TEXT_LEN, BG_LINE);
    bump();
    BG_T0.store(now_ms(), Ordering::Relaxed);
    *BG.lock() = Some((bg, rep));
    BG_ON.store(true, Ordering::Release);
}

/// The line under the boot logo (and in `/run/hydra/toram`) while the copy runs behind the
/// desktop.
const BG_LINE: &str = "Hydra is being copied into memory while it starts: keep the USB stick in until it says so";

/// The full copy begins in the background: the pool runs on `disk` over the stick from now
/// on (before this server registers), the blocks are copied between requests ([`step`]).
fn start_background(server: &mut ZfsServer, disk: MemDisk, page: *mut u8, page_len: u64, data: *mut u8, data_len: u64, guid: u64, args: &Args) {
    set(TS_BACKGROUND, 1);
    set(TS_STICK_GONE, 0);
    let mut rep = PageReport { state: 0, mode: Mode::Full, logged: u64::MAX, fail: args.fail };
    match toram::Background::start(server, disk, &mut rep) {
        Ok(bg) => {
            note_stick(server);
            text(TS_LINE, TS_TEXT_LEN, BG_LINE);
            bump();
            set_ram_info(false);
            BG_T0.store(now_ms(), Ordering::Relaxed);
            hydra_rt::println!("[zfs-server] toram: copying in the background: the pool runs on the RAM disk over the stick; {} MiB to copy", server.dmu.spa.allocated_blocks * 4096 >> 20);
            *BG.lock() = Some((bg, rep));
            BG_ON.store(true, Ordering::Release);
        }
        Err(e) => {
            set(TS_BACKGROUND, 0);
            drop_kept(TORAM_KEY_DATA, data, data_len);
            fail(page, page_len, 0, guid, args, &e);
        }
    }
}

/// Some of the background copy (`idle`: no request waits, so more of it), between requests.
pub fn step(idle: bool) {
    let mut g = BG.lock();
    let Some((bg, rep)) = g.as_mut() else {
        BG_ON.store(false, Ordering::Release);
        return;
    };
    if waiting() {
        return;
    }
    let mut srv = ZFS_SERVER.lock();
    let Some(server) = srv.as_mut() else { return };
    // (idle: about 8 MiB of copying or 512 blocks checked; between requests one unit, so a
    // request waits for at most one 1 MiB read of the stick)
    let r = bg.step(server, if idle { 8 } else { 1 }, rep);
    if !matches!(r, toram::Step::Stalled(_)) {
        NEXT_TRY.store(0, Ordering::Relaxed);
        BACKOFF.store(0, Ordering::Relaxed);
        if STICK_GONE.swap(false, Ordering::Relaxed) {
            set(TS_STICK_GONE, 0);
            text(TS_LINE, TS_TEXT_LEN, BG_LINE);
            bump();
            hydra_rt::println!("[zfs-server] toram: the USB stick is back: the background copy goes on");
        }
    }
    match r {
        toram::Step::More => {}
        toram::Step::Stalled(e) => {
            let gone = matches!(e, toram::BgError::Gone(_));
            let wait = if gone {
                // (review 2: a failed read's backoff starts again once the stick is back)
                BACKOFF.store(0, Ordering::Relaxed);
                GONE_RETRY_MS
            } else {
                let b = BACKOFF.load(Ordering::Relaxed);
                let b = if b == 0 { READ_RETRY_MS } else { (b * 2).min(READ_RETRY_MAX_MS) };
                BACKOFF.store(b, Ordering::Relaxed);
                b
            };
            NEXT_TRY.store(now_ms() + wait, Ordering::Relaxed);
            if gone && !STICK_GONE.swap(true, Ordering::Relaxed) {
                set(TS_STICK_GONE, 1);
                text(TS_LINE, TS_TEXT_LEN, GONE_LINE);
                bump();
                hydra_rt::println!("[zfs-server] toram: the background copy waits for the USB stick: {}; what is in RAM stays (put the stick back)", e.text());
            } else if !gone {
                hydra_rt::println!("[zfs-server] toram: the background copy tries again in {} ms: {}", wait, e.text());
            }
        }
        toram::Step::Done(s) => {
            let held = server.dmu.spa.vdev.mem_disk().map_or(0, |d| d.held());
            let total_ms = now_ms().saturating_sub(BG_T0.load(Ordering::Relaxed));
            set(TS_RAM_BYTES, held * 4096);
            set(TS_DONE, held);
            set(TS_TOTAL, held);
            set(TS_COPY_MS, s.copy_ms);
            set(TS_VERIFY_MS, s.verify_ms);
            set(TS_DONE_MS, total_ms.max(1));
            set(TS_CHECKED, s.checked);
            set(TS_READBACK, s.readback);
            set(TS_STATE, TORAM_ST_ACTIVE);
            text(TS_LINE, TS_TEXT_LEN, &toram::line(TORAM_ST_ACTIVE, Mode::Full, 0, 0));
            bump();
            set_ram_info(true);
            hydra_rt::println!(
                "[zfs-server] toram: the background copy is done after {}.{} s: {} MiB in RAM; {} blocks copied in {}.{} s, checked in {}.{} s: {} against their checksums ({} passes, {} changed meanwhile), {} read back from the stick, {} copied late; the stick can be removed",
                total_ms / 1000,
                total_ms % 1000 / 100,
                held * 4096 >> 20,
                s.copied,
                s.copy_ms / 1000,
                s.copy_ms % 1000 / 100,
                s.verify_ms / 1000,
                s.verify_ms % 1000 / 100,
                s.checked,
                bg.passes,
                bg.moved,
                s.readback,
                s.late
            );
            *g = None;
            BG_ON.store(false, Ordering::Release);
        }
        toram::Step::Failed(e) => {
            // (a stick that answers but cannot be read: what was copied is good and stays;
            // a block that differs or no room: forgotten)
            let drop = matches!(e, toram::BgError::Bad(_));
            let e = String::from(e.text());
            let forgot = toram::give_up_background(server, drop);
            let held = server.dmu.spa.vdev.mem_disk().map_or(0, |d| d.held());
            set(TS_RAM_BYTES, held * 4096);
            set(TS_MODE, TORAM_MODE_PARTIAL);
            set(TS_STATE, TORAM_ST_ACTIVE);
            text(TS_WHY, TS_TEXT_LEN, &e);
            text(TS_LINE, TS_TEXT_LEN, PARTIAL_LINE);
            bump();
            set_ram_info(false);
            hydra_rt::println!(
                "[zfs-server] toram: the background copy is given up: {}; the pool goes on over the stick (keep it in), the session's changes stay in RAM ({} copied blocks forgotten, {} MiB in RAM; copied blocks give their room to writes when needed)",
                e,
                forgot,
                held * 4096 >> 20
            );
            *g = None;
            BG_ON.store(false, Ordering::Release);
        }
    }
}

/// The line when a background copy was given up.
const PARTIAL_LINE: &str = "The copy into memory did not work: keep the USB stick in";
// wave25 GL end

/// What `zpool status` and the kernel's disk questions report for the RAM copy.
fn set_ram_info(full: bool) {
    let mut model = String::new();
    for i in 0..64 {
        let c = (get(TS_MODEL + (i & !7)) >> ((i & 7) * 8)) as u8;
        if c == 0 {
            break;
        }
        model.push(c as char);
    }
    model.push_str(if full { " (copied into RAM)" } else { " (partly in RAM)" });
    spa::set_disk_info(Some(spa::DiskInfo { model, sectors: get(TS_DISK_SECTORS), lba48: true, dma: false }));
}

/// The status page as the copy goes on.
struct PageReport {
    state: u64,
    mode: Mode,
    /// Last tenth of the progress logged.
    logged: u64,
    /// The copy fails on purpose (`toram_fail`).
    fail: bool,
}

impl toram::Report for PageReport {
    fn state(&mut self, state: u64, mode: Mode) {
        self.state = state;
        self.mode = mode;
        self.logged = u64::MAX;
        set(TS_STATE, state);
        set(TS_MODE, mode.code());
        text(TS_LINE, TS_TEXT_LEN, &toram::line(state, mode, 0, 0));
        bump();
    }

    fn progress(&mut self, done: u64, total: u64, held: u64) {
        if self.state == TORAM_ST_COPYING {
            set(TS_DONE, done);
            set(TS_TOTAL, total);
        }
        set(TS_RAM_BYTES, held * 4096);
        let l = toram::line(self.state, self.mode, done, total);
        text(TS_LINE, TS_TEXT_LEN, &l);
        bump();
        let tenth = if total == 0 { 0 } else { done.min(total) * 10 / total };
        if tenth != self.logged {
            self.logged = tenth;
            hydra_rt::println!("[zfs-server] toram: {}", l);
        }
    }

    fn now_ms(&mut self) -> u64 {
        now_ms()
    }

    fn test_failure(&mut self) -> Option<String> {
        self.fail.then(|| String::from("a failure asked for at the start (toram_fail)"))
    }
}

/// The extra paths of install mode (`/opt/hydra-install/toram.list` in the Linux system).
fn list_paths(server: &mut ZfsServer) -> Vec<String> {
    let top = server.root_obj();
    let root = crate::fs::client::resolve_at(server, top, toram::LINUX_ROOT.as_bytes(), true).unwrap_or(top);
    let Ok(obj) = crate::fs::client::resolve_in(server, root, root, toram::INSTALL_LIST.as_bytes(), true) else { return Vec::new() };
    // (the closure of tools/build-image/toram-list.sh: read whole, up to INSTALL_LIST_MAX)
    let size = server.getattr(obj).map(|a| a.size).unwrap_or(0) as usize;
    if size > toram::INSTALL_LIST_MAX {
        hydra_rt::println!(
            "[zfs-server] toram: {} is {} bytes; only its first {} are read",
            toram::INSTALL_LIST,
            size,
            toram::INSTALL_LIST_MAX
        );
    }
    let mut buf = alloc::vec![0u8; size.clamp(4096, toram::INSTALL_LIST_MAX)];
    match server.read(obj, 0, &mut buf) {
        Ok(n) => toram::parse_list(&buf[..n]),
        Err(_) => Vec::new(),
    }
}

/// After the pool was imported from the stick: chooses the mode and, for a copy, copies
/// the pool into RAM, checks it and runs on it (else it stays on the stick, as said).
pub fn start(server: &mut ZfsServer, args: &Args) {
    let Some(ask) = args.ask else { return };
    let total = server.dmu.spa.vdev.total_blocks;
    let guid = server.dmu.spa.label.pool_guid;
    let used_mib = server.dmu.spa.allocated_blocks * 4096 >> 20;
    let (mode, why) = toram::decide(ask, args.ram_mib, used_mib);
    hydra_rt::println!("[zfs-server] toram: {:?} ({}); the pool uses {} MiB", mode, why, used_mib);
    let rows = if mode == Mode::Off { 0 } else { total };
    let (page, page_len) = match new_page(rows, guid, args.ram_mib) {
        Ok(x) => x,
        Err(e) => {
            hydra_rt::println!("[zfs-server] toram: no status page (error {}): running from the stick", e);
            return;
        }
    };
    set(TS_MODE, mode.code());
    text(TS_WHY, TS_TEXT_LEN, &why);
    if mode == Mode::Off {
        set(TS_STATE, TORAM_ST_OFF);
        text(TS_LINE, TS_TEXT_LEN, &toram::off_line(ask));
        hydra_rt::println!("[zfs-server] toram: {}", toram::off_line(ask));
        bump();
        return;
    }
    let (data, data_len) = match map_kept(TORAM_KEY_DATA, total * 4096, true) {
        Ok((d, l, existed)) => {
            if existed {
                // (left by an attempt the state page no longer names: its contents are stale)
                drop_kept(TORAM_KEY_DATA, d, l);
                match map_kept(TORAM_KEY_DATA, total * 4096, true) {
                    Ok((d, l, _)) => (d, l),
                    Err(e) => return fail(page, page_len, rows, guid, args, &alloc::format!("no memory for the RAM disk (error {})", e)),
                }
            } else {
                (d, l)
            }
        }
        Err(e) => return fail(page, page_len, rows, guid, args, &alloc::format!("no memory for the RAM disk (error {})", e)),
    };
    // SAFETY: both mappings are this process's for its life (or until `fail` unmaps them)
    // (wave25 GL: a background copy's disk is over the stick until the copy ends)
    let background = mode == Mode::Full && !args.wait;
    let mut disk = unsafe { MemDisk::new((page as usize + TS_TABLE) as *mut u32, data, total, mode == Mode::Full && !background) };
    // wave15 GR review: its budget (the RAM less what must stay free), kept for a restart
    disk.set_limit(toram::slot_limit(mode, args.ram_mib));
    set(TS_SLOT_LIMIT, disk.limit());
    // wave25 GL: the full copy goes on behind the desktop unless asked to wait for it
    if background {
        return start_background(server, disk, page, page_len, data, data_len, guid, args);
    }
    let extra = if mode == Mode::Install { list_paths(server) } else { Vec::new() };
    let mut rep = PageReport { state: 0, mode, logged: u64::MAX, fail: args.fail };
    let ram_mib = args.ram_mib;
    let fits = |mib: u64| toram::install_fits(ask, ram_mib, mib);
    match toram::run(server, mode, disk, &extra, &fits, &mut rep) {
        Ok(s) => {
            note_stick(server);
            let held = server.dmu.spa.vdev.mem_disk().map_or(0, |d| d.held());
            set(TS_RAM_BYTES, held * 4096);
            set(TS_DONE, s.copied);
            set(TS_TOTAL, s.copied);
            set(TS_COPY_MS, s.copy_ms);
            set(TS_VERIFY_MS, s.verify_ms);
            set(TS_CHECKED, s.checked);
            set(TS_READBACK, s.readback);
            set(TS_STATE, TORAM_ST_ACTIVE);
            text(TS_LINE, TS_TEXT_LEN, &toram::line(TORAM_ST_ACTIVE, mode, 0, 0));
            bump();
            set_ram_info(mode == Mode::Full);
            let secs = |ms: u64| alloc::format!("{}.{} s", ms / 1000, ms % 1000 / 100);
            hydra_rt::println!(
                "[zfs-server] toram: {:?} copy done: {} blocks ({} MiB) in {} ({} MiB/s), checked in {}: {} against their checksums, {} read back from the stick{}{}",
                mode,
                s.copied,
                s.copied * 4096 >> 20,
                secs(s.copy_ms),
                if s.copy_ms == 0 { 0 } else { (s.copied * 4096 >> 20) * 1000 / s.copy_ms },
                secs(s.verify_ms),
                s.checked,
                s.readback,
                if s.late > 0 { alloc::format!(", {} reachable blocks the bitmap did not mark", s.late) } else { String::new() },
                if mode == Mode::Install { alloc::format!(", {} installer objects", s.objects) } else { String::new() }
            );
            hydra_rt::println!("[zfs-server] toram: {}", toram::line(TORAM_ST_ACTIVE, mode, 0, 0));
        }
        Err(e) => {
            drop_kept(TORAM_KEY_DATA, data, data_len);
            fail(page, page_len, rows, guid, args, &e);
        }
    }
}

/// The copy is given up (`why`): its memory goes, the status page says so (made again
/// without the block table, whose memory goes too).
fn fail(page: *mut u8, page_len: u64, _rows: u64, guid: u64, args: &Args, why: &str) {
    hydra_rt::println!("[zfs-server] toram: the copy is given up: {}; the pool runs from the stick", why);
    let mode = get(TS_MODE);
    PAGE.store(0, Ordering::Release);
    drop_kept(TORAM_KEY_STATE, page, page_len);
    if new_page(0, guid, args.ram_mib).is_ok() {
        set(TS_MODE, mode);
        give_up(why);
    }
}
