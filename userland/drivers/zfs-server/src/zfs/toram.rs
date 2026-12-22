//! # The live session copied into RAM (wave 15, Group R)
//!
//! On the live stick, at start, the pool can be copied into memory so that the stick may be
//! pulled (the user's idea of 2026-11-24, `docs/microkernel-plan.md`):
//!
//! - **full** ([`Mode::Full`]): every allocated block of the pool. Afterwards nothing is read
//!   from or written to the stick's pool again: the stick can be removed.
//! - **install** ([`Mode::Install`]): the pool's metadata (label, uberblocks, bitmap, the dnode
//!   array, every directory and symbolic link) and the installer's files ([`INSTALL_PATHS`]
//!   and the paths of `/opt/hydra-install/toram.list`); everything else is still read from
//!   the stick.
//! - **off**: the stick, as before.
//!
//! [`decide`] picks the mode from the RAM and the pool's size; the start menu or the boot
//! word `toram=` may ask for one ([`Ask`]).
//!
//! **The RAM disk** ([`MemDisk`]) is a table with one entry per pool block (the RAM slot + 1,
//! 0: not in RAM) over an array of 4 KiB slots. zfs-server keeps both in kept memory objects,
//! so the RAM disk outlives its restarts. The pool's freed blocks give their slot back
//! ([`MemDisk::discard`]): RAM use follows the blocks in use, not the pool's size. Every write
//! goes to RAM (in both modes: the stick is never written again, so a pulled stick cannot
//! leave a half-written pool).
//!
//! **The copy is checked** before it is used ([`run`]):
//! - the label and the uberblock ring in RAM: the label as imported, the newest valid
//!   uberblock the imported one;
//! - every block reachable from that uberblock (the dnode array and every object's tree)
//!   against the Fletcher-4 checksum in its block pointer, as the pool reads them;
//! - every other block copied (the space bitmap, leaked blocks, blocks only snapshots
//!   keep): read from the stick a second time and compared.
//!
//! Any read error or difference gives the copy up: the pool stays on the stick, and the
//! reason is reported.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use super::spa::{Spa, Vdev};
use super::types::*;

/// Block size.
const BS: usize = ZFS_BLOCK_SIZE;
/// Block pointers per indirect block.
const BPS: usize = BP_PER_BLOCK;
/// Blocks read from the stick in one go while copying (1 MiB).
pub const COPY_RUN: usize = 256;
/// Progress is reported every this many blocks (16 MiB).
const PROGRESS_EVERY: u64 = 4096;
/// Tries of one stick read before the copy is given up.
const READ_TRIES: usize = 3;

// ------------------------------------------------------------------------------------------
// The mode
// ------------------------------------------------------------------------------------------

/// What was asked for: `toram=auto|full|install|off` (the start menu's letters, the boot
/// words or `\hydra\options.txt`; the kernel passes `auto` on a live stick otherwise).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Chosen from the RAM ([`decide`]).
    Auto,
    /// The whole pool, if it fits at all.
    Full,
    /// The installer's files, if they fit at all.
    Install,
    /// The stick.
    Off,
}

impl Ask {
    /// The value of the `toram=` word.
    pub fn parse(word: &str) -> Option<Ask> {
        match word {
            "auto" => Some(Ask::Auto),
            "full" | "on" | "yes" | "all" => Some(Ask::Full),
            "install" | "installer" => Some(Ask::Install),
            "off" | "no" | "stick" => Some(Ask::Off),
            _ => None,
        }
    }
}

/// How the pool runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// From the stick.
    Off,
    /// Wholly from RAM.
    Full,
    /// The installer's files and the metadata from RAM, the rest from the stick.
    Install,
}

impl Mode {
    /// The status page's `TORAM_MODE_*` value.
    pub fn code(self) -> u64 {
        match self {
            Mode::Off => super::fsproto::TORAM_MODE_OFF,
            Mode::Full => super::fsproto::TORAM_MODE_FULL,
            Mode::Install => super::fsproto::TORAM_MODE_INSTALL,
        }
    }
}

/// RAM (MiB, of what the kernel counts as usable: the RAM less its 1 GiB heap) left for the
/// system and its programs after a full copy chosen by itself. Measured on the stick of
/// 2026-12-08 (6 GiB VM): the live desktop holds 1,445 MiB of frames, with Firefox on a
/// Wikipedia page 2,223 MiB, the block cache's 512 MiB included (it shrinks to 128 MiB in
/// full mode); 3 GiB leaves about 1.2 GiB to spare.
pub const FULL_LEFT_MIB: u64 = 3072;
/// RAM left after a full copy asked for at the start menu (the user's choice: tighter).
pub const FULL_FORCED_LEFT_MIB: u64 = 2048;
/// The live session's own writes (new blocks while it runs) counted into a full copy's need.
pub const GROWTH_MIB: u64 = 512;
/// The least RAM for trying to copy the installer's files by itself (whether they fit is
/// known once they are counted: [`install_fits`]).
pub const INSTALL_MIN_MIB: u64 = 4096;
/// RAM left after the installer's files are copied (chosen by itself). Measured on the stick
/// of 2026-12-08 with toram-list.sh's list (2026-12-09, 6 GiB VM, 5,068 MiB): the set is
/// 2,968 MiB (the install image 2,230 MiB, metadata 121, directories and links 145, the
/// installer's programs, libraries and Python ~470); with 2,844 MiB copied the desktop left
/// 1,166 MiB free, with Firefox on Wikipedia 392 MiB. So a 6 GiB machine (2,100 MiB left)
/// runs from the stick by itself; the start menu's I still copies (forced margin below).
pub const INSTALL_LEFT_MIB: u64 = 2304;
/// RAM left after the installer's files are copied (asked for at the start menu).
pub const INSTALL_FORCED_LEFT_MIB: u64 = 1536;

/// The mode for `ask`, with `ram_mib` of RAM and `used_mib` of the pool in use, and why (a
/// sentence for the boot log and `/run/hydra/toram`). An install mode chosen here is checked
/// again once the installer's files are counted ([`install_fits`]).
pub fn decide(ask: Ask, ram_mib: u64, used_mib: u64) -> (Mode, String) {
    let full_need = used_mib + GROWTH_MIB;
    match ask {
        Ask::Off => (Mode::Off, String::from("asked for at the start: Hydra runs from the USB stick")),
        Ask::Full => {
            if ram_mib >= full_need + FULL_FORCED_LEFT_MIB {
                (Mode::Full, format!("asked for at the start: {} MiB of RAM, the system needs {} MiB", ram_mib, full_need))
            } else {
                (Mode::Off, format!("asked for a copy into memory, but {} MiB of RAM is too little (the system needs {} MiB and {} MiB must stay free)", ram_mib, full_need, FULL_FORCED_LEFT_MIB))
            }
        }
        Ask::Install => {
            if ram_mib >= INSTALL_FORCED_LEFT_MIB + 512 {
                (Mode::Install, format!("asked for at the start: the installer into memory ({} MiB of RAM)", ram_mib))
            } else {
                (Mode::Off, format!("asked for the installer in memory, but {} MiB of RAM is too little", ram_mib))
            }
        }
        Ask::Auto => {
            if ram_mib >= full_need + FULL_LEFT_MIB {
                (Mode::Full, format!("{} MiB of RAM: the whole system ({} MiB) fits with {} MiB left", ram_mib, full_need, ram_mib - full_need))
            } else if ram_mib >= INSTALL_MIN_MIB {
                (Mode::Install, format!("{} MiB of RAM: too little for the whole system ({} MiB + {} MiB free), enough for the installer", ram_mib, full_need, FULL_LEFT_MIB))
            } else {
                (Mode::Off, format!("{} MiB of RAM: under {} MiB, Hydra runs from the USB stick", ram_mib, INSTALL_MIN_MIB))
            }
        }
    }
}

/// The start of [`install_fits`]'s answer: the installer's files do not fit (no copy, not a
/// failed one).
pub const NO_ROOM: &str = "the installer's files (";

/// Whether the installer's files (`set_mib`, with the metadata) fit: `Err(why)` if not.
pub fn install_fits(ask: Ask, ram_mib: u64, set_mib: u64) -> Result<(), String> {
    let left = if ask == Ask::Install { INSTALL_FORCED_LEFT_MIB } else { INSTALL_LEFT_MIB };
    if ram_mib >= set_mib + left {
        Ok(())
    } else {
        Err(format!("{}{} MiB) do not fit into {} MiB of RAM with {} MiB left", NO_ROOM, set_mib, ram_mib, left))
    }
}

/// The installer's files, copied in install mode (a directory with all below it). More come
/// from `/opt/hydra-install/toram.list` in the pool (one path per line, `#` comments), which
/// the image build may write.
pub const INSTALL_PATHS: &[&str] = &[
    "/opt/hydra-install",
    "/usr/bin/hydra-install",
    "/usr/libexec/hydra-install-helper",
    "/usr/share/hydra-install",
    "/usr/share/applications/hydra-install.desktop",
    "/usr/bin/python3",
    "/usr/lib/python3",
    "/usr/lib/python3.14", // (the stick's Python; toram-list.sh names the one of the image it runs in)
    "/usr/bin/pkexec",
    "/usr/sbin/sfdisk",
    "/usr/sbin/mkfs.fat",
    "/usr/bin/mcopy",
    "/usr/bin/mmd",
    "/usr/bin/mdir",
    "/usr/bin/mdel",
    "/usr/bin/zstd",
    "/usr/bin/efibootmgr",
    "/usr/bin/lsblk",
    "/usr/sbin/blockdev",
    // wave15 GR review: data the installer reads (the libraries and plugins it loads are in
    // the list file, made at the image build by tools/build-image/toram-list.sh)
    "/usr/share/zoneinfo",
    "/usr/share/X11/xkb",
    "/usr/share/polkit-1",
    // the device tree the kernel writes into the pool at each start (lsblk and the helper
    // read /sys; a pulled stick must not empty the installer's disk list) and /etc
    "/sys",
    "/etc",
];

/// The Linux system's root in the pool (`admin::session::SYSTEM_ROOT`): the paths above are
/// inside it (a pool without it, the host tests': the pool's root).
pub const LINUX_ROOT: &str = "/ubuntu";

/// The list file of more paths for install mode (inside [`LINUX_ROOT`]).
pub const INSTALL_LIST: &str = "/opt/hydra-install/toram.list";

/// wave15 GR: the most of the list file read (it is about 270 KB); a longer one is cut there,
/// and said.
pub const INSTALL_LIST_MAX: usize = 8 << 20;

/// The paths of a list file: one per line, lines starting with `#` are comments (a `#`
/// inside a path is part of it; wave15 GR review), absolute paths only.
pub fn parse_list(text: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.split(|&b| b == b'\n') {
        let Ok(s) = core::str::from_utf8(line) else { continue };
        let s = s.trim();
        if s.starts_with('/') && s.len() < 1024 {
            out.push(String::from(s));
        }
    }
    out
}

/// Megabytes (10^6 bytes, as disk sizes) of `blocks` blocks, one decimal: "4.4 GB" or
/// "830 MB".
pub fn size_text(blocks: u64) -> String {
    let mb = blocks * BS as u64 / 1_000_000;
    if mb >= 1000 {
        format!("{}.{} GB", mb / 1000, mb % 1000 / 100)
    } else {
        format!("{} MB", mb)
    }
}

/// The line under the boot logo when nothing is copied, for what was asked.
pub fn off_line(ask: Ask) -> String {
    String::from(match ask {
        Ask::Off => "Hydra runs from the USB stick, as chosen at the start",
        Ask::Full => "Too little memory to copy Hydra: it runs from the USB stick",
        Ask::Install => "Too little memory to copy the installer: Hydra runs from the USB stick",
        Ask::Auto => "Hydra runs from the USB stick (too little memory to copy it)",
    })
}

/// The line under the boot logo when the installer's files do not fit ([`NO_ROOM`]).
pub const NO_ROOM_LINE: &str = "Too little memory to copy the installer: Hydra runs from the USB stick";

/// The line under the boot logo for a state (`TORAM_ST_*`) in `mode`, `done` of `total`
/// blocks.
pub fn line(state: u64, mode: Mode, done: u64, total: u64) -> String {
    use super::fsproto::*;
    let pct = if total == 0 { 0 } else { (done.min(total) * 100 / total) as u32 };
    let what = if mode == Mode::Full { "Hydra" } else { "the installer" };
    match state {
        TORAM_ST_COPYING => format!("Copying {} into memory: {} of {} ({} %)", what, size_text(done), size_text(total), pct),
        TORAM_ST_VERIFYING => format!("Checking the copy in memory ({} %)", pct),
        TORAM_ST_ACTIVE if mode == Mode::Full => String::from("Hydra runs from memory: you can remove the USB stick"),
        // (wave25 GL review: the desktop is not in RAM; a pull freezes it)
        TORAM_ST_ACTIVE => String::from("The installer runs from memory; the USB stick must stay in until the installer's last page"),
        TORAM_ST_FELL_BACK => String::from("The copy into memory did not work: Hydra runs from the USB stick"),
        _ => String::new(),
    }
}

// ------------------------------------------------------------------------------------------
// The RAM disk
// ------------------------------------------------------------------------------------------

/// wave15 GR: a write past the RAM disk's budget (the "out of space" makes it ENOSPC).
pub const RAM_FULL: &str = "ZFS: the RAM disk is full (out of space)";

/// wave15 GR: a read from the stick after an earlier one failed (it was pulled).
pub const LOWER_GONE: &str = "ZFS: the USB stick is gone";

/// wave15 GR: the most 4 KiB slots a RAM disk in `mode` may hold with `ram_mib` of RAM: the
/// RAM less what must stay free for the system (the tighter amount the start menu allows),
/// so the live session's writes end with "the RAM disk is full" (ENOSPC) and never take
/// the memory the system needs. `0` for no copy.
pub fn slot_limit(mode: Mode, ram_mib: u64) -> u64 {
    let left = match mode {
        Mode::Full => FULL_FORCED_LEFT_MIB,
        Mode::Install => INSTALL_FORCED_LEFT_MIB,
        Mode::Off => return 0,
    };
    ram_mib.saturating_sub(left) * 256
}

/// The RAM disk: a table of the pool's blocks over 4 KiB slots, and the stick below it.
pub struct MemDisk {
    /// One u32 per pool block: the slot + 1, 0 = not in RAM.
    table: *mut u32,
    /// The slots (as many as the pool has blocks, sparse: only those used take memory).
    data: *mut u8,
    /// The pool device's blocks (the table's length, the slots' number).
    total: u64,
    /// Slots handed out so far (0..next).
    next: u64,
    /// Slots given back.
    free: Vec<u32>,
    /// Every block is in RAM: a block not in the table reads as zeroes (it is free space).
    full: bool,
    /// The stick, for the blocks not in RAM (install mode).
    lower: Option<Box<Vdev>>,
    /// wave15 GR: the most slots it may hand out (the RAM less what must stay free): past
    /// it a write fails with "out of space" (ENOSPC), not the machine's memory.
    limit: u64,
    /// wave15 GR: the stick below stopped answering (a read failed and so did a read of its
    /// first block): every later read fails at once (EIO) instead of waiting on a device that
    /// is gone. Every [`LOWER_RECHECK`]th read meanwhile asks the stick again, and clears this
    /// if it answers (it came back).
    lower_failed: core::cell::Cell<bool>,
    /// wave15 GR: reads refused since the last recheck of the stick.
    lower_refused: core::cell::Cell<u32>,
    /// wave25 GL: slots a background copy still needs ([`MemDisk::set_reserve`]).
    reserve: u64,
    /// wave25 GL review: a background copy given up over a stick that still answers: the
    /// blocks it copied (not written) stay in RAM, and a write with no slot left takes the
    /// slot of one of them ([`MemDisk::keep_clean`]).
    evict: bool,
    /// Those clean blocks (while `evict`), counted in [`MemDisk::room`].
    clean: u64,
    /// Where the next look for a clean block to give up starts.
    evict_at: u64,
    /// wave25 GL review 2: the stick's identity ([`stick_id`]: its label and uberblock ring
    /// when the pool came to run on this disk): a stick that answers again after it was
    /// pulled is read only if it is the same ([`MemDisk::lower_ours`]); `None`: not known,
    /// none is taken.
    ident: Option<u64>,
}

/// wave25 GL: the slot + 1 bits of a block table entry.
pub const SLOT_MASK: u32 = 0x7FFF_FFFF;
/// wave25 GL: the table entry's flag: the session wrote the block in RAM.
pub const WRITTEN: u32 = 0x8000_0000;
/// wave25 GL: the most pool blocks a RAM disk can have (its slots are 31-bit numbers).
pub const MAX_BLOCKS: u64 = SLOT_MASK as u64;

/// wave15 GR: reads refused at once between two checks whether the pulled stick is back.
pub const LOWER_RECHECK: u32 = 1024;

/// wave15 GR: whether the stick below still answers (its first block reads).
fn lower_answers(l: &Vdev) -> bool {
    let mut b = [0u8; BS];
    l.read(0, &mut b).is_ok()
}

/// wave25 GL review 2: a stick's identity: FNV-1a (64-bit, never 0) of its first block (the
/// pool's label) and its uberblock ring as the label places it. The stick is never written
/// while the pool runs on the RAM disk (the session's writes stay in RAM), so the same
/// stick gives the same value; a copy of it that was used since (a newer uberblock), or
/// another pool, does not. `None` when it does not answer or holds no valid label.
pub fn stick_id(l: &Vdev) -> Option<u64> {
    let mut b = vec![0u8; BS];
    l.read(0, &mut b).ok()?;
    // SAFETY: the label is at the start of block 0
    let label: VdevLabel = unsafe { core::ptr::read_unaligned(b.as_ptr() as *const VdevLabel) };
    if !label.is_valid() || label.ub_count == 0 || label.ub_count > UBERBLOCK_RING || label.ub_start == 0 {
        return None;
    }
    let mut ring = vec![0u8; label.ub_count as usize * BS];
    l.read(label.ub_start, &mut ring).ok()?;
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &c in b.iter().chain(ring.iter()) {
        h ^= c as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    Some(h | 1)
}

// SAFETY: the memory is this server's own mapping, used by the one thread holding the pool
unsafe impl Send for MemDisk {}

impl MemDisk {
    /// A new, empty RAM disk over `table` (`total` u32 entries, zeroed) and `data` (`total`
    /// slots of 4 KiB).
    ///
    /// # Safety
    /// Both stay mapped and are used by nothing else while the disk is.
    pub unsafe fn new(table: *mut u32, data: *mut u8, total: u64, full: bool) -> Self {
        Self { table, data, total, next: 0, free: Vec::new(), full, lower: None, limit: total, lower_failed: core::cell::Cell::new(false), lower_refused: core::cell::Cell::new(0), reserve: 0, evict: false, clean: 0, evict_at: 0, ident: None }
    }

    /// The RAM disk a previous instance of the server left (its table filled): the free
    /// slots found again. `Err` if the table is damaged (a slot twice, or past the end).
    ///
    /// # Safety
    /// As [`MemDisk::new`].
    pub unsafe fn resume(table: *mut u32, data: *mut u8, total: u64, full: bool) -> Result<Self, &'static str> {
        let mut d = Self::new(table, data, total, full);
        let mut used = Bits::new(total);
        let mut next = 0u64;
        for b in 0..total {
            let e = (*table.add(b as usize) & SLOT_MASK) as u64;
            if e == 0 {
                continue;
            }
            if e > total {
                return Err("the RAM disk's table names a slot past its end");
            }
            if used.set(e - 1) {
                return Err("the RAM disk's table names a slot twice");
            }
            next = next.max(e);
        }
        d.next = next;
        d.free = (0..next).rev().filter(|&s| !used.get(s)).map(|s| s as u32).collect();
        Ok(d)
    }

    /// The pool device's blocks.
    pub fn total(&self) -> u64 {
        self.total
    }

    /// Whether every block is in RAM.
    pub fn is_full(&self) -> bool {
        self.full
    }

    /// Puts the stick below (install mode reads the blocks not in RAM from it). wave25 GL
    /// review 2: the first stick put below gives the identity ([`stick_id`]) unless
    /// [`MemDisk::set_ident`] gave one (a restarted server's, from the status page).
    pub fn set_lower(&mut self, lower: Option<Box<Vdev>>) {
        self.lower = lower;
        if self.ident.is_none() {
            self.ident = self.lower.as_deref().and_then(stick_id);
        }
    }

    /// wave25 GL review 2: the stick's identity as known before ([`stick_id`]).
    pub fn set_ident(&mut self, id: Option<u64>) {
        self.ident = id;
    }

    /// wave25 GL review 2: the stick's identity ([`stick_id`]), if known.
    pub fn ident(&self) -> Option<u64> {
        self.ident
    }

    /// wave25 GL review 2: whether `l` is the stick the pool came from (answers, with the
    /// same label and uberblock ring); never when that is not known.
    fn lower_ours(&self, l: &Vdev) -> bool {
        self.ident.is_some() && stick_id(l) == self.ident
    }

    /// wave25 GL review 2: asks whether the stick below is there and is the pool's
    /// ([`MemDisk::lower_ours`]): reads from it go on if so ([`BgError::Gone`] and refused
    /// reads otherwise).
    pub fn verify_lower(&mut self) -> Result<(), BgError> {
        let Some(l) = self.lower.as_deref() else { return Err(BgError::Bad(String::from("there is no stick below the RAM disk"))) };
        let why = if !lower_answers(l) {
            "the USB stick does not answer (pulled)"
        } else if !self.lower_ours(l) {
            "a disk answers that is not this USB stick (its label or uberblocks differ)"
        } else {
            self.lower_failed.set(false);
            self.lower_refused.set(0);
            return Ok(());
        };
        self.set_lower_failed();
        Err(BgError::Gone(String::from(why)))
    }

    /// wave15 GR: the most slots this disk may hand out ([`slot_limit`]; at most its blocks).
    pub fn set_limit(&mut self, slots: u64) {
        self.limit = slots.min(self.total);
    }

    /// The most slots this disk may hand out.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Slots it may still hand out (free ones first, then new ones up to the limit), less
    /// those a background copy still needs (wave25 GL).
    pub fn room(&self) -> u64 {
        let clean = if self.evict && self.lower.is_some() { self.clean } else { 0 };
        (self.total.min(self.limit).saturating_sub(self.next) + self.free.len() as u64 + clean).saturating_sub(self.reserve)
    }

    /// Whether a read from the stick below failed (it is taken as gone).
    pub fn lower_failed(&self) -> bool {
        self.lower_failed.get()
    }

    /// The stick below, if any.
    pub fn lower(&self) -> Option<&Vdev> {
        self.lower.as_deref()
    }

    /// The table entry of `block`: its slot + 1 ([`SLOT_MASK`]) and the [`WRITTEN`] flag.
    fn raw(&self, block: u64) -> u32 {
        // SAFETY: callers check block < total
        unsafe { *self.table.add(block as usize) }
    }

    /// The slot + 1 of `block` (0: not in RAM).
    fn entry(&self, block: u64) -> u32 {
        self.raw(block) & SLOT_MASK
    }

    /// wave25 GL: whether `block` was written in RAM by this session (since the RAM disk was
    /// made; kept when the block is freed): its RAM copy is not the stick's.
    pub fn was_written(&self, block: u64) -> bool {
        block < self.total && self.raw(block) & WRITTEN != 0
    }

    fn set_entry(&mut self, block: u64, v: u32) {
        // SAFETY: callers check block < total
        unsafe { *self.table.add(block as usize) = v }
    }

    /// Whether `block` is in RAM.
    pub fn holds(&self, block: u64) -> bool {
        block < self.total && self.entry(block) != 0
    }

    /// Where `block` is in RAM.
    pub fn ptr(&self, block: u64) -> Option<*mut u8> {
        if block >= self.total {
            return None;
        }
        let e = self.entry(block) as u64;
        // SAFETY: slot e - 1 < total, inside the slots' mapping
        (e != 0).then(|| unsafe { self.data.add(((e - 1) as usize) * BS) })
    }

    /// Blocks held in RAM.
    pub fn held(&self) -> u64 {
        self.next - self.free.len() as u64
    }

    /// Slots ever handed out (what the slots' memory holds).
    pub fn slots_used(&self) -> u64 {
        self.next
    }

    /// Fresh, consecutive slots for the blocks `first..first + n`, none of them in RAM
    /// yet (the copy): their memory, `n` blocks long. `None` if they do not fit.
    pub fn place_run(&mut self, first: u64, n: u64) -> Option<*mut u8> {
        if first + n > self.total || self.next + n > self.total.min(self.limit) || (first..first + n).any(|b| self.holds(b)) {
            return None;
        }
        let s = self.next;
        self.next += n;
        for i in 0..n {
            self.set_entry(first + i, (s + i + 1) as u32);
        }
        // SAFETY: slots s..s + n < total
        Some(unsafe { self.data.add(s as usize * BS) })
    }

    /// Forgets blocks placed by [`MemDisk::place_run`] whose copy failed.
    pub fn unplace(&mut self, first: u64, n: u64) {
        for b in first..(first + n).min(self.total) {
            self.discard(b);
        }
    }

    /// A free slot (given back ones first), `None` past the budget.
    fn new_slot(&mut self) -> Option<u64> {
        match self.free.pop() {
            Some(s) => Some(s as u64),
            None if self.next < self.total.min(self.limit) => {
                self.next += 1;
                Some(self.next - 1)
            }
            None => None,
        }
    }

    /// The slot for writing `block` (a new one if it has none), marked [`WRITTEN`].
    fn slot_for_write(&mut self, block: u64) -> Result<*mut u8, &'static str> {
        let raw = self.raw(block);
        if let Some(p) = self.ptr(block) {
            if self.evict && raw & WRITTEN == 0 {
                self.clean = self.clean.saturating_sub(1);
            }
            self.set_entry(block, raw | WRITTEN);
            return Ok(p);
        }
        let s = match self.new_slot() {
            Some(s) => s,
            None => self.evict_clean().ok_or(RAM_FULL)?,
        };
        self.set_entry(block, (s + 1) as u32 | WRITTEN);
        // SAFETY: slot s < total
        Ok(unsafe { self.data.add(s as usize * BS) })
    }

    /// wave25 GL: copies blocks `first..first + n` from the stick below into RAM (those not
    /// in RAM yet: a block written meanwhile is never overwritten), reading them at once into
    /// `buf` (at least `n` blocks), retried [`READ_TRIES`] times. The number copied.
    pub fn copy_from_lower(&mut self, first: u64, n: u64, buf: &mut [u8]) -> Result<u64, BgError> {
        if first + n > self.total || buf.len() < n as usize * BS {
            return Err(BgError::Bad(format!("blocks {}..{} are past the RAM disk's end", first, first + n)));
        }
        let part = &mut buf[..n as usize * BS];
        self.read_lower(first, part)?;
        let mut copied = 0;
        for i in 0..n {
            let b = first + i;
            if self.holds(b) {
                continue;
            }
            let s = self.new_slot().ok_or_else(|| BgError::Bad(format!("no room in the RAM disk for block {}", b)))?;
            let raw = self.raw(b);
            self.set_entry(b, (s + 1) as u32 | (raw & WRITTEN));
            // SAFETY: slot s < total, 4 KiB inside the mapping
            unsafe { core::ptr::copy_nonoverlapping(part.as_ptr().add(i as usize * BS), self.data.add(s as usize * BS), BS) };
            copied += 1;
        }
        Ok(copied)
    }

    /// wave25 GL review: reads `part` from the stick below at `first` for a background copy:
    /// retried [`READ_TRIES`] times while the stick answers; [`BgError::Gone`] at once when it
    /// does not (pulled: no waiting on it, and reads of blocks not in RAM fail at once from
    /// then on, until it answers again), [`BgError::Read`] when it answers but this read fails.
    pub fn read_lower(&self, first: u64, part: &mut [u8]) -> Result<(), BgError> {
        let l = self.lower.as_deref().ok_or_else(|| BgError::Bad(String::from("there is no stick below the RAM disk")))?;
        if self.lower_failed.get() {
            // (review 2: back only if it is the pool's stick)
            if !self.lower_ours(l) {
                return Err(BgError::Gone(String::from("the USB stick does not answer (pulled), or another disk answers in its place")));
            }
            self.lower_failed.set(false);
        }
        let mut last = "";
        for _ in 0..READ_TRIES {
            match l.read(first, part) {
                Ok(()) => return Ok(()),
                Err(e) => last = e,
            }
            if !lower_answers(l) {
                self.lower_failed.set(true);
                self.lower_refused.set(0);
                return Err(BgError::Gone(format!("the USB stick does not answer (pulled; block {}: {})", first, last)));
            }
        }
        Err(BgError::Read(format!("the stick could not be read at block {} ({})", first, last)))
    }

    /// wave25 GL review: takes the stick below as gone (another disk answered in its place):
    /// reads of blocks not in RAM fail at once again.
    pub fn set_lower_failed(&mut self) {
        self.lower_failed.set(true);
        self.lower_refused.set(0);
    }

    /// wave25 GL review: a background copy given up over a stick that answers: its clean
    /// blocks stay in RAM (they read as on the stick) until a write needs their slots.
    pub fn keep_clean(&mut self) {
        self.clean = (0..self.total).filter(|&b| {
            let raw = self.raw(b);
            raw & SLOT_MASK != 0 && raw & WRITTEN == 0
        }).count() as u64;
        self.evict = true;
    }

    /// The slot of a clean block given up for a write (while [`MemDisk::keep_clean`] and the
    /// stick is below: the block reads from the stick again).
    fn evict_clean(&mut self) -> Option<u64> {
        if self.clean == 0 || !self.evict || self.lower.is_none() || self.total == 0 {
            return None;
        }
        for k in 0..self.total {
            let b = (self.evict_at + k) % self.total;
            let raw = self.raw(b);
            if raw & SLOT_MASK != 0 && raw & WRITTEN == 0 {
                self.set_entry(b, 0);
                self.evict_at = (b + 1) % self.total;
                self.clean = self.clean.saturating_sub(1);
                return Some(((raw & SLOT_MASK) - 1) as u64);
            }
        }
        self.clean = 0;
        None
    }

    /// wave25 GL: the background copy is done: every block in use is in RAM, the stick is no
    /// longer read (a block not in the table reads as zeroes: free space).
    pub fn set_full(&mut self) {
        self.full = true;
        self.lower = None;
    }

    /// wave25 GL: a background copy given up: the blocks copied from the stick (not written
    /// by the session) are forgotten, so they are read from the stick again and their slots
    /// serve the session's writes. Returns how many.
    pub fn drop_clean(&mut self) -> u64 {
        let mut n = 0;
        for b in 0..self.total {
            let raw = self.raw(b);
            if raw & SLOT_MASK != 0 && raw & WRITTEN == 0 {
                self.set_entry(b, 0);
                self.free.push((raw & SLOT_MASK) - 1);
                n += 1;
            }
        }
        n
    }

    /// wave25 GL: slots kept back from the session's writes (the blocks a background copy
    /// still has to bring in): [`MemDisk::room`] leaves them out.
    pub fn set_reserve(&mut self, slots: u64) {
        self.reserve = slots;
    }

    /// Reads `buf.len() / 4096` blocks from `block`: from RAM, else (install mode) from the
    /// stick, else zeroes (full mode: free space).
    pub fn read(&self, block: u64, buf: &mut [u8]) -> Result<(), &'static str> {
        let n = (buf.len() / BS) as u64;
        if block + n > self.total {
            return Err("ZFS: block read past end of vdev");
        }
        let mut i = 0;
        while i < n {
            if let Some(p) = self.ptr(block + i) {
                // SAFETY: a slot is 4 KiB inside the mapping
                buf[i as usize * BS..(i as usize + 1) * BS].copy_from_slice(unsafe { core::slice::from_raw_parts(p, BS) });
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while j < n && !self.holds(block + j) {
                j += 1;
            }
            let part = &mut buf[i as usize * BS..j as usize * BS];
            match &self.lower {
                Some(l) if !self.full => {
                    if self.lower_failed.get() {
                        let n = self.lower_refused.get() + 1;
                        self.lower_refused.set(n % LOWER_RECHECK);
                        // (wave25 GL review 2: back only if it is the pool's stick)
                        if n < LOWER_RECHECK || !self.lower_ours(l) {
                            return Err(LOWER_GONE);
                        }
                        self.lower_failed.set(false);
                    }
                    if let Err(e) = l.read(block + i, part) {
                        // Gone only if it does not answer at all (a past-end or one-off error is
                        // that read's own)
                        if !lower_answers(l) {
                            self.lower_failed.set(true);
                            self.lower_refused.set(0);
                        }
                        return Err(e);
                    }
                }
                _ => part.fill(0),
            }
            i = j;
        }
        Ok(())
    }

    /// Writes `buf.len() / 4096` blocks at `block`, into RAM only.
    pub fn write(&mut self, block: u64, buf: &[u8]) -> Result<(), &'static str> {
        let n = (buf.len() / BS) as u64;
        if block + n > self.total {
            return Err("ZFS: block write past end of vdev");
        }
        for i in 0..n {
            let p = self.slot_for_write(block + i)?;
            // SAFETY: a slot is 4 KiB inside the mapping
            unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr().add(i as usize * BS), p, BS) };
        }
        Ok(())
    }

    /// The pool freed `block` (its newest uberblock no longer uses it): its slot is given
    /// back. A block not in RAM stays as it is on the stick. (wave25 GL: the [`WRITTEN`]
    /// flag stays: a background check never compares such a block with the stick.)
    pub fn discard(&mut self, block: u64) {
        if block < self.total {
            let raw = self.raw(block);
            let e = raw & SLOT_MASK;
            if e != 0 {
                if self.evict && raw & WRITTEN == 0 {
                    self.clean = self.clean.saturating_sub(1);
                }
                self.set_entry(block, raw & WRITTEN);
                self.free.push(e - 1);
            }
        }
    }

    /// wave15 GR: a restarted server's check of the pool in RAM before importing it: the
    /// label is this pool's (`guid`), the newest valid uberblock exists and the blocks its
    /// dnode array starts from match their checksums. `Err(why)` else.
    pub fn check_resume(&self, guid: u64) -> Result<(), &'static str> {
        let mut block = vec![0u8; BS];
        self.read(0, &mut block).map_err(|_| "the pool's label cannot be read")?;
        // SAFETY: the label is at the start of block 0
        let label: VdevLabel = unsafe { core::ptr::read_unaligned(block.as_ptr() as *const VdevLabel) };
        if !label.is_valid() || label.pool_guid != guid {
            return Err("the pool in RAM is not the one copied");
        }
        // (the ring as the label says, within the ring's size and the disk; wave15 GR review)
        let count = label.ub_count;
        if count == 0 || count > UBERBLOCK_RING || label.ub_start.checked_add(count).map_or(true, |e| e > self.total) {
            return Err("the pool in RAM has a damaged label");
        }
        let mut best: Option<Uberblock> = None;
        for slot in 0..count {
            if self.read(label.ub_start + slot, &mut block).is_err() {
                continue;
            }
            // SAFETY: an uberblock is at the start of its block
            let u: Uberblock = unsafe { core::ptr::read_unaligned(block.as_ptr() as *const Uberblock) };
            if u.is_valid() && best.map_or(true, |b| u.txg > b.txg) {
                best = Some(u);
            }
        }
        let ub = best.ok_or("the pool in RAM has no valid uberblock")?;
        for bp in ub.meta_dnode.blkptr.iter().filter(|bp| !bp.is_hole()) {
            if bp.block >= self.total || self.read(bp.block, &mut block).is_err() || !checksum_ok(&block, bp) {
                return Err("the newest uberblock in RAM points to a damaged block");
            }
        }
        Ok(())
    }
}

// ------------------------------------------------------------------------------------------
// The copy and its check
// ------------------------------------------------------------------------------------------

/// One bit per block.
pub struct Bits(Vec<u64>);

impl Bits {
    /// `n` clear bits.
    pub fn new(n: u64) -> Self {
        Bits(vec![0; ((n + 63) / 64) as usize])
    }

    /// Bit `i`.
    pub fn get(&self, i: u64) -> bool {
        self.0.get((i / 64) as usize).is_some_and(|w| w & (1 << (i % 64)) != 0)
    }

    /// Sets bit `i`; whether it was set already.
    pub fn set(&mut self, i: u64) -> bool {
        let Some(w) = self.0.get_mut((i / 64) as usize) else { return true };
        let was = *w & (1 << (i % 64)) != 0;
        *w |= 1 << (i % 64);
        was
    }
}

/// A block pointer to follow: its level (0: a leaf), the first leaf block id it covers, and
/// whether it is in the dnode array's tree.
#[derive(Clone, Copy)]
struct Ptr {
    bp: BlockPointer,
    level: u32,
    blkid: u64,
    meta: bool,
}

/// 64 to the power `level`.
fn pow64(level: u32) -> u64 {
    1u64 << (6 * level.min(10))
}

/// The top block pointers of an object (holes left out).
fn top_ptrs(dn: &DnodePhys, meta: bool, out: &mut Vec<Ptr>) {
    let levels = dn.nlevels.max(1) as u32;
    let span = pow64(levels - 1);
    for (t, bp) in dn.blkptr.iter().enumerate() {
        if !bp.is_hole() {
            out.push(Ptr { bp: *bp, level: levels - 1, blkid: t as u64 * span, meta });
        }
    }
}

/// The block pointers in indirect block `data` that `p` points to (holes left out).
fn children(data: &[u8], p: &Ptr, out: &mut Vec<Ptr>) {
    let span = pow64(p.level.saturating_sub(1));
    for k in 0..BPS {
        // SAFETY: 64 pointers of 64 bytes in a 4 KiB block
        let bp: BlockPointer = unsafe { core::ptr::read_unaligned(data.as_ptr().add(k * 64) as *const BlockPointer) };
        if !bp.is_hole() {
            out.push(Ptr { bp, level: p.level - 1, blkid: p.blkid + k as u64 * span, meta: p.meta });
        }
    }
}

/// Whether `data` (a block) matches its pointer's checksum, as the pool checks it.
pub fn checksum_ok(data: &[u8], bp: &BlockPointer) -> bool {
    Fletcher4::compute(&data[..(bp.lsize as usize).min(BS)]) == bp.checksum
}

/// What happens while copying (zfs-server writes it to the status page and the log).
pub trait Report {
    /// A new state (`TORAM_ST_*`): copying, checking.
    fn state(&mut self, state: u64, mode: Mode);
    /// `done` of `total` blocks; `held` blocks in RAM.
    fn progress(&mut self, done: u64, total: u64, held: u64);
    /// Milliseconds since some start.
    fn now_ms(&mut self) -> u64;
    /// wave15 GR: a failure asked for by a test (`toram_fail` at the start menu), after the
    /// copy and its check, before the pool moves onto the RAM disk: `Some(why)`.
    fn test_failure(&mut self) -> Option<String> {
        None
    }
}

/// What a successful copy did.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    /// Blocks copied.
    pub copied: u64,
    /// Blocks checked against their checksums.
    pub checked: u64,
    /// Blocks checked by reading them from the stick again.
    pub readback: u64,
    /// Reachable blocks the bitmap did not mark (copied while checking).
    pub late: u64,
    /// Milliseconds of copying.
    pub copy_ms: u64,
    /// Milliseconds of checking.
    pub verify_ms: u64,
    /// Install mode: objects whose files were copied.
    pub objects: u64,
}

/// The copy's working state.
struct Copier<'a> {
    mem: &'a mut MemDisk,
    stick: &'a Vdev,
    /// Blocks checked (by checksum or read-back).
    seen: Bits,
    stats: Stats,
    /// The dnode array's leaf blocks: (leaf block id, pool block).
    meta_leaves: Vec<(u64, u64)>,
}

impl<'a> Copier<'a> {
    fn new(mem: &'a mut MemDisk, stick: &'a Vdev) -> Self {
        let total = mem.total();
        Copier { mem, stick, seen: Bits::new(total), stats: Stats::default(), meta_leaves: Vec::new() }
    }

    /// Reads `n` blocks from `first` on the stick into `dst`, retrying.
    fn read_stick(&self, first: u64, dst: &mut [u8]) -> Result<(), String> {
        let mut last = "";
        for _ in 0..READ_TRIES {
            match self.stick.read(first, dst) {
                Ok(()) => return Ok(()),
                Err(e) => last = e,
            }
        }
        Err(format!("the stick could not be read at block {} ({})", first, last))
    }

    /// Copies blocks `first..first + n` (none in RAM yet) from the stick.
    fn copy_run(&mut self, first: u64, n: u64) -> Result<(), String> {
        let p = self.mem.place_run(first, n).ok_or_else(|| format!("no room in the RAM disk for blocks {}..{}", first, first + n))?;
        // SAFETY: n fresh slots, consecutive in the mapping
        let dst = unsafe { core::slice::from_raw_parts_mut(p, n as usize * BS) };
        // (touched first: the disk driver's DMA goes into pages that exist)
        for page in dst.chunks_mut(BS) {
            page[0] = 0;
        }
        if let Err(e) = self.read_stick(first, dst) {
            self.mem.unplace(first, n);
            return Err(e);
        }
        self.stats.copied += n;
        Ok(())
    }

    /// Full mode: every block `used` says is allocated, in runs of at most [`COPY_RUN`].
    fn copy_used(&mut self, used: &dyn Fn(u64) -> bool, total_used: u64, r: &mut dyn Report) -> Result<(), String> {
        let total = self.mem.total();
        let mut b = 0;
        let mut said = 0;
        while b < total {
            if !used(b) {
                b += 1;
                continue;
            }
            let mut n = 1;
            while b + n < total && (n as usize) < COPY_RUN && used(b + n) {
                n += 1;
            }
            self.copy_run(b, n)?;
            b += n;
            if self.stats.copied - said >= PROGRESS_EVERY {
                said = self.stats.copied;
                r.progress(self.stats.copied, total_used, self.mem.held());
            }
        }
        r.progress(self.stats.copied, total_used, self.mem.held());
        Ok(())
    }

    /// The block `p` points to in RAM, checked against its checksum (a reachable block not
    /// in RAM is copied now: `late`). `None`: it was checked before (not followed again).
    fn fetch(&mut self, p: &Ptr) -> Result<Option<*const u8>, String> {
        let b = p.bp.block;
        if b >= self.mem.total() {
            return Err(format!("a block pointer names block {}, past the pool's end", b));
        }
        if self.seen.get(b) {
            return Ok(None);
        }
        if !self.mem.holds(b) {
            self.copy_run(b, 1)?;
            self.stats.late += 1;
        }
        let ptr = self.mem.ptr(b).ok_or("RAM disk")?;
        // SAFETY: a slot is 4 KiB inside the mapping
        let data = unsafe { core::slice::from_raw_parts(ptr, BS) };
        if !checksum_ok(data, &p.bp) {
            return Err(format!("block {} in memory does not match its checksum", b));
        }
        self.seen.set(b);
        self.stats.checked += 1;
        Ok(Some(ptr))
    }

    /// Follows trees from `roots` depth first, checking every block ([`Copier::fetch`]);
    /// the dnode array's leaves are noted.
    fn check_trees(&mut self, roots: Vec<Ptr>) -> Result<(), String> {
        let mut stack = roots;
        let mut kids = Vec::with_capacity(BPS);
        while let Some(p) = stack.pop() {
            let Some(ptr) = self.fetch(&p)? else { continue };
            if p.level > 0 {
                // SAFETY: as in fetch
                children(unsafe { core::slice::from_raw_parts(ptr, BS) }, &p, &mut kids);
                stack.append(&mut kids);
            } else if p.meta {
                self.meta_leaves.push((p.blkid, p.bp.block));
            }
        }
        Ok(())
    }

    /// Install mode: copies the trees from `roots` level by level, each level's blocks in
    /// order of their place on the stick (runs read at once), every block checked as it
    /// arrives.
    fn copy_trees(&mut self, roots: Vec<Ptr>, total_est: u64, r: &mut dyn Report) -> Result<(), String> {
        let mut pending = roots;
        let mut said = self.stats.copied;
        while !pending.is_empty() {
            pending.sort_unstable_by_key(|p| p.bp.block);
            pending.dedup_by_key(|p| p.bp.block);
            let mut next = Vec::new();
            let mut i = 0;
            while i < pending.len() {
                let first = pending[i].bp.block;
                if first >= self.mem.total() {
                    return Err(format!("a block pointer names block {}, past the pool's end", first));
                }
                if self.mem.holds(first) {
                    // In RAM already (the head region, or reached twice): checked as it is
                    let p = pending[i];
                    if let Some(ptr) = self.fetch(&p)? {
                        self.expand(&p, ptr, &mut next);
                    }
                    i += 1;
                    continue;
                }
                let mut j = i + 1;
                while j < pending.len() && j - i < COPY_RUN && pending[j].bp.block == first + (j - i) as u64 && !self.mem.holds(pending[j].bp.block) {
                    j += 1;
                }
                self.copy_run(first, (j - i) as u64)?;
                for k in i..j {
                    let p = pending[k];
                    if let Some(ptr) = self.fetch(&p)? {
                        self.expand(&p, ptr, &mut next);
                    }
                }
                i = j;
                if self.stats.copied - said >= PROGRESS_EVERY {
                    said = self.stats.copied;
                    r.progress(self.stats.copied, total_est.max(self.stats.copied), self.mem.held());
                }
            }
            pending = next;
        }
        r.progress(self.stats.copied, total_est.max(self.stats.copied), self.mem.held());
        Ok(())
    }

    /// After a checked block: its children to follow, or a leaf of the dnode array noted.
    fn expand(&mut self, p: &Ptr, ptr: *const u8, next: &mut Vec<Ptr>) {
        if p.level > 0 {
            // SAFETY: a slot is 4 KiB inside the mapping
            children(unsafe { core::slice::from_raw_parts(ptr, BS) }, p, next);
        } else if p.meta {
            self.meta_leaves.push((p.blkid, p.bp.block));
        }
    }

    /// The label and the uberblock ring in RAM: the label as imported, and the newest valid
    /// uberblock the imported one. Both are marked checked (and counted so).
    fn check_head(&mut self, label: &VdevLabel, ub: &Uberblock) -> Result<(), String> {
        let p = self.mem.ptr(0).ok_or("the label is not in memory")?;
        // SAFETY: a slot is 4 KiB inside the mapping
        let got: VdevLabel = unsafe { core::ptr::read_unaligned(p as *const VdevLabel) };
        let same = unsafe {
            core::slice::from_raw_parts(&got as *const VdevLabel as *const u8, core::mem::size_of::<VdevLabel>())
                == core::slice::from_raw_parts(label as *const VdevLabel as *const u8, core::mem::size_of::<VdevLabel>())
        };
        if !got.is_valid() || !same {
            return Err(String::from("the pool's label in memory is not the one imported"));
        }
        self.seen.set(0);
        self.stats.checked += 1;
        let mut best: Option<Uberblock> = None;
        for slot in 0..label.ub_count {
            let b = label.ub_start + slot;
            let Some(p) = self.mem.ptr(b) else { continue };
            // SAFETY: as above
            let u: Uberblock = unsafe { core::ptr::read_unaligned(p as *const Uberblock) };
            if u.is_valid() {
                if !self.seen.set(b) {
                    self.stats.checked += 1;
                }
                if best.map_or(true, |x| u.txg > x.txg) {
                    best = Some(u);
                }
            }
        }
        match best {
            Some(u) if u.txg == ub.txg && u.checksum == ub.checksum => Ok(()),
            _ => Err(String::from("the newest uberblock in memory is not the one imported")),
        }
    }

    /// The dnodes of the dnode array (its leaves noted by [`Copier::check_trees`] or
    /// [`Copier::copy_trees`]), in RAM: `f(object, dnode)` for each in use.
    fn each_dnode(&self, f: &mut dyn FnMut(u64, &DnodePhys)) {
        let per = (BS / DNODE_SIZE) as u64;
        for &(blkid, block) in &self.meta_leaves {
            let Some(p) = self.mem.ptr(block) else { continue };
            // SAFETY: a slot is 4 KiB inside the mapping
            let data = unsafe { core::slice::from_raw_parts(p, BS) };
            for i in 0..per {
                let dn = DnodePhys::from_bytes(&data[i as usize * DNODE_SIZE..]);
                if dn.obj_type != 0 {
                    f(blkid * per + i, &dn);
                }
            }
        }
    }

    /// Every block in RAM not checked yet, read from the stick again and compared.
    fn read_back(&mut self, r: &mut dyn Report) -> Result<(), String> {
        let total = self.mem.total();
        let mut buf = vec![0u8; COPY_RUN * BS];
        let mut b = 0;
        while b < total {
            if !self.mem.holds(b) || self.seen.get(b) {
                b += 1;
                continue;
            }
            let mut n = 1u64;
            while b + n < total && (n as usize) < COPY_RUN && self.mem.holds(b + n) && !self.seen.get(b + n) {
                n += 1;
            }
            let part = &mut buf[..n as usize * BS];
            self.read_stick(b, part)?;
            for i in 0..n {
                let p = self.mem.ptr(b + i).ok_or("RAM disk")?;
                // SAFETY: a slot is 4 KiB inside the mapping
                if unsafe { core::slice::from_raw_parts(p, BS) } != &part[i as usize * BS..(i as usize + 1) * BS] {
                    return Err(format!("block {} in memory differs from the stick", b + i));
                }
                self.seen.set(b + i);
            }
            self.stats.readback += n;
            b += n;
            if self.stats.readback % PROGRESS_EVERY < n {
                r.progress(self.stats.checked + self.stats.readback, self.mem.held(), self.mem.held());
            }
        }
        Ok(())
    }
}

/// Copies the pool of `server` (imported from the stick) into `mem` for `mode` (full or
/// install) and checks the copy; on success the pool runs on `mem` from then on, with the
/// stick below it. `extra` are more paths for install mode; `fits(set_mib)` says whether
/// the installer's files fit. On an error nothing changed (the pool still runs on the
/// stick) and `mem`'s memory may be freed.
pub fn run(
    server: &mut super::server::ZfsServer,
    mode: Mode,
    mut mem: MemDisk,
    extra: &[String],
    fits: &dyn Fn(u64) -> Result<(), String>,
    r: &mut dyn Report,
) -> Result<Stats, String> {
    if mode == Mode::Off {
        return Err(String::from("no copy asked"));
    }
    let ub = server.dmu.ub;
    let label = server.dmu.spa.label;
    if mem.total() < server.dmu.spa.vdev.total_blocks {
        return Err(String::from("the RAM disk is smaller than the pool"));
    }
    // Install mode: the objects named by the paths (resolved before the copy, through the
    // pool as it is on the stick)
    let mut wanted: BTreeMap<u64, String> = BTreeMap::new();
    if mode == Mode::Install {
        // (the Linux system's paths: inside its root, symbolic links resolved there)
        let top = server.root_obj();
        let root = crate::fs::client::resolve_at(server, top, LINUX_ROOT.as_bytes(), true).unwrap_or(top);
        let mut paths: Vec<String> = INSTALL_PATHS.iter().map(|s| String::from(*s)).collect();
        paths.extend(extra.iter().cloned());
        let mut missing = Vec::new();
        for p in &paths {
            match crate::fs::client::resolve_in(server, root, root, p.as_bytes(), true) {
                Ok(obj) => {
                    wanted.entry(obj).or_insert_with(|| p.clone());
                }
                Err(e) => missing.push(format!("{} ({})", p, e)),
            }
        }
        crate::println!("[zfs-server] toram: {} of the installer's {} paths found (root {}){}{}", wanted.len(), paths.len(), root, if missing.is_empty() { "" } else { "; not found: " }, missing.join(", "));
    }
    let t0 = r.now_ms();
    let spa: &Spa = &server.dmu.spa;
    let mut c = Copier::new(&mut mem, &spa.vdev);
    let stats = match mode {
        Mode::Full => {
            let used_total = spa.allocated_blocks;
            r.state(super::fsproto::TORAM_ST_COPYING, mode);
            c.copy_used(&|b| spa.block_used(b), used_total, r)?;
            let t1 = r.now_ms();
            r.state(super::fsproto::TORAM_ST_VERIFYING, mode);
            c.check_head(&label, &ub)?;
            let mut roots = Vec::new();
            top_ptrs(&ub.meta_dnode, true, &mut roots);
            c.check_trees(roots)?;
            let leaves = core::mem::take(&mut c.meta_leaves);
            let per = (BS / DNODE_SIZE) as u64;
            let mut since = 0;
            for (i, &(_, block)) in leaves.iter().enumerate() {
                let Some(p) = c.mem.ptr(block) else { continue };
                // SAFETY: a slot is 4 KiB inside the mapping (copied out before following)
                let data: Vec<u8> = unsafe { core::slice::from_raw_parts(p, BS) }.to_vec();
                let mut roots = Vec::new();
                for k in 0..per {
                    let dn = DnodePhys::from_bytes(&data[k as usize * DNODE_SIZE..]);
                    if dn.obj_type != 0 {
                        top_ptrs(&dn, false, &mut roots);
                    }
                }
                c.check_trees(roots)?;
                if c.stats.checked - since >= PROGRESS_EVERY || i + 1 == leaves.len() {
                    since = c.stats.checked;
                    r.progress(c.stats.checked, c.mem.held(), c.mem.held());
                }
            }
            c.meta_leaves = leaves;
            c.read_back(r)?;
            let mut s = c.stats.clone();
            s.copy_ms = t1 - t0;
            s.verify_ms = r.now_ms() - t1;
            s
        }
        Mode::Install => {
            r.state(super::fsproto::TORAM_ST_COPYING, mode);
            // The head: label, uberblocks, bitmap (a restart imports from RAM)
            let mut b = 0;
            while b < label.data_start {
                let n = (label.data_start - b).min(COPY_RUN as u64);
                c.copy_run(b, n)?;
                b += n;
            }
            c.check_head(&label, &ub)?;
            // The dnode array
            let mut roots = Vec::new();
            top_ptrs(&ub.meta_dnode, true, &mut roots);
            c.copy_trees(roots, 0, r)?;
            // Directories by parent, then what to copy: every directory and symbolic link,
            // and the objects at or below the paths
            let mut dirs: BTreeMap<u64, u64> = BTreeMap::new();
            c.each_dnode(&mut |obj, dn| {
                if dn.obj_type == DnodeType::Directory as u8 {
                    dirs.insert(obj, dn.parent);
                }
            });
            // (the wanted path an object is at or below)
            let under = |mut o: u64| -> Option<u64> {
                for _ in 0..256 {
                    if wanted.contains_key(&o) {
                        return Some(o);
                    }
                    match dirs.get(&o) {
                        Some(&p) if p != o && p != 0 => o = p,
                        _ => return None,
                    }
                }
                None
            };
            let mut roots = Vec::new();
            let head = c.stats.copied;
            let mut est = head;
            let mut tree_blocks = 0;
            let mut per: BTreeMap<u64, u64> = BTreeMap::new();
            let mut objects = 0;
            c.each_dnode(&mut |obj, dn| {
                let kind = DnodeType::from_u8(dn.obj_type);
                let skeleton = matches!(kind, DnodeType::Directory | DnodeType::Symlink | DnodeType::Dataset | DnodeType::MasterNode);
                let at = if wanted.contains_key(&obj) { Some(obj) } else { under(dn.parent) };
                if skeleton || at.is_some() {
                    top_ptrs(dn, false, &mut roots);
                    // (leaves, and an indirect block per 64 of them)
                    let leaves = (dn.size + BS as u64 - 1) / BS as u64;
                    let n = leaves + leaves / 64;
                    est += n;
                    match at {
                        Some(w) if !skeleton => {
                            *per.entry(w).or_insert(0) += n;
                            objects += 1;
                        }
                        _ => tree_blocks += n,
                    }
                }
            });
            let mut parts: Vec<(u64, &String)> = per.iter().map(|(o, n)| (*n, &wanted[o])).collect();
            parts.sort_unstable_by(|a, b| b.0.cmp(&a.0));
            let list: Vec<String> = parts.iter().map(|(n, p)| format!("{} {} MiB", p, n * BS as u64 >> 20)).collect();
            crate::println!(
                "[zfs-server] toram: the installer's set: {} MiB (metadata {} MiB, directories and links {} MiB; {})",
                est * BS as u64 >> 20,
                head * BS as u64 >> 20,
                tree_blocks * BS as u64 >> 20,
                list.join(", ")
            );
            fits(est * BS as u64 >> 20)?;
            c.copy_trees(roots, est, r)?;
            let t1 = r.now_ms();
            r.state(super::fsproto::TORAM_ST_VERIFYING, mode);
            // Every block copied was checked as it came, but the head's bitmap
            c.read_back(r)?;
            let mut s = c.stats.clone();
            s.objects = objects;
            s.copy_ms = t1 - t0;
            s.verify_ms = r.now_ms() - t1;
            s
        }
        Mode::Off => unreachable!(),
    };
    if let Some(e) = r.test_failure() {
        return Err(e);
    }
    drop(c);
    // The pool runs on the RAM disk from now on, the stick below it
    server.dmu.spa.vdev.run_on(mem);
    // The block cache shrinks to its least: in full mode it only duplicates the RAM disk; in
    // install mode the RAM is short (measured: 1,209 MiB free at the desktop of a 6 GiB
    // machine with a 2,394 MiB copy and the 512 MiB cache)
    server.dmu.spa.shrink_cache();
    Ok(stats)
}

// ------------------------------------------------------------------------------------------
// wave25 GL: the full copy in the background
// ------------------------------------------------------------------------------------------
//
// The pool moves onto the RAM disk at once, over the stick (as in install mode: a block not
// in RAM is read from the stick, every write goes to RAM), and the server goes on serving.
// Between requests ([`Background::step`]) the blocks in use are copied from the stick, then
// checked; when all are in RAM and checked the stick is let go ([`MemDisk::set_full`]). There
// is no switch to make atomic later: the only switch is at the start, before any request.
//
// The pool changes while this runs. A block the session wrote ([`MemDisk::was_written`]) is
// never copied over and never compared with the stick; every other block in RAM is the
// stick's (copied, never written), so:
// - the check follows the trees from the newest uberblock and compares each block with the
//   checksum its pointer gives; a block written meanwhile is trusted, and followed only if it
//   still matches the pointer (else the tree moved on there);
// - the blocks it did not reach are read from the stick again and compared ([`BgPhase::ReadBack`]).
// So no block reaches "the stick can be removed" without having been checked.

/// wave25 GL review: why a step of the background copy stopped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BgError {
    /// The stick does not answer (pulled): the copy waits for it, what is in RAM stays.
    Gone(String),
    /// A read from the stick failed though it answers: tried again a few times, then the
    /// copy is given up and what it copied stays in RAM.
    Read(String),
    /// What is in RAM cannot be kept (a block differs from its checksum or from the stick,
    /// no room): given up, the copied blocks are forgotten.
    Bad(String),
}

impl BgError {
    /// The reason, as text.
    pub fn text(&self) -> &str {
        match self {
            BgError::Gone(s) | BgError::Read(s) | BgError::Bad(s) => s,
        }
    }
}

impl From<String> for BgError {
    fn from(s: String) -> Self {
        BgError::Bad(s)
    }
}

impl From<&str> for BgError {
    fn from(s: &str) -> Self {
        BgError::Bad(String::from(s))
    }
}

/// wave25 GL review: failed reads of a stick that answers before the copy is given up (each
/// after a wait: [`Step::Stalled`]).
pub const READ_STALLS: u32 = 5;

/// What [`Background::step`] says.
#[derive(Debug)]
pub enum Step {
    /// More to do.
    More,
    /// The pool is wholly in RAM and checked: the stick may be removed.
    Done(Stats),
    /// wave25 GL review: the stick did not answer ([`BgError::Gone`]) or a read failed
    /// ([`BgError::Read`], fewer than [`READ_STALLS`] times in a row): nothing is lost, the
    /// caller waits a while and steps again (the copy goes on where it stopped).
    Stalled(BgError),
    /// Given up: the pool goes on over the stick. [`BgError::Read`]: what was copied stays in
    /// RAM ([`give_up_background`] with `drop` false); [`BgError::Bad`]: it is forgotten.
    Failed(BgError),
}

/// The background copy's phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BgPhase {
    /// Copying the blocks in use, in order.
    Copy,
    /// Following the trees from the newest uberblock: the dnode array's, and each object's
    /// as its dnode is reached (taken from the dnode array's block as it was checked).
    Walk,
    /// Reading the blocks not checked yet from the stick again.
    ReadBack,
}

/// Blocks looked at (not copied) in one step at most while looking for the next to copy.
const SCAN_PER_STEP: u64 = 1 << 20;

/// The background copy's state (zfs-server keeps it between requests).
pub struct Background {
    /// Where it is.
    pub phase: BgPhase,
    /// The next block (copy and read-back phases).
    cursor: u64,
    /// The trees still to follow.
    stack: Vec<Ptr>,
    /// Blocks checked.
    seen: Bits,
    /// Counts and times so far.
    pub stats: Stats,
    /// Start, and the end of the copy phase (ms).
    t0: u64,
    t1: u64,
    /// The stick's reads land here first (a run).
    buf: Vec<u8>,
    /// Blocks in RAM written by the session and found no longer matching their pointer
    /// (the tree moved on: not followed).
    pub moved: u64,
    /// A block of the dnode array's tree moved on during this pass: once the stack is empty
    /// the trees are followed again from the newest uberblock (only blocks not checked yet
    /// are new: a pass after the first is short).
    rewalk: bool,
    /// Passes over the trees so far.
    pub passes: u32,
    /// wave25 GL review: failed reads of an answering stick in a row.
    read_fails: u32,
    /// The stick did not answer at the last step (or another disk answered).
    gone: bool,
    /// wave25 GL review 2: the last step stalled (a failed read): the next one asks first
    /// whether the stick is still the pool's (it may have been swapped meanwhile).
    verify: bool,
    /// wave25 GL review 2: when (ms) the stick is asked again anyway ([`VERIFY_EVERY_MS`]).
    verify_at: u64,
}

/// wave25 GL review 2: how often (ms) a background copy asks whether the stick below is
/// still the pool's ([`MemDisk::verify_lower`]: its label and uberblock ring, 33 blocks).
pub const VERIFY_EVERY_MS: u64 = 2000;

/// The most passes over the trees ([`Background`]); what they miss is read back.
pub const MAX_PASSES: u32 = 64;

impl Background {
    /// Starts the background copy of `server`'s pool (imported from the stick) into `mem`
    /// (a RAM disk that is not full): from now on the pool runs on `mem` with the stick
    /// below it.
    pub fn start(server: &mut super::server::ZfsServer, mut mem: MemDisk, r: &mut dyn Report) -> Result<Background, String> {
        if mem.is_full() {
            return Err(String::from("a background copy needs a RAM disk over the stick"));
        }
        if mem.total() < server.dmu.spa.vdev.total_blocks {
            return Err(String::from("the RAM disk is smaller than the pool"));
        }
        mem.set_reserve(server.dmu.spa.allocated_blocks);
        server.dmu.spa.vdev.run_on(mem);
        Ok(Self::attach(server, r))
    }

    /// Starts (again) over a pool that runs on a RAM disk over the stick already (a restarted
    /// server's: what is in RAM stays, the rest is copied and everything checked).
    pub fn attach(server: &mut super::server::ZfsServer, r: &mut dyn Report) -> Background {
        let total = server.dmu.spa.vdev.total_blocks;
        r.state(super::fsproto::TORAM_ST_COPYING, Mode::Full);
        let t0 = r.now_ms();
        Background {
            phase: BgPhase::Copy,
            cursor: 0,
            stack: Vec::new(),
            seen: Bits::new(total),
            stats: Stats::default(),
            t0,
            t1: t0,
            buf: vec![0u8; COPY_RUN * BS],
            moved: 0,
            rewalk: false,
            passes: 0,
            read_fails: 0,
            gone: false,
            // (review 2: asked at the first step: a restarted server's stick may be another)
            verify: true,
            verify_at: 0,
        }
    }

    /// The blocks in use not in RAM yet (progress: what is left), and the reserve kept for
    /// them.
    fn left(server: &mut super::server::ZfsServer) -> u64 {
        let used = server.dmu.spa.allocated_blocks;
        let held = server.dmu.spa.vdev.mem_disk().map_or(0, |d| d.held());
        let left = used.saturating_sub(held);
        if let Some(d) = server.dmu.spa.vdev.mem_disk_mut() {
            d.set_reserve(left);
        }
        left
    }

    /// Does up to `budget` units of work (a unit: a run of up to [`COPY_RUN`] blocks copied or
    /// read back, or 64 blocks checked).
    pub fn step(&mut self, server: &mut super::server::ZfsServer, budget: u32, r: &mut dyn Report) -> Step {
        // wave25 GL review: back after a pull? review 2: and the pool's stick (its label and
        // uberblock ring: `MemDisk::verify_lower`)? Asked too after any stall (a stick swapped
        // during the wait after a failed read) and every `VERIFY_EVERY_MS`.
        let now = r.now_ms();
        if self.gone || self.verify || now >= self.verify_at {
            self.verify_at = now + VERIFY_EVERY_MS;
            let Some(mem) = server.dmu.spa.vdev.mem_disk_mut() else { return Step::Failed(BgError::Bad(String::from("the pool no longer runs on the RAM disk"))) };
            match mem.verify_lower() {
                Ok(()) => {
                    self.gone = false;
                    self.verify = false;
                }
                Err(e @ BgError::Gone(_)) => {
                    self.gone = true;
                    self.read_fails = 0;
                    return Step::Stalled(e);
                }
                Err(e) => return Step::Failed(e),
            }
        }
        match self.work(server, budget, r) {
            Ok(Some(s)) => Step::Done(s),
            Ok(None) => {
                self.read_fails = 0;
                Step::More
            }
            Err(e @ BgError::Gone(_)) => {
                self.gone = true;
                self.read_fails = 0;
                Step::Stalled(e)
            }
            Err(e @ BgError::Read(_)) => {
                self.verify = true;
                self.read_fails += 1;
                if self.read_fails >= READ_STALLS {
                    Step::Failed(e)
                } else {
                    Step::Stalled(e)
                }
            }
            Err(e) => Step::Failed(e),
        }
    }

    fn work(&mut self, server: &mut super::server::ZfsServer, budget: u32, r: &mut dyn Report) -> Result<Option<Stats>, BgError> {
        let mut units = 0;
        while units < budget {
            units += 1;
            match self.phase {
                BgPhase::Copy => {
                    if !self.copy_next(server)? {
                        self.t1 = r.now_ms();
                        self.stats.copy_ms = self.t1 - self.t0;
                        Self::left(server);
                        r.progress(server.dmu.spa.allocated_blocks, server.dmu.spa.allocated_blocks, server.dmu.spa.vdev.mem_disk().map_or(0, |d| d.held()));
                        r.state(super::fsproto::TORAM_ST_VERIFYING, Mode::Full);
                        self.phase = BgPhase::Walk;
                        self.stack.clear();
                        top_ptrs(&server.dmu.ub.meta_dnode, true, &mut self.stack);
                        self.passes = 1;
                        continue;
                    }
                    if self.stats.copied % PROGRESS_EVERY < COPY_RUN as u64 {
                        let used = server.dmu.spa.allocated_blocks;
                        let left = Self::left(server);
                        r.progress(used - left, used, server.dmu.spa.vdev.mem_disk().map_or(0, |d| d.held()));
                    }
                }
                BgPhase::Walk => {
                    for _ in 0..64 {
                        let Some(p) = self.stack.pop() else {
                            if self.rewalk && self.passes < MAX_PASSES {
                                // The pool moved on under the walk: again from its newest
                                // uberblock (what was checked is not followed again)
                                self.rewalk = false;
                                self.passes += 1;
                                top_ptrs(&server.dmu.ub.meta_dnode, true, &mut self.stack);
                                continue;
                            }
                            self.phase = BgPhase::ReadBack;
                            self.cursor = 0;
                            break;
                        };
                        if let Err(e) = self.visit(server, &p) {
                            // (a stick that did not answer: this block again next time)
                            if !matches!(e, BgError::Bad(_)) {
                                self.stack.push(p);
                            }
                            return Err(e);
                        }
                    }
                    if self.stats.checked % PROGRESS_EVERY < 64 {
                        let held = server.dmu.spa.vdev.mem_disk().map_or(0, |d| d.held());
                        r.progress(self.stats.checked, held, held);
                    }
                }
                BgPhase::ReadBack => {
                    if !self.read_back_next(server)? {
                        return self.finish(server, r).map(Some);
                    }
                }
            }
        }
        Ok(None)
    }

    /// Copies the next run of blocks in use not in RAM; `false` when there is none left.
    fn copy_next(&mut self, server: &mut super::server::ZfsServer) -> Result<bool, BgError> {
        let spa = &server.dmu.spa;
        let Some(mem) = spa.vdev.mem_disk() else { return Err(BgError::Bad(String::from("the pool no longer runs on the RAM disk"))) };
        let total = mem.total();
        let mut b = self.cursor;
        let stop = b.saturating_add(SCAN_PER_STEP);
        while b < total && (!spa.block_used(b) || mem.holds(b)) {
            b += 1;
            if b >= stop {
                self.cursor = b;
                return Ok(true);
            }
        }
        if b >= total {
            self.cursor = total;
            return Ok(false);
        }
        let mut n = 1;
        while b + n < total && (n as usize) < COPY_RUN && spa.block_used(b + n) && !mem.holds(b + n) {
            n += 1;
        }
        let mem = server.dmu.spa.vdev.mem_disk_mut().ok_or("RAM disk")?;
        self.stats.copied += mem.copy_from_lower(b, n, &mut self.buf)?;
        self.cursor = b + n;
        Ok(true)
    }

    /// Checks the block `p` points to and notes what to follow from it.
    fn visit(&mut self, server: &mut super::server::ZfsServer, p: &Ptr) -> Result<(), BgError> {
        let b = p.bp.block;
        let total = server.dmu.spa.vdev.total_blocks;
        if b >= total {
            return Err(BgError::Bad(format!("a block pointer names block {}, past the pool's end", b)));
        }
        if self.seen.get(b) {
            return Ok(());
        }
        let held = server.dmu.spa.vdev.mem_disk().is_some_and(|d| d.holds(b));
        if !held {
            if !server.dmu.spa.block_used(b) {
                // (freed since the tree was read: the pool moved on there)
                self.moved += 1;
                self.rewalk |= p.meta;
                return Ok(());
            }
            let mem = server.dmu.spa.vdev.mem_disk_mut().ok_or("RAM disk")?;
            mem.copy_from_lower(b, 1, &mut self.buf)?;
            self.stats.late += 1;
            self.stats.copied += 1;
        }
        let mem = server.dmu.spa.vdev.mem_disk().ok_or("RAM disk")?;
        let ptr = mem.ptr(b).ok_or("RAM disk")?;
        // SAFETY: a slot is 4 KiB inside the mapping
        let data = unsafe { core::slice::from_raw_parts(ptr, BS) };
        let ok = checksum_ok(data, &p.bp);
        if !ok {
            if mem.was_written(b) {
                // Written by the session since the tree was read: not this pointer's block
                self.moved += 1;
                self.rewalk |= p.meta;
                return Ok(());
            }
            return Err(BgError::Bad(format!("block {} in memory does not match its checksum", b)));
        }
        self.seen.set(b);
        self.stats.checked += 1;
        if p.level > 0 {
            children(data, p, &mut self.stack);
        } else if p.meta {
            // A block of the dnode array, as checked: its objects' trees are followed next
            let per = BS / DNODE_SIZE;
            for k in 0..per {
                let dn = DnodePhys::from_bytes(&data[k * DNODE_SIZE..]);
                if dn.obj_type != 0 {
                    top_ptrs(&dn, false, &mut self.stack);
                }
            }
        }
        Ok(())
    }

    /// Reads the next run of blocks in RAM that were neither checked nor written from the
    /// stick and compares; `false` when there is none left.
    fn read_back_next(&mut self, server: &mut super::server::ZfsServer) -> Result<bool, BgError> {
        let Some(mem) = server.dmu.spa.vdev.mem_disk() else { return Err(BgError::Bad(String::from("the pool no longer runs on the RAM disk"))) };
        let total = mem.total();
        let want = |m: &MemDisk, seen: &Bits, b: u64| m.holds(b) && !seen.get(b) && !m.was_written(b);
        let mut b = self.cursor;
        let stop = b.saturating_add(SCAN_PER_STEP);
        while b < total && !want(mem, &self.seen, b) {
            b += 1;
            if b >= stop {
                self.cursor = b;
                return Ok(true);
            }
        }
        if b >= total {
            self.cursor = total;
            return Ok(false);
        }
        let mut n = 1u64;
        while b + n < total && (n as usize) < COPY_RUN && want(mem, &self.seen, b + n) {
            n += 1;
        }
        let part = &mut self.buf[..n as usize * BS];
        mem.read_lower(b, part)?;
        for i in 0..n {
            let p = mem.ptr(b + i).ok_or("RAM disk")?;
            // SAFETY: a slot is 4 KiB inside the mapping
            if unsafe { core::slice::from_raw_parts(p, BS) } != &part[i as usize * BS..(i as usize + 1) * BS] {
                return Err(BgError::Bad(format!("block {} in memory differs from the stick", b + i)));
            }
            self.seen.set(b + i);
        }
        self.stats.readback += n;
        self.cursor = b + n;
        Ok(true)
    }

    /// The end: a last look for blocks in use not in RAM (allocated after the copy passed
    /// them and not written yet, or freed and taken again), each copied and read back; then
    /// the stick is let go.
    fn finish(&mut self, server: &mut super::server::ZfsServer, r: &mut dyn Report) -> Result<Stats, BgError> {
        let total = server.dmu.spa.vdev.total_blocks;
        let mut check = vec![0u8; BS];
        for b in 0..total {
            let missing = server.dmu.spa.block_used(b) && !server.dmu.spa.vdev.mem_disk().is_some_and(|d| d.holds(b));
            if !missing {
                continue;
            }
            let mem = server.dmu.spa.vdev.mem_disk_mut().ok_or("RAM disk")?;
            mem.copy_from_lower(b, 1, &mut self.buf)?;
            mem.read_lower(b, &mut check)?;
            if check[..] != self.buf[..BS] || mem.ptr(b).map_or(true, |p| unsafe { core::slice::from_raw_parts(p, BS) } != &check[..]) {
                return Err(BgError::Bad(format!("block {} read twice from the stick differs", b)));
            }
            self.stats.late += 1;
            self.stats.copied += 1;
            self.stats.readback += 1;
        }
        if let Some(e) = r.test_failure() {
            return Err(BgError::Bad(e));
        }
        let mem = server.dmu.spa.vdev.mem_disk_mut().ok_or("RAM disk")?;
        mem.set_reserve(0);
        mem.set_full();
        server.dmu.spa.shrink_cache();
        let mut s = self.stats.clone();
        s.verify_ms = r.now_ms() - self.t1;
        Ok(s)
    }
}

/// wave25 GL: a background copy given up: the pool goes on over the stick. `drop` (what is in
/// RAM cannot be trusted: [`BgError::Bad`]): the blocks only copied (not written) are
/// forgotten, so their slots go to the session's writes; else they stay in RAM and a write
/// takes their slots only when there is no other ([`MemDisk::keep_clean`], wave25 GL
/// review). Returns how many were forgotten.
pub fn give_up_background(server: &mut super::server::ZfsServer, drop: bool) -> u64 {
    match server.dmu.spa.vdev.mem_disk_mut() {
        Some(d) => {
            d.set_reserve(0);
            if drop {
                d.drop_clean()
            } else {
                d.keep_clean();
                0
            }
        }
        None => 0,
    }
}
