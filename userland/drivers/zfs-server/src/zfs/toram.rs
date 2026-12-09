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
        TORAM_ST_ACTIVE => String::from("The installer runs from memory; keep the USB stick in"),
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
}

/// wave15 GR: reads refused at once between two checks whether the pulled stick is back.
pub const LOWER_RECHECK: u32 = 1024;

/// wave15 GR: whether the stick below still answers (its first block reads).
fn lower_answers(l: &Vdev) -> bool {
    let mut b = [0u8; BS];
    l.read(0, &mut b).is_ok()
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
        Self { table, data, total, next: 0, free: Vec::new(), full, lower: None, limit: total, lower_failed: core::cell::Cell::new(false), lower_refused: core::cell::Cell::new(0) }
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
            let e = *table.add(b as usize) as u64;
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

    /// Puts the stick below (install mode reads the blocks not in RAM from it).
    pub fn set_lower(&mut self, lower: Option<Box<Vdev>>) {
        self.lower = lower;
    }

    /// wave15 GR: the most slots this disk may hand out ([`slot_limit`]; at most its blocks).
    pub fn set_limit(&mut self, slots: u64) {
        self.limit = slots.min(self.total);
    }

    /// The most slots this disk may hand out.
    pub fn limit(&self) -> u64 {
        self.limit
    }

    /// Slots it may still hand out (free ones first, then new ones up to the limit).
    pub fn room(&self) -> u64 {
        self.total.min(self.limit).saturating_sub(self.next) + self.free.len() as u64
    }

    /// Whether a read from the stick below failed (it is taken as gone).
    pub fn lower_failed(&self) -> bool {
        self.lower_failed.get()
    }

    /// The stick below, if any.
    pub fn lower(&self) -> Option<&Vdev> {
        self.lower.as_deref()
    }

    fn entry(&self, block: u64) -> u32 {
        // SAFETY: callers check block < total
        unsafe { *self.table.add(block as usize) }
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

    /// The slot for writing `block` (a new one if it has none).
    fn slot_for_write(&mut self, block: u64) -> Result<*mut u8, &'static str> {
        if let Some(p) = self.ptr(block) {
            return Ok(p);
        }
        let s = match self.free.pop() {
            Some(s) => s as u64,
            None if self.next < self.total.min(self.limit) => {
                self.next += 1;
                self.next - 1
            }
            None => return Err(RAM_FULL),
        };
        self.set_entry(block, (s + 1) as u32);
        // SAFETY: slot s < total
        Ok(unsafe { self.data.add(s as usize * BS) })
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
                        if n < LOWER_RECHECK || !lower_answers(l) {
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
    /// back. A block not in RAM stays as it is on the stick.
    pub fn discard(&mut self, block: u64) {
        if block < self.total {
            let e = self.entry(block);
            if e != 0 {
                self.set_entry(block, 0);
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
