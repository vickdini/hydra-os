// wave16 GM begin
//! # The USB driver's disk list, compared with the kernel's disks
//!
//! Pure logic of [`super::blockdev`]'s USB hot-plug (host tested): the records of a
//! `MSG_BLOCK_LIST` reply, which known disks are gone and which listed ones are new, which
//! of those are one stick under a new number after a restart of the USB driver, and the
//! unit word of a request (the disk's generation in its high half: the driver refuses a
//! request whose disk is not under that number any more).

use alloc::vec::Vec;

/// The bit of a strong generation: the stick has a real serial number, so the same
/// generation after a restart of the USB driver is the same stick (usb-driver's
/// `identity.rs`). Without it a generation is new at every attach.
pub const STRONG: u32 = 0x8000_0000;

/// One USB disk of the USB driver's list (`MSG_BLOCK_LIST`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UsbListed {
    /// Its number (`unit - 1`).
    pub disk: u32,
    /// Its generation (another disk under the same number has another one).
    pub generation: u32,
    /// 4 KiB blocks (0: no medium).
    pub blocks: u64,
    /// The medium answered (flags bit 2).
    pub ready: bool,
}

/// The records of a `MSG_BLOCK_LIST` reply window (`n` records of `rec` bytes).
pub fn parse_usb_list(w: &[u8], n: usize, rec: usize) -> Vec<UsbListed> {
    (0..n)
        .filter_map(|i| {
            let r = w.get(i * rec..(i + 1) * rec)?;
            Some(UsbListed {
                disk: u32::from_le_bytes(r.get(0..4)?.try_into().ok()?),
                generation: u32::from_le_bytes(r.get(4..8)?.try_into().ok()?),
                blocks: u64::from_le_bytes(r.get(8..16)?.try_into().ok()?),
                ready: r.get(23)? & 4 != 0,
            })
        })
        .collect()
}

/// What a USB disk list says about the USB disks the kernel knows (`known`: `(unit,
/// generation)` of each present one): the known ones no longer listed with a medium (by
/// index into `known`), and the listed ones with a medium that are new (by index into
/// `list`).
pub fn usb_diff(known: &[(u64, u32)], list: &[UsbListed]) -> (Vec<usize>, Vec<usize>) {
    let usable = |r: &&UsbListed| r.ready && r.blocks > 0;
    let gone = known.iter().enumerate().filter(|(_, k)| !list.iter().filter(usable).any(|r| r.disk as u64 + 1 == k.0 && r.generation == k.1)).map(|(i, _)| i).collect();
    let new = list.iter().enumerate().filter(|(_, r)| usable(r) && !known.iter().any(|k| r.disk as u64 + 1 == k.0 && r.generation == k.1)).map(|(i, _)| i).collect();
    (gone, new)
}

/// Of [`usb_diff`]'s answer (`gone` into `known`, `new` into `list`): the candidate pairs
/// that may be one disk under a new number, `(gone index, new index)`: the same strong
/// generation (a real serial number in the same place), each used once. A weak generation
/// never pairs: two sticks of one make without serials cannot be told apart. The caller
/// still compares size and model ([`same_disk`]).
pub fn usb_rebind(known: &[(u64, u32)], list: &[UsbListed], gone: &[usize], new: &[usize]) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    for &g in gone {
        if known[g].1 & STRONG == 0 {
            continue;
        }
        if let Some(&n) = new.iter().find(|&&n| list[n].generation == known[g].1 && !out.iter().any(|p| p.1 == n)) {
            out.push((g, n));
        }
    }
    out
}

/// Whether a disk the kernel knows (`bytes`, `model`) and a listed one (what its
/// `MSG_BLOCK_GET_SIZE` said) are the same: equal size and model, both known.
pub fn same_disk(bytes: u64, model: &str, new_bytes: u64, new_model: &str) -> bool {
    bytes != 0 && bytes == new_bytes && model == new_model
}

/// Looks at one listed disk that failed (its `MSG_BLOCK_GET_SIZE` did not answer) before it
/// is left out until the list changes: the list generation is then taken as seen, so the
/// hot-plug task does not look again and again.
pub const DESCRIBE_TRIES: u32 = 3;

/// Counts a failed look at listed disk `disk` of `generation` in `fails` (`(disk,
/// generation, tries)`); `true` once it failed [`DESCRIBE_TRIES`] times (give up).
pub fn note_failure(fails: &mut Vec<(u32, u32, u32)>, disk: u32, generation: u32) -> bool {
    let n = match fails.iter_mut().find(|f| f.0 == disk && f.1 == generation) {
        Some(f) => {
            f.2 = f.2.saturating_add(1);
            f.2
        }
        None => {
            fails.push((disk, generation, 1));
            1
        }
    };
    n >= DESCRIBE_TRIES
}

/// Drops the failure counts of disks no longer listed (`list`), and of one that answered.
pub fn forget_failures(fails: &mut Vec<(u32, u32, u32)>, list: &[UsbListed], answered: Option<(u32, u32)>) {
    fails.retain(|f| list.iter().any(|r| r.disk == f.0 && r.generation == f.1) && answered != Some((f.0, f.1)));
}

/// The unit word of a request for USB disk `unit` meant to reach the disk of generation
/// `generation` (0: any).
pub fn unit_word(unit: u64, generation: u32) -> u64 {
    (generation as u64) << 32 | (unit & 0xFFFF_FFFF)
}
// wave16 GM end
