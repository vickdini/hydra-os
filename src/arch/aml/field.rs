//! Field units (`Field`, `IndexField`, `BankField`): their layout and the bit arithmetic of
//! reading and writing them through access-width units (ACPI 6.5 section 19.6.48).

use super::ns::NodeId;

/// Where a field unit's access units go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FieldKind {
    /// A region.
    Region(NodeId),
    /// `IndexField`: the unit's byte offset is written to `index`, then `data` is read or
    /// written.
    Index { index: NodeId, data: NodeId },
    /// `BankField`: `value` is written to `bank`, then the region is accessed.
    Bank {
        region: NodeId,
        bank: NodeId,
        value: u64,
    },
}

/// One named field.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FieldUnit {
    pub kind: FieldKind,
    /// The first bit, from the start of the region (or of the index field's data).
    pub bit: u64,
    /// Bits.
    pub len: u64,
    /// Access type: 0 any, 1 byte, 2 word, 3 dword, 4 qword, 5 buffer.
    pub access: u8,
    /// `Lock`: the global lock is taken around accesses (one interpreter thread: noted).
    pub lock: bool,
    /// Update rule: 0 preserve, 1 write as ones, 2 write as zeros.
    pub update: u8,
}

/// Decodes a field's flags byte (access type bits 0-3, lock bit 4, update rule bits 5-6).
pub fn flags(f: u8) -> (u8, bool, u8) {
    (f & 0x0F, f & 0x10 != 0, (f >> 5) & 3)
}

/// The access unit in bytes. AnyAcc takes the smallest of 1, 2, 4 (8 for memory) whose
/// aligned unit holds the whole field, else a byte; BufferAcc is a byte. The embedded
/// controller is always bytes.
pub fn access_bytes(access: u8, bit: u64, len: u64, space: Option<u8>) -> u8 {
    if space == Some(super::SPACE_EC) || len == 0 {
        return 1;
    }
    match access {
        1 => 1,
        2 => 2,
        3 => 4,
        4 => 8,
        0 => {
            let max = if space == Some(super::SPACE_MEMORY) { 8 } else { 4 };
            for w in [1u64, 2, 4, 8] {
                if w > max {
                    break;
                }
                let wb = w * 8;
                if len <= wb && bit / wb == bit.saturating_add(len - 1) / wb {
                    return w as u8;
                }
            }
            1
        },
        _ => 1,
    }
}

/// The access units a field covers: (byte offset, bit range in the unit, bit position of
/// that range in the field's value), for units of `width` bytes. An iterator: a field's
/// declared length allocates nothing here.
pub fn units(bit: u64, len: u64, width: u8) -> Units {
    let wb = (width.max(1) as u64) * 8;
    Units { bit, end: if len == 0 { bit } else { bit.saturating_add(len) }, wb, u: bit / wb * wb, done: len == 0 }
}

/// The iterator of [`units`].
pub struct Units {
    bit: u64,
    end: u64,
    wb: u64,
    u: u64,
    done: bool,
}

impl Iterator for Units {
    type Item = (u64, u32, u32, u64);
    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.u >= self.end {
            return None;
        }
        let u = self.u;
        let lo = self.bit.max(u);
        let hi = self.end.min(u.saturating_add(self.wb));
        match u.checked_add(self.wb) {
            Some(n) => self.u = n,
            None => self.done = true,
        }
        Some((u / 8, (lo - u) as u32, (hi - lo) as u32, lo - self.bit))
    }
}

/// The byte just past the last access unit of a field (for a bounds check before any
/// access): None when it does not fit in 64 bits.
pub fn units_end(bit: u64, len: u64, width: u8) -> Option<u64> {
    let wb = (width.max(1) as u64) * 8;
    let last = bit.checked_add(len.max(1) - 1)?;
    (last / wb).checked_add(1)?.checked_mul(width.max(1) as u64)
}

/// A mask of `n` bits from bit `at`.
pub fn mask(at: u32, n: u32) -> u64 {
    let m = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
    m << at
}

/// `n` bits of `src` from bit `at` (at most 64).
pub fn get_bits(src: &[u8], at: u64, n: u32) -> u64 {
    let mut v = 0u64;
    for i in 0..n as u64 {
        let b = at + i;
        if src.get((b / 8) as usize).is_some_and(|x| x >> (b % 8) & 1 != 0) {
            v |= 1 << i;
        }
    }
    v
}

/// Puts the low `n` bits of `v` into `dst` from bit `at`.
pub fn put_bits(dst: &mut [u8], at: u64, n: u32, v: u64) {
    for i in 0..n as u64 {
        let b = at + i;
        if let Some(x) = dst.get_mut((b / 8) as usize) {
            if v >> i & 1 != 0 {
                *x |= 1 << (b % 8);
            } else {
                *x &= !(1 << (b % 8));
            }
        }
    }
}
