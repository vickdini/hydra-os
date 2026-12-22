// wave16 GM begin
//! # A USB disk's generation, and the unit word of a block request
//!
//! Every USB disk the driver sets up gets a generation: the kernel keeps it with its disk
//! and sends it in each block request ([`split_unit`]); a request for a number that holds
//! another disk now is refused (`ENODEV`), never served on the wrong stick.
//!
//! A stick with a real serial number has a strong generation ([`STRONG`] set): a hash of
//! where it is plugged in, its vendor and product IDs and its serial. After a restart of
//! the driver the same stick in the same place gets the same one again, so the kernel may
//! keep its disk (open files go on working). A stick without a usable serial (none, blank,
//! zeros, one character repeated: often the same on every stick of a make) cannot be told
//! from another of its make: it gets a fresh weak generation each time it is set up, and
//! after a restart of the driver it is a new disk.

/// The bit of a strong generation (a real serial number).
pub const STRONG: u32 = 0x8000_0000;

/// Whether a serial number string (space or NUL padded) can tell one stick from another:
/// at least 4 characters once trimmed, printable ASCII, not one character repeated.
pub fn strong_serial(serial: &[u8]) -> bool {
    let s = trim(serial);
    s.len() >= 4 && s.iter().all(|&c| (0x21..0x7F).contains(&c) || c == b' ') && s.iter().any(|&c| c != s[0])
}

fn trim(s: &[u8]) -> &[u8] {
    let pad = |c: &u8| *c == b' ' || *c == 0;
    let start = s.iter().position(|c| !pad(c)).unwrap_or(s.len());
    let end = s.iter().rposition(|c| !pad(c)).map_or(start, |e| e + 1);
    &s[start..end]
}

/// The strong generation of a stick with a real serial number: FNV-1a of where it is
/// plugged in (root port, route string), its vendor and product IDs (`ids`: device
/// descriptor bytes 8..12) and its serial (trimmed), with [`STRONG`] set.
pub fn disk_identity(port: u32, route: u32, ids: &[u8], serial: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for b in port.to_le_bytes().iter().chain(route.to_le_bytes().iter()).chain(ids.iter()).chain(trim(serial).iter()) {
        h ^= *b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h | STRONG
}

/// A weak generation from `seed` (the time stamp counter and a count of the disks set
/// up): [`STRONG`] clear, never 0.
pub fn weak_generation(seed: u64) -> u32 {
    // splitmix64's finaliser
    let mut z = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    let g = (z as u32 ^ (z >> 32) as u32) & !STRONG;
    if g == 0 { 1 } else { g }
}

/// The generation of a disk being set up: strong with a real serial, else weak.
pub fn disk_generation(port: u32, route: u32, ids: &[u8], serial: &[u8], seed: u64) -> u32 {
    if strong_serial(serial) {
        disk_identity(port, route, ids, serial)
    } else {
        weak_generation(seed)
    }
}

/// A block request's unit word (`args[3]`, `args[1]` of `MSG_BLOCK_READV`): the unit in
/// the low 32 bits, the generation of the disk the sender means in the high 32 (0: any,
/// as the ZFS file server and older kernels send).
pub fn split_unit(word: u64) -> (u64, u32) {
    (word & 0xFFFF_FFFF, (word >> 32) as u32)
}
// wave16 GM end

// w25-l review 2 begin
/// What a live stick's pool partition looked like when the driver chose it, to know the
/// stick again when it is pulled and put back (`Xhci::readopt_pool`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PoolStick {
    /// The pool partition's unique GUID.
    pub part: [u8; 16],
    /// The pool view's length in blocks.
    pub blocks: u64,
    /// The disk's serial number (space or NUL padded).
    pub serial: [u8; 32],
}

/// Whether a disk set up after the pool's stick left may get the pool view back: only on
/// a live stick boot (`live`: the supervisor's `live` word; an installed system's pool on
/// USB never moves to another disk, as a `dd` clone with the same partition GUID would
/// be written to), with the same partition GUID, the same size and the same serial
/// number (trimmed). zfs-server then checks the pool label and uberblocks it reads.
pub fn may_readopt(live: bool, chosen: &PoolStick, got: &PoolStick) -> bool {
    live && chosen.part == got.part && chosen.blocks == got.blocks && trim(&chosen.serial) == trim(&got.serial)
}
// w25-l review 2 end
