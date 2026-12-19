//! w21-u (20-K review, LOW 1): the devices a table maps to, checked again just before the
//! table is stored.
//!
//! `DM_TABLE_LOAD` resolves each device a target names and checks that it is large enough
//! (`build_table`), then stores the table under the devices' lock. A `BLKPG` delete or
//! resize of the partition in between would pass `holds` (the table is not stored yet) and
//! leave the table reading a range that is no longer the partition. So `load` takes the
//! partition guard (`BLKPG` holds it across its `holds` check and the change), checks again
//! here what `build_table` saw, and stores the table before it lets the guard go.
//!
//! Plain logic (no kernel calls), so the host tests (tests/host-w20-k) compile it.

/// `ENODEV`: a device the table names is gone or is no longer what it was (Linux's
/// `dm_get_device` for a device it cannot find).
pub const ENODEV: i64 = -19;
/// `EINVAL`: a mapped device the table names is now smaller than the table needs.
pub const EINVAL: i64 = -22;

/// What `build_table` saw of one device a target maps to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// A disk or one of its partitions.
    Disk {
        /// The disk's slot (`fs::blockdev`).
        disk: usize,
        /// The partition's number (0: the whole disk).
        part: u32,
        /// The disk's never-reused id.
        id: u64,
        /// First byte.
        start: u64,
        /// Length in bytes.
        len: u64,
    },
    /// A mapped device.
    Dm {
        /// Its minor (`dm-<minor>`).
        minor: u32,
        /// Its id (a device made later with the same minor differs).
        id: u64,
        /// The bytes of it the targets use (from its start).
        need: u64,
    },
}

/// What is there now.
pub trait Now {
    /// Disk `disk` (not gone): its id and partition `part`'s start and length (`part` 0: the
    /// whole disk). `None`: the disk is gone or has no such partition.
    fn disk(&self, disk: usize, part: u32) -> Option<(u64, u64, u64)>;
    /// Mapped device `minor`: its id and the size in bytes of its live table (`None`: no
    /// table). `None`: no such device.
    fn dm(&self, minor: u32) -> Option<(u64, Option<u64>)>;
}

/// The partition number (0: the whole disk) of a disk's block device number `rdev` (`stat`
/// encoding), for SCSI (`sdXN`, major 8) and NVMe (`nvmeXnYpN`, major 259) alike: Hydra gives
/// each disk 16 minors, as `dm::backing_of` resolves them.
pub fn part_of(rdev: u64) -> u32 {
    let minor = (rdev & 0xFF) | ((rdev >> 12) & 0xFFF00);
    (minor % 16) as u32
}

/// Whether every device in `seen` is still what it was: `ENODEV` for one gone, replaced (a
/// new disk in the slot, a new device with the minor) or a partition moved or resized,
/// `EINVAL` for a mapped device now too small for the table.
pub fn recheck(seen: &[Seen], now: &impl Now) -> Result<(), i64> {
    for s in seen {
        match *s {
            Seen::Disk { disk, part, id, start, len } => match now.disk(disk, part) {
                Some((i, st, l)) if i == id && st == start && l == len => {}
                _ => return Err(ENODEV),
            },
            Seen::Dm { minor, id, need } => match now.dm(minor) {
                Some((i, Some(bytes))) if i == id => {
                    if bytes < need {
                        return Err(EINVAL);
                    }
                }
                _ => return Err(ENODEV),
            },
        }
    }
    Ok(())
}
