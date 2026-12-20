//! w21-u: `dm/claim.rs`, the re-check `DM_TABLE_LOAD` makes of a table's devices under the
//! partition guard just before it stores the table (20-K review, LOW 1), and the order of
//! a load and a `BLKPG` change in a small model of both.

use crate::dm::claim::{part_of, recheck, Now, Seen, EINVAL, ENODEV};
use std::cell::RefCell;

/// Disks: (slot, id, gone, partitions (number, start, len)); mapped devices: (minor, id,
/// live bytes).
#[derive(Default)]
struct World {
    disks: RefCell<Vec<(usize, u64, bool, Vec<(u32, u64, u64)>)>>,
    dms: RefCell<Vec<(u32, u64, Option<u64>)>>,
    /// Tables stored: the partitions (disk, number) they map.
    stored: RefCell<Vec<(usize, u32)>>,
}

impl Now for World {
    fn disk(&self, disk: usize, part: u32) -> Option<(u64, u64, u64)> {
        let d = self.disks.borrow();
        let (_, id, gone, parts) = d.iter().find(|x| x.0 == disk)?;
        if *gone {
            return None;
        }
        if part == 0 {
            return Some((*id, 0, 1 << 30));
        }
        parts.iter().find(|p| p.0 == part).map(|p| (*id, p.1, p.2))
    }
    fn dm(&self, minor: u32) -> Option<(u64, Option<u64>)> {
        self.dms.borrow().iter().find(|m| m.0 == minor).map(|m| (m.1, m.2))
    }
}

fn world() -> World {
    let w = World::default();
    w.disks.borrow_mut().push((1, 7, false, vec![(1, 1 << 20, 100 << 20), (2, 101 << 20, 50 << 20)]));
    w.dms.borrow_mut().push((0, 3, Some(100 << 20)));
    w
}

/// What `build_table` saw of partition 1 of disk 1.
fn seen_p1() -> Seen {
    Seen::Disk { disk: 1, part: 1, id: 7, start: 1 << 20, len: 100 << 20 }
}

#[test]
fn unchanged_devices_pass() {
    let w = world();
    assert_eq!(recheck(&[seen_p1(), Seen::Disk { disk: 1, part: 0, id: 7, start: 0, len: 1 << 30 }], &w), Ok(()));
    assert_eq!(recheck(&[Seen::Dm { minor: 0, id: 3, need: 100 << 20 }], &w), Ok(()));
    assert_eq!(recheck(&[], &w), Ok(()));
}

#[test]
fn a_deleted_resized_or_moved_partition_is_enodev() {
    let w = world();
    w.disks.borrow_mut()[0].3.retain(|p| p.0 != 1); // BLKPG delete
    assert_eq!(recheck(&[seen_p1()], &w), Err(ENODEV));
    let w = world();
    w.disks.borrow_mut()[0].3[0].2 = 50 << 20; // resize, smaller
    assert_eq!(recheck(&[seen_p1()], &w), Err(ENODEV));
    let w = world();
    w.disks.borrow_mut()[0].3[0].2 = 200 << 20; // resize, larger: still not what was checked
    assert_eq!(recheck(&[seen_p1()], &w), Err(ENODEV));
    let w = world();
    w.disks.borrow_mut()[0].3[0].1 = 2 << 20; // deleted and added again elsewhere
    assert_eq!(recheck(&[seen_p1()], &w), Err(ENODEV));
}

#[test]
fn a_pulled_or_replaced_disk_is_enodev() {
    let w = world();
    w.disks.borrow_mut()[0].2 = true;
    assert_eq!(recheck(&[seen_p1()], &w), Err(ENODEV));
    let w = world();
    w.disks.borrow_mut()[0].1 = 8; // another stick in the slot, same layout
    assert_eq!(recheck(&[seen_p1()], &w), Err(ENODEV));
}

#[test]
fn mapped_devices_gone_replaced_tableless_or_shrunk() {
    let w = world();
    w.dms.borrow_mut().clear();
    assert_eq!(recheck(&[Seen::Dm { minor: 0, id: 3, need: 1 }], &w), Err(ENODEV));
    let w = world();
    w.dms.borrow_mut()[0].1 = 4;
    assert_eq!(recheck(&[Seen::Dm { minor: 0, id: 3, need: 1 }], &w), Err(ENODEV));
    let w = world();
    w.dms.borrow_mut()[0].2 = None;
    assert_eq!(recheck(&[Seen::Dm { minor: 0, id: 3, need: 1 }], &w), Err(ENODEV));
    let w = world();
    w.dms.borrow_mut()[0].2 = Some(10 << 20);
    assert_eq!(recheck(&[Seen::Dm { minor: 0, id: 3, need: 100 << 20 }], &w), Err(EINVAL));
    // the first failing device decides
    assert_eq!(recheck(&[seen_p1(), Seen::Dm { minor: 9, id: 0, need: 1 }], &w), Err(ENODEV));
}

/// The two kernel paths as `dm/mod.rs` and `blockdev.rs` order them, in steps.
/// `load`: build (no lock) | guard: recheck, store. `blkpg`: guard: holds?, change.
fn blkpg_delete(w: &World, part: u32) -> Result<(), i64> {
    if w.stored.borrow().contains(&(1, part)) {
        return Err(-16); // EBUSY: `holds`
    }
    w.disks.borrow_mut()[0].3.retain(|p| p.0 != part);
    Ok(())
}

fn load_store(w: &World, seen: Seen) -> Result<(), i64> {
    recheck(&[seen], w)?;
    w.stored.borrow_mut().push((1, 1));
    Ok(())
}

#[test]
fn blkpg_between_build_and_store_makes_the_load_fail() {
    // The race LOW 1 describes: build saw partition 1, BLKPG deletes it before the table
    // is stored. Before the fix the table was stored over the deleted range; now the
    // re-check under the guard refuses it and nothing maps the partition.
    let w = world();
    let seen = seen_p1(); // build_table
    assert_eq!(blkpg_delete(&w, 1), Ok(())); // BLKPG gets the guard first: holds() is false
    assert_eq!(load_store(&w, seen), Err(ENODEV));
    assert!(w.stored.borrow().is_empty());
}

#[test]
fn blkpg_after_the_store_is_ebusy() {
    // The load gets the guard first: stored, then BLKPG sees the table and refuses.
    let w = world();
    let seen = seen_p1();
    assert_eq!(load_store(&w, seen), Ok(()));
    assert_eq!(blkpg_delete(&w, 1), Err(-16));
    assert!(w.disks.borrow()[0].3.iter().any(|p| p.0 == 1));
    // another partition is not held
    assert_eq!(blkpg_delete(&w, 2), Ok(()));
}

/// The partition number `Table::seen` takes from a backing's device number: SCSI and NVMe
/// (16 minors per disk), minors past 255 (the high bits of the `stat` encoding).
#[test]
fn partition_numbers_from_device_numbers() {
    let mk = |major: u64, minor: u64| ((major & 0xfff) << 8) | (minor & 0xff) | ((minor & !0xff) << 12);
    assert_eq!(part_of(mk(8, 0)), 0); // sda
    assert_eq!(part_of(mk(8, 17)), 1); // sdb1
    assert_eq!(part_of(mk(8, 31)), 15); // sdb15
    assert_eq!(part_of(mk(259, 0)), 0); // the first NVMe disk
    assert_eq!(part_of(mk(259, 18)), 2); // the second's partition 2
    assert_eq!(part_of(mk(8, 256 + 3)), 3); // sdq3: minor 259, past one byte
    assert_eq!(part_of(mk(259, 16 * 300 + 7)), 7);
}
