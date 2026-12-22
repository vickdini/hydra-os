//! w25-l review 1: `/run/hydra/toram` is written whole at once (a new file renamed over the
//! old one), so the live session's notice never reads it empty or half written (its own
//! test binary: `devices::BOOTED` is process-wide).

mod common;

use hydra_hosttests_t28::compat::linux::devices;
use hydra_hosttests_t28::fake::{self, fs_lookup, fs_node};
use hydra_hosttests_t28::fs::toram::TEST_RUN_FILE;

const R: &str = "/linux";

#[test]
fn the_toram_file_is_replaced_whole() {
    fake::fs_mkdir_p(R);
    *TEST_RUN_FILE.lock() = Some(b"mode=full\nstate=copying\nstick_removable=0\n".to_vec());
    devices::populate(R).expect("populate");
    let path = format!("{R}/run/hydra/toram");
    let first = fs_lookup(&path).expect("written");
    assert_eq!(fs_node(&path).unwrap().data, b"mode=full\nstate=copying\nstick_removable=0\n");
    assert!(fs_lookup(&format!("{R}/run/hydra/.toram.new")).is_none(), "no file left beside it");
    // Unchanged: left as it is
    devices::populate(R).expect("populate");
    assert_eq!(fs_lookup(&path), Some(first));
    // Changed: a new file put in its place (a reader has the old one or the new one)
    *TEST_RUN_FILE.lock() = Some(b"mode=full\nstate=active\nstick_removable=1\n".to_vec());
    devices::populate(R).expect("populate");
    let second = fs_lookup(&path).unwrap();
    assert_ne!(second, first, "replaced by a rename, not rewritten in place");
    assert_eq!(fs_node(&path).unwrap().data, b"mode=full\nstate=active\nstick_removable=1\n");
    assert!(fs_lookup(&format!("{R}/run/hydra/.toram.new")).is_none());
    // review 2: RAM nearly full: the rename fails (ENOSPC); the file still says what is new and
    // nothing is left beside it
    fake::with_fs(|fs| fs.fail.push(("rename", -28)));
    *TEST_RUN_FILE.lock() = Some(b"mode=full\nstate=copying\nstick_removable=0\n".to_vec());
    let r = devices::populate(R);
    fake::with_fs(|fs| fs.fail.clear());
    r.expect("populate");
    assert_eq!(fs_node(&path).unwrap().data, b"mode=full\nstate=copying\nstick_removable=0\n");
    assert!(fs_lookup(&format!("{R}/run/hydra/.toram.new")).is_none(), "the new file is gone");
    *TEST_RUN_FILE.lock() = None;
}
