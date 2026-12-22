//! 24-T review 2: seat device nodes after the boot's first `devices::populate` (its own
//! test binary: `devices::BOOTED` is process-wide).

mod common;

use hydra_hosttests_t28::compat::linux::devices;
use hydra_hosttests_t28::fake::{self, fs_lookup, fs_node};

const R: &str = "/linux";

fn give(p: &str, uid: u32) {
    let i = fs_lookup(&format!("{R}{p}")).unwrap_or_else(|| panic!("no {p}"));
    fake::with_fs(|fs| fs.inodes.get_mut(&i).unwrap().uid = uid);
}

fn uid(p: &str) -> u32 {
    fs_node(&format!("{R}{p}")).unwrap().uid
}

/// The boot's first writing gives every node back to root; later ones (each `linux ...`
/// command of the Hydra shell runs one) keep the owner hydra-logind gave the session user.
#[test]
fn seat_nodes_keep_their_owner_after_the_first_populate() {
    fake::fs_mkdir_p(R);
    devices::BOOTED.store(false, core::sync::atomic::Ordering::SeqCst);
    devices::populate(R).expect("populate");
    assert!(devices::BOOTED.load(core::sync::atomic::Ordering::SeqCst));
    // what an earlier boot left: the seat's nodes still the old session user's
    devices::BOOTED.store(false, core::sync::atomic::Ordering::SeqCst);
    for p in ["/dev/rfkill", "/dev/dri/card0"] {
        give(p, 1000);
    }
    devices::populate(R).expect("populate");
    assert_eq!((uid("/dev/rfkill"), uid("/dev/dri/card0")), (0, 0), "the boot takes them back");
    // hydra-logind gives them to the session's user; a later populate keeps that
    for p in ["/dev/rfkill", "/dev/dri/card0"] {
        give(p, 1000);
    }
    let rf = fs_lookup(&format!("{R}/dev/rfkill")).unwrap();
    devices::populate(R).expect("populate");
    assert_eq!((uid("/dev/rfkill"), uid("/dev/dri/card0")), (1000, 1000));
    assert_eq!(fs_lookup(&format!("{R}/dev/rfkill")), Some(rf), "the same node, not made again");
    assert_eq!(fs_node(&format!("{R}/dev/rfkill")).unwrap().mode, 0o020664);
}
