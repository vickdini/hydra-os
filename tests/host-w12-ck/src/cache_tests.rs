//! vfs-server's caches and reused object numbers (wave 12, Group CK): ZFS gives the number
//! of a freed object to the next new one, so whatever the cache held under that number must
//! go when an object is made (`Cache::forget_new`, called for every request that makes one:
//! `makes_object`) or deleted (`Cache::forget_object`).

use crate::cache::{makes_object, Cache};
use crate::ctx::Node;
use crate::fs::fsproto::*;

const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;
const S_IFSOCK: u32 = 0o140000;
const S_IFIFO: u32 = 0o010000;

fn attr(ino: u64, mode: u32, nlink: u32) -> Attr {
    Attr { ino, mode, nlink, ..Attr::default() }
}

fn n(ino: u64) -> Node {
    Node::new(0, ino)
}

/// A cache holding attributes for `ino` (type `mode`), as after a stat of the old object.
fn with_old(ino: u64, mode: u32) -> Cache {
    let c = Cache::new(64);
    c.put_attr(c.begin(), n(ino), attr(ino, mode, 1));
    assert!(c.attr(n(ino)).is_some());
    c
}

#[test]
fn the_requests_that_make_objects() {
    for op in [FS_CREATE, FS_MKDIR, FS_MKNOD, FS_SYMLINK] {
        assert!(makes_object(op), "{op:#x}");
    }
    // A link, a rename, a removal or an attribute change makes no new number
    for op in [FS_LINK, FS_RENAME, FS_UNLINK, FS_RMDIR, FS_SETATTR, FS_LOOKUP, FS_GETATTR, FS_READDIR, FS_SETXATTR, FS_RELEASE] {
        assert!(!makes_object(op), "{op:#x}");
    }
}

#[test]
fn open_creat_forgets_a_directory_that_had_the_number() {
    // The old object: a directory with names cached in it
    let c = with_old(40, S_IFDIR | 0o755);
    c.put_name(c.begin(), n(40), b"inside", Some(n(41)));
    assert_eq!(c.name(n(40), b"inside"), Some(Some(n(41))));
    // open(O_CREAT) made regular file 40
    c.forget_new(40);
    assert!(c.attr(n(40)).is_none(), "the directory's attributes are not the file's");
    assert_eq!(c.name(n(40), b"inside"), None, "names in the old directory are stale");
    // The new file's own attributes are cached from here on
    c.put_attr(c.begin(), n(40), attr(40, S_IFREG | 0o644, 1));
    assert_eq!(c.attr(n(40)).unwrap().mode, S_IFREG | 0o644);
}

#[test]
fn mknod_socket_forgets_a_regular_file_that_had_the_number() {
    // FN's case (fbsdnet after fbsdrun): a removed regular file's number became a socket
    let c = with_old(77, S_IFREG | 0o644);
    c.forget_new(77);
    assert!(c.attr(n(77)).is_none());
    c.put_attr(c.begin(), n(77), attr(77, S_IFSOCK | 0o755, 1));
    assert_eq!(c.attr(n(77)).unwrap().mode & 0o170000, S_IFSOCK);
}

#[test]
fn mknod_fifo_forgets_the_old_attributes() {
    let c = with_old(78, S_IFSOCK | 0o755);
    c.forget_new(78);
    assert!(c.attr(n(78)).is_none());
    c.put_attr(c.begin(), n(78), attr(78, S_IFIFO | 0o600, 1));
    assert_eq!(c.attr(n(78)).unwrap().mode & 0o170000, S_IFIFO);
}

#[test]
fn mkdir_forgets_names_cached_in_a_directory_with_the_number() {
    let c = with_old(90, S_IFDIR | 0o700);
    c.put_name(c.begin(), n(90), b"a", Some(n(91)));
    c.put_name(c.begin(), n(90), b"gone", None);
    c.forget_new(90);
    assert!(c.attr(n(90)).is_none());
    assert_eq!(c.name(n(90), b"a"), None);
    assert_eq!(c.name(n(90), b"gone"), None, "a negative entry of the old directory goes too");
}

#[test]
fn symlink_forgets_the_old_link_target() {
    let c = with_old(50, S_IFLNK | 0o777);
    c.put_link(c.begin(), n(50), b"/old/target");
    assert_eq!(c.link(n(50)).as_deref(), Some(&b"/old/target"[..]));
    c.forget_new(50);
    assert!(c.link(n(50)).is_none(), "the old symbolic link's target is not the new one's");
    assert!(c.attr(n(50)).is_none());
}

#[test]
fn o_tmpfile_forgets_attributes_and_acl() {
    let c = with_old(60, S_IFREG | 0o600);
    c.put_acl(c.begin(), n(60), Some(&[2, 0, 0, 0][..]));
    assert!(c.acl(n(60)).is_some());
    c.forget_new(60);
    assert!(c.attr(n(60)).is_none());
    assert!(c.acl(n(60)).is_none(), "the old object's ACL is not the new file's");
}

#[test]
fn a_new_object_seen_through_another_mount_is_forgotten_too() {
    // (the maps are keyed by object alone: a bind mount shows the same objects)
    let c = Cache::new(64);
    c.put_attr(c.begin(), Node::new(3, 70), attr(70, S_IFREG, 1));
    c.forget_new(70);
    assert!(c.attr(Node::new(3, 70)).is_none());
    assert!(c.attr(Node::new(0, 70)).is_none());
}

#[test]
fn forget_new_keeps_everything_else() {
    let c = with_old(10, S_IFREG);
    c.put_attr(c.begin(), n(11), attr(11, S_IFDIR, 2));
    c.put_name(c.begin(), n(11), b"x", Some(n(12)));
    c.put_link(c.begin(), n(13), b"t");
    c.forget_new(10);
    assert!(c.attr(n(11)).is_some());
    assert_eq!(c.name(n(11), b"x"), Some(Some(n(12))));
    assert!(c.link(n(13)).is_some());
}

#[test]
fn a_fill_in_flight_during_a_create_is_not_kept() {
    let c = Cache::new(64);
    // A stat of the old object asked zfs-server before the create...
    let t = c.begin();
    c.forget_new(20);
    // ...and its answer arrives after: stale, dropped
    c.put_attr(t, n(20), attr(20, S_IFDIR, 2));
    assert!(c.attr(n(20)).is_none());
    assert!(c.stats().stale_fills >= 1);
}

#[test]
fn many_creates_do_not_flush_the_name_cache() {
    // forget_new adds no directory generation for objects without cached names, so a long
    // run of creates does not overflow the generations (which would drop every name)
    let c = Cache::new(64);
    c.put_name(c.begin(), n(1), b"keep", Some(n(2)));
    for ino in 1000..1000 + 10 * 64 {
        c.forget_new(ino);
    }
    assert_eq!(c.name(n(1), b"keep"), Some(Some(n(2))));
}

#[test]
fn unlink_rmdir_and_rename_over_forget_the_object_and_names_to_it() {
    // forget_object: the deletes (unlink's last name, rmdir, a file a rename replaces) and
    // the kernel's change notes
    let c = Cache::new(64);
    c.put_attr(c.begin(), n(30), attr(30, S_IFDIR, 2));
    c.put_link(c.begin(), n(30), b"l");
    c.put_acl(c.begin(), n(30), None);
    c.put_name(c.begin(), n(1), b"dir", Some(n(30)));
    c.put_name(c.begin(), n(2), b"other-name", Some(n(30)));
    c.put_name(c.begin(), n(30), b"child", Some(n(31)));
    c.put_attr(c.begin(), n(31), attr(31, S_IFREG, 1));
    c.forget_object(30);
    assert!(c.attr(n(30)).is_none());
    assert!(c.link(n(30)).is_none());
    assert!(c.acl(n(30)).is_none());
    assert_eq!(c.name(n(1), b"dir"), None, "names leading to it go");
    assert_eq!(c.name(n(2), b"other-name"), None);
    assert_eq!(c.name(n(30), b"child"), None, "names in it go");
    assert!(c.attr(n(31)).is_some(), "other objects stay");
}

#[test]
fn create_after_delete_of_an_open_file_sees_no_stale_attributes() {
    // An unlinked file still open: its attributes are cached again through the descriptor
    // (nlink 0); its last close frees the number, which the next create gets
    let c = Cache::new(64);
    c.put_attr(c.begin(), n(80), attr(80, S_IFREG | 0o600, 1));
    c.forget_object(80); // unlink
    c.put_attr(c.begin(), n(80), attr(80, S_IFREG | 0o600, 0)); // fstat on the open file
    // (last close: zfs-server frees 80; nothing tells the cache)
    c.forget_new(80); // mkdir got 80
    assert!(c.attr(n(80)).is_none());
}
