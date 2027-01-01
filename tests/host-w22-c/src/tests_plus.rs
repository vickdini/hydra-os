//! wave23 23-D: readdir-plus into the path cache (`Cache::fill_listing`, the served-name
//! rules, the `FS_READDIR_PLUS` wire format).

use crate::fs::fsproto::{dirent64_len, Attr, ReaddirEntry, Reader, Writer, ATTR_WIRE};
use crate::pcache_core::*;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

const ROOT: u64 = 2;
const D: u64 = 10;
const DIR: u32 = 0o040755;
const REG: u32 = 0o100644;
const LNK: u32 = 0o120777;

fn at(ino: u64, mode: u32) -> PAttr {
    PAttr { ino, mode, nlink: 1, uid: 0, gid: 0, size: 10 + ino, blocks: 1, mtime: (5, 6), ..Default::default() }
}

fn who() -> Who<'static> {
    Who { uid: 0, gid: 0, groups: &[], caps: 0, abac: false }
}

/// A cache that knows `/` and `/d` (object 10), as a walk's fill leaves them.
fn base() -> Cache {
    let c = Cache::new();
    let mut b = Vec::new();
    put_header(&mut b, 0, ROOT);
    put_attr_rec(&mut b, &at(ROOT, DIR));
    put_name_rec(&mut b, ROOT, b"d", Some(D));
    put_attr_rec(&mut b, &at(D, DIR));
    assert_eq!(c.fill(&b, c.gen.load(Ordering::Acquire), 0), 3);
    c
}

fn whole(f: &dyn Fn()) {
    f()
}

fn ent(name: &'static str, child: u64, mode: u32) -> Listed<'static> {
    Listed { name: Some(name.as_bytes()), child, attr: Some(at(child, mode)), link: None }
}

fn lstat(c: &Cache, path: &str) -> Walked {
    c.walk(&who(), 0, 0, path.as_bytes(), false)
}

fn hit_ino(r: Walked) -> u64 {
    match r {
        Ok(Ok(a)) => a.ino,
        other => panic!("walk: {:?}", other),
    }
}

#[test]
fn a_listing_makes_the_lstats_after_it_hits() {
    let c = base();
    let g = c.gen.load(Ordering::Acquire);
    let list = [
        Listed { name: None, child: D, attr: Some(at(D, DIR)), link: None },
        Listed { name: None, child: ROOT, attr: Some(at(ROOT, DIR)), link: None },
        ent("a", 20, REG),
        ent("sub", 21, DIR),
        Listed { name: Some(b"l"), child: 22, attr: Some(at(22, LNK)), link: Some(b"a") },
        // a long link target is not sent: lstat hits, stat misses
        Listed { name: Some(b"far"), child: 23, attr: Some(at(23, LNK)), link: None },
    ];
    // before: misses
    assert_eq!(lstat(&c, "/d/a"), Err(Why::Miss));
    let n = c.fill_listing(D, &list, g, 0, 0, 32, &whole);
    assert_eq!(n, 2 + 2 * 4 + 1);
    assert_eq!(hit_ino(lstat(&c, "/d/a")), 20);
    assert_eq!(hit_ino(lstat(&c, "/d/sub")), 21);
    assert_eq!(hit_ino(lstat(&c, "/d/l")), 22);
    // following the inline link: its target is there
    assert_eq!(hit_ino(c.walk(&who(), 0, 0, b"/d/l", true)), 20);
    let mut t = [0u8; LINK_MAX_KEPT];
    assert_eq!(c.link(22, &mut t), Got::Yes(1));
    assert_eq!(hit_ino(lstat(&c, "/d/far")), 23);
    assert_eq!(c.walk(&who(), 0, 0, b"/d/far", true), Err(Why::Miss));
    // relative to the directory (fstatat(dirfd, name)), and the size is the listing's
    match c.walk(&who(), 0, D, b"a", false) {
        Ok(Ok(a)) => assert_eq!(a.size, 30),
        other => panic!("{:?}", other),
    }
    // "." and ".." leave no names
    assert_eq!(c.name(D, b"."), Got::No);
    assert_eq!(c.name(D, b".."), Got::No);
}

#[test]
fn a_name_not_kept_keeps_its_attributes() {
    let c = base();
    let g = c.gen.load(Ordering::Acquire);
    let list = [Listed { name: None, child: 30, attr: Some(at(30, REG)), link: None }];
    assert_eq!(c.fill_listing(D, &list, g, 0, 0, 32, &whole), 1);
    assert!(matches!(c.attr(30), Got::Yes(_)));
    // attributes of another object than the entry's are not kept
    let list = [Listed { name: Some(b"x"), child: 31, attr: Some(at(32, REG)), link: Some(b"t") }];
    assert_eq!(c.fill_listing(D, &list, g, 0, 0, 32, &whole), 1);
    assert_eq!(c.attr(32), Got::No);
    assert_eq!(c.link(31, &mut [0; LINK_MAX_KEPT]), Got::No);
}

#[test]
fn changes_made_while_the_directory_was_read_win() {
    let c = base();
    // the request starts ...
    let g = c.gen.load(Ordering::Acquire);
    // ... meanwhile a is unlinked, b's attributes change, another directory's names go
    c.forget_name(D, b"a");
    c.forget_attr(41);
    c.forget_dir(99);
    let list = [ent("a", 40, REG), ent("b", 41, REG), ent("c", 42, REG)];
    let n = c.fill_listing(D, &list, g, 0, 0, 32, &whole);
    assert_eq!(n, 4, "a's name and b's attributes dropped");
    assert_eq!(c.name(D, b"a"), Got::No);
    assert_eq!(c.attr(41), Got::No);
    assert_eq!(c.name(D, b"b"), Got::Yes(Some(41)));
    assert_eq!(hit_ino(lstat(&c, "/d/c")), 42);
    // a forget of the whole directory drops every name of the listing
    let g = c.gen.load(Ordering::Acquire);
    c.forget_dir(D);
    c.fill_listing(D, &[ent("z", 43, REG)], g, 0, 0, 32, &whole);
    assert_eq!(c.name(D, b"z"), Got::No);
    // a forget of everything drops it all
    let g = c.gen.load(Ordering::Acquire);
    c.forget_all();
    assert_eq!(c.fill_listing(D, &[ent("y", 44, REG)], g, 0, 0, 32, &whole), 0);
}

#[test]
fn a_forget_between_two_pieces_drops_the_later_entry() {
    let c = base();
    let g = c.gen.load(Ordering::Acquire);
    let list = [ent("p0", 50, REG), ent("p1", 51, REG), ent("p2", 52, REG)];
    let calls = std::cell::Cell::new(0);
    let n = c.fill_listing(
        D,
        &list,
        g,
        0,
        0,
        1,
        &|f| {
            calls.set(calls.get() + 1);
            // an unlink of p2 lands after the first piece went in
            if calls.get() == 2 {
                c.forget_name(D, b"p2");
            }
            f()
        },
    );
    assert_eq!(calls.get(), 3, "one piece per entry");
    assert_eq!(n, 5);
    assert_eq!(c.name(D, b"p0"), Got::Yes(Some(50)));
    assert_eq!(c.name(D, b"p2"), Got::No);
    assert!(matches!(c.attr(52), Got::Yes(_)), "only its name was forgotten");
}

#[test]
fn too_many_forgets_meanwhile_stop_the_listing() {
    let c = base();
    let g = c.gen.load(Ordering::Acquire);
    let list = [ent("q0", 60, REG), ent("q1", 61, REG), ent("q2", 62, REG)];
    let calls = std::cell::Cell::new(0);
    let n = c.fill_listing(D, &list, g, 0, 0, 1, &|f| {
        calls.set(calls.get() + 1);
        if calls.get() == 2 {
            for i in 0..RING as u64 {
                c.forget_attr(10_000 + i);
            }
        }
        f()
    });
    assert_eq!(n, 2, "the first piece only");
    assert_eq!(calls.get(), 2, "no piece after a refused one");
    assert_eq!(c.name(D, b"q1"), Got::No);
}

#[test]
fn a_listing_for_another_mount_table_is_refused() {
    let c = base();
    let g = c.gen.load(Ordering::Acquire);
    assert_eq!(c.fill_listing(D, &[ent("m", 70, REG)], g, 0, 1, 32, &whole), 0);
    assert_eq!(c.name(D, b"m"), Got::No);
    // a listing of the new table: the old entries go
    assert_eq!(c.fill_listing(D, &[ent("m", 70, REG)], g, 1, 1, 32, &whole), 2);
    assert_eq!(c.name(ROOT, b"d"), Got::No);
    assert_eq!(c.name(D, b"m"), Got::Yes(Some(70)));
}

#[test]
fn listing_a_huge_directory_keeps_the_newest_entries_and_never_wrong_ones() {
    // more entries than the tables hold: what stays is right
    let c = base();
    let g = c.gen.load(Ordering::Acquire);
    let names: Vec<String> = (0..300_000).map(|i| format!("n{i}")).collect();
    let list: Vec<Listed> = names.iter().enumerate().map(|(i, n)| Listed { name: Some(n.as_bytes()), child: 1000 + i as u64, attr: Some(at(1000 + i as u64, REG)), link: None }).collect();
    c.fill_listing(D, &list, g, 0, 0, 32, &whole);
    let mut kept = 0;
    for (i, n) in names.iter().enumerate() {
        match c.name(D, n.as_bytes()) {
            Got::Yes(Some(x)) => {
                assert_eq!(x, 1000 + i as u64);
                kept += 1;
            }
            Got::No => {}
            other => panic!("{:?}", other),
        }
    }
    assert!(kept > 0 && kept <= c.name_capacity());
}

/// The truth a model file server keeps, and the cache filled from listings of it while a
/// mutator renames, unlinks and creates: whatever the cache answers is the truth of some
/// moment no older than the last change it was told of.
#[test]
fn listings_racing_renames_unlinks_and_creates_never_leave_stale_entries() {
    let c = Arc::new(base());
    let names: Vec<String> = (0..64).map(|i| format!("e{i}")).collect();
    // the server: name -> object, changed and listed under its lock (as zfs-server's)
    let truth: Arc<Mutex<BTreeMap<String, u64>>> = Arc::new(Mutex::new(names.iter().enumerate().map(|(i, n)| (n.clone(), 100 + i as u64)).collect()));
    let stop = Arc::new(AtomicBool::new(false));
    // w31-m: the listers' fills so far, for the mutator: under parallel load the 20,000
    // rounds could be over before they listed ten times (the `fills > 10` check failed
    // then); the rounds go on until they did (at most 60 s more)
    let filled = Arc::new(AtomicU64::new(0));
    let mut lister = Vec::new();
    for _ in 0..2 {
        let (c, truth, stop, filled) = (c.clone(), truth.clone(), stop.clone(), filled.clone());
        lister.push(std::thread::spawn(move || {
            let mut fills = 0;
            while !stop.load(Ordering::Relaxed) {
                let g = c.gen.load(Ordering::Acquire);
                let snap: Vec<(String, u64)> = truth.lock().unwrap().iter().map(|(k, v)| (k.clone(), *v)).collect();
                let list: Vec<Listed> = snap.iter().map(|(n, o)| Listed { name: Some(n.as_bytes()), child: *o, attr: Some(at(*o, REG)), link: None }).collect();
                c.fill_listing(D, &list, g, 0, 0, 8, &whole);
                fills += 1;
                filled.fetch_add(1, Ordering::Relaxed);
            }
            fills
        }));
    }
    let mut next = 10_000u64;
    let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
    for round in 0u64.. {
        if round >= 20_000 && (filled.load(Ordering::Relaxed) > 10 || std::time::Instant::now() > until) {
            break;
        }
        let i = (round * 7 % 64) as usize;
        let j = (round * 13 % 64) as usize;
        {
            // the change, then (before its caller is answered) the forgets
            let mut t = truth.lock().unwrap();
            match round % 3 {
                0 => {
                    // rename e_i over e_j
                    if let Some(o) = t.remove(&names[i]) {
                        t.insert(names[j].clone(), o);
                    }
                }
                1 => {
                    t.remove(&names[i]);
                }
                _ => {
                    next += 1;
                    t.insert(names[i].clone(), next);
                }
            }
        }
        c.forget_name(D, names[i].as_bytes());
        c.forget_name(D, names[j].as_bytes());
        // what the cache answers now is the truth (the change was told)
        if round % 97 == 0 {
            let t = truth.lock().unwrap().clone();
            for n in [&names[i], &names[j]] {
                if let Got::Yes(Some(o)) = c.name(D, n.as_bytes()) {
                    assert_eq!(t.get(n.as_str()), Some(&o), "round {round}: {n}");
                }
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    let fills: u64 = lister.into_iter().map(|t| t.join().unwrap()).sum();
    assert!(fills > 10, "{fills} listings");
    let t = truth.lock().unwrap();
    for n in &names {
        match c.name(D, n.as_bytes()) {
            Got::Yes(Some(o)) => assert_eq!(t.get(n.as_str()), Some(&o), "{n}"),
            Got::Yes(None) => panic!("a listing made a negative entry"),
            _ => {}
        }
    }
}

#[test]
fn served_names_follow_vfs_server() {
    // review 1: one source. vfs-server's `calls/served.rs` takes the names, the control
    // group files and the directory each is served in (its `plain_for_all`) from the shared
    // `fsproto.rs`, which the kernel's cache uses too; its source must keep doing so
    let src = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../userland/drivers/vfs-server/src/calls/served.rs")).unwrap();
    assert!(src.contains("pub use crate::fs::fsproto::{is_cgroup_file, may_serve, CGROUP_FILES};"));
    assert!(!src.contains("pub fn may_serve") && !src.contains("pub const CGROUP_FILES"), "a second list in served.rs");
    let pfa = src.split("pub fn plain_for_all").nth(1).unwrap();
    let pfa = &pfa[..pfa.find("\n}").unwrap()];
    assert!(pfa.contains("crate::fs::fsproto::served_under(name)"), "plain_for_all decides by the shared mapping");
    assert!(src.contains("crate::fs::fsproto::is_pts_number(name)"));
    // (the kernel's `pcache_core` re-exports the same functions)
    for n in ["devices", "firmware", "fs", "pts", "ptmx"] {
        assert!(may_serve(n.as_bytes()), "{n}");
    }
    for f in crate::fs::fsproto::CGROUP_FILES {
        assert!(may_serve(f) && is_cgroup_file(f) && served_under(f).is_none());
    }
    for n in ["0", "12", "1234567"] {
        assert!(may_serve(n.as_bytes()));
        assert_eq!(served_under(n.as_bytes()), Some(&b"pts"[..]));
    }
    for n in ["12345678", "48x48", "", "x1", "devicesx", "proc"] {
        assert!(!may_serve(n.as_bytes()), "{n}");
    }
    assert_eq!(served_under(b"ptmx"), Some(&b"pts"[..]));
    assert_eq!(served_under(b"pts"), Some(&b"dev"[..]));
    for n in ["devices", "firmware", "fs"] {
        assert_eq!(served_under(n.as_bytes()), Some(&b"sys"[..]));
    }
}

fn attr(ino: u64) -> Attr {
    Attr { ino, mode: REG, nlink: 2, uid: 3, gid: 4, rdev: 5, size: 6, blocks: 7, atime: (8, 9), mtime: (10, 11), ctime: (12, 13), generation: 14, birth_txg: 15, has_xattr: true }
}

#[test]
fn plus_entries_round_trip_and_never_half_fit() {
    let e = |n: &str, ino| ReaddirEntry { name: n.as_bytes().to_vec(), ino, dtype: 8, next_cookie: ino + 1 };
    let mut buf = vec![0u8; 4096];
    let mut w = Writer::new(&mut buf);
    assert!(w.plus_entry(&e("plain", 1), None, None));
    assert!(w.plus_entry(&e("with-attr", 2), Some(&attr(2)), None));
    assert!(w.plus_entry(&e("link", 3), Some(&attr(3)), Some(b"target")));
    let len = w.len();
    let mut r = Reader::new(&buf[..len]);
    let a = r.plus_entry();
    assert!(a.e.name == b"plain" && a.attr.is_none() && a.link.is_none());
    let b = r.plus_entry();
    assert_eq!(b.e.ino, 2);
    let ba = b.attr.unwrap();
    assert_eq!((ba.ino, ba.mode, ba.nlink, ba.uid, ba.gid, ba.rdev, ba.size, ba.blocks), (2, REG, 2, 3, 4, 5, 6, 7));
    assert_eq!((ba.atime, ba.mtime, ba.ctime, ba.generation, ba.birth_txg, ba.has_xattr), ((8, 9), (10, 11), (12, 13), 14, 15, true));
    let c = r.plus_entry();
    assert_eq!(c.link.as_deref(), Some(&b"target"[..]));
    assert_eq!(c.e.next_cookie, 4);
    // an entry that does not fit whole is not written at all
    let room = 8 * 3 + 4 + 4 + 8 + ATTR_WIRE - 1;
    let mut small = vec![0u8; room];
    let mut w = Writer::new(&mut small);
    assert!(!w.plus_entry(&e("abcd", 9), Some(&attr(9)), None));
    assert_eq!(w.len(), 0);
    assert_eq!(dirent64_len(1), 24);
    assert_eq!(dirent64_len(5), 32);
}
