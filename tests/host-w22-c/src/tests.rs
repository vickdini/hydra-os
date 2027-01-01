//! Tests of the kernel's path and attribute cache (`src/lx/pcache_core.rs`).

use crate::calls::enc;
use crate::fs::fsproto::Attr;
use crate::pcache_core::*;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

const ROOT: u64 = 2;
const DIR: u32 = 0o040755;
const REG: u32 = 0o100644;
const LNK: u32 = 0o120777;

fn at(ino: u64, mode: u32) -> PAttr {
    PAttr { ino, mode, nlink: 1, uid: 0, gid: 0, size: 10, blocks: 1, mtime: (5, 6), ..Default::default() }
}

fn root_who() -> Who<'static> {
    Who { uid: 0, gid: 0, groups: &[], caps: 0, abac: false }
}

fn user(uid: u32) -> Who<'static> {
    Who { uid, gid: uid, groups: &[], caps: 0, abac: false }
}

/// A fill builder.
struct F(Vec<u8>);

impl F {
    fn new() -> Self {
        let mut v = Vec::new();
        put_header(&mut v, 0, ROOT);
        F(v)
    }
    fn name(mut self, dir: u64, n: &str, child: Option<u64>) -> Self {
        put_name_rec(&mut self.0, dir, n.as_bytes(), child);
        self
    }
    fn attr(mut self, a: PAttr) -> Self {
        put_attr_rec(&mut self.0, &a);
        self
    }
    fn link(mut self, ino: u64, t: &str) -> Self {
        put_link_rec(&mut self.0, ino, t.as_bytes());
        self
    }
    fn into(self, c: &Cache) -> usize {
        let g = c.gen.load(Ordering::Acquire);
        c.fill(&self.0, g, 0)
    }
}

/// `/usr/bin/ls`, `/usr/lib -> usr/lib` style tree: / (2), usr (10), bin (11), ls (12),
/// lnk (13 -> bin), abs (14 -> /usr/bin/ls), loop (15 -> loop), missing name "nope".
fn tree() -> Cache {
    let c = Cache::new();
    let n = F::new()
        .attr(at(ROOT, DIR))
        .name(ROOT, "usr", Some(10))
        .attr(at(10, DIR))
        .name(10, "bin", Some(11))
        .attr(at(11, DIR))
        .name(11, "ls", Some(12))
        .attr(at(12, REG))
        .name(10, "lnk", Some(13))
        .attr(at(13, LNK))
        .link(13, "bin")
        .name(10, "abs", Some(14))
        .attr(at(14, LNK))
        .link(14, "/usr/bin/ls")
        .name(10, "loop", Some(15))
        .attr(at(15, LNK))
        .link(15, "loop")
        .name(10, "nope", None)
        .into(&c);
    assert_eq!(n, 17);
    c
}

fn ok_ino(r: Walked) -> u64 {
    match r {
        Ok(Ok(a)) => a.ino,
        other => panic!("walk: {:?}", other),
    }
}

#[test]
fn walk_basic() {
    let c = tree();
    let w = root_who();
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/bin/ls", true)), 12);
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"//usr//bin/", true)), 11);
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/", true)), ROOT);
    assert_eq!(ok_ino(c.walk(&w, 0, 10, b"bin/ls", true)), 12);
    assert_eq!(ok_ino(c.walk(&w, 0, 10, b"./bin/./ls", true)), 12);
    assert_eq!(c.walk(&w, 0, 0, b"/usr/nope", true), Ok(Err(-2)));
    assert_eq!(c.walk(&w, 0, 0, b"/usr/nope/x", true), Ok(Err(-2)));
    assert_eq!(c.walk(&w, 0, 0, b"/usr/other", true), Err(Why::Miss));
    assert_eq!(c.walk(&w, 0, 0, b"/usr/bin/ls/x", true), Ok(Err(-20)));
    assert_eq!(c.walk(&w, 0, 0, b"/usr/bin/ls/", true), Ok(Err(-20)));
    assert_eq!(c.walk(&w, 0, 0, b"/usr/../usr", true), Err(Why::Bail(BAIL_DOTDOT)));
    assert_eq!(c.walk(&w, 0, 0, b"", true), Err(Why::Bail(BAIL_EMPTY)));
    let long = vec![b'a'; PATH_KEPT];
    assert_eq!(c.walk(&w, 0, 0, &long, true), Err(Why::Bail(BAIL_LONG)));
    let name = format!("/usr/{}", "x".repeat(NAME_MAX_KEPT + 1));
    assert_eq!(c.walk(&w, 0, 0, name.as_bytes(), true), Err(Why::Bail(BAIL_LONG)));
    let name = format!("/usr/{}", "x".repeat(256));
    assert_eq!(c.walk(&w, 0, 0, name.as_bytes(), true), Ok(Err(-36)));
}

#[test]
fn walk_links() {
    let c = tree();
    let w = root_who();
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/lnk/ls", false)), 12);
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/lnk", true)), 11);
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/lnk", false)), 13);
    // a trailing slash follows the last link
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/lnk/", false)), 11);
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/abs", true)), 12);
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/abs", false)), 14);
    assert_eq!(c.walk(&w, 0, 0, b"/usr/abs/", false), Ok(Err(-20)));
    assert_eq!(c.walk(&w, 0, 0, b"/usr/loop", true), Ok(Err(-40)));
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/loop", false)), 15);
    // a link whose target is not known: a miss
    c.forget_attr(13);
    assert_eq!(c.walk(&w, 0, 0, b"/usr/lnk/ls", true), Err(Why::Miss));
}

#[test]
fn walk_permissions() {
    let c = Cache::new();
    let mut priv_dir = at(10, 0o040700);
    priv_dir.uid = 1000;
    let mut grp_dir = at(11, 0o040710);
    grp_dir.gid = 50;
    F::new()
        .attr(at(ROOT, DIR))
        .name(ROOT, "p", Some(10))
        .attr(priv_dir)
        .name(10, "f", Some(12))
        .attr(at(12, REG))
        .name(ROOT, "g", Some(11))
        .attr(grp_dir)
        .name(11, "f", Some(12))
        .name(ROOT, "x", Some(13))
        .attr(PAttr { has_xattr: true, ..at(13, DIR) })
        .name(13, "f", Some(12))
        .into(&c);
    assert_eq!(ok_ino(c.walk(&user(1000), 0, 0, b"/p/f", true)), 12);
    assert_eq!(c.walk(&user(1001), 0, 0, b"/p/f", true), Ok(Err(-13)));
    // CAP_DAC_READ_SEARCH
    assert_eq!(ok_ino(c.walk(&Who { caps: 1 << 2, ..user(1001) }, 0, 0, b"/p/f", true)), 12);
    assert_eq!(ok_ino(c.walk(&root_who(), 0, 0, b"/p/f", true)), 12);
    // the group's bit, by primary or supplementary group
    assert_eq!(c.walk(&user(1001), 0, 0, b"/g/f", true), Ok(Err(-13)));
    assert_eq!(ok_ino(c.walk(&Who { gid: 50, ..user(1001) }, 0, 0, b"/g/f", true)), 12);
    assert_eq!(ok_ino(c.walk(&Who { groups: &[7, 50], ..user(1001) }, 0, 0, b"/g/f", true)), 12);
    // the policies decide directories not everyone may search
    assert_eq!(c.walk(&Who { gid: 50, abac: true, ..user(1001) }, 0, 0, b"/g/f", true), Err(Why::Bail(BAIL_POLICY)));
    // (directories everyone may search stay the cache's to answer)
    assert_eq!(ok_ino(c.walk(&Who { abac: true, ..user(1000) }, 0, 0, b"/", true)), ROOT);
    // an ACL may be there: the service decides
    assert_eq!(c.walk(&user(1001), 0, 0, b"/x/f", true), Err(Why::Bail(BAIL_ACL)));
    assert_eq!(ok_ino(c.walk(&root_who(), 0, 0, b"/x/f", true)), 12);
}

#[test]
fn forgets() {
    let c = tree();
    let w = root_who();
    c.forget_name(11, b"ls");
    assert_eq!(c.name(11, b"ls"), Got::No);
    assert_eq!(c.walk(&w, 0, 0, b"/usr/bin/ls", true), Err(Why::Miss));
    assert_eq!(c.attr(12).is_no(), false);

    let c = tree();
    c.forget_dir(10);
    assert_eq!(c.name(10, b"bin"), Got::No);
    assert_eq!(c.name(10, b"nope"), Got::No);
    assert_eq!(c.name(11, b"ls"), Got::Yes(Some(12)));

    let c = tree();
    c.forget_object(10);
    assert_eq!(c.attr(10), Got::No);
    assert_eq!(c.name(10, b"bin"), Got::No);
    assert_eq!(c.name(ROOT, b"usr"), Got::Yes(Some(10)));

    let c = tree();
    c.forget_attr(14);
    assert_eq!(c.attr(14), Got::No);
    let mut t = [0u8; LINK_MAX_KEPT];
    assert_eq!(c.link(14, &mut t), Got::No);
    assert_eq!(c.link(13, &mut t), Got::Yes(3));

    let c = tree();
    c.forget_names();
    assert_eq!(c.name(ROOT, b"usr"), Got::No);
    assert!(matches!(c.attr(10), Got::Yes(_)));

    let c = tree();
    c.forget_all();
    assert_eq!(c.attr(10), Got::No);
    assert_eq!(c.link(13, &mut t), Got::No);
    // refilled after a forget: there again
    F::new().name(ROOT, "usr", Some(10)).attr(at(10, DIR)).into(&c);
    assert_eq!(c.name(ROOT, b"usr"), Got::Yes(Some(10)));
    c.clear();
    assert_eq!(c.name(ROOT, b"usr"), Got::No);
}

trait IsNo {
    fn is_no(&self) -> bool;
}
impl<T> IsNo for Got<T> {
    fn is_no(&self) -> bool {
        matches!(self, Got::No)
    }
}

#[test]
fn rename_and_unlink_patterns() {
    // vfs-server forgets the old and the new name (rename) and the object (unlink):
    // nothing old stays visible
    let c = tree();
    let w = root_who();
    c.forget_name(11, b"ls");
    c.forget_name(11, b"ls2");
    c.forget_attr(12);
    F::new().name(11, "ls", None).name(11, "ls2", Some(12)).attr(at(12, REG)).into(&c);
    assert_eq!(c.walk(&w, 0, 0, b"/usr/bin/ls", true), Ok(Err(-2)));
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/bin/ls2", true)), 12);
    // a directory renamed: its own names stay right (they are by object)
    c.forget_name(10, b"bin");
    c.forget_name(10, b"sbin");
    F::new().name(10, "sbin", Some(11)).into(&c);
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/sbin/ls2", true)), 12);
    assert_eq!(c.walk(&w, 0, 0, b"/usr/bin/ls2", true), Err(Why::Miss));
}

#[test]
fn fill_generations() {
    let c = Cache::new();
    F::new().attr(at(ROOT, DIR)).into(&c);
    // a fill made by a call that started before a forget of the same name drops it
    let g = c.gen.load(Ordering::Acquire);
    c.forget_name(ROOT, b"a");
    let mut b = Vec::new();
    put_header(&mut b, 0, ROOT);
    put_name_rec(&mut b, ROOT, b"a", Some(20));
    put_name_rec(&mut b, ROOT, b"b", Some(21));
    put_attr_rec(&mut b, &at(20, REG));
    assert_eq!(c.fill(&b, g, 0), 2);
    assert_eq!(c.name(ROOT, b"a"), Got::No);
    assert_eq!(c.name(ROOT, b"b"), Got::Yes(Some(21)));
    // a forget of the directory or object drops its names and attributes
    let g = c.gen.load(Ordering::Acquire);
    c.forget_object(ROOT);
    c.forget_object(20);
    let n = c.fill(&b, g, 0);
    assert_eq!(n, 0);
    // a forget of everything drops all
    let g = c.gen.load(Ordering::Acquire);
    c.forget_all();
    assert_eq!(c.fill(&b, g, 0), 0);
    // more forgets than the ring keeps: refused whole
    let g = c.gen.load(Ordering::Acquire);
    for i in 0..RING as u64 {
        c.forget_attr(1000 + i);
    }
    let refused = c.stats.refused.load(Ordering::Relaxed);
    assert_eq!(c.fill(&b, g, 0), 0);
    assert_eq!(c.stats.refused.load(Ordering::Relaxed), refused + 1);
    // unrelated forgets in between leave the records
    let g = c.gen.load(Ordering::Acquire);
    c.forget_attr(999);
    c.forget_name(ROOT, b"zz");
    c.forget_dir(77);
    assert_eq!(c.fill(&b, g, 0), 3);
}

#[test]
fn fill_mount_table() {
    let c = tree();
    let g = c.gen.load(Ordering::Acquire);
    // a fill for another mount table than now: refused
    let mut b = Vec::new();
    put_header(&mut b, 0, ROOT);
    put_name_rec(&mut b, ROOT, b"a", Some(20));
    assert_eq!(c.fill(&b, g, 1), 0);
    // the table moved on: what was kept goes
    let mut b = Vec::new();
    put_header(&mut b, 1, ROOT);
    put_name_rec(&mut b, ROOT, b"a", Some(20));
    assert_eq!(c.fill(&b, g, 1), 1);
    assert_eq!(c.name(ROOT, b"usr"), Got::No);
    assert_eq!(c.attr(10), Got::No);
    assert_eq!(c.name(ROOT, b"a"), Got::Yes(Some(20)));
}

#[test]
fn parse_records() {
    let mut b = Vec::new();
    put_header(&mut b, 7, 9);
    let a = PAttr { ino: 5, mode: REG, nlink: 2, uid: 3, gid: 4, rdev: 6, size: 7, blocks: 8, atime: (-1, 2), mtime: (3, 4), ctime: (5, 6), has_xattr: true, gen: 0x1_2345_6789 & 0xFFFF_FFFF };
    put_name_rec(&mut b, 1, b"n", None);
    put_attr_rec(&mut b, &a);
    put_link_rec(&mut b, 5, b"target");
    put_name_rec_gen(&mut b, 1, b"g", Some((5, 0xABCD)));
    let (m, r, recs) = parse(&b).unwrap();
    assert_eq!((m, r), (7, 9));
    assert_eq!(
        recs,
        vec![Rec::Name { dir: 1, name: b"n", child: None, gen: 0 }, Rec::Attr(a), Rec::Link { ino: 5, target: b"target" }, Rec::Name { dir: 1, name: b"g", child: Some(5), gen: 0xABCD }]
    );
    // truncated or unknown: refused
    assert!(parse(&b[..b.len() - 1]).is_none());
    let mut bad = b.clone();
    bad.push(9);
    assert!(parse(&bad).is_none());
    assert!(parse(&b[..10]).is_none());
    // the builders stop at FILL_MAX
    let mut big = Vec::new();
    put_header(&mut big, 0, 0);
    for i in 0..1000u64 {
        put_name_rec(&mut big, i, b"some_name", Some(i + 1));
        put_attr_rec(&mut big, &a);
    }
    assert!(big.len() <= FILL_MAX);
    assert!(parse(&big).is_some());
    // a too long name or target is not kept
    let mut b2 = Vec::new();
    put_header(&mut b2, 0, 0);
    put_name_rec(&mut b2, 1, &[b'x'; NAME_MAX_KEPT + 1], Some(2));
    put_link_rec(&mut b2, 1, &[b'x'; LINK_MAX_KEPT + 1]);
    assert_eq!(b2.len(), HDR_LEN);
}

#[test]
fn eviction_never_wrong() {
    // many more names than the table holds: each lookup gives the right child or nothing
    let c = Cache::new();
    F::new().attr(at(ROOT, DIR)).into(&c);
    let total = (NAME_SETS * WAYS * 3) as u64;
    let mut i = 0u64;
    while i < total {
        let mut b = Vec::new();
        put_header(&mut b, 0, ROOT);
        for _ in 0..150 {
            put_name_rec(&mut b, 100 + (i % 97), format!("f{i}").as_bytes(), Some(1_000_000 + i));
            i += 1;
        }
        let g = c.gen.load(Ordering::Acquire);
        c.fill(&b, g, 0);
    }
    let (mut hit, mut miss) = (0, 0);
    for j in 0..total {
        match c.name(100 + (j % 97), format!("f{j}").as_bytes()) {
            Got::Yes(Some(x)) => {
                assert_eq!(x, 1_000_000 + j);
                hit += 1
            }
            Got::No => miss += 1,
            other => panic!("{:?}", other),
        }
    }
    assert!(hit >= NAME_SETS * WAYS / 2, "hit {hit}");
    assert!(miss > 0);
    // the most recent ones are there
    for j in total - 50..total {
        assert_eq!(c.name(100 + (j % 97), format!("f{j}").as_bytes()), Got::Yes(Some(1_000_000 + j)));
    }
    // similar names do not match each other
    assert_eq!(c.name(100 + ((total - 1) % 97), format!("f{}x", total - 1).as_bytes()), Got::No);
    // tables are bounded
    assert!(c.bytes() < 8 << 20, "{}", c.bytes());
}

#[test]
fn concurrent_readers_see_whole_entries() {
    // a writer flips a name between two children (with their attributes) and forgets it;
    // readers walk all the time: they see one of the two (attributes that belong to the
    // object found), ENOENT, a miss, or busy, never a torn mix
    let c = Arc::new(Cache::new());
    F::new().attr(at(ROOT, DIR)).attr(PAttr { size: 111, ..at(20, REG) }).attr(PAttr { size: 222, ..at(21, REG) }).into(&c);
    let stop = Arc::new(AtomicBool::new(false));
    // w31-m: what the readers saw so far (ino 20, ino 21, ENOENT), for the writer: under
    // parallel load the 60,000 changes could be over before a reader ran at all (the last
    // assertion failed then); the writer goes on until each was seen (at most 60 s more)
    let got: Arc<[AtomicU64; 3]> = Arc::new([AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)]);
    let mut readers = Vec::new();
    for _ in 0..3 {
        let (c, stop, got) = (c.clone(), stop.clone(), got.clone());
        readers.push(std::thread::spawn(move || {
            let mut seen = [0u64; 5];
            while !stop.load(Ordering::Relaxed) {
                match c.walk(&root_who(), 0, 0, b"/flip", true) {
                    Ok(Ok(a)) => {
                        assert!(a.ino == 20 && a.size == 111 || a.ino == 21 && a.size == 222, "{:?}", a);
                        seen[(a.ino - 20) as usize] += 1;
                        got[(a.ino - 20) as usize].fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(Err(e)) => {
                        assert_eq!(e, -2);
                        seen[2] += 1;
                        got[2].fetch_add(1, Ordering::Relaxed);
                    }
                    Err(Why::Miss) => seen[3] += 1,
                    Err(Why::Bail(BAIL_BUSY)) => seen[4] += 1,
                    other => panic!("{:?}", other),
                }
            }
            seen
        }));
    }
    let until = std::time::Instant::now() + std::time::Duration::from_secs(60);
    for i in 0u64.. {
        if i >= 60_000 && (got.iter().all(|n| n.load(Ordering::Relaxed) > 0) || std::time::Instant::now() > until) {
            break;
        }
        let g = c.gen.load(Ordering::Acquire);
        let mut b = Vec::new();
        put_header(&mut b, 0, ROOT);
        let child = match i % 3 {
            0 => Some(20),
            1 => Some(21),
            _ => None,
        };
        put_name_rec(&mut b, ROOT, b"flip", child);
        put_attr_rec(&mut b, &PAttr { size: if i % 3 == 0 { 111 } else { 222 }, ..at(if i % 3 == 0 { 20 } else { 21 }, REG) });
        c.fill(&b, g, 0);
        if i % 7 == 0 {
            c.forget_name(ROOT, b"flip");
        }
    }
    stop.store(true, Ordering::Relaxed);
    let mut total = [0u64; 5];
    for r in readers {
        let s = r.join().unwrap();
        for k in 0..5 {
            total[k] += s[k];
        }
    }
    assert!(total[0] > 0 && total[1] > 0 && total[2] > 0, "{:?}", total);
}

#[test]
fn concurrent_fill_vs_forget() {
    // the race the generations stop: a fill made before a forget must not bring the old
    // entry back after it
    let c = Arc::new(Cache::new());
    F::new().attr(at(ROOT, DIR)).into(&c);
    for i in 0..20_000u64 {
        // a call starts (its generation), reads "x" = old child ...
        let g = c.gen.load(Ordering::Acquire);
        let mut b = Vec::new();
        put_header(&mut b, 0, ROOT);
        put_name_rec(&mut b, ROOT, b"x", Some(500 + i));
        // ... meanwhile another thread unlinks x
        let c2 = c.clone();
        let t = std::thread::spawn(move || c2.forget_name(ROOT, b"x"));
        t.join().unwrap();
        // ... then the fill arrives: dropped
        c.fill(&b, g, 0);
        assert_eq!(c.name(ROOT, b"x"), Got::No, "round {i}");
    }
}

fn to_attr(a: &PAttr) -> Attr {
    Attr { ino: a.ino, mode: a.mode, nlink: a.nlink, uid: a.uid, gid: a.gid, rdev: a.rdev, size: a.size, blocks: a.blocks, atime: a.atime, mtime: a.mtime, ctime: a.ctime, has_xattr: a.has_xattr, ..Default::default() }
}

#[test]
fn encoders_match_vfs_server() {
    let mut x = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let modes = [REG, DIR, LNK, 0o020620, 0o060660, 0o010644, 0o140755];
    for i in 0..5000 {
        let mut a = PAttr {
            ino: next(),
            mode: modes[i % modes.len()] | (next() as u32 & 0o7777),
            nlink: next() as u32,
            uid: next() as u32,
            gid: next() as u32,
            rdev: next() & 0xFFFF_FFFF,
            size: next(),
            blocks: next(),
            atime: (next() as i64, next() as u32 % 1_000_000_000),
            mtime: (next() as i64, next() as u32 % 1_000_000_000),
            ctime: (next() as i64, next() as u32 % 1_000_000_000),
            has_xattr: next() & 1 != 0,
            gen: next() & 0xFF_FFFF,
        };
        if i % 11 == 0 {
            // a console node (4:N)
            a.mode = 0o020620;
            a.rdev = (4 << 8) | (next() % 70);
        }
        let v = to_attr(&a);
        let mut s = enc::stat(&v);
        enc::fix_console_stat(&v, &mut s, false);
        assert_eq!(stat_bytes(&a)[..], s[..], "stat {:?}", a);
        let mut sx = enc::statx(&v);
        enc::fix_console_stat(&v, &mut sx, true);
        assert_eq!(statx_bytes(&a)[..], sx[..], "statx {:?}", a);
    }
}

#[test]
fn access_answers() {
    let mut a = at(5, 0o100640);
    a.uid = 1000;
    a.gid = 50;
    let w = user(1001);
    assert_eq!(access_answer(&w, &a, 1001, 1001, 0), Some(0));
    assert_eq!(access_answer(&w, &a, 1001, 1001, 4), Some(-13));
    assert_eq!(access_answer(&w, &a, 1000, 1000, 4), Some(0));
    assert_eq!(access_answer(&w, &a, 1001, 50, 4), Some(0));
    assert_eq!(access_answer(&Who { groups: &[50], ..w }, &a, 1001, 1001, 4), Some(0));
    assert_eq!(access_answer(&w, &a, 0, 0, 4), Some(0));
    // writes and executes: the service decides
    assert_eq!(access_answer(&w, &a, 1000, 1000, 2), None);
    assert_eq!(access_answer(&w, &a, 1000, 1000, 1), None);
    assert_eq!(access_answer(&w, &a, 1000, 1000, 6), None);
    a.has_xattr = true;
    assert_eq!(access_answer(&w, &a, 1000, 1000, 4), None);
    assert_eq!(readlink_check(&at(1, LNK)), Ok(()));
    assert_eq!(readlink_check(&at(1, REG)), Err(-22));
    assert!(tmem_candidate(&PAttr { size: 0, ..at(1, REG) }));
    assert!(!tmem_candidate(&at(1, REG)));
}

#[test]
fn walk_in_a_chroot() {
    // a caller whose root is /usr (10): absolute paths and absolute links start there;
    // `proc` in its root is the process service's; `..` is never walked
    let c = tree();
    F::new().name(10, "proc", Some(30)).attr(at(30, DIR)).name(ROOT, "proc", Some(31)).attr(at(31, DIR)).into(&c);
    let w = root_who();
    assert_eq!(ok_ino(c.walk(&w, 10, 0, b"/bin/ls", true)), 12);
    assert_eq!(ok_ino(c.walk(&w, 10, 0, b"/", true)), 10);
    assert_eq!(c.walk(&w, 10, 0, b"/usr/bin/ls", true), Err(Why::Miss));
    assert_eq!(c.walk(&w, 10, 0, b"/proc", true), Err(Why::Bail(BAIL_PSEUDO)));
    assert_eq!(c.walk(&w, 10, 0, b"/proc/1", true), Err(Why::Bail(BAIL_PSEUDO)));
    assert_eq!(c.walk(&w, 10, 0, b"/../usr", true), Err(Why::Bail(BAIL_DOTDOT)));
    // the pool root's `proc` too; elsewhere it is a plain name
    assert_eq!(c.walk(&w, 0, 0, b"/proc", true), Err(Why::Bail(BAIL_PSEUDO)));
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/proc", true)), 30);
    // /usr/abs -> /usr/bin/ls: inside the chroot that is /usr/usr/bin/ls (not known)
    assert_eq!(c.walk(&w, 10, 0, b"/abs", true), Err(Why::Miss));
    assert_eq!(ok_ino(c.walk(&w, 10, 0, b"/lnk/ls", true)), 12);
    // relative from a directory in it
    assert_eq!(ok_ino(c.walk(&w, 10, 11, b"ls", true)), 12);
}

#[test]
fn sized_tables() {
    let c = Cache::sized(3);
    assert_eq!(c.name_capacity(), 4 * NAME_SETS * WAYS);
    // more names than the small tables hold stay (no set overflows at a quarter load)
    let n = (NAME_SETS * WAYS) as u64;
    let mut i = 0;
    while i < n {
        let mut b = Vec::new();
        put_header(&mut b, 0, ROOT);
        for _ in 0..150 {
            if i < n {
                put_name_rec(&mut b, 7, format!("n{i}").as_bytes(), Some(100 + i));
            }
            i += 1;
        }
        let g = c.gen.load(Ordering::Acquire);
        c.fill(&b, g, 0);
    }
    let kept = (0..n).filter(|j| c.name(7, format!("n{j}").as_bytes()) == Got::Yes(Some(100 + j))).count();
    assert!(kept as u64 > n * 9 / 10, "{kept} of {n}");
}

#[test]
fn tree_sweep_fits_the_x8_tables() {
    // `/usr/share`'s shape: 5,722 directories, 71,865 entries, 3 to 8 deep. A second sweep
    // (lstat of every entry, misses filled with the whole path) must hit nearly always.
    let c = Cache::sized(8);
    F::new().attr(at(ROOT, DIR)).into(&c);
    let mut next = 1000u64;
    // directories: each with a parent and a depth; entries spread over them
    let mut dirs: Vec<(u64, u64, String)> = vec![(ROOT, 0, String::new())]; // (ino, parent, path)
    let mut x = 12345u64;
    let mut rnd = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    while dirs.len() < 5722 {
        let p = (rnd() as usize) % dirs.len();
        let (pi, _, pp) = dirs[p].clone();
        if pp.matches('/').count() >= 8 {
            continue;
        }
        let ino = next;
        next += 1;
        dirs.push((ino, pi, format!("{pp}/d{ino}")));
    }
    let mut entries: Vec<(usize, u64, String)> = Vec::new(); // (dir index, ino, name)
    for (i, _) in dirs.iter().enumerate().skip(1) {
        entries.push((i, dirs[i].0, String::new())); // the directory itself, in its parent
    }
    while entries.len() < 71_865 {
        let d = (rnd() as usize) % dirs.len();
        let ino = next;
        next += 1;
        entries.push((d, ino, format!("file_{ino}.mo")));
    }
    // a miss's fill: every step of the path with its attributes
    let fill = |c: &Cache, dirs: &Vec<(u64, u64, String)>, path: &str| {
        let mut b = Vec::new();
        put_header(&mut b, 0, ROOT);
        put_attr_rec(&mut b, &at(ROOT, DIR));
        let mut cur = ROOT;
        for comp in path.split('/').filter(|s| !s.is_empty()) {
            let child = if let Some(n) = comp.strip_prefix('d') { n.parse::<u64>().unwrap() } else { comp[5..comp.len() - 3].parse::<u64>().unwrap() };
            put_name_rec(&mut b, cur, comp.as_bytes(), Some(child));
            put_attr_rec(&mut b, &at(child, if comp.starts_with('d') { DIR } else { REG }));
            cur = child;
        }
        let _ = dirs;
        let g = c.gen.load(Ordering::Acquire);
        c.fill(&b, g, 0);
    };
    let paths: Vec<String> = entries
        .iter()
        .map(|(d, _, name)| if name.is_empty() { dirs[*d].2.clone() } else { format!("{}/{}", dirs[*d].2, name) })
        .collect();
    let _ = &entries;
    let mut misses = [0usize; 2];
    for round in 0..2 {
        for p in &paths {
            match c.walk(&root_who(), 0, 0, p.as_bytes(), false) {
                Ok(Ok(_)) => {}
                Err(Why::Miss) => {
                    misses[round] += 1;
                    fill(&c, &dirs, p);
                }
                other => panic!("{p}: {:?}", other),
            }
        }
    }
    assert!(misses[1] < paths.len() / 20, "misses {:?} of {}", misses, paths.len());
}

/// Review L2: emptying in pieces forgets everything at once (the epochs), then empties
/// every way through the piece runner; the fallible constructor gives tables.
#[test]
fn clear_in_pieces_forgets_at_once_and_empties_every_way() {
    let c = tree();
    let w = root_who();
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/bin/ls", true)), 12);
    let pieces = std::cell::Cell::new(0usize);
    let checked = std::cell::Cell::new(false);
    c.clear_in_pieces(64, &|f| {
        if !checked.get() {
            // (before the first piece runs: nothing is answered already)
            assert_eq!(c.walk(&w, 0, 0, b"/usr/bin/ls", true), Err(Why::Miss));
            checked.set(true);
        }
        pieces.set(pieces.get() + 1);
        f();
    });
    let sets = c.name_capacity() / 8;
    assert!(pieces.get() >= sets / 64, "{} pieces", pieces.get());
    assert_eq!(c.name(ROOT, b"usr"), Got::No);
    assert_eq!(c.attr(12), Got::No);
    // filled again afterwards as before
    assert_eq!(tree_into(&c), 17);
    assert_eq!(ok_ino(c.walk(&w, 0, 0, b"/usr/bin/ls", true)), 12);
    assert!(Cache::try_sized(2).is_some());
}

fn tree_into(c: &Cache) -> usize {
    F::new().attr(at(ROOT, DIR)).name(ROOT, "usr", Some(10)).attr(at(10, DIR)).name(10, "bin", Some(11)).attr(at(11, DIR)).name(11, "ls", Some(12)).attr(at(12, REG))
        .name(10, "lnk", Some(13)).attr(at(13, LNK)).link(13, "bin").name(10, "abs", Some(14)).attr(at(14, LNK)).link(14, "/usr/bin/ls")
        .name(10, "loop", Some(15)).attr(at(15, LNK)).link(15, "loop").name(10, "nope", None).into(c)
}

/// Review L5: a record naming child u64::MAX (the table's "no such name") is not kept, so
/// it can never read back as a negative entry.
#[test]
fn a_child_of_u64_max_is_not_kept() {
    let c = Cache::new();
    F::new().attr(at(ROOT, DIR)).name(ROOT, "x", Some(u64::MAX)).name(u64::MAX, "y", Some(5)).into(&c);
    assert_eq!(c.name(ROOT, b"x"), Got::No);
    assert_eq!(c.name(u64::MAX, b"y"), Got::No);
}

// wave24 24-O begin: generations (docs/path-cache-design.md 9)

/// `at` with a generation.
fn at_gen(ino: u64, mode: u32, gen: u64) -> PAttr {
    PAttr { gen, ..at(ino, mode) }
}

#[test]
fn generations_kept_with_names_and_attributes() {
    let c = Cache::new();
    let mut b = Vec::new();
    put_header(&mut b, 0, ROOT);
    put_attr_rec(&mut b, &at(ROOT, DIR));
    put_name_rec_gen(&mut b, ROOT, b"f", Some((20, 7)));
    put_attr_rec(&mut b, &at_gen(20, REG, 7));
    let g = c.gen.load(Ordering::Acquire);
    assert_eq!(c.fill(&b, g, 0), 3);
    assert_eq!(c.name_gen(ROOT, b"f"), Got::Yes(Some((20, 7))));
    assert_eq!(c.name(ROOT, b"f"), Got::Yes(Some(20)));
    match c.attr(20) {
        Got::Yes(a) => assert_eq!(a.gen, 7),
        other => panic!("{:?}", other),
    }
    // a generation past 24 bits: its low bits are kept
    let mut b = Vec::new();
    put_header(&mut b, 0, ROOT);
    put_name_rec_gen(&mut b, ROOT, b"big", Some((21, (1 << 24) + 3)));
    put_attr_rec(&mut b, &at_gen(21, REG, (1 << 24) + 3));
    assert_eq!(c.fill(&b, g, 0), 2);
    assert_eq!(c.name_gen(ROOT, b"big"), Got::Yes(Some((21, 3))));
    assert_eq!(ok_ino(c.walk(&root_who(), 0, 0, b"/big", true)), 21);
    assert_eq!(ok_ino(c.walk(&root_who(), 0, 0, b"/f", true)), 20);
}

#[test]
fn name_and_attributes_of_different_generations_miss() {
    // the name was looked up when object 20 was generation 7; the attributes kept are of the
    // newer object 20 (generation 8) that took its number: the walk must not answer
    let c = Cache::new();
    let g = c.gen.load(Ordering::Acquire);
    let mut b = Vec::new();
    put_header(&mut b, 0, ROOT);
    put_attr_rec(&mut b, &at(ROOT, DIR));
    put_name_rec_gen(&mut b, ROOT, b"old", Some((20, 7)));
    put_attr_rec(&mut b, &at_gen(20, REG, 8));
    c.fill(&b, g, 0);
    let before = c.stats.miss[5].load(Ordering::Relaxed);
    assert_eq!(c.walk(&root_who(), 0, 0, b"/old", true), Err(Why::Miss));
    assert_eq!(c.stats.miss[5].load(Ordering::Relaxed), before + 1);
    // (also as a directory on the way)
    let mut b = Vec::new();
    put_header(&mut b, 0, ROOT);
    put_name_rec_gen(&mut b, ROOT, b"d", Some((30, 2)));
    put_attr_rec(&mut b, &at_gen(30, DIR, 3));
    put_name_rec_gen(&mut b, 30, b"x", Some((31, 1)));
    put_attr_rec(&mut b, &at_gen(31, REG, 1));
    c.fill(&b, g, 0);
    assert_eq!(c.walk(&root_who(), 0, 0, b"/d/x", true), Err(Why::Miss));
    // the fill brings both again: answered
    let mut b = Vec::new();
    put_header(&mut b, 0, ROOT);
    put_name_rec_gen(&mut b, ROOT, b"old", Some((20, 8)));
    c.fill(&b, g, 0);
    assert_eq!(ok_ino(c.walk(&root_who(), 0, 0, b"/old", true)), 20);
    // a generation not known on either side (0, older services): no check
    let mut b = Vec::new();
    put_header(&mut b, 0, ROOT);
    put_name_rec(&mut b, ROOT, b"plain", Some(40));
    put_attr_rec(&mut b, &at_gen(40, REG, 9));
    put_name_rec_gen(&mut b, ROOT, b"plain2", Some((41, 9)));
    put_attr_rec(&mut b, &at(41, REG));
    c.fill(&b, g, 0);
    assert_eq!(ok_ino(c.walk(&root_who(), 0, 0, b"/plain", true)), 40);
    assert_eq!(ok_ino(c.walk(&root_who(), 0, 0, b"/plain2", true)), 41);
}

#[test]
fn children_past_the_generation_field_are_not_kept_by_name() {
    let c = Cache::new();
    F::new().attr(at(ROOT, DIR)).name(ROOT, "x", Some(CHILD_LIMIT)).name(ROOT, "y", Some(CHILD_LIMIT - 1)).into(&c);
    assert_eq!(c.name(ROOT, b"x"), Got::No);
    assert_eq!(c.name(ROOT, b"y"), Got::Yes(Some(CHILD_LIMIT - 1)));
}
// wave24 24-O end
