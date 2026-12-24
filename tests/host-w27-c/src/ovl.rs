//! The overlay file system's logic (w27-c) over a store in memory.
use crate::overlay::*;
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
struct Obj {
    attr: OAttr,
    data: Vec<u8>,
    link: Vec<u8>,
    entries: BTreeMap<Vec<u8>, u64>,
    xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
}

#[derive(Default)]
struct Mem {
    objs: BTreeMap<u64, Obj>,
    parent: BTreeMap<u64, u64>,
    next: u64,
    writes: usize,
}

impl Mem {
    fn new_obj(&mut self, mode: u32, rdev: u64) -> u64 {
        self.next += 1;
        let ino = self.next + 100;
        self.objs.insert(ino, Obj { attr: OAttr { ino, mode, nlink: 1, rdev, ..OAttr::default() }, data: vec![], link: vec![], entries: BTreeMap::new(), xattrs: BTreeMap::new() });
        ino
    }
    fn dir(&mut self) -> u64 {
        self.new_obj(S_IFDIR | 0o755, 0)
    }
    fn add(&mut self, dir: u64, name: &str, ino: u64) {
        self.objs.get_mut(&dir).unwrap().entries.insert(name.as_bytes().to_vec(), ino);
        self.parent.insert(ino, dir);
    }
    fn file(&mut self, dir: u64, name: &str, data: &str) -> u64 {
        let f = self.new_obj(S_IFREG | 0o644, 0);
        self.objs.get_mut(&f).unwrap().data = data.as_bytes().to_vec();
        self.objs.get_mut(&f).unwrap().attr.size = data.len() as u64;
        self.add(dir, name, f);
        f
    }
    fn subdir(&mut self, dir: u64, name: &str) -> u64 {
        let d = self.dir();
        self.add(dir, name, d);
        d
    }
    fn whiteout(&mut self, dir: u64, name: &str) {
        let w = self.new_obj(S_IFCHR, 0);
        self.add(dir, name, w);
    }
    fn names(&self, dir: u64) -> Vec<String> {
        self.objs[&dir].entries.keys().map(|k| String::from_utf8(k.clone()).unwrap()).collect()
    }
    fn get(&self, dir: u64, name: &str) -> Option<&Obj> {
        self.objs[&dir].entries.get(name.as_bytes()).map(|i| &self.objs[i])
    }
}

impl Store for Mem {
    fn lookup(&mut self, dir: u64, name: &[u8]) -> Result<u64, i64> {
        self.objs.get(&dir).ok_or(ENOENT)?.entries.get(name).copied().ok_or(ENOENT)
    }
    fn getattr(&mut self, ino: u64) -> Result<OAttr, i64> {
        self.objs.get(&ino).map(|o| o.attr).ok_or(ENOENT)
    }
    fn readdir(&mut self, dir: u64) -> Result<Vec<(Vec<u8>, u64, u32)>, i64> {
        let d = self.objs.get(&dir).ok_or(ENOENT)?;
        Ok(d.entries.iter().map(|(n, &i)| {
            let m = self.objs[&i].attr.mode & S_IFMT;
            (n.clone(), i, if m == S_IFDIR { DT_DIR } else if m == S_IFCHR { DT_CHR } else { 8 })
        }).collect())
    }
    fn readlink(&mut self, ino: u64) -> Result<Vec<u8>, i64> {
        Ok(self.objs[&ino].link.clone())
    }
    fn read(&mut self, ino: u64, off: u64, len: usize) -> Result<Vec<u8>, i64> {
        let d = &self.objs[&ino].data;
        let s = (off as usize).min(d.len());
        Ok(d[s..(s + len).min(d.len())].to_vec())
    }
    fn write(&mut self, ino: u64, off: u64, data: &[u8]) -> Result<usize, i64> {
        self.writes += 1;
        let o = self.objs.get_mut(&ino).unwrap();
        let end = off as usize + data.len();
        if o.data.len() < end {
            o.data.resize(end, 0);
        }
        o.data[off as usize..end].copy_from_slice(data);
        o.attr.size = o.data.len() as u64;
        Ok(data.len())
    }
    fn mknod(&mut self, dir: u64, name: &[u8], mode: u32, rdev: u64, uid: u32, gid: u32) -> Result<u64, i64> {
        if self.objs[&dir].entries.contains_key(name) {
            return Err(EEXIST);
        }
        let i = self.new_obj(mode, rdev);
        self.objs.get_mut(&i).unwrap().attr.uid = uid;
        self.objs.get_mut(&i).unwrap().attr.gid = gid;
        self.add(dir, std::str::from_utf8(name).unwrap(), i);
        Ok(i)
    }
    fn mkdir(&mut self, dir: u64, name: &[u8], mode: u32, uid: u32, gid: u32) -> Result<u64, i64> {
        self.mknod(dir, name, S_IFDIR | mode, 0, uid, gid)
    }
    fn symlink(&mut self, dir: u64, name: &[u8], target: &[u8], uid: u32, gid: u32) -> Result<u64, i64> {
        let i = self.mknod(dir, name, S_IFLNK | 0o777, 0, uid, gid)?;
        self.objs.get_mut(&i).unwrap().link = target.to_vec();
        Ok(i)
    }
    fn link(&mut self, ino: u64, dir: u64, name: &[u8]) -> Result<(), i64> {
        self.add(dir, std::str::from_utf8(name).unwrap(), ino);
        self.objs.get_mut(&ino).unwrap().attr.nlink += 1;
        Ok(())
    }
    fn unlink(&mut self, dir: u64, name: &[u8]) -> Result<(), i64> {
        let i = self.lookup(dir, name)?;
        if self.objs[&i].attr.is_dir() {
            return Err(EISDIR);
        }
        self.objs.get_mut(&dir).unwrap().entries.remove(name);
        Ok(())
    }
    fn rmdir(&mut self, dir: u64, name: &[u8]) -> Result<(), i64> {
        let i = self.lookup(dir, name)?;
        if !self.objs[&i].entries.is_empty() {
            return Err(ENOTEMPTY);
        }
        self.objs.get_mut(&dir).unwrap().entries.remove(name);
        Ok(())
    }
    fn rename(&mut self, sdir: u64, sname: &[u8], ddir: u64, dname: &[u8]) -> Result<(), i64> {
        let i = self.lookup(sdir, sname)?;
        self.objs.get_mut(&sdir).unwrap().entries.remove(sname);
        self.objs.get_mut(&ddir).unwrap().entries.insert(dname.to_vec(), i);
        self.parent.insert(i, ddir);
        Ok(())
    }
    fn setattr(&mut self, ino: u64, s: &SetA) -> Result<(), i64> {
        let o = self.objs.get_mut(&ino).unwrap();
        if let Some(m) = s.mode {
            o.attr.mode = (o.attr.mode & S_IFMT) | m;
        }
        if let Some(u) = s.uid {
            o.attr.uid = u;
        }
        if let Some(sz) = s.size {
            o.data.resize(sz as usize, 0);
            o.attr.size = sz;
        }
        if let Some(t) = s.mtime {
            o.attr.mtime = t;
        }
        Ok(())
    }
    fn getxattr(&mut self, ino: u64, name: &[u8]) -> Result<Vec<u8>, i64> {
        self.objs[&ino].xattrs.get(name).cloned().ok_or(ENODATA)
    }
    fn listxattr(&mut self, ino: u64) -> Result<Vec<Vec<u8>>, i64> {
        Ok(self.objs[&ino].xattrs.keys().cloned().collect())
    }
    fn setxattr(&mut self, ino: u64, name: &[u8], value: &[u8], _flags: u32) -> Result<(), i64> {
        self.objs.get_mut(&ino).unwrap().xattrs.insert(name.to_vec(), value.to_vec());
        Ok(())
    }
    fn removexattr(&mut self, ino: u64, name: &[u8]) -> Result<(), i64> {
        self.objs.get_mut(&ino).unwrap().xattrs.remove(name).map(|_| ()).ok_or(ENODATA)
    }
}

/// Two lower layers, an upper and a work directory:
/// lower2 (bottom): a="a2", d/x, d/y, gone="g", od/old
/// lower1 (top):    a="a1", d/z, gone: whiteout, od: opaque dir with od/new
/// upper: u="u", d/ (dir, merged)
struct Fx {
    s: Mem,
    l1: u64,
    l2: u64,
    up: u64,
    work: u64,
    o: Overlay,
}

fn fx() -> Fx {
    let mut s = Mem::default();
    let (l1, l2, up, work) = (s.dir(), s.dir(), s.dir(), s.dir());
    s.file(l2, "a", "a2");
    let d2 = s.subdir(l2, "d");
    s.file(d2, "x", "x2");
    s.file(d2, "y", "y2");
    s.file(l2, "gone", "g");
    let od2 = s.subdir(l2, "od");
    s.file(od2, "old", "o");
    s.file(l1, "a", "a1");
    let d1 = s.subdir(l1, "d");
    s.file(d1, "z", "z1");
    s.whiteout(l1, "gone");
    let od1 = s.subdir(l1, "od");
    s.objs.get_mut(&od1).unwrap().xattrs.insert(OPAQUE.to_vec(), b"y".to_vec());
    s.file(od1, "new", "n");
    s.file(up, "u", "u");
    s.subdir(up, "d");
    let o = Overlay::new(Some(up), Some(work), &[l1, l2]).unwrap();
    Fx { s, l1, l2, up, work, o }
}

fn names(f: &mut Fx, n: u64) -> Vec<String> {
    let mut v: Vec<String> = f.o.readdir(&mut f.s, n).unwrap().into_iter().map(|e| String::from_utf8(e.0).unwrap()).collect();
    v.sort();
    v
}

fn read_all(f: &mut Fx, n: u64) -> String {
    let real = f.o.open(&mut f.s, n, false, false).unwrap();
    String::from_utf8(f.s.read(real, 0, 1 << 20).unwrap()).unwrap()
}

#[test]
fn lookup_takes_the_top_layer() {
    let mut f = fx();
    let (a, _) = f.o.lookup(&mut f.s, 1, b"a").unwrap();
    assert_eq!(read_all(&mut f, a), "a1");
    let (u, _) = f.o.lookup(&mut f.s, 1, b"u").unwrap();
    assert_eq!(read_all(&mut f, u), "u");
    // a whiteout in lower1 hides lower2's file
    assert_eq!(f.o.lookup(&mut f.s, 1, b"gone").err(), Some(ENOENT));
    assert_eq!(f.o.lookup(&mut f.s, 1, b"nothing").err(), Some(ENOENT));
    // the same name: the same node
    assert_eq!(f.o.lookup(&mut f.s, 1, b"a").unwrap().0, a);
    let _ = (f.l1, f.l2);
}

#[test]
fn directories_merge_down_to_an_opaque_one() {
    let mut f = fx();
    assert_eq!(names(&mut f, 1), ["a", "d", "od", "u"]);
    let (d, attr) = f.o.lookup(&mut f.s, 1, b"d").unwrap();
    assert!(attr.is_dir());
    assert_eq!(names(&mut f, d), ["x", "y", "z"]);
    let (od, _) = f.o.lookup(&mut f.s, 1, b"od").unwrap();
    assert_eq!(names(&mut f, od), ["new"], "lower1's od is opaque: lower2's od/old is not merged");
    let (x, _) = f.o.lookup(&mut f.s, d, b"x").unwrap();
    assert_eq!(read_all(&mut f, x), "x2");
}

#[test]
fn writing_a_lower_file_copies_it_up() {
    let mut f = fx();
    let (d, _) = f.o.lookup(&mut f.s, 1, b"d").unwrap();
    let (x, _) = f.o.lookup(&mut f.s, d, b"x").unwrap();
    let l2d = f.s.lookup(f.l2, b"d").unwrap();
    let lx = f.s.lookup(l2d, b"x").unwrap();
    f.s.objs.get_mut(&lx).unwrap().xattrs.insert(b"user.k".to_vec(), b"v".to_vec());
    let real = f.o.open(&mut f.s, x, true, false).unwrap();
    f.s.write(real, 2, b"!").unwrap();
    assert_eq!(read_all(&mut f, x), "x2!");
    // the copy is in the upper layer (data, xattrs), the lower file unchanged
    let ud = f.s.lookup(f.up, b"d").unwrap();
    assert_eq!(f.s.get(ud, "x").unwrap().data, b"x2!");
    assert_eq!(f.s.get(ud, "x").unwrap().xattrs.get(&b"user.k".to_vec()).unwrap(), b"v");
    assert_eq!(f.s.get(l2d, "x").unwrap().data, b"x2");
    // nothing left in the work directory
    assert!(f.s.names(f.work).is_empty());
    // a read-only open does not copy up
    let (y, _) = f.o.lookup(&mut f.s, d, b"y").unwrap();
    f.o.open(&mut f.s, y, false, false).unwrap();
    assert!(f.s.get(ud, "y").is_none());
    // O_TRUNC: copied up and emptied
    let (z, _) = f.o.lookup(&mut f.s, d, b"z").unwrap();
    f.o.open(&mut f.s, z, true, true).unwrap();
    assert_eq!(read_all(&mut f, z), "");
    let l1d = f.s.lookup(f.l1, b"d").unwrap();
    assert_eq!(f.s.get(l1d, "z").unwrap().data, b"z1");
}

#[test]
fn copy_up_makes_the_parents() {
    let mut f = fx();
    let (od, _) = f.o.lookup(&mut f.s, 1, b"od").unwrap();
    let (n, _) = f.o.lookup(&mut f.s, od, b"new").unwrap();
    f.o.setattr(&mut f.s, n, &SetA { mode: Some(0o600), ..SetA::default() }).unwrap();
    let uod = f.s.lookup(f.up, b"od").unwrap();
    assert_eq!(f.s.get(uod, "new").unwrap().attr.mode, S_IFREG | 0o600);
    assert_eq!(f.o.getattr(&mut f.s, n).unwrap().mode, S_IFREG | 0o600);
    // the copied-up parent keeps the opaque mark it had? (no: it merges like any upper dir,
    // and lower1's od stays opaque below it)
    assert_eq!(names(&mut f, od), ["new"]);
}

#[test]
fn removing_a_lower_name_leaves_a_whiteout() {
    let mut f = fx();
    f.o.unlink(&mut f.s, 1, b"a").unwrap();
    assert_eq!(f.o.lookup(&mut f.s, 1, b"a").err(), Some(ENOENT));
    assert!(f.s.get(f.up, "a").unwrap().attr.is_whiteout());
    assert_eq!(names(&mut f, 1), ["d", "od", "u"]);
    // an upper-only file goes without a whiteout
    f.o.unlink(&mut f.s, 1, b"u").unwrap();
    assert!(f.s.get(f.up, "u").is_none());
    // a new file where a whiteout was: the whiteout goes
    let (a, _) = f.o.make(&mut f.s, 1, b"a", false, &mut |s, pu| s.mknod(pu, b"a", S_IFREG | 0o644, 0, 0, 0)).unwrap();
    assert_eq!(read_all(&mut f, a), "");
    assert!(!f.s.get(f.up, "a").unwrap().attr.is_whiteout());
    assert_eq!(f.o.make(&mut f.s, 1, b"a", false, &mut |s, pu| s.mknod(pu, b"a", S_IFREG, 0, 0, 0)).err(), Some(EEXIST));
}

#[test]
fn a_directory_made_over_a_whiteout_is_opaque() {
    let mut f = fx();
    let (d, _) = f.o.lookup(&mut f.s, 1, b"d").unwrap();
    for n in ["x", "y", "z"] {
        f.o.unlink(&mut f.s, d, n.as_bytes()).unwrap();
    }
    assert!(names(&mut f, d).is_empty());
    f.o.rmdir(&mut f.s, 1, b"d").unwrap();
    assert!(f.s.get(f.up, "d").unwrap().attr.is_whiteout());
    assert_eq!(f.o.lookup(&mut f.s, 1, b"d").err(), Some(ENOENT));
    let (d2, _) = f.o.make(&mut f.s, 1, b"d", true, &mut |s, pu| s.mkdir(pu, b"d", 0o755, 0, 0)).unwrap();
    assert!(names(&mut f, d2).is_empty(), "the lower d's names stay hidden");
    let ud = f.s.lookup(f.up, b"d").unwrap();
    assert_eq!(f.s.objs[&ud].xattrs.get(OPAQUE).map(|v| v.as_slice()), Some(&b"y"[..]));
    // ... and the opaque mark is not shown through the overlay
    assert_eq!(f.o.getxattr(&mut f.s, d2, OPAQUE).err(), Some(ENODATA));
    assert!(f.o.listxattr(&mut f.s, d2).unwrap().is_empty());
    assert_eq!(f.o.set_xattr(&mut f.s, d2, OPAQUE, Some((b"y", 0))).err(), Some(EPERM));
}

#[test]
fn rmdir_needs_an_empty_merged_directory() {
    let mut f = fx();
    assert_eq!(f.o.rmdir(&mut f.s, 1, b"d").err(), Some(ENOTEMPTY));
    assert_eq!(f.o.rmdir(&mut f.s, 1, b"a").err(), Some(ENOTDIR));
    assert_eq!(f.o.unlink(&mut f.s, 1, b"d").err(), Some(EISDIR));
}

#[test]
fn rename_rules() {
    let mut f = fx();
    // a lower file: copied up, renamed, a whiteout where it was
    f.o.rename(&mut f.s, 1, b"a", 1, b"b").unwrap();
    let (b, _) = f.o.lookup(&mut f.s, 1, b"b").unwrap();
    assert_eq!(read_all(&mut f, b), "a1");
    assert_eq!(f.o.lookup(&mut f.s, 1, b"a").err(), Some(ENOENT));
    assert!(f.s.get(f.up, "a").unwrap().attr.is_whiteout());
    // a merged directory: EXDEV (mv copies)
    assert_eq!(f.o.rename(&mut f.s, 1, b"d", 1, b"e").err(), Some(EXDEV));
    // an upper-only directory moves
    f.o.make(&mut f.s, 1, b"new", true, &mut |s, pu| s.mkdir(pu, b"new", 0o755, 0, 0)).unwrap();
    f.o.rename(&mut f.s, 1, b"new", 1, b"newer").unwrap();
    assert!(f.o.lookup(&mut f.s, 1, b"newer").unwrap().1.is_dir());
    // a file over a lower file
    f.o.rename(&mut f.s, 1, b"b", 1, b"u").unwrap();
    let (u, _) = f.o.lookup(&mut f.s, 1, b"u").unwrap();
    assert_eq!(read_all(&mut f, u), "a1");
    // into a merged directory, over a lower file there
    let (d, _) = f.o.lookup(&mut f.s, 1, b"d").unwrap();
    f.o.rename(&mut f.s, 1, b"u", d, b"x").unwrap();
    let (x, _) = f.o.lookup(&mut f.s, d, b"x").unwrap();
    assert_eq!(read_all(&mut f, x), "a1");
    assert_eq!(names(&mut f, d), ["x", "y", "z"]);
}

#[test]
fn links_symlinks_and_read_only() {
    let mut f = fx();
    let (a, _) = f.o.lookup(&mut f.s, 1, b"a").unwrap();
    let (l, _) = f.o.link(&mut f.s, a, 1, b"a-link").unwrap();
    assert_eq!(read_all(&mut f, l), "a1");
    let (sl, attr) = f.o.make(&mut f.s, 1, b"sl", false, &mut |s, pu| s.symlink(pu, b"sl", b"a", 0, 0)).unwrap();
    assert_eq!(attr.mode & S_IFMT, S_IFLNK);
    assert_eq!(f.o.readlink(&mut f.s, sl).unwrap(), b"a");
    // no upper layer: reads work, changes are EROFS
    let mut ro = Overlay::new(None, None, &[f.l1, f.l2]).unwrap();
    let (a2, _) = ro.lookup(&mut f.s, 1, b"a").unwrap();
    assert_eq!(ro.open(&mut f.s, a2, true, false).err(), Some(EROFS));
    assert_eq!(ro.unlink(&mut f.s, 1, b"a").err(), Some(EROFS));
    assert_eq!(ro.make(&mut f.s, 1, b"q", false, &mut |s, pu| s.mknod(pu, b"q", S_IFREG, 0, 0, 0)).err(), Some(EROFS));
    assert!(Overlay::new(None, None, &[]).is_err());
    assert!(Overlay::new(Some(f.up), None, &[f.l1]).is_err());
}

#[test]
fn options() {
    let (l, u, w) = parse_options("lowerdir=/l1:/l2,upperdir=/u,workdir=/w,index=off").unwrap();
    assert_eq!(l, vec![b"/l1".to_vec(), b"/l2".to_vec()]);
    assert_eq!(u.as_deref(), Some(&b"/u"[..]));
    assert_eq!(w.as_deref(), Some(&b"/w"[..]));
    let (l, u, _) = parse_options("lowerdir=/a\\:b:/c").unwrap();
    assert_eq!(l, vec![b"/a:b".to_vec(), b"/c".to_vec()]);
    assert!(u.is_none());
    let (l, _, _) = parse_options("lowerdir+=/x,lowerdir+=/y").unwrap();
    assert_eq!(l, vec![b"/x".to_vec(), b"/y".to_vec()]);
    assert_eq!(parse_options("upperdir=/u,workdir=/w").err(), Some(EINVAL));
    assert_eq!(parse_options("lowerdir=/l,upperdir=/u").err(), Some(EINVAL));
}

#[test]
fn big_files_copy_in_pieces() {
    let mut f = fx();
    let big: String = "z".repeat(300 * 1024);
    f.s.file(f.l2, "big", &big);
    let (b, _) = f.o.lookup(&mut f.s, 1, b"big").unwrap();
    let w0 = f.s.writes;
    f.o.open(&mut f.s, b, true, false).unwrap();
    assert_eq!(f.s.writes - w0, 5);
    assert_eq!(read_all(&mut f, b).len(), 300 * 1024);
}

#[test]
fn the_work_dir_holds_a_work_directory() {
    let mut f = fx();
    let w = work_dir(&mut f.s, f.work).unwrap();
    let a = f.s.getattr(w).unwrap();
    assert!(a.is_dir());
    assert_eq!(a.mode & 0o7777, 0);
    // (made once: a second mount on the same workdir reuses it)
    assert_eq!(work_dir(&mut f.s, f.work).unwrap(), w);
    // (a file of that name is replaced by the directory)
    let mut g = fx();
    g.s.file(g.work, "work", "junk");
    let w2 = work_dir(&mut g.s, g.work).unwrap();
    assert!(g.s.getattr(w2).unwrap().is_dir());
}

// w27-c review 1 begin
#[test]
fn an_open_file_lives_on_after_unlink() {
    let mut f = fx();
    // (an upper file, open, removed: its node and object stay, linked in the work dir)
    let (u, _) = f.o.lookup(&mut f.s, 1, b"u").unwrap();
    f.o.opened(u);
    f.o.unlink(&mut f.s, 1, b"u").unwrap();
    assert!(f.s.get(f.up, "u").is_none());
    assert_eq!(read_all(&mut f, u), "u");
    assert!(f.o.getattr(&mut f.s, u).is_ok());
    assert_eq!(f.s.names(f.work).len(), 1, "the object's keeping link");
    f.o.closed(&mut f.s, u);
    assert_eq!(f.o.getattr(&mut f.s, u).err(), Some(ESTALE));
    assert!(f.s.names(f.work).is_empty());
    // (a lower file, open, removed: a whiteout, the node still reads the lower data)
    let (a, _) = f.o.lookup(&mut f.s, 1, b"a").unwrap();
    f.o.opened(a);
    f.o.unlink(&mut f.s, 1, b"a").unwrap();
    assert_eq!(read_all(&mut f, a), "a1");
    // a write through the open node copies it up into the work dir, not back to its name
    f.o.open(&mut f.s, a, true, false).unwrap();
    assert!(f.s.get(f.up, "a").unwrap().attr.is_whiteout());
    assert_eq!(f.s.names(f.work).len(), 1);
    f.o.closed(&mut f.s, a);
    assert!(f.s.names(f.work).is_empty());
    // (not open: the node goes at once)
    let (d, _) = f.o.lookup(&mut f.s, 1, b"d").unwrap();
    let (x, _) = f.o.lookup(&mut f.s, d, b"x").unwrap();
    f.o.unlink(&mut f.s, d, b"x").unwrap();
    assert_eq!(f.o.getattr(&mut f.s, x).err(), Some(ESTALE));
}

#[test]
fn a_renamed_node_keeps_its_number() {
    let mut f = fx();
    let (u, _) = f.o.lookup(&mut f.s, 1, b"u").unwrap();
    f.o.rename(&mut f.s, 1, b"u", 1, b"v").unwrap();
    assert_eq!(read_all(&mut f, u), "u");
    assert_eq!(f.o.lookup(&mut f.s, 1, b"v").unwrap().0, u);
    assert_eq!(f.o.node(u).unwrap().name, b"v");
    // renamed over while open: the victim lives on
    let (a, _) = f.o.lookup(&mut f.s, 1, b"a").unwrap();
    f.o.open(&mut f.s, a, true, false).unwrap();
    f.o.opened(a);
    f.o.rename(&mut f.s, 1, b"v", 1, b"a").unwrap();
    assert_eq!(read_all(&mut f, a), "a1");
    assert_eq!(f.o.lookup(&mut f.s, 1, b"a").unwrap().0, u);
    f.o.closed(&mut f.s, a);
    assert_eq!(f.o.getattr(&mut f.s, a).err(), Some(ESTALE));
}

#[test]
fn whiteouts_come_in_one_step() {
    let mut f = fx();
    // (an upper file over a lower one: the whiteout replaces it, nothing left in work)
    f.o.rename(&mut f.s, 1, b"u", 1, b"a").unwrap();
    f.o.unlink(&mut f.s, 1, b"a").unwrap();
    assert!(f.s.get(f.up, "a").unwrap().attr.is_whiteout());
    assert!(f.s.names(f.work).is_empty());
    // (a merged directory with an upper part: moved away, whiteout in its place, cleaned)
    let (d, _) = f.o.lookup(&mut f.s, 1, b"d").unwrap();
    for n in ["x", "y", "z"] {
        f.o.unlink(&mut f.s, d, n.as_bytes()).unwrap();
    }
    f.o.rmdir(&mut f.s, 1, b"d").unwrap();
    assert!(f.s.get(f.up, "d").unwrap().attr.is_whiteout());
    assert!(f.s.names(f.work).is_empty());
    // (rename of a lower file: a whiteout at the old name)
    f.o.rename(&mut f.s, 1, b"od", 1, b"od2").err();
    let (od, _) = f.o.lookup(&mut f.s, 1, b"od").unwrap();
    f.o.rename(&mut f.s, od, b"new", 1, b"new2").unwrap();
    assert!(f.s.objs[&f.o.node(od).unwrap().upper.unwrap()].entries.get(&b"new"[..]).map(|i| f.s.objs[i].attr.is_whiteout()) == Some(true));
    assert!(f.s.names(f.work).is_empty());
}

#[test]
fn the_work_dir_is_emptied_at_mount() {
    let mut f = fx();
    let w = work_dir(&mut f.s, f.work).unwrap();
    f.s.file(w, "#ovl1", "left");
    let sub = f.s.subdir(w, "#ovl2");
    let deep = f.s.subdir(sub, "deep");
    f.s.whiteout(deep, "wh");
    assert_eq!(work_dir(&mut f.s, f.work).unwrap(), w);
    assert!(f.s.names(w).is_empty());
}

#[test]
fn a_failed_copy_up_leaves_nothing() {
    let mut f = fx();
    // (a lower file shorter than its size says: EIO, not a truncated copy)
    let bad = f.s.file(f.l2, "short", "abc");
    f.s.objs.get_mut(&bad).unwrap().attr.size = 100;
    let (n, _) = f.o.lookup(&mut f.s, 1, b"short").unwrap();
    assert_eq!(f.o.open(&mut f.s, n, true, false).err(), Some(EIO));
    assert!(f.s.names(f.work).is_empty());
    assert!(f.s.get(f.up, "short").is_none());
}

#[test]
fn rename_into_itself_and_noreplace() {
    let mut f = fx();
    let (nd, _) = f.o.make(&mut f.s, 1, b"nd", true, &mut |s, pu| s.mkdir(pu, b"nd", 0o755, 0, 0)).unwrap();
    let (sub, _) = f.o.make(&mut f.s, nd, b"sub", true, &mut |s, pu| s.mkdir(pu, b"sub", 0o755, 0, 0)).unwrap();
    assert_eq!(f.o.rename(&mut f.s, 1, b"nd", sub, b"x").err(), Some(EINVAL));
    assert_eq!(f.o.rename2(&mut f.s, 1, b"u", 1, b"a", 1).err(), Some(EEXIST));
    assert_eq!(f.o.rename2(&mut f.s, 1, b"u", 1, b"a", 2).err(), Some(EINVAL));
    f.o.rename2(&mut f.s, 1, b"u", 1, b"fresh", 1).unwrap();
    assert!(f.o.lookup(&mut f.s, 1, b"fresh").is_ok());
}
// w27-c review 1 end
