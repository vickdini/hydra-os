//! Group KW's tests: magic links followed by lx-proc, the /proc names lx-proc serves since
//! the kernel walk went, and vfs-server's mounts on a named mount's root.

use crate::lx::magic_rules::*;
use crate::proto::LX_VFS_PSEUDO_PROC;
use crate::pseudo::path::{classify, components, ident, of_ident, open_flags, static_dirs, through, Dir, File, Link, Target, Who, ASOUND, NAMED_DIRS};

// ----------------------------------------------------------------------
// magic_rules
// ----------------------------------------------------------------------

#[test]
fn path_arg_of_the_path_calls() {
    // open, stat, access, readlink, statfs, chdir, the xattrs by path: the first argument
    for nr in [2u64, 4, 6, 21, 89, 137, 80, 191, 192, 194, 195, 90, 92, 94, 76, 83, 84, 87, 133] {
        assert_eq!(path_arg(nr), Some(0), "nr {}", nr);
    }
    // the *at forms: the second
    for nr in [257u64, 262, 332, 269, 439, 267, 268, 452, 260, 261, 280, 258, 263, 259] {
        assert_eq!(path_arg(nr), Some(1), "nr {}", nr);
    }
    // two paths, no path, or openat2 (its `how` is not carried): never followed this way
    for nr in [82u64, 264, 316, 86, 265, 88, 266, 437, 0, 1, 3] {
        assert_eq!(path_arg(nr), None, "nr {}", nr);
    }
}

#[test]
fn below_strips_the_slashes_after_the_link() {
    let p = b"/proc/self/fd/3";
    assert_eq!(below(p, p.len()), Some(&b""[..]));
    let p = b"/proc/42/root//etc/hostname";
    assert_eq!(below(p, 13), Some(&b"etc/hostname"[..]));
    // a trailing slash only: the object itself
    let p = b"/proc/42/cwd/";
    assert_eq!(below(p, 12), Some(&b""[..]));
    // past the end: not this path
    assert_eq!(below(b"/proc", 9), None);
}

#[test]
fn magic_text_from_a_node_or_a_name() {
    // a directory itself: ".", below it: the rest
    assert_eq!(magic_text(None, true, b""), b".".to_vec());
    assert_eq!(magic_text(None, true, b"etc/x"), b"etc/x".to_vec());
    // a file itself: the empty path (vfs-server's magic start), below it: the rest (ENOTDIR)
    assert_eq!(magic_text(None, false, b""), Vec::<u8>::new());
    assert_eq!(magic_text(None, false, b"x"), b"x".to_vec());
    // an object known by name: its name, and the rest below it
    assert_eq!(magic_text(Some("/dev/pts/3"), false, b""), b"/dev/pts/3".to_vec());
    assert_eq!(magic_text(Some("/usr/bin"), false, b"ls"), b"/usr/bin/ls".to_vec());
    assert_eq!(magic_text(Some("/"), false, b"etc"), b"/etc".to_vec());
}

#[test]
fn anon_objects_answer_as_linux() {
    // a socket is not opened through its link
    assert_eq!(anon_rule(2, true), Some(-6));
    assert_eq!(anon_rule(257, true), Some(-6));
    // a pipe or memfd: re-opened, stat'ed, accessed, statfs'ed by the object
    for nr in [2u64, 257, 4, 262, 332, 21, 269, 439, 137] {
        assert_eq!(anon_rule(nr, false), None, "nr {}", nr);
    }
    // no extended attributes, no directory to enter
    assert_eq!(anon_rule(191, false), Some(-61));
    assert_eq!(anon_rule(194, false), Some(0));
    assert_eq!(anon_rule(188, false), Some(-95));
    assert_eq!(anon_rule(80, false), Some(-20));
    assert_eq!(anon_rule(90, false), Some(-22));
}

// ----------------------------------------------------------------------
// lx-proc's names
// ----------------------------------------------------------------------

fn c(tail: &str) -> Target {
    classify(LX_VFS_PSEUDO_PROC, tail.as_bytes())
}

#[test]
fn walks_through_magic_links() {
    assert_eq!(through(b"self/fd/3/x"), Some((Who::Caller, Link::Fd(3), 9)));
    assert_eq!(through(b"42/root/etc/hostname"), Some((Who::Pid(42), Link::Root, 7)));
    assert_eq!(through(b"thread-self/cwd/a"), Some((Who::Caller, Link::Cwd, 15)));
    assert_eq!(through(b"7/exe/"), Some((Who::Pid(7), Link::Exe, 5)));
    // the link itself is classify's
    assert_eq!(through(b"self/fd/3"), None);
    assert_eq!(through(b"42/root"), None);
    // `..` before the link is lexical
    assert_eq!(through(b"self/fd/../root/x"), Some((Who::Caller, Link::Root, 15)));
    // no such descriptor name, no process 0
    assert_eq!(through(b"self/fd/x/y"), None);
    assert_eq!(through(b"0/root/x"), None);
    // a `..` after the link is the walk's (below the object)
    assert_eq!(c("42/root/../x"), Target::Through(Who::Pid(42), Link::Root, 7));
    assert_eq!(c("self/fd/3/x"), Target::Through(Who::Caller, Link::Fd(3), 9));
}

#[test]
fn lexical_dotdot_inside_proc() {
    assert_eq!(components(b"self/fd/.."), Some(alloc::vec!["self"]));
    assert_eq!(components(b"thread-self/.."), Some(alloc::vec!["self", "task"]));
    // above /proc: not lx-proc's
    assert_eq!(components(b".."), None);
    assert_eq!(c("self/fd/.."), Target::Dir(Dir::Pid(Who::Caller)));
    assert_eq!(c(".."), Target::Kernel);
}

#[test]
fn the_names_the_kernel_served_before() {
    // the network tables, /proc/keys, max_user_namespaces
    assert_eq!(c("net"), Target::Dir(Dir::Named(0)));
    assert_eq!(c("net/dev"), Target::File(File::Net(4)));
    assert_eq!(c("net/unix"), Target::File(File::Net(5)));
    assert_eq!(c("self/net"), Target::Dir(Dir::Named(0)));
    assert_eq!(c("self/net/tcp"), Target::File(File::Net(0)));
    assert_eq!(c("net/nope"), Target::Missing);
    assert_eq!(c("keys"), Target::File(File::Keys));
    assert_eq!(c("sys/user/max_user_namespaces"), Target::File(File::MaxUserNs));
    // a process's memory
    assert_eq!(c("42/mem"), Target::Mem(Who::Pid(42)));
    assert_eq!(c("self/task/43/mem"), Target::Mem(Who::Caller));
    // thread-self/ as a directory
    assert_eq!(c("thread-self/"), Target::Dir(Dir::Pid(Who::Caller)));
    // a file named as a directory: ENOTDIR (was the kernel's)
    assert_eq!(c("stat/"), Target::NotDir);
    assert_eq!(c("self/status/"), Target::NotDir);
    // below a process, nothing else is there
    assert_eq!(c("self/nope/"), Target::Missing);
    assert_eq!(c("self/fd/x"), Target::Missing);
}

#[test]
fn the_sound_cards_files_and_directories() {
    let i = ASOUND.iter().position(|n| *n == "card0/pcm0p/sub0/status").unwrap();
    assert_eq!(c("asound/card0/pcm0p/sub0/status"), Target::File(File::Asound(i as u8)));
    let d = NAMED_DIRS.iter().position(|n| *n == "asound/card0/pcm0c").unwrap();
    assert_eq!(c("asound/card0/pcm0c"), Target::Dir(Dir::Named(d as u8)));
    assert_eq!(c("asound/card0/pcm9p"), Target::Missing);
}

#[test]
fn identities_round_trip_for_the_new_files() {
    use crate::pseudo::path::{dir_ident, dir_of_ident, ident, of_ident};
    for f in [File::Keys, File::MaxUserNs, File::Net(0), File::Net(11)] {
        assert_eq!(of_ident(ident(f, 0)), Some((f, 0)), "{:?}", f);
    }
    for i in 0..NAMED_DIRS.len() as u8 {
        assert_eq!(dir_of_ident(dir_ident(Dir::Named(i), 0)), Some((Dir::Named(i), 0)));
    }
}

// ----------------------------------------------------------------------
// vfs-server's mounts on a named mount's root (bubblewrap's --proc)
// ----------------------------------------------------------------------

mod mounts {
    use crate::ktab::*;
    use crate::mntrec::{MntRec, MntTable, MK_NAMED, MK_TREE};
    use alloc::string::String;
    use alloc::vec::Vec;

    struct NoEnv;
    impl Env for NoEnv {
        fn make_tmpfs(&mut self, _mode: u32, _uid: u32, _gid: u32) -> Result<(u32, u64), i64> {
            Err(-28)
        }
    }

    fn table() -> MntTable {
        let mut t = MntTable { gen: 1, hash: 0, root: 1, system_root: 10, slots: Vec::new() };
        let m = |parent: u32, kind: u32, root: u64, mp: u64, fs: &str, path: &str, serves: Option<&str>| MntRec {
            id: 0,
            parent,
            kind,
            tmpfs: 0,
            mountpoint: mp,
            root,
            flags: 0,
            propagation: 0,
            fstype: String::from(fs),
            source: String::from(fs),
            path: String::from(path),
            serves: serves.map(String::from),
        };
        t.push(m(0, MK_TREE, 10, 0, "zfs", "/", None));
        t.push(m(1, MK_NAMED, 0, 11, "proc", "/proc", Some("/proc")));
        // bubblewrap's rbind of / at /newroot, with the proc mount under it
        t.push(m(1, MK_TREE, 10, 20, "zfs", "/newroot", None));
        t.push(m(3, MK_NAMED, 0, 11, "proc", "/newroot/proc", Some("/proc")));
        t
    }

    /// The root of a named mount as vfs-server locates it (wave13 GKW: the place the topmost
    /// named mount at that path is mounted on).
    fn named_root(t: &MntTable, path: &str) -> Loc {
        let top = t.slots.iter().rev().flatten().find(|m| m.kind == MK_NAMED && m.path == path);
        let (ino, mnt) = top.map_or((0, 0), |m| (m.mountpoint, m.parent));
        Loc { path: String::from(path), ino, mnt, is_dir: true }
    }

    #[test]
    fn proc_mounted_over_the_rbinds_proc() {
        let mut t = table();
        let target = named_root(&t, "/newroot/proc");
        assert_eq!((target.mnt, target.ino), (3, 11));
        mount(&mut t, Err(EFAULT), &target, Some("proc"), Some("proc"), MS_NOSUID | MS_NODEV | MS_NOEXEC, None, (0, 0), &mut NoEnv).unwrap();
        let m = t.get(5).unwrap();
        // (stacked on the same mount point: located, so the kernel's view of the table stays
        // one the file service walks)
        assert_eq!((m.kind, m.parent, m.mountpoint, m.path.as_str(), m.serves.as_deref()), (MK_NAMED, 3, 11, "/newroot/proc", Some("/proc")));
        // a remount of it names the newest mount there
        assert_eq!(mount_at(&t, &named_root(&t, "/newroot/proc")), Some(5));
    }

    #[test]
    fn a_bind_of_a_named_root_is_that_file_system_again() {
        let mut t = table();
        let src = named_root(&t, "/proc");
        let target = named_root(&t, "/newroot/proc");
        mount(&mut t, Ok(&src), &target, None, Some("/proc"), MS_BIND | MS_REC, None, (0, 0), &mut NoEnv).unwrap();
        let m = t.get(5).unwrap();
        assert_eq!((m.kind, m.root, m.mountpoint, m.fstype.as_str(), m.serves.as_deref()), (MK_NAMED, 0, 11, "proc", Some("/proc")));
        // and it goes again with umount2
        let at = named_root(&t, "/newroot/proc");
        umount(&mut t, &at, 0).unwrap();
        assert!(t.get(5).is_none());
    }

    // w26-k: runc's masked paths below a proc mount (located by path only: ino 0)
    fn below(path: &str) -> Loc {
        Loc { path: String::from(path), ino: 0, mnt: 2, is_dir: true }
    }

    #[test]
    fn a_tmpfs_below_proc_is_the_empty_directory_by_name() {
        let mut t = table();
        // (no tmpfs is made: NoEnv refuses one)
        mount(&mut t, Err(EFAULT), &below("/proc/asound"), Some("tmpfs"), Some("tmpfs"), MS_RDONLY, None, (0, 0), &mut NoEnv).unwrap();
        let m = t.get(5).unwrap();
        assert_eq!((m.kind, m.parent, m.mountpoint, m.path.as_str(), m.serves.as_deref(), m.fstype.as_str()), (MK_NAMED, 2, 0, "/proc/asound", Some(PROC_EMPTY), "tmpfs"));
        // elsewhere a tmpfs is a tree of its own (NoEnv: none can be made)
        let pool = Loc { path: String::from("/tmp"), ino: 30, mnt: 1, is_dir: true };
        assert_eq!(mount(&mut t, Err(EFAULT), &pool, Some("tmpfs"), Some("tmpfs"), 0, None, (0, 0), &mut NoEnv).err(), Some(-28));
    }

    #[test]
    fn dev_null_bound_below_proc_is_the_empty_file_by_name() {
        let mut t = table();
        let null = Loc { path: String::from("/dev/null"), ino: 40, mnt: 1, is_dir: false };
        mount(&mut t, Ok(&null), &below("/proc/kcore"), None, Some("/dev/null"), MS_BIND, None, (0, 0), &mut NoEnv).unwrap();
        let m = t.get(5).unwrap();
        assert_eq!((m.kind, m.path.as_str(), m.serves.as_deref()), (MK_NAMED, "/proc/kcore", Some(PROC_NULL)));
        // another file bound on a /proc file: still refused (located as a directory)
        let other = Loc { path: String::from("/etc/hostname"), ino: 41, mnt: 1, is_dir: false };
        assert_eq!(mount(&mut t, Ok(&other), &below("/proc/keys"), None, Some("/etc/hostname"), MS_BIND, None, (0, 0), &mut NoEnv).err(), Some(ENOTDIR));
    }
}

// wave16 GS begin: a kept /proc path walked by the caller's PID view
#[test]
fn proc_pid_in_finds_the_process_number() {
    assert_eq!(proc_pid_in("/proc/58/fd"), Some((58, 6..8)));
    assert_eq!(proc_pid_in("/proc/58"), Some((58, 6..8)));
    assert_eq!(proc_pid_in("/proc/7/task/9/fd"), Some((7, 6..7)));
    assert_eq!(proc_pid_in("/proc/self/fd"), None);
    assert_eq!(proc_pid_in("/proc/058/fd"), None);
    assert_eq!(proc_pid_in("/proc/58x/fd"), None);
    assert_eq!(proc_pid_in("/proc/"), None);
    assert_eq!(proc_pid_in("/tmp/58"), None);
    assert_eq!(proc_pid_in("/proc/99999999999/fd"), None);
}

#[test]
fn proc_path_in_view_renumbers_or_keeps() {
    assert_eq!(proc_path_in_view("/proc/58/fd", |p| if p == 58 { 1 } else { 0 }).as_deref(), Some("/proc/1/fd"));
    assert_eq!(proc_path_in_view("/proc/58", |_| 1234).as_deref(), Some("/proc/1234"));
    // not visible: none (review: a process outside the view is never named by its system-wide number)
    assert_eq!(proc_path_in_view("/proc/58/fd", |_| 0), None);
    assert_eq!(proc_path_in_view("/proc/self/fd", |_| 1).as_deref(), Some("/proc/self/fd"));
    assert_eq!(proc_path_in_view("/dev/tty1", |_| 1).as_deref(), Some("/dev/tty1"));
}
// wave16 GS end

// w19-b: a /sys `uevent` file opened write-only again through /proc/self/fd
const EV: &str = "/sys/devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block/sda/uevent";

fn ev_args(nr: u64, flags: u64) -> [u64; 6] {
    let mut a = [0u64; 6];
    a[if nr == 2 { 1 } else { 2 }] = flags;
    a
}

#[test]
fn a_write_only_reopen_of_a_uevent_file_is_the_event_request() {
    assert_eq!(uevent_reopen_flags(257, &ev_args(257, 0o1 | 0o2000000), 0, b"", EV), Some(0o1 | 0o2000000));
    assert_eq!(uevent_reopen_flags(2, &ev_args(2, 0o1), 0, b"", EV), Some(0o1));
}

#[test]
fn other_uevent_reopens_are_not() {
    // reading, read-write, O_PATH, O_CREAT, O_EXCL
    for f in [0u64, 0o2, 0o10000001, 0o101, 0o201] {
        assert_eq!(uevent_reopen_flags(257, &ev_args(257, f), 0, b"", EV), None, "flags {:o}", f);
    }
    // a path below the link, another file, a file outside /sys/devices, another call
    assert_eq!(uevent_reopen_flags(257, &ev_args(257, 1), 0, b"x", EV), None);
    assert_eq!(uevent_reopen_flags(257, &ev_args(257, 1), 0, b"", "/sys/devices/x/size"), None);
    assert_eq!(uevent_reopen_flags(257, &ev_args(257, 1), 0, b"", "/tmp/uevent"), None);
    assert_eq!(uevent_reopen_flags(4, &ev_args(257, 1), 0, b"", EV), None);
}

#[test]
fn a_landlocked_uevent_reopen_is_walked_by_the_path() {
    assert_eq!(uevent_reopen_flags(257, &ev_args(257, 1), 3, b"", EV), None);
}

// w22-s: /proc/bus/input/devices and its directories
#[test]
fn proc_bus_input_devices() {
    assert_eq!(c("bus/input/devices"), Target::File(File::InputDevices));
    assert_eq!(c("bus/input/devices/"), Target::NotDir);
    let dirs = static_dirs();
    let bus = dirs.iter().position(|d| *d == "bus").expect("bus") as u16;
    let input = dirs.iter().position(|d| *d == "bus/input").expect("bus/input") as u16;
    assert_eq!(c("bus"), Target::Dir(Dir::Static(bus)));
    assert_eq!(c("bus/input"), Target::Dir(Dir::Static(input)));
    assert_eq!(c("bus/pci"), Target::Missing);
    let id = ident(File::InputDevices, 5);
    assert_eq!(of_ident(id), Some((File::InputDevices, 0)));
}

// w22-s: creat is an open (Chromium writes oom_score_adj with it)
#[test]
fn creat_is_an_open() {
    let a = [0x1000u64, 0o1101, 0o644, 0, 0, 0];
    assert_eq!(open_flags(2, &a), Some(0o1101));
    assert_eq!(open_flags(257, &[0, 0x1000, 0o2, 0, 0, 0]), Some(0o2));
    assert_eq!(open_flags(85, &[0x1000, 0o666, 0, 0, 0, 0]), Some(0o100 | 0o1 | 0o1000));
    assert_eq!(open_flags(83, &a), None);
}
