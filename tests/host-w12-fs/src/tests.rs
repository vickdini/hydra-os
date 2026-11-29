//! Group FS's host tests (wave 12 stage 2).

use crate::fbsd;
use crate::fbsd_tree as t;
use crate::fbsd_tty as tty;
use crate::personality::fbsd_svc_xlat as x;

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

// --- struct stat (vfs-server's fstat/fstatat answer) -----------------------------------

fn linux_stat() -> [u8; 144] {
    let mut l = [0u8; 144];
    let put = |l: &mut [u8; 144], o: usize, v: &[u8]| l[o..o + v.len()].copy_from_slice(v);
    put(&mut l, 0, &((8u64 << 8) | 1).to_le_bytes()); // st_dev 8:1
    put(&mut l, 8, &4242u64.to_le_bytes());
    put(&mut l, 16, &3u64.to_le_bytes());
    put(&mut l, 24, &0o100755u32.to_le_bytes());
    put(&mut l, 28, &1000u32.to_le_bytes());
    put(&mut l, 32, &100u32.to_le_bytes());
    put(&mut l, 40, &((136u64 << 8) | 3).to_le_bytes()); // st_rdev pts/3
    put(&mut l, 48, &12345u64.to_le_bytes()); // size
    put(&mut l, 56, &4096u64.to_le_bytes()); // blksize
    put(&mut l, 64, &24u64.to_le_bytes()); // blocks
    put(&mut l, 72, &1_700_000_001u64.to_le_bytes()); // atime
    put(&mut l, 80, &11u64.to_le_bytes());
    put(&mut l, 88, &1_700_000_002u64.to_le_bytes()); // mtime
    put(&mut l, 96, &22u64.to_le_bytes());
    put(&mut l, 104, &1_700_000_003u64.to_le_bytes()); // ctime
    put(&mut l, 112, &33u64.to_le_bytes());
    l
}

#[test]
fn stat_layout_matches_freebsd() {
    let b = fbsd::stat_from_linux(&linux_stat());
    assert_eq!(b.len(), 224, "sizeof(struct stat) on FreeBSD/amd64");
    assert_eq!(u64_at(&b, 8), 4242, "st_ino");
    assert_eq!(u64_at(&b, 16), 3, "st_nlink");
    assert_eq!(u16::from_le_bytes([b[24], b[25]]), 0o100755, "st_mode");
    assert_eq!(u16::from_le_bytes([b[26], b[27]]), 0, "st_bsdflags");
    assert_eq!(u32_at(&b, 28), 1000, "st_uid");
    assert_eq!(u32_at(&b, 32), 100, "st_gid");
    assert_eq!((u64_at(&b, 48), u64_at(&b, 56)), (1_700_000_001, 11), "st_atim");
    assert_eq!((u64_at(&b, 64), u64_at(&b, 72)), (1_700_000_002, 22), "st_mtim");
    assert_eq!((u64_at(&b, 80), u64_at(&b, 88)), (1_700_000_003, 33), "st_ctim");
    assert_eq!((u64_at(&b, 96), u64_at(&b, 104)), (1_700_000_003, 33), "st_birthtim: the change time");
    assert_eq!(u64_at(&b, 112), 12345, "st_size");
    assert_eq!(u64_at(&b, 120), 24, "st_blocks");
    assert_eq!(u32_at(&b, 128), 4096, "st_blksize");
    assert_eq!((u32_at(&b, 132), u64_at(&b, 136), u64_at(&b, 144)), (0, 0, 0), "st_flags, st_gen, st_filerev");
    assert_eq!(u64_at(&b, 0), fbsd::dev_to_fbsd((8 << 8) | 1));
    assert_eq!(u64_at(&b, 40), fbsd::dev_to_fbsd((136 << 8) | 3));
}

/// FreeBSD's `major()`/`minor()` (`sys/types.h`).
fn fbsd_major_minor(d: u64) -> (u64, u64) {
    (((d >> 32) & 0xffff_ff00) | ((d >> 8) & 0xff), ((d >> 24) & 0xff00) | (d & 0xffff_00ff))
}

#[test]
fn dev_t_keeps_major_and_minor() {
    for (maj, min) in [(4u64, 1u64), (136, 3), (5, 1), (259, 0x12345), (0x1234, 0xabcde)] {
        let l = ((maj & 0xfff) << 8) | ((maj & !0xfff) << 32) | (min & 0xff) | ((min & !0xff) << 12);
        assert_eq!(fbsd_major_minor(fbsd::dev_to_fbsd(l)), (maj, min), "{}:{}", maj, min);
    }
}

// --- struct statfs (statfs, fstatfs, getfsstat) -----------------------------------------

fn linux_statfs(flags: u64) -> [u8; 120] {
    let mut l = [0u8; 120];
    let put = |l: &mut [u8; 120], o: usize, v: u64| l[o..o + 8].copy_from_slice(&v.to_le_bytes());
    put(&mut l, 0, 0x2fc1_2fc1); // ZFS
    put(&mut l, 8, 131072);
    put(&mut l, 16, 1000);
    put(&mut l, 24, 600);
    put(&mut l, 32, 500);
    put(&mut l, 40, 77);
    put(&mut l, 48, 66);
    l[56..64].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    put(&mut l, 64, 255);
    put(&mut l, 72, 4096);
    put(&mut l, 80, flags);
    l
}

#[test]
fn statfs_layout_matches_freebsd() {
    let out = fbsd::statfs_from_linux(&linux_statfs(1 | 8), b"hydrapool", b"/", fbsd::MNT_ROOTFS);
    assert_eq!(out.len(), 2344, "sizeof(struct statfs), STATFS_VERSION 0x20140518");
    assert_eq!(u32_at(&out, 0), 0x2014_0518, "f_version");
    assert_eq!(u32_at(&out, 4), 0x2fc1_2fc1, "f_type");
    let f = u64_at(&out, 8);
    assert_eq!(f & 1, 1, "MNT_RDONLY");
    assert_eq!(f & 4, 4, "MNT_NOEXEC");
    assert_ne!(f & fbsd::MNT_LOCAL, 0, "MNT_LOCAL");
    assert_ne!(f & fbsd::MNT_ROOTFS, 0, "the extra flags");
    assert_eq!(u64_at(&out, 16), 4096, "f_bsize: the fragment size");
    assert_eq!(u64_at(&out, 24), 131072, "f_iosize");
    assert_eq!((u64_at(&out, 32), u64_at(&out, 40), u64_at(&out, 48), u64_at(&out, 56), u64_at(&out, 64)), (1000, 600, 500, 77, 66));
    assert_eq!(u32_at(&out, 184), 255, "f_namemax");
    assert_eq!(&out[192..200], &[1, 2, 3, 4, 5, 6, 7, 8], "f_fsid");
    assert_eq!(&out[280..284], b"zfs\0", "f_fstypename");
    assert_eq!(&out[296..306], b"hydrapool\0", "f_mntfromname");
    assert_eq!(&out[1320..1322], b"/\0", "f_mntonname");
    // Without NOEXEC it must not look NOEXEC (rtld refuses libraries there)
    let out2 = fbsd::statfs_from_linux(&linux_statfs(0), b"x", b"/", 0);
    assert_eq!(u64_at(&out2, 8) & 5, 0);
    // A very long name is cut, NUL-terminated
    let long = [b'a'; 2000];
    let out3 = fbsd::statfs_from_linux(&linux_statfs(0), &long, &long, 0);
    assert_eq!(out3[296 + 1022], b'a');
    assert_eq!(out3[296 + 1023], 0);
    assert_eq!(out3[1320 + 1023], 0);
    assert_eq!(fbsd::fstypename(0x0102_1994), b"tmpfs");
    assert_eq!(fbsd::fstypename(0x1cd1), b"devfs");
    assert_eq!(fbsd::fstypename(42), b"unknown");
}

// --- struct dirent (getdirentries) ----------------------------------------------------

#[test]
fn dirent_records() {
    let names: [&[u8]; 5] = [b".", b"..", b"bin", b"a-much-longer-file-name.txt", b"x"];
    let mut out = Vec::new();
    for (i, n) in names.iter().enumerate() {
        assert!(fbsd::push_dirent(&mut out, 4096, 100 + i as u64, (i + 1) as u64 * 10, if i < 3 { 4 } else { 8 }, n));
    }
    let mut p = 0;
    for (i, n) in names.iter().enumerate() {
        let reclen = u16::from_le_bytes([out[p + 16], out[p + 17]]) as usize;
        assert_eq!(reclen, fbsd::dirent_size(n.len()));
        assert_eq!(reclen % 8, 0, "8-byte aligned");
        assert_eq!(u64_at(&out, p), 100 + i as u64, "d_fileno");
        assert_eq!(u64_at(&out, p + 8), (i + 1) as u64 * 10, "d_off");
        assert_eq!(out[p + 18], if i < 3 { 4 } else { 8 }, "d_type");
        assert_eq!(u16::from_le_bytes([out[p + 20], out[p + 21]]) as usize, n.len(), "d_namlen");
        assert_eq!(&out[p + 24..p + 24 + n.len()], *n);
        assert_eq!(out[p + 24 + n.len()], 0, "NUL-terminated");
        p += reclen;
    }
    assert_eq!(p, out.len());
    assert_eq!(fbsd::dirent_size(1), 32);
    assert_eq!(fbsd::dirent_size(7), 32);
    assert_eq!(fbsd::dirent_size(8), 40);
    assert_eq!(fbsd::dirent_size(255), 280, "sizeof(struct dirent)");
}

#[test]
fn dirent_whole_records_only() {
    let mut out = Vec::new();
    assert!(fbsd::push_dirent(&mut out, 70, 1, 1, 8, b"a"));
    assert!(fbsd::push_dirent(&mut out, 70, 2, 2, 8, b"b"));
    assert!(!fbsd::push_dirent(&mut out, 70, 3, 3, 8, b"c"), "a third 32-byte record does not fit in 70");
    assert_eq!(out.len(), 64);
    // A name longer than NAME_MAX is cut to 255
    let mut big = Vec::new();
    assert!(fbsd::push_dirent(&mut big, 4096, 1, 1, 8, &[b'z'; 300]));
    assert_eq!(u16::from_le_bytes([big[20], big[21]]), 255);
}

// --- struct termios (tty-server) ------------------------------------------------------

/// A Linux termios as a fresh terminal has it (36 bytes, `TCGETS`): ICRNL|IXON, OPOST|ONLCR,
/// B38400|CS8|CREAD|HUPCL, ISIG|ICANON|ECHO|ECHOE|ECHOK|ECHOCTL|ECHOKE|IEXTEN, the usual
/// characters.
fn linux_termios() -> [u8; 36] {
    let mut l = [0u8; 36];
    l[0..4].copy_from_slice(&(0x100u32 | 0x400).to_le_bytes());
    l[4..8].copy_from_slice(&(0x1u32 | 0x4).to_le_bytes());
    l[8..12].copy_from_slice(&(15u32 | 0x30 | 0x80 | 0x400).to_le_bytes());
    l[12..16].copy_from_slice(&(0x1u32 | 0x2 | 0x8 | 0x10 | 0x20 | 0x200 | 0x800 | 0x8000).to_le_bytes());
    l[16] = 0; // c_line
    let cc = [3u8, 0x1c, 0x7f, 0x15, 4, 0, 1, 0, 0x11, 0x13, 0x1a, 0, 0x12, 0x0f, 0x17, 0x16, 0];
    l[17..17 + cc.len()].copy_from_slice(&cc);
    l
}

#[test]
fn termios_from_linux_flags_chars_speed() {
    let f = fbsd::termios_from_linux(&linux_termios());
    assert_eq!(f.len(), 44, "sizeof(struct termios) on FreeBSD");
    assert_eq!(u32_at(&f, 0), 0x100 | 0x200, "ICRNL | IXON (FreeBSD's IXON is 0x200)");
    assert_eq!(u32_at(&f, 4), 0x1 | 0x2, "OPOST | ONLCR (FreeBSD's ONLCR is 2)");
    assert_eq!(u32_at(&f, 8), 0x300 | 0x800 | 0x4000, "CS8 | CREAD | HUPCL");
    assert_eq!(u32_at(&f, 12), 0x80 | 0x100 | 0x8 | 0x2 | 0x4 | 0x40 | 0x1 | 0x400, "ISIG ICANON ECHO ECHOE ECHOK ECHOCTL ECHOKE IEXTEN");
    let cc = &f[16..36];
    assert_eq!(cc[8], 3, "VINTR");
    assert_eq!(cc[9], 0x1c, "VQUIT");
    assert_eq!(cc[3], 0x7f, "VERASE");
    assert_eq!(cc[5], 0x15, "VKILL");
    assert_eq!(cc[0], 4, "VEOF");
    assert_eq!(cc[16], 1, "VMIN");
    assert_eq!(cc[17], 0, "VTIME (0 is a value, not 'disabled')");
    assert_eq!(cc[1], fbsd::VDISABLE, "VEOL 0 on Linux is _POSIX_VDISABLE on FreeBSD");
    assert_eq!(cc[10], 0x1a, "VSUSP");
    assert_eq!(cc[18], 0x14, "VSTATUS ^T");
    assert_eq!((u32_at(&f, 36), u32_at(&f, 40)), (38400, 38400), "speeds");
}

#[test]
fn termios_round_trip_and_raw_mode() {
    let l = linux_termios();
    let f = fbsd::termios_from_linux(&l);
    assert_eq!(fbsd::termios_to_linux(&f, &l), l, "back to Linux unchanged");
    // vi's raw mode: ICANON, ECHO, ISIG, IXON, ICRNL, OPOST off; VMIN 1 VTIME 0
    let mut r = f;
    let clear = |r: &mut [u8; 44], o: usize, bits: u32| {
        let v = u32_at(r, o) & !bits;
        r[o..o + 4].copy_from_slice(&v.to_le_bytes());
    };
    clear(&mut r, 12, 0x100 | 0x8 | 0x80);
    clear(&mut r, 0, 0x200 | 0x100);
    clear(&mut r, 4, 0x1);
    r[16 + 16] = 1;
    r[16 + 17] = 0;
    let back = fbsd::termios_to_linux(&r, &l);
    assert_eq!(u32_at(&back, 12) & (0x2 | 0x8 | 0x1), 0, "ICANON ECHO ISIG off");
    assert_eq!(u32_at(&back, 0) & (0x400 | 0x100), 0, "IXON ICRNL off");
    assert_eq!(u32_at(&back, 4) & 1, 0, "OPOST off");
    assert_eq!((back[17 + 6], back[17 + 5]), (1, 0), "VMIN 1 VTIME 0");
    // A disabled character goes back as 0
    let mut d = f;
    d[16 + 8] = fbsd::VDISABLE;
    assert_eq!(fbsd::termios_to_linux(&d, &l)[17], 0);
    // A speed change
    let mut s = f;
    s[40..44].copy_from_slice(&115200u32.to_le_bytes());
    assert_eq!(u32_at(&fbsd::termios_to_linux(&s, &l), 8) & 0x100f, 0x1002, "B115200");
}

#[test]
fn speeds() {
    assert_eq!(fbsd::speed_of_code(13), 9600);
    assert_eq!(fbsd::speed_of_code(0x1002), 115200);
    assert_eq!(fbsd::code_of_speed(9600), 13);
    assert_eq!(fbsd::code_of_speed(38400), 15);
    assert_eq!(fbsd::code_of_speed(40000), 15, "the nearest lower speed");
    assert_eq!(fbsd::code_of_speed(0), 0);
}

// --- struct kinfo_proc (kern.proc) ----------------------------------------------------

#[test]
fn kinfo_proc_layout() {
    let k = fbsd::KinfoProc {
        pid: 42,
        ppid: 1,
        pgid: 42,
        tpgid: 0,
        sid: 42,
        uid: 1000,
        ruid: 1001,
        svuid: 1002,
        rgid: 100,
        svgid: 101,
        groups: vec![100, 5],
        size: 1 << 20,
        rssize: 77,
        dsize: 7,
        runtime_us: 1_500_000,
        start: (1_700_000_000, 250_000),
        utime_us: 1_000_000,
        stime_us: 500_000,
        maxrss_kb: 308,
        flag: fbsd::P_INMEM,
        kiflag: fbsd::KI_SLEADER,
        stat: fbsd::kstat::SSLEEP,
        nice: -5,
        wmesg: b"select".to_vec(),
        comm: b"a-command-name-longer-than-19".to_vec(),
        tdev: fbsd::NODEV,
        numthreads: 3,
        tid: 100042,
        pri: [3, 120, 120, 120],
        tdname: b"t".to_vec(),
        tdflags: fbsd::TDF_SINTR,
        ..Default::default()
    };
    let b = k.bytes();
    assert_eq!(b.len(), 1088, "KINFO_PROC_SIZE");
    assert_eq!(u32_at(&b, 0), 1088, "ki_structsize");
    assert_eq!((u32_at(&b, 72), u32_at(&b, 76), u32_at(&b, 80), u32_at(&b, 88)), (42, 1, 42, 42), "pid ppid pgid sid");
    assert_eq!((u32_at(&b, 168), u32_at(&b, 172), u32_at(&b, 176)), (1000, 1001, 1002), "uid ruid svuid");
    assert_eq!((u32_at(&b, 180), u32_at(&b, 184)), (100, 101), "rgid svgid");
    assert_eq!(u16::from_le_bytes([b[188], b[189]]), 2, "ki_ngroups");
    assert_eq!((u32_at(&b, 192), u32_at(&b, 196)), (100, 5), "ki_groups");
    assert_eq!(u64_at(&b, 256), 1 << 20, "ki_size");
    assert_eq!(u64_at(&b, 264), 77, "ki_rssize");
    assert_eq!(u64_at(&b, 328), 1_500_000, "ki_runtime");
    assert_eq!((u64_at(&b, 336), u64_at(&b, 344)), (1_700_000_000, 250_000), "ki_start");
    assert_eq!(b[388], fbsd::kstat::SSLEEP, "ki_stat");
    assert_eq!(b[389] as i8, -5, "ki_nice");
    assert_eq!(&b[411..418], b"select\0", "ki_wmesg");
    assert_eq!(&b[447..466], b"a-command-name-long", "ki_comm: 19 bytes");
    assert_eq!(b[466], 0, "and its NUL");
    assert_eq!(u64_at(&b, 560), u64::MAX, "ki_tdev: NODEV");
    assert_eq!(u32_at(&b, 596), 3, "ki_numthreads");
    assert_eq!(u32_at(&b, 600), 100042, "ki_tid");
    assert_eq!(&b[604..608], &[3, 120, 120, 120], "ki_pri");
    assert_eq!((u64_at(&b, 608), u64_at(&b, 616)), (1, 0), "ru_utime");
    assert_eq!((u64_at(&b, 624), u64_at(&b, 632)), (0, 500_000), "ru_stime");
    assert_eq!(u64_at(&b, 640), 308, "ru_maxrss");
    assert_eq!(u64_at(&b, 1080), fbsd::TDF_SINTR, "ki_tdflags");
    assert_eq!(u64_at(&b, 368), fbsd::P_INMEM, "ki_flag");
}

#[test]
fn process_states() {
    assert_eq!(fbsd::kstat_of(b'R'), fbsd::kstat::SRUN);
    assert_eq!(fbsd::kstat_of(b'S'), fbsd::kstat::SSLEEP);
    assert_eq!(fbsd::kstat_of(b'D'), fbsd::kstat::SSLEEP);
    assert_eq!(fbsd::kstat_of(b'T'), fbsd::kstat::SSTOP);
    assert_eq!(fbsd::kstat_of(b'Z'), fbsd::kstat::SZOMB);
}

// --- pathconf -------------------------------------------------------------------------

#[test]
fn pathconf_values() {
    assert_eq!(fbsd::pathconf_value(5, 0o040000), Ok(1024), "_PC_PATH_MAX");
    assert_eq!(fbsd::pathconf_value(4, 0o100000), Ok(255), "_PC_NAME_MAX");
    assert_eq!(fbsd::pathconf_value(6, 0o010000), Ok(512), "_PC_PIPE_BUF");
    assert_eq!(fbsd::pathconf_value(64, 0o100000), Ok(0), "_PC_ACL_NFS4: ls -l asks it for every file");
    assert_eq!(fbsd::pathconf_value(59, 0o100000), Ok(0), "_PC_ACL_EXTENDED");
    assert_eq!(fbsd::pathconf_value(9, 0), Ok(0xff), "_PC_VDISABLE");
    assert_eq!(fbsd::pathconf_value(999, 0), Err(-22));
}

// --- the sysctl tree (lx-proc) --------------------------------------------------------

#[test]
fn sysctl_names_and_oids_unique() {
    for (i, a) in t::NODES.iter().enumerate() {
        for b in &t::NODES[i + 1..] {
            assert_ne!(a.name, b.name);
            assert_ne!(a.oid, b.oid, "{} and {}", a.name, b.name);
        }
        assert_eq!(a.name.split('.').count(), a.oid.len(), "{}: one OID word per name part", a.name);
    }
}

#[test]
fn sysctl_lookups() {
    assert_eq!(t::by_oid(&[1, 24]).map(|n| n.0.name), Some("kern.osreldate"));
    assert_eq!(t::by_oid(&[1, 37]).map(|n| n.0.name), Some("kern.arandom"));
    assert_eq!(t::by_oid(&[6, 3]).map(|n| n.0.name), Some("hw.ncpu"));
    assert_eq!(t::by_oid(&[1, 99]).map(|n| n.0.name), None);
    let (n, rest) = t::by_oid(&[1, 14, 1, 1234]).unwrap();
    assert_eq!((n.name, rest), ("kern.proc", &[1u32, 1234][..]), "a handler node takes the rest");
    assert_eq!(t::by_name(b"kern.ostype").unwrap().v, t::V::S("FreeBSD"));
    assert_eq!(t::by_name(b"kern.osreldate").unwrap().v, t::V::I(1_501_000));
}

#[test]
fn sysctl_name_to_oid() {
    assert_eq!(t::name_to_oid(b"kern.ostype\0"), Some(vec![1, 1]));
    assert_eq!(t::name_to_oid(b"hw.pagesizes"), Some(vec![6, 0x1000]));
    assert_eq!(t::name_to_oid(b"kern"), Some(vec![1]), "an inner node");
    assert_eq!(t::name_to_oid(b"kern.smp"), Some(vec![1, 0x1001]));
    assert_eq!(t::name_to_oid(b"vm.stats.vm"), Some(vec![2, 0x1000, 1]));
    assert_eq!(t::name_to_oid(b"kern.proc"), Some(vec![1, 14]), "a handler node");
    assert_eq!(t::name_to_oid(b"kern.proc.pid.12"), Some(vec![1, 14, 1, 12]));
    assert_eq!(t::name_to_oid(b"kern.proc.pid.-1"), Some(vec![1, 14, 1, u32::MAX]));
    assert_eq!(t::name_to_oid(b"kern.proc.pid.x"), None);
    assert_eq!(t::name_to_oid(b"kern.nope"), None);
    assert_eq!(t::name_to_oid(b"ker"), None, "only at a dot");
    assert_eq!(t::name_to_oid(b""), None);
    for n in t::NODES {
        assert_eq!(t::name_to_oid(n.name.as_bytes()).as_deref(), Some(n.oid), "{}", n.name);
        assert_eq!(t::oid_to_name(n.oid).as_deref(), Some(n.name));
    }
    assert_eq!(t::oid_to_name(&[1, 0x1001]).as_deref(), Some("kern.smp"));
    assert_eq!(t::oid_to_name(&[1, 14, 1, 7]).as_deref(), Some("kern.proc.pid.7"));
}

#[test]
fn sysctl_formats() {
    assert_eq!(t::format(&[1, 1]), Some((t::T_STRING | t::F_RD, "A")));
    assert_eq!(t::format(&[1, 10]), Some((t::T_STRING | t::F_RD | t::F_WR, "A")), "kern.hostname is writable");
    assert_eq!(t::format(&[1, 21]), Some((t::T_OPAQUE | t::F_RD, "S,timeval")));
    assert_eq!(t::format(&[2, 2]), Some((t::T_OPAQUE | t::F_RD, "S,loadavg")));
    assert_eq!(t::format(&[1]), Some((t::T_NODE | t::F_RD, "N")));
    assert_eq!(t::format(&[9, 9]), None);
}

#[test]
fn sysctl_next_walks_every_leaf_once() {
    let mut at: Vec<u32> = vec![];
    let mut seen = Vec::new();
    while let Some(n) = t::next(&at) {
        assert!(n > &at[..], "increasing");
        seen.push(n);
        at = n.to_vec();
    }
    let leaves = t::NODES.iter().filter(|n| !n.args).count();
    assert_eq!(seen.len(), leaves, "every leaf, handler nodes skipped");
    assert_eq!(t::next(&[1]), Some(&[1u32, 1][..]), "an inner node's first leaf");
    assert!(seen.iter().all(|o| o[0] != 4), "net.* is lx-net's");
}

#[test]
fn sysctl_answer_convention() {
    // No buffer: the size only
    assert_eq!(t::fit(24, false, Some(0)), (0, 24, false));
    assert_eq!(t::fit(24, false, None), (0, 24, false));
    // Room enough
    assert_eq!(t::fit(4, true, Some(8)), (4, 4, false));
    // Too small: what fits, ENOMEM, *oldlenp the buffer's size
    assert_eq!(t::fit(24, true, Some(8)), (8, 8, true));
    // A buffer without oldlenp: FreeBSD's oldlen is 0: ENOMEM (FK review item 4)
    assert_eq!(t::fit(4, true, None), (0, 0, true));
    assert_eq!(t::fit(0, true, None), (0, 0, false));
}

#[test]
fn signal_numbers() {
    for (f, l) in [(10, 7), (30, 10), (31, 12), (20, 17), (17, 19), (18, 20), (19, 18), (16, 23), (23, 29), (2, 2), (65, 34)] {
        assert_eq!(t::sig_from_fbsd(f), Some(l), "FreeBSD {}", f);
        assert_eq!(t::sig_to_fbsd(l), f, "Linux {}", l);
    }
    assert_eq!(t::sig_from_fbsd(29), Some(0), "SIGINFO: none");
    assert_eq!(t::sig_from_fbsd(200), None);
}

#[test]
fn terminal_names() {
    assert_eq!(t::devname((136 << 8) | 3).as_deref(), Some("pts/3"));
    assert_eq!(t::devname((137 << 8) | 1).as_deref(), Some("pts/257"));
    assert_eq!(t::devname((5 << 8) | 1).as_deref(), Some("console"));
    assert_eq!(t::devname((4 << 8) | 2).as_deref(), Some("ttyv2"));
    assert_eq!(t::devname((8 << 8) | 1), None);
}

// --- terminal ioctls (tty-server) ------------------------------------------------------

/// The argument size a FreeBSD command encodes (`IOCPARM_LEN`).
fn ioc_len(cmd: u64) -> u64 {
    (cmd >> 16) & 0x1fff
}

#[test]
fn freebsd_commands_encode_their_sizes() {
    assert_eq!(ioc_len(tty::TIOCGETA), 44, "struct termios");
    assert_eq!(ioc_len(tty::TIOCSETAF), 44);
    assert_eq!(ioc_len(tty::TIOCGWINSZ), 8, "struct winsize");
    assert_eq!(ioc_len(tty::TIOCGPGRP), 4);
    assert_eq!(ioc_len(tty::TIOCSCTTY), 0);
    assert_eq!(tty::TIOCGETA >> 29, 2, "IOC_OUT");
    assert_eq!(tty::TIOCSETA >> 29, 4, "IOC_IN");
    assert_eq!(tty::TIOCSCTTY >> 29, 1, "IOC_VOID");
}

#[test]
fn terminal_command_plans() {
    use tty::Plan;
    assert_eq!(tty::plan(tty::TIOCGETA), Plan::GetA);
    assert_eq!(tty::plan(tty::TIOCSETA), Plan::SetA(0x5402));
    assert_eq!(tty::plan(tty::TIOCSETAW), Plan::SetA(0x5403));
    assert_eq!(tty::plan(tty::TIOCSETAF), Plan::SetA(0x5404));
    assert_eq!(tty::plan(tty::TIOCGWINSZ), Plan::Same(0x5413));
    assert_eq!(tty::plan(tty::TIOCSWINSZ), Plan::Same(0x5414));
    assert_eq!(tty::plan(tty::TIOCGPGRP), Plan::Same(0x540F));
    assert_eq!(tty::plan(tty::TIOCSPGRP), Plan::Same(0x5410));
    assert_eq!(tty::plan(tty::TIOCSCTTY), Plan::Value(0x540E, 0));
    assert_eq!(tty::plan(tty::TIOCDRAIN), Plan::Value(0x5409, 1));
    assert_eq!(tty::plan(tty::TIOCGPTN), Plan::Same(0x8004_5430));
    assert_eq!(tty::plan(tty::TIOCPTMASTER), Plan::PtMaster);
    assert_eq!(tty::plan(tty::TIOCFLUSH), Plan::Flush);
    assert_eq!(tty::plan(tty::FIONREAD), Plan::Same(0x541B));
    assert_eq!(tty::plan(0x5401), Plan::NotTty, "a Linux number from a FreeBSD program is not one of its commands");
    // The upper 32 bits of the register do not matter (an int command)
    assert_eq!(tty::plan(0xffff_ffff_0000_0000 | tty::TIOCGETA), Plan::GetA);
    assert_eq!(tty::flush_queue(1), 0, "FREAD: TCIFLUSH");
    assert_eq!(tty::flush_queue(2), 1, "FWRITE: TCOFLUSH");
    assert_eq!(tty::flush_queue(0), 2, "both");
    assert_eq!(tty::flush_queue(3), 2);
    assert_eq!(tty::sig_to_linux(2), 2);
    assert_eq!(tty::sig_to_linux(18), 20, "SIGTSTP");
    assert_eq!(tty::sig_to_linux(29), 0, "SIGINFO: nothing");
}

// --- the kernel's routing and translations (fbsd_svc_xlat.rs) ---------------------------

#[test]
fn net_names_go_to_lx_net() {
    assert!(x::is_net_oid(&[4, 17, 0], None));
    assert!(!x::is_net_oid(&[1, 1], None));
    assert!(x::is_net_oid(&[0, 3], Some(b"net.inet.tcp\0")), "name to OID of a net name");
    assert!(!x::is_net_oid(&[0, 3], Some(b"kern.ostype")));
    assert!(!x::is_net_oid(&[0, 3], Some(b"network")), "only the net. branch");
    assert!(x::is_net_oid(&[0, 2, 4, 1], None), "the next node after a net OID");
    assert!(x::is_net_oid(&[0, 4, 4], None));
    assert!(!x::is_net_oid(&[0, 2, 1, 1], None));
    assert!(x::is_net_name(b"net"));
    assert!(x::is_net_name(b"net.route.0"));
    assert!(!x::is_net_name(b"netgraph"));
}

#[test]
fn flock_layout_round_trip() {
    // FreeBSD: l_start 0, l_len 8, l_pid 16, l_type 20, l_whence 22, l_sysid 24
    let mut f = [0u8; 32];
    f[0..8].copy_from_slice(&100i64.to_le_bytes());
    f[8..16].copy_from_slice(&50i64.to_le_bytes());
    f[16..20].copy_from_slice(&1234i32.to_le_bytes());
    f[20..22].copy_from_slice(&3i16.to_le_bytes()); // F_WRLCK
    f[22..24].copy_from_slice(&1i16.to_le_bytes()); // SEEK_CUR
    f[24..28].copy_from_slice(&7i32.to_le_bytes());
    let l = x::flock_to_linux(&f).unwrap();
    // Linux: l_type 0, l_whence 2, l_start 8, l_len 16, l_pid 24
    assert_eq!(i16::from_le_bytes([l[0], l[1]]), 1, "F_WRLCK is 1 on Linux");
    assert_eq!(i16::from_le_bytes([l[2], l[3]]), 1);
    assert_eq!(u64_at(&l, 8), 100);
    assert_eq!(u64_at(&l, 16), 50);
    assert_eq!(u32_at(&l, 24), 1234);
    let back = x::flock_from_linux(&l, &f);
    // wave12 CT: a found lock is a local one (l_sysid 0)
    let mut want = f;
    want[24..28].copy_from_slice(&0i32.to_le_bytes());
    assert_eq!(back, want, "round trip (l_sysid 0 for a found lock)");
    let mut unl = l;
    unl[0..2].copy_from_slice(&2i16.to_le_bytes()); // F_UNLCK: no lock, the rest as passed
    assert_eq!(&x::flock_from_linux(&unl, &f)[24..28], &7i32.to_le_bytes(), "l_sysid kept without a lock");
    assert_eq!(x::lock_type_to_linux(1), Some(0));
    assert_eq!(x::lock_type_to_linux(2), Some(2));
    assert_eq!(x::lock_type_to_linux(9), None);
    assert_eq!((x::lock_type_to_fbsd(0), x::lock_type_to_fbsd(1), x::lock_type_to_fbsd(2)), (1, 3, 2));
    assert_eq!((x::lock_cmd(11), x::lock_cmd(12), x::lock_cmd(13), x::lock_cmd(14), x::lock_cmd(10)), (Some(5), Some(6), Some(7), Some(6), None));
    let mut bad = f;
    bad[20..22].copy_from_slice(&0i16.to_le_bytes());
    assert_eq!(x::flock_to_linux(&bad), None, "an unknown lock type");
}

#[test]
fn wait6_ids_and_status() {
    assert_eq!(x::idtype_to_linux(0), Some(1), "P_PID");
    assert_eq!(x::idtype_to_linux(2), Some(2), "P_PGID");
    assert_eq!(x::idtype_to_linux(7), Some(0), "P_ALL");
    assert_eq!(x::idtype_to_linux(3), None, "P_SID: not supported");
    assert_eq!(x::status_of(1, 3), 3 << 8, "exited with 3");
    assert_eq!(x::status_of(2, 10), 30, "killed by Linux SIGUSR1 = FreeBSD 30");
    assert_eq!(x::status_of(3, 11), 11 | 0x80, "dumped core");
    assert_eq!(x::status_of(5, 19), (17 << 8) | 0x7f, "stopped by SIGSTOP (FreeBSD 17)");
    assert_eq!(x::status_of(6, 18), 0x13, "continued");
}

// --- review: the FreeBSD private numbers only for FreeBSD callers ----------------------

#[test]
fn private_numbers_only_for_freebsd_callers() {
    for nr in [0x6740u64, 0x6741, 0x6746, 0x6747, 0x6760, 0x677F] {
        assert!(!fbsd::private_call_allowed(nr, 0), "a Linux caller: ENOSYS ({:#x})", nr);
        assert!(!fbsd::private_call_allowed(nr, 3), "a macOS caller");
        assert!(fbsd::private_call_allowed(nr, fbsd::PERS_FREEBSD));
    }
    for nr in [4u64, 262, 0x6714, 0x673F, 0x6780] {
        assert!(fbsd::private_call_allowed(nr, 0), "other numbers as before ({:#x})", nr);
    }
}
