use crate::fbsdipc::*;

fn put(b: &mut [u8], off: usize, v: &[u8]) {
    b[off..off + v.len()].copy_from_slice(v);
}
fn u32at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}
fn u64at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

/// A Linux `ipc64_perm`: key -5, uid 1000, gid 100, cuid 0, cgid 1, mode 0o640, seq 7.
fn linux_perm(b: &mut [u8]) {
    put(b, 0, &(-5i32).to_le_bytes());
    put(b, 4, &1000u32.to_le_bytes());
    put(b, 8, &100u32.to_le_bytes());
    put(b, 12, &0u32.to_le_bytes());
    put(b, 16, &1u32.to_le_bytes());
    put(b, 20, &0o640u16.to_le_bytes());
    put(b, 24, &7u16.to_le_bytes());
}

fn check_perm(f: &[u8]) {
    assert_eq!(u32at(f, 0), 0, "cuid");
    assert_eq!(u32at(f, 4), 1, "cgid");
    assert_eq!(u32at(f, 8), 1000, "uid");
    assert_eq!(u32at(f, 12), 100, "gid");
    assert_eq!(u16::from_le_bytes([f[16], f[17]]), 0o640, "mode");
    assert_eq!(u16::from_le_bytes([f[18], f[19]]), 7, "seq");
    assert_eq!(u64at(f, 24) as i64, -5, "key is sign-extended to a long");
}

#[test]
fn sizes_are_freebsds_and_linuxs() {
    assert_eq!((fbsd_size(Ds::Msg), fbsd_size(Ds::Shm), fbsd_size(Ds::Sem)), (104, 80, 64));
    assert_eq!((linux_size(Ds::Msg), linux_size(Ds::Shm), linux_size(Ds::Sem)), (120, 112, 104));
}

#[test]
fn msqid_ds_to_freebsd() {
    let mut l = [0u8; 120];
    linux_perm(&mut l);
    put(&mut l, 48, &11u64.to_le_bytes()); // stime
    put(&mut l, 56, &12u64.to_le_bytes()); // rtime
    put(&mut l, 64, &13u64.to_le_bytes()); // ctime
    put(&mut l, 72, &300u64.to_le_bytes()); // cbytes
    put(&mut l, 80, &3u64.to_le_bytes()); // qnum
    put(&mut l, 88, &16384u64.to_le_bytes()); // qbytes
    put(&mut l, 96, &41u32.to_le_bytes()); // lspid
    put(&mut l, 100, &42u32.to_le_bytes()); // lrpid
    let f = to_fbsd(Ds::Msg, &l);
    assert_eq!(f.len(), 104);
    check_perm(&f);
    assert_eq!((u64at(&f, 32), u64at(&f, 40)), (0, 0), "no kernel pointers");
    assert_eq!((u64at(&f, 48), u64at(&f, 56), u64at(&f, 64)), (300, 3, 16384));
    assert_eq!((u32at(&f, 72), u32at(&f, 76)), (41, 42));
    assert_eq!((u64at(&f, 80), u64at(&f, 88), u64at(&f, 96)), (11, 12, 13));
}

#[test]
fn shmid_ds_to_freebsd() {
    let mut l = [0u8; 112];
    linux_perm(&mut l);
    put(&mut l, 48, &8192u64.to_le_bytes()); // segsz
    put(&mut l, 56, &21u64.to_le_bytes()); // atime
    put(&mut l, 64, &22u64.to_le_bytes()); // dtime
    put(&mut l, 72, &23u64.to_le_bytes()); // ctime
    put(&mut l, 80, &51u32.to_le_bytes()); // cpid
    put(&mut l, 84, &52u32.to_le_bytes()); // lpid
    put(&mut l, 88, &2u64.to_le_bytes()); // nattch
    let f = to_fbsd(Ds::Shm, &l);
    assert_eq!(f.len(), 80);
    check_perm(&f);
    assert_eq!(u64at(&f, 32), 8192);
    assert_eq!((u32at(&f, 40), u32at(&f, 44)), (52, 51), "lpid then cpid");
    assert_eq!(u32at(&f, 48), 2);
    assert_eq!((u64at(&f, 56), u64at(&f, 64), u64at(&f, 72)), (21, 22, 23));
}

#[test]
fn semid_ds_to_freebsd() {
    let mut l = [0u8; 104];
    linux_perm(&mut l);
    put(&mut l, 48, &31u64.to_le_bytes()); // otime
    put(&mut l, 64, &32u64.to_le_bytes()); // ctime
    put(&mut l, 80, &5u64.to_le_bytes()); // nsems
    let f = to_fbsd(Ds::Sem, &l);
    assert_eq!(f.len(), 64);
    check_perm(&f);
    assert_eq!(u64at(&f, 32), 0);
    assert_eq!(u16::from_le_bytes([f[40], f[41]]), 5);
    assert_eq!((u64at(&f, 48), u64at(&f, 56)), (31, 32));
}

#[test]
fn ipc_set_argument_from_freebsd() {
    let mut f = [0u8; 104];
    put(&mut f, 8, &1234u32.to_le_bytes()); // uid
    put(&mut f, 12, &56u32.to_le_bytes()); // gid
    put(&mut f, 16, &0o600u16.to_le_bytes()); // mode
    put(&mut f, 24, &99i64.to_le_bytes()); // key
    put(&mut f, 64, &4096u64.to_le_bytes()); // msg_qbytes
    let l = from_fbsd(Ds::Msg, &f);
    assert_eq!(l.len(), 120);
    assert_eq!((u32at(&l, 4), u32at(&l, 8)), (1234, 56), "uid and gid where set_perm reads them");
    assert_eq!(u16::from_le_bytes([l[20], l[21]]), 0o600);
    assert_eq!(u32at(&l, 0), 99);
    assert_eq!(u64at(&l, 88), 4096, "msg_qbytes where msgctl's IPC_SET reads it");
    let l = from_fbsd(Ds::Shm, &f[..80]);
    assert_eq!((l.len(), u32at(&l, 4)), (112, 1234));
    assert_eq!(u64at(&l, 88), 0, "no qbytes for a segment");
}

#[test]
fn short_input_does_not_panic() {
    assert_eq!(to_fbsd(Ds::Msg, &[1, 2, 3]).len(), 104);
    assert_eq!(from_fbsd(Ds::Sem, &[]).len(), 104);
}

#[test]
fn semctl_commands() {
    // IPC_RMID, IPC_SET, IPC_STAT are the same; FreeBSD's 3..11 are GETNCNT..SEM_INFO
    let want = [(0, 0), (1, 1), (2, 2), (3, 14), (4, 11), (5, 12), (6, 13), (7, 15), (8, 16), (9, 17), (10, 18), (11, 19)];
    for (f, l) in want {
        assert_eq!(sem_cmd(f), Some(l), "FreeBSD command {f}");
    }
    assert_eq!(sem_cmd(12), None);
    assert_eq!(sem_cmd(0x100 | 2), None, "Linux's IPC_64 is no FreeBSD bit");
}

#[test]
fn semctl_union_pointer_commands() {
    // libc's semctl passes &semun for IPC_SET, IPC_STAT, GETALL, SETVAL, SETALL
    for c in [1, 2, 6, 8, 9] {
        assert!(sem_has_arg(c), "{c}");
    }
    for c in [0, 3, 4, 5, 7] {
        assert!(!sem_has_arg(c), "{c}");
    }
}

mod sigevent {
    use crate::personality::fbsd_ct_xlat::*;

    fn fb(notify: i32, signo: u32, value: u64, tid: i32) -> [u8; FBSD_SIGEVENT] {
        let mut b = [0u8; FBSD_SIGEVENT];
        b[0..4].copy_from_slice(&notify.to_le_bytes());
        b[4..8].copy_from_slice(&signo.to_le_bytes());
        b[8..16].copy_from_slice(&value.to_le_bytes());
        b[16..20].copy_from_slice(&tid.to_le_bytes());
        b
    }
    fn i32at(b: &[u8], o: usize) -> i32 {
        i32::from_le_bytes(b[o..o + 4].try_into().unwrap())
    }

    #[test]
    fn signal_notification_swaps_the_numbers() {
        // FreeBSD SIGEV_SIGNAL 1 with SIGUSR1 (30) -> Linux SIGEV_SIGNAL 0 with SIGUSR1 (10)
        let l = sigevent_to_linux(&fb(1, 30, 0x1234_5678_9abc, 0)).unwrap();
        assert_eq!(u64::from_le_bytes(l[0..8].try_into().unwrap()), 0x1234_5678_9abc);
        assert_eq!((i32at(&l, 8), i32at(&l, 12)), (10, 0));
        // SIGALRM is 14 in both
        let l = sigevent_to_linux(&fb(1, 14, 7, 0)).unwrap();
        assert_eq!((i32at(&l, 8), i32at(&l, 12)), (14, 0));
    }

    #[test]
    fn none_and_thread_id() {
        let l = sigevent_to_linux(&fb(0, 0, 0, 0)).unwrap();
        assert_eq!((i32at(&l, 8), i32at(&l, 12)), (0, 1), "SIGEV_NONE is 1 on Linux");
        // SIGEV_THREAD_ID with SIGLIBRT (33) and a thread id
        let l = sigevent_to_linux(&fb(4, 33, 5, 4242)).unwrap();
        assert_eq!((i32at(&l, 8), i32at(&l, 12), i32at(&l, 16)), (33, 4, 4242));
        // real-time signals: FreeBSD SIGRTMIN 65 is Linux 34
        let l = sigevent_to_linux(&fb(1, 65, 0, 0)).unwrap();
        assert_eq!(i32at(&l, 8), 34);
    }

    #[test]
    fn refused() {
        assert!(sigevent_to_linux(&fb(2, 14, 0, 0)).is_err(), "SIGEV_THREAD is libc's");
        assert!(sigevent_to_linux(&fb(3, 14, 0, 0)).is_err(), "SIGEV_KEVENT");
        assert!(sigevent_to_linux(&fb(1, 200, 0, 0)).is_err(), "no such signal");
        assert!(sigevent_to_linux(&fb(-1, 14, 0, 0)).is_err());
        assert!(sigevent_to_linux(&[0u8; 8]).is_err(), "short");
    }
}

mod net_named {
    use crate::netfbsd::named;

    fn int(v: Option<Vec<u8>>) -> i32 {
        i32::from_le_bytes(v.expect("a node").try_into().unwrap())
    }

    #[test]
    fn port_range() {
        assert_eq!(int(named(b"net.inet.ip.portrange.first")), 49152);
        assert_eq!(int(named(b"net.inet.ip.portrange.last")), 65535);
        assert_eq!(int(named(b"net.inet.ip.portrange.first\0")), 49152, "a NUL counted in namelen");
        assert!(int(named(b"net.inet.ip.portrange.lowlast")) < int(named(b"net.inet.ip.portrange.lowfirst")));
    }

    #[test]
    fn unknown_names() {
        assert!(named(b"net.inet.ip.portrange").is_none());
        assert!(named(b"net.inet.ip.portrange.firstx").is_none());
        assert!(named(b"").is_none());
    }
}

mod nmount {
    use crate::personality::fbsd_ct_xlat::*;

    #[test]
    fn tmpfs_with_size() {
        // what FreeBSD's mount(8) passes for `mount -t tmpfs -o size=1m tmp fs`
        let pairs: [(&[u8], &[u8]); 5] = [(b"fstype", b"tmpfs"), (b"fspath", b"/tmp/w/fs"), (b"from", b"tmp"), (b"errmsg", b""), (b"size", b"1m")];
        let p = nmount_plan(&pairs, 0).unwrap();
        assert_eq!((&p.source[..], &p.target[..], &p.fstype[..]), (&b"tmp"[..], &b"/tmp/w/fs"[..], &b"tmpfs"[..]));
        assert_eq!(p.data, b"size=1m".to_vec());
        assert_eq!(p.flags, 0);
    }

    #[test]
    fn options_and_flags() {
        let pairs: [(&[u8], &[u8]); 5] = [(b"fstype", b"tmpfs"), (b"fspath", b"/m"), (b"mode", b"755"), (b"inodes", b"100"), (b"size", b"1m,uid=0")];
        let p = nmount_plan(&pairs, 0x1 | 0x8 | 0x4).unwrap();
        assert_eq!(p.data, b"mode=755,nr_inodes=100".to_vec(), "a value with a comma is dropped");
        assert_eq!(p.flags, 1 | 2 | 8, "MS_RDONLY | MS_NOSUID | MS_NOEXEC");
        assert_eq!(p.source, b"tmpfs".to_vec(), "no `from`");
        assert_eq!(mount_flags(0x10000), 32, "MNT_UPDATE is MS_REMOUNT");
    }

    #[test]
    fn refused() {
        let nullfs: [(&[u8], &[u8]); 2] = [(b"fstype", b"nullfs"), (b"fspath", b"/m")];
        assert_eq!(nmount_plan(&nullfs, 0), Err(-95));
        let nopath: [(&[u8], &[u8]); 1] = [(b"fstype", b"tmpfs")];
        assert_eq!(nmount_plan(&nopath, 0), Err(-22));
        assert_eq!(nmount_plan(&[], 0), Err(-22));
    }
}

mod vfs_conflist {
    use crate::fbsd_tree::*;

    #[test]
    fn xvfsconf_records() {
        let v = xvfsconf_list();
        assert_eq!(v.len(), VFS_TYPES.len() * 48);
        // getvfsbyname: strcmp(fsname, vfc_name) over buflen / sizeof(struct xvfsconf)
        let names: Vec<&[u8]> = v.chunks(48).map(|r| { let n = &r[8..24]; &n[..n.iter().position(|c| *c == 0).unwrap()] }).collect();
        for want in [&b"zfs"[..], b"tmpfs", b"devfs", b"procfs"] {
            assert!(names.contains(&want), "{:?}", core::str::from_utf8(want));
        }
        let zfs = &v[..48];
        assert_eq!(&zfs[0..8], &[0; 8], "no kernel pointer");
        assert_eq!(i32::from_le_bytes(zfs[24..28].try_into().unwrap()), 222);
        assert_eq!(i32::from_le_bytes(zfs[32..36].try_into().unwrap()), 0, "a local, non-synthetic file system");
    }

    #[test]
    fn found_by_name() {
        let n = by_name(b"vfs.conflist").expect("node");
        assert_eq!(n.oid, &[3, 0x1002]);
        assert_eq!(n.kind, T_OPAQUE);
        assert!(by_oid(&[3, 0x1002]).is_some());
    }
}

mod fpe {
    use crate::arch::fpe::*;

    #[test]
    fn codes_by_priority() {
        // all masked (the default): nothing to report
        assert_eq!(si_code(0x3f, 0x3f), 0);
        assert_eq!(si_code(0x04, 0x3b), FPE_FLTDIV, "division by zero unmasked");
        assert_eq!(si_code(0x24, 0x3b), FPE_FLTDIV, "inexact is masked");
        assert_eq!(si_code(0x05, 0x00), FPE_FLTINV, "invalid first");
        assert_eq!(si_code(0x08, 0x00), FPE_FLTOVF);
        assert_eq!(si_code(0x10, 0x00), FPE_FLTUND);
        assert_eq!(si_code(0x20, 0x00), FPE_FLTRES);
        // Linux's order (fpu__exception_code): denormal counts with underflow, before precision
        assert_eq!(si_code(0x02, 0x00), FPE_FLTUND, "denormal");
        assert_eq!(si_code(0x22, 0x00), FPE_FLTUND, "denormal before precision");
        assert_eq!(si_code(0x30, 0x00), FPE_FLTUND, "underflow before precision");
        assert_eq!(si_code(0x0c, 0x00), FPE_FLTDIV, "divide before overflow");
        assert_eq!(si_code(0x18, 0x00), FPE_FLTOVF, "overflow before underflow");
        // the x87 stack fault (SF with IE)
        assert_eq!(si_code(0x41, 0x00), FPE_FLTSUB);
        assert_eq!(si_code(0x41, 0x01), 0, "masked invalid: no code even with SF");
        assert_eq!(si_code(0x40, 0x00), 0, "SF alone is no exception");
    }

    #[test]
    fn x87_pending_exception_is_cleared() {
        let mut fx = [0u8; 32];
        // FSW: TOP 3 (bits 11-13), C1 (bit 9), ES, ZE, SF, B
        let fsw: u16 = 0x8000 | (3 << 11) | 0x0200 | 0x80 | 0x40 | 0x04;
        fx[2..4].copy_from_slice(&fsw.to_le_bytes());
        fx[0..2].copy_from_slice(&0x037bu16.to_le_bytes());
        assert_eq!(flags(16, &fx), (0x44, 0x3b));
        clear_x87_pending(&mut fx);
        assert_eq!(u16::from_le_bytes([fx[2], fx[3]]), (3 << 11) | 0x0200, "flags, ES and B cleared; TOP and C1 kept");
        assert_eq!(u16::from_le_bytes([fx[0], fx[1]]), 0x037b, "the control word is untouched");
        let mut short = [0u8; 2];
        clear_x87_pending(&mut short);
    }

    #[test]
    fn flags_from_fxsave() {
        let mut fx = [0u8; 512];
        // x87: FCW 0x037b (ZM clear), FSW with ZE (0x4) and ES
        fx[0..2].copy_from_slice(&0x037bu16.to_le_bytes());
        fx[2..4].copy_from_slice(&0x0084u16.to_le_bytes());
        // MXCSR: ZE raised (0x4), all masks but ZM (0x1f80 & !0x200)
        fx[24..28].copy_from_slice(&(0x1d80u32 | 0x4).to_le_bytes());
        assert_eq!(flags(16, &fx), (0x04, 0x3b));
        assert_eq!(flags(19, &fx), (0x04, 0x3b));
        assert_eq!(si_code(flags(19, &fx).0, flags(19, &fx).1), FPE_FLTDIV);
        assert_eq!(flags(19, &fx[..8]), (0, 0), "short");
    }
}

mod fbsd_siginfo_fpe {
    use crate::personality::fbsd_xlat::siginfo_to_fbsd;

    fn linux(sig: i32, code: i32, addr: u64) -> [u8; 128] {
        let mut l = [0u8; 128];
        l[0..4].copy_from_slice(&sig.to_le_bytes());
        l[8..12].copy_from_slice(&code.to_le_bytes());
        l[16..24].copy_from_slice(&addr.to_le_bytes());
        l
    }
    fn code(f: &[u8]) -> i32 {
        i32::from_le_bytes(f[8..12].try_into().unwrap())
    }

    #[test]
    fn integer_codes_swap_float_codes_stay() {
        assert_eq!(code(&siginfo_to_fbsd(&linux(8, 1, 0x1000))), 2, "FPE_INTDIV");
        assert_eq!(code(&siginfo_to_fbsd(&linux(8, 2, 0x1000))), 1, "FPE_INTOVF");
        assert_eq!(code(&siginfo_to_fbsd(&linux(8, 3, 0x1000))), 3, "FPE_FLTDIV");
        let f = siginfo_to_fbsd(&linux(8, 3, 0x5555_0000));
        assert_eq!(u64::from_le_bytes(f[24..32].try_into().unwrap()), 0x5555_0000, "si_addr");
        assert_eq!(code(&siginfo_to_fbsd(&linux(11, 1, 0x1000))), 1, "SIGSEGV codes untouched");
    }
}

mod fbsd_frame_details {
    use crate::personality::fbsd_xlat::{mcontext_fault, siginfo_to_fbsd, MC_LEN};

    #[test]
    fn trap_number_address_error() {
        let mut mc = [0u8; MC_LEN];
        mcontext_fault(&mut mc, 14, 0xdead_b000, 6);
        assert_eq!(u32::from_le_bytes(mc[128..132].try_into().unwrap()), 14, "mc_trapno");
        assert_eq!(u64::from_le_bytes(mc[136..144].try_into().unwrap()), 0xdead_b000, "mc_addr");
        assert_eq!(u64::from_le_bytes(mc[152..160].try_into().unwrap()), 6, "mc_err");
        assert_eq!(&mc[144..148], &[0; 4], "mc_flags untouched");
    }

    #[test]
    fn int3_is_trap_brkpt() {
        let mut l = [0u8; 128];
        l[0..4].copy_from_slice(&5i32.to_le_bytes());
        l[8..12].copy_from_slice(&0x80i32.to_le_bytes());
        let f = siginfo_to_fbsd(&l);
        assert_eq!(i32::from_le_bytes(f[8..12].try_into().unwrap()), 1, "TRAP_BRKPT");
        l[8..12].copy_from_slice(&2i32.to_le_bytes()); // TRAP_TRACE is 2 in both
        assert_eq!(i32::from_le_bytes(siginfo_to_fbsd(&l)[8..12].try_into().unwrap()), 2);
    }
}
