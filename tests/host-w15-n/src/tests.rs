//! Tests of `src/personality/mac_layouts.rs` (wave15 GN).
use crate::personality::mac_layouts::*;
use alloc::vec::Vec;

const END: u64 = 0x0000_8000_0000_0000;
const EINVAL: i64 = -22;
const ENOTSUP: i64 = -95;

fn reg_data(tsd: u32, dq: u64, mts: u32) -> Vec<u8> {
    let mut d = alloc::vec![0u8; REG_DATA_LEN];
    d[0..8].copy_from_slice(&(REG_DATA_LEN as u64).to_le_bytes());
    d[8..16].copy_from_slice(&dq.to_le_bytes());
    d[24..28].copy_from_slice(&tsd.to_le_bytes());
    d[32..36].copy_from_slice(&mts.to_le_bytes());
    d
}

#[test]
fn registration_parses_and_checks() {
    let d = reg_data(0xE0, 0x20, 0x18);
    let r = parse_registration(0x1_0000_1000, 0x1_0000_2000, 0x2000, &d, REG_DATA_LEN as u64, 0, END).unwrap();
    assert_eq!(r.threadstart, 0x1_0000_1000);
    assert_eq!(r.wqthread, 0x1_0000_2000);
    assert_eq!(r.pthsize, 0x2000);
    assert_eq!(r.tsd_offset, 0xE0);
    assert_eq!(r.dispatch_queue_offset, 0x20);
    assert_eq!(r.mach_thread_self_offset, 0x18);
    // Entry points must be user addresses; no thread start at 0
    assert_eq!(parse_registration(0, 0x1000, 0x2000, &d, REG_DATA_LEN as u64, 0, END), Err(EINVAL));
    assert_eq!(parse_registration(END, 0x1000, 0x2000, &d, REG_DATA_LEN as u64, 0, END), Err(EINVAL));
    assert_eq!(parse_registration(0xFFFF_8000_0000_0000, 0x1000, 0x2000, &d, REG_DATA_LEN as u64, 0, END), Err(EINVAL));
    assert_eq!(parse_registration(0x1000, END + 5, 0x2000, &d, REG_DATA_LEN as u64, 0, END), Err(EINVAL));
    // pthsize: 0..=64 KiB (a negative int too)
    assert_eq!(parse_registration(0x1000, 0, 0x1_0001, &d, REG_DATA_LEN as u64, 0, END), Err(EINVAL));
    assert_eq!(parse_registration(0x1000, 0, 0xFFFF_FFFF, &d, REG_DATA_LEN as u64, 0, END), Err(EINVAL));
    // The version must equal the size given; short data is refused
    assert_eq!(parse_registration(0x1000, 0, 0x2000, &d, 48, 0, END), Err(EINVAL));
    assert_eq!(parse_registration(0x1000, 0, 0x2000, &d[..4], 4, 0, END), Err(EINVAL));
    // Old interface: no data, the queue offset from the argument
    let r = parse_registration(0x1000, 0, 0x2000, &[], 0, 0x40, END).unwrap();
    assert_eq!((r.tsd_offset, r.dispatch_queue_offset), (0, 0x40));
}

#[test]
fn registration_offsets_stay_inside_the_pthread() {
    // TSD past the structure: dropped (no %gs base from it), and the slots with it
    let d = reg_data(0x3000, 0x20, 0x18);
    let r = parse_registration(0x1000, 0, 0x2000, &d, REG_DATA_LEN as u64, 0, END).unwrap();
    assert_eq!((r.tsd_offset, r.dispatch_queue_offset, r.mach_thread_self_offset), (0, 0, 0));
    // Slots past the TSD room: dropped
    let d = reg_data(0x1F00, 0x1000, 0x1000);
    let r = parse_registration(0x1000, 0, 0x2000, &d, REG_DATA_LEN as u64, 0, END).unwrap();
    assert_eq!(r.tsd_offset, 0x1F00);
    assert_eq!((r.dispatch_queue_offset, r.mach_thread_self_offset), (0, 0));
    // Fuzz: never a TSD whose 8 bytes leave the structure
    let mut x = 0x1234_5678_9abc_def0u64;
    for _ in 0..20_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let d = reg_data(x as u32, x >> 3, (x >> 32) as u32);
        if let Ok(r) = parse_registration(0x1000, 0, x & 0xFFFF, &d, REG_DATA_LEN as u64, 0, END) {
            assert!(r.tsd_offset == 0 || r.tsd_offset as u64 + 8 <= r.pthsize as u64);
            assert!(r.dispatch_queue_offset as u64 + r.tsd_offset as u64 <= r.pthsize as u64);
        }
    }
}

#[test]
fn registration_reply_asks_for_ulock_mutexes() {
    let d = reg_data(0xE0, 0x20, 0x18);
    let out = registration_reply(&d, 0);
    assert_eq!(out.len(), REG_DATA_LEN);
    assert_eq!(u64::from_le_bytes(out[0..8].try_into().unwrap()), REG_DATA_LEN as u64);
    assert_eq!(u32::from_le_bytes(out[44..48].try_into().unwrap()), REG_DEFAULT_USE_ULOCK);
    assert_eq!(&out[8..16], &d[8..16], "copy-in fields kept");
    assert_eq!(&out[24..36], &d[24..36]);
    // A shorter structure (an older libpthread): only its bytes come back
    assert_eq!(registration_reply(&d[..40], 0).len(), 40);
}

#[test]
fn thread_start_registers() {
    let reg = Registration { threadstart: 0x1_0000_4000, tsd_offset: 0xE0, pthsize: 0x2000, ..Default::default() };
    let f = PTHREAD_START_CUSTOM as u64 | 0x3F;
    let s = thread_start(Some(&reg), 0x1_0000_8000, 0xABCD, 0x7000_0000, 0x7000_1000, f, END).unwrap();
    assert_eq!(s.rip, 0x1_0000_4000);
    assert_eq!(s.rsp, 0x7000_0000);
    assert_eq!(s.r8, 0x7000_0000);
    assert_eq!((s.rdi, s.rdx, s.rcx), (0x7000_1000, 0x1_0000_8000, 0xABCD));
    assert_eq!(s.gs, 0x7000_10E0);
    assert_eq!(s.r9, f | PTHREAD_START_TSD_BASE_SET as u64);
    assert_eq!(s.port_slot, 0, "no MACH_THREAD_SELF slot registered");
    // With the slot: the kernel writes the port at pthread + tsd + slot before the thread runs
    let reg2 = Registration { mach_thread_self_offset: 0x18, ..reg };
    let s = thread_start(Some(&reg2), 0x1_0000_8000, 0, 0x7000_0000, 0x7000_1000, f, END).unwrap();
    assert_eq!(s.port_slot, 0x7000_10F8);
    // ... and never outside user space
    let reg3 = Registration { tsd_offset: 0xE0, mach_thread_self_offset: 0x18, ..reg };
    assert_eq!(thread_start(Some(&reg3), 0x1000, 0, 0x7000_0000, END - 0xF0, f, END), Err(-22));
}

#[test]
fn thread_start_refusals() {
    let reg = Registration { threadstart: 0x1_0000_4000, tsd_offset: 0xE0, pthsize: 0x2000, ..Default::default() };
    let c = PTHREAD_START_CUSTOM as u64;
    let ok = |func, stack, pth, fl| thread_start(Some(&reg), func, 0, stack, pth, fl, END);
    assert_eq!(thread_start(None, 0x1000, 0, 0x7000_0000, 0x7000_1000, c, END), Err(EINVAL), "no registration");
    assert_eq!(ok(0x1000, 0x7000_0000, 0x7000_1000, 0), Err(EINVAL), "not CUSTOM");
    assert_eq!(ok(0x1000, 0x7000_0000, 0x7000_1000, c | PTHREAD_START_SUSPENDED as u64), Err(ENOTSUP));
    assert_eq!(ok(0x1000, 0, 0x7000_1000, c), Err(EINVAL), "no stack");
    for bad in [END, 0xFFFF_8000_0000_0000, u64::MAX] {
        assert_eq!(ok(0x1000, bad, 0x7000_1000, c), Err(EINVAL), "kernel stack {bad:#x}");
        assert_eq!(ok(bad, 0x7000_0000, 0x7000_1000, c), Err(EINVAL), "kernel entry {bad:#x}");
        assert_eq!(ok(0x1000, 0x7000_0000, bad, c), Err(EINVAL), "kernel pthread {bad:#x}");
    }
    // The %gs base (pthread + tsd) must stay below the user end, and wrap is refused
    assert_eq!(ok(0x1000, 0x7000_0000, END - 0x10, c), Err(EINVAL));
    assert_eq!(ok(0x1000, 0x7000_0000, 0, c), Err(EINVAL), "no pthread with a TSD offset");
    // A registration whose threadstart is outside (defence in depth)
    let bad = Registration { threadstart: END, ..reg };
    assert_eq!(thread_start(Some(&bad), 0x1000, 0, 0x7000_0000, 0x7000_1000, c, END), Err(EINVAL));
}

#[test]
fn kevent_layouts_round_trip() {
    let e = MacKev { ident: 7, filter: mfilt::READ, flags: 0x11, qos: 0x22, fflags: 0x33, xflags: 0x44, data: -5, udata: 0xDEAD, ext: [1, 2, 3, 4] };
    for k in [KevKind::Kevent, KevKind::Kevent64, KevKind::Qos] {
        let b = e.encode(k);
        assert_eq!(b.len(), k.size());
        let d = MacKev::decode(k, &b);
        assert_eq!((d.ident, d.filter, d.flags, d.fflags, d.data, d.udata), (7, mfilt::READ, 0x11, 0x33, -5, 0xDEAD), "{k:?}");
        match k {
            KevKind::Kevent => assert_eq!(d.ext, [0; 4]),
            KevKind::Kevent64 => assert_eq!(d.ext, [1, 2, 0, 0]),
            KevKind::Qos => assert_eq!((d.qos, d.xflags, d.ext), (0x22, 0x44, [1, 2, 3, 4])),
        }
    }
    // kevent_qos_s field offsets (udata before fflags)
    let b = e.encode(KevKind::Qos);
    assert_eq!(u64::from_le_bytes(b[16..24].try_into().unwrap()), 0xDEAD);
    assert_eq!(u32::from_le_bytes(b[24..28].try_into().unwrap()), 0x33);
    assert_eq!(i64::from_le_bytes(b[32..40].try_into().unwrap()), -5);
}

#[test]
fn kevent_to_freebsd() {
    // EVFILT_USER: -10 -> -11 and back; macOS-only EV flags are not passed on
    let u = MacKev { ident: 1, filter: mfilt::USER, flags: 0x0001 | 0x0100 | 0x0200 | 0x1000, fflags: 0x0100_0000, ext: [9, 8, 0, 0], ..Default::default() };
    let b = mac_to_fbsd(&u).unwrap();
    assert_eq!(i16::from_le_bytes([b[8], b[9]]), -11);
    assert_eq!(u16::from_le_bytes([b[10], b[11]]), 0x0001);
    assert_eq!(u32::from_le_bytes(b[12..16].try_into().unwrap()), 0x0100_0000);
    let back = fbsd_to_mac(&b, Some(&u));
    assert_eq!(back.filter, mfilt::USER);
    assert_eq!(back.ext[0..2], [9, 8]);
    // Timer units
    for (mac, fb) in [(0u32, 2u32), (1, 1), (2, 4), (4, 8), (0x100, 8), (0x8 | 1, 0x10 | 1)] {
        let t = MacKev { filter: mfilt::TIMER, fflags: mac, ..Default::default() };
        let b = mac_to_fbsd(&t).unwrap();
        assert_eq!(u32::from_le_bytes(b[12..16].try_into().unwrap()), fb, "timer {mac:#x}");
    }
    assert_eq!(mac_to_fbsd(&MacKev { filter: mfilt::TIMER, fflags: 3, ..Default::default() }), Err(EINVAL));
    // No source in Hydra
    for f in [mfilt::MACHPORT, mfilt::VM, mfilt::EXCEPT] {
        assert_eq!(mac_to_fbsd(&MacKev { filter: f, ..Default::default() }), Err(ENOTSUP));
    }
    for f in [0i16, -11, -13, -14, -16, -100, 5] {
        assert_eq!(mac_to_fbsd(&MacKev { filter: f, ..Default::default() }), Err(EINVAL), "filter {f}");
    }
    // The FreeBSD answer's system flags never reach macOS (only the shared ones, ERROR, EOF)
    let mut b = [0u8; FBSD_KEVENT_SIZE];
    b[8..10].copy_from_slice(&mfilt::READ.to_le_bytes());
    b[10..12].copy_from_slice(&0xFFFFu16.to_le_bytes());
    assert_eq!(fbsd_to_mac(&b, None).flags, EV_COMMON | EV_ERROR | EV_EOF);
}

#[test]
fn kevent_counts_are_bounded() {
    assert_eq!(kev_count(0), Ok(0));
    assert_eq!(kev_count(10), Ok(10));
    assert_eq!(kev_count(1 << 30), Ok(KEVENT_MAX));
    assert_eq!(kev_count(0xFFFF_FFFF), Err(EINVAL), "-1 as int");
    assert_eq!(kev_count(0x8000_0000), Err(EINVAL));
    // The high half is ignored (an int argument)
    assert_eq!(kev_count(0xFFFF_FFFF_0000_0003), Ok(3));
    assert!(KEVENT_MAX * KevKind::Qos.size() <= 512 * 1024, "the largest copy stays small");
    assert_eq!(error_record(&MacKev { ident: 3, flags: 1, ..Default::default() }, 102).flags, 1 | EV_ERROR);
}

#[test]
fn proc_records() {
    let p = ProcFacts { pid: 42, ppid: 1, pgid: 42, ruid: 1000, uid: 1000, svuid: 1000, rgid: 100, gid: 100, svgid: 100, comm: comm_of(b"/macos/bin/hello-world-with-a-much-longer-name"), threads: 3, ..Default::default() };
    assert_eq!(p.comm.len(), 31);
    let b = bsdinfo(&p);
    assert_eq!(b.len(), BSDINFO_LEN);
    assert_eq!(u32::from_le_bytes(b[0..4].try_into().unwrap()), PROC_FLAG_LP64);
    assert_eq!(u32::from_le_bytes(b[12..16].try_into().unwrap()), 42);
    assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()), 1);
    assert_eq!(&b[48..63], b"hello-world-wit");
    assert_eq!(b[63], 0, "pbi_comm stays NUL-terminated");
    assert_eq!(b[95], 0, "pbi_name stays NUL-terminated");
    let s = shortbsdinfo(&p);
    assert_eq!(s.len(), SHORTBSDINFO_LEN);
    assert_eq!(u32::from_le_bytes(s[0..4].try_into().unwrap()), 42);
    assert_eq!(s[31], 0);
    let t = taskinfo(&p, 0, 0, 0, 0);
    assert_eq!(u32::from_le_bytes(t[84..88].try_into().unwrap()), 3);
    assert_eq!(comm_of(b"ls"), b"ls".to_vec());
}

#[test]
fn listpids() {
    let p = ProcFacts { pid: 5, ppid: 2, pgid: 5, uid: 7, ruid: 8, ..Default::default() };
    assert_eq!(listpids_match(ptype::ALL_PIDS, 0, &p), Some(true));
    assert_eq!(listpids_match(ptype::PPID_ONLY, 2, &p), Some(true));
    assert_eq!(listpids_match(ptype::PPID_ONLY, 3, &p), Some(false));
    assert_eq!(listpids_match(ptype::UID_ONLY, 7, &p), Some(true));
    assert_eq!(listpids_match(ptype::RUID_ONLY, 7, &p), Some(false));
    assert_eq!(listpids_match(99, 0, &p), None);
    assert_eq!(pid_list(&[1, 2, 3], 9).len(), 8, "whole ints only");
    assert_eq!(pid_list(&[1, 2, 3], 100).len(), 12);
    assert_eq!(pid_list(&[1, 2, 3], 0).len(), 0);
}

#[test]
fn semwait_and_stack_args() {
    assert_eq!(semwait_deadline(1, 1, 2, 5, 1000, 7), Ok(2_000_001_005));
    // absolute: calendar time; 2 s from the realtime clock's now = 2 s from the boot clock's
    let rt = 1_765_000_000 * 1_000_000_000u64;
    assert_eq!(semwait_deadline(1, 0, 1_765_000_002, 5, 1000, rt), Ok(2_000_001_005), "absolute");
    assert_eq!(semwait_deadline(1, 0, 2, 5, 1000, rt), Ok(1000), "absolute, already passed");
    assert_eq!(semwait_deadline(0, 1, 2, 5, 1000, 0), Err(EINVAL), "no timeout");
    assert_eq!(semwait_deadline(1, 1, 0, 1_000_000_000, 0, 0), Err(EINVAL));
    assert_eq!(semwait_deadline(1, 1, u64::MAX, 0, 0, 0), Err(EINVAL), "negative seconds");
    assert_eq!(semwait_deadline(1, 1, i64::MAX as u64, 999_999_999, u64::MAX - 1, 0), Ok(u64::MAX), "saturates");
    assert_eq!(stack_arg_addr(0x1000, 7), Some(0x1008));
    assert_eq!(stack_arg_addr(0x1000, 8), Some(0x1010));
    assert_eq!(stack_arg_addr(0x1000, 6), None);
    assert_eq!(stack_arg_addr(u64::MAX - 4, 7), None);
}
