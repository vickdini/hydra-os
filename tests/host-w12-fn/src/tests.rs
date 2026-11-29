use crate::lxnet_fbsd as n;
use crate::personality::fbsd_fnx::*;

fn kev(ident: u64, filter: i16, flags: u16, fflags: u32, data: i64) -> Kevent {
    Kevent { ident, filter, flags, fflags, data, udata: 0x1234, ext: [0; 4] }
}

fn tgt_fd(file: usize) -> Target {
    Target { file: Some(file), ..Default::default() }
}

// ---------------------------------------------------------------- kevent codec

#[test]
fn kevent_round_trip_and_layout() {
    let e = Kevent { ident: 7, filter: filt::USER, flags: ev::ADD | ev::CLEAR, fflags: note::TRIGGER, data: -5, udata: 0xdead_beef, ext: [1, 2, 3, 4] };
    let b = e.encode();
    assert_eq!(b.len(), 64);
    assert_eq!(u64::from_le_bytes(b[0..8].try_into().unwrap()), 7);
    assert_eq!(i16::from_le_bytes([b[8], b[9]]), -11);
    assert_eq!(u16::from_le_bytes([b[10], b[11]]), 0x21);
    assert_eq!(u32::from_le_bytes(b[12..16].try_into().unwrap()), 0x0100_0000);
    assert_eq!(i64::from_le_bytes(b[16..24].try_into().unwrap()), -5);
    assert_eq!(u64::from_le_bytes(b[24..32].try_into().unwrap()), 0xdead_beef);
    assert_eq!(u64::from_le_bytes(b[56..64].try_into().unwrap()), 4);
    assert_eq!(Kevent::decode(&b), e);
}

#[test]
fn timer_units() {
    assert_eq!(timer_ns(50, 0), Some(50_000_000));
    assert_eq!(timer_ns(2, note::SECONDS), Some(2_000_000_000));
    assert_eq!(timer_ns(3, note::USECONDS), Some(3_000));
    assert_eq!(timer_ns(9, note::NSECONDS), Some(9));
    assert_eq!(timer_ns(9, note::MSECONDS), Some(9_000_000));
    assert_eq!(timer_ns(-1, 0), None);
    assert_eq!(timer_ns(1, note::SECONDS | note::USECONDS), None);
}

#[test]
fn user_fflag_ops() {
    assert_eq!(user_fflags(0b1100, note::FFAND | 0b0110), 0b0100);
    assert_eq!(user_fflags(0b1100, note::FFOR | 0b0011), 0b1111);
    assert_eq!(user_fflags(0b1100, note::FFCOPY | 0b0001), 0b0001);
    assert_eq!(user_fflags(0b1100, note::FFNOP | 0b0001), 0b1100);
    assert_eq!(user_fflags(0, note::FFCOPY | 0xffff_ffff & !note::FFCTRLMASK), 0x00ff_ffff);
}

// ---------------------------------------------------------------- the kqueue core

#[test]
fn read_level_and_clear() {
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::READ, ev::ADD, 0, 0), &tgt_fd(100)).unwrap();
    let mut p = Probe { active: true, data: 5, edge: 1, ..Default::default() };
    // level: reported every time
    assert_eq!(k.collect(8, 0, |_| p).len(), 1);
    assert_eq!(k.collect(8, 0, |_| p)[0].data, 5);
    // EV_CLEAR: only after the edge count moves
    k.apply(&kev(3, filt::READ, ev::ADD | ev::CLEAR, 0, 0), &tgt_fd(100)).unwrap();
    assert_eq!(k.collect(8, 0, |_| p).len(), 1);
    assert_eq!(k.collect(8, 0, |_| p).len(), 0);
    p.edge = 2;
    let e = k.collect(8, 0, |_| p);
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].flags & ev::CLEAR, ev::CLEAR);
    assert_eq!(e[0].udata, 0x1234);
}

#[test]
fn not_ready_and_eof() {
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::READ, ev::ADD, 0, 0), &tgt_fd(100)).unwrap();
    assert!(k.collect(8, 0, |_| Probe::default()).is_empty());
    let e = k.collect(8, 0, |_| Probe { eof: true, ..Default::default() });
    assert_eq!(e.len(), 1);
    assert_ne!(e[0].flags & ev::EOF, 0);
}

#[test]
fn low_water_mark() {
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::READ, ev::ADD, note::LOWAT, 10), &tgt_fd(100)).unwrap();
    assert!(k.collect(8, 0, |_| Probe { active: true, data: 4, ..Default::default() }).is_empty());
    assert_eq!(k.collect(8, 0, |_| Probe { active: true, data: 10, ..Default::default() }).len(), 1);
}

#[test]
fn oneshot_and_dispatch() {
    let mut k = KqCore::new();
    let p = Probe { active: true, data: 1, ..Default::default() };
    k.apply(&kev(4, filt::WRITE, ev::ADD | ev::ONESHOT, 0, 0), &tgt_fd(1)).unwrap();
    k.apply(&kev(5, filt::WRITE, ev::ADD | ev::DISPATCH, 0, 0), &tgt_fd(2)).unwrap();
    assert_eq!(k.collect(8, 0, |_| p).len(), 2);
    assert!(!k.notes.contains_key(&(4, filt::WRITE)));
    assert!(!k.notes[&(5, filt::WRITE)].enabled);
    assert!(k.collect(8, 0, |_| p).is_empty());
    k.apply(&kev(5, filt::WRITE, ev::ENABLE, 0, 0), &tgt_fd(2)).unwrap();
    assert_eq!(k.collect(8, 0, |_| p).len(), 1);
}

#[test]
fn disable_enable_delete() {
    let mut k = KqCore::new();
    let p = Probe { active: true, data: 1, ..Default::default() };
    k.apply(&kev(3, filt::READ, ev::ADD | ev::DISABLE, 0, 0), &tgt_fd(1)).unwrap();
    assert!(k.collect(8, 0, |_| p).is_empty());
    k.apply(&kev(3, filt::READ, ev::ENABLE, 0, 0), &tgt_fd(1)).unwrap();
    assert_eq!(k.collect(8, 0, |_| p).len(), 1);
    k.apply(&kev(3, filt::READ, ev::DELETE, 0, 0), &tgt_fd(1)).unwrap();
    assert_eq!(k.apply(&kev(3, filt::READ, ev::DELETE, 0, 0), &tgt_fd(1)), Err(err::ENOENT));
    assert_eq!(k.apply(&kev(3, filt::READ, ev::ENABLE, 0, 0), &tgt_fd(1)), Err(err::ENOENT));
}

#[test]
fn change_errors() {
    let mut k = KqCore::new();
    assert_eq!(k.apply(&kev(3, filt::READ, ev::ADD, 0, 0), &Target::default()), Err(err::EBADF));
    assert_eq!(k.apply(&kev(3, 99, ev::ADD, 0, 0), &tgt_fd(1)), Err(err::EINVAL));
    assert_eq!(k.apply(&kev(0, filt::SIGNAL, ev::ADD, 0, 0), &Target::default()), Err(err::EINVAL));
    assert_eq!(k.apply(&kev(1, filt::TIMER, ev::ADD, 0, -1), &Target::default()), Err(err::EINVAL));
    assert_eq!(k.apply(&kev(999, filt::PROC, ev::ADD, note::EXIT, 0), &Target::default()), Err(err::ESRCH));
    assert!(k.notes.is_empty());
    let e = error_event(&kev(3, filt::READ, ev::ADD, 0, 0), 9);
    assert_eq!((e.flags, e.data, e.udata), (ev::ERROR, 9, 0x1234));
}

#[test]
fn closed_descriptor_drops_knote() {
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::READ, ev::ADD, 0, 0), &tgt_fd(1)).unwrap();
    assert!(k.collect(8, 0, |_| Probe { gone: true, ..Default::default() }).is_empty());
    assert!(k.notes.is_empty());
    k.apply(&kev(3, filt::READ, ev::ADD, 0, 0), &tgt_fd(1)).unwrap();
    k.drop_fd(3, 2);
    assert_eq!(k.notes.len(), 1);
    k.drop_fd(3, 1);
    assert!(k.notes.is_empty());
}

#[test]
fn timers() {
    let mut k = KqCore::new();
    let t = Target { now: 1_000, ..Default::default() };
    k.apply(&kev(42, filt::TIMER, ev::ADD | ev::ONESHOT, 0, 50), &t).unwrap();
    k.apply(&kev(43, filt::TIMER, ev::ADD, note::USECONDS, 10), &t).unwrap();
    assert_eq!(k.next_deadline(), Some(11_000));
    assert!(k.collect(8, 5_000, |_| Probe::default()).is_empty());
    // the periodic one: 3 expiries by 35 us
    let e = k.collect(8, 35_000, |_| Probe::default());
    assert_eq!((e.len(), e[0].ident, e[0].data), (1, 43, 3));
    assert_eq!(k.next_deadline(), Some(41_000));
    let e = k.collect(8, 50_001_000, |_| Probe::default());
    assert_eq!(e.len(), 2);
    assert!(!k.notes.contains_key(&(42, filt::TIMER)));
    assert!(k.ready_without_probe(u64::MAX));
}

#[test]
fn timer_abstime() {
    let mut k = KqCore::new();
    // realtime = boot + 1e12; absolute 1e12 + 3e9 ns (in seconds: not whole, use ns)
    let t = Target { now: 1_000, rt_offset: 1_000_000_000_000, ..Default::default() };
    k.apply(&kev(1, filt::TIMER, ev::ADD, note::ABSTIME | note::NSECONDS, 1_003_000_001_000), &t).unwrap();
    assert_eq!(k.next_deadline(), Some(3_000_001_000));
    assert_eq!(k.collect(8, 3_000_001_000, |_| Probe::default()).len(), 1);
    assert!(k.notes.is_empty());
}

#[test]
fn user_events() {
    let mut k = KqCore::new();
    k.apply(&kev(7, filt::USER, ev::ADD | ev::CLEAR, 0, 0), &Target::default()).unwrap();
    assert!(k.collect(8, 0, |_| Probe::default()).is_empty());
    k.apply(&kev(7, filt::USER, 0, note::TRIGGER | note::FFCOPY | 0x5, 0), &Target::default()).unwrap();
    assert!(k.ready_without_probe(0));
    let e = k.collect(8, 0, |_| Probe::default());
    assert_eq!((e.len(), e[0].fflags), (1, 5));
    assert!(k.collect(8, 0, |_| Probe::default()).is_empty());
    // without EV_CLEAR the trigger stays
    k.apply(&kev(8, filt::USER, ev::ADD, note::TRIGGER, 0), &Target::default()).unwrap();
    assert_eq!(k.collect(8, 0, |_| Probe::default()).len(), 1);
    assert_eq!(k.collect(8, 0, |_| Probe::default()).len(), 1);
}

#[test]
fn signals_count_from_registration() {
    let mut k = KqCore::new();
    k.apply(&kev(30, filt::SIGNAL, ev::ADD, 0, 0), &Target { sig_count: 4, ..Default::default() }).unwrap();
    assert!(k.collect(8, 0, |_| Probe { data: 4, ..Default::default() }).is_empty());
    let e = k.collect(8, 0, |_| Probe { data: 7, ..Default::default() });
    assert_eq!((e.len(), e[0].data), (1, 3));
    assert!(k.collect(8, 0, |_| Probe { data: 7, ..Default::default() }).is_empty());
}

#[test]
fn proc_exit() {
    let mut k = KqCore::new();
    k.apply(&kev(55, filt::PROC, ev::ADD, note::EXIT, 0), &Target { proc_exists: true, ..Default::default() }).unwrap();
    assert!(k.collect(8, 0, |_| Probe::default()).is_empty());
    let e = k.collect(8, 0, |_| Probe { active: true, data: 7 << 8, ..Default::default() });
    assert_eq!(e.len(), 1);
    assert_eq!(e[0].fflags, note::EXIT);
    assert_eq!(e[0].data, 7 << 8);
    assert_eq!(e[0].flags & (ev::EOF | ev::ONESHOT), ev::EOF | ev::ONESHOT);
    assert!(k.notes.is_empty());
    assert!(k.needs_poll() == false);
}

#[test]
fn vnode_changes_and_knote() {
    assert_eq!(vnode_changes([10, 1, 1, 1], [20, 2, 1, 2]), note::EXTEND | note::WRITE);
    assert_eq!(vnode_changes([10, 1, 1, 1], [5, 2, 1, 2]), note::WRITE);
    assert_eq!(vnode_changes([10, 1, 1, 1], [10, 1, 1, 2]), note::ATTRIB);
    assert_eq!(vnode_changes([10, 1, 1, 1], [10, 1, 0, 2]), note::LINK | note::DELETE | note::ATTRIB);
    assert_eq!(vnode_changes([10, 1, 1, 1], [10, 1, 1, 1]), 0);
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::VNODE, ev::ADD | ev::CLEAR, note::WRITE | note::DELETE, 0), &tgt_fd(9)).unwrap();
    assert!(k.watches_vnodes() && !k.needs_poll()); // wave13 FC: polled only without notices (the kernel decides)
    let s = |v: [u64; 4]| Probe { vnode: v, ..Default::default() };
    assert!(k.collect(8, 0, |_| s([10, 1, 1, 1])).is_empty()); // primes
    let e = k.collect(8, 0, |_| s([20, 2, 1, 2]));
    assert_eq!(e[0].fflags, note::WRITE); // EXTEND not asked for
    assert!(k.collect(8, 0, |_| s([20, 2, 1, 2])).is_empty());
    assert_eq!(k.collect(8, 0, |_| s([20, 2, 0, 3]))[0].fflags, note::DELETE);
}

#[test]
fn collect_stops_at_max() {
    let mut k = KqCore::new();
    for fd in 0..5 {
        k.apply(&kev(fd, filt::READ, ev::ADD, 0, 0), &tgt_fd(fd as usize + 1)).unwrap();
    }
    assert_eq!(k.collect(3, 0, |_| Probe { active: true, data: 1, ..Default::default() }).len(), 3);
}

#[test]
fn keepudata_and_readd() {
    let mut k = KqCore::new();
    k.apply(&kev(3, filt::READ, ev::ADD, 0, 0), &tgt_fd(1)).unwrap();
    let mut c = kev(3, filt::READ, ev::ADD | ev::KEEPUDATA, 0, 0);
    c.udata = 99;
    k.apply(&c, &tgt_fd(1)).unwrap();
    assert_eq!(k.notes[&(3, filt::READ)].udata, 0x1234);
    c.flags = ev::ADD;
    k.apply(&c, &tgt_fd(1)).unwrap();
    assert_eq!(k.notes[&(3, filt::READ)].udata, 99);
}

// ---------------------------------------------------------------- socket constants, ioctl

#[test]
fn socket_constants() {
    assert_eq!(socket_domain(2), Some(2));
    assert_eq!(socket_domain(1), Some(1));
    assert_eq!(socket_domain(28), Some(10));
    assert_eq!(socket_domain(17), None);
    assert_eq!(domain_to_fbsd(10), 28);
    assert_eq!(sock_flags(1 | FBSD_SOCK_CLOEXEC | FBSD_SOCK_NONBLOCK), Some(1 | LINUX_SOCK_CLOEXEC | LINUX_SOCK_NONBLOCK));
    assert_eq!(sock_flags(2), Some(2));
    assert_eq!(sock_flags(0x4000_0000), None);
}

#[test]
fn ioctl_split() {
    assert_eq!(FIONREAD, 0x4004_667f);
    assert_eq!(FIONBIO, 0x8004_667e);
    assert_eq!(FIOCLEX, 0x2000_6601);
    assert_eq!(ioctl_route(FIONREAD), Ioctl::Linux(0x541B));
    assert_eq!(ioctl_route(FIONBIO | 0xffff_ffff_0000_0000), Ioctl::Linux(0x5421));
    assert_eq!(ioctl_route(FIOCLEX), Ioctl::Cloexec(true));
    assert_eq!(ioctl_route(FIONCLEX), Ioctl::Cloexec(false));
    assert_eq!(ioctl_route(FIODTYPE), Ioctl::Zero);
    // TIOCGETA _IOR('t', 19, struct termios) goes to the tty's owner unchanged
    assert_eq!(ioctl_route(fbsd_ioc(IOC_OUT, b't', 19, 44)), Ioctl::Pass);
    assert_eq!(fbsd_ioc(IOC_OUT, b't', 19, 44), 0x402c_7413);
}

// ---------------------------------------------------------------- lx-net's FreeBSD layouts

#[test]
fn sockopt_numbers() {
    assert_eq!(n::sockopt_in(0xffff, 0x4), (1, 2));
    assert_eq!(n::sockopt_in(0xffff, 0x1007), (1, 4));
    assert_eq!(n::sockopt_in(0xffff, 0x1006), (1, 20));
    assert_eq!(n::sockopt_in(0xffff, 0x800), (0xffff, 0x800));
    assert_eq!(n::sockopt_in(6, 1), (6, 1));
    assert_eq!(n::sockopt_in(6, 256), (6, 4));
    assert_eq!(n::sockopt_in(0, 3), (0, 1));
    assert_eq!(n::sockopt_in(41, 27), (41, 26));
    let (l, x) = n::sockopt_in(0xffff, 0x9999);
    assert_eq!(l, 1);
    assert!(x >= 0x7fff_0000);
    assert!(n::sockopt_in(132, 1).1 >= 0x7fff_0000);
}

#[test]
fn msg_flags() {
    assert_eq!(n::msg_in(0x80), 0x40); // DONTWAIT
    assert_eq!(n::msg_in(0x20000 | 0x2), 0x4002); // NOSIGNAL | PEEK
    assert_eq!(n::msg_in(0x40), 0x100); // WAITALL
    assert_eq!(n::msg_in(0x4000), 0x40); // NBIO
    assert_eq!(n::msg_out(0x20 | 0x8), 0x10 | 0x20); // TRUNC, CTRUNC
    let mut a = [3, 0, 0, 0x80, 0, 0];
    n::pre_args(2, 44, &mut a);
    assert_eq!(a[3], 0x40);
    let mut a = [3, 0xffff, 0x1008, 0, 0, 0];
    n::pre_args(2, 55, &mut a);
    assert_eq!((a[1], a[2]), (1, 3));
    let mut a = [3, 0xffff, 0x1008, 0, 0, 0];
    n::pre_args(0, 55, &mut a); // Linux: untouched
    assert_eq!((a[1], a[2]), (0xffff, 0x1008));
}

#[test]
fn sockaddrs() {
    // FreeBSD sockaddr_in6: len 28, family 28
    let mut f = vec![0u8; 28];
    f[0] = 28;
    f[1] = 28;
    f[2] = 0x1f;
    f[3] = 0x90;
    let l = n::sa_in(&f);
    assert_eq!(u16::from_le_bytes([l[0], l[1]]), 10);
    assert_eq!(&l[2..], &f[2..]);
    assert_eq!(n::sa_out(&l), f);
    // sockaddr_in
    let mut l4 = vec![0u8; 16];
    l4[0] = 2;
    l4[4..8].copy_from_slice(&[10, 0, 2, 2]);
    let f4 = n::sa_out(&l4);
    assert_eq!((f4[0], f4[1]), (16, 2));
    assert_eq!(n::sa_in(&f4), l4);
}

#[test]
fn msghdr_both_ways() {
    let mut f = vec![0u8; 48];
    f[0..8].copy_from_slice(&0x1000u64.to_le_bytes());
    f[8..12].copy_from_slice(&16u32.to_le_bytes());
    f[16..24].copy_from_slice(&0x2000u64.to_le_bytes());
    f[24..28].copy_from_slice(&3i32.to_le_bytes());
    f[32..40].copy_from_slice(&0x3000u64.to_le_bytes());
    f[40..44].copy_from_slice(&64u32.to_le_bytes());
    let l = n::msghdr_in(&f);
    assert_eq!(l.len(), 56);
    assert_eq!(u64::from_le_bytes(l[24..32].try_into().unwrap()), 3);
    assert_eq!(u64::from_le_bytes(l[40..48].try_into().unwrap()), 64);
    let mut l2 = l.clone();
    l2[48..52].copy_from_slice(&0x20u32.to_le_bytes()); // MSG_TRUNC
    let back = n::msghdr_out(&l2);
    assert_eq!(&back[..44], &f[..44]);
    assert_eq!(u32::from_le_bytes(back[44..48].try_into().unwrap()), 0x10);
}

#[test]
fn cmsg_conversion() {
    // Linux SO_TIMESTAMP: len 32, level 1, type 29, timeval
    let mut l = vec![0u8; 32];
    l[0..8].copy_from_slice(&32u64.to_le_bytes());
    l[8..12].copy_from_slice(&1u32.to_le_bytes());
    l[12..16].copy_from_slice(&29u32.to_le_bytes());
    l[16..24].copy_from_slice(&5u64.to_le_bytes());
    let f = n::cmsgs_out(&l);
    assert_eq!(f.len(), 32);
    assert_eq!(u32::from_le_bytes(f[0..4].try_into().unwrap()), 32);
    assert_eq!(u32::from_le_bytes(f[4..8].try_into().unwrap()), 0xffff);
    assert_eq!(u32::from_le_bytes(f[8..12].try_into().unwrap()), 2);
    assert_eq!(&f[16..], &l[16..]);
}

#[test]
fn errnos() {
    assert_eq!(n::errno_out(111), 61); // ECONNREFUSED
    assert_eq!(n::errno_out(115), 36); // EINPROGRESS
    assert_eq!(n::errno_out(11), 35); // EAGAIN
    assert_eq!(n::errno_out(110), 60); // ETIMEDOUT
    assert_eq!(n::errno_out(9999), 22);
}

fn ifs() -> Vec<n::IfInfo> {
    vec![
        n::IfInfo { index: 1, name: b"lo0", mac: None, flags: n::IFF_LOOP_UP, mtu: 16384, addr: Some(([127, 0, 0, 1], [255, 0, 0, 0], [127, 0, 0, 1])), traffic: (1, 2, 3, 4) },
        n::IfInfo { index: 2, name: b"em0", mac: Some([0x52, 0x54, 0, 0x12, 0x34, 0x56]), flags: n::IFF_ETHER_UP, mtu: 1500, addr: Some(([10, 0, 2, 15], [255, 255, 255, 0], [10, 0, 2, 255])), traffic: (5, 6, 7, 8) },
    ]
}

/// Walks routing messages the way FreeBSD's getifaddrs does.
fn walk(b: &[u8]) -> Vec<(u8, u16, usize)> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 4 <= b.len() {
        let len = u16::from_le_bytes([b[off], b[off + 1]]) as usize;
        assert!(len >= 20 && off + len <= b.len());
        assert_eq!(b[off + 2], 5); // RTM_VERSION
        out.push((b[off + 3], u16::from_le_bytes([b[off + 12], b[off + 13]]), len));
        off += len;
    }
    assert_eq!(off, b.len());
    out
}

#[test]
fn iflist_messages() {
    let b = n::iflist(&ifs(), false, 0);
    let m = walk(&b);
    assert_eq!(m.iter().map(|x| (x.0, x.1)).collect::<Vec<_>>(), vec![(0xe, 1), (0xc, 1), (0xe, 2), (0xc, 2)]);
    // if_msghdr: 168 bytes, then the sockaddr_dl
    let first = &b[..m[0].2];
    assert_eq!(u16::from_le_bytes([first[16 + 6], first[16 + 7]]), 152); // ifi_datalen
    let dl = &first[168..];
    assert_eq!(dl[1], 18); // AF_LINK
    assert_eq!(dl[5], 3); // "lo0"
    assert_eq!(&dl[8..11], b"lo0");
    // ifa_msghdr of em0: netmask, address, broadcast at 20
    let o = m[0].2 + m[1].2 + m[2].2;
    let a = &b[o..o + m[3].2];
    assert_eq!(i32::from_le_bytes(a[4..8].try_into().unwrap()), 0x4 | 0x20 | 0x80);
    assert_eq!(&a[20..22], &[16, 2]);
    assert_eq!(&a[24..28], &[255, 255, 255, 0]);
    assert_eq!(&a[36 + 4..36 + 8], &[10, 0, 2, 15]);
    assert_eq!(&a[52 + 4..52 + 8], &[10, 0, 2, 255]);
    // em0's link address after its name
    let o2 = m[0].2 + m[1].2;
    let dl2 = &b[o2 + 168..];
    assert_eq!((dl2[5], dl2[6]), (3, 6));
    assert_eq!(&dl2[11..17], &[0x52, 0x54, 0, 0x12, 0x34, 0x56]);
    // one interface only
    assert_eq!(walk(&n::iflist(&ifs(), false, 2)).len(), 2);
}

#[test]
fn iflistl_messages() {
    let b = n::iflist(&ifs(), true, 0);
    let m = walk(&b);
    assert_eq!(m.len(), 4);
    let first = &b[..m[0].2];
    assert_eq!(u16::from_le_bytes([first[16], first[17]]), 176); // ifm_len
    assert_eq!(u16::from_le_bytes([first[18], first[19]]), 24); // ifm_data_off
    assert_eq!(first[176 + 1], 18);
    let a = &b[m[0].2..m[0].2 + m[1].2];
    assert_eq!(u16::from_le_bytes([a[16], a[17]]), 176); // ifam_len
    assert_eq!(&a[176..178], &[16, 2]);
}

#[test]
fn route_dump() {
    let b = n::rtdump(&ifs(), [10, 0, 2, 2]);
    let mut off = 0;
    let mut dsts = Vec::new();
    while off < b.len() {
        let len = u16::from_le_bytes([b[off], b[off + 1]]) as usize;
        assert_eq!(b[off + 3], 4); // RTM_GET
        let flags = i32::from_le_bytes(b[off + 8..off + 12].try_into().unwrap());
        dsts.push((b[off + 152 + 4..off + 152 + 8].to_vec(), flags));
        off += len;
    }
    assert_eq!(dsts[0].0, vec![127, 0, 0, 1]);
    assert_eq!(dsts[1], (vec![0, 0, 0, 0], 0x1 | 0x2 | 0x800 | 0x40));
    assert_eq!(dsts[2].0, vec![10, 0, 2, 0]);
}

#[test]
fn sysctl_nodes() {
    let (i, gw) = (ifs(), [10, 0, 2, 2]);
    assert!(n::node(&[4, 17, 0, 0, 3, 0], &i, gw).unwrap().len() > 300);
    assert!(n::node(&[4, 17, 0, 28, 3, 0], &i, gw).unwrap().is_empty());
    assert_eq!(n::node(&[4, 17, 0, 0, 99, 0], &i, gw), Err(-22));
    assert_eq!(n::node(&[4, 2, 0, 0], &i, gw), Err(-2));
    let v = [1u8, 2, 3];
    assert_eq!(n::sysctl_cut(&v, 2), (&v[..2], -12));
    assert_eq!(n::sysctl_cut(&v, 9), (&v[..], 0));
}

// ---------------------------------------------------------------- FK's mmap plan, FN's fix

#[test]
fn guard_with_alignment() {
    use crate::personality::fbsd_xlat::{lmap, map, mmap_plan};
    // rtld: MAP_GUARD | MAP_ALIGNED_SUPER for a library of 2 MiB or more
    let p = mmap_plan(0, map::GUARD | map::ALIGNED_SUPER << map::ALIGNMENT_SHIFT, u64::MAX).unwrap();
    assert_eq!((p.prot, p.align), (0, 21));
    assert_eq!(p.flags & lmap::NORESERVE, lmap::NORESERVE);
    let p = mmap_plan(0, map::GUARD | 16 << map::ALIGNMENT_SHIFT, u64::MAX).unwrap();
    assert_eq!(p.align, 16);
    // a fixed reservation needs no alignment of ours
    assert_eq!(mmap_plan(0, map::GUARD | map::FIXED | map::ALIGNED_SUPER << map::ALIGNMENT_SHIFT, u64::MAX).unwrap().align, 0);
    assert!(mmap_plan(0, map::GUARD | 5 << map::ALIGNMENT_SHIFT, u64::MAX).is_err());
}

#[test]
fn poll_bits() {
    assert_eq!(poll_in(0x40), 0x41);
    assert_eq!(poll_in(0x4000 | 0x100 | 0x2000), 0x2000 | 0x200);
    assert_eq!(poll_out(0x1, 0x40), 0x40);
    assert_eq!(poll_out(0x1, 0x41), 0x41);
    assert_eq!(poll_out(0x2000 | 0x200 | 0x10, 0x4001), 0x4000 | 0x100 | 0x10);
}

#[test]
fn flock_layouts() {
    assert_eq!((lock_cmd(11), lock_cmd(12), lock_cmd(13), lock_cmd(5)), (Some(5), Some(6), Some(7), None));
    let mut f = [0u8; 32];
    f[0..8].copy_from_slice(&100i64.to_le_bytes());
    f[8..16].copy_from_slice(&5i64.to_le_bytes());
    f[16..20].copy_from_slice(&77i32.to_le_bytes());
    f[20..22].copy_from_slice(&3i16.to_le_bytes()); // F_WRLCK
    f[22..24].copy_from_slice(&1i16.to_le_bytes()); // SEEK_CUR
    let l = flock_in(&f).unwrap();
    assert_eq!(i16::from_le_bytes([l[0], l[1]]), 1); // Linux F_WRLCK
    assert_eq!(i16::from_le_bytes([l[2], l[3]]), 1);
    assert_eq!(i64::from_le_bytes(l[8..16].try_into().unwrap()), 100);
    assert_eq!(i64::from_le_bytes(l[16..24].try_into().unwrap()), 5);
    let back = flock_out(&l);
    assert_eq!(&back[..24], &f[..24]);
    let mut un = l;
    un[0..2].copy_from_slice(&2i16.to_le_bytes());
    assert_eq!(i16::from_le_bytes([flock_out(&un)[20], flock_out(&un)[21]]), 2);
    f[20] = 9;
    assert!(flock_in(&f).is_none());
}
