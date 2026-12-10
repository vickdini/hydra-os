//! Review round 1 of w16-s: the fixes' rules.

use crate::fdslots::{Slots, CHUNK};
use crate::pidview::PidSpaces;
use crate::protocol::*;

const CAP_NET_BIND_SERVICE: u64 = 1 << 10;
const CAP_NET_ADMIN: u64 = 1 << 12;
const CAP_SYS_ADMIN: u64 = 1 << 21;

// ---- finding 1 and 2: network capabilities held through a user namespace ----

#[test]
fn nscaps_hold_over_the_own_namespace_only() {
    let caps = CAP_NET_ADMIN | CAP_NET_BIND_SERVICE | CAP_SYS_ADMIN;
    // a process of the first user namespace (no flag): everywhere
    assert_eq!(nscaps_over(caps, 0, 0, 0), caps);
    assert_eq!(nscaps_over(caps, 0, 3, 0), caps);
    // unshare(USER|NET): over its own namespace 5
    assert_eq!(nscaps_over(caps, LX_OBJ_FLAGS_NSCAPS, 5, 5), caps);
    // not over the first namespace (a socket made before unshare, or passed by SCM_RIGHTS;
    // RTM_NEWLINK with IFLA_NET_NS_PID of a host process)
    assert_eq!(nscaps_over(caps, LX_OBJ_FLAGS_NSCAPS, 5, 0), CAP_SYS_ADMIN);
    // nor over another namespace
    assert_eq!(nscaps_over(caps, LX_OBJ_FLAGS_NSCAPS, 5, 6) & (CAP_NET_ADMIN | CAP_NET_BIND_SERVICE), 0);
}

#[test]
fn nscaps_flag_is_its_own_bit() {
    for other in [LX_OBJ_FLAGS_NETNS, LX_OBJ_FLAGS_KBUF, LX_OBJ_FLAGS_AT1, LX_OBJ_FLAGS_VFSCTX] {
        assert_eq!(LX_OBJ_FLAGS_NSCAPS & other, 0);
    }
}

// ---- finding 7 and 8: the call's own process number and its PID-namespace flag ----

#[test]
fn own_pid_and_pid_ns_flag() {
    let mut c = LxCall::EMPTY;
    c.tgid = 700;
    // not filled: the system-wide id
    assert_eq!((c.own_pid(), c.in_pid_ns()), (700, false));
    // first namespace: the same, no flag
    c.vtgid = 700;
    assert_eq!((c.own_pid(), c.in_pid_ns()), (700, false));
    // in a namespace: its number there, flagged
    c.vtgid = 2 | LX_VTGID_PIDNS;
    assert_eq!((c.own_pid(), c.in_pid_ns()), (2, true));
    // its init
    c.vtgid = 1 | LX_VTGID_PIDNS;
    assert_eq!((c.own_pid(), c.in_pid_ns()), (1, true));
}

#[test]
fn own_in_ns_tells_namespace_members() {
    let mut v = PidSpaces::new();
    v.add(500, &[500]);
    v.add(501, &[500]);
    assert_eq!(v.own_in_ns(500), Some(1));
    assert_eq!(v.own_in_ns(501), Some(2));
    // a process of the first namespace
    assert_eq!(v.own_in_ns(42), None);
    assert_eq!(v.own(42), 42);
}

// ---- finding 3: the descriptor table's chunked slots ----

#[test]
fn slots_lowest_free_and_reuse() {
    let mut s: Slots<u32> = Slots::new();
    for want in 0..200usize {
        assert_eq!(s.alloc(0, 1024, want as u32), Ok(want));
    }
    assert_eq!(s.open(), 200);
    // a hole is found first
    assert_eq!(s.take(70), Some(70));
    assert_eq!(s.take(5), Some(5));
    assert_eq!(s.alloc(0, 1024, 9), Ok(5));
    assert_eq!(s.alloc(0, 1024, 9), Ok(70));
    assert_eq!(s.alloc(0, 1024, 9), Ok(200));
    // F_DUPFD's minimum
    assert_eq!(s.alloc(150, 1024, 9), Ok(201));
    assert_eq!(s.alloc(1000, 1024, 9), Ok(1000));
    // and the hint still finds the low end
    assert_eq!(s.take(3), Some(3));
    assert_eq!(s.alloc(0, 1024, 9), Ok(3));
    assert_eq!(s.alloc(0, 1024, 9), Ok(202));
}

#[test]
fn slots_limit_is_emfile() {
    let mut s: Slots<u8> = Slots::new();
    for i in 0..3 {
        assert_eq!(s.alloc(0, 3, 0), Ok(i));
    }
    assert_eq!(s.alloc(0, 3, 7), Err(7));
    assert_eq!(s.lowest_free(0, 3), None);
    assert_eq!(s.lowest_free(5, 3), None);
}

#[test]
fn slots_high_descriptor_costs_one_chunk() {
    let mut s: Slots<[u8; 96]> = Slots::new();
    for i in 0..3 {
        s.set(i, Some([0; 96]));
    }
    // dup2(0, 524287)
    s.set(524_287, Some([1; 96]));
    assert_eq!(s.chunks_made(), 2);
    assert_eq!(s.len(), 524_288);
    assert_eq!(s.indices(), [0, 1, 2, 524_287]);
    // fork's copy copies two chunks, not half a million slots
    let child = s.clone();
    assert_eq!(child.chunks_made(), 2);
    assert_eq!(child.get(524_287).map(|d| d[0]), Some(1));
    // closing it gives the slots back
    assert!(s.take(524_287).is_some());
    assert_eq!(s.chunks_made(), 1);
    assert_eq!(s.len(), CHUNK);
}

#[test]
fn slots_cloexec_follows_the_slot() {
    let mut s: Slots<u8> = Slots::new();
    s.set(4, Some(1));
    s.set_cloexec(4, true);
    assert!(s.cloexec(4));
    // an empty slot has none, and a new descriptor in a slot starts without
    s.set_cloexec(9, true);
    assert!(!s.cloexec(9));
    assert_eq!(s.set(4, Some(2)), Some(1));
    assert!(!s.cloexec(4));
    s.set_cloexec(4, true);
    assert_eq!(s.take(4), Some(2));
    assert!(!s.cloexec(4));
    s.set(4, Some(3));
    assert!(!s.cloexec(4));
}

#[test]
fn slots_fill_is_linear() {
    // filling the whole default hard limit: every allocation starts at the hint
    let mut s: Slots<u32> = Slots::new();
    let n = 524_288usize;
    for i in 0..n {
        assert_eq!(s.alloc(0, n, i as u32), Ok(i));
    }
    assert_eq!(s.alloc(0, n, 0), Err(0));
    assert_eq!(s.open(), n);
    // and a hole far down is found again
    s.take(12_345);
    assert_eq!(s.alloc(0, n, 0), Ok(12_345));
}
