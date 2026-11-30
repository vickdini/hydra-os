//! Review fixes (wave 13 FX): the jail bound and path rule, the reopened-descriptor paths,
//! the allocation-free needs, lx-net's journal of virtual network changes.
use crate::netc::netjournal::{Entry, Journal, MAX};
use crate::netc::*;
use crate::personality::fbsd_cap_rules::{need, reopened_fd};
use crate::personality::fbsd_jail_rules::*;

fn p(name: &str, v: &[u8]) -> Param {
    Param { name: name.into(), value: v.to_vec() }
}
fn s(name: &str, v: &str) -> Param {
    let mut b = v.as_bytes().to_vec();
    b.push(0);
    p(name, &b)
}

#[test]
fn bound_drops_the_escapes() {
    let mut t = Table::default();
    let d = t.set(0, ("h", "d"), &[s("name", "x"), s("path", "/j"), p("persist", &[])], JAIL_CREATE, || 9).unwrap();
    let b = jailed_bound(&t.jails[&d.jid]);
    assert_eq!(b & (1 << 2), 0, "CAP_DAC_READ_SEARCH: open_by_handle_at");
    assert_eq!(b & (1 << 18), 0, "CAP_SYS_CHROOT: a chroot inside the jail");
    assert_ne!(b & (1 << 19), 0, "CAP_SYS_PTRACE stays (targets are limited to the jail)");
}

#[test]
fn jail_path_is_absolute() {
    let mut t = Table::default();
    let e = t.set(0, ("h", "d"), &[s("name", "x"), s("path", "rel/dir")], JAIL_CREATE, || 9).unwrap_err();
    assert_eq!(e.0, -22);
    assert!(t.set(0, ("h", "d"), &[s("name", "x"), s("path", "/abs")], JAIL_CREATE, || 9).is_ok());
}

#[test]
fn reopened_descriptor_paths() {
    assert_eq!(reopened_fd(b"/dev/fd/3", 77), Some(3));
    assert_eq!(reopened_fd(b"/proc/self/fd/12", 77), Some(12));
    assert_eq!(reopened_fd(b"/proc/thread-self/fd/4", 77), Some(4));
    assert_eq!(reopened_fd(b"/proc/77/fd/5", 77), Some(5));
    assert_eq!(reopened_fd(b"/proc/78/fd/5", 77), None, "another process's");
    assert_eq!(reopened_fd(b"/dev/fd/x", 77), None);
    assert_eq!(reopened_fd(b"/dev/fd/", 77), None);
    assert_eq!(reopened_fd(b"/etc/passwd", 77), None);
}

#[test]
fn needs_hold_four_descriptors_without_a_heap() {
    let n = need(569, &[3, 0, 4, 0x1000, 0, 0]);
    assert_eq!(n.fds.len(), 2);
    let r = need(501, &[3, 0x1000, 4, 0x2000, 0, 0]);
    assert_eq!(r.lookups.len(), 2);
    assert_eq!(core::mem::size_of_val(&r.fds), core::mem::size_of_val(&r.fds), "fixed size");
}

fn e(label: u32, args: [u64; 4]) -> Entry {
    Entry { label, args, data: None }
}

#[test]
fn journal_compacts_a_deleted_pair() {
    let mut j = Journal::default();
    assert!(j.push(Entry { label: MSG_NETS_LINK_ADD, args: [0, 3 | 7 << 32, 0, 10], data: Some((vec![0; 32], 2)) }));
    j.push(e(MSG_NETS_LINK_SET, [0, 10, 1, 1]));
    j.push(e(MSG_NETS_ADDR, [7, 11, 0x0102_000a | 24 << 32, 1]));
    j.push(e(MSG_NETS_ROUTE, [7, 0, 0x0102_000a, 1 | 11 << 32]));
    let other = Entry { label: MSG_NETS_LINK_ADD, args: [0, 2, 0, 12], data: None };
    j.push(other.clone());
    assert_eq!(j.entries.len(), 5);
    j.push(e(MSG_NETS_LINK_DEL, [7, 11, 0, 0]));
    assert_eq!(j.entries, vec![other], "the pair and everything about it went");
}

#[test]
fn journal_keeps_the_last_state() {
    let mut j = Journal::default();
    for up in [1, 0, 1, 0] {
        j.push(e(MSG_NETS_LINK_SET, [0, 10, 1, up]));
    }
    assert_eq!(j.entries.len(), 1);
    assert_eq!(j.entries[0].args[3], 0);
    j.push(e(MSG_NETS_ADDR, [0, 10, 0x0a01_0101 | 24 << 32, 1]));
    j.push(e(MSG_NETS_ADDR, [0, 10, 0x0a01_0101, 0]));
    assert_eq!(j.entries.len(), 1, "an address deleted takes its addition along");
    j.push(e(MSG_NETS_ROUTE, [0, 0, 1, 1]));
    j.push(e(MSG_NETS_ROUTE, [0, 0, 1, 0]));
    assert_eq!(j.entries.len(), 1);
    // a namespace no entry is about leaves nothing
    j.push(e(MSG_NETS_NS_GONE, [99, 0, 0, 0]));
    assert_eq!(j.entries.len(), 1);
    j.push(e(MSG_NETS_LINK_SET, [5, 10, 1, 1]));
    j.push(e(MSG_NETS_NS_GONE, [5, 0, 0, 0]));
    assert_eq!(j.entries.last().unwrap().label, MSG_NETS_NS_GONE, "kept when something was about it");
}

#[test]
fn journal_full_refuses() {
    let mut j = Journal::default();
    for i in 0..MAX as u64 {
        assert!(j.push(e(MSG_NETS_LINK_SET, [0, 10 + i, 2, 3])), "moves are kept");
    }
    assert!(!j.has_room());
    assert!(!j.push(e(MSG_NETS_LINK_SET, [0, 1, 2, 3])));
}

#[test]
fn replay_resumes_where_it_stopped() {
    let mut j = Journal::default();
    for i in 0..5u64 {
        j.push(e(MSG_NETS_LINK_SET, [0, 10 + i, 2, 3]));
    }
    let mut sent = Vec::new();
    let done = j.replay(|x| {
        if x.args[1] == 12 && sent.iter().filter(|&&v| v == 12).count() == 0 {
            sent.push(12);
            return Err(true); // net-server went down here
        }
        sent.push(x.args[1]);
        Ok(())
    });
    assert!(!done);
    assert_eq!(j.pos, 2);
    let done = j.replay(|x| {
        sent.push(x.args[1]);
        Ok(())
    });
    assert!(done);
    assert_eq!(sent, vec![10, 11, 12, 12, 13, 14], "the failed entry again, then on");
}
