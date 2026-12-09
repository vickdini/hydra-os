//! Group O's host tests (wave15 GO): the Mach message parser and trailer, the rights tables
//! (names per task, checks on every call, notifications, exit cleanup), semaphores, the
//! queue and byte limits, and the proc_regionfilename record.

use crate::ipc::*;
use crate::mach_msg as mm;
use crate::mach_msg::{kr, next, Desc, Header, SenderIds};

fn who(t: u64) -> Caller {
    Caller { tgid: t, tid: t * 10, ids: SenderIds { uid: 501, euid: 501, gid: 20, egid: 20, pid: t as u32 } }
}

fn thread(t: u64, tid: u64) -> Caller {
    Caller { tid, ..who(t) }
}

/// A message's bytes: header, (descriptor count, descriptors), inline data.
fn bytes(remote: u32, rd: u8, local: u32, ld: u8, id: i32, descs: &[Desc], inline: &[u8]) -> Vec<u8> {
    let complex = !descs.is_empty();
    let mut body = Vec::new();
    if complex {
        body.extend_from_slice(&(descs.len() as u32).to_le_bytes());
        for d in descs {
            body.extend_from_slice(&d.bytes());
        }
    }
    body.extend_from_slice(inline);
    let h = Header { bits: mm::bits(rd, ld, complex), size: (mm::HEADER + body.len()) as u32, remote, local, voucher: 0, id };
    let mut v = h.bytes().to_vec();
    v.extend_from_slice(&body);
    v
}

/// Parsed into what `main.rs` hands to [`Ipc::send`] (no out-of-line data).
fn sent(b: &[u8]) -> Sent {
    let (header, body) = mm::parse(b).expect("parses");
    Sent { header, descs: body.descs, inline: body.inline, ool: Vec::new(), ool_names: Vec::new(), option: mm::SEND_MSG }
}

fn send(ipc: &mut Ipc, c: &Caller, b: &[u8]) -> Result<Option<Box<Sent>>, i64> {
    ipc.send(c, sent(b))
}

/// A receive that must find a message (no out-of-line regions).
fn recv(ipc: &mut Ipc, c: &Caller, name: u32) -> Vec<u8> {
    match ipc.receive(c, name, mm::RCV_MSG, 4096, None, false) {
        Rcv::Done(d) => d.bytes,
        other => panic!("receive on {name:#x}: {other:?}"),
    }
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}

/// A new receive right with a send right made on it.
fn port_with_send(ipc: &mut Ipc, c: &Caller) -> u32 {
    let n = ipc.allocate(c, mm::RIGHT_RECEIVE).unwrap();
    assert_eq!(ipc.insert_right(c, n, n, mm::MAKE_SEND), kr::SUCCESS);
    n
}

/// A MIG request on the task port; the reply comes to a reply port: its bytes.
fn task_call(ipc: &mut Ipc, c: &Caller, id: i32, descs: &[Desc], words: &[u32]) -> Vec<u8> {
    let reply = ipc.reply_port(c);
    let mut inline = mm::NDR.to_vec();
    for w in words {
        inline.extend_from_slice(&w.to_le_bytes());
    }
    let b = bytes(mm::TASK_SELF, mm::COPY_SEND, reply, mm::MAKE_SEND_ONCE, id, descs, &inline);
    assert!(matches!(send(ipc, c, &b), Ok(None)));
    let r = recv(ipc, c, reply);
    assert_eq!(ipc.mod_refs(c, reply, mm::RIGHT_RECEIVE, -1), kr::SUCCESS);
    r
}

fn sem_create(ipc: &mut Ipc, c: &Caller, value: u32) -> Result<u32, i64> {
    let r = task_call(ipc, c, 3418, &[], &[0, value]);
    let h = Header::parse(&r).unwrap();
    assert_eq!(h.id, 3518);
    if h.complex() {
        Ok(u32_at(&r, 28))
    } else {
        Err(u32_at(&r, 32) as i32 as i64)
    }
}

// ----------------------------------------------------------------------
// The parser
// ----------------------------------------------------------------------

#[test]
fn parse_rejects_bad_sizes() {
    assert_eq!(mm::parse(&[0u8; 20]).unwrap_err(), kr::SEND_MSG_TOO_SMALL);
    assert_eq!(mm::parse(&[0u8; 26]).unwrap_err(), kr::SEND_MSG_TOO_SMALL);
    assert_eq!(mm::parse(&vec![0u8; mm::MSG_MAX + 4]).unwrap_err(), kr::SEND_TOO_LARGE);
    let (h, b) = mm::parse(&bytes(0x10B, mm::COPY_SEND, 0, 0, 7, &[], &[1, 2, 3, 4])).unwrap();
    assert_eq!((h.id, h.remote, h.complex()), (7, 0x10B, false));
    assert_eq!(b.inline, vec![1, 2, 3, 4]);
}

#[test]
fn parse_complex_bounds() {
    let descs = [Desc::Port { name: 0x20B, disp: mm::MAKE_SEND }, Desc::Ool { addr: 0x1000, size: 100, dealloc: false, copy: 1, volatile: false }];
    let b = bytes(0x10B, mm::COPY_SEND, 0, 0, 1, &descs, &[9, 9, 9, 9]);
    let (h, body) = mm::parse(&b).unwrap();
    assert!(h.complex());
    assert_eq!(body.descs, descs.to_vec());
    assert_eq!(body.inline, vec![9, 9, 9, 9]);
    // a count beyond the message
    let mut t = b.clone();
    t[24..28].copy_from_slice(&3u32.to_le_bytes());
    assert!(mm::parse(&t).is_err());
    // more descriptors than allowed
    let mut t = bytes(0x10B, mm::COPY_SEND, 0, 0, 1, &[Desc::Port { name: 0, disp: mm::COPY_SEND }], &[]);
    t[24..28].copy_from_slice(&((mm::DESC_MAX + 1) as u32).to_le_bytes());
    assert!(mm::parse(&t).is_err());
    // the count word missing
    let mut t = bytes(0x10B, mm::COPY_SEND, 0, 0, 1, &[], &[]);
    t[0..4].copy_from_slice(&mm::bits(mm::COPY_SEND, 0, true).to_le_bytes());
    assert!(mm::parse(&t).is_err());
    // out-of-line regions over the limits
    let big = Desc::Ool { addr: 0, size: (mm::OOL_MAX + 1) as u32, dealloc: false, copy: 1, volatile: false };
    assert!(mm::parse(&bytes(0x10B, mm::COPY_SEND, 0, 0, 1, &[big], &[])).is_err());
    let half = Desc::Ool { addr: 0, size: mm::OOL_MAX as u32, dealloc: false, copy: 1, volatile: false };
    assert!(mm::parse(&bytes(0x10B, mm::COPY_SEND, 0, 0, 1, &[half.clone(), half.clone(), half], &[])).is_err());
    let ports = Desc::OolPorts { addr: 0, count: mm::OOL_PORTS_MAX + 1, disp: mm::COPY_SEND, dealloc: false, copy: 1 };
    assert!(mm::parse(&bytes(0x10B, mm::COPY_SEND, 0, 0, 1, &[ports], &[])).is_err());
}

#[test]
fn parse_never_panics_on_noise() {
    let mut x: u32 = 0x1234_5678;
    for len in (28..400).step_by(4) {
        for _ in 0..20 {
            let mut v = vec![0u8; len];
            for b in v.iter_mut() {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                *b = x as u8;
            }
            if x & 1 == 1 {
                v[0..4].copy_from_slice(&mm::bits(mm::COPY_SEND, 0, true).to_le_bytes());
                v[24..28].copy_from_slice(&(x % 8).to_le_bytes());
            }
            let _ = mm::parse(&v);
        }
    }
}

#[test]
fn ool_layout_and_trailer() {
    assert_eq!(mm::ool_layout(&[1, 4096, 4097, 0]), (4, vec![0, 4096, 8192, 16384]));
    assert_eq!(mm::trailer_size(0), 8);
    assert_eq!(mm::trailer_size(3 << 24), 52);
    assert_eq!(mm::trailer_size(7 << 24), 68);
    assert!(!mm::trailer_type_ok(1 << 28));
    let ids = SenderIds { uid: 1, euid: 2, gid: 3, egid: 4, pid: 99 };
    let t = mm::trailer(52, 5, &ids, 0xAB);
    assert_eq!(t.len(), 52);
    assert_eq!((u32_at(&t, 4), u32_at(&t, 8), u32_at(&t, 12), u32_at(&t, 16)), (52, 5, 2, 4));
    assert_eq!(u32_at(&t, 20 + 5 * 4), 99);
    assert_eq!(mm::trailer(60, 0, &ids, 0xAB)[52], 0xAB);
}

#[test]
fn reserved_names() {
    for n in [mm::TASK_SELF, mm::HOST_SELF, mm::CLOCK_SYSTEM, mm::CLOCK_CALENDAR, 77 << 8 | 7] {
        assert!(mm::reserved_name(n));
    }
    assert!(!mm::reserved_name(0x10B));
    assert!(mm::server_task_request(3204) && mm::server_task_request(3418) && !mm::server_task_request(3402));
}

// ----------------------------------------------------------------------
// The rights tables
// ----------------------------------------------------------------------

#[test]
fn self_message_round_trip() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = port_with_send(&mut ipc, &c);
    assert_eq!(p & 0xFF, 0x0B);
    assert_eq!(ipc.port_type(&c, p).unwrap(), mm::port_type(mm::RIGHT_SEND) | mm::port_type(mm::RIGHT_RECEIVE));
    assert!(matches!(send(&mut ipc, &c, &bytes(p, mm::COPY_SEND, 0, 0, 1234, &[], b"hello..!")), Ok(None)));
    let r = recv(&mut ipc, &c, p);
    let h = Header::parse(&r).unwrap();
    assert_eq!((h.id, h.local, h.remote, h.size), (1234, p, 0, 32));
    assert_eq!(&r[24..32], b"hello..!");
    assert_eq!(ipc.get_refs(&c, p, mm::RIGHT_SEND).unwrap(), 1);
    // empty: no wait asked
    assert!(matches!(ipc.receive(&c, p, mm::RCV_MSG, 4096, None, false), Rcv::Answer(kr::RCV_TIMED_OUT, None)));
}

#[test]
fn names_are_per_task() {
    let mut ipc = Ipc::new();
    let (a, b) = (who(1), who(2));
    let p = port_with_send(&mut ipc, &a);
    // the same number in another space names nothing there
    assert_eq!(send(&mut ipc, &b, &bytes(p, mm::COPY_SEND, 0, 0, 1, &[], &[])).unwrap_err(), kr::SEND_INVALID_DEST);
    assert!(matches!(ipc.receive(&b, p, mm::RCV_MSG, 4096, None, false), Rcv::Answer(kr::RCV_INVALID_NAME, None)));
    assert_eq!(ipc.port_type(&b, p).unwrap_err(), kr::INVALID_NAME);
    assert_ne!(ipc.mod_refs(&b, p, mm::RIGHT_RECEIVE, -1), kr::SUCCESS);
    assert_ne!(ipc.insert_right(&b, p, p, mm::MAKE_SEND), kr::SUCCESS);
    // guessed and reserved names
    assert_eq!(send(&mut ipc, &a, &bytes(0x7770B, mm::COPY_SEND, 0, 0, 1, &[], &[])).unwrap_err(), kr::SEND_INVALID_DEST);
    assert_eq!(send(&mut ipc, &a, &bytes(mm::HOST_SELF, mm::COPY_SEND, 0, 0, 1, &[], &[])).unwrap_err(), kr::SEND_INVALID_DEST);
    // making a send right needs the receive right
    let q = ipc.allocate(&a, mm::RIGHT_RECEIVE).unwrap();
    assert!(matches!(send(&mut ipc, &a, &bytes(q, mm::MAKE_SEND, 0, 0, 1, &[], &[])), Ok(None)));
    assert_eq!(send(&mut ipc, &b, &bytes(q, mm::MAKE_SEND, 0, 0, 1, &[], &[])).unwrap_err(), kr::SEND_INVALID_DEST);
    assert_eq!(ipc.port_type(&b, q).unwrap_err(), kr::INVALID_NAME);
}

#[test]
fn failed_send_keeps_rights() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = port_with_send(&mut ipc, &c);
    let q = port_with_send(&mut ipc, &c);
    // a port descriptor that names nothing: nothing moves, the destination's right stays
    let bad = bytes(q, mm::MOVE_SEND, 0, 0, 1, &[Desc::Port { name: p, disp: mm::MOVE_SEND }, Desc::Port { name: 0x9990B, disp: mm::COPY_SEND }], &[]);
    assert!(send(&mut ipc, &c, &bad).is_err());
    assert_eq!(ipc.get_refs(&c, q, mm::RIGHT_SEND).unwrap(), 1);
    assert_eq!(ipc.get_refs(&c, p, mm::RIGHT_SEND).unwrap(), 1);
    // moving the same send right twice needs two references
    let twice = bytes(q, mm::COPY_SEND, 0, 0, 1, &[Desc::Port { name: p, disp: mm::MOVE_SEND }, Desc::Port { name: p, disp: mm::MOVE_SEND }], &[]);
    assert!(send(&mut ipc, &c, &twice).is_err());
    assert_eq!(ipc.get_refs(&c, p, mm::RIGHT_SEND).unwrap(), 1);
    // a receive right sent in a message to itself
    let selfr = bytes(p, mm::COPY_SEND, 0, 0, 1, &[Desc::Port { name: p, disp: mm::MOVE_RECEIVE }], &[]);
    assert_eq!(send(&mut ipc, &c, &selfr).unwrap_err(), kr::SEND_INVALID_RIGHT);
    assert_eq!(ipc.counts().msgs, 0);
}

#[test]
fn port_moves_between_tasks_only_in_messages() {
    let mut ipc = Ipc::new();
    let (parent, child) = (who(1), who(2));
    // bootstrap: the parent's special port, inherited by fork
    let boot = port_with_send(&mut ipc, &parent);
    let r = task_call(&mut ipc, &parent, 3410, &[Desc::Port { name: boot, disp: mm::COPY_SEND }], &[4]);
    assert_eq!(u32_at(&r, 32), 0);
    ipc.fork(1, 2);
    let r = task_call(&mut ipc, &child, 3409, &[], &[4]);
    let cboot = u32_at(&r, 28);
    assert_ne!(cboot, 0);
    // the child sends a send right of its own port
    let mine = ipc.allocate(&child, mm::RIGHT_RECEIVE).unwrap();
    let m = bytes(cboot, mm::COPY_SEND, 0, 0, 55, &[Desc::Port { name: mine, disp: mm::MAKE_SEND }], &[]);
    assert!(matches!(send(&mut ipc, &child, &m), Ok(None)));
    let r = recv(&mut ipc, &parent, boot);
    assert_eq!(Header::parse(&r).unwrap().id, 55);
    let got = u32_at(&r, 28);
    assert_eq!(ipc.port_type(&parent, got).unwrap(), mm::port_type(mm::RIGHT_SEND));
    // the parent can send to it, the child receives it
    assert!(matches!(send(&mut ipc, &parent, &bytes(got, mm::COPY_SEND, 0, 0, 56, &[], &[])), Ok(None)));
    assert_eq!(Header::parse(&recv(&mut ipc, &child, mine)).unwrap().id, 56);
    // dead-name notification when the child ends
    let note = ipc.allocate(&parent, mm::RIGHT_RECEIVE).unwrap();
    assert_eq!(ipc.request_notification(&parent, got, mm::NOTIFY_DEAD_NAME, 0, note, mm::MAKE_SEND_ONCE), Ok(0));
    ipc.drop_space(2);
    let r = recv(&mut ipc, &parent, note);
    assert_eq!(Header::parse(&r).unwrap().id, mm::NOTIFY_DEAD_NAME);
    assert_eq!(u32_at(&r, 32), got);
    let t = ipc.port_type(&parent, got).unwrap();
    assert_ne!(t & mm::port_type(mm::RIGHT_DEAD_NAME), 0);
    assert_eq!(send(&mut ipc, &parent, &bytes(got, mm::COPY_SEND, 0, 0, 1, &[], &[])).unwrap_err(), kr::SEND_INVALID_DEST);
}

#[test]
fn no_senders_notification() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = port_with_send(&mut ipc, &c);
    let note = ipc.allocate(&c, mm::RIGHT_RECEIVE).unwrap();
    assert_eq!(ipc.request_notification(&c, p, mm::NOTIFY_NO_SENDERS, 1, note, mm::MAKE_SEND_ONCE), Ok(0));
    assert!(matches!(ipc.receive(&c, note, mm::RCV_MSG, 4096, None, false), Rcv::Answer(kr::RCV_TIMED_OUT, None)));
    assert_eq!(ipc.mod_refs(&c, p, mm::RIGHT_SEND, -1), kr::SUCCESS);
    assert_eq!(Header::parse(&recv(&mut ipc, &c, note)).unwrap().id, mm::NOTIFY_NO_SENDERS);
}

#[test]
fn send_once_right_used_once() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = ipc.allocate(&c, mm::RIGHT_RECEIVE).unwrap();
    let q = port_with_send(&mut ipc, &c);
    // the reply right: a send-once right made on p
    assert!(matches!(send(&mut ipc, &c, &bytes(q, mm::COPY_SEND, p, mm::MAKE_SEND_ONCE, 1, &[], &[])), Ok(None)));
    let r = recv(&mut ipc, &c, q);
    let so = Header::parse(&r).unwrap().remote;
    assert_eq!(ipc.port_type(&c, so).unwrap() & mm::port_type(mm::RIGHT_SEND_ONCE), mm::port_type(mm::RIGHT_SEND_ONCE));
    assert!(matches!(send(&mut ipc, &c, &bytes(so, mm::MOVE_SEND_ONCE, 0, 0, 2, &[], &[])), Ok(None)));
    assert_eq!(send(&mut ipc, &c, &bytes(so, mm::MOVE_SEND_ONCE, 0, 0, 3, &[], &[])).unwrap_err(), kr::SEND_INVALID_DEST);
    assert_eq!(Header::parse(&recv(&mut ipc, &c, p)).unwrap().id, 2);
}

#[test]
fn port_sets() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let set = ipc.allocate(&c, mm::RIGHT_PORT_SET).unwrap();
    let a = port_with_send(&mut ipc, &c);
    let b = port_with_send(&mut ipc, &c);
    assert_eq!(ipc.insert_member(&c, a, set), kr::SUCCESS);
    assert_eq!(ipc.insert_member(&c, b, set), kr::SUCCESS);
    assert!(matches!(ipc.receive(&c, a, mm::RCV_MSG, 4096, None, false), Rcv::Answer(kr::RCV_IN_SET, None)));
    assert!(matches!(send(&mut ipc, &c, &bytes(b, mm::COPY_SEND, 0, 0, 9, &[], &[])), Ok(None)));
    let r = recv(&mut ipc, &c, set);
    assert_eq!(Header::parse(&r).unwrap().local, b);
    assert_eq!(ipc.extract_member(&c, a, set), kr::SUCCESS);
    assert_ne!(ipc.extract_member(&c, a, set), kr::SUCCESS);
}

#[test]
fn waiting_receiver_is_fed_and_staged() {
    let mut ipc = Ipc::new();
    let (c, t2) = (who(1), thread(1, 11));
    let p = port_with_send(&mut ipc, &c);
    assert!(matches!(ipc.receive(&t2, p, mm::RCV_MSG, 4096, None, true), Rcv::Wait));
    ipc.wait_receive(9, &t2, p, None);
    assert_eq!(ipc.counts().waiters, 1);
    assert!(matches!(send(&mut ipc, &c, &bytes(p, mm::COPY_SEND, 0, 0, 77, &[], &[])), Ok(None)));
    assert_eq!(ipc.take_effects(), vec![Effect::Complete(9, next::RCV_READY, Some((1, 11)))]);
    assert_eq!(ipc.counts().staged, 1);
    // the kernel asks again: the staged message is this thread's
    assert_eq!(Header::parse(&recv(&mut ipc, &t2, p)).unwrap().id, 77);
    assert_eq!(ipc.counts().staged, 0);
}

#[test]
fn unstage_puts_message_back() {
    let mut ipc = Ipc::new();
    let (c, t2) = (who(1), thread(1, 11));
    let p = port_with_send(&mut ipc, &c);
    ipc.wait_receive(9, &t2, p, None);
    assert!(matches!(send(&mut ipc, &c, &bytes(p, mm::COPY_SEND, 0, 0, 77, &[], &[])), Ok(None)));
    ipc.take_effects();
    ipc.unstage((1, 11));
    assert_eq!(ipc.counts().staged, 0);
    assert_eq!(Header::parse(&recv(&mut ipc, &c, p)).unwrap().id, 77);
}

#[test]
fn timeouts_and_interrupts() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = port_with_send(&mut ipc, &c);
    ipc.wait_receive(1, &c, p, Some(1000));
    ipc.wait_receive(2, &thread(1, 12), p, None);
    assert_eq!(ipc.next_deadline(), Some(1000));
    ipc.expire(999);
    assert!(ipc.take_effects().is_empty());
    ipc.expire(1000);
    assert_eq!(ipc.take_effects(), vec![Effect::Complete(1, kr::RCV_TIMED_OUT, None)]);
    ipc.interrupt(2);
    assert_eq!(ipc.take_effects(), vec![Effect::Complete(2, kr::RCV_INTERRUPTED, None)]);
    assert_eq!(ipc.counts().waiters, 0);
}

#[test]
fn receiver_sees_port_die() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = port_with_send(&mut ipc, &c);
    ipc.wait_receive(4, &thread(1, 12), p, None);
    assert_eq!(ipc.mod_refs(&c, p, mm::RIGHT_RECEIVE, -1), kr::SUCCESS);
    assert_eq!(ipc.take_effects(), vec![Effect::Complete(4, kr::RCV_PORT_DIED, None)]);
}

#[test]
fn queue_limit_and_waiting_sender() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = port_with_send(&mut ipc, &c);
    for i in 0..QLIMIT_DEFAULT {
        assert!(matches!(send(&mut ipc, &c, &bytes(p, mm::COPY_SEND, 0, 0, i as i32, &[], &[])), Ok(None)));
    }
    let full = send(&mut ipc, &c, &bytes(p, mm::COPY_SEND, 0, 0, 99, &[], &[])).unwrap().expect("full");
    ipc.wait_send(5, &thread(1, 13), full, false, None).unwrap();
    assert_eq!(Header::parse(&recv(&mut ipc, &c, p)).unwrap().id, 0);
    // room: the waiting send goes
    let e = ipc.take_effects();
    assert_eq!(e.len(), 1);
    assert!(matches!(e[0], Effect::Complete(5, r, None) if r == kr::SUCCESS || r == next::SEND_DONE));
    assert_eq!(ipc.counts().msgs, QLIMIT_DEFAULT as usize);
}

#[test]
fn qlimit_attribute_bounded() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = ipc.allocate(&c, mm::RIGHT_RECEIVE).unwrap();
    // MACH_PORT_LIMITS_INFO (1): one word
    assert_eq!(ipc.set_attributes(&c, p, 1, &[QLIMIT_MAX + 1]), kr::INVALID_VALUE);
    assert_eq!(ipc.set_attributes(&c, p, 1, &[1]), kr::SUCCESS);
    assert_eq!(ipc.get_attributes(&c, p, 1).unwrap()[0], 1);
    // another task cannot
    assert_ne!(ipc.set_attributes(&who(2), p, 1, &[3]), kr::SUCCESS);
}

// ----------------------------------------------------------------------
// Semaphores
// ----------------------------------------------------------------------

#[test]
fn semaphores() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let s = sem_create(&mut ipc, &c, 0).unwrap();
    assert_eq!(ipc.sem_wait(&c, s, true), Some(kr::OPERATION_TIMED_OUT));
    assert_eq!(ipc.sem_signal(&c, s, false), kr::SUCCESS);
    assert_eq!(ipc.sem_wait(&c, s, true), Some(kr::SUCCESS));
    assert_eq!(ipc.sem_wait(&c, s, false), None);
    ipc.wait_sem(8, &c, s, None);
    assert_eq!(ipc.sem_signal(&c, s, false), kr::SUCCESS);
    assert_eq!(ipc.take_effects(), vec![Effect::Complete(8, kr::SUCCESS, None)]);
    // another task: the name is nothing there
    assert_eq!(ipc.sem_signal(&who(2), s, false), kr::INVALID_ARGUMENT);
    // a port is not a semaphore
    let p = port_with_send(&mut ipc, &c);
    assert_eq!(ipc.sem_signal(&c, p, false), kr::INVALID_ARGUMENT);
    // destroy: waiters end with TERMINATED, the name then fails
    ipc.wait_sem(9, &thread(1, 12), s, None);
    let r = task_call(&mut ipc, &c, 3419, &[Desc::Port { name: s, disp: mm::COPY_SEND }], &[]);
    assert_eq!(u32_at(&r, 32), 0);
    assert_eq!(ipc.take_effects(), vec![Effect::Complete(9, kr::TERMINATED, None)]);
    assert_eq!(ipc.sem_signal(&c, s, false), kr::INVALID_ARGUMENT);
}

#[test]
fn semaphore_limit_per_process() {
    let mut ipc = Ipc::new();
    let c = who(1);
    for _ in 0..SEMS_MAX {
        sem_create(&mut ipc, &c, 0).unwrap();
    }
    assert_eq!(sem_create(&mut ipc, &c, 0).unwrap_err(), kr::RESOURCE_SHORTAGE);
    // another process has its own allowance
    assert!(sem_create(&mut ipc, &who(2), 1).is_ok());
    ipc.drop_space(1);
    assert!(sem_create(&mut ipc, &c, 0).is_ok());
}

// ----------------------------------------------------------------------
// Exit
// ----------------------------------------------------------------------

#[test]
fn exit_frees_everything() {
    let mut ipc = Ipc::new();
    let (a, b) = (who(1), who(2));
    let keep = port_with_send(&mut ipc, &b);
    let p = port_with_send(&mut ipc, &a);
    let set = ipc.allocate(&a, mm::RIGHT_PORT_SET).unwrap();
    let q = port_with_send(&mut ipc, &a);
    assert_eq!(ipc.insert_member(&a, q, set), kr::SUCCESS);
    let s = sem_create(&mut ipc, &a, 0).unwrap();
    ipc.wait_sem(1, &thread(1, 11), s, None);
    ipc.wait_receive(2, &thread(1, 12), set, None);
    for i in 0..3 {
        assert!(matches!(send(&mut ipc, &a, &bytes(p, mm::COPY_SEND, 0, 0, i, &[], &[0; 64])), Ok(None)));
    }
    assert!(matches!(send(&mut ipc, &b, &bytes(keep, mm::COPY_SEND, 0, 0, 1, &[], &[])), Ok(None)));
    assert!(ipc.counts().bytes > 0);
    ipc.drop_space(1);
    ipc.take_effects();
    let k = ipc.counts();
    assert_eq!((k.spaces, k.ports, k.psets, k.waiters, k.staged, k.msgs), (1, 1, 0, 0, 0, 1));
    assert_eq!(ipc.names_of(1), 0);
    ipc.drop_space(2);
    assert_eq!(ipc.counts(), Counts::default());
}

#[test]
fn exit_with_staged_message_and_waiting_sender() {
    let mut ipc = Ipc::new();
    let b = who(2);
    let p = port_with_send(&mut ipc, &b);
    ipc.wait_receive(3, &thread(2, 21), p, None);
    assert!(matches!(send(&mut ipc, &b, &bytes(p, mm::COPY_SEND, 0, 0, 1, &[], &[])), Ok(None)));
    assert_eq!(ipc.counts().staged, 1);
    for i in 0..QLIMIT_DEFAULT {
        let _ = send(&mut ipc, &b, &bytes(p, mm::COPY_SEND, 0, 0, i as i32, &[], &[]));
    }
    let full = send(&mut ipc, &b, &bytes(p, mm::COPY_SEND, 0, 0, 50, &[], &[])).unwrap().expect("full");
    ipc.wait_send(4, &thread(2, 22), full, true, None).unwrap();
    ipc.drop_space(2);
    ipc.take_effects();
    assert_eq!(ipc.counts(), Counts::default());
}

#[test]
fn byte_budget_per_sender() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = port_with_send(&mut ipc, &c);
    assert_eq!(ipc.set_attributes(&c, p, 1, &[QLIMIT_MAX]), kr::SUCCESS);
    let ool = Desc::Ool { addr: 0, size: 8 << 20, dealloc: false, copy: 1, volatile: false };
    let mut queued = 0u64;
    let mut refused = false;
    for i in 0..QLIMIT_MAX {
        let mut s = sent(&bytes(p, mm::COPY_SEND, 0, 0, i as i32, &[ool.clone()], &[]));
        s.ool = vec![vec![0u8; 8 << 20]];
        match ipc.send(&c, s) {
            Ok(None) => queued += 8 << 20,
            Err(e) => {
                assert_eq!(e, kr::SEND_NO_BUFFER);
                refused = true;
                break;
            }
            Ok(Some(_)) => panic!("queue full first"),
        }
    }
    assert!(refused);
    assert!(queued <= QUEUED_PER_SENDER);
    ipc.drop_space(1);
    assert_eq!(ipc.counts(), Counts::default());
}

#[test]
fn ool_delivery_is_staged_then_written() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = port_with_send(&mut ipc, &c);
    let data: Vec<u8> = (0..5000u32).map(|i| i as u8).collect();
    let b = bytes(p, mm::COPY_SEND, 0, 0, 3, &[Desc::Ool { addr: 0x5000, size: 5000, dealloc: false, copy: 1, volatile: false }], &[]);
    let mut s = sent(&b);
    s.ool = vec![data.clone()];
    assert!(matches!(ipc.send(&c, s), Ok(None)));
    // first: how many pages to map
    let pages = match ipc.receive(&c, p, mm::RCV_MSG, 4096, None, false) {
        Rcv::Answer(r, None) => {
            assert_eq!(r & !next::STAGE_PAGES, next::STAGE);
            r & next::STAGE_PAGES
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(pages, 2);
    // then with the mapped span
    match ipc.receive(&c, p, mm::RCV_MSG, 4096, Some(0x7000_0000), false) {
        Rcv::Done(d) => {
            assert_eq!(d.ool, vec![(0, data)]);
            let addr = u64::from_le_bytes(d.bytes[28..36].try_into().unwrap());
            assert_eq!(addr, 0x7000_0000);
        }
        other => panic!("{other:?}"),
    }
    // the kernel could not map: the message is given up
    let mut s = sent(&b);
    s.ool = vec![vec![1; 5000]];
    assert!(matches!(ipc.send(&c, s), Ok(None)));
    assert!(matches!(ipc.receive(&c, p, mm::RCV_MSG, 4096, None, false), Rcv::Answer(..)));
    assert!(matches!(ipc.receive(&c, p, mm::RCV_MSG, 4096, Some(0), false), Rcv::Answer(kr::RCV_INVALID_DATA, None)));
    assert_eq!(ipc.counts().bytes, 0);
}

#[test]
fn too_large_receive() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = port_with_send(&mut ipc, &c);
    assert!(matches!(send(&mut ipc, &c, &bytes(p, mm::COPY_SEND, 0, 0, 1, &[], &[0; 200])), Ok(None)));
    // RCV_LARGE: the message stays, the size is reported
    match ipc.receive(&c, p, mm::RCV_MSG | mm::RCV_LARGE, 64, None, false) {
        Rcv::Answer(kr::RCV_TOO_LARGE, Some(n)) => assert!(n >= 224),
        other => panic!("{other:?}"),
    }
    assert_eq!(ipc.counts().msgs, 1);
    // without: it is destroyed
    assert!(matches!(ipc.receive(&c, p, mm::RCV_MSG, 64, None, false), Rcv::Answer(kr::RCV_TOO_LARGE, _)));
    assert_eq!(ipc.counts().msgs, 0);
}

#[test]
fn unknown_task_request_is_mig_bad_id() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let r = task_call(&mut ipc, &c, 3299, &[], &[]);
    assert_eq!(u32_at(&r, 32) as i32 as i64, kr::MIG_BAD_ID);
}

#[test]
fn special_ports_inherit_on_fork_only() {
    let mut ipc = Ipc::new();
    let (p, other) = (who(1), who(3));
    let boot = port_with_send(&mut ipc, &p);
    task_call(&mut ipc, &p, 3410, &[Desc::Port { name: boot, disp: mm::COPY_SEND }], &[4]);
    ipc.fork(1, 2);
    let r = task_call(&mut ipc, &who(2), 3409, &[], &[4]);
    assert_ne!(u32_at(&r, 28), 0);
    let r = task_call(&mut ipc, &other, 3409, &[], &[4]);
    assert_eq!(u32_at(&r, 28), 0);
    // the task port itself comes back as the fixed name
    let r = task_call(&mut ipc, &other, 3409, &[], &[1]);
    assert_eq!(u32_at(&r, 28), mm::TASK_SELF);
}

// ----------------------------------------------------------------------
// proc_regionfilename
// ----------------------------------------------------------------------

#[test]
fn regionpath_record() {
    use crate::personality::mac_layouts as ml;
    let r = ml::regionpath(0x1000, 0x5000, Some(b"/usr/lib/dyld"));
    assert_eq!(r.len(), ml::REGIONPATH_LEN);
    assert_eq!(u64::from_le_bytes(r[0..8].try_into().unwrap()), 0x1000);
    assert_eq!(u64::from_le_bytes(r[8..16].try_into().unwrap()), 0x4000);
    assert_eq!(&r[16..29], b"/usr/lib/dyld");
    assert_eq!(r[29], 0);
    let long = vec![b'a'; 2000];
    let r = ml::regionpath(0, 0x1000, Some(&long));
    assert_eq!(r[16 + 1023], 0);
    assert_eq!(ml::regionpath(0, 0x1000, None)[16], 0);
}

#[test]
fn null_port_keeps_its_disposition() {
    // task_get_special_port of an unset port: MIG checks the descriptor's type (17)
    let mut ipc = Ipc::new();
    let r = task_call(&mut ipc, &who(1), 3409, &[], &[4]);
    assert_eq!(u32_at(&r, 24), 1);
    assert_eq!(u32_at(&r, 28), 0);
    assert_eq!(r[24 + 4 + 10], mm::MOVE_SEND);
    assert_eq!(r[24 + 4 + 11], mm::D_PORT);
}

// Review round (wave15 GO): waiting senders, overheads, server-made messages, cycles

#[test]
fn waiting_senders_count_against_the_budget() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = port_with_send(&mut ipc, &c);
    for i in 0..QLIMIT_DEFAULT {
        assert!(matches!(send(&mut ipc, &c, &bytes(p, mm::COPY_SEND, 0, 0, i as i32, &[], &[])), Ok(None)));
    }
    let ool = Desc::Ool { addr: 0, size: 8 << 20, dealloc: false, copy: 1, volatile: false };
    let mut waiting = 0u64;
    let mut refused = false;
    for t in 0..64u64 {
        let mut s = sent(&bytes(p, mm::COPY_SEND, 0, 0, 7, &[ool.clone()], &[]));
        s.ool = vec![vec![0u8; 8 << 20]];
        match ipc.send(&c, s) {
            Ok(Some(full)) => {
                ipc.wait_send(100 + t, &thread(1, 100 + t), full, false, None).unwrap();
                waiting += 8 << 20;
            }
            Err(e) => {
                assert_eq!(e, kr::SEND_NO_BUFFER);
                refused = true;
                break;
            }
            Ok(None) => panic!("the queue is full"),
        }
    }
    assert!(refused, "waiting sends are bounded");
    assert!(waiting <= QUEUED_PER_SENDER);
    ipc.drop_space(1);
    assert_eq!(ipc.counts(), Counts::default());
}

#[test]
fn every_message_costs_its_overhead() {
    let s = sent(&bytes(0x10B, mm::COPY_SEND, 0, 0, 1, &[], &[]));
    assert!(sent_cost(&s) >= MSG_OVERHEAD);
    // empty messages run out of budget long before memory does
    let mut ipc = Ipc::new();
    let c = who(1);
    let mut sent_n = 0u64;
    'outer: for _ in 0..PORTS_PER_SPACE {
        let p = port_with_send(&mut ipc, &c);
        assert_eq!(ipc.set_attributes(&c, p, 1, &[QLIMIT_MAX]), kr::SUCCESS);
        for i in 0..QLIMIT_MAX {
            match send(&mut ipc, &c, &bytes(p, mm::COPY_SEND, 0, 0, i as i32, &[], &[])) {
                Ok(None) => sent_n += 1,
                Err(e) => {
                    assert_eq!(e, kr::SEND_NO_BUFFER);
                    break 'outer;
                }
                Ok(Some(_)) => break,
            }
        }
    }
    assert!(sent_n * MSG_OVERHEAD <= QUEUED_PER_SENDER);
    ipc.drop_space(1);
    assert_eq!(ipc.counts(), Counts::default());
}

#[test]
fn send_once_messages_have_a_hard_limit() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let p = ipc.allocate(&c, mm::RIGHT_RECEIVE).unwrap();
    let mut n = 0;
    loop {
        match send(&mut ipc, &c, &bytes(p, mm::MAKE_SEND_ONCE, 0, 0, 1, &[], &[])) {
            Ok(None) => n += 1,
            Err(e) => {
                assert_eq!(e, kr::SEND_NO_BUFFER);
                break;
            }
            Ok(Some(_)) => panic!("send-once sends do not wait"),
        }
        assert!(n <= QUEUE_HARD);
    }
    assert_eq!(n, QUEUE_HARD);
    ipc.drop_space(1);
    assert_eq!(ipc.counts(), Counts::default());
}

#[test]
fn unread_server_replies_are_capped() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let reply = ipc.allocate(&c, mm::RIGHT_RECEIVE).unwrap();
    for _ in 0..(SERVER_MSGS_PER_PORT * 4) {
        let mut inline = mm::NDR.to_vec();
        inline.extend_from_slice(&4u32.to_le_bytes());
        let b = bytes(mm::TASK_SELF, mm::COPY_SEND, reply, mm::MAKE_SEND_ONCE, 3409, &[], &inline);
        assert!(matches!(send(&mut ipc, &c, &b), Ok(None)));
    }
    assert_eq!(ipc.counts().msgs, SERVER_MSGS_PER_PORT);
    ipc.drop_space(1);
    assert_eq!(ipc.counts(), Counts::default());
}

#[test]
fn receive_right_cycles_are_refused() {
    let mut ipc = Ipc::new();
    let c = who(1);
    let a = port_with_send(&mut ipc, &c);
    let b = port_with_send(&mut ipc, &c);
    // a port in a message to itself, and as its own reply
    let d = Desc::Port { name: a, disp: mm::MOVE_RECEIVE };
    assert_eq!(send(&mut ipc, &c, &bytes(a, mm::COPY_SEND, 0, 0, 1, &[d], &[])).unwrap_err(), kr::SEND_INVALID_RIGHT);
    assert_eq!(send(&mut ipc, &c, &bytes(a, mm::COPY_SEND, a, mm::MOVE_RECEIVE, 1, &[], &[])).unwrap_err(), kr::SEND_INVALID_REPLY);
    // a's receive right to b, then b's to a: a cycle
    assert!(matches!(send(&mut ipc, &c, &bytes(b, mm::COPY_SEND, 0, 0, 1, &[d], &[])), Ok(None)));
    let d2 = Desc::Port { name: b, disp: mm::MOVE_RECEIVE };
    assert_eq!(send(&mut ipc, &c, &bytes(a, mm::COPY_SEND, 0, 0, 1, &[d2], &[])).unwrap_err(), kr::SEND_INVALID_RIGHT);
    // received again, a is out of transit: b's receive right may go to it
    let m = recv(&mut ipc, &c, b);
    let a2 = u32_at(&m, 28);
    assert_ne!(a2, 0);
    assert!(matches!(send(&mut ipc, &c, &bytes(a, mm::COPY_SEND, 0, 0, 1, &[d2], &[])), Ok(None)));
    ipc.drop_space(1);
    assert_eq!(ipc.counts(), Counts::default());
}

#[test]
fn ports_per_space_are_capped() {
    let mut ipc = Ipc::new();
    let c = who(1);
    for _ in 0..PORTS_PER_SPACE {
        ipc.allocate(&c, mm::RIGHT_RECEIVE).unwrap();
    }
    assert_eq!(ipc.allocate(&c, mm::RIGHT_RECEIVE).unwrap_err(), kr::RESOURCE_SHORTAGE);
    // another process is not affected
    assert!(ipc.allocate(&who(2), mm::RIGHT_RECEIVE).is_ok());
    ipc.drop_space(1);
    ipc.drop_space(2);
    assert_eq!(ipc.counts(), Counts::default());
}

#[test]
fn server_messages_count_against_the_port_owner() {
    let mut ipc = Ipc::new();
    let (a, b) = (who(1), who(2));
    ipc.note_uid(1, 501);
    ipc.note_uid(2, 502);
    let reply = ipc.allocate(&a, mm::RIGHT_RECEIVE).unwrap();
    for _ in 0..10 {
        let mut inline = mm::NDR.to_vec();
        inline.extend_from_slice(&4u32.to_le_bytes());
        let m = bytes(mm::TASK_SELF, mm::COPY_SEND, reply, mm::MAKE_SEND_ONCE, 3409, &[], &inline);
        assert!(matches!(send(&mut ipc, &a, &m), Ok(None)));
    }
    let (mine, user) = ipc.queued_of(1, 501);
    assert!(mine >= 10 * MSG_OVERHEAD && user == mine);
    assert_eq!(ipc.queued_of(2, 502), (0, 0));
    for _ in 0..10 {
        recv(&mut ipc, &a, reply);
    }
    assert_eq!(ipc.queued_of(1, 501), (0, 0));
    let _ = b;
    ipc.drop_space(1);
    ipc.drop_space(2);
    assert_eq!(ipc.counts(), Counts::default());
}

#[test]
fn ports_per_user_are_capped_root_keeps_room() {
    let mut ipc = Ipc::new();
    let per = (PORTS_PER_UID / PORTS_PER_SPACE) as u64;
    for t in 1..=per + 1 {
        ipc.note_uid(t, 501);
    }
    for t in 1..=per {
        for _ in 0..PORTS_PER_SPACE {
            ipc.allocate(&who(t), mm::RIGHT_RECEIVE).unwrap();
        }
    }
    // the same user in another process: no more
    assert_eq!(ipc.allocate(&who(per + 1), mm::RIGHT_RECEIVE).unwrap_err(), kr::RESOURCE_SHORTAGE);
    // another user and root still can
    ipc.note_uid(100, 502);
    assert!(ipc.allocate(&who(100), mm::RIGHT_RECEIVE).is_ok());
    ipc.note_uid(101, 0);
    assert!(ipc.allocate(&who(101), mm::RIGHT_RECEIVE).is_ok());
    // ports going give the room back
    ipc.drop_space(1);
    assert!(ipc.allocate(&who(per + 1), mm::RIGHT_RECEIVE).is_ok());
    for t in (2..=per + 1).chain([100, 101]) {
        ipc.drop_space(t);
    }
    assert_eq!(ipc.counts(), Counts::default());
}

// ----------------------------------------------------------------------
// Workqueue rules
// ----------------------------------------------------------------------

mod workq {
    use crate::personality::mac_layouts as ml;
    use crate::personality::mac_workq_rules::*;

    /// `pthread_priority_t` of QoS `qos` (1..6), overcommit or not.
    fn pp(qos: u32, over: bool) -> u64 {
        ((1u64 << (qos - 1)) << 8) | if over { 0x8000_0000 } else { 0 }
    }

    #[test]
    fn upcall_flags_carry_the_bucket() {
        assert_eq!(upcall_flags(pp(4, false)), FLAG_NEWSPI | FLAG_PRIO_QOS | 4);
        assert_eq!(upcall_flags(pp(6, true)), FLAG_NEWSPI | FLAG_PRIO_QOS | 6 | FLAG_OVERCOMMIT);
        assert_eq!(upcall_flags(0) & 0xFFF, 4); // no class: the legacy bucket
        assert_eq!(upcall_flags(0x003F_FF00) & 0xFFF, 1);
    }

    #[test]
    fn worker_layout_as_xnu() {
        let base = 0x7000_0000_0000;
        let (me, bottom, top) = worker_addrs(base);
        assert_eq!(bottom, base + 4096);
        assert_eq!(me, base + 4096 + 512 * 1024);
        assert_eq!(top, me);
        assert_eq!(worker_alloc(4096 + 8), 4096 + 512 * 1024 + 8192);
        let reg = ml::Registration { threadstart: 0x1000, wqthread: 0x2000, pthsize: 8192, tsd_offset: 224, mach_thread_self_offset: 8, dispatch_queue_offset: 0 };
        let s = worker_start(&reg, base, upcall_flags(pp(3, false)), 0);
        assert_eq!((s.rip, s.rdi, s.rdx, s.rcx, s.r9, s.rsp), (0x2000, me, bottom, 0, 0, top));
        assert_eq!(s.gs, me + 224);
        assert_ne!(s.r8 as u32 & FLAG_TSD_BASE_SET, 0);
        // (the pthread_s fits in the mapping)
        assert!(me + reg.pthsize as u64 <= base + worker_alloc(reg.pthsize));
    }

    #[test]
    fn requests_make_workers_up_to_the_limits() {
        let mut p = Pool::default();
        let plain = upcall_flags(pp(4, false));
        assert_eq!(p.request(3, plain), 3);
        assert_eq!(p.threads, 3);
        // many more plain requests: the constrained pool's size at most
        assert_eq!(p.request(100, plain), WQ_CONSTRAINED - 3);
        assert_eq!(p.threads, WQ_CONSTRAINED);
        // overcommit requests may go on, up to the process's limit
        let over = upcall_flags(pp(4, true));
        assert_eq!(p.request(1000, over), WQ_THREADS_MAX - WQ_CONSTRAINED);
        assert_eq!(p.threads, WQ_THREADS_MAX);
        assert_eq!(p.request(5, over), 0);
        assert!(p.pending.len() <= 1024);
    }

    #[test]
    fn parked_workers_are_used_first() {
        let mut p = Pool::default();
        let f = upcall_flags(pp(4, false));
        assert_eq!(p.request(2, f), 2);
        assert!(p.take().is_some() && p.take().is_some());
        p.idle = 2; // both parked
        assert_eq!(p.request(2, f), 0);
        assert_eq!(p.request(1, f), 1);
    }

    #[test]
    fn higher_buckets_first_then_oldest() {
        let mut p = Pool::default();
        p.request(1, upcall_flags(pp(2, false)));
        p.request(1, upcall_flags(pp(5, false)) | 0x1000_0000);
        p.request(1, upcall_flags(pp(5, false)));
        p.request(1, upcall_flags(pp(5, true)));
        assert_eq!(p.take().unwrap() & (0xFFF | FLAG_OVERCOMMIT), 5 | FLAG_OVERCOMMIT);
        assert_eq!(p.take().unwrap(), upcall_flags(pp(5, false)) | 0x1000_0000);
        assert_eq!(p.take().unwrap() & 0xFFF, 5);
        assert_eq!(p.take().unwrap() & 0xFFF, 2);
        assert!(p.take().is_none());
    }

    #[test]
    fn workers_end_and_are_counted_out() {
        let mut p = Pool::default();
        p.request(2, upcall_flags(pp(4, false)));
        p.workers.insert(11, 0x1000);
        p.workers.insert(12, 0x2000);
        p.gone(11);
        p.gone(11);
        assert_eq!(p.threads, 1);
        p.unmade();
        p.unmade();
        assert_eq!(p.threads, 0);
    }
}
