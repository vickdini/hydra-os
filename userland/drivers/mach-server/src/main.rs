//! # mach-server: Mach IPC for macOS programs (wave 15 stage 2 step 2, Group O; wave15 GO)
//!
//! The ring-3 service behind the macOS personality's Mach traps (design 6.7 and 6.9): port
//! names, rights, port sets, `mach_msg` with port and out-of-line descriptors, notifications,
//! the task port's port-right and special-port requests, and Mach semaphores. The kernel's
//! trap layer (`src/personality/mach_traps.rs`) keeps only what needs no server (the fixed
//! self names, virtual memory, time, the kernel objects' `host_info`/`task_info`/clock
//! requests) and forwards the rest here as Hydra-private calls (service id `LXS_MACH`,
//! endpoint [`ENDPOINT_MACH_SERVER`]):
//!
//! | Call | Arguments | Answer |
//! |---|---|---|
//! | `LX_MACH_MSG` | `msg, option, send_size, rcv_size, rcv_name, timeout` | `mach_msg_return_t`, or a `mach_msg::next` code for the kernel |
//! | `LX_MACH_MSG_OOL` | `msg, option, rcv_size, rcv_name, base, len` | the receive of a set-aside message with out-of-line regions, into the span the kernel mapped at `base` |
//! | `LX_MACH_PORT` | `trap, a0..a4` | the port-right traps (`kern_return_t`) |
//! | `LX_MACH_SEM` | `trap, a0..a4` | the semaphore traps |
//! | `LX_MACH_INFO` | `op, buf` | counts (tests) |
//!
//! The tables are in [`ipc`] (pure, host-tested). Calls that wait are answered later
//! (`LX_REPLY_PENDING`, then `SYS_LX_COMPLETE`); a signal ends them (`LX_NOTE_INTERRUPT`); a
//! process's rights go when it ends (`LX_NOTE_EXIT`).
//!
//! **Restarts:** nothing is kept. A new instance starts with empty tables: the names programs
//! hold are no longer valid (their calls fail) and their waiting calls were ended by the
//! kernel; new programs work.

#![no_std]
#![no_main]

extern crate alloc;

#[allow(dead_code)]
#[path = "../../../../src/personality/mach_msg.rs"]
mod mach_msg;
mod ipc;

use alloc::vec::Vec;

use hydra_rt::protocol::*;
use hydra_rt::svcrt::{self, Answer, Cx, Event};
use hydra_rt::{println, sys, Message};

use ipc::{Caller, Effect, Ipc, Rcv, Sent};
use mach_msg as mm;
use mach_msg::{kr, Desc, SenderIds};

hydra_rt::entry!(main);

const ENOSYS: i64 = -38;
const EINVAL: i64 = -22;

static IPC: spin::Mutex<Option<Ipc>> = spin::Mutex::new(None);

/// Refused task-port requests already logged (`(id, code)`, at most 32 kinds).
static LOGGED: spin::Mutex<[(i32, i64); 32]> = spin::Mutex::new([(0, 0); 32]);

fn note_refusal(id: i32, code: i64) -> bool {
    let mut l = LOGGED.lock();
    if l.iter().any(|&k| k == (id, code)) {
        return false;
    }
    match l.iter_mut().find(|k| k.0 == 0) {
        Some(slot) => {
            *slot = (id, code);
            true
        }
        None => false,
    }
}

/// Runs `f` on the tables, then gives the answers it produced.
fn with<R>(f: impl FnOnce(&mut Ipc) -> R) -> R {
    let (r, eff, refused) = {
        let mut g = IPC.lock();
        let ipc = g.get_or_insert_with(Ipc::new);
        let r = f(ipc);
        (r, ipc.take_effects(), ipc.take_refusals())
    };
    for (t, id, w, code) in refused {
        // (once per kind is enough: a program that loops on one is not flooding the log)
        if note_refusal(id, code) {
            println!("[mach-server] task request {} ({:#x}) of process {}: {:#x}", id, w, t, code);
        }
    }
    answer(eff);
    r
}

/// Gives answers (outside the lock); a set-aside message whose caller is gone goes back.
fn answer(mut eff: Vec<Effect>) {
    while !eff.is_empty() {
        let mut again = Vec::new();
        for e in eff {
            let Effect::Complete(id, r, staged) = e;
            if sys::lx_complete(id, r).is_err() {
                if let Some(key) = staged {
                    let mut g = IPC.lock();
                    if let Some(ipc) = g.as_mut() {
                        ipc.unstage(key);
                        again.extend(ipc.take_effects());
                    }
                }
            }
        }
        eff = again;
    }
}

fn now_ns() -> u64 {
    sys::lx_timer(LX_TIMER_NOW, 0, 0).max(0) as u64
}

fn main(args: &[&str]) {
    if sys::lx_svc(LX_SVC_WHOAMI, 0, 0, 0).is_err() {
        println!("[mach-server] no service id names endpoint {:#x}: not started", ENDPOINT_MACH_SERVER);
        sys::exit(0);
    }
    let cfg = svcrt::Config {
        name: "mach-server",
        endpoint: ENDPOINT_MACH_SERVER,
        workers: svcrt::workers_arg(args, 4),
        subscribe: Some(1 << LX_NOTE_FORK | 1 << LX_NOTE_EXEC | 1 << LX_NOTE_EXIT),
    };
    let mut svc = match svcrt::start(&cfg, serve) {
        Ok(s) => s,
        Err(e) => {
            println!("[mach-server] cannot start: {}", e);
            sys::exit_group(1);
        }
    };
    svcrt::notes::init(svc.window().as_mut_ptr(), on_note);
    *IPC.lock() = Some(Ipc::new());
    if let Err(e) = svc.online() {
        println!("[mach-server] cannot go online: {}", e);
        sys::exit_group(1);
    }
    println!("[mach-server] online: Mach ports, messages and semaphores for macOS programs");
    loop {
        let soon = IPC.lock().as_ref().and_then(|i| i.next_deadline()).is_some();
        match svc.recv(if soon { 1 } else { 100 }) {
            Event::Request(id, _) => svc.reply(id, &Message::new(MSG_LX_REPLY as u64, [ENOSYS as u64, 0, 0, 0])),
            Event::Notify(_) | Event::Idle => {}
        }
        svcrt::notes::drain_all();
        if soon {
            let now = now_ns();
            with(|i| i.expire(now));
        }
    }
}

/// A notification from the kernel.
fn on_note(kind: u64, a: u64, b: u64, _c: u64) {
    match kind {
        LX_NOTE_FORK => with(|i| i.fork(a, b)),
        LX_NOTE_EXEC => with(|i| i.exec(b, a)),
        LX_NOTE_EXIT => with(|i| i.drop_space(a)),
        LX_NOTE_INTERRUPT => with(|i| i.interrupt(a)),
        _ => {}
    }
}

fn caller_of(c: &LxCall) -> Caller {
    Caller { tgid: c.tgid, tid: c.tid, ids: SenderIds { uid: c.uid, euid: c.euid, gid: c.gid, egid: c.egid, pid: c.tgid as u32 } }
}

/// Serves one forwarded call.
fn serve(c: &LxCall, page: *mut u8) -> Answer {
    svcrt::notes::drain_to(c.note_seq);
    let cx = Cx::from_call(c, page);
    let who = caller_of(c);
    with(|i| i.note_uid(who.tgid, who.ids.euid)); // (budgets by user)
    let a = c.args;
    match c.nr {
        LX_MACH_MSG => msg(&cx, &who, a),
        LX_MACH_MSG_OOL => (msg_ool(&cx, &who, a), 0),
        LX_MACH_PORT => (port_trap(&cx, &who, a), 0),
        LX_MACH_SEM => sem_trap(&cx, &who, a),
        LX_MACH_INFO => (info(&cx, &who, a), 0),
        _ => (ENOSYS, 0),
    }
}

/// The deadline of a `mach_msg` timeout (milliseconds).
fn deadline_ms(ms: u64) -> u64 {
    now_ns().saturating_add(ms.saturating_mul(1_000_000))
}

/// `mach_msg`: the send part, then the receive part.
fn msg(cx: &Cx, who: &Caller, a: [u64; 6]) -> Answer {
    let [ptr, option, send_size, rcv_size, rcv_name, timeout] = a;
    if option & mm::SEND_MSG != 0 {
        let size = send_size as usize;
        if size < mm::HEADER || size % 4 != 0 {
            return (kr::SEND_MSG_TOO_SMALL, 0);
        }
        if size > mm::MSG_MAX {
            return (kr::SEND_TOO_LARGE, 0);
        }
        let Ok(bytes) = cx.copy_in(ptr, size) else { return (kr::SEND_INVALID_DATA, 0) };
        let (header, body) = match mm::parse(&bytes) {
            Ok(x) => x,
            Err(e) => return (e, 0),
        };
        let mut ool = Vec::new();
        let mut ool_names = Vec::new();
        for d in &body.descs {
            match *d {
                Desc::Ool { addr, size, .. } => match cx.copy_in_any(addr, size as usize) {
                    Ok(v) => ool.push(v),
                    Err(_) => return (kr::SEND_INVALID_MEMORY, 0),
                },
                Desc::OolPorts { addr, count, .. } => match cx.copy_in_any(addr, count as usize * 4) {
                    Ok(v) => ool_names.push(v.chunks_exact(4).map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect::<Vec<u32>>()),
                    Err(_) => return (kr::SEND_INVALID_MEMORY, 0),
                },
                _ => {}
            }
        }
        let sent = Sent { header, descs: body.descs, inline: body.inline, ool, ool_names, option };
        let then_rcv = option & mm::RCV_MSG != 0;
        let r = with(|i| match i.send(who, sent) {
            Ok(None) => Ok(()),
            Ok(Some(s)) => {
                if option & mm::SEND_TIMEOUT != 0 && timeout == 0 {
                    return Err(kr::SEND_TIMED_OUT);
                }
                let dl = (option & mm::SEND_TIMEOUT != 0).then(|| deadline_ms(timeout));
                match i.wait_send(cx.id, who, s, then_rcv, dl) {
                    Ok(()) => Err(i64::MIN),
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        });
        match r {
            Ok(()) => {}
            Err(i64::MIN) => return (0, LX_REPLY_PENDING),
            Err(e) => return (e, 0),
        }
    }
    if option & mm::RCV_MSG != 0 {
        return receive(cx, who, ptr, option, rcv_size, rcv_name as u32, timeout);
    }
    (kr::SUCCESS, 0)
}

fn receive(cx: &Cx, who: &Caller, ptr: u64, option: u64, rcv_size: u64, rcv_name: u32, timeout: u64) -> Answer {
    let may_wait = !(option & mm::RCV_TIMEOUT != 0 && timeout == 0);
    let size = (rcv_size as usize).min(1 << 30);
    let r = with(|i| {
        let r = i.receive(who, rcv_name, option, size, None, may_wait);
        if let Rcv::Wait = r {
            let dl = (option & mm::RCV_TIMEOUT != 0).then(|| deadline_ms(timeout));
            i.wait_receive(cx.id, who, rcv_name, dl);
        }
        r
    });
    match r {
        Rcv::Done(d) => {
            if cx.copy_out(ptr, &d.bytes).is_err() {
                return (kr::RCV_INVALID_DATA, 0);
            }
            (kr::SUCCESS, 0)
        }
        Rcv::Answer(code, size) => {
            if let Some(s) = size {
                let _ = cx.copy_out(ptr + 4, &s.to_le_bytes());
            }
            (code, 0)
        }
        Rcv::Wait => (0, LX_REPLY_PENDING),
    }
}

/// The receive of a set-aside message with out-of-line regions, the span mapped at `base`.
fn msg_ool(cx: &Cx, who: &Caller, a: [u64; 6]) -> i64 {
    let [ptr, option, rcv_size, rcv_name, base, len] = a;
    let size = (rcv_size as usize).min(1 << 30);
    let r = with(|i| i.receive(who, rcv_name as u32, option, size, Some(base), false));
    match r {
        Rcv::Done(d) => {
            for (off, data) in &d.ool {
                if off.checked_add(data.len() as u64).is_none_or(|e| e > len) {
                    return kr::RCV_INVALID_DATA;
                }
                if cx.copy_out_direct(base + off, data).is_err() {
                    return kr::RCV_INVALID_DATA;
                }
            }
            if cx.copy_out(ptr, &d.bytes).is_err() {
                return kr::RCV_INVALID_DATA;
            }
            kr::SUCCESS
        }
        Rcv::Answer(code, _) => code,
        Rcv::Wait => kr::RCV_INVALID_DATA,
    }
}

fn put32(cx: &Cx, ptr: u64, v: u32) -> bool {
    cx.copy_out(ptr, &v.to_le_bytes()).is_ok()
}

/// The port-right traps (`a[0]` = the trap number, then its arguments; the task argument
/// must be the caller's own task port).
fn port_trap(cx: &Cx, who: &Caller, a: [u64; 6]) -> i64 {
    let trap = a[0];
    let target = a[1] as u32;
    let self_task = target == mm::TASK_SELF;
    match trap {
        // mach_reply_port(), thread_get_special_reply_port()
        26 | 50 => with(|i| i.reply_port(who)) as i64,
        _ if !self_task => kr::INVALID_ARGUMENT,
        // allocate(task, right, name*)
        16 => match with(|i| i.allocate(who, a[2] as u32)) {
            Ok(n) => {
                if put32(cx, a[3], n) {
                    kr::SUCCESS
                } else {
                    with(|i| i.destroy(who, n));
                    kr::INVALID_ADDRESS
                }
            }
            Err(e) => e,
        },
        17 => with(|i| i.destroy(who, a[2] as u32)),
        18 => with(|i| i.deallocate(who, a[2] as u32)),
        19 => with(|i| i.mod_refs(who, a[2] as u32, a[3] as u32, a[4] as u32 as i32)),
        20 => with(|i| i.move_member(who, a[2] as u32, a[3] as u32)),
        21 => with(|i| i.insert_right(who, a[2] as u32, a[3] as u32, a[4] as u8)),
        22 => with(|i| i.insert_member(who, a[2] as u32, a[3] as u32)),
        23 => with(|i| i.extract_member(who, a[2] as u32, a[3] as u32)),
        // construct(task, options*, context, name*)
        24 => {
            let Ok(o) = cx.copy_in(a[2], 8) else { return kr::INVALID_ADDRESS };
            let flags = u32::from_le_bytes(o[0..4].try_into().unwrap());
            let qlimit = u32::from_le_bytes(o[4..8].try_into().unwrap());
            match with(|i| i.construct(who, flags, qlimit, a[3])) {
                Ok(n) => {
                    if put32(cx, a[4], n) {
                        kr::SUCCESS
                    } else {
                        with(|i| {
                            i.guard(who, n, a[3], false);
                            i.destroy(who, n)
                        });
                        kr::INVALID_ADDRESS
                    }
                }
                Err(e) => e,
            }
        }
        // destruct(task, name, srdelta, guard)
        25 => with(|i| i.destruct(who, a[2] as u32, a[3] as u32 as i32, a[4])),
        // get_attributes(task, name, flavor, info*, count*)
        40 => {
            let Ok(cb) = cx.copy_in(a[5], 4) else { return kr::INVALID_ADDRESS };
            let max = u32::from_le_bytes(cb[..4].try_into().unwrap()) as usize;
            match with(|i| i.get_attributes(who, a[2] as u32, a[3] as u32)) {
                Ok(v) => {
                    if max < v.len() && a[3] != 2 {
                        return kr::FAILURE;
                    }
                    let n = v.len().min(max);
                    let mut b = Vec::with_capacity(n * 4);
                    for w in &v[..n] {
                        b.extend_from_slice(&w.to_le_bytes());
                    }
                    if cx.copy_out_any(a[4], &b).is_err() || !put32(cx, a[5], n as u32) {
                        return kr::INVALID_ADDRESS;
                    }
                    kr::SUCCESS
                }
                Err(e) => e,
            }
        }
        41 => with(|i| i.guard(who, a[2] as u32, a[3], true)),
        42 => with(|i| i.guard(who, a[2] as u32, a[3], false)),
        // type(task, name, type*)
        76 => match with(|i| i.port_type(who, a[2] as u32)) {
            Ok(t) => {
                if put32(cx, a[3], t) {
                    kr::SUCCESS
                } else {
                    kr::INVALID_ADDRESS
                }
            }
            Err(e) => e,
        },
        // request_notification, packed by the kernel: (task | name << 32, msgid | sync << 32,
        // notify | disp << 32, previous*)
        77 => {
            let name = (a[1] >> 32) as u32;
            let (id, sync) = (a[2] as u32 as i32, (a[2] >> 32) as u32);
            let (notify, disp) = (a[3] as u32, (a[3] >> 32) as u8);
            match with(|i| i.request_notification(who, name, id, sync, notify, disp)) {
                Ok(prev) => {
                    if put32(cx, a[4], prev) {
                        kr::SUCCESS
                    } else {
                        kr::INVALID_ADDRESS
                    }
                }
                Err(e) => e,
            }
        }
        _ => kr::NOT_SUPPORTED,
    }
}

/// The semaphore traps (`a[0]` = the trap number).
fn sem_trap(cx: &Cx, who: &Caller, a: [u64; 6]) -> Answer {
    let rel = |sec: u64, nsec: u64| (sec as u32 as u64).saturating_mul(1_000_000_000).saturating_add((nsec as u32 as u64).min(999_999_999));
    let wait = |name: u32, timeout: Option<u64>| -> Answer {
        let r = with(|i| match i.sem_wait(who, name, timeout == Some(0)) {
            Some(r) => Some(r),
            None => {
                i.wait_sem(cx.id, who, name, timeout.map(|t| now_ns().saturating_add(t)));
                None
            }
        });
        match r {
            Some(r) => (r, 0),
            None => (0, LX_REPLY_PENDING),
        }
    };
    match a[0] {
        33 | 35 => (with(|i| i.sem_signal(who, a[1] as u32, false)), 0),
        34 => (with(|i| i.sem_signal(who, a[1] as u32, true)), 0),
        36 => wait(a[1] as u32, None),
        37 => match with(|i| i.sem_signal(who, a[2] as u32, false)) {
            kr::SUCCESS => wait(a[1] as u32, None),
            e => (e, 0),
        },
        38 => wait(a[1] as u32, Some(rel(a[2], a[3]))),
        39 => match with(|i| i.sem_signal(who, a[2] as u32, false)) {
            kr::SUCCESS => wait(a[1] as u32, Some(rel(a[3], a[4]))),
            e => (e, 0),
        },
        _ => (kr::NOT_SUPPORTED, 0),
    }
}

/// `LX_MACH_INFO`: op 0 writes the counts (7 u64: spaces, ports, sets, messages, waiting
/// calls, set-aside messages, bytes) to `buf` (root only: they are everyone's); op 1
/// answers the caller's own names. (The kernel lets only macOS programs call.)
fn info(cx: &Cx, who: &Caller, a: [u64; 6]) -> i64 {
    match a[0] {
        0 => {
            if who.ids.euid != 0 {
                return -1; // EPERM
            }
            let k = with(|i| i.counts());
            let mut b = Vec::new();
            for v in [k.spaces as u64, k.ports as u64, k.psets as u64, k.msgs as u64, k.waiters as u64, k.staged as u64, k.bytes] {
                b.extend_from_slice(&v.to_le_bytes());
            }
            if cx.copy_out(a[1], &b).is_err() {
                return -14;
            }
            0
        }
        1 => with(|i| i.names_of(cx.c.tgid)) as i64,
        _ => EINVAL,
    }
}
