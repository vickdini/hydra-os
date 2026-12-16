//! wave13 GFX: the jail calls' kernel glue (`src/personality/fbsd_jail.rs`): the `iovec`s of
//! `jail_set`/`jail_get` (names, values, errmsg, value lengths written back), root only,
//! attach (chroot + chdir through the Linux calls, the process's jail and namespaces, the
//! capability bound, the identity epoch), remove (SIGKILL to the jail's processes),
//! `modfind`.

use std::sync::Mutex;

use hydra_hosttests_t33::arch::syscall::SyscallFrame;
use hydra_hosttests_t33::compat::linux::{IDENT_CHANGES, LINUX_CALLS};
use hydra_hosttests_t33::fake::UTS_SET;
use hydra_hosttests_t33::fake;
use hydra_hosttests_t33::personality::fbsd_jail::{self as jail, *};

fn serial() -> std::sync::MutexGuard<'static, ()> {
    static L: Mutex<()> = Mutex::new(());
    let g = L.lock().unwrap_or_else(|e| e.into_inner());
    fake::reset();
    fake::PROCS.lock().clear();
    fake::PROCS.lock().insert(1, fake::Process { pid: 1, ..Default::default() });
    fake::PROCS.lock().insert(2, fake::Process { pid: 2, ..Default::default() });
    // root with CAP_SYS_ADMIN
    fake::CAPS.set(Some(u64::MAX));
    g
}

/// An iovec array of (name, value) pairs; values are owned buffers the test reads back.
struct Iov {
    names: Vec<Vec<u8>>,
    vals: Vec<Vec<u8>>,
    raw: Vec<u64>,
}

impl Iov {
    fn new(pairs: &[(&str, Vec<u8>)]) -> Iov {
        let names: Vec<Vec<u8>> = pairs.iter().map(|(n, _)| {
            let mut b = n.as_bytes().to_vec();
            b.push(0);
            b
        }).collect();
        let vals: Vec<Vec<u8>> = pairs.iter().map(|(_, v)| v.clone()).collect();
        let mut x = Iov { names, vals, raw: Vec::new() };
        x.build();
        x
    }
    fn build(&mut self) {
        self.raw.clear();
        for i in 0..self.names.len() {
            self.raw.push(self.names[i].as_ptr() as u64);
            self.raw.push(self.names[i].len() as u64);
            self.raw.push(if self.vals[i].is_empty() { 0 } else { self.vals[i].as_mut_ptr() as u64 });
            self.raw.push(self.vals[i].len() as u64);
        }
    }
    fn ptr(&self) -> u64 {
        self.raw.as_ptr() as u64
    }
    fn n(&self) -> u64 {
        self.names.len() as u64 * 2
    }
    fn len_of(&self, i: usize) -> u64 {
        self.raw[i * 4 + 3]
    }
}

fn s(v: &str) -> Vec<u8> {
    let mut b = v.as_bytes().to_vec();
    b.push(0);
    b
}
fn int(v: i32) -> Vec<u8> {
    v.to_le_bytes().to_vec()
}

fn call(id: u16, a: [u64; 6]) -> i64 {
    // (every 4 bytes 0x4000, S_IFDIR: what the fake stat of a jail's path finds there)
    let mut stack: Vec<u8> = (0..8192).map(|i| if i % 4 == 1 { 0x40 } else { 0 }).collect();
    let mut f = SyscallFrame { rsp: stack.as_mut_ptr() as u64 + 8192, ..Default::default() };
    jail::local_call(id, &mut f, a).r
}

#[test]
fn create_get_and_errmsg() {
    let _g = serial();
    let iov = Iov::new(&[("name", s("fxt")), ("path", s("/j")), ("host.hostname", s("jh")), ("persist", vec![]), ("errmsg", vec![0u8; 64])]);
    let jid = call(L_JAIL_SET, [iov.ptr(), iov.n(), 1, 0, 0, 0]);
    assert!(jid > 0, "{jid}");
    assert!(UTS_SET.with_borrow(|v| v.iter().any(|(_, h)| h == "jh")), "the jail's UTS namespace got its name");
    // unknown parameter: ENOENT with the message in errmsg
    let bad = Iov::new(&[("name", s("x")), ("bogus", int(1)), ("errmsg", vec![0u8; 64])]);
    assert_eq!(call(L_JAIL_SET, [bad.ptr(), bad.n(), 1, 0, 0, 0]), -2);
    let msg = String::from_utf8_lossy(&bad.vals[2]).into_owned();
    assert!(msg.starts_with("unknown parameter: bogus"), "{msg}");
    // jail_get by name: the value and its length come back
    let get = Iov::new(&[("name", s("fxt")), ("host.hostname", vec![0u8; 256]), ("jid", int(0)), ("path", vec![0u8; 4])]);
    assert_eq!(call(L_JAIL_GET, [get.ptr(), get.n(), 0, 0, 0, 0]), jid);
    assert_eq!(&get.vals[1][..3], b"jh\0");
    assert_eq!(get.len_of(1), 3);
    assert_eq!(i32::from_le_bytes(get.vals[2][..4].try_into().unwrap()) as i64, jid);
    assert_eq!(&get.vals[3][..3], b"/j\0", "a short buffer keeps a NUL");
    // lastjid
    let walk = Iov::new(&[("lastjid", int(0))]);
    let first = call(L_JAIL_GET, [walk.ptr(), walk.n(), 0, 0, 0, 0]);
    assert!(first > 0 && first <= jid, "the first jail ({first}; others may be left by other tests)");
    // odd iovec counts
    assert_eq!(call(L_JAIL_GET, [walk.ptr(), 1, 0, 0, 0, 0]), -22);
    call(L_JAIL_REMOVE, [jid as u64, 0, 0, 0, 0, 0]);
}

#[test]
fn root_only() {
    let _g = serial();
    fake::CAPS.set(Some(0));
    let iov = Iov::new(&[("name", s("nope")), ("persist", vec![])]);
    assert_eq!(call(L_JAIL_SET, [iov.ptr(), iov.n(), 1, 0, 0, 0]), -1);
    assert_eq!(call(L_JAIL_ATTACH, [1, 0, 0, 0, 0, 0]), -1);
    assert_eq!(call(L_JAIL_REMOVE, [1, 0, 0, 0, 0, 0]), -1);
}

#[test]
fn attach_moves_the_process() {
    let _g = serial();
    let iov = Iov::new(&[("name", s("att")), ("path", s("/jr")), ("persist", vec![]), ("vnet", int(1))]);
    let jid = call(L_JAIL_SET, [iov.ptr(), iov.n(), 1, 0, 0, 0]);
    assert!(jid > 0);
    LINUX_CALLS.with_borrow_mut(|v| v.clear());
    let changes = IDENT_CHANGES.get();
    assert_eq!(call(L_JAIL_ATTACH, [jid as u64, 0, 0, 0, 0, 0]), 0);
    // wave17 G17-A: joining a jail changes the caller's process view: the identity caches
    // (which hold it) are refreshed
    assert!(IDENT_CHANGES.get() > changes, "attach bumps the identity epoch");
    let calls: Vec<u64> = LINUX_CALLS.with_borrow(|v| v.iter().map(|c| c.0).collect());
    assert_eq!(calls, vec![161, 80], "chroot, then chdir");
    let p = fake::PROCS.lock();
    let me = p.get(&1).unwrap();
    assert_eq!(me.ns.jail as i64, jid);
    assert!(me.ns.uts != 0 && me.ns.ipc != 0 && me.ns.net != 0, "UTS, IPC and (vnet) network namespaces");
    drop(p);
    assert_eq!(fake::CAPS.get().unwrap() & (1 << 21), 0, "CAP_SYS_ADMIN dropped by the bound");
    assert_ne!(fake::CAPS.get().unwrap() & (1 << 12), 0, "a vnet jail keeps CAP_NET_ADMIN");
    assert_eq!(vnet_of(jid as u32), Some(fake::PROCS.lock().get(&1).unwrap().ns.net));
    // (the process view a jail gives: tests/host-w17-a)
    // attaching to an unknown jail
    fake::CAPS.set(Some(u64::MAX));
    assert_eq!(call(L_JAIL_ATTACH, [999, 0, 0, 0, 0, 0]), -22);
}

#[test]
fn remove_kills_members() {
    let _g = serial();
    let iov = Iov::new(&[("name", s("rm")), ("persist", vec![])]);
    let jid = call(L_JAIL_SET, [iov.ptr(), iov.n(), 1, 0, 0, 0]) as u32;
    fake::PROCS.lock().get_mut(&2).unwrap().ns.jail = jid;
    assert_eq!(call(L_JAIL_REMOVE, [jid as u64, 0, 0, 0, 0, 0]), 0);
    let sigs = hydra_hosttests_t33::compat::linux::SIGNALS.with_borrow(|v| v.clone());
    assert!(sigs.iter().any(|&(pid, sig, _)| pid == 2 && sig == 9), "SIGKILL to the process in the jail: {sigs:?}");
    assert_eq!(call(L_JAIL_REMOVE, [jid as u64 + 100, 0, 0, 0, 0, 0]), -22);
}

#[test]
fn modfind_knows_built_in_modules() {
    let _g = serial();
    assert!(call(L_MODFIND, [b"mqueuefs\0".as_ptr() as u64, 0, 0, 0, 0, 0]) > 0);
    assert_eq!(call(L_MODFIND, [b"vmm\0".as_ptr() as u64, 0, 0, 0, 0, 0]), -2);
}
