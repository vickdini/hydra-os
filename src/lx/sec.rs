//! # lx-sec's kernel side (wave 6, Group 24)
//!
//! Keys and bpf moved out of linux-server into their own service, lx-sec
//! (`userland/drivers/lx-sec`, `LXS_SEC`, endpoint 0x31). Routing, restart and the rest are
//! the generic service machinery; what is specific to lx-sec lives here.
//!
//! ## bpf map element commands through the copy area
//!
//! `bpf(BPF_MAP_LOOKUP_ELEM, attr, size)` names its key and value by pointers *inside* the
//! attribute block, which the copy-in table cannot see: the server had to fetch the key and
//! store the value with two client-memory calls (about 0.8 us each), which put a forwarded
//! lookup over the 3 us budget. The `T_FDAT1` step reads the block's first word anyway (the
//! map's descriptor); it now reads its first 24 bytes, and for a bpf map object and an element
//! command [`bpf_prepare`] puts the key and value pointers into the call's unused argument
//! words `args[3]` and `args[4]` (bpf has three arguments; the kernel clears 3 to 5 first, so
//! nothing the program left in those registers reaches the server), with the lengths in
//! `args[5]`. [`bpf_desc`] adds them to the copy-in table like any other pointer argument: the key in, the
//! value in (update) or room for it out (lookup), so the server's `Cx::copy_in`/`copy_out`
//! find them in the page. The lengths come from the object's tag, which lx-sec sets when it
//! installs a map's descriptor (`key_size | user_value_size << 32`).

use crate::ipc::protocol::{LxCall, LX_OBJ_KIND_BPF_MAP};
use crate::lx::copy::{fixed, Arg, Desc};

/// bpf's system call number.
pub const NR_BPF: u64 = 321;
/// Bytes of the attribute block [`bpf_prepare`] looks at: map fd (4), pad (4), key (8),
/// value (8).
pub const ATTR_HEAD: usize = 24;

/// `args[5]`: the value is output (lookup).
const V_OUT: u64 = 1 << 40;
/// `args[5]`: the value is input (update).
const V_IN: u64 = 1 << 41;

/// Clears bpf's unused argument words (before anything else looks at them).
pub fn bpf_clear(c: &mut LxCall) {
    if c.nr == NR_BPF {
        c.args[3] = 0;
        c.args[4] = 0;
        c.args[5] = 0;
    }
}

/// How many bytes of the attribute block to read for the `T_FDAT1` step: [`ATTR_HEAD`] when
/// the caller's block is that long, otherwise just the descriptor.
pub fn attr_len(c: &LxCall) -> usize {
    if c.nr == NR_BPF && c.args[2] as usize >= ATTR_HEAD {
        ATTR_HEAD
    } else {
        4
    }
}

/// A bpf call whose attribute block names a server object of kind `kind` with tag `tag`
/// (`head`: the block's first bytes, as read): for a map element command, the key and value
/// pointers go to `args[3]`/`args[4]` and their lengths to `args[5]`, for [`bpf_desc`].
pub fn bpf_prepare(c: &mut LxCall, head: &[u8], kind: u32, tag: u64) {
    if c.nr != NR_BPF || kind != LX_OBJ_KIND_BPF_MAP || tag == 0 || head.len() < ATTR_HEAD {
        return;
    }
    let key = u64::from_le_bytes(head[8..16].try_into().unwrap());
    let val = u64::from_le_bytes(head[16..24].try_into().unwrap());
    let (klen, vlen) = (tag & 0xF_FFFF, (tag >> 32) & 0xF_FFFF);
    let mode = match c.args[0] {
        // LOOKUP_ELEM, LOOKUP_AND_DELETE_ELEM: key in, value out
        1 | 21 => V_OUT,
        // UPDATE_ELEM: key and value in
        2 => V_IN,
        // DELETE_ELEM: the key only
        3 => 0,
        // GET_NEXT_KEY: key in (may be NULL), the next key out where the value pointer is
        4 => {
            c.args[3] = key;
            c.args[4] = val;
            c.args[5] = klen | klen << 20 | V_OUT;
            return;
        }
        _ => return,
    };
    c.args[3] = key;
    c.args[4] = if mode == 0 { 0 } else { val };
    c.args[5] = klen | vlen << 20 | mode;
}

/// The copy-in table entry `desc` of call `nr` with what [`bpf_prepare`] described added:
/// the key and value become entries 3 and 4, copied after the attribute block like any
/// other pointer argument (Group 22's `place`: straight into the worker's page). What does
/// not fit is simply not copied (the server falls back by itself); a key or input value
/// that faults fails the call with `-EFAULT` (as Linux's copy of the key would).
pub fn bpf_desc(mut desc: Desc, nr: u64, args: &[u64; 6]) -> Desc {
    let x = args[5];
    // (only bpf: other calls' sixth argument is theirs)
    if nr != NR_BPF || x == 0 {
        return desc;
    }
    let (klen, vlen) = (x & 0xF_FFFF, (x >> 20) & 0xF_FFFF);
    let fits = |n: u64| n > 0 && n <= crate::ipc::protocol::LX_DATA_SIZE as u64;
    let key = if fits(klen) { Arg::In(fixed(klen as u16)) } else { Arg::None };
    let value = if !fits(vlen) {
        Arg::None
    } else if x & V_OUT != 0 {
        Arg::Out(fixed(vlen as u16))
    } else if x & V_IN != 0 {
        Arg::In(fixed(vlen as u16))
    } else {
        Arg::None
    };
    desc[3] = key;
    desc[4] = value;
    desc
}

// Host tests (test wave, Group 30): tests/host-t30 compiles this file with them
#[cfg(test)]
#[path = "../../tests/host-t30/unit/lx_sec.rs"]
pub(crate) mod tests;

// w31-s begin: keys for the kernel (dm-crypt's keyring keys)

/// The payload of the `logon` or `user` key `desc` that the calling Linux thread finds
/// through its keyrings (Linux's in-kernel `request_key(type, desc, NULL)`), from the key
/// service (`MSG_LX_KEY_PAYLOAD`): dm-crypt's `:<size>:logon:<desc>` table keys, which
/// cryptsetup puts in its thread keyring for a LUKS2 volume. The window's copies (the request
/// and the payload) are wiped before this returns; the caller keeps the payload in a
/// `Secret` at once. `ENOKEY` when the key calls are not the key service's or it is not there.
pub fn kernel_key(ktype: &str, desc: &str) -> Result<alloc::vec::Vec<u8>, i64> {
    key_request(crate::ipc::protocol::MSG_LX_KEY_PAYLOAD, ktype, desc)
}

/// A crypt device whose key was the `logon` key `desc` went: lx-sec invalidates the keys of
/// that name (cryptsetup's `cryptsetup:...` only) the current task owns
/// (`MSG_LX_KEY_DROP`): cryptsetup leaves a LUKS2 volume key in the thread keyring of the
/// thread that activated it, and udisksd's worker threads live on after the lock.
pub fn drop_volume_key(desc: &str) {
    if desc.starts_with("cryptsetup:") {
        let _ = key_request(crate::ipc::protocol::MSG_LX_KEY_DROP, "logon", desc);
    }
}

/// [`kernel_key`] and [`drop_volume_key`]: request `msg` about key `ktype`/`desc` with the
/// current task's credentials (a drop's reply is a count: no payload).
fn key_request(msg: u32, ktype: &str, desc: &str) -> Result<alloc::vec::Vec<u8>, i64> {
    use crate::ipc::protocol::{LXS_SEC, LX_PROC_KEYS_GROUPS_OFF, LX_PROC_KEYS_TEXT_MAX, LX_PROC_KEYS_TEXT_OFF, MSG_LX_KEY_PAYLOAD};
    const ENOKEY: i64 = -126;
    const EINVAL: i64 = -22;
    if !super::keys_forwarded() || !super::svc::online(LXS_SEC) {
        return Err(ENOKEY);
    }
    if ktype.len() > 64 || desc.len() > 4096 {
        return Err(EINVAL);
    }
    let tid = crate::task::with_current_task_mut(|t| t.id.0).ok_or(ENOKEY)?;
    let (tid, tgid, euid, egid, caps) = crate::task::SCHEDULER
        .lock()
        .with_task_mut(crate::task::TaskId(tid), |t| (t.id.0, t.tgid, t.euid, t.egid, if t.caps.in_userns { 0 } else { t.caps.effective }))
        .ok_or(ENOKEY)?;
    let groups: alloc::vec::Vec<u32> = crate::compat::linux::proc::PROCS.lock().get(&tgid).map(|p| p.groups.clone()).unwrap_or_default();
    let ep = super::svc::endpoint_of(LXS_SEC);
    let _window = crate::ipc::service::hold_window(ep);
    let win = crate::ipc::service::window(ep).ok_or(ENOKEY)?;
    let n = groups.len().min(1000);
    win[LX_PROC_KEYS_GROUPS_OFF..LX_PROC_KEYS_GROUPS_OFF + 4].copy_from_slice(&(n as u32).to_le_bytes());
    for (i, g) in groups[..n].iter().enumerate() {
        let o = LX_PROC_KEYS_GROUPS_OFF + 4 + i * 4;
        win[o..o + 4].copy_from_slice(&g.to_le_bytes());
    }
    let o = LX_PROC_KEYS_TEXT_OFF;
    let (t, d) = (ktype.as_bytes(), desc.as_bytes());
    win[o..o + 4].copy_from_slice(&(t.len() as u32).to_le_bytes());
    win[o + 4..o + 8].copy_from_slice(&(d.len() as u32).to_le_bytes());
    win[o + 8..o + 8 + t.len()].copy_from_slice(t);
    win[o + 8 + t.len()..o + 8 + t.len() + d.len()].copy_from_slice(d);
    let m = crate::ipc::Message::with_args(msg, [tid, tgid, euid as u64 | (egid as u64) << 32, caps]);
    let r = crate::ipc::service::call(ep, m, crate::ipc::service::CALL_TIMEOUT_TICKS);
    let out = match r {
        Ok(r) if msg != MSG_LX_KEY_PAYLOAD && (r.args[0] as i64) >= 0 => Ok(alloc::vec::Vec::new()),
        Ok(r) if (r.args[0] as i64) >= 0 && (r.args[0] as usize) <= LX_PROC_KEYS_TEXT_MAX => {
            let len = r.args[0] as usize;
            Ok(win[o..o + len].to_vec())
        }
        Ok(r) if (r.args[0] as i64) < 0 => Err(r.args[0] as i64),
        _ => Err(ENOKEY),
    };
    // (whatever the service left there: the payload, or the request if it never answered)
    let used = match &out {
        Ok(s) => s.len().max(8 + t.len() + d.len()),
        Err(_) => 8 + t.len() + d.len(),
    };
    for b in win[o..o + used].iter_mut() {
        // SAFETY: a byte of the window
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    out
}

/// Threads that made a key call (`add_key`, `request_key`, `keyctl`): only they can have a
/// thread keyring in lx-sec. Lock-free and allocation-free (review 1: key calls take the
/// forwarding fast path, which must not wait for kernel locks): a full table only means a
/// thread's keyring stays until its process ends, as before.
static KEY_THREADS: [core::sync::atomic::AtomicU64; 256] = [const { core::sync::atomic::AtomicU64::new(0) }; 256];

/// A key call of the current thread goes to lx-sec: its end will be told
/// ([`thread_gone`]). Called on both forwarding paths (`fast_entry`, `forward`).
pub fn key_call() {
    use core::sync::atomic::Ordering;
    let tid = crate::task::CURRENT_TID.load(Ordering::Relaxed);
    if tid == 0 || KEY_THREADS.iter().any(|s| s.load(Ordering::Relaxed) == tid) {
        return;
    }
    for s in KEY_THREADS.iter() {
        if s.compare_exchange(0, tid, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            return;
        }
    }
}

/// Thread `tid` of process `tgid` ended: if it made key calls, lx-sec drops its thread
/// keyring (`LX_NOTE_THREAD_EXIT`), as Linux does when a thread exits; until now it went only
/// with the process, so a daemon's worker thread (udisksd unlocking a LUKS2 volume through
/// cryptsetup) kept cryptsetup's volume key in its thread keyring while the daemon ran.
pub fn thread_gone(tid: u64, tgid: u64) {
    use core::sync::atomic::Ordering;
    if tid == 0 {
        return;
    }
    let mut had = false;
    for s in KEY_THREADS.iter() {
        if s.compare_exchange(tid, 0, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            had = true;
        }
    }
    if had {
        super::note(crate::ipc::protocol::LX_NOTE_THREAD_EXIT, tid, tgid, 0);
    }
}
// w31-s end
