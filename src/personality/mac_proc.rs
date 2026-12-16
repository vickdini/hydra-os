//! # The macOS personality, stage 2: `proc_info` basics (wave 15, Group N; wave15 GN)
//!
//! libproc's `proc_info` (BSD 336: `callnum, pid, flavor, arg, buffer, buffersize`), for what
//! libSystem and the first programs ask: the calling process's `proc_bsdinfo`,
//! `proc_bsdshortinfo`, `proc_taskinfo`, `proc_uniqidentifierinfo` and its path
//! (`proc_pidpath`), and the list of the processes the caller sees (`proc_listpids`). The
//! records are built by [`super::mac_layouts`] (host-tested). Another process's details answer
//! `ESRCH` in stage 2 step 1 (its credentials are the Linux layer's to give; mach-server and
//! the process service will), so no process learns more of another than `ps` shows on Linux.

use alloc::vec::Vec;

use super::linux_call;
use super::mac_layouts::{self as ml, pcall, pflavor};
use crate::compat::linux::vfs::copy_out;

const ESRCH: i64 = -3;
const ENOMEM: i64 = -12;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;
const ENOTSUP: i64 = -95;

/// The calling process's facts.
fn my_facts() -> ml::ProcFacts {
    let (_, pid) = crate::compat::linux::proc::current_ids();
    let exe = crate::task::with_current_task_mut(|t| Vec::from(t.exe_path().as_bytes())).unwrap_or_default();
    let uid = linux_call(107, [0; 6]) as u32;
    let gid = linux_call(108, [0; 6]) as u32;
    ml::ProcFacts {
        pid: pid as u32,
        ppid: crate::compat::linux::proc::getppid() as u32,
        pgid: linux_call(121, [0; 6]) as u32,
        ruid: linux_call(102, [0; 6]) as u32,
        uid,
        svuid: uid,
        rgid: linux_call(104, [0; 6]) as u32,
        gid,
        svgid: gid,
        zombie: false,
        comm: ml::comm_of(&exe),
        start: (0, 0),
        threads: crate::compat::linux::proc::thread_ids_of(pid).len() as u32,
        nfiles: 0,
        tpgid: 0,
    }
}

fn give(buf: u64, size: u64, rec: &[u8]) -> Result<i64, i64> {
    if (size as usize) < rec.len() {
        return Err(ENOMEM);
    }
    copy_out(buf, rec).map_err(|_| EFAULT)?;
    Ok(rec.len() as i64)
}

/// `proc_info(callnum, pid, flavor, arg, buffer, buffersize)`.
pub fn proc_info(a: [u64; 6]) -> i64 {
    match inner(a) {
        Ok(v) => v,
        Err(e) => e,
    }
}

fn inner(a: [u64; 6]) -> Result<i64, i64> {
    let [call, pid, flavor, arg, buf, size] = a;
    let (_, me) = crate::compat::linux::proc::current_ids();
    match call {
        pcall::LISTPIDS => {
            // (type, typeinfo) = (pid, flavor) here, as libproc passes them
            let mine = my_facts();
            // (the list holds view IDs: the caller is there by its own number)
            let own = crate::lx::procview_kernel::own_number(me);
            // (wave17 G17-A review L4: a listed process's parent as the caller numbers it)
            let view = crate::lx::procview::ProcView::current();
            let parent_in_view = |p: u64| -> u64 {
                let procs = crate::compat::linux::proc::PROCS.lock();
                let parent = view.inward(&*procs, p).and_then(|s| procs.get(&s)).map_or(0, |q| q.ppid);
                view.outward(&*procs, parent)
            };
            let pids: Vec<u32> = crate::compat::linux::proc::visible_pids()
                .into_iter()
                .filter(|&p| {
                    if p == own {
                        ml::listpids_match(pid, flavor, &mine).unwrap_or(false)
                    } else {
                        // others: by pid only, for the types that need no credentials
                        pid == ml::ptype::ALL_PIDS || (pid == ml::ptype::PPID_ONLY && parent_in_view(p) == flavor as u32 as u64)
                    }
                })
                .map(|p| p as u32)
                .collect();
            if ml::listpids_match(pid, flavor, &mine).is_none() {
                return Err(EINVAL);
            }
            if buf == 0 {
                // the size the list needs
                return Ok((pids.len() as i64 + 8) * 4);
            }
            let b = ml::pid_list(&pids, (size as usize).min(1 << 20));
            copy_out(buf, &b).map_err(|_| EFAULT)?;
            Ok(b.len() as i64)
        }
        pcall::PIDINFO => {
            // (a view ID: the caller by its own number; wave17 G17-A review L4)
            let target = pid as u32 as u64;
            if target != crate::lx::procview_kernel::own_number(me) && target != 0 {
                return Err(ESRCH);
            }
            let _ = arg;
            let p = my_facts();
            match flavor {
                pflavor::TBSDINFO => give(buf, size, &ml::bsdinfo(&p)),
                pflavor::T_SHORTBSDINFO => give(buf, size, &ml::shortbsdinfo(&p)),
                pflavor::TASKINFO => give(buf, size, &ml::taskinfo(&p, 0, 0, 0, 0)),
                pflavor::UNIQIDENTIFIERINFO => {
                    let mut r = [0u8; ml::UNIQID_LEN];
                    r[16..24].copy_from_slice(&(p.pid as u64).to_le_bytes());
                    r[24..32].copy_from_slice(&(p.ppid as u64).to_le_bytes());
                    give(buf, size, &r)
                }
                pflavor::PATHINFO => {
                    let exe = crate::task::with_current_task_mut(|t| Vec::from(t.exe_path().as_bytes())).unwrap_or_default();
                    let room = (size as usize).min(ml::PIDPATHINFO_MAXSIZE);
                    if exe.len() + 1 > room {
                        return Err(ENOMEM);
                    }
                    let mut b = exe;
                    b.push(0);
                    copy_out(buf, &b).map_err(|_| EFAULT)?;
                    Ok(0)
                }
                // wave15 GO: the file mapped at `arg` (dyld finds its own path so)
                pflavor::REGIONPATH => {
                    let mm = crate::compat::linux::mm::current_mm().ok_or(ESRCH)?;
                    let found = mm.lock().find_vma(arg).map(|v| (v.start, v.end, v.name.clone()));
                    let (start, end, name) = found.ok_or(EINVAL)?;
                    give(buf, size, &ml::regionpath(start, end, name.as_deref().map(|n| n.as_bytes())))
                }
                _ => {
                    super::macos::note_missing(336, Some(flavor | (call << 32)));
                    Err(ENOTSUP)
                }
            }
        }
        // PROC_INFO_CALL_SETCONTROL (dirty tracking, PCONTROL): accepted, nothing to keep
        pcall::SETCONTROL => Ok(0),
        _ => {
            super::macos::note_missing(336, Some(call << 32));
            Err(ENOTSUP)
        }
    }
}
