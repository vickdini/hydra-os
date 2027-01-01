// w31-q begin (the whole file)
//! # NT synchronization objects: the state machine behind `/dev/ntsync`
//!
//! Steam stage S4 (group 31-Q). Written from Linux's user-space interface
//! (`include/uapi/linux/ntsync.h`) and its documentation
//! (`Documentation/userspace-api/ntsync.rst`); no Linux driver code. The device glue (file
//! descriptors, user memory, sleeping) is [`super::ntsync`]; this file has no kernel
//! dependencies, so the host tests (`tests/host-w31-q`) drive it directly.
//!
//! One [`Core`] is one open of `/dev/ntsync` (one Wine prefix's wineserver). It holds the
//! objects made through that open and the threads waiting on them; one lock (the caller's)
//! guards it all, which makes every operation, and in particular a wait-all acquisition,
//! atomic with respect to every other.
//!
//! - **Semaphore**: a count and a fixed maximum; signaled while the count is nonzero, a
//!   satisfied wait takes one.
//! - **Mutex**: an owner id (0: none) and a recursion count; signaled for a waiter when it
//!   has no owner or the waiter is its owner (and the count can still grow). `MUTEX_KILL`
//!   (the emulator's report that the owning thread died) leaves it ownerless and
//!   *abandoned*: the next acquisition reports `EOWNERDEAD`.
//! - **Event**: signaled or not; an auto-reset event is designaled by the wait it satisfies,
//!   a manual-reset one stays signaled. Pulse signals, wakes and designals as one step.
//!
//! Waking is done by the signaling side, as Linux does: when an object becomes signaled,
//! the waiters on it are tried in the order they began to wait (wait-all waiters first),
//! and the objects a satisfied waiter acquires are consumed on its behalf at once, before
//! anyone else can see them. So a post of one to a semaphore satisfies exactly one waiter,
//! a pulse reaches only the threads waiting at that moment, and a woken thread never finds
//! its object taken again. The woken waiter ids are returned to the caller, which wakes
//! their threads.
//!
//! Errors are positive Linux errno values.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// `EPERM`: the mutex is not the caller's.
pub const EPERM: i32 = 1;
/// `EINVAL`: a bad argument or an object of the wrong kind.
pub const EINVAL: i32 = 22;
/// `EOVERFLOW`: a semaphore release would pass the maximum.
pub const EOVERFLOW: i32 = 75;
/// `EOWNERDEAD`: an abandoned mutex was read or acquired.
pub const EOWNERDEAD: i32 = 130;

/// `NTSYNC_MAX_WAIT_COUNT`: objects in one wait.
pub const MAX_WAIT_COUNT: usize = 64;

/// An object's id within its [`Core`].
pub type ObjId = u32;
/// A waiter's id within its [`Core`].
pub type WaitId = u64;

/// What an object is, with its state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A semaphore.
    Sem {
        /// The current count.
        count: u32,
        /// The maximum, fixed at creation.
        max: u32,
    },
    /// A mutex.
    Mutex {
        /// The owner's id (0: none).
        owner: u32,
        /// The recursion count (0 exactly when there is no owner).
        count: u32,
        /// Abandoned: its owner died holding it.
        dead: bool,
    },
    /// An event.
    Event {
        /// Manual-reset (otherwise auto-reset).
        manual: bool,
        /// Signaled.
        signaled: bool,
    },
}

struct Obj {
    kind: Kind,
    /// Waiters for which this object is one of several alternatives (wait-any), or the
    /// alert of a wait-all; in the order they began to wait.
    any: Vec<WaitId>,
    /// Wait-all waiters that need this object; in the order they began to wait.
    all: Vec<WaitId>,
}

struct Waiter {
    objs: Vec<ObjId>,
    all: bool,
    owner: u32,
    alert: Option<ObjId>,
    done: Option<Outcome>,
}

/// How a wait ended well.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// The index of the object that ended a wait-any (the lowest, if it is listed twice); 0
    /// for a wait-all; the object count when the alert ended the wait.
    pub index: u32,
    /// An abandoned mutex was among what was acquired (the ioctl fails with `EOWNERDEAD`;
    /// the objects are acquired all the same).
    pub abandoned: bool,
}

/// What [`Core::wait_begin`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Begin {
    /// Satisfied at once (nothing to sleep for).
    Done(Outcome),
    /// Not yet: the caller sleeps until its id is woken, then asks [`Core::wait_poll`], or
    /// gives up with [`Core::wait_cancel`].
    Wait(WaitId),
}

/// One `/dev/ntsync` instance: its objects and waiters.
pub struct Core {
    objs: BTreeMap<ObjId, Obj>,
    waiters: BTreeMap<WaitId, Waiter>,
    next_obj: ObjId,
    next_wait: WaitId,
}

impl Default for Core {
    fn default() -> Self {
        Self::new()
    }
}

fn signaled(k: &Kind, owner: u32) -> bool {
    match *k {
        Kind::Sem { count, .. } => count > 0,
        Kind::Mutex { owner: o, count, .. } => o == 0 || (o == owner && count < u32::MAX),
        Kind::Event { signaled, .. } => signaled,
    }
}

/// Takes object `k` for `owner` (it must be signaled for them); `true` if it was an
/// abandoned mutex.
fn consume(k: &mut Kind, owner: u32) -> bool {
    match k {
        Kind::Sem { count, .. } => {
            *count -= 1;
            false
        },
        Kind::Mutex { owner: o, count, dead } => {
            *o = owner;
            *count += 1;
            core::mem::replace(dead, false)
        },
        Kind::Event { manual, signaled } => {
            if !*manual {
                *signaled = false;
            }
            false
        },
    }
}

impl Core {
    /// An instance with no objects.
    pub const fn new() -> Self {
        Self { objs: BTreeMap::new(), waiters: BTreeMap::new(), next_obj: 1, next_wait: 1 }
    }

    fn add(&mut self, kind: Kind) -> ObjId {
        let id = self.next_obj;
        self.next_obj = self.next_obj.wrapping_add(1).max(1);
        self.objs.insert(id, Obj { kind, any: Vec::new(), all: Vec::new() });
        id
    }

    /// `NTSYNC_IOC_CREATE_SEM`: `EINVAL` if `count` exceeds `max`.
    pub fn create_sem(&mut self, count: u32, max: u32) -> Result<ObjId, i32> {
        if count > max {
            return Err(EINVAL);
        }
        Ok(self.add(Kind::Sem { count, max }))
    }

    /// `NTSYNC_IOC_CREATE_MUTEX`: `EINVAL` if exactly one of `owner` and `count` is 0.
    pub fn create_mutex(&mut self, owner: u32, count: u32) -> Result<ObjId, i32> {
        if (owner == 0) != (count == 0) {
            return Err(EINVAL);
        }
        Ok(self.add(Kind::Mutex { owner, count, dead: false }))
    }

    /// `NTSYNC_IOC_CREATE_EVENT`.
    pub fn create_event(&mut self, manual: bool, signaled: bool) -> ObjId {
        self.add(Kind::Event { manual, signaled })
    }

    /// The object's last descriptor closed. (A waiter holds its objects' descriptors, so
    /// no wait refers to it any more.)
    pub fn destroy(&mut self, id: ObjId) {
        self.objs.remove(&id);
    }

    /// The object's kind and state, if it exists.
    pub fn kind(&self, id: ObjId) -> Option<Kind> {
        self.objs.get(&id).map(|o| o.kind)
    }

    /// Objects in the instance.
    pub fn objects(&self) -> usize {
        self.objs.len()
    }

    /// Waiters not yet collected.
    pub fn waiting(&self) -> usize {
        self.waiters.len()
    }

    fn kind_mut(&mut self, id: ObjId) -> Result<&mut Kind, i32> {
        self.objs.get_mut(&id).map(|o| &mut o.kind).ok_or(EINVAL)
    }

    /// `NTSYNC_IOC_SEM_RELEASE`: adds `add`; `EOVERFLOW` (nothing changed) past the maximum.
    /// Returns the previous count and the woken waiters.
    pub fn sem_release(&mut self, id: ObjId, add: u32) -> Result<(u32, Vec<WaitId>), i32> {
        let Kind::Sem { count, max } = self.kind_mut(id)? else { return Err(EINVAL) };
        let prev = *count;
        match prev.checked_add(add) {
            Some(n) if n <= *max => *count = n,
            _ => return Err(EOVERFLOW),
        }
        Ok((prev, self.wake(id)))
    }

    /// `NTSYNC_IOC_MUTEX_UNLOCK`: `EINVAL` for owner 0, `EPERM` if `owner` does not hold
    /// it. Returns the previous recursion count and the woken waiters.
    pub fn mutex_unlock(&mut self, id: ObjId, owner: u32) -> Result<(u32, Vec<WaitId>), i32> {
        let Kind::Mutex { owner: o, count, .. } = self.kind_mut(id)? else { return Err(EINVAL) };
        if owner == 0 {
            return Err(EINVAL);
        }
        if *o != owner {
            return Err(EPERM);
        }
        let prev = *count;
        *count -= 1;
        if *count > 0 {
            return Ok((prev, Vec::new()));
        }
        *o = 0;
        Ok((prev, self.wake(id)))
    }

    /// `NTSYNC_IOC_MUTEX_KILL`: `owner` died holding it. `EINVAL` for owner 0, `EPERM` if
    /// `owner` does not hold it. Returns the woken waiters.
    pub fn mutex_kill(&mut self, id: ObjId, owner: u32) -> Result<Vec<WaitId>, i32> {
        let Kind::Mutex { owner: o, count, dead } = self.kind_mut(id)? else { return Err(EINVAL) };
        if owner == 0 {
            return Err(EINVAL);
        }
        if *o != owner {
            return Err(EPERM);
        }
        *o = 0;
        *count = 0;
        *dead = true;
        Ok(self.wake(id))
    }

    fn event_mut(&mut self, id: ObjId) -> Result<&mut bool, i32> {
        match self.kind_mut(id)? {
            Kind::Event { signaled, .. } => Ok(signaled),
            _ => Err(EINVAL),
        }
    }

    /// `NTSYNC_IOC_EVENT_SET`: returns the previous state and the woken waiters.
    pub fn event_set(&mut self, id: ObjId) -> Result<(bool, Vec<WaitId>), i32> {
        let s = self.event_mut(id)?;
        let prev = core::mem::replace(s, true);
        Ok((prev, self.wake(id)))
    }

    /// `NTSYNC_IOC_EVENT_RESET`: returns the previous state.
    pub fn event_reset(&mut self, id: ObjId) -> Result<bool, i32> {
        Ok(core::mem::replace(self.event_mut(id)?, false))
    }

    /// `NTSYNC_IOC_EVENT_PULSE`: as set then reset in one step (an auto-reset event
    /// satisfies at most one waiter, a manual-reset one every waiter there is). Returns the
    /// previous state and the woken waiters.
    pub fn event_pulse(&mut self, id: ObjId) -> Result<(bool, Vec<WaitId>), i32> {
        let s = self.event_mut(id)?;
        let prev = core::mem::replace(s, true);
        let woken = self.wake(id);
        *self.event_mut(id)? = false;
        Ok((prev, woken))
    }

    /// `NTSYNC_IOC_SEM_READ`: (count, max).
    pub fn sem_read(&self, id: ObjId) -> Result<(u32, u32), i32> {
        match self.kind(id) {
            Some(Kind::Sem { count, max }) => Ok((count, max)),
            _ => Err(EINVAL),
        }
    }

    /// `NTSYNC_IOC_MUTEX_READ`: (owner, count), and whether it is abandoned (the ioctl then
    /// fails with `EOWNERDEAD`, with both fields 0).
    pub fn mutex_read(&self, id: ObjId) -> Result<(u32, u32, bool), i32> {
        match self.kind(id) {
            Some(Kind::Mutex { owner, count, dead }) => Ok((owner, count, dead)),
            _ => Err(EINVAL),
        }
    }

    /// `NTSYNC_IOC_EVENT_READ`: (manual, signaled).
    pub fn event_read(&self, id: ObjId) -> Result<(bool, bool), i32> {
        match self.kind(id) {
            Some(Kind::Event { manual, signaled }) => Ok((manual, signaled)),
            _ => Err(EINVAL),
        }
    }

    /// Starts `NTSYNC_IOC_WAIT_ANY` (`all` false) or `NTSYNC_IOC_WAIT_ALL` on `objs` for
    /// mutex owner `owner`, ended early by event `alert` if given. `EINVAL`: more than
    /// [`MAX_WAIT_COUNT`] objects, owner 0, an unknown object, an alert that is not an
    /// event, or (wait-all) an object listed twice or also as the alert.
    pub fn wait_begin(&mut self, objs: &[ObjId], all: bool, owner: u32, alert: Option<ObjId>) -> Result<Begin, i32> {
        if objs.len() > MAX_WAIT_COUNT || owner == 0 {
            return Err(EINVAL);
        }
        if objs.iter().any(|o| !self.objs.contains_key(o)) {
            return Err(EINVAL);
        }
        if let Some(a) = alert {
            if !matches!(self.kind(a), Some(Kind::Event { .. })) {
                return Err(EINVAL);
            }
        }
        if all {
            for (i, o) in objs.iter().enumerate() {
                if objs[..i].contains(o) || alert == Some(*o) {
                    return Err(EINVAL);
                }
            }
        }
        let count = objs.len() as u32;
        if all {
            if objs.iter().all(|o| signaled(&self.objs[o].kind, owner)) {
                return Ok(Begin::Done(self.take_all(objs, owner)));
            }
        } else if let Some(i) = objs.iter().position(|o| signaled(&self.objs[o].kind, owner)) {
            let abandoned = consume(&mut self.objs.get_mut(&objs[i]).unwrap().kind, owner);
            return Ok(Begin::Done(Outcome { index: i as u32, abandoned }));
        }
        if let Some(a) = alert {
            if signaled(&self.objs[&a].kind, owner) {
                consume(&mut self.objs.get_mut(&a).unwrap().kind, owner);
                return Ok(Begin::Done(Outcome { index: count, abandoned: false }));
            }
        }
        let id = self.next_wait;
        self.next_wait += 1;
        for (i, o) in objs.iter().enumerate() {
            if objs[..i].contains(o) {
                continue;
            }
            let ob = self.objs.get_mut(o).unwrap();
            if all { ob.all.push(id) } else { ob.any.push(id) }
        }
        if let Some(a) = alert {
            let ob = self.objs.get_mut(&a).unwrap();
            if !ob.any.contains(&id) {
                ob.any.push(id);
            }
        }
        self.waiters.insert(id, Waiter { objs: objs.to_vec(), all, owner, alert, done: None });
        Ok(Begin::Wait(id))
    }

    /// The outcome of waiter `id` once it is satisfied (the waiter is then gone); `None`
    /// while it still waits.
    pub fn wait_poll(&mut self, id: WaitId) -> Option<Outcome> {
        let done = self.waiters.get(&id)?.done?;
        self.waiters.remove(&id);
        Some(done)
    }

    /// Gives waiter `id` up (a timeout or a signal). If it was satisfied meanwhile, its
    /// outcome is returned (it has the objects: the wait succeeded); otherwise nothing
    /// was taken for it and `None` is returned.
    pub fn wait_cancel(&mut self, id: WaitId) -> Option<Outcome> {
        let w = self.waiters.remove(&id)?;
        if w.done.is_some() {
            return w.done;
        }
        self.unlink(id, &w);
        None
    }

    fn unlink(&mut self, id: WaitId, w: &Waiter) {
        for o in w.objs.iter().chain(w.alert.iter()) {
            if let Some(ob) = self.objs.get_mut(o) {
                ob.any.retain(|&x| x != id);
                ob.all.retain(|&x| x != id);
            }
        }
    }

    fn take_all(&mut self, objs: &[ObjId], owner: u32) -> Outcome {
        let mut abandoned = false;
        for o in objs {
            abandoned |= consume(&mut self.objs.get_mut(o).unwrap().kind, owner);
        }
        Outcome { index: 0, abandoned }
    }

    fn satisfy(&mut self, id: WaitId, out: Outcome, woken: &mut Vec<WaitId>) {
        let Some(w) = self.waiters.get_mut(&id) else { return };
        w.done = Some(out);
        let objs = core::mem::take(&mut w.objs);
        let alert = w.alert;
        let tmp = Waiter { objs, all: false, owner: 0, alert, done: None };
        self.unlink(id, &tmp);
        woken.push(id);
    }

    /// Object `x` may have become signaled: satisfies what waiters it can, wait-all ones
    /// first, each in the order they began to wait.
    fn wake(&mut self, x: ObjId) -> Vec<WaitId> {
        let mut woken = Vec::new();
        let Some(ob) = self.objs.get(&x) else { return woken };
        let (alls, anys) = (ob.all.clone(), ob.any.clone());
        for id in alls {
            let Some(w) = self.waiters.get(&id) else { continue };
            if w.done.is_some() {
                continue;
            }
            let (owner, objs) = (w.owner, w.objs.clone());
            if objs.iter().all(|o| self.objs.get(o).is_some_and(|ob| signaled(&ob.kind, owner))) {
                let out = self.take_all(&objs, owner);
                self.satisfy(id, out, &mut woken);
            }
        }
        for id in anys {
            let Some(w) = self.waiters.get(&id) else { continue };
            if w.done.is_some() {
                continue;
            }
            let owner = w.owner;
            if !signaled(&self.objs[&x].kind, owner) {
                continue;
            }
            // a wait-all waiter is on this list only for its alert
            let index = if w.all { None } else { w.objs.iter().position(|&o| o == x) };
            let index = index.map_or(w.objs.len() as u32, |i| i as u32);
            let abandoned = consume(&mut self.objs.get_mut(&x).unwrap().kind, owner);
            self.satisfy(id, Outcome { index, abandoned }, &mut woken);
        }
        woken
    }
}
// w31-q end
