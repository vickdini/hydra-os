//! # The journal of virtual network changes (wave 13, Group FX; review)
//!
//! net-server keeps no state across a restart; lx-net keeps every change to the virtual
//! network (links, addresses, routes, namespaces gone) that net-server took, and sends them
//! again, in order, to the next instance. Pure (tested on the host, `tests/host-w13-fx`):
//!
//! - a pair is recorded with the indexes and names it got, so a replay makes the same pair
//!   even when earlier entries were dropped (`MSG_NETS_LINK_ADD`'s forced index);
//! - **compaction** keeps the journal as short as the state it describes: a deleted pair takes
//!   every entry about it along; a link's later up/down or MTU replaces the earlier one; an
//!   address or route deleted takes its addition along;
//! - full after compaction: the change is refused (`ENOBUFS`), never silently forgotten;
//! - a replay that net-server breaks off (`ENETDOWN`) resumes where it stopped.

use alloc::vec::Vec;

use super::{MSG_NETS_ADDR, MSG_NETS_LINK_ADD, MSG_NETS_LINK_DEL, MSG_NETS_LINK_SET, MSG_NETS_NS_GONE, MSG_NETS_ROUTE};

/// One change: the request and the name data it carried (put in the data area, its offset in
/// argument `.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// `MSG_NETS_*`.
    pub label: u32,
    /// The request's words (a pair's: with its index in `args[3]`).
    pub args: [u64; 4],
    /// Name bytes for the data area and the argument their offset goes in.
    pub data: Option<(Vec<u8>, usize)>,
}

/// The journal.
#[derive(Default, Debug)]
pub struct Journal {
    /// The changes, oldest first.
    pub entries: Vec<Entry>,
    /// How far the current replay got.
    pub pos: usize,
}

/// Most entries kept.
pub const MAX: usize = 4096;

fn pair_of(e: &Entry) -> Option<(u32, u32)> {
    (e.label == MSG_NETS_LINK_ADD && e.args[3] != 0).then(|| (e.args[3] as u32, e.args[3] as u32 + 1))
}

/// w23-r: whether the extended route deletion record `del` names the added route `add`
/// (records as `net-server/src/rtrec.rs` lays them out: gateway 4..8, source 8..12,
/// interface 12..16, metric 16..20; a zero field in the deletion matches anything).
fn ext_names(del: &Option<(Vec<u8>, usize)>, add: &Option<(Vec<u8>, usize)>) -> bool {
    let (Some((d, _)), Some((a, _))) = (del, add) else { return false };
    if d.len() < 20 || a.len() < 20 {
        return false;
    }
    (4..20).step_by(4).all(|o| d[o..o + 4] == [0; 4] || d[o..o + 4] == a[o..o + 4])
}

/// w23-r review 2: whether two route records name the same route (every field but the
/// request's flags and the record bits: bytes 0..24, 26, 28..32).
fn same_route(a: &[u8], b: &[u8]) -> bool {
    a.len() >= 32 && b.len() >= 32 && a[..24] == b[..24] && a[26] == b[26] && a[28..32] == b[28..32]
}

impl Journal {
    /// Whether one more change fits (after compaction).
    pub fn has_room(&self) -> bool {
        self.entries.len() < MAX
    }

    /// w23-r review 2: records the extended route addition `e` that replaced the user route
    /// `replaced` (its record as net-server wrote it back): that route's addition goes, and
    /// `e` is kept as a plain addition (`NLM_F_CREATE`, put first among its key, where the
    /// replaced one was), so a replay rebuilds the same table. Without the replaced route's
    /// addition in the journal, `e` is kept as it is.
    pub fn push_replacing(&mut self, mut e: Entry, replaced: &[u8]) -> bool {
        let added = |x: &Entry| x.label == MSG_NETS_ROUTE && x.args[3] & 3 == 3 && x.args[0] == e.args[0] && x.data.as_ref().is_some_and(|(d, _)| same_route(d, replaced));
        if let Some(i) = self.entries.iter().rposition(added) {
            self.entries.remove(i);
            if i < self.pos {
                self.pos -= 1;
            }
            if let Some((d, _)) = e.data.as_mut() {
                if d.len() >= 26 {
                    let f = u16::from_le_bytes([d[24], d[25]]) & !(0x100 | 0x200 | 0x800) | 0x400;
                    d[24..26].copy_from_slice(&f.to_le_bytes());
                }
            }
        }
        self.push(e)
    }

    /// Records change `e` (net-server took it), compacting what it makes moot. `false`: no
    /// room (the caller should have asked [`Journal::has_room`] first).
    pub fn push(&mut self, e: Entry) -> bool {
        let idx = e.args[1] as u32;
        match e.label {
            MSG_NETS_LINK_DEL => {
                // the pair and everything about it go; so does the deletion
                let pair = self.entries.iter().filter_map(pair_of).find(|&(a, b)| a == idx || b == idx);
                if let Some((a, b)) = pair {
                    let about = |x: &Entry| match x.label {
                        MSG_NETS_LINK_ADD => pair_of(x) == Some((a, b)),
                        MSG_NETS_LINK_SET | MSG_NETS_ADDR => {
                            let i = x.args[1] as u32;
                            i == a || i == b
                        }
                        MSG_NETS_ROUTE => {
                            let l = (x.args[3] >> 32) as u32;
                            l == a || l == b
                        }
                        _ => false,
                    };
                    self.entries.retain(|x| !about(x));
                    return true;
                }
            }
            MSG_NETS_LINK_SET if e.args[2] == 1 || e.args[2] == 4 => {
                // up/down and MTU: only the last one counts
                self.entries.retain(|x| !(x.label == MSG_NETS_LINK_SET && x.args[0] == e.args[0] && x.args[1] == e.args[1] && x.args[2] == e.args[2]));
            }
            MSG_NETS_ADDR if e.args[3] == 0 => {
                // a deletion cancels its addition (same namespace, link and address)
                let added = |x: &Entry| x.label == MSG_NETS_ADDR && x.args[3] != 0 && x.args[0] == e.args[0] && x.args[1] == e.args[1] && x.args[2] as u32 == e.args[2] as u32;
                if let Some(i) = self.entries.iter().rposition(added) {
                    self.entries.remove(i);
                    return true;
                }
            }
            // w23-r: an extended route (args[3] bit 1, its record in the data): a deletion
            // cancels the last addition it names (every field it gives matches)
            MSG_NETS_ROUTE if e.args[3] & 3 == 2 => {
                let added = |x: &Entry| x.label == MSG_NETS_ROUTE && x.args[3] & 3 == 3 && x.args[0] == e.args[0] && x.args[1] == e.args[1] && ext_names(&e.data, &x.data);
                if let Some(i) = self.entries.iter().rposition(added) {
                    self.entries.remove(i);
                    return true;
                }
            }
            MSG_NETS_ROUTE if e.args[3] & 1 == 0 => {
                let added = |x: &Entry| x.label == MSG_NETS_ROUTE && x.args[3] & 3 == 1 && x.args[0] == e.args[0] && x.args[1] == e.args[1];
                if let Some(i) = self.entries.iter().rposition(added) {
                    self.entries.remove(i);
                    return true;
                }
            }
            MSG_NETS_NS_GONE => {
                // only worth keeping when an entry is about that namespace
                let ns = e.args[0];
                let about = self.entries.iter().any(|x| x.args[0] == ns || (x.label == MSG_NETS_LINK_ADD && x.args[1] >> 32 == ns) || (x.label == MSG_NETS_LINK_SET && x.args[2] == 2 && x.args[3] == ns));
                if !about {
                    return true;
                }
            }
            _ => {}
        }
        if self.entries.len() >= MAX {
            return false;
        }
        self.entries.push(e);
        true
    }

    /// Replays from where the last replay stopped: `send` makes one request (`Err(true)`:
    /// net-server is down, stop and resume there next time; `Err(false)` or `Ok`: go on).
    /// Returns whether the whole journal went.
    pub fn replay(&mut self, mut send: impl FnMut(&Entry) -> Result<(), bool>) -> bool {
        while self.pos < self.entries.len() {
            if send(&self.entries[self.pos]) == Err(true) {
                return false;
            }
            self.pos += 1;
        }
        true
    }
}
