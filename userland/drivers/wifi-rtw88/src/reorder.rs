// w21-w begin (the whole file)
//! A-MPDU receive reordering (IEEE 802.11-2020 10.24.7, the receive reordering buffer of an
//! immediate Block Ack agreement). The chip takes the A-MPDU apart and hands up its MPDUs,
//! which come in any order and with holes while the access point retransmits; this buffer
//! hands their frames on in sequence-number order. A hole older than [`TIMEOUT_MS`] is
//! skipped (as mac80211's reorder timer does), so one lost frame does not stall the rest.
//! Written for Hydra (no ported code).

use alloc::vec::Vec;

/// How long frames wait behind a hole.
pub const TIMEOUT_MS: u64 = 100;
/// Sequence numbers are 12 bits.
const SEQ_MOD: u16 = 4096;
/// Slots of every window (the largest size): a sequence number's slot is its low 6 bits,
/// which stays right across the 4095 -> 0 wrap for any window size (review 1 M2: `seq %
/// size` did not when the size does not divide 4096).
const SLOTS: usize = 64;

/// `a` before `b` in sequence-number order (modulo 4096, half the space ahead).
pub fn seq_less(a: u16, b: u16) -> bool {
    (a.wrapping_sub(b) & (SEQ_MOD - 1)) > SEQ_MOD / 2
}

fn seq_sub(a: u16, b: u16) -> u16 {
    a.wrapping_sub(b) & (SEQ_MOD - 1)
}

fn seq_add(a: u16, n: u16) -> u16 {
    a.wrapping_add(n) & (SEQ_MOD - 1)
}

/// One agreement's buffer. Each slot holds an MPDU's Ethernet frames (several for an
/// A-MSDU) and when it arrived. (w22-f: generic over the frame type: the link keeps each
/// frame's packet number with it, checked after reordering as IEEE 802.11 orders it.)
pub struct Window<T = Vec<u8>> {
    pub head: u16,
    pub size: u16,
    slots: Vec<Option<(Vec<T>, u64)>>,
    pub stored: usize,
    /// Frames dropped as old or duplicate.
    pub dropped: u64,
}

impl<T> Window<T> {
    /// A new agreement starting at `ssn` with `size` (1..=64) slots.
    pub fn new(ssn: u16, size: u16) -> Window<T> {
        let size = size.clamp(1, SLOTS as u16);
        let mut slots = Vec::with_capacity(SLOTS);
        slots.resize_with(SLOTS, || None);
        Window { head: ssn & (SEQ_MOD - 1), size, slots, stored: 0, dropped: 0 }
    }

    fn idx(&self, seq: u16) -> usize {
        (seq as usize) & (SLOTS - 1)
    }

    /// Hands on the slot at the head (if filled) and moves the head one on.
    fn release_head(&mut self, out: &mut Vec<T>) {
        let i = self.idx(self.head);
        if let Some((f, _)) = self.slots[i].take() {
            self.stored -= 1;
            out.extend(f);
        }
        self.head = seq_add(self.head, 1);
    }

    /// Releases the frames in order from the head while there is no hole.
    fn release_ready(&mut self, out: &mut Vec<T>) {
        while self.slots[self.idx(self.head)].is_some() {
            self.release_head(out);
        }
    }

    /// An MPDU with sequence number `seq` and its frames, at time `now`; the frames that
    /// may go on now, in order.
    pub fn add(&mut self, seq: u16, frames: Vec<T>, now: u64) -> Vec<T> {
        let seq = seq & (SEQ_MOD - 1);
        let mut out = Vec::new();
        if seq_less(seq, self.head) {
            self.dropped += 1; // older than the window: a retransmission already handed on
            return out;
        }
        // beyond the window: move it so that `seq` is its last slot, handing on what it
        // passes over (holes are given up)
        if seq_sub(seq, self.head) >= self.size {
            let target = seq_sub(seq, self.size - 1);
            while self.head != target {
                self.release_head(&mut out);
            }
        }
        let i = self.idx(seq);
        if self.slots[i].is_some() {
            self.dropped += 1;
        } else {
            self.slots[i] = Some((frames, now));
            self.stored += 1;
        }
        self.release_ready(&mut out);
        out
    }

    /// Frames that waited behind a hole for [`TIMEOUT_MS`]: the hole is skipped.
    pub fn timeout(&mut self, now: u64) -> Vec<T> {
        let mut out = Vec::new();
        while self.stored > 0 {
            // the oldest frame waiting
            let oldest = self.slots.iter().filter_map(|s| s.as_ref().map(|x| x.1)).min().unwrap_or(now);
            if now < oldest + TIMEOUT_MS {
                break;
            }
            // skip up to the first stored frame, then hand on what follows it in order
            while self.slots[self.idx(self.head)].is_none() {
                self.head = seq_add(self.head, 1);
            }
            self.release_ready(&mut out);
        }
        out
    }

    /// Everything still stored, in order (the agreement ends).
    pub fn flush(&mut self) -> Vec<T> {
        let mut out = Vec::new();
        for _ in 0..self.size {
            self.release_head(&mut out);
        }
        out
    }

    /// Whether frames wait (the caller polls [`Window::timeout`] then).
    pub fn waiting(&self) -> bool {
        self.stored > 0
    }
}

/// The agreements per TID.
pub struct Reorder<T = Vec<u8>> {
    pub tids: [Option<Window<T>>; 8],
}

impl<T> Default for Reorder<T> {
    fn default() -> Reorder<T> {
        Reorder { tids: Default::default() }
    }
}

impl<T> Reorder<T> {
    /// (TIDs above 7 are not data TIDs: ignored, review 1 L5)
    pub fn start(&mut self, tid: u8, ssn: u16, size: u16) -> Vec<T> {
        if tid > 7 {
            return Vec::new();
        }
        let old = self.stop(tid);
        self.tids[tid as usize] = Some(Window::new(ssn, size));
        old
    }

    pub fn stop(&mut self, tid: u8) -> Vec<T> {
        if tid > 7 {
            return Vec::new();
        }
        self.tids[tid as usize].take().map(|mut w| w.flush()).unwrap_or_default()
    }

    pub fn clear(&mut self) {
        self.tids = Default::default();
    }

    /// `None`: no agreement for `tid` (the frame goes on as it is).
    pub fn window(&mut self, tid: u8) -> Option<&mut Window<T>> {
        self.tids.get_mut(tid as usize)?.as_mut()
    }

    pub fn timeouts(&mut self, now: u64) -> Vec<T> {
        let mut out = Vec::new();
        for w in self.tids.iter_mut().flatten() {
            out.extend(w.timeout(now));
        }
        out
    }

    pub fn waiting(&self) -> bool {
        self.tids.iter().flatten().any(|w| w.waiting())
    }
}
// w21-w end
