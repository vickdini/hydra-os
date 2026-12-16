//! # net-server: which interface requests count as a change (wave17 GF)
//!
//! `NETS_ST_IFACE_SEQ` counts interface changes; when it moves, the next publish rings
//! lx-net's doorbell with `NETS_SIGNAL_IFACE` and lx-net reads the interface, address and
//! route lists again to send rtnetlink notices (`RTM_NEW*`/`RTM_DEL*`). Those reads are
//! `MSG_NETS_IFLIST` and `MSG_NETS_ROUTES` themselves: before wave 17 every request of the
//! `MSG_NETS_IFLIST..=MSG_NETS_NS_GONE` range counted, reads included, so once a program
//! joined an rtnetlink group (NetworkManager, plasma-nm) lx-net's reading moved the count,
//! which rang lx-net again, which read again: both services busy all the time on an idle
//! desktop (17-D: net-server 42 %, lx-net 36 % of a CPU). Only requests that may change
//! links, addresses, routes or namespaces count now (a failed one too: it is rare, and a
//! spurious notice round finds nothing to send).
//!
//! The other changes that move the count: a lease, a card that came or went, the default
//! route's card, a carrier change ([`moved`] on the last carrier seen) and a gone namespace's
//! links reaped later.
//!
//! Pure logic (host-tested in `tests/host-w17-f`).

use core::sync::atomic::{AtomicU64, Ordering};

use hydra_rt::protocol::{MSG_NETS_IFLIST, MSG_NETS_NS_GONE, MSG_NETS_ROUTES};

/// Whether vnet request `label` (`MSG_NETS_IFLIST..=MSG_NETS_NS_GONE`) may change the
/// interfaces, so that it moves `NETS_ST_IFACE_SEQ`. The lists (`MSG_NETS_IFLIST`,
/// `MSG_NETS_ROUTES`) only read; labels outside the range are not vnet requests.
pub fn changes_interfaces(label: u32) -> bool {
    (MSG_NETS_IFLIST..=MSG_NETS_NS_GONE).contains(&label) && !matches!(label, MSG_NETS_IFLIST | MSG_NETS_ROUTES)
}

/// vnet request `label` was served: moves the change count `seq` when it may have changed
/// the interfaces ([`changes_interfaces`]).
pub fn served(label: u32, seq: &AtomicU64) {
    if changes_interfaces(label) {
        seq.fetch_add(1, Ordering::Relaxed);
    }
}

/// wave17 GF: a carrier answer `answer` for the carrier last seen `seen`: whether it
/// changed. No answer (`None`: the driver did not reply) keeps the old value, so one lost
/// poll does not flap the link (two spurious `RTM_NEWLINK`s).
pub fn carrier_moved(seen: &mut bool, answer: Option<bool>) -> bool {
    match answer {
        Some(up) => moved(seen, up),
        None => false,
    }
}

/// [`carrier_moved`] for each card; whether any changed.
pub fn carriers_moved<const N: usize>(seen: &mut [bool; N], now: [Option<bool>; N]) -> bool {
    let mut any = false;
    for (s, a) in seen.iter_mut().zip(now) {
        any |= carrier_moved(s, a);
    }
    any
}

/// Notes `now` in `seen`; whether it differs from what was there (a carrier that went up or
/// down, a change count not yet rung).
pub fn moved<T: PartialEq + Copy>(seen: &mut T, now: T) -> bool {
    let m = *seen != now;
    *seen = now;
    m
}
