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
//! Pure logic (host-tested in `tests/host-w17-f`).

use hydra_rt::protocol::{MSG_NETS_IFLIST, MSG_NETS_NS_GONE, MSG_NETS_ROUTES};

/// Whether vnet request `label` (`MSG_NETS_IFLIST..=MSG_NETS_NS_GONE`) may change the
/// interfaces, so that it moves `NETS_ST_IFACE_SEQ`. The lists (`MSG_NETS_IFLIST`,
/// `MSG_NETS_ROUTES`) only read; labels outside the range are not vnet requests.
pub fn changes_interfaces(label: u32) -> bool {
    (MSG_NETS_IFLIST..=MSG_NETS_NS_GONE).contains(&label) && !matches!(label, MSG_NETS_IFLIST | MSG_NETS_ROUTES)
}
