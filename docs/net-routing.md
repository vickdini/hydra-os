# Network routing (IPv4)

Wave 23, group 23-R. How Hydra picks the card, next hop and source address of an IPv4
packet, what `ip route`, `ip route get`, `ip neigh`, `SO_BINDTODEVICE` and `/proc/net/*`
answer, and what is still missing.

## Where things live

| Piece | File |
|---|---|
| The routing table (pure, host-tested) | `userland/drivers/net-server/src/rtable.rs` |
| The 32-byte route record both sides exchange | `userland/drivers/net-server/src/rtrec.rs` (lx-net builds it through `#[path]`) |
| Table use: lookups, sends, the card's next hop | net-server `iface.rs` (`TABLE`, `lookup`, `lookup_from`, `send_ipv4_via`), `stack.rs` (`route_source`, `send_ip_on`, socket hints) |
| Requests | net-server `main.rs` (`card_route`, `route_request`) |
| rtnetlink encodings, `/proc/net/{dev,route,arp}` (pure) | `userland/drivers/lx-net/src/rtroute.rs` |
| rtnetlink requests | lx-net `rtnl.rs`; client calls in `netc.rs` |
| Socket side (`SO_BINDTODEVICE`, `IP_UNICAST_IF`, sources) | lx-net `inet.rs`, `sockopt.rs` |
| Protocol | `src/ipc/protocol.rs`: `MSG_NETS_ROUTES2`, `MSG_NETS_ROUTE_GET`, `MSG_NETS_SOCK_ROUTE`, extended `MSG_NETS_ROUTE` |
| Tests | `tests/host-w23-r` (host), `tests/linux/netroute_test.c` + `scratch/w23r_net.sh` (VM, two cards) |

## The model

The table belongs to the first network namespace and covers the real cards (eth0
ifindex 2, usb0 3, wlan0 4). Other namespaces and virtual links (veth, epair) keep their
own simple routes in the virtual network (`vnet`) as before; requests that name a virtual
link or come from another namespace go there.

**Derived routes.** For each card that is present and has a lease (DHCP or static), the
table derives two routes, as NetworkManager makes them on Linux:

- `default via GW dev CARD proto dhcp src IP metric M`
- `NET/PREFIX dev CARD proto kernel scope link src IP metric M`

with the card's metric M: eth0 100, usb0 101, wlan0 600 (NetworkManager's wired / USB /
Wi-Fi defaults). They follow the lease: a new lease changes them, a card that goes away
takes them (and the user's routes through it) with it.

**User routes.** `ip route add|replace|append|change|del` (root or `CAP_NET_ADMIN`) keep
Linux's rules: `NLM_F_EXCL` → `EEXIST` for the same destination, prefix, metric (and
table); `NLM_F_REPLACE` replaces the first match; `NLM_F_APPEND` adds next to it; a
gateway must be on one of the card's subnets (`Nexthop has invalid gateway`, `EINVAL`)
unless `onlink`; a source must be one of the card's addresses; host bits in the destination
→ `EINVAL`; an unknown device → `ENODEV`. Types `unicast`, `blackhole`, `unreachable`,
`prohibit`. Deleting matches like Linux's `fib_table_delete`: every field the request
gives must match, the others are wildcards; no match → `ESRCH` ("No such process").
Deleting a derived route hides it until the card's lease changes (a new address, mask or
gateway; a renewal of the same lease does not undo it). A route that *replaced* a derived
one keeps it out for as long as it is there, also when the lease comes back or after a
restart; among routes of equal key the user's come first (a lookup takes the first). A
route's `src` must be its own card's address (Linux takes any local address; here the
source picks the card of later packets, so another card's address is refused with
`EINVAL`).

**Lookup.** Longest prefix, then lowest metric. Routes through a card whose link is down
are shown with `linkdown` and only used when no route through an up card matches (Linux
with `ignore_routes_with_linkdown`), so pulling the cable moves the default route to
wlan0 (or usb0) at once, and putting it back moves it back. No match → `ENETUNREACH`;
`unreachable` → `EHOSTUNREACH`, `prohibit` → `EACCES`, `blackhole` → `EINVAL` (as Linux's
sends report them).

**Next hop.** The table's next hop (the gateway, or the destination for an on-link route)
is resolved by ARP on the chosen card (`resolve_next`), and the frame goes out of that card
(`send_ipv4_via`).

**Sources.** A socket's source is the matching route's `src` (the card's address), unless
the socket is bound to an address; a bound address picks its own card first
(`lookup_from`), unless that card's route is linkdown and another card has a live one
(then the other card, with the bound source: Linux's weak host model).

**Bound devices.** `SO_BINDTODEVICE`, `IP_UNICAST_IF` (and `IPV6_UNICAST_IF`'s index) give
lx-net a device index per socket; lx-net sends net-server a hint (`MSG_NETS_SOCK_ROUTE`
for UDP/ICMP, bits of `MSG_NETS_TCP_CONNECT` for TCP). Lookups then only consider routes
through that card, and the source is that card's address: `ping -I wlan0`,
`curl --interface wlan0`, `getsockname` after `connect` all agree. As on Linux ≥ 5.7 an
unprivileged socket may bind a device once; rebinding needs `CAP_NET_RAW`; an unknown name
→ `ENODEV`; `getsockopt` gives the name back. A socket whose device name no longer names a
device (the card went, a restored socket) gets `ENODEV` from `connect` and its sends,
never the default route.

**`ip route get`.** `MSG_NETS_ROUTE_GET` returns the card, type, source and next hop, and
(with `fibmatch`) the matching route itself; a local address answers `local ... dev lo
table local`.

**Neighbours.** `RTM_GETNEIGH` dumps the ARP caches of all cards (`ip neigh`, `ip neigh show
dev wlan0`), state `REACHABLE`. Read-only.

**Statistics.** `/proc/net/dev` lists every interface from net-server's interface list
(`MSG_NETS_IFLIST`) with the drivers' counters (lx-net serves it; the kernel's own copy
also lists all interfaces now). `RTM_GETLINK` already carried `IFLA_STATS64` /
`IFLA_STATS` (`ip -s link`). `/proc/net/route` and `/proc/net/arp` come from the table and
the ARP caches.

**Transparent restart.** User route changes go through lx-net's virtual-network journal
like the other changes; after a net-server restart they are replayed (record byte 27
bit 0: no checks, a card may not have its lease yet). net-server writes each route it
took back over the request's record as it kept it (its card resolved from the gateway)
or as it deleted it (byte 27 bit 2), and the journal keeps that record: a `via`-only
route replays without a lease, and a deletion cancels exactly the addition the server
deleted. A replace takes the place of the earlier addition of its key. A replayed route
of a card that is not there waits for it (`pending`, unseen) and is added when the card
comes; 60 s after net-server's start, routes still waiting are dropped (the card went
meanwhile: Linux deletes a gone device's routes). `ip route get` never makes a stack for a
namespace (it reads the virtual network's tables).

## Protocol

Route record, 32 bytes little-endian (see `rtrec.rs` for the table): destination, gateway,
preferred source, interface index, metric, prefix, protocol, scope, type, the request's
netlink flags, next-hop flags (`RTNH_F_ONLINK` 4, `RTNH_F_LINKDOWN` 16), bits (replay /
derived), table.

| Message | Use |
|---|---|
| `MSG_NETS_ROUTES2 [ns, offset, capacity]` → count | every route (table, virtual links' subnets, virtual network's routes) as records |
| `MSG_NETS_ROUTE` with `args[3]` bit 1 | add (bit 0) or delete a route given as a record at `args[2]` |
| `MSG_NETS_ROUTE_GET [ns, dst \| oif << 32, src, record offset + 1]` | the route to an address |
| `MSG_NETS_SOCK_ROUTE [handle, address, oif]` | a UDP/ICMP socket's hint |

The old `MSG_NETS_ROUTES` / `MSG_NETS_ROUTE` forms still work (the card part of the old
dump now comes from the table).

## The VM test

`tests/linux/netroute_test.c` (built to `esp/bin/netroute.elf`, run as root) in phases
`pre`, `down`, `up` (and, review 1, `keep` / `kept` around `service restart net-server`) on a VM with two cards on two QEMU user networks; `scratch/w23r_net.sh`
(not in git, like the `scratch/quick.sh` it uses) runs it with `--nic none --usb` and

```
HYDRA_QEMU_EXTRA="-netdev user,id=un0 -device e1000,netdev=un0,id=nic0
  -netdev user,id=un1,net=10.0.3.0/24 -device usb-net,netdev=un1,bus=xhci.0,id=nic1"
```

and pulls eth0's cable between the phases with the QMP step
`?{"execute":"set_link","arguments":{"name":"nic0","up":false}}` (then `true`).

## Not done / differences from Linux

- Only the main table (254); other tables, rules (`ip rule`), multipath, `via inet6`,
  nexthop objects → `EOPNOTSUPP`.
- IPv6: `ip -6 route` answers an empty list; IPv6 route changes → `EOPNOTSUPP`. IPv6
  sockets still use net-server's old IPv6 path (link-local + the router's prefix).
- A bound device does not filter what a socket *receives* (Linux drops packets that came
  in on another device).
- A bound device with no matching route → `ENETUNREACH` (Linux would treat the
  destination as on-link and ARP for it).
- A deleted DHCP route (`ip route del default`) comes back after a net-server restart
  that happens before DHCP answers again: the replayed delete finds nothing (`ESRCH`) and
  the lease derives the route anew (review 2: kept as a known limit).
- A deleted DHCP route stays deleted when the card gets the very same lease again after
  a link flap or a renewal (address, mask and gateway unchanged); a lease that changes
  one of them brings it back.
- A replace among several user routes of one key replaces the first (the newest
  prepended), as Linux; net-server names the replaced route back so the journal drops
  exactly its addition.
- Neighbours are read-only (`ip neigh add|del|flush` → `EOPNOTSUPP`).
- `/sys/class/net/*/statistics` does not exist (Hydra has no `/sys/class/net` at all); the
  counters are in `/proc/net/dev` and `ip -s link`.
- Routes in other namespaces are the virtual network's simple ones (no metrics, no
  `linkdown`).
