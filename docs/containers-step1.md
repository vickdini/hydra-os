# Containers, step 1: Docker's hello-world and a container network (wave 26, group 26-K)

Goal: `docker run --rm hello-world` works on Hydra, and a container on Docker's default
bridge network reaches the outside (`docker run --rm busybox wget -qO- http://...`). This
document is the design, what was built, what was left out and why. Results and numbers:
the end of this file and `NOTES.md` (`## w26-k`).

Versions on Ubuntu 26.04: Docker 29.1.3 (`docker.io`), containerd 2.2.2, runc 1.4.0,
iptables 1.8.11 (the nft variant), nft 1.1.6.

## 1. What Docker asks of the system

What `dockerd`, `containerd` and `runc` do first (seen in a VM with `strace` and the
daemons' debug logs, before this wave):

| step | needs | before w26-k |
|---|---|---|
| daemon start | `iptables -t nat -N DOCKER`, `iptables -P FORWARD DROP`, ... (iptables-nft: `NETLINK_NETFILTER`) | "Failed to initialize nft" |
| default bridge | `ip link add docker0 type bridge`, address, `IFLA_MASTER` | `EOPNOTSUPP` |
| forwarding | `/proc/sys/net/ipv4/ip_forward` writable | fixed `0` |
| sandbox | a network namespace per container made on a locked OS thread (`unshare(CLONE_NEWNET)` in a multi-threaded process), its file `/proc/self/task/<tid>/ns/net` bind-mounted on `/var/run/docker/netns/<id>` | "bind-mount ...: not a directory" |
| veth | `ip link add vethX type veth peer name ...` with `IFLA_NET_NS_FD` (the pinned file) | peer by PID only |
| netlink in the sandbox | `setns` per thread, a netlink socket opened there keeps that namespace | process-wide only |
| layers | a snapshotter (overlayfs by default) | `mount -t overlay`: `EPERM` |
| cgroups | cgroup v2 with controllers (`--cgroup-driver cgroupfs`) | a tree without controllers |
| seccomp | runc loads Docker's BPF filter | not supported (see 7) |

## 2. Netfilter: nf_tables in net-server

**Where.** Linux's netfilter sits in the IP stack; Hydra's IP stack is net-server, so the
rule sets, the connection table and NAT are there (`userland/drivers/net-server/src/nft/`),
one state per network namespace (`nft::FW`). lx-net, which serves Linux's sockets, relays
`NETLINK_NETFILTER` (protocol 12) datagrams to net-server (`MSG_NETS_NFT`, the reply in
lx-net's data region, larger replies fetched in parts with `MSG_NETS_NFT_MORE`) and splits
the reply into datagrams of at most 3840 bytes (what the netlink socket queues). A change
is journaled by lx-net like every other net-server change, so a restarted net-server gets
the rules back.

**What.** iptables-nft and nft speak nf_tables over netlink; the legacy `IPT_SO_SET_REPLACE`
socket options are not served (Ubuntu's `iptables` is iptables-nft; `iptables-legacy`
fails as before). Messages: batches (`NFNL_MSG_BATCH_BEGIN`/`END`, all or nothing, the
generation moves on with each), `NEW/GET/DEL` of tables, chains, rules, sets and set
elements, `GETGEN`, `DESTROY*`; dumps in Linux's attribute order (iptables compares rules
byte for byte: each expression is kept as it came). Expressions: `payload`, `meta`,
`cmp`, `bitwise`, `range`, `immediate`, `lookup`, `ct`, `fib`, `counter`, `nat`, `masq`,
`log` (no-op), verdicts with `jump`/`goto`/`return`, and the x_tables `match`/`target`
iptables-nft carries for Docker's rules (`conntrack`, `state`, `addrtype`, `tcp`, `udp`,
`icmp`, `comment`, `mark`, `MASQUERADE`, `SNAT`, `DNAT`, `MARK`, `ACCEPT`/`DROP`/`RETURN`);
any other is refused when the rule is added (`EOPNOTSUPP`). Kernel quirks kept: replies
carry no `NLA_F_NESTED`; a chain's use count is its rules plus jumps to it; base-chain
counters are dumped only when the chain was made with counters.

Host tests (`tests/host-w26-k`) replay netlink sessions of iptables-nft and nft recorded on
Linux 5.15 (`fixtures/ipt01..14`: every request and Linux's every reply byte for byte, with
the variable fields normalised), and test evaluation, NAT and the packet path.

**Security.** Every message, reads included, needs `CAP_NET_ADMIN` over the user namespace
that owns the network namespace (lx-net's `cap_over`, as rtnetlink's changes; Linux's
`nfnetlink_rcv_msg` checks reads too: review 1, they were open before). Unprivileged callers
get `EPERM`.

**Limits (review 1).** A jump or goto loop is refused when a rule or a verdict-map element
would close it (`ELOOP`, also through `vmap` elements), and so is a path of more than 16
jumps (gotos push no frame and do not count, as at run time); review 2: one walk over each
table per batch, each chain and set element once. At run time one packet
takes at most 4096 jumps/gotos in one base chain, then it is dropped (a loop that got in
cannot hold the firewall's lock). A namespace's rule set may cost at most 65536 units
(about one per chain, rule, expression or set element and one per 64 bytes kept), all
namespaces but the first together 262144 (review 2: the first namespace, the host's, has
its own 65536 that the others cannot take, and at most 256 other namespaces hold rules);
a batch beyond fails as a whole with `ENOMEM` (a Docker host uses a few hundred), never a
batch that costs no more than before (a flush always goes). Anonymous sets no rule looks
up any more go with the batch that removed their rule (review 2: they kept counting). A batch still works on a copy of the namespace's rule set (bounded by
that limit). A rule's expressions must fit 60000 bytes (`E2BIG`); set-element dumps come in
messages of about 3 KiB. Which hooks have base chains is kept with each committed batch, so a
packet on a hook without chains costs one bit test.

## 3. The packet path (`fwd.rs`)

```text
 card/link in ──> prerouting ──> ours? ──> input ──> socket
                                   │
                                   └──> forward ──> postrouting ──> card/link out
 socket ──> output ──> route ──> postrouting ──> card/link out
```

- The hooks run only in a namespace that has a base chain or tracked connections
  (`nft::hooks`); otherwise packets take the old way, so a system without Docker pays one
  map lookup per packet and boot is unchanged.
- **Conntrack** (minimum for NAT and `ct state`): TCP, UDP and ICMP echo flows, NEW and
  ESTABLISHED, a translation chosen by the first packet's nat chains (`snat`, `dnat`,
  `masquerade`), rewritten from the tuples with fixed checksums. No RELATED (ICMP errors),
  no helpers, no `conntrack -L`. Review 1: a connection opened by a packet that then goes
  nowhere (no route, not forwarded, TTL out, dropped) goes with it; when the table (16384
  per namespace) is full, the 64 connections closest to expiry that are not assured
  (unanswered, or answered once only) make room (Linux's early drop; review 2: 64 at once,
  so a full table costs one scan per 64 new connections), the host's own new connections
  have 1024 places more, and with no room the packet gets no connection and, if it has a
  tuple and a nat chain would translate it, is dropped rather than sent untranslated
  (review 2: packets without a tuple, GRE, ESP, ICMP errors, are not tracked and leave as
  before); a packet whose connection went between two of its hooks is dropped; the reply direction counts
  (ESTABLISHED, SEEN_REPLY) only once the connection was confirmed; a new SYN on the tuple
  of a closed or closing TCP connection opens a new one; destination NAT keeps the port it
  was given (fails when that tuple is taken), only source NAT picks a free port.
- **Not tracked (weaker than Linux)**: ICMP errors are not related to their connection (a
  container's ICMP error leaves without translation if no nat rule matches it, and is
  dropped if one does); an echo request and its reply share one tuple; fragments are not
  reassembled: a fragment coming in by the card is delivered without hooks or translation
  (no port rewrite of another fragment's data). `reject` drops silently; a forwarded packet
  leaves by a card with TTL 64; the host's own published ports from the host itself work
  only through `docker-proxy` (no NAT of local output to a local address).
- **Forwarding**: a packet not addressed to the namespace is forwarded when its
  `ip_forward` is on (TTL decremented, no ICMP errors sent), and bridged among a bridge's
  ports without `ip_forward`, without hooks and without a connection (Linux without
  `br_netfilter`); review 1: decided first, on the destination as it came, so a TTL of 1
  or a broadcast between containers is bridged too, and a packet whose destination NAT
  sends it onto a bridge port is routed through forward and postrouting as on Linux.
- **Routes** (review 1): with hooks, the host's own packets and forwarded ones choose the
  card by their source address first (`lookup_from`, as without hooks), and a socket's
  bound device chooses its source address: with two cards (Ethernet and Wi-Fi) starting
  Docker no longer changes which card a packet leaves by.
- Loopback packets are not hooked.

`/proc/sys/net/ipv4/ip_forward` is per network namespace (kernel `ns::IP_FORWARD`, read
through lx-proc, written through the kernel's mechanism with `CAP_NET_ADMIN`; the kernel
tells lx-net, which tells net-server and journals it).

## 4. Network namespaces, veth, bridges

Network namespaces existed (wave 13: one TCP/IP stack per namespace in net-server, veth and
epair links at the IP level). Added:

- **Bridges** (`ip link add br0 type bridge`, `ip link set vethX master br0`): an IP-level
  link kind; a packet routed to the bridge leaves by the port whose peer has the
  destination (or the route's gateway) as address. `IFLA_MASTER` is shown in dumps.
- **veth pairs die with their namespace** (Linux); epair ends come back (FreeBSD).
- **`IFLA_NET_NS_FD`**: a link or its peer is made in the namespace of a descriptor.
- **Per-thread network namespaces**: `unshare(CLONE_NEWNET)` and `setns` in a process with
  more than one thread change only the calling thread (Go's `LockOSThread` pattern that
  libnetwork and `ip netns exec` in Go use); new threads inherit their creator's; a netlink
  socket keeps the namespace it was made in.
- **`/proc/<pid>/task/<tid>/ns/*`** and **namespace pins**: a bind mount of a namespace
  file (`mount --bind /proc/self/ns/net /run/netns/a`, what `ip netns add` and Docker do)
  makes the target serve that namespace (`nsfs`); the namespace lives while the mount does.
  Pins exist only in non-initial mount namespaces: Hydra's first mount namespace is fixed
  (kernel `mount.rs`), so `ip netns` and Docker run in a private mount namespace (`unshare
  -m --propagation private`). Weaker than Linux: a pin is not visible from the first mount
  namespace.

## 5. Image layers: overlayfs or the native snapshotter

overlayfs in vfs-server was the stretch goal and is **not done** in this wave. Docker
29 uses the containerd image store; its `native` snapshotter copies each layer into a
directory and works on any file system, inside the daemons' private mount namespace. The
Docker integration sets it (`/etc/docker/daemon.json`):

```json
{"exec-opts": ["native.cgroupdriver=cgroupfs"], "storage-driver": "native"}
```

Costs: disk space and time per layer (fine for small images; a large image costs a full
copy per layer). The old graph driver `vfs` (`"features":{"containerd-snapshotter":false}`)
fails on Hydra (its layer store's write-set path), so it is not used. overlayfs: see 8.

## 5a. What runc 1.4 asks of the mount and proc layers

runc's init (and pathrs-lite inside it) checks much more than older runtimes. Each item
below was a failure of `runc run` on Hydra, found with `strace -f` of runc on a minimal
bundle (`tests/containers/vm-docker.sh` phases, see the end), and what was changed:

| runc step | failure | change |
|---|---|---|
| cgroup `openat2(.., RESOLVE_NO_XDEV)` | EXDEV: cgroup files had another `st_dev` than their directories | `cgroup.rs`: one device |
| `nsexec` writes `"0\0"` to `oom_score_adj` | EINVAL | the text ends at a NUL |
| `open_tree(fd, "/proc", 0)` (no clone) | the pool's `/proc` directory | an O_PATH `openat`, forwarded |
| procfs root check (ino 1, `PROC_SUPER_MAGIC`) | ino 2518 | lx-proc's root is inode 1 |
| `mount(.., "/proc/thread-self/fd/N")` (targets as O_PATH handles) | the mount covered the namespace's `/proc` | vfs-server resolves the caller's `/proc/self/fd/N` to the descriptor's file |
| `openat2(proc, "thread-self/fd/N", O_PATH\|O_NOFOLLOW)`, `readlinkat(fd, "")` | ELOOP, ENOENT | lx-proc gives descriptors of magic links; `readlinkat` on them |
| re-open of mount points after mounting (`/proc`, `/dev/pts` in the rootfs) | "moved while re-opening", ENOENT | names of relative opens below named mounts; the kernel falls back to the served node |
| read-only `/proc/fs`, `/proc/irq`, `/proc/sysrq-trigger` | ENOENT | lx-proc serves them (empty) |
| masked paths (tmpfs over `/proc/asound`, `/dev/null` over `/proc/kcore`) | the whole `/proc` vanished (a tree mount below a served mount made the table unwalkable) | served by name: `/proc/.empty`, `/proc/.null` |
| the parent's mount-source thread: `unshare(CLONE_FS)` + `setns(CLONE_NEWNS)` | the whole runc process moved into the container's namespace, then `pivot_root` moved its root ("unable to store init state") | such a thread joins alone (recorded; the process stays) |
| `/proc/sys/kernel/cap_last_cap` | ENOENT | 40 |
| re-open of `/proc/1/setgroups` (O_PATH, PID namespace) | ENXIO | the snapshot's name (the caller's view) is taken as the caller's |

Weaker than Linux (documented, not needed by runc as Docker uses it here):

- A thread that joined a mount namespace alone (`unshare(CLONE_FS)` then
  `setns(CLONE_NEWNS)`) makes its path calls there from that namespace's root (review 1:
  before, they stayed in its process's), but its working directory is that root until it
  leaves (`chdir`/`chroot` by it change the process's), and the kernel's own walks (not the
  file service's) start at the process's root; `/proc/<pid>/task/<tid>/ns/mnt` shows it
  (`/proc/<pid>/ns/mnt` the process's). The namespace, its table and its pins live while
  the thread is in it; a `pivot_root` there moves the thread's root too. Not yet (review 2):
  such a thread's own `unshare(CLONE_NEWNS)` (EINVAL); threads it makes do not inherit its
  file system state (they use the process's).
- Joining a network namespace (`setns`) needs `CAP_SYS_ADMIN` over the user namespace that
  owns it (review 1: a user namespace's root that kept a descriptor of the first network
  namespace could go back). Namespace file numbers only the kernel hands out (pins,
  `/proc/<2^40+n>`, and opened network namespace files, `/proc/<2^41+n>`) are taken only as
  the kernel wrote them (a descriptor's path): typed into a bind mount's source they name
  nothing (ENOENT; review 1: they reached any namespace).
- A memfd run by its descriptor (runc's sealed copy of itself) is refused when made with
  `MFD_NOEXEC_SEAL`, and under app control (access policies) for the caller, whose rules
  name programs by their files (review 1); Landlock and fanotify do not see it (as Linux).
- `/dev/null` bound over a `/proc` file shows an empty read-only file; other files bound
  over `/proc` files: ENOTDIR. A bind of a `/proc` path that does not exist succeeds.
- `fsopen("proc")`/`fsmount` and `open_tree(OPEN_TREE_CLONE)` give descriptors that are not
  usable as directories (pathrs falls back to `openat("/proc")`, as on old kernels).

## 6. cgroups

Docker runs with `native.cgroupdriver=cgroupfs` (no systemd manager for scopes). The
cgroup v2 tree has no controllers yet, so limits (`--memory`, `--cpus`) are not enforced
and `docker info` warns; containers run. Delegation of controllers is later work.

## 7. Out of scope (documented)

- **seccomp**: runc's BPF filter needs `seccomp(SECCOMP_SET_MODE_FILTER)` with a BPF
  interpreter in the kernel; not in this wave. Where a container fails on it, run with
  `--security-opt seccomp=unconfined`.
- AppArmor (`docker info` shows none), user-namespace remapping, IPv6 container networks,
  `--publish` from the host's loopback through NAT (`docker-proxy` serves it instead),
  `conntrack` tools, `nft monitor`, flowtables, ICMP errors through NAT.

## 8. Later steps

overlayfs in vfs-server (upper/lower/work, copy-up, whiteouts, `CAP_SYS_ADMIN` over the
mount namespace's owner); cgroup v2 controllers; seccomp; publishing ports from the host's
loopback; IPv6.

## Results

VM test `tests/containers/vm-docker.sh` (QEMU/KVM, 2 CPUs, 6 GB, user networking; a qcow2
overlay with docker.io installed; the Docker integration from `install-services.sh docker`):

| step | result (2026-12-23) |
|---|---|
| dockerd + containerd up (`hydra-docker-start`) | 9-10 s (one run 23 s) |
| `docker pull hello-world` | 5.5-7.3 s (a first try sometimes hangs in the registry's TLS: the test retries) |
| `docker run --rm hello-world` | "Hello from Docker!": first run 3.5-8 s, later runs 2.0-2.2 s |
| `docker pull busybox` | 5.3-10 s |
| `docker run --rm busybox wget -qO- http://10.0.2.2:<port>/...` (bridge, veth, MASQUERADE) | rc 0, 2.3-5.4 s |
| `docker run --rm busybox wget -qO- http://example.com` | rc 0, `<title>Example Domain`, 2.2-3.2 s |
| `runc run` of a minimal bundle (phase `runc`), 12 times | 12/12, 217-432 ms each |
| after `docker` stops | no veth left, docker0 kept |

Open (not fixed in step 1): about one `docker run` in four or five stalls after the
container exited: the shim's `runc delete` does not return and containerd gives up after
30 s ("DeadlineExceeded", the run then ends with rc 0), and in some runs the CLI waits past
the test's 120 s. `runc run`/`runc delete` by hand do not show it (12/12), so it lies between
containerd-shim and runc (exit notification or the shim's wait); next step. `strace -p` of
the stalled processes hangs on Hydra, so `ps` and runc's log are what the test records.

Review 1 probes (two more runs, 15 `docker run`s, 4 stalled past 120 s): the stall seen then
was before the container ran, not at its teardown: 15 s in, `runc init` (the container's
first process, `runc:[2:INIT]`) is still there in state R, its group's `cgroup.procs` holds
just it and `cgroup.events` says `populated 1 frozen 0` (consistent: not the missing
`cgroup.kill` of hypothesis H1), the shim is in state R too and no `runc start` has come;
the next `docker run` waits behind it; once, the CLI itself waited (its threads asleep)
with no shim made. So the open problem lies between the shim's `runc create` and `runc
start` (runc init busy, likely on its `exec.fifo` or the sync pipe), and it is next step's.

The units phase (`units`, 39/39) covers netns, veth, bridge, nft rules, EPERM for unprivileged
changes, ip_forward and NAT; host tests: `tests/host-w26-k` (rule evaluation, NAT, the packet
path), `tests/host-w13-kw` (the /proc masks).

See `NOTES.md` (`## w26-k`) for the shared files.
