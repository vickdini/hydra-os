# Unix datagram sockets (w26-n)

`AF_UNIX` `SOCK_DGRAM` as Linux has them, in lx-ipc
(`userland/drivers/lx-ipc/src/unix.rs`, the `State::Dgram` code). Before w26-n only
`socketpair(SOCK_DGRAM)` and nothing unconnected worked: `sendto` with an address failed
with `EOPNOTSUPP`, `connect` with `ECONNREFUSED`, so `sd_notify`, `syslog(3)` to
`/dev/log`, `logger`, `systemd-notify` and Type=notify services did not work.

## Where the queues live

Every datagram socket has its own receive queue from its start: a *box*, a connection
record (`Pair`) whose queue 0 is the socket's (side 1 is unused). It is written to the kept
records like a connection's queues (wave9 GX3), so an lx-ipc restart keeps the datagrams
queued; the socket's record has state 3, names the box as its connection and keeps its peer
in the field a listener's order uses otherwise.

A datagram in the queue is one `Segment` (its bytes one arena segment) with: the
descriptors (`SCM_RIGHTS`), the credentials, the sender's name when it sent (`recvfrom`
shows it), the sender's id and its *charge* (below). Message boundaries are the segments.

## How a sender finds the receiver

- **Path names.** `bind` makes the socket node as for streams (vfs-server, or the kernel
  when vfs-server cannot); the name table maps the node's inode to the socket. A sender's
  path is resolved to the node *in the sender's own file context* (its root, working
  directory, mounts), with Linux's checks: no node `ENOENT`, not a socket `ECONNREFUSED`,
  no write permission on the node `EACCES`, a socket nobody is bound to any more
  `ECONNREFUSED`:
  - `sendto` with an address and `connect`: the kernel sends the call with the caller's
    file context (`LX_OBJ_FLAGS_VFSCTX`, `xexec::sock_call`); lx-ipc asks vfs-server to
    check the node (`LX_VFS_SOCK_CHECK`).
  - `sendmsg` and `sendmmsg` (the address is inside the message header): lx-ipc reads the
    header, and for a path name sends the call back to the kernel (`redirect`), which
    resolves the node in the caller's context (`compat/linux/unix.rs`, as `connect`'s
    fallback) and sends it again with the node (`LxCall::ino`); `sendmmsg` is then sent
    one message at a time. Nothing is queued before the redirect.
- **Abstract names** (`sun_path[0] == 0`): the name table, directly.
- **Autobind**: `bind` with only the family (length 2), and a send or `connect` of an
  unnamed socket with `SO_PASSCRED`, give it an abstract name of five hex digits
  (Linux's).

The receiver is the socket the name table names. A receiver connected to another socket
takes nothing from anyone else (`EPERM`, Linux's `unix_may_send`).

## Credentials

The credentials of a datagram are what the **kernel** says about the sender: the
`LxCall`'s process id and real uid/gid (Linux's `SCM_CREDENTIALS` default), never what the
sender writes. A sender may claim other values only as Linux allows (`scm_check_creds`):
its own pid (or any with `CAP_SYS_ADMIN`), its real, effective or saved uid (or any with
`CAP_SETUID`), likewise for the gid (`CAP_SETGID`); else `EPERM`. The receiver gets them as
`SCM_CREDENTIALS` with `SO_PASSCRED`. `SO_PEERCRED` of a socket pair shows the creator; of
a `connect`ed datagram socket nothing (pid 0, uid/gid -1), as Linux.

## Limits (Linux's numbers)

- **Send buffer**: each datagram charges its sender `truesize` (Linux's skb size: 768
  bytes for a small one) until it is read; a send waits (or `EAGAIN`) while the charges
  reach `SO_SNDBUF` (default 212992; `setsockopt` doubles the value, at most twice
  `wmem_max`, at least 4608). A datagram larger than `SO_SNDBUF - 32` is `EMSGSIZE`.
  Charges outlive the sender (a datagram sent by a closed socket stays readable).
- **Receive queue**: at most `net.unix.max_dgram_qlen` + 1 datagrams queued from senders
  other than the receiver's own peer (512, `/proc/sys/net/unix/max_dgram_qlen`); a sender
  then waits (or `EAGAIN`). A receiver's read wakes the senders waiting for it.
- **Poll**: readable with a datagram queued or after `SHUT_RD`; writable while a quarter
  of the send buffer is free and the connected peer (if any) is not full.

### The shared arena (review 1)

All of lx-ipc's queues (streams: D-Bus, Wayland, X; datagram boxes) live in one 128 MiB
arena. Linux bounds a datagram queue only by its senders' `SO_SNDBUF` and
`max_dgram_qlen`: 513 senders of 212,960 bytes each could fill some 109 MB, here the whole
arena, and every stream socket would then fail with `ENOBUFS`. So, beyond Linux:

- **A box holds at most 1 MiB** of arena bytes (data and metadata, `BOX_MAX`); past it
  senders wait (or `EAGAIN`) as for a full queue, also a connected-back peer. An empty box
  always takes one datagram. Linux's own tests (512 small datagrams: 394 KB) stay below.
- **One user's datagrams not read yet take at most 16 MiB** (`UID_DGRAM_MAX`, by the
  sender's effective uid at the send, kept in the datagram's record across a restart;
  privileged senders, euid 0 or `CAP_SYS_RESOURCE`, are not capped by it).
- **All datagrams take at most 48 MiB** (`DGRAM_MAX`) for unprivileged senders, 64 MiB
  (`DGRAM_HARD`) for privileged ones (review 2): when several users together filled their
  48 MiB, root's `/dev/log` and `sd_notify` datagrams still get through, and 64 MiB always
  stay for connections. The caps and their order: `lx-ipc/src/dgquota.rs` (host tests:
  `tests/host-w26-n`).
- **Over a cap the send fails with `ENOBUFS` at once**, a blocking sender too: unlike a full
  `SO_SNDBUF` (Linux's wait, kept here), it does not wait for the receivers to read (Linux
  has no such cap; its nearest is a failed `skb` allocation, also `ENOBUFS`). The unixdgram
  test's `flood.*` cases: uids 65534, 65533 and 65532 each flood 64 boxes from 1500 sockets
  (past 48 MiB together on Hydra), then a stream pair moves 1 MiB, a new connection works,
  and root's datagram gets through (Linux's answers too). The `ENOBUFS` of the user's cap is
  Hydra's only: the host test `a_user_is_capped_at_its_share` checks it.
- Waiting senders are woken one at a time while the receiver has room (`Dwork::wake`), not
  all at every read; a sender waits for one receiver (`blocked_at`), and leaves the list
  when it closes.

## Ends

- The peer closed: the next send says `ECONNREFUSED` once, then `ENOTCONN` (the peer is
  forgotten); a sender waiting for it fails with `ECONNREFUSED`.
- `connect` to another socket or `AF_UNSPEC` drops what the socket's queue holds from the
  old peer (Linux).
- `shutdown(SHUT_RD)`: what is queued can still be read, then `EAGAIN` (0 for a blocking
  read); senders to it get `EPIPE` (no `SIGPIPE`). `SHUT_WR`: its own sends `EPIPE`.
- `/proc/net/unix` lists them (type 2, state 1, or 3 when connected).

## Names (review 1)

- A **path name** is its node: number and generation word (24-O's `gen_word`, the low 32
  bits of ZFS's generation), from vfs-server (`LX_VFS_OP_SOCK` MAKE/CHECK write it in the
  8-byte answer buffer) or the kernel (`socket_node_for_connect`/`make_socket_node`,
  carried in `LxCall::fh_off` by `call_obj_node`). A new node that got the number of an
  unlinked one reaches no socket (`ECONNREFUSED`, as Linux). The numbers are one space:
  pool objects, tmpfs and bind mounts (pool trees) plain, FUSE nodes tagged with their
  connection (generation 0), so a node on another mount never has a pool node's key.
- An **abstract name** belongs to the network namespace the socket was made in
  (`LxCall::net_ns` of the `socket`/`socketpair` call; accepted sockets take their
  listener's; kept in the socket record). With one namespace (before 26-K) all are 0.
- The **permission** to send: write on the node (as `connect`). Root without
  `CAP_DAC_OVERRIDE` is checked by the mode bits and ACLs (Linux's `generic_permission`):
  vfs-server leaves that case to the kernel, which sees the task's own capabilities.
  Linux's Landlock does not restrict sends to path sockets (no right covers them; ABI 6
  scopes abstract ones only) and fanotify reports nothing for them, so the kernel's walk
  for `sendmsg` (which a Landlocked caller gets) answers as `sendto`: the test's
  `landlock.*` cases.
- A kernel lookup error (`ENOENT`, `EACCES`, `ECONNREFUSED`) goes to lx-ipc as the node
  (negative): a stream socket answers `EISCONN`/`EOPNOTSUPP` first, as Linux.

## Tests

`tests/linux/unixdgram_test.c` (in the suite as `unixdgram`): 176 cases (review 1: 158
before), the expected answers (`unixdgram_expect.h`) recorded from Linux (WSL2 5.15,
root): build it and run it in WSL and in Hydra, both say `PASSED: 176 cases`. `-p` prints
the answers in the header's form (to record them again). Run as uid 65534 it compares with
`unixdgram_expect_nobody.h` first (Linux's results as nobody where they differ from
root's: the permission cases' nodes are then the sender's own, claims of root's IDs are `EPERM`, children that need root cannot set up); WSL as nobody says
`PASSED: 176` too. Linux's `max_dgram_qlen` differs (WSL 10, Ubuntu's systemd
512): the test reads the sysctl.

VM test `tests/unix-dgram/vm-test.sh` (review 1 results): the test as root and as nobody
`PASSED: 176` (158 and the same 10 nobody differences as WSL before review 1); the counter
files `stat` 4096 bytes with one inode from both paths; `restart`: datagrams queued (path, abstract, socket pair, connected,
`SCM_RIGHTS`) survive `service kill lx_ipc` with their senders' names and credentials, and
new sends work after it; cups and a `systemd-notify` unit are `activating` until
`READY=1`; `LOGIN=1`: the KDE login case passes (the session's own Type=notify units).

## Not done

- `SO_PEEK_OFF`, `SO_SNDTIMEO`/`SO_RCVTIMEO` timeouts, `SCM_PIDFD`, `SO_PASSPIDFD`.
- `SO_SNDBUF`/`SO_RCVBUF` values are not kept across an lx-ipc restart (the default again).
- No syslog daemon is shipped (rsyslog is out of scope): `/dev/log` is Ubuntu's link to
  `/run/systemd/journal/dev-log`, journald's socket, and Hydra runs no journald, so nobody
  is bound there and `syslog(3)` messages are dropped (glibc ignores the failed send).
  Whatever program binds that path gets them: the VM test binds a Python receiver there,
  and `logger` (root and nobody), `su`'s PAM lines and Python's `syslog.syslog` all arrive,
  each with its sender's pid and uid from the kernel.
