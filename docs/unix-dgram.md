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

## Ends

- The peer closed: the next send says `ECONNREFUSED` once, then `ENOTCONN` (the peer is
  forgotten); a sender waiting for it fails with `ECONNREFUSED`.
- `connect` to another socket or `AF_UNSPEC` drops what the socket's queue holds from the
  old peer (Linux).
- `shutdown(SHUT_RD)`: what is queued can still be read, then `EAGAIN` (0 for a blocking
  read); senders to it get `EPIPE` (no `SIGPIPE`). `SHUT_WR`: its own sends `EPIPE`.
- `/proc/net/unix` lists them (type 2, state 1, or 3 when connected).

## Tests

`tests/linux/unixdgram_test.c` (in the suite as `unixdgram`): 158 cases, the expected
answers (`unixdgram_expect.h`) recorded from Linux (WSL2 5.15, root): build it and run it
in WSL and in Hydra, both say `PASSED: 158 cases`. `-p` prints the answers in the header's
form (to record them again). Linux's `max_dgram_qlen` differs (WSL 10, Ubuntu's systemd
512): the test reads the sysctl.

VM test `tests/unix-dgram/vm-test.sh` (w26-n results): the test as root `PASSED: 158`, as
nobody the same 10 cases fail as in WSL as nobody (the permission and credential cases
that need root); `restart`: datagrams queued (path, abstract, socket pair, connected,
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
