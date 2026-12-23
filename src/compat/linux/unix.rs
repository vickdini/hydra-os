//! # Unix domain sockets: the kernel's part
//!
//! Unix sockets are lx-ipc's (wave 5 step 4; wave 10 10-C deleted the in-kernel copy that
//! `lx=kernel`/`lx.ipc=kernel` used). What stays is the path-name half of `bind` and
//! `connect`, done in the caller's context (the socket node in the file system), and
//! (w26-n) of datagram sends to path names (`sendto`, `sendmsg`, `sendmmsg`).

use alloc::sync::Arc;

const EINVAL: i64 = -22;
const EADDRINUSE: i64 = -98;
const AF_UNIX: u32 = 1;

/// A socket call (`bind`, `connect`, `sendmsg`, ...) on a socket of lx-ipc
/// (`ServerObject::socket_call`). `bind` and `connect` on a path name resolve the node here
/// first, in the caller's context (the temporary `vfs_resolve` of step 4, until the VFS
/// moves): `bind` makes the node (and removes it again if the server then refuses), and
/// `connect` checks it is a socket the caller may write to. The server gets the node's
/// inode in `LxCall::ino`; abstract names go as they are.
pub fn server_call(dev: &Arc<dyn super::chardev::CharDevice>, num: u64, a: [u64; 6]) -> i64 {
    if dev.as_server().map(|o| o.kind()) != Some(crate::ipc::protocol::LX_OBJ_KIND_UNIX) {
        return -88; // ENOTSOCK
    }
    // w26-n: datagram sends to path names (lx-ipc sends them here when no node came with
    // them): the node as for `connect`
    match num {
        44 if a[4] != 0 && a[5] != 0 => return send_to_path(dev, num, a, a[4], a[5]),
        46 => {
            let Some((name, len)) = msg_name(a[1]) else { return crate::lx::call_obj(num, a, dev) };
            return send_to_path(dev, num, a, name, len);
        }
        307 if crate::personality::lx_pers() != 2 => return sendmmsg_paths(dev, a),
        42 | 49 => {}
        _ => return crate::lx::call_obj(num, a, dev),
    }
    // sockaddr_un: family, then a path (NUL-terminated or not) or an abstract name
    if a[2] < 2 || a[2] > 110 {
        return EINVAL;
    }
    let mut b = match super::vfs::copy_in(a[1], a[2] as usize) {
        Ok(b) => b,
        Err(e) => return e,
    };
    // wave13 GFG: a FreeBSD caller's sockaddr_un starts with sun_len and a one-byte family
    // (lx-ipc reads it the same way); the path's node is found here as for Linux (a path
    // through a bind mount, e.g. the session's /run/user/UID bound into /freebsd, is the
    // kernel's to walk), so FreeBSD programs reach KWin's and D-Bus's sockets
    if crate::personality::lx_pers() == 2 {
        fbsd_sockaddr(&mut b);
    }
    if u16::from_le_bytes([b[0], b[1]]) as u32 != AF_UNIX || b.len() < 3 || b[2] == 0 {
        // (another family, autobind, an abstract name: the server decides)
        return crate::lx::call_obj(num, a, dev);
    }
    let name = &b[2..];
    let path = &name[..name.iter().position(|&c| c == 0).unwrap_or(name.len())];
    if num == 42 {
        return match super::vfs::socket_node_for_connect(path) {
            Ok((ino, gen)) => crate::lx::call_obj_node(num, a, dev, ino, gen),
            Err(e) => e,
        };
    }
    let (ino, gen) = match super::vfs::make_socket_node(path) {
        Ok(i) => i,
        Err(e) => return if e == -17 { EADDRINUSE } else { e },
    };
    let r = crate::lx::call_obj_node(num, a, dev, ino, gen);
    if r < 0 {
        super::vfs::unlink_socket_node(path);
    }
    r
}

// w26-n begin: datagram destinations
/// `sendmsg`'s `msg_name` and `msg_namelen` at `msg` (the same places in FreeBSD's
/// `struct msghdr`); `None` when there is none (or it cannot be read: lx-ipc answers).
fn msg_name(msg: u64) -> Option<(u64, u64)> {
    let h = super::vfs::copy_in(msg, 12).ok()?;
    let name = u64::from_le_bytes(h[0..8].try_into().unwrap());
    let len = u32::from_le_bytes(h[8..12].try_into().unwrap()) as u64;
    (name != 0 && len != 0).then_some((name, len))
}

/// A send (`num`, `a`) to the `sockaddr_un` (`ptr`, `len`): a path name's node goes with it
/// (and its generation word); another address goes as it is. Review 1: a lookup error goes
/// to lx-ipc as the node (negative), which answers it after the checks Linux makes first (a
/// stream socket's `EISCONN`/`EOPNOTSUPP` whatever the name).
fn send_to_path(dev: &Arc<dyn super::chardev::CharDevice>, num: u64, a: [u64; 6], ptr: u64, len: u64) -> i64 {
    if !(3..=110).contains(&len) {
        return crate::lx::call_obj(num, a, dev);
    }
    let mut b = match super::vfs::copy_in(ptr, len as usize) {
        Ok(b) => b,
        Err(e) => return e,
    };
    if crate::personality::lx_pers() == 2 {
        fbsd_sockaddr(&mut b);
    }
    if u16::from_le_bytes([b[0], b[1]]) as u32 != AF_UNIX || b[2] == 0 {
        return crate::lx::call_obj(num, a, dev);
    }
    let name = &b[2..];
    let path = &name[..name.iter().position(|&c| c == 0).unwrap_or(name.len())];
    match super::vfs::socket_node_for_connect(path) {
        Ok((ino, gen)) => crate::lx::call_obj_node(num, a, dev, ino, gen),
        Err(e) => crate::lx::call_obj_node(num, a, dev, e as u64, 0),
    }
}

/// `sendmmsg` whose messages name paths: one `sendmsg` each, with its node (the later ones
/// do not wait, as lx-ipc's own), each length written after its message.
fn sendmmsg_paths(dev: &Arc<dyn super::chardev::CharDevice>, a: [u64; 6]) -> i64 {
    const MSG_DONTWAIT: u64 = 0x40;
    let n = a[2].min(1024);
    let mut done = 0u64;
    while done < n {
        let m = a[1] + done * 64;
        let flags = if done == 0 { a[3] } else { a[3] | MSG_DONTWAIT };
        let one = [a[0], m, flags, 0, 0, 0];
        let r = match msg_name(m) {
            Some((name, len)) => send_to_path(dev, 46, one, name, len),
            None => crate::lx::call_obj(46, one, dev),
        };
        if r < 0 {
            return if done == 0 { r } else { done as i64 };
        }
        if let Err(e) = super::vfs::copy_out(m + 56, &(r as u32).to_le_bytes()) {
            return if done == 0 { e } else { done as i64 };
        }
        done += 1;
    }
    done as i64
}
// w26-n end

/// wave13 GFG: FreeBSD's `sockaddr_un` (`sun_len`, `sun_family` bytes) in Linux's layout
/// (`sa_family_t` 16 bits): the family byte moves to a 16-bit word; the path stays.
pub fn fbsd_sockaddr(b: &mut [u8]) {
    if b.len() >= 2 {
        b[0] = b[1];
        b[1] = 0;
    }
}
