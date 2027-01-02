//! # Character devices
//!
//! Device files whose behaviour lives in a driver rather than the filesystem: the DRM/KMS
//! display (`/dev/dri/card0`, [`super::drm`]), the evdev input devices (`/dev/input/eventN`,
//! [`super::evdev`]) and the kernel-event netlink socket ([`super::netlink`]). The device
//! nodes themselves are ordinary character-device inodes in the Linux root (created by
//! [`super::devices`]); opening one looks its device number up here.
//!
//! Each open file is an `Arc<dyn CharDevice>`, shared by `dup`, `fork` and `SCM_RIGHTS`
//! like a Linux `struct file`; the driver's per-open state is released when the last
//! reference goes away.

use alloc::string::String;
use alloc::sync::Arc;

use crate::memory::vm::MappedObject;
use crate::task::wait::WaitSet;

use super::types::LinuxStat;

const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const ENODEV: i64 = -19;
const ENOTSOCK: i64 = -88;

/// Device number in the kernel's `dev_t` encoding (as `stat` reports it).
pub const fn makedev(major: u64, minor: u64) -> u64 {
    ((major & 0xFFF) << 8) | (minor & 0xFF) | ((minor & !0xFF) << 12)
}

/// An open character device.
pub trait CharDevice: Send + Sync {
    /// Reads bytes from the character device into `buf`.
    ///
    /// # Arguments
    ///
    /// * `buf` - Destination buffer to read into.
    ///
    /// # Returns
    ///
    /// Number of bytes read, or a negative Linux errno.
    fn read(&self, buf: &mut [u8]) -> i64;

    /// Writes bytes from `data` into the character device.
    ///
    /// # Arguments
    ///
    /// * `data` - Source byte slice to write.
    ///
    /// # Returns
    ///
    /// Number of bytes written, or a negative Linux errno.
    fn write(&self, _data: &[u8]) -> i64 {
        EINVAL
    }

    /// Performs an I/O control operation on the character device.
    ///
    /// # Arguments
    ///
    /// * `cmd` - Device-specific ioctl command.
    /// * `arg` - Argument value or user virtual pointer.
    ///
    /// # Returns
    ///
    /// Result code, or negative Linux errno on error.
    fn ioctl(&self, _cmd: u64, _arg: u64) -> i64 {
        ENOTTY
    }

    /// Queries current `poll` readiness events.
    ///
    /// # Returns
    ///
    /// Bitmask of poll flags (`POLLIN`, `POLLOUT`, `POLLERR`, `POLLHUP`).
    fn poll_events(&self) -> u32;

    /// Registers the device's wait queues with the wait set.
    ///
    /// # Arguments
    ///
    /// * `waits` - Wait set to register queues with.
    fn add_wait_queues(&self, waits: &mut WaitSet);

    /// Returns the device number (`st_rdev`).
    ///
    /// # Returns
    ///
    /// 64-bit device number.
    fn rdev(&self) -> u64;

    // wave16 GD begin (review 16-D N1)
    /// Whether the open may read and write, for record locks (`F_RDLCK` needs read, `F_WRLCK`
    /// write access; `EBADF` otherwise). Devices that do not track it count as both.
    fn lock_access(&self) -> (bool, bool) {
        (true, true)
    }
    // wave16 GD end

    /// Returns the filesystem path of the device node.
    ///
    /// # Returns
    ///
    /// String containing node path.
    fn path(&self) -> String;

    /// Returns the object backing `mmap` for this device, if mappable.
    ///
    /// # Returns
    ///
    /// Mapped memory object reference, or negative errno if unsupported.
    fn mmap_object(&self) -> Result<Arc<dyn MappedObject>, i64> {
        Err(ENODEV)
    }

    /// The object backing an `mmap` at page offset `pgoff`, for devices whose offsets
    /// name different objects (ALSA PCM: the ring at 0, status records further up).
    fn mmap_object_at(&self, _pgoff: u64) -> Result<Arc<dyn MappedObject>, i64> {
        self.mmap_object()
    }

    /// Sets non-blocking I/O mode on the device.
    ///
    /// # Arguments
    ///
    /// * `on` - `true` to enable non-blocking mode; `false` to block.
    fn set_nonblock(&self, on: bool);

    /// Queries the current non-blocking I/O mode state.
    ///
    /// # Returns
    ///
    /// `true` if non-blocking mode is set; `false` otherwise.
    fn nonblock(&self) -> bool;

    /// Dispatches socket calls on devices that represent sockets.
    ///
    /// # Arguments
    ///
    /// * `num` - System call number.
    /// * `a` - System call argument register array `[arg0..arg5]`.
    ///
    /// # Returns
    ///
    /// `Some(result)` if handled, or `None` if this device is not a socket.
    fn socket_call(&self, _num: u64, _a: [u64; 6]) -> Option<i64> {
        None
    }

    /// Returns file status metadata for the open device.
    ///
    /// # Returns
    ///
    /// Populated `LinuxStat` structure.
    fn stat(&self) -> LinuxStat {
        let mut st = LinuxStat::default();
        st.st_dev = 6; // devtmpfs
        st.st_ino = self.rdev() | 0x1_0000_0000;
        st.st_mode = 0o020660;
        st.st_nlink = 1;
        st.st_rdev = self.rdev();
        st.st_blksize = 4096;
        st
    }

    /// Queues a kernel notification message on a netlink socket (POSIX message queue
    /// `SIGEV_THREAD` notification, which glibc receives on such a socket).
    ///
    /// # Returns
    ///
    /// `true` if this device took the message.
    fn deliver_notification(&self, _data: &[u8]) -> bool {
        false
    }


    /// `pread` at `offset`, for a device with positions (`/proc/<pid>/mem`); `None` if it
    /// has none.
    fn pread(&self, _buf: &mut [u8], _offset: u64) -> Option<i64> {
        None
    }

    /// `pwrite` at `offset` (see [`CharDevice::pread`]).
    fn pwrite(&self, _data: &[u8], _offset: u64) -> Option<i64> {
        None
    }

    /// `lseek` (see [`CharDevice::pread`]).
    fn seek(&self, _offset: i64, _whence: u32) -> Option<i64> {
        None
    }

    /// `read` outside the descriptor table's lock (a device whose reads install
    /// descriptors, like fanotify's); `None` to read the usual way.
    fn read_unlocked(&self, _buf: &mut [u8]) -> Option<i64> {
        None
    }

    /// `fsync`/`fdatasync` of a device that has them (block devices); `None`: none.
    fn fsync(&self) -> Option<i64> {
        None
    }


    /// The perf counter behind this descriptor, if it is one.
    fn as_perf(&self) -> Option<Arc<super::perf::Event>> {
        None
    }

    /// The new mount API's object behind this descriptor, if it is one.
    fn as_mount_obj(&self) -> Option<&super::mount::MountObj> {
        None
    }

    /// The io_uring instance behind this descriptor, if it is one.
    fn as_io_uring(&self) -> Option<Arc<super::io_uring::Ring>> {
        None
    }

    /// The Landlock ruleset behind this descriptor, if it is one.
    fn as_landlock(&self) -> Option<&super::landlock::Ruleset> {
        None
    }

    /// w31-q: the `/dev/ntsync` object behind this descriptor, if it is one: (the
    /// instance's id, the object's id in it).
    fn ntsync_obj(&self) -> Option<(u64, u32)> {
        None
    }

    /// The linux-server object behind this descriptor, if it is one (wave 4, step 2: its
    /// calls are forwarded to the server).
    fn as_server(&self) -> Option<&crate::lx::obj::ServerObject> {
        None
    }

    /// For edge-triggered epoll: a count that changes whenever the device becomes ready in
    /// a new way (a watch reports again only after it changed); `None`: level-triggered.
    fn edges(&self) -> Option<u64> {
        None
    }

    // wave11 GP begin: `/proc` snapshots (`lx::procsnap`)
    /// A `/proc` snapshot's identity, `st_mode` and shown path (lx-proc's walks relative to
    /// a `/proc` directory descriptor); `None` for any other device.
    fn proc_ident(&self) -> Option<([u64; 4], u32, String)> {
        None
    }

    /// `getdents64` of a `/proc` directory snapshot: the `linux_dirent64` records that fit
    /// in `count` bytes from its position (moved past them); `None`: not one.
    fn getdents64(&self, _count: usize) -> Option<Result<alloc::vec::Vec<u8>, i64>> {
        None
    }
    // wave11 GP end
}

/// Opens the driver behind character device `rdev`; `None` if no driver claims it.
///
/// # Arguments
///
/// * `rdev` - Encoded 64-bit device major and minor number.
/// * `flags` - Linux open flags bitmask.
///
/// # Returns
///
/// `Some(Ok(dev))` or `Some(Err(code))` if claimed by a driver, or `None` if unhandled.
pub fn open(rdev: u64, flags: u32) -> Option<Result<Arc<dyn CharDevice>, i64>> {
    let (major, minor) = ((rdev >> 8) & 0xFFF, (rdev & 0xFF) | ((rdev >> 12) & 0xFFF00));
    // wave8 GI begin: the event devices are the input service's (a restarting service is
    // waited for)
    if major == 13 {
        return Some(crate::ipc::input::open(rdev, flags));
    }
    // wave8 GI end
    // wave9 G6b-2 begin: /dev/fuse is vfs-server's (wave9 G9-C: always; the kernel's own
    // FUSE client is gone)
    if major == 10 && minor == 229 {
        return Some(crate::lx::dev_open_to(crate::ipc::protocol::LXS_VFS, rdev, flags));
    }
    // wave9 G6b-2 end
    // w28-v: /dev/net/tun is lx-net's
    if major == 10 && minor == 200 {
        return Some(crate::lx::dev_open_to(crate::ipc::protocol::LXS_NET, rdev, flags));
    }
    // wave15 GD begin: /dev/bus/usb/BBB/DDD (read-only descriptors)
    if major == 189 {
        // w26-d: a printer's node is usbfs (usblp.rs)
        #[cfg(target_os = "uefi")]
        if let Some(r) = super::usblp::open_usbfs(minor as u32, flags) {
            return Some(r);
        }
        // w28-s: any other device usb-driver lists (usbdevfs.rs)
        #[cfg(target_os = "uefi")]
        if let Some(r) = super::usbdevfs::open(minor as u32, flags) {
            return Some(r);
        }
        return Some(super::hwinfo::usb_open(minor as u32, flags));
    }
    // w26-d: /dev/usb/lpN
    #[cfg(target_os = "uefi")]
    if major == super::usblp::LP_MAJOR {
        return Some(super::usblp::open_lp(minor as u32, flags));
    }
    // wave15 GD end
    // wave15 GE: /dev/nvme0, the NVMe controller (admin pass-through ioctls)
    if major == super::blockdev::NVME_CHR_MAJOR {
        return Some(super::blockdev::nvme::open(minor, flags));
    }
    // wave6 G19: a major a Linux service claimed: its `open` goes to that service
    if let Some(r) = crate::lx::dev_open(rdev, flags) {
        return Some(r);
    }
    // (wave10 G10-C: DRM 226 and ALSA 116 are the display and sound services' alone; a
    // major they have not claimed has no device)
    match major {
        226 | 116 => Some(Err(ENODEV)),
        1 if minor == 11 => Some(super::admin::kmsg_open(flags)),
        1 if minor == 250 => Some(super::screen::open(flags)), // wave16 GR: hydra-shot
        1 if minor == 251 => Some(super::wifictl::open(flags)), // w23-n: hydra-nm's Wi-Fi control
        10 if minor == super::dm::CONTROL_MINOR => Some(super::dm::control_open(flags)), // w20-k
        10 if minor == super::rfkill::MINOR => Some(super::rfkill::open(flags)), // w24-t: /dev/rfkill
        10 if minor == super::uhid::MINOR => Some(super::uhid::open(flags)), // w25-t: /dev/uhid
        10 if minor == super::ntsync::MINOR => Some(super::ntsync::open(flags)), // w31-q: /dev/ntsync
        _ => None,
    }
}

/// Socket calls that belong to device-backed sockets (`AF_NETLINK`).
///
/// # Arguments
///
/// * `num` - System call number.
/// * `a` - System call argument registers.
///
/// # Returns
///
/// `Some(result)` if handled, or `None` if `num` is not a device socket call.
pub fn dispatch(num: u64, a: [u64; 6]) -> Option<i64> {
    match num {

        42..=55 | 288 | 299 | 307 => {
            let dev = crate::task::with_current_fds_mut(|fds| match fds.get(a[0] as usize) {
                Some(crate::fs::FileDescriptor::Device(d)) => Some(d.clone()),
                _ => None,
            })?;
            Some(dev.socket_call(num, a).unwrap_or(ENOTSOCK))
        }
        _ => None,
    }
}
