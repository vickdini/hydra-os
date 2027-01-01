//! # Device nodes, sysfs and the udev database for a Linux root
//!
//! What devtmpfs, sysfs and udev provide on Linux, written into the Linux root as ordinary
//! files before its programs start ([`populate`]):
//!
//! - `/dev/dri/card0` and `/dev/input/event0`/`event1`: character device nodes whose
//!   numbers open the drivers in [`super::drm`] and [`super::evdev`].
//! - `/sys/devices/...`, `/sys/class/{drm,input}`, `/sys/bus/...` and `/sys/dev/char`: the
//!   device tree libudev and libdrm walk, with `uevent`, `dev`, identity and capability
//!   attributes and the `subsystem`/`device`/`driver` links.
//! - `/run/udev/data/c<major>:<minor>`: the udev database records that mark the devices
//!   initialized and classify them (`ID_INPUT_KEYBOARD`, `ID_INPUT_MOUSE`, seat tags).
//!
//! The devices are fixed at boot, so the files are a snapshot; they are rewritten only
//! when their content differs.

use alloc::string::String;
use alloc::vec::Vec;

use crate::fs::zfs::ZfsServer;

const ENOENT: i64 = -2;
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const S_IFCHR: u32 = 0o020000;

/// PCI identity of the display adapter: (slot name, vendor, device, subsystem vendor,
/// subsystem device, revision, class).
struct Vga {
    slot: String,
    vendor: u16,
    device: u16,
    sub_vendor: u16,
    sub_device: u16,
    revision: u8,
}

/// Probes PCI bus for display adapter or returns fallback VGA controller details.
///
/// # Returns
///
/// Populated [`Vga`] descriptor.
fn vga() -> Vga {
    use crate::arch::pci;
    match pci::find_class(0x03, 0x00) {
        Some(d) => {
            let sub = pci::pci_read_u32(d.bus, d.device, d.function, 0x2C);
            Vga {
                slot: alloc::format!("0000:{:02x}:{:02x}.{}", d.bus, d.device, d.function),
                vendor: d.vendor_id,
                device: d.device_id,
                sub_vendor: sub as u16,
                sub_device: (sub >> 16) as u16,
                revision: pci::pci_read_u8(d.bus, d.device, d.function, pci::PCI_REG_REVISION),
            }
        }
        None => Vga { slot: String::from("0000:00:02.0"), vendor: 0x1234, device: 0x1111, sub_vendor: 0x1af4, sub_device: 0x1100, revision: 2 },
    }
}

/// PCI slot name of the display adapter (`DRM_IOCTL_GET_UNIQUE`).
///
/// # Returns
///
/// PCI slot identifier string (e.g. `"0000:00:02.0"`).
pub fn vga_slot() -> String {
    vga().slot
}

/// Writes files under one root, remembering whether anything changed.
struct Tree {
    root: u64,
    changed: bool,
    /// Path of the operation in progress (named when one fails).
    at: String,
}

/// Splits a path into its parent directory string and final filename component.
///
/// # Arguments
///
/// * `path` - Path string to split.
///
/// # Returns
///
/// `(parent_dir, file_name)` tuple.
fn split(path: &str) -> (&str, &str) {
    match path.rfind('/') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => ("", path),
    }
}

impl Tree {
    /// Ensures directory hierarchy exists under tree root, returning final directory inode.
    ///
    /// # Arguments
    ///
    /// * `s` - Active ZFS server reference.
    /// * `path` - Directory path relative to root.
    ///
    /// # Returns
    ///
    /// Directory inode number on success, or a negative Linux errno on error.
    fn dir(&mut self, s: &mut ZfsServer, path: &str) -> Result<u64, i64> {
        self.at = String::from(path);
        let mut ino = self.root;
        for comp in path.split('/').filter(|c| !c.is_empty()) {
            let next = match s.lookup(ino, comp.as_bytes()) {
                Ok(i) => i,
                Err(ENOENT) => {
                    self.changed = true;
                    s.mkdir(ino, comp.as_bytes(), 0o755, 0, 0)?
                }
                Err(e) => return Err(e),
            };
            if let Ok(attr) = s.getattr(next) {
                if attr.mode & S_IFMT == S_IFLNK {
                    if let Ok(target) = s.readlink(next) {
                        if let Ok(t_str) = core::str::from_utf8(&target) {
                            let base = if t_str.starts_with('/') { self.root } else { ino };
                            if let Some(resolved) = lookup_path(s, base, t_str) {
                                ino = resolved;
                                continue;
                            }
                        }
                    }
                }
            }
            ino = next;
        }
        Ok(ino)
    }

    /// The entry `name` in `dir` if it has file type `ty`; anything else there is removed.
    ///
    /// # Arguments
    ///
    /// * `s` - Active ZFS server reference.
    /// * `dir` - Parent directory inode number.
    /// * `name` - Child name to look up.
    /// * `ty` - Expected file type bits (`S_IFREG`, `S_IFLNK`, `S_IFCHR`).
    ///
    /// # Returns
    ///
    /// Inode number if matching entry exists, `None` if not found or unlinked, or negative errno on error.
    fn existing(&mut self, s: &mut ZfsServer, dir: u64, name: &str, ty: u32) -> Result<Option<u64>, i64> {
        match s.lookup(dir, name.as_bytes()) {
            Ok(i) if s.getattr(i)?.mode & S_IFMT == ty => Ok(Some(i)),
            Ok(_) => {
                self.changed = true;
                s.unlink(dir, name.as_bytes())?;
                Ok(None)
            }
            Err(ENOENT) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Creates or updates a UTF-8 text file with mode 0644.
    ///
    /// # Arguments
    ///
    /// * `s` - Active ZFS server reference.
    /// * `path` - Target file path.
    /// * `content` - String text content to write.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or a negative Linux errno on error.
    fn file(&mut self, s: &mut ZfsServer, path: &str, content: &str) -> Result<(), i64> {
        self.file_bytes(s, path, content.as_bytes(), 0o644)
    }

    /// Creates or updates a binary file with specified permissions.
    ///
    /// # Arguments
    ///
    /// * `s` - Active ZFS server reference.
    /// * `path` - Target file path.
    /// * `content` - Raw bytes to write.
    /// * `perm` - File mode permission bits.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or a negative Linux errno on error.
    fn file_bytes(&mut self, s: &mut ZfsServer, path: &str, content: &[u8], perm: u32) -> Result<(), i64> {
        self.at = String::from(path);
        let (parent, name) = split(path);
        let dir = self.dir(s, parent)?;
        let ino = match self.existing(s, dir, name, S_IFREG)? {
            Some(i) => {
                if s.getattr(i)?.size == content.len() as u64 {
                    let mut cur = alloc::vec![0u8; content.len()];
                    if s.read(i, 0, &mut cur)? == cur.len() && cur == content && s.getattr(i)?.mode & 0o7777 == perm {
                        return Ok(());
                    }
                }
                s.setattr(i, crate::fs::zfs::zpl::SetAttr { size: Some(0), mode: Some(perm), ..Default::default() })?;
                i
            }
            None => s.create(dir, name.as_bytes(), perm, 0, 0)?,
        };
        self.changed = true;
        s.write(ino, 0, content)?;
        Ok(())
    }

    // w25-l begin
    /// Writes a file whole at once for its readers (w25-l review: `/run/hydra/toram`, which the
    /// desktop's notice reads while the copy into RAM goes on): the content goes into a new
    /// file next to it, which then replaces it by a rename, so a reader sees the old content or
    /// the new, never an empty or a half-written file.
    fn file_bytes_replace(&mut self, s: &mut ZfsServer, path: &str, content: &[u8], perm: u32) -> Result<(), i64> {
        let (parent, name) = split(path);
        let dir = self.dir(s, parent)?;
        if let Some(i) = self.existing(s, dir, name, S_IFREG)? {
            if s.getattr(i)?.size == content.len() as u64 {
                let mut cur = alloc::vec![0u8; content.len()];
                if s.read(i, 0, &mut cur)? == cur.len() && cur == content && s.getattr(i)?.mode & 0o7777 == perm {
                    return Ok(());
                }
            }
        }
        let tmp = alloc::format!("{}/.{}.new", parent, name);
        let tname = alloc::format!(".{}.new", name);
        // (review 2: when the new file or the rename fails, e.g. no room in RAM for a second
        // copy, the new file goes and the file is written in place as before)
        let replaced = self.file_bytes(s, &tmp, content, perm).and_then(|()| s.rename(dir, tname.as_bytes(), dir, name.as_bytes()));
        self.at = String::from(path);
        if replaced.is_err() {
            let _ = s.unlink(dir, tname.as_bytes());
            return self.file_bytes(s, path, content, perm);
        }
        self.changed = true;
        Ok(())
    }
    // w25-l end

    /// Writes a default that administrators may edit (a file in /etc): only when it is missing
    /// or still exactly one of Hydra's earlier versions of it, so their own edits stay.
    ///
    /// # Arguments
    ///
    /// * `s` - Active ZFS server reference.
    /// * `path` - Target file path.
    /// * `content` - Hydra's current version.
    /// * `earlier` - Hydra's earlier versions, replaced by the current one.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or a negative Linux errno on error.
    fn default_file(&mut self, s: &mut ZfsServer, path: &str, content: &str, earlier: &[&str]) -> Result<(), i64> {
        if let Some(ino) = lookup_path(s, self.root, path) {
            let size = s.getattr(ino)?.size as usize;
            if !earlier.iter().any(|e| e.len() == size) {
                return Ok(());
            }
            let mut cur = alloc::vec![0u8; size];
            let n = s.read(ino, 0, &mut cur)?;
            if !earlier.iter().any(|e| e.as_bytes() == &cur[..n]) {
                return Ok(());
            }
        }
        self.file(s, path, content)
    }

    /// Creates or updates a symbolic link pointing to `target`.
    ///
    /// # Arguments
    ///
    /// * `s` - Active ZFS server reference.
    /// * `path` - Symlink location.
    /// * `target` - Symlink target path string.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or a negative Linux errno on error.
    fn link(&mut self, s: &mut ZfsServer, path: &str, target: &str) -> Result<(), i64> {
        self.at = String::from(path);
        let (parent, name) = split(path);
        let dir = self.dir(s, parent)?;
        if let Some(i) = self.existing(s, dir, name, S_IFLNK)? {
            if s.readlink(i)? == target.as_bytes() {
                return Ok(());
            }
            s.unlink(dir, name.as_bytes())?;
        }
        self.changed = true;
        s.symlink(dir, name.as_bytes(), target.as_bytes(), 0, 0)?;
        Ok(())
    }

    /// Creates or updates a character device node (`S_IFCHR`).
    ///
    /// # Arguments
    ///
    /// * `s` - Active ZFS server reference.
    /// * `path` - Node path to create.
    /// * `rdev` - 64-bit device number.
    /// * `gid` - Group ownership ID.
    ///
    /// # Returns
    ///
    /// `Ok(())` on success, or a negative Linux errno on error.
    fn node(&mut self, s: &mut ZfsServer, path: &str, rdev: u64, gid: u32) -> Result<(), i64> {
        self.node_mode(s, path, rdev, gid, 0o660)
    }

    /// [`Self::node`] with permissions `perm`.
    fn node_mode(&mut self, s: &mut ZfsServer, path: &str, rdev: u64, gid: u32, perm: u32) -> Result<(), i64> {
        self.node_kind(s, path, rdev, gid, perm, S_IFCHR)
    }

    /// A block device node (`S_IFBLK`), mode 0660.
    fn block_node(&mut self, s: &mut ZfsServer, path: &str, rdev: u64, gid: u32) -> Result<(), i64> {
        self.node_kind(s, path, rdev, gid, 0o660, 0o060000)
    }

    /// A device node of type `kind` (`S_IFCHR` or `S_IFBLK`).
    fn node_kind(&mut self, s: &mut ZfsServer, path: &str, rdev: u64, gid: u32, perm: u32, kind: u32) -> Result<(), i64> {
        self.at = String::from(path);
        let (parent, name) = split(path);
        let dir = self.dir(s, parent)?;
        if let Some(i) = self.existing(s, dir, name, kind)? {
            let a = s.getattr(i)?;
            // A boot starts with root owning every node (the seat daemon hands some out).
            // 24-T review 2: only the boot's first writing takes them back; later ones (each
            // `linux ...` of the shell, device changes) keep the owner hydra-logind gave.
            let owner_ok = a.uid == 0 || BOOTED.load(core::sync::atomic::Ordering::Acquire);
            if a.rdev == rdev && owner_ok && a.gid == gid && a.mode & 0o777 == perm {
                return Ok(());
            }
            s.unlink(dir, name.as_bytes())?;
        }
        self.changed = true;
        s.mknod(dir, name.as_bytes(), kind | perm, rdev, 0, gid)?;
        Ok(())
    }
}

/// 24-T review 2: the device tree was written once this boot (see [`Tree::node_kind`]).
pub static BOOTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Looks `path` up below directory `root`, following symbolic links up to 16 hops.
///
/// # Arguments
///
/// * `s` - Active ZFS server reference.
/// * `root` - Starting root inode number.
/// * `path` - Slash-separated path.
///
/// # Returns
///
/// `Some(inode)` if found, or `None`.
fn lookup_path(s: &mut ZfsServer, root: u64, path: &str) -> Option<u64> {
    lookup_path_hops(s, root, path, 0)
}

fn lookup_path_hops(s: &mut ZfsServer, root: u64, path: &str, hops: u32) -> Option<u64> {
    if hops > 16 {
        return None;
    }
    let mut ino = root;
    for comp in path.split('/').filter(|c| !c.is_empty()) {
        let next = s.lookup(ino, comp.as_bytes()).ok()?;
        if let Ok(attr) = s.getattr(next) {
            if attr.mode & S_IFMT == S_IFLNK {
                if let Ok(target) = s.readlink(next) {
                    if let Ok(t_str) = core::str::from_utf8(&target) {
                        let base = if t_str.starts_with('/') { root } else { ino };
                        ino = lookup_path_hops(s, base, t_str, hops + 1)?;
                        continue;
                    }
                }
            }
        }
        ino = next;
    }
    Some(ino)
}

/// Group id of `name` in the root's `/etc/group` (`fallback` if absent).
///
/// # Arguments
///
/// * `s` - Active ZFS server reference.
/// * `root` - Root inode number.
/// * `name` - Group name to query.
/// * `fallback` - Default GID if not found.
///
/// # Returns
///
/// Discovered GID or `fallback`.
fn group_id(s: &mut ZfsServer, root: u64, name: &str, fallback: u32) -> u32 {
    let ino = match lookup_path(s, root, "/etc/group") {
        Some(i) => i,
        None => return fallback,
    };
    let size = s.getattr(ino).map(|a| a.size).unwrap_or(0) as usize;
    let mut buf = alloc::vec![0u8; size.min(64 * 1024)];
    let n = s.read(ino, 0, &mut buf).unwrap_or(0);
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    text.lines()
        .filter_map(|l| {
            let mut f = l.split(':');
            (f.next()? == name).then(|| f.nth(1)?.parse().ok()).flatten()
        })
        .next()
        .unwrap_or(fallback)
}

// w22-s begin
/// `/proc/bus/input/devices`: the event devices `/sys` lists ([`super::evdev`]), in Linux's
/// format (tablet drivers, VectorCraft's, and pcilib-style tools read it to find their
/// `eventN`).
pub fn input_devices_text() -> String {
    let mut out = String::new();
    for dev in 0..super::evdev::device_count() {
        let (name, phys, id) = super::evdev::device_info(dev);
        let caps = |ty: u16| super::evdev::capabilities(dev, ty);
        input_device_record(&mut out, dev, name, phys, id, &caps);
    }
    out
}

/// One device's record of `/proc/bus/input/devices` (device `dev`, behind i8042 port 0 for
/// the keyboard and 1 for the pointers; `caps(type)`: its capability bitmap, type 0 the event
/// types). Linux's `input_devices_seq_show`: the bitmaps of the types the device has.
pub fn input_device_record(out: &mut String, dev: usize, name: &str, phys: &str, id: [u16; 4], caps: &dyn Fn(u16) -> Vec<u8>) {
    use core::fmt::Write;
    let ev = caps(0);
    let has = |ty: u16| ev.get(ty as usize / 8).is_some_and(|b| b & (1 << (ty % 8)) != 0);
    let handlers = if has(0x11) { alloc::format!("sysrq kbd event{} leds ", dev) } else { alloc::format!("event{} ", dev) };
    let _ = write!(
        out,
        "I: Bus={:04x} Vendor={:04x} Product={:04x} Version={:04x}\nN: Name=\"{}\"\nP: Phys={}\nS: Sysfs=/devices/platform/i8042/serio{}/input/input{}\nU: Uniq=\nH: Handlers={}\nB: PROP=0\nB: EV={}\n",
        id[0],
        id[1],
        id[2],
        id[3],
        name,
        phys,
        dev.min(1),
        dev,
        handlers,
        bitmap_words(&ev)
    );
    for (ty, label) in [(1u16, "KEY"), (2, "REL"), (3, "ABS"), (4, "MSC"), (0x11, "LED"), (0x12, "SND"), (0x15, "FF"), (5, "SW")] {
        if has(ty) {
            let _ = writeln!(out, "B: {}={}", label, bitmap_words(&caps(ty)));
        }
    }
    out.push('\n');
}
// w22-s end

/// A capability bitmap as sysfs prints it: 64-bit words in hex, most significant first.
///
/// # Arguments
///
/// * `bytes` - Raw capability bitmap byte slice.
///
/// # Returns
///
/// Hex-formatted sysfs string representation.
fn bitmap_words(bytes: &[u8]) -> String {
    let words: Vec<u64> = bytes
        .chunks(8)
        .map(|c| {
            let mut w = [0u8; 8];
            w[..c.len()].copy_from_slice(c);
            u64::from_le_bytes(w)
        })
        .collect();
    let top = match words.iter().rposition(|&w| w != 0) {
        Some(t) => t,
        None => return String::from("0"),
    };
    let mut out = String::new();
    for (i, w) in words[..=top].iter().rev().enumerate() {
        if i > 0 {
            out.push(' ');
        }
        out.push_str(&alloc::format!("{:x}", w));
    }
    out
}

/// Event codes set in a bitmap, as `MODALIAS` lists them.
///
/// # Arguments
///
/// * `bytes` - Raw bitmap byte slice.
///
/// # Returns
///
/// Comma-separated hex list of set bit indexes.
fn bit_list(bytes: &[u8]) -> String {
    let mut out = String::new();
    for bit in 0..bytes.len() * 8 {
        if bytes[bit / 8] & (1 << (bit % 8)) != 0 {
            out.push_str(&alloc::format!("{:x},", bit));
        }
    }
    out
}

/// Populates all sysfs device directories, uevent files, and dev nodes.
///
/// # Arguments
///
/// * `t` - Active filesystem tree builder.
/// * `s` - Active ZFS server reference.
///
/// # Returns
///
/// `Ok(())` on success, or a negative Linux errno on error.
fn populate_tree(t: &mut Tree, s: &mut ZfsServer) -> Result<(), i64> {
    let video = group_id(s, t.root, "video", 44);
    let input = group_id(s, t.root, "input", 106);
    let usec = 1_000_000u64; // "initialized" one second after boot

    // ---- DRM: the display adapter and card0 ----
    let v = vga();
    let pci = alloc::format!("/sys/devices/pci0000:00/{}", v.slot);
    t.file(s, "/sys/devices/pci0000:00/uevent", "")?;
    t.file(
        s,
        &alloc::format!("{}/uevent", pci),
        &alloc::format!(
            "DRIVER=hydradrm\nPCI_CLASS=30000\nPCI_ID={:04X}:{:04X}\nPCI_SUBSYS_ID={:04X}:{:04X}\nPCI_SLOT_NAME={}\nMODALIAS=pci:v{:08X}d{:08X}sv{:08X}sd{:08X}bc03sc00i00\n",
            v.vendor, v.device, v.sub_vendor, v.sub_device, v.slot, v.vendor, v.device, v.sub_vendor, v.sub_device
        ),
    )?;
    for (name, value) in [
        ("vendor", alloc::format!("0x{:04x}\n", v.vendor)),
        ("device", alloc::format!("0x{:04x}\n", v.device)),
        ("subsystem_vendor", alloc::format!("0x{:04x}\n", v.sub_vendor)),
        ("subsystem_device", alloc::format!("0x{:04x}\n", v.sub_device)),
        ("revision", alloc::format!("0x{:02x}\n", v.revision)),
        ("class", String::from("0x030000\n")),
        ("boot_vga", String::from("1\n")),
        ("enable", String::from("1\n")),
    ] {
        t.file(s, &alloc::format!("{}/{}", pci, name), &value)?;
    }
    t.link(s, &alloc::format!("{}/subsystem", pci), "../../../bus/pci")?;
    t.link(s, &alloc::format!("{}/driver", pci), "../../../bus/pci/drivers/hydradrm")?;
    t.dir(s, "/sys/bus/pci/drivers/hydradrm")?;
    t.link(s, &alloc::format!("/sys/bus/pci/devices/{}", v.slot), &alloc::format!("../../../devices/pci0000:00/{}", v.slot))?;

    let card = alloc::format!("{}/drm/card0", pci);
    t.file(s, &alloc::format!("{}/uevent", card), "MAJOR=226\nMINOR=0\nDEVNAME=dri/card0\nDEVTYPE=drm_minor\n")?;
    t.file(s, &alloc::format!("{}/dev", card), "226:0\n")?;
    t.link(s, &alloc::format!("{}/subsystem", card), "../../../../../class/drm")?;
    t.link(s, &alloc::format!("{}/device", card), &alloc::format!("../../../{}", v.slot))?;
    t.file(s, "/sys/class/drm/version", "drm 1.1.0 20060810\n")?;
    // The cgroup v2 mount point (its cgroup.procs files are the kernel's; wave13 GSA: the
    // one tree whose directories are groups, by its object number)
    let cg = t.dir(s, super::fs::CGROUP_ROOT)?;
    #[cfg(target_os = "uefi")]
    super::cgroup::set_root_ino(cg);
    // wave18 G18-A: the group directories an earlier boot left go (once per tree and boot:
    // the kernel's table of groups starts empty, and a directory it does not know is no group)
    #[cfg(target_os = "uefi")]
    if super::cgroup::sweep_begin(cg) {
        // (review 1: marked swept only once done; a sweep that could not list a directory is
        // tried again at the next population)
        let mut complete = true;
        let swept = sweep_stale_groups(t, s, cg, "", 0, &super::cgroup::known, &mut complete);
        super::cgroup::sweep_end(cg, complete);
        if swept > 0 {
            crate::kprintln!("[cgroup] {} group directories of an earlier boot removed", swept);
        }
    }
    #[cfg(not(target_os = "uefi"))]
    sweep_stale_groups(t, s, cg, "", 0, &|_| false, &mut true);
    t.link(s, "/sys/class/drm/card0", &alloc::format!("../../devices/pci0000:00/{}/drm/card0", v.slot))?;
    t.link(s, "/sys/dev/char/226:0", &alloc::format!("../../devices/pci0000:00/{}/drm/card0", v.slot))?;
    t.node(s, "/dev/dri/card0", super::chardev::makedev(226, 0), video)?;
    // FUSE: anyone may open it (fusermount3 mounts for users); fusermount3 reads the
    // mount table as /etc/mtab
    t.node_mode(s, "/dev/fuse", super::fuse::RDEV, 0, 0o666)?;
    // wave10 GV2 begin: the devices the kernel served by name are nodes like the others
    // (vfs-server walks /dev in the pool and opens a device by its number; Linux's modes and
    // owners); /dev/pts is the terminal service's (redirected at lookup), its directory is
    // here for listings
    let tty = group_id(s, t.root, "tty", 5);
    for (name, major, minor, gid, perm) in [
        ("null", 1, 3, 0, 0o666),
        ("zero", 1, 5, 0, 0o666),
        ("full", 1, 7, 0, 0o666),
        ("random", 1, 8, 0, 0o666),
        ("urandom", 1, 9, 0, 0o666),
        ("tty", 5, 0, tty, 0o666),
        ("console", 5, 1, 0, 0o600),
        ("ptmx", 5, 2, tty, 0o666),
    ] {
        t.node_mode(s, &alloc::format!("/dev/{}", name), super::chardev::makedev(major, minor), gid, perm)?;
    }
    for n in 0..64u64 {
        t.node_mode(s, &alloc::format!("/dev/tty{}", n), super::chardev::makedev(4, n), tty, 0o620)?;
    }
    t.dir(s, "/dev/pts")?;
    // (review 3: the cpu ranges as files too, so a walk relative to the cpu directory finds
    // them; an absolute path is still linux-server's, which shows the same text)
    let n = crate::arch::smp::online();
    let range = if n > 1 { alloc::format!("0-{}\n", n - 1) } else { String::from("0\n") };
    for f in ["online", "possible", "present"] {
        t.file(s, &alloc::format!("/sys/devices/system/cpu/{}", f), &range)?;
    }
    // wave10 GV2 end
    t.link(s, "/etc/mtab", "../proc/self/mounts")?;
    let path_tag: String = v.slot.chars().map(|c| if c == ':' || c == '.' { '_' } else { c }).collect();
    t.link(s, &alloc::format!("/dev/dri/by-path/pci-{}-card", v.slot), "../card0")?;
    // wave14 GV begin: the render node of a virtio-gpu that renders 3D (virgl; served by
    // display-server, which tells Mesa it is "virtio_gpu")
    if crate::arch::virtio_gpu::has_virgl() || crate::arch::igfx::render_offered() { // wave14 GR: or the Intel render engine (i915)
        let rn = alloc::format!("{}/drm/renderD128", pci);
        t.file(s, &alloc::format!("{}/uevent", rn), "MAJOR=226
MINOR=128
DEVNAME=dri/renderD128
DEVTYPE=drm_minor
")?;
        t.file(s, &alloc::format!("{}/dev", rn), "226:128
")?;
        t.link(s, &alloc::format!("{}/subsystem", rn), "../../../../../class/drm")?;
        t.link(s, &alloc::format!("{}/device", rn), &alloc::format!("../../../{}", v.slot))?;
        t.link(s, "/sys/class/drm/renderD128", &alloc::format!("../../devices/pci0000:00/{}/drm/renderD128", v.slot))?;
        t.link(s, "/sys/dev/char/226:128", &alloc::format!("../../devices/pci0000:00/{}/drm/renderD128", v.slot))?;
        t.node_mode(s, "/dev/dri/renderD128", super::chardev::makedev(226, 128), video, 0o666)?;
        t.link(s, &alloc::format!("/dev/dri/by-path/pci-{}-render", v.slot), "../renderD128")?;
        t.file(s, "/run/udev/data/c226:128", &alloc::format!("I:{}
E:ID_PATH=pci-{}
E:ID_PATH_TAG=pci-{}
G:uaccess
Q:uaccess
V:1
", usec, v.slot, path_tag))?;
    }
    // wave14 GV end
    t.file(
        s,
        "/run/udev/data/c226:0",
        &alloc::format!(
            "I:{}\nE:ID_PATH=pci-{}\nE:ID_PATH_TAG=pci-{}\nE:ID_FOR_SEAT=drm-pci-{}\nG:seat\nG:master-of-seat\nG:uaccess\nQ:seat\nQ:master-of-seat\nQ:uaccess\nV:1\n",
            usec, v.slot, path_tag, path_tag
        ),
    )?;

    // ---- Input: the i8042 keyboard (event0) and mouse (event1), and under QEMU the
    // absolute pointer behind the mouse (event2, on the mouse's port as on Linux) ----
    t.file(s, "/sys/devices/platform/uevent", "")?;
    t.file(s, "/sys/devices/platform/i8042/uevent", "DRIVER=i8042\nMODALIAS=platform:i8042\n")?;
    t.link(s, "/sys/devices/platform/i8042/subsystem", "../../../bus/platform")?;
    for dev in 0..super::evdev::device_count() {
        let (name, phys, id) = super::evdev::device_info(dev);
        let port = dev.min(1);
        let serio = alloc::format!("/sys/devices/platform/i8042/serio{}", port);
        let input_dir = alloc::format!("{}/input/input{}", serio, dev);
        let event_dir = alloc::format!("{}/event{}", input_dir, dev);
        let minor = 64 + dev as u64;
        t.file(
            s,
            &alloc::format!("{}/uevent", serio),
            &alloc::format!("DRIVER={}\nSERIO_TYPE=06\nSERIO_PROTO=00\nSERIO_ID=00\nSERIO_EXTRA=00\nMODALIAS=serio:ty06pr00id00ex00\n", if dev == 0 { "atkbd" } else { "psmouse" }),
        )?;
        t.link(s, &alloc::format!("{}/subsystem", serio), "../../../../bus/serio")?;

        let caps: Vec<(u16, &str)> = alloc::vec![(0, "ev"), (1, "key"), (2, "rel"), (3, "abs"), (4, "msc"), (5, "sw"), (0x11, "led"), (0x12, "snd"), (0x15, "ff")];
        let mut uevent = alloc::format!(
            "PRODUCT={:x}/{:x}/{:x}/{:x}\nNAME=\"{}\"\nPHYS=\"{}\"\nPROP=0\n",
            id[0], id[1], id[2], id[3], name, phys
        );
        let mut modalias = alloc::format!("input:b{:04X}v{:04X}p{:04X}e{:04X}-", id[0], id[1], id[2], id[3]);
        for (ty, letter) in [(0u16, 'e'), (1, 'k'), (2, 'r'), (3, 'a'), (4, 'm'), (0x11, 'l'), (0x12, 's'), (0x15, 'f'), (5, 'w')] {
            modalias.push(letter);
            modalias.push_str(&bit_list(&super::evdev::capabilities(dev, ty)).to_uppercase());
        }
        for (ty, file) in caps {
            let bytes = super::evdev::capabilities(dev, ty);
            let words = bitmap_words(&bytes);
            t.file(s, &alloc::format!("{}/capabilities/{}", input_dir, file), &alloc::format!("{}\n", words))?;
            if words != "0" {
                uevent.push_str(&alloc::format!("{}={}\n", file.to_uppercase(), words));
            }
        }
        uevent.push_str(&alloc::format!("MODALIAS={}\n", modalias));
        t.file(s, &alloc::format!("{}/uevent", input_dir), &uevent)?;
        t.file(s, &alloc::format!("{}/name", input_dir), &alloc::format!("{}\n", name))?;
        t.file(s, &alloc::format!("{}/phys", input_dir), &alloc::format!("{}\n", phys))?;
        t.file(s, &alloc::format!("{}/uniq", input_dir), "\n")?;
        t.file(s, &alloc::format!("{}/properties", input_dir), "0\n")?;
        t.file(s, &alloc::format!("{}/modalias", input_dir), &alloc::format!("{}\n", modalias))?;
        for (file, value) in [("bustype", id[0]), ("vendor", id[1]), ("product", id[2]), ("version", id[3])] {
            t.file(s, &alloc::format!("{}/id/{}", input_dir, file), &alloc::format!("{:04x}\n", value))?;
        }
        t.link(s, &alloc::format!("{}/subsystem", input_dir), "../../../../../../class/input")?;
        t.link(s, &alloc::format!("{}/device", input_dir), "../../../serio")?;

        t.file(s, &alloc::format!("{}/uevent", event_dir), &alloc::format!("MAJOR=13\nMINOR={}\nDEVNAME=input/event{}\n", minor, dev))?;
        t.file(s, &alloc::format!("{}/dev", event_dir), &alloc::format!("13:{}\n", minor))?;
        t.link(s, &alloc::format!("{}/subsystem", event_dir), "../../../../../../../class/input")?;
        t.link(s, &alloc::format!("{}/device", event_dir), &alloc::format!("../../input{}", dev))?;
        let rel = alloc::format!("../../devices/platform/i8042/serio{}/input/input{}", port, dev);
        t.link(s, &alloc::format!("/sys/class/input/input{}", dev), &rel)?;
        t.link(s, &alloc::format!("/sys/class/input/event{}", dev), &alloc::format!("{}/event{}", rel, dev))?;
        t.link(s, &alloc::format!("/sys/dev/char/13:{}", minor), &alloc::format!("{}/event{}", rel, dev))?;
        t.node(s, &alloc::format!("/dev/input/event{}", dev), super::chardev::makedev(13, minor), input)?;
        // wave8 GH: the same record announces the device again after an input service crash
        let rec = input_record(dev, usec);
        t.file(s, &alloc::format!("/run/udev/data/{}", rec.db_name()), &rec.db_text())?;
        if dev < 2 {
            t.link(s, &alloc::format!("/dev/input/by-path/platform-i8042-serio-{}-event-{}", dev, if dev == 0 { "kbd" } else { "mouse" }), &alloc::format!("../event{}", dev))?;
        }
    }
    t.dir(s, "/sys/bus/serio/devices")?;
    t.dir(s, "/sys/bus/platform/devices")?;
    // ---- Sound: the ALSA card (see sound_tree) ----
    sound_tree(t, s, usec)?;

    // udev is "running": libudev's monitor stays enabled when this exists
    // w19-b begin: hydra-udev-control's socket once it runs (started by `populate` whenever
    // it is not running: `udevadm control --reload` and `--ping` are answered; udisks2-inhibit, which
    // GParted runs, stopped at its "Connection refused"); before, an empty file. What is
    // there (the socket, or an earlier boot's) stays: it is renamed over atomically.
    let udev_dir = t.dir(s, "/run/udev")?;
    match s.lookup(udev_dir, b"control") {
        Ok(_) => {}
        Err(ENOENT) => t.file(s, "/run/udev/control", "")?,
        Err(e) => return Err(e),
    }
    if let Some(b) = boot_binary(s, "/bin/hydra-udev-control.elf") {
        t.file_bytes(s, "/usr/libexec/hydra-udev-control", &b, 0o755)?;
    }
    // /run is a tmpfs on Linux: udisks2-inhibit's rule of a GParted that did not end (a crash,
    // a power cut) would otherwise hide the disks from udisks for good
    // (once per root and boot: later preparations keep a GParted's that runs)
    if !RULES_CLEANED.lock().contains(&t.root) {
        remove_stale(t, s, "/run/udev/rules.d", &|n| n == INHIBIT_RULES)?;
        RULES_CLEANED.lock().push(t.root);
    }
    // w19-b end

    // ---- What systemd-tmpfiles creates at boot: sockets of X11 (Xwayland) and ICE ----
    let tmp_ino = t.dir(s, "/tmp")?;
    if s.getattr(tmp_ino)?.mode & 0o7777 != 0o1777 {
        s.setattr(tmp_ino, crate::fs::zfs::zpl::SetAttr { mode: Some(0o1777), ..Default::default() })?;
        t.changed = true;
    }
    // Clean up stale SDDM auth sockets and runtime files from previous unclean boots
    if let Ok(entries) = s.readdir(tmp_ino, 0, 128) {
        for entry in entries {
            if entry.name.starts_with(b"sddm-") || entry.name.starts_with(b".sddm-") {
                let _ = s.unlink(tmp_ino, &entry.name);
                t.changed = true;
            }
        }
    }

    // Clean up /run/sddm and ensure permissions
    let _ = t.dir(s, "/run/sddm");
    if let Some(run_sddm) = lookup_path(s, t.root, "/run/sddm") {
        let _ = s.setattr(run_sddm, crate::fs::zfs::zpl::SetAttr { mode: Some(0o755), uid: Some(101), gid: Some(101), ..Default::default() });
        if let Ok(entries) = s.readdir(run_sddm, 0, 128) {
            for entry in entries {
                let _ = s.unlink(run_sddm, &entry.name);
                t.changed = true;
            }
        }
    }

    // Ensure /var/lib/sddm has correct ownership (sddm:sddm, 101:101)
    let _ = t.dir(s, "/var/lib");
    let sddm_home = t.dir(s, "/var/lib/sddm")?;
    if s.getattr(sddm_home)?.uid != 101 {
        let _ = s.setattr(sddm_home, crate::fs::zfs::zpl::SetAttr { mode: Some(0o750), uid: Some(101), gid: Some(101), ..Default::default() });
        t.changed = true;
    }

    // Ensure /run/user/101 exists with correct mode and ownership
    let _ = t.dir(s, "/run/user");
    let u101 = t.dir(s, "/run/user/101")?;
    if s.getattr(u101)?.uid != 101 || s.getattr(u101)?.mode & 0o7777 != 0o700 {
        let _ = s.setattr(u101, crate::fs::zfs::zpl::SetAttr { mode: Some(0o700), uid: Some(101), gid: Some(101), ..Default::default() });
        t.changed = true;
    }

    for d in ["/tmp/.X11-unix", "/tmp/.ICE-unix"] {
        let ino = t.dir(s, d)?;
        if s.getattr(ino)?.mode & 0o7777 != 0o1777 {
            s.setattr(ino, crate::fs::zfs::zpl::SetAttr { mode: Some(0o1777), ..Default::default() })?;
            t.changed = true;
        }
    }
    // The audio/video server, started by systemd user units on a real system: autostart
    // entries start it with the session (TryExec skips them when PipeWire is missing)
    // wave16 GV begin: PipeWire itself through hydra-pipewire-start (which does nothing when
    // it runs already: a Plasma session starts it before KWin, below)
    for (name, exec, phase) in [("pipewire", "/usr/libexec/hydra-pipewire-start", 0), ("wireplumber", "wireplumber", 1), ("pipewire-pulse", "pipewire-pulse", 1)] {
        t.file(
            s,
            &alloc::format!("/etc/xdg/autostart/hydra-{}.desktop", name),
            &alloc::format!(
                "[Desktop Entry]
# Written by Hydra: no systemd user manager starts this
Type=Application
Name={}
Exec={}
TryExec={}
NoDisplay=true
X-KDE-autostart-phase={}
",
                name, exec, name, phase
            ),
        )?;
    }
    // KWin connects to PipeWire once, when it starts, for screen sharing (screen casts, remote
    // desktop): startplasma's environment scripts start PipeWire before KWin, and the session's
    // end stops it again (docs/remote-desktop.md)
    t.file_bytes(s, "/usr/libexec/hydra-pipewire-start", include_bytes!("../../../userland/hydra-desktop/env/hydra-pipewire-start"), 0o755)?;
    t.file(s, "/etc/xdg/plasma-workspace/env/hydra-pipewire.sh", include_str!("../../../userland/hydra-desktop/env/hydra-pipewire.sh"))?;
    // wave17 GB (review 1): no session-wide KDIRWATCH_NFSMETHOD any more (a stick's FUSE
    // mount shows its block device, so KDE watches it with inotify as a local disk): the
    // file earlier systems got goes
    remove_stale(t, s, "/etc/xdg/plasma-workspace/env", &|n| n == "hydra-dirwatch.sh")?;
    t.file_bytes(s, "/etc/xdg/plasma-workspace/shutdown/hydra-pipewire-stop.sh", include_bytes!("../../../userland/hydra-desktop/env/hydra-pipewire-stop.sh"), 0o755)?;
    // wave16 GV end
    // wave13 G13C: System Monitor's statistics daemon from the start of the session, kept
    // running. Started on demand (D-Bus activation), its network plugin has no interfaces
    // for the first half second: its netlink backend (Hydra has no NetworkManager) skips
    // its first update, and System Monitor's Overview, which asks at once, then says "This
    // page is missing some sensors" and leaves its Networks box empty. Started at login it
    // has them long before; --remain keeps it when the last client goes (it would quit and
    // start cold again with the next System Monitor).
    t.file(
        s,
        "/etc/xdg/autostart/hydra-ksystemstats.desktop",
        "[Desktop Entry]
# Written by Hydra: System Monitor's statistics daemon, running before System Monitor asks
Type=Application
Name=ksystemstats
Exec=ksystemstats --remain
TryExec=ksystemstats
NoDisplay=true
OnlyShowIn=KDE;
X-KDE-autostart-phase=2
",
    )?;
    // Sessions start at the login screen, with a password: the screen locks on idle as on
    // Ubuntu. Remove the override older Hydra versions wrote (sessions had no password)
    if let (Some(dir), Some(ino)) = (lookup_path(s, t.root, "/etc/xdg"), lookup_path(s, t.root, "/etc/xdg/kscreenlockerrc")) {
        let mut head = [0u8; 18];
        let n = s.read(ino, 0, &mut head)?;
        if &head[..n] == b"# Written by Hydra" {
            s.unlink(dir, b"kscreenlockerrc")?;
            t.changed = true;
        }
    }
    // Plasma starts through systemd user units by default; there is no systemd here
    if lookup_path(s, t.root, "/etc/xdg/startkderc").is_none() {
        t.file(s, "/etc/xdg/startkderc", "# Written by Hydra: no systemd user manager, start Plasma directly
[General]
systemdBoot=false
")?;
    }

    // The display manager: a Wayland greeter on KWin (software rendering, as the sessions)
    if lookup_path(s, t.root, "/usr/bin/sddm").is_some() && lookup_path(s, t.root, "/etc/sddm.conf.d/hydra.conf").is_none() {
        t.dir(s, "/etc/sddm.conf.d")?;
        t.file(s, "/etc/sddm.conf.d/hydra.conf", "# Written by Hydra: the greeter runs on KWin under Wayland
[General]
DisplayServer=wayland

[Wayland]
CompositorCommand=kwin_wayland --drm --no-lockscreen --no-global-shortcuts --locale1

[Theme]
Current=breeze
CursorTheme=breeze_cursors

[Users]
MinimumUid=1000
MaximumUid=60000
")?;
    }
    // Every session (and the greeter) composites in software and uses the Breeze cursor
    if let Some(ino) = lookup_path(s, t.root, "/etc/environment") {
        let size = s.getattr(ino)?.size as usize;
        let mut env = alloc::vec![0u8; size];
        let n = s.read(ino, 0, &mut env)?;
        env.truncate(n);
        if !env.windows(12).any(|w| w == b"KWIN_COMPOSE") {
            if !env.is_empty() && !env.ends_with(b"\n") {
                env.push(b'\n');
            }
            env.extend_from_slice(b"# Added by Hydra: no GPU acceleration\nKWIN_COMPOSE=Q\nXCURSOR_THEME=breeze_cursors\n");
            t.file_bytes(s, "/etc/environment", &env, 0o644)?;
        }
    }

    // wave14 GR begin: KWin on the GPU (OpenGL through crocus) only in a boot whose GL test
    // passed and that asked for it (src/admin/gltest.rs writes this boot's ID to the marker;
    // w31-g: also its default gate, after the driver's start check);
    // Plasma's startplasma sources this before it starts KWin. Without KWIN_COMPOSE KWin
    // tries OpenGL first and falls back to software on its own.
    t.file(
        s,
        "/etc/xdg/plasma-workspace/env/hydra-kwin-gl.sh",
        "# Written by Hydra: GPU compositing only when this boot's GL test passed (boot words gltest kwingl), or the render engine's start check (intelrender=on or the default)
if [ -r /run/hydra-kwin-gl ] && [ \"$(cat /run/hydra-kwin-gl)\" = \"$(cat /proc/sys/kernel/random/boot_id)\" ]; then
    # empty: KWin tries OpenGL first and falls back to software by itself (startplasma passes
    # changed variables on, not removed ones)
    export KWIN_COMPOSE=
    echo \"hydra: KWin may composite with OpenGL in this boot\" >&2
fi
",
    )?;
    // wave14 GR end

    // ---- The login manager and the script that starts a graphical session ----
    t.file(s, "/usr/share/dbus-1/system.d/org.freedesktop.login1.conf", include_str!("../../../userland/hydra-logind/org.freedesktop.login1.conf"))?;
    t.file_bytes(s, "/usr/libexec/hydra-session", include_bytes!("../../../userland/hydra-logind/hydra-session"), 0o755)?;
    // wave16 GP begin: reboot/poweroff/halt/shutdown/systemctl's power verbs through
    // hydra-logind (hydra-session points the commands here); the administrator at the
    // computer may restart with other users logged in (KDE asks only after its desktop has
    // ended); KDE's portal backend is not restarted after the compositor has ended
    t.file_bytes(s, "/usr/libexec/hydra-power", include_bytes!("../../../userland/hydra-logind/hydra-power"), 0o755)?;
    match HYDRA_POWER_RULE {
        Some(rule) => t.file(s, "/etc/polkit-1/rules.d/70-hydra-power.rules", rule)?,
        // (dropped: the copy an earlier boot wrote goes too)
        None => remove_stale(t, s, "/etc/polkit-1/rules.d", &|n| n == "70-hydra-power.rules")?,
    }
    t.file_bytes(s, "/usr/libexec/hydra-portal-kde", include_bytes!("../../../userland/hydra-logind/hydra-portal-kde"), 0o755)?;
    t.file(
        s,
        "/usr/local/share/dbus-1/services/org.freedesktop.impl.portal.desktop.kde.service",
        include_str!("../../../userland/hydra-logind/org.freedesktop.impl.portal.desktop.kde.service"),
    )?;
    // wave16 GP end
    if let Some(logind) = boot_binary(s, "/bin/hydra-logind.elf") {
        t.file_bytes(s, "/usr/libexec/hydra-logind", &logind, 0o755)?;
    }
    if let Some(sockact) = boot_binary(s, "/bin/hydra-socket-activate.elf") {
        t.file_bytes(s, "/usr/libexec/hydra-socket-activate", &sockact, 0o755)?;
    }
    // wave13 GSA: the user's manager on the session bus (KDE's application scopes;
    // hydra-session writes its D-Bus activation file)
    if let Some(sysuser) = boot_binary(s, "/bin/hydra-systemd-user.elf") {
        t.file_bytes(s, "/usr/libexec/hydra-systemd-user", &sysuser, 0o755)?;
    }
    // w23-n begin: hydra-nm, NetworkManager's D-Bus API for plasma-nm and nmcli over
    // /dev/hydra-wifi and rtnetlink (docs/wifi-plan.md 13); hydra-session starts it once an
    // NM client (libnm) is installed (tools/network-applet/install-plasma-nm.sh)
    if let Some(nm) = boot_binary(s, "/bin/hydra-nm.elf") {
        t.file_bytes(s, "/usr/libexec/hydra-nm", &nm, 0o755)?;
    }
    t.file(s, "/usr/share/dbus-1/system.d/hydra-nm.conf", include_str!("../../../userland/hydra-nm/hydra-nm.conf"))?;
    // (NetworkManager's package brings its own actions file)
    if lookup_path(s, t.root, "/usr/sbin/NetworkManager").is_none() {
        t.file(
            s,
            "/usr/share/polkit-1/actions/org.freedesktop.NetworkManager.policy",
            include_str!("../../../userland/hydra-nm/org.freedesktop.NetworkManager.policy"),
        )?;
    }
    t.file(s, "/etc/polkit-1/rules.d/60-hydra-nm.rules", include_str!("../../../userland/hydra-nm/60-hydra-nm.rules"))?;
    // w23-n end
    // w22-s: the same manager starts the user's own systemd units (`systemctl --user enable`,
    // e.g. OneDrive's) at login and stops them when the last session ends; the desktop's start
    // and end start and stop graphical-session.target's; `journalctl --user -u UNIT` shows a
    // unit's recent output (its log in $XDG_RUNTIME_DIR/hydra-systemd/log; everything else
    // goes to the real journalctl). docs/systemd-user-units.md
    t.file(
        s,
        "/etc/xdg/autostart/hydra-graphical-session.desktop",
        "[Desktop Entry]
# Written by Hydra: graphical-session.target's user units (no systemd starts them)
Type=Application
Name=graphical-session.target
Exec=/usr/libexec/hydra-systemd-user --graphical
TryExec=/usr/libexec/hydra-systemd-user
NoDisplay=true
X-KDE-autostart-phase=2
",
    )?;
    t.file_bytes(
        s,
        "/etc/xdg/plasma-workspace/shutdown/hydra-graphical-session-end.sh",
        b"#!/bin/sh
# Written by Hydra (w22-s): the units of graphical-session.target stop with the desktop
/usr/libexec/hydra-systemd-user --graphical-end 2>/dev/null
:
",
        0o755,
    )?;
    t.file_bytes(s, "/usr/local/bin/journalctl", include_bytes!("../../../userland/hydra-logind/hydra-journalctl"), 0o755)?;

    t.file_bytes(
        s,
        "/usr/bin/hydra-power-check",
        b"#!/bin/sh\necho '=== SESSIONS ==='\ndbus-send --system --print-reply --dest=org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager.ListSessions\necho '=== CAN POWER OFF ==='\ndbus-send --system --print-reply --dest=org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager.CanPowerOff\necho '=== CAN REBOOT ==='\ndbus-send --system --print-reply --dest=org.freedesktop.login1 /org/freedesktop/login1 org.freedesktop.login1.Manager.CanReboot\n",
        0o755,
    )?;

    // Network configuration & test script
    let dns = crate::net::iface().dns;
    let dns_ip = if dns != [0, 0, 0, 0] {
        alloc::format!("{}.{}.{}.{}", dns[0], dns[1], dns[2], dns[3])
    } else {
        alloc::string::String::from("10.0.2.3")
    };
    let resolv_content = alloc::format!(
        "# Configured by Hydra\nnameserver {}\nnameserver 1.1.1.1\nnameserver 8.8.8.8\noptions timeout:2 attempts:2\n",
        dns_ip
    );
    t.file_bytes(s, "/etc/resolv.conf", resolv_content.as_bytes(), 0o644)?;
    // ---- Group G: the computer name chosen in the installer (/etc/hostname, written by
    // hydra-firstboot) names 127.0.1.1; "hydra" when there is none ----
    let mut host = String::from("hydra");
    if let Some(ino) = lookup_path(s, t.root, "/etc/hostname") {
        let mut buf = [0u8; 64];
        let n = s.read(ino, 0, &mut buf).unwrap_or(0);
        let name = core::str::from_utf8(&buf[..n]).unwrap_or("").trim();
        if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') {
            host = String::from(name);
        }
    }
    let hosts = alloc::format!("127.0.0.1\tlocalhost\n127.0.1.1\t{}\n::1\tlocalhost ip6-localhost ip6-loopback\n", host);
    t.file_bytes(s, "/etc/hosts", hosts.as_bytes(), 0o644)?;
    // w19-b: and the system's host name (uname's nodename) is that name from the first
    // preparation of the boot on, as systemd sets it from /etc/hostname: hydra-session's
    // `hostname -F` ran only on desktop starts, so a start without a screen (or a console
    // boot) stayed "hydra" while /etc/hosts named the installer's name, and sudo said "unable
    // to resolve host hydra". Later preparations keep what `hostname` set meanwhile.
    boot_hostname(&host);
    // ---- end Group G ----
    t.file_bytes(
        s,
        "/usr/bin/hydra-net-check",
        b"#!/bin/sh\necho '=== RESOLV.CONF ==='\ncat /etc/resolv.conf\necho '=== PYTHON NETWORK TEST ==='\npython3 -c \"\nimport socket, urllib.request\nprint('1. Creating AF_INET socket...')\ns = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\nprint('   Socket OK:', s)\ns.close()\nprint('2. Resolving google.com...')\ntry:\n    ip = socket.gethostbyname('google.com')\n    print('   Resolved google.com ->', ip)\nexcept Exception as e:\n    print('   DNS error:', e)\nprint('3. HTTP GET to google.com...')\ntry:\n    resp = urllib.request.urlopen('http://google.com', timeout=10)\n    print('   HTTP status:', resp.getcode())\n    head = resp.read(64)\n    print('   HTTP response snippet:', repr(head[:40]))\nexcept Exception as e:\n    print('   HTTP error:', e)\n\"\n",
        0o755,
    )?;

    // Reboot / poweroff helpers for environments without systemd
    // wave16 GP: a clean restart or power-off through hydra-logind (hydra-power), no longer
    // the reboot system call at once (-f); `restart` is `reboot`. systemctl's power verbs go
    // there too (this directory comes before /usr/bin in PATH, also in sudo's)
    for (name, as_name) in [("reboot", "reboot"), ("poweroff", "poweroff"), ("shutdown", "shutdown"), ("restart", "reboot"), ("systemctl", "systemctl")] {
        let script = alloc::format!("#!/bin/sh\nHYDRA_POWER_AS={} exec /usr/libexec/hydra-power \"$@\"\n", as_name);
        t.file_bytes(s, &alloc::format!("/usr/local/bin/{}", name), script.as_bytes(), 0o755)?;
    }

    // Firefox (Mozilla's APT repo, /usr/lib/firefox): native Wayland and its own sandbox need
    // no wrapper. Policies turn off what a fresh profile shows first (an onboarding dialog
    // over a gray backdrop on the whole window, the default-browser question), the built-in
    // updater (apt updates it), sponsored shortcuts and stories on the new tab page, and the
    // "Open previous tabs?" bar of the second start (a message shown when this counter is 1:
    // locked at 2). Written when missing or still an earlier version of Hydra's: an
    // administrator's own edits stay
    if lookup_path(s, t.root, "/usr/lib/firefox/firefox").is_some() {
        const POLICIES: &str = r#"{
  "policies": {
    "DisableAppUpdate": true,
    "DisableTelemetry": true,
    "DontCheckDefaultBrowser": true,
    "OverrideFirstRunPage": "",
    "OverridePostUpdatePage": "",
    "FirefoxHome": {
      "SponsoredTopSites": false,
      "SponsoredPocket": false,
      "SponsoredStories": false,
      "Pocket": false,
      "Stories": false
    },
    "Preferences": {
      "browser.startup.couldRestoreSession.count": { "Value": 2, "Status": "locked" }
    },
    "UserMessaging": {
      "SkipOnboarding": true,
      "ExtensionRecommendations": false,
      "FeatureRecommendations": false,
      "UrlbarInterventions": false,
      "MoreFromMozilla": false,
      "FirefoxLabs": false
    }
  }
}
"#;
        // Hydra's earlier versions of the file
        const EARLIER: [&str; 1] = [r#"{
  "policies": {
    "DisableAppUpdate": true,
    "DisableTelemetry": true,
    "DontCheckDefaultBrowser": true,
    "OverrideFirstRunPage": "",
    "OverridePostUpdatePage": "",
    "UserMessaging": {
      "SkipOnboarding": true,
      "ExtensionRecommendations": false,
      "FeatureRecommendations": false,
      "UrlbarInterventions": false,
      "MoreFromMozilla": false,
      "FirefoxLabs": false
    }
  }
}
"#];
        let path = "/etc/firefox/policies/policies.json";
        let replace = match lookup_path(s, t.root, path) {
            None => true,
            Some(ino) => {
                let size = s.getattr(ino).map(|a| a.size).unwrap_or(0) as usize;
                let mut cur = alloc::vec![0u8; size.min(16384)];
                let n = s.read(ino, 0, &mut cur).unwrap_or(0);
                EARLIER.iter().any(|e| e.as_bytes() == &cur[..n])
            }
        };
        if replace {
            t.file(s, path, POLICIES)?;
        }
    }

    // Windows programs (Wine in /opt/wine, tools/build-wine.sh), with helpers that keep a
    // terminal out of it (userland/hydra-wine; each says what it does at its top):
    // - hydra-wine-setup prepares each user's Windows environment (the Wine prefix, ~4 minutes
    //   to create) in the background at their first login, with a notification when it starts
    //   and when it is ready, so the first double-clicked program does not wait for it. It
    //   runs without a display (an unset WAYLAND_DISPLAY means wayland-0, the desktop: a name
    //   that does not exist): Wine's own "configuration is being updated" window would sit on
    //   the desktop for minutes. Wine Mono (the .NET Framework, part of Hydra's Wine package in
    //   share/wine/mono) is added after the prefix is announced ready (~1 minute more), and to
    //   prefixes made before the package had it: without it a .NET program exits with no
    //   message at all. Gecko (Internet Explorer's engine) is not offered: a download dialog at
    //   a first login. It also turns off Wine's WM_TAKE_FOCUS focus model in each prefix (a
    //   program still starting lost what was typed into its window, see the script)
    // - hydra-wine-run opens a double-clicked .exe/.msi/.lnk and turns Wine's terminal
    //   messages about a failed start into notifications (a missing Visual C++ runtime comes
    //   with an Install button: hydra-wine-runtime)
    // - hydra-wine-uninstall is the "Uninstall" of a Windows program's right-click menu in
    //   the start menu (the run and setup helpers add it to the entries Wine writes)
    if lookup_path(s, t.root, "/opt/wine/bin/wine").is_some() {
        t.dir(s, "/usr/local/libexec")?;
        t.file(s, "/usr/local/libexec/hydra-wine-common", include_str!("../../../userland/hydra-wine/hydra-wine-common"))?;
        for (name, script) in [
            ("hydra-wine-setup", include_bytes!("../../../userland/hydra-wine/hydra-wine-setup").as_slice()),
            ("hydra-wine-run", include_bytes!("../../../userland/hydra-wine/hydra-wine-run").as_slice()),
            ("hydra-wine-uninstall", include_bytes!("../../../userland/hydra-wine/hydra-wine-uninstall").as_slice()),
            ("hydra-wine-runtime", include_bytes!("../../../userland/hydra-wine/hydra-wine-runtime").as_slice()),
        ] {
            t.file_bytes(s, &alloc::format!("/usr/local/libexec/{}", name), script, 0o755)?;
        }
        // Windows programs open with Wine from the file manager and the browser (Icon: KDE's
        // own, Wine's icon is not installed)
        t.file(
            s,
            "/usr/share/applications/wine.desktop",
            "[Desktop Entry]
# Written by Hydra: Windows programs open with Wine
Type=Application
Name=Windows Program Loader
Comment=Runs Windows programs
Exec=/usr/local/libexec/hydra-wine-run %f
MimeType=application/vnd.microsoft.portable-executable;application/x-ms-dos-executable;application/x-msdownload;application/x-msi;application/x-ms-shortcut;
Icon=application-x-ms-dos-executable
NoDisplay=true
Terminal=false
Categories=System;Emulator;
",
        )?;
        // Windows' "Add or remove programs" (Wine's list of installed Windows programs, each
        // removed with its own uninstaller), found in the start menu under the name Windows
        // users search for
        t.file(
            s,
            "/usr/share/applications/hydra-windows-programs.desktop",
            "[Desktop Entry]
# Written by Hydra: the list of installed Windows programs, to uninstall or change them
Type=Application
Name=Add or Remove Windows Programs
GenericName=Installed Windows programs
Comment=Uninstall or change programs installed for Windows
Keywords=uninstall;remove;programs;apps;features;windows;wine;
Exec=/opt/wine/bin/wine uninstaller
Icon=preferences-system
Terminal=false
Categories=Settings;System;
",
        )?;
        // Optional parts of Windows, one click each (downloaded from Microsoft on demand)
        t.file(
            s,
            "/usr/share/applications/hydra-wine-vcrun.desktop",
            "[Desktop Entry]
# Written by Hydra: installs Microsoft's Visual C++ runtime for Windows programs
Type=Application
Name=Install Visual C++ Runtime
GenericName=Windows component
Comment=Microsoft Visual C++ 2015-2022, needed by many Windows programs
Keywords=vcredist;vc_redist;msvcp140;vcruntime140;visual c++;runtime;windows;wine;
Exec=/usr/local/libexec/hydra-wine-runtime vcrun
Icon=application-x-ms-dos-executable
Terminal=false
Categories=Settings;System;
",
        )?;
        t.file(
            s,
            "/etc/xdg/autostart/hydra-wine-setup.desktop",
            "[Desktop Entry]
# Written by Hydra: prepares Windows support at a user's first login
Type=Application
Name=Windows support setup
Exec=/usr/local/libexec/hydra-wine-setup
TryExec=/opt/wine/bin/wine
NoDisplay=true
X-KDE-autostart-phase=2
",
        )?;
    }

    // The desktop as Windows users know it (userland/hydra-desktop): a global theme whose
    // layout puts the taskbar's start button and programs in the middle, made the default for
    // users who have not chosen one, plus Windows' shortcuts and File Explorer habits. Users
    // with a desktop of their own keep it: Plasma reads the layout only for a first login
    if lookup_path(s, t.root, "/usr/bin/plasmashell").is_some() {
        const LNF: &str = "/usr/share/plasma/look-and-feel/org.hydra.windows.desktop";
        t.file(s, &alloc::format!("{}/metadata.json", LNF), include_str!("../../../userland/hydra-desktop/look-and-feel/metadata.json"))?;
        t.file(s, &alloc::format!("{}/contents/defaults", LNF), include_str!("../../../userland/hydra-desktop/look-and-feel/contents/defaults"))?;
        t.file(
            s,
            &alloc::format!("{}/contents/layouts/org.kde.plasma.desktop-layout.js", LNF),
            include_str!("../../../userland/hydra-desktop/look-and-feel/contents/layouts/org.kde.plasma.desktop-layout.js"),
        )?;
        // The splash after login: Hydra's boot picture (logo and ring of dots) instead of KDE's
        t.file(s, &alloc::format!("{}/contents/splash/Splash.qml", LNF), include_str!("../../../userland/hydra-desktop/look-and-feel/contents/splash/Splash.qml"))?;
        t.file_bytes(
            s,
            &alloc::format!("{}/contents/splash/images/hydra-logo.png", LNF),
            include_bytes!("../../../userland/hydra-desktop/look-and-feel/contents/splash/images/hydra-logo.png"),
            0o644,
        )?;
        for (name, content) in [
            ("kdeglobals", include_str!("../../../userland/hydra-desktop/xdg/kdeglobals")),
            ("dolphinrc", include_str!("../../../userland/hydra-desktop/xdg/dolphinrc")),
            ("klaunchrc", include_str!("../../../userland/hydra-desktop/xdg/klaunchrc")), // wave18 G18-A
        ] {
            t.default_file(s, &alloc::format!("/etc/xdg/{}", name), content, &[])?;
        }
        // The names Windows users search the start menu for, and Windows' Ctrl+Shift+Esc for
        // the Task Manager (Plasma already has Win+E files, Win+D desktop, Win+L lock, Win+I
        // settings, Win+Shift+S screenshot, Win+V clipboard, Win+arrows to snap): copies of
        // KDE's entries in /usr/local/share/applications, which comes first in XDG_DATA_DIRS,
        // made again from KDE's at every boot so updates reach them. The shortcut daemon reads
        // a launcher's shortcuts from share/kglobalaccel, not from /etc/xdg
        for (id, generic, keywords, shortcuts) in [
            ("org.kde.dolphin.desktop", Some("File Explorer"), "File Explorer;Explorer;This PC;My Computer;", None),
            ("org.kde.plasma-systemmonitor.desktop", Some("Task Manager"), "Task Manager;taskmgr;End Task;", Some("Meta+Esc,Ctrl+Shift+Esc")),
            ("systemsettings.desktop", None, "Control Panel;Settings;", None),
        ] {
            windows_alias(t, s, id, generic, keywords, shortcuts)?;
            if shortcuts.is_some() && lookup_path(s, t.root, &alloc::format!("/usr/local/share/applications/{}", id)).is_some() {
                t.link(s, &alloc::format!("/usr/local/share/kglobalaccel/{}", id), &alloc::format!("/usr/local/share/applications/{}", id))?;
            }
        }
        // ---- Group B: Windows' shortcuts ----
        // Win+Up maximize, Win+Down minimize, Win+R Run: written into each user's shortcuts
        // once, before the desktop starts (the shortcut daemon keeps no system-wide defaults
        // for them; the script explains)
        t.file(
            s,
            "/etc/xdg/plasma-workspace/env/hydra-windows-shortcuts.sh",
            include_str!("../../../userland/hydra-desktop/env/hydra-windows-shortcuts.sh"),
        )?;
        // wave16 GT: the panels opaque (a hovered taskbar icon got a green fringe on a
        // translucent panel under software compositing; the script explains), for desktops
        // made before the layout above set it
        t.file(s, "/etc/xdg/plasma-workspace/env/hydra-panel-opaque.sh", include_str!("../../../userland/hydra-desktop/env/hydra-panel-opaque.sh"))?;
        // Discover had Windows' "App Store" names; Hydra Apps has them now (Discover cannot
        // install Ubuntu's packages on Hydra): Hydra's copy of Discover's entry goes
        if let (Some(dir), Some(ino)) = (
            lookup_path(s, t.root, "/usr/local/share/applications"),
            lookup_path(s, t.root, "/usr/local/share/applications/org.kde.discover.desktop"),
        ) {
            let mut head = [0u8; 80];
            let n = s.read(ino, 0, &mut head)?;
            if head[..n].windows(ALIAS_MARK.len()).any(|w| w == ALIAS_MARK.as_bytes()) {
                s.unlink(dir, b"org.kde.discover.desktop")?;
                t.changed = true;
            }
        }
    }

    // ---- Group B: Hydra Apps and the welcome window ----
    // Hydra Apps (userland/hydra-apps), the place to get programs like the Microsoft Store:
    // Windows programs from their publishers (checked against a recorded SHA-256, installed
    // with Wine for the user) and Linux apps (installed for everyone by a root helper started
    // through polkit). Written in Python with PyQt6, which hydra-session installs at boot when
    // it is missing (hydra-apps-helper ensure-base). Also the welcome window for people coming
    // from Windows, shown once at a user's first login (hydra-welcome)
    if lookup_path(s, t.root, "/usr/bin/python3").is_some() {
        t.dir(s, "/usr/local/libexec")?;
        for (name, script) in [
            ("hydra-apps", include_bytes!("../../../userland/hydra-apps/hydra-apps").as_slice()),
            ("hydra-apps-helper", include_bytes!("../../../userland/hydra-apps/hydra-apps-helper").as_slice()),
            ("hydra-apps-wine", include_bytes!("../../../userland/hydra-apps/hydra-apps-wine").as_slice()),
            ("hydra-welcome", include_bytes!("../../../userland/hydra-apps/hydra-welcome").as_slice()),
        ] {
            t.file_bytes(s, &alloc::format!("/usr/local/libexec/{}", name), script, 0o755)?;
        }
        t.file(s, "/usr/local/share/hydra-apps/catalogue.json", include_str!("../../../userland/hydra-apps/catalogue.json"))?;
        t.file(s, "/usr/share/polkit-1/actions/org.hydra.apps.policy", include_str!("../../../userland/hydra-apps/org.hydra.apps.policy"))?;
        t.file(s, "/usr/share/applications/org.hydra.apps.desktop", include_str!("../../../userland/hydra-apps/org.hydra.apps.desktop"))?;
        t.file(s, "/usr/share/applications/org.hydra.welcome.desktop", include_str!("../../../userland/hydra-apps/org.hydra.welcome.desktop"))?;
        t.file(s, "/etc/xdg/autostart/hydra-welcome.desktop", include_str!("../../../userland/hydra-apps/hydra-welcome-autostart.desktop"))?;
    }

    // ---- Group G: the installer (userland/hydra-install) ----
    // hydra-install: the "Install Hydra" window (PyQt6) of the live system; its root helper
    // erases the chosen disk and writes Hydra to it (polkit action org.hydra.install.run; the
    // live user needs no password). hydra-firstboot: run by hydra-session at the first start
    // of an installed computer, applies /etc/hydra/setup.conf (src/fs/firstboot.rs). Both are
    // in every pool, so the clean image the live stick carries has them
    t.file_bytes(s, "/usr/libexec/hydra-firstboot", include_bytes!("../../../userland/hydra-install/hydra-firstboot"), 0o755)?;
    if lookup_path(s, t.root, "/usr/bin/python3").is_some() {
        t.file_bytes(s, "/usr/bin/hydra-install", include_bytes!("../../../userland/hydra-install/hydra-install"), 0o755)?;
        t.file_bytes(s, "/usr/libexec/hydra-install-helper", include_bytes!("../../../userland/hydra-install/hydra-install-helper"), 0o755)?;
        t.file_bytes(s, "/usr/share/hydra-install/hydra-logo.png", include_bytes!("../../../userland/hydra-install/hydra-logo.png"), 0o644)?;
        t.file(s, "/usr/share/applications/hydra-install.desktop", include_str!("../../../userland/hydra-install/hydra-install.desktop"))?;
        t.file(s, "/usr/share/polkit-1/actions/org.hydra.install.policy", include_str!("../../../userland/hydra-install/org.hydra.install.policy"))?;
        t.file(s, "/etc/polkit-1/rules.d/60-hydra-install.rules", include_str!("../../../userland/hydra-install/60-hydra-install.rules"))?;
    }
    // ---- end Group G ----

    // ---- Group B: system users ----
    // hydra-session runs systemd-sysusers at boot (as systemd does elsewhere), which creates
    // the system users and groups /usr/lib/sysusers.d and /etc/sysusers.d ask for. Some have
    // no entry there: libmalcontent-common ships D-Bus rules for the users of malcontent's
    // daemons, whose package (malcontent) is not installed, and the system bus warned at every
    // start that they are unknown
    if lookup_path(s, t.root, "/usr/share/dbus-1/system.d/org.freedesktop.MalcontentTimer1.conf").is_some() {
        t.file(
            s,
            "/etc/sysusers.d/hydra-malcontent.conf",
            "# Written by Hydra: the users of malcontent's daemons, named in the D-Bus rules of
# libmalcontent-common (the malcontent package would create them; existing users are kept)
u! malcontent-timerd - \"Parental controls screen time daemon\"
u! malcontent-timer-ext-agent - \"Parental controls screen time extension agent\"
u! malcontent-webd - \"Parental controls web filter daemon\"
",
        )?;
    }

    // Older Hydra versions started Brave through wrappers of their own in /usr/bin and
    // /usr/local/bin; once Brave is gone (apt purge leaves the ones that replaced its
    // links), remove those that are still Hydra's
    if lookup_path(s, t.root, "/opt/brave.com/brave/brave-browser").is_none() {
        for dir_path in ["/usr/bin", "/usr/local/bin"] {
            let Some(dir) = lookup_path(s, t.root, dir_path) else { continue };
            for name in ["brave-browser", "brave-browser-stable", "brave"] {
                let Ok(ino) = s.lookup(dir, name.as_bytes()) else { continue };
                let mut head = [0u8; 28];
                let n = s.read(ino, 0, &mut head).unwrap_or(0);
                if head[..n].windows(18).any(|w| w == b"# Written by Hydra") {
                    let _ = s.unlink(dir, name.as_bytes());
                    t.changed = true;
                }
            }
        }
    }

    // Ensure /dev/shm (POSIX shared memory) exists with mode 1777 (world-writable + sticky)
    let shm = t.dir(s, "/dev/shm")?;
    let _ = s.setattr(shm, crate::fs::zfs::zpl::SetAttr { mode: Some(0o1777), ..Default::default() });
    // wave9 GM begin: /dev/shm is a memory directory (`fs::tmem`): empty at boot as Linux's
    // tmpfs (the first time this root is prepared; later preparations must keep the files of
    // running programs), and its new files keep their data in memory
    if !crate::fs::tmem::shm_dir(shm) {
        crate::fs::tmem::add_shm_dir(shm);
        // (the names first, then the unlinks: a cookie need not survive a change)
        let mut names = Vec::new();
        let mut cookie = 0;
        while let Ok(batch) = s.readdir(shm, cookie, 64) {
            let Some(last) = batch.last() else { break };
            if last.next_cookie == cookie {
                break;
            }
            cookie = last.next_cookie;
            names.extend(batch.into_iter().filter(|e| e.name != b"." && e.name != b".." && e.dtype != 4).map(|e| e.name));
        }
        for n in names {
            if s.unlink(shm, &n).is_ok() {
                t.changed = true;
            }
        }
    }
    // wave9 GM end
    let _ = t.link(s, "/run/shm", "/dev/shm");
    // The links systemd creates in /dev for a process's own descriptors
    let _ = t.link(s, "/dev/fd", "/proc/self/fd");
    let _ = t.link(s, "/dev/stdin", "/proc/self/fd/0");
    let _ = t.link(s, "/dev/stdout", "/proc/self/fd/1");
    let _ = t.link(s, "/dev/stderr", "/proc/self/fd/2");

    // Older Hydra versions let the sudo group use sudo without a password: remove that
    // rule if it is still the one Hydra wrote
    if let Some(dir) = lookup_path(s, t.root, "/etc/sudoers.d") {
        if let Ok(ino) = s.lookup(dir, b"010_nopasswd") {
            let ours = b"%sudo ALL=(ALL) NOPASSWD: ALL\n";
            let mut cur = [0u8; 64];
            let n = s.read(ino, 0, &mut cur).unwrap_or(0);
            if s.getattr(ino).map(|a| a.size).unwrap_or(0) == ours.len() as u64 && &cur[..n] == ours {
                let _ = s.unlink(dir, b"010_nopasswd");
                t.changed = true;
            }
        }
    }
    access_control_files(t, s)?;
    live_session_files(t, s)?;
    Ok(())
}

// ---- Group F: the live session (Hydra from its USB stick, `super::live`) ----
/// Files of the live session that exist only while it runs (removed at a boot that is not
/// one, so an installed system or a stick booted without its flag never has them).
const LIVE_ONLY: [&str; 4] = [
    "/etc/sddm.conf.d/zz-hydra-live.conf",
    "/etc/sudoers.d/hydra-live",
    "/etc/polkit-1/rules.d/49-hydra-live.rules",
    "/etc/xdg/autostart/hydra-live-hint.desktop",
];

/// The live session (`/run/hydra/live`, written with the other boot flags, tells programs
/// that this is one): the login screen logs the user `live` in by itself (hydra-live-setup, run by
/// hydra-session before the login screen, creates that user and its desktop); `live` may
/// administer without a password (sudo, polkit: the installer); "Install Hydra" on the desktop
/// (hydra-live-setup copies the installer's start menu entry there) starts the installer
/// (`/usr/bin/hydra-install` and its entry are Group G's, written into every pool; placeholders
/// until a pool has them); a small window says that nothing is saved to the computer
/// (userland/hydra-live).
fn live_session_files(t: &mut Tree, s: &mut ZfsServer) -> Result<(), i64> {
    if !super::live::is_live() {
        for path in LIVE_ONLY {
            let (parent, name) = split(path);
            if let (Some(dir), Some(_)) = (lookup_path(s, t.root, parent), lookup_path(s, t.root, path)) {
                s.unlink(dir, name.as_bytes())?;
                t.changed = true;
            }
        }
        return Ok(());
    }
    t.dir(s, "/usr/local/libexec")?;
    t.file_bytes(s, "/usr/local/libexec/hydra-live-setup", include_bytes!("../../../userland/hydra-live/hydra-live-setup"), 0o755)?;
    t.file_bytes(s, "/usr/local/libexec/hydra-live-hint", include_bytes!("../../../userland/hydra-live/hydra-live-hint"), 0o755)?;
    t.file(s, "/etc/xdg/autostart/hydra-live-hint.desktop", include_str!("../../../userland/hydra-live/hydra-live-hint.desktop"))?;
    if lookup_path(s, t.root, "/usr/bin/hydra-install").is_none() {
        t.file_bytes(s, "/usr/bin/hydra-install", include_bytes!("../../../userland/hydra-live/hydra-install-placeholder"), 0o755)?;
    }
    if lookup_path(s, t.root, "/usr/share/applications/hydra-install.desktop").is_none() {
        t.file(s, "/usr/share/applications/hydra-install.desktop", include_str!("../../../userland/hydra-live/hydra-install-placeholder.desktop"))?;
    }
    t.dir(s, "/etc/sddm.conf.d")?;
    t.file(
        s,
        "/etc/sddm.conf.d/zz-hydra-live.conf",
        "# Written by Hydra: the live session logs in by itself (removed outside it)
[Autologin]
User=live
Session=plasma.desktop
Relogin=false
",
    )?;
    t.dir(s, "/etc/sudoers.d")?;
    t.file_bytes(s, "/etc/sudoers.d/hydra-live", b"# Written by Hydra: the live session's user administers without a password
live ALL=(ALL) NOPASSWD: ALL
", 0o440)?;
    t.dir(s, "/etc/polkit-1/rules.d")?;
    t.file(
        s,
        "/etc/polkit-1/rules.d/49-hydra-live.rules",
        "// Written by Hydra: the live session's user administers without a password (removed outside it)
polkit.addRule(function(action, subject) {
    if (subject.user == \"live\") {
        return polkit.Result.YES;
    }
});
",
    )?;
    Ok(())
}

// ---- Group D: access control (ABAC) apps and their system files ----

/// Files of Hydra's access control apps (userland/hydra-access): Family & accounts, Hydra
/// Access Center, their root helper and polkit action, the polkit rule that lets access
/// rules decide administrative tasks, the Dolphin menu, and the sign-in hours check in
/// SDDM's PAM stack (src/compat/linux/abac.rs is the kernel side).
fn access_control_files(t: &mut Tree, s: &mut ZfsServer) -> Result<(), i64> {
    const PY: [(&str, &str); 7] = [
        ("__init__.py", include_str!("../../../userland/hydra-access/hydra_access/__init__.py")),
        ("core.py", include_str!("../../../userland/hydra-access/hydra_access/core.py")),
        ("helper.py", include_str!("../../../userland/hydra-access/hydra_access/helper.py")),
        ("webfilter.py", include_str!("../../../userland/hydra-access/hydra_access/webfilter.py")),
        ("ui_common.py", include_str!("../../../userland/hydra-access/hydra_access/ui_common.py")),
        ("family.py", include_str!("../../../userland/hydra-access/hydra_access/family.py")),
        ("center.py", include_str!("../../../userland/hydra-access/hydra_access/center.py")),
    ];
    for (name, text) in PY {
        t.file(s, &alloc::format!("/usr/lib/hydra-access/hydra_access/{}", name), text)?;
    }
    t.file_bytes(s, "/usr/bin/hydra-family", include_bytes!("../../../userland/hydra-access/data/hydra-family"), 0o755)?;
    t.file_bytes(s, "/usr/bin/hydra-access-center", include_bytes!("../../../userland/hydra-access/data/hydra-access-center"), 0o755)?;
    t.file_bytes(s, "/usr/libexec/hydra-access-helper", include_bytes!("../../../userland/hydra-access/data/hydra-access-helper"), 0o755)?;
    t.file(s, "/usr/share/applications/hydra-family.desktop", include_str!("../../../userland/hydra-access/data/hydra-family.desktop"))?;
    t.file(s, "/usr/share/applications/hydra-access-center.desktop", include_str!("../../../userland/hydra-access/data/hydra-access-center.desktop"))?;
    t.file_bytes(s, "/usr/share/kio/servicemenus/hydra-access.desktop", include_bytes!("../../../userland/hydra-access/data/hydra-access-servicemenu.desktop"), 0o755)?;
    t.file(s, "/usr/share/polkit-1/actions/org.hydra.access.policy", include_str!("../../../userland/hydra-access/data/org.hydra.access.policy"))?;
    t.file(s, "/etc/polkit-1/rules.d/60-hydra-access.rules", include_str!("../../../userland/hydra-access/data/60-hydra-access.rules"))?;
    t.dir(s, "/etc/hydra/access/subjects")?;
    let have_check = match boot_binary(s, "/bin/hydra-access-check.elf") {
        Some(bin) => {
            t.file_bytes(s, "/usr/libexec/hydra-access-check", &bin, 0o755)?;
            true
        }
        None => lookup_path(s, t.root, "/usr/libexec/hydra-access-check").is_some(),
    };
    // Sign-in hours (Family screen time, Enterprise): SDDM asks the access policy before a
    // session starts (pam_exec; the check allows everything while no policy says otherwise)
    const PAM_LINE: &str = "account required pam_exec.so quiet /usr/libexec/hydra-access-check login";
    if have_check {
        if let Some(ino) = lookup_path(s, t.root, "/etc/pam.d/sddm") {
            let size = s.getattr(ino)?.size as usize;
            let mut cur = alloc::vec![0u8; size];
            let n = s.read(ino, 0, &mut cur)?;
            cur.truncate(n);
            if let Ok(text) = core::str::from_utf8(&cur) {
                if !text.contains("hydra-access-check") {
                    let mut out = String::new();
                    let mut done = false;
                    for line in text.lines() {
                        out.push_str(line);
                        out.push('\n');
                        if !done && line.trim_start().starts_with("@include common-account") {
                            out.push_str(PAM_LINE);
                            out.push('\n');
                            done = true;
                        }
                    }
                    if done {
                        t.file_bytes(s, "/etc/pam.d/sddm", out.as_bytes(), 0o644)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// The marker line of the menu entries [`windows_alias`] writes.
const ALIAS_MARK: &str = "# Written by Hydra from /usr/share/applications";

/// KDE's menu entry `orig` with Windows' names added: `generic` replaces its generic name (the
/// grey line under the name in the start menu), `keywords` are added to what search finds it
/// by, and `shortcuts` replaces its global shortcuts. Only the main group changes (actions
/// have their own names and shortcuts); localised names stay as they are.
fn alias_entry(orig: &str, generic: Option<&str>, keywords: &str, shortcuts: Option<&str>) -> String {
    let mut out = String::new();
    let (mut in_main, mut seen_kw, mut seen_sc) = (false, false, false);
    // What the main group still lacks, added where it ends
    let finish = |out: &mut String, seen_kw: bool, seen_sc: bool| {
        if !seen_kw {
            out.push_str(&alloc::format!("Keywords={}\n", keywords));
        }
        if let (false, Some(sc)) = (seen_sc, shortcuts) {
            out.push_str(&alloc::format!("X-KDE-Shortcuts={}\n", sc));
        }
    };
    for line in orig.lines() {
        if line.starts_with('[') {
            if in_main {
                finish(&mut out, seen_kw, seen_sc);
                out.push('\n');
            }
            in_main = line == "[Desktop Entry]";
            out.push_str(line);
            out.push('\n');
            if in_main {
                out.push_str(ALIAS_MARK);
                out.push_str(": Windows' names added\n");
            }
            continue;
        }
        if in_main && line.is_empty() {
            continue;
        }
        if in_main {
            if let (Some(g), true) = (generic, line.starts_with("GenericName=")) {
                out.push_str(&alloc::format!("GenericName={}\n", g));
                continue;
            }
            if let Some(kw) = line.strip_prefix("Keywords=") {
                seen_kw = true;
                let sep = if kw.is_empty() || kw.ends_with(';') { "" } else { ";" };
                out.push_str(&alloc::format!("Keywords={}{}{}\n", kw, sep, keywords));
                continue;
            }
            if let (Some(sc), true) = (shortcuts, line.starts_with("X-KDE-Shortcuts=")) {
                seen_sc = true;
                out.push_str(&alloc::format!("X-KDE-Shortcuts={}\n", sc));
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    if in_main {
        finish(&mut out, seen_kw, seen_sc);
    }
    out
}

/// Writes /usr/local/share/applications/`id`, KDE's menu entry `id` with Windows' names (see
/// [`alias_entry`]), unless an administrator replaced Hydra's copy with their own (no marker);
/// Hydra's copy goes when KDE's entry does.
///
/// # Returns
///
/// `Ok(())` on success, or a negative Linux errno on error.
fn windows_alias(t: &mut Tree, s: &mut ZfsServer, id: &str, generic: Option<&str>, keywords: &str, shortcuts: Option<&str>) -> Result<(), i64> {
    let path = alloc::format!("/usr/local/share/applications/{}", id);
    let ours = match lookup_path(s, t.root, &path) {
        None => true,
        Some(ino) => {
            let mut head = [0u8; 80];
            let n = s.read(ino, 0, &mut head)?;
            head[..n].windows(ALIAS_MARK.len()).any(|w| w == ALIAS_MARK.as_bytes())
        }
    };
    if !ours {
        return Ok(());
    }
    let orig = lookup_path(s, t.root, &alloc::format!("/usr/share/applications/{}", id)).and_then(|ino| {
        let size = s.getattr(ino).ok()?.size as usize;
        let mut buf = alloc::vec![0u8; size];
        let n = s.read(ino, 0, &mut buf).ok()?;
        buf.truncate(n);
        Some(buf)
    });
    let Some(orig) = orig else {
        if let (Some(dir), Some(_)) = (lookup_path(s, t.root, "/usr/local/share/applications"), lookup_path(s, t.root, &path)) {
            s.unlink(dir, id.as_bytes())?;
            t.changed = true;
        }
        return Ok(());
    };
    let Ok(orig) = core::str::from_utf8(&orig) else { return Ok(()) };
    t.file(s, &path, &alias_entry(orig, generic, keywords, shortcuts))
}

/// Contents of a file imported from the boot volume into the pool's `/bin`.
///
/// # Arguments
///
/// * `s` - Active ZFS server reference.
/// * `path` - Slash-separated path on root dataset.
///
/// # Returns
///
/// `Some(bytes)` if read successfully, or `None`.
fn boot_binary(s: &mut ZfsServer, path: &str) -> Option<Vec<u8>> {
    let root = s.root_obj();
    let ino = lookup_path(s, root, path)?;
    let size = s.getattr(ino).ok()?.size as usize;
    let mut buf = alloc::vec![0u8; size];
    let n = s.read(ino, 0, &mut buf).ok()?;
    buf.truncate(n);
    Some(buf)
}

/// Writes the device nodes, sysfs tree and udev records into the Linux root at `root`.
///
/// # Arguments
///
/// * `root` - Target root directory path string.
///
/// # Returns
///
/// `Ok(())` on success, or an error description string on failure.
pub fn populate(root: &str) -> Result<(), &'static str> {
    let root_ino = crate::fs::ZfsClient::resolve(0, root.as_bytes(), true).map_err(|_| "no such root directory")?;
    let mut tree = Tree { root: root_ino, changed: false, at: String::new() };
    *LINUX_ROOT.lock() = Some(String::from(root));
    let facts = block_facts();
    let efivars = super::efivars::snapshot();
    #[cfg(target_os = "uefi")]
    super::usbdevfs::refresh_if_stale(); // w28-s: usb-driver's devices (outside the file server's lock)
    if let Err(e) = crate::fs::zfs::with_server(|s| {
        // wave15 GD: what a previous boot left goes first, so nothing written below
        // (populate_tree's GPU and sound entries, block_tree's disk controllers) is removed
        let (hw_entries, hw_stale) = super::hwinfo::entries();
        hwinfo_stale(&mut tree, s, &hw_stale)?;
        populate_tree(&mut tree, s)?;
        hwinfo_tree(&mut tree, s, hw_entries)?; // wave15 GD
        block_tree(&mut tree, s, 1_000_000, &facts)?;
        sensors_tree(&mut tree, s)?; // wave15 GE
        boot_flag_files(&mut tree, s, &facts)?;
        dm_boot_tree(&mut tree, s)?; // w20-k
        rfkill_node(&mut tree, s)?; // w24-t
        uhid_node(&mut tree, s)?; // w25-t
        ntsync_node(&mut tree, s)?; // w31-q
        tun_node(&mut tree, s)?; // w28-v
        bt_tree(&mut tree, s, super::rfkill::state().0, super::rfkill::state().1)?; // w24-t
        efivars_tree(&mut tree, s, efivars.as_deref())
    }) {
        crate::kprintln!("[devices] writing the device tree into {} failed at {}: errno {}", root, tree.at, -e);
        return Err("could not write the device tree");
    }
    // w26-n: /sys/class/net, kept up to date by a task (the network service comes later)
    #[cfg(target_os = "uefi")]
    if !NET_TASK.swap(true, core::sync::atomic::Ordering::AcqRel) {
        crate::task::spawn("net-sysfs", net_sysfs_task, crate::task::TaskPriority::Normal);
    }
    BOOTED.store(true, core::sync::atomic::Ordering::Release);
    // Access policies (Group D): the saved policy is enforced from the first setup on
    super::abac::boot_load(root);
    start_udev_control(root);
    // No sync of its own: the changes are visible at once, and the background commit
    // writes them (most boots only give the device nodes back to root, which took a
    // second's sync before the login screen could start)
    Ok(())
}

// w19-b begin: udev's control socket, the host name
/// udisks2-inhibit's rules file in `/run/udev/rules.d`.
const INHIBIT_RULES: &str = "90-udisks-inhibit.rules";
/// The roots (inodes) whose stale inhibit rule was removed this boot.
static RULES_CLEANED: spin::Mutex<Vec<u64>> = spin::Mutex::new(Vec::new());
/// hydra-udev-control's process by root (its path), as last started.
static UDEV_CONTROL: spin::Mutex<Vec<(String, u64)>> = spin::Mutex::new(Vec::new());
/// The host name was set from `/etc/hostname` this boot.
static HOSTNAME_SET: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Starts `/usr/libexec/hydra-udev-control` (udev's control socket, `/run/udev/control`)
/// as root in `root` when it is installed and the copy started for this root earlier is not
/// running (never started this boot, or it ended: a crash, its socket could not be made
/// again). Each preparation of the root looks; a copy started while another one answers
/// ends at once, quietly (and is started again at the next preparation, to end again).
fn start_udev_control(root: &str) {
    const PROG: &str = "/usr/libexec/hydra-udev-control";
    let key = String::from(root.trim_end_matches('/'));
    let last = UDEV_CONTROL.lock().iter().find(|(r, _)| *r == key).map(|(_, p)| *p);
    if let Some(pid) = last {
        if crate::task::SCHEDULER.lock().with_process(pid, |_| ()).is_some() {
            return;
        }
    }
    if crate::fs::ZfsClient::resolve(0, alloc::format!("{}{}", key, PROG).as_bytes(), true).is_err() {
        return;
    }
    match crate::task::spawn_linux_chroot(root, PROG, &[PROG], 0, 0) {
        Ok(tid) => {
            let mut l = UDEV_CONTROL.lock();
            l.retain(|(r, _)| *r != key);
            l.push((key, tid.0));
        }
        Err(e) => crate::kprintln!("[devices] {} not started: {}", PROG, e),
    }
}

/// The initial UTS namespace's host name becomes `host` (`/etc/hostname`'s), once per boot.
fn boot_hostname(host: &str) {
    if HOSTNAME_SET.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }
    let (_, (_, domain)) = super::extra::uts_names_of(0);
    super::extra::uts_set(0, String::from(host), domain);
}

/// Whether udisks2-inhibit's rule (or one like it: [`super::udev_names::sets_udisks_ignore`])
/// is in a rules file of `/run/udev/rules.d` or `/etc/udev/rules.d` of the Linux root now.
fn udisks_inhibited() -> bool {
    let Some(root) = LINUX_ROOT.lock().clone() else { return false };
    let Ok(root_ino) = crate::fs::ZfsClient::resolve(0, root.as_bytes(), true) else { return false };
    crate::fs::zfs::with_server(|s| {
        for d in ["/run/udev/rules.d", "/etc/udev/rules.d"] {
            let Some(dir) = lookup_path(s, root_ino, d) else { continue };
            let mut cookie = 0;
            loop {
                let Ok(entries) = s.readdir(dir, cookie, 64) else { break };
                let Some(last) = entries.last() else { break };
                if last.next_cookie == cookie {
                    break;
                }
                cookie = last.next_cookie;
                for e in &entries {
                    if !e.name.ends_with(b".rules") {
                        continue;
                    }
                    let Ok(ino) = s.lookup(dir, &e.name) else { continue };
                    let Ok(a) = s.getattr(ino) else { continue };
                    if a.mode & S_IFMT != S_IFREG || a.size > 64 * 1024 {
                        continue;
                    }
                    let mut buf = alloc::vec![0u8; a.size as usize];
                    let n = s.read(ino, 0, &mut buf).unwrap_or(0);
                    if super::udev_names::sets_udisks_ignore(&String::from_utf8_lossy(&buf[..n])) {
                        return Ok(true);
                    }
                }
            }
        }
        Ok(false)
    })
    .unwrap_or(false)
}

/// Block device announcements `recs` as udev's rules would make them while udisks2-inhibit's
/// rule exists (`inhibit`): `UDISKS_IGNORE=1` (the records are made without it, except the
/// pool's disks, which have it anyway).
fn apply_inhibit(recs: &mut [crate::lx::uevent::DevRecord], inhibit: bool) {
    if !inhibit {
        return;
    }
    for r in recs.iter_mut().filter(|r| r.subsystem == "block") {
        if !r.props.iter().any(|(k, _)| k == "UDISKS_IGNORE") {
            r.props.push((String::from("UDISKS_IGNORE"), String::from("1")));
        }
    }
}
// w19-b end

// wave15 GE begin
/// The CPU temperature sensors' files (`arch::thermal`): the coretemp hwmon device
/// `/sys/devices/platform/coretemp.0/hwmon/hwmon0` (`temp1` the package, `temp<core+2>` each
/// core: input, label, max, crit, crit_alarm) and the `x86_pkg_temp` thermal zone. The
/// values are linux-server's (`pseudo/hwmon.rs`, read when opened); the files here make the
/// directories list them. Without sensors (QEMU, another vendor) what a previous boot on
/// other hardware left goes, so `sensors` finds none.
fn sensors_tree(t: &mut Tree, s: &mut ZfsServer) -> Result<(), i64> {
    let (cores_on, pkg) = crate::arch::thermal::available();
    let dev = "/sys/devices/platform/coretemp.0";
    let hw = "/sys/devices/platform/coretemp.0/hwmon/hwmon0";
    let zone = "/sys/devices/virtual/thermal/thermal_zone0";
    if !cores_on {
        remove_stale(t, s, "/sys/class/hwmon", &|n| n == "hwmon0")?;
        remove_stale(t, s, "/sys/devices/platform", &|n| n == "coretemp.0")?;
        remove_stale(t, s, "/sys/bus/platform/devices", &|n| n == "coretemp.0")?;
        remove_stale(t, s, "/sys/class/thermal", &|n| n == "thermal_zone0")?;
        remove_stale(t, s, "/sys/devices/virtual/thermal", &|n| n == "thermal_zone0")?;
        return Ok(());
    }
    let mut temps: Vec<(u32, String)> = Vec::new();
    if pkg {
        temps.push((1, String::from("Package id 0")));
    }
    for c in crate::arch::thermal::cores() {
        temps.push((c + 2, alloc::format!("Core {}", c)));
    }
    let wanted: Vec<String> = temps.iter().map(|(i, _)| alloc::format!("temp{}_", i)).collect();
    remove_stale(t, s, hw, &|n| n.starts_with("temp") && !wanted.iter().any(|w| n.starts_with(w.as_str())))?;
    t.file(s, &alloc::format!("{}/uevent", dev), "DRIVER=coretemp\nMODALIAS=platform:coretemp\n")?;
    t.file(s, &alloc::format!("{}/modalias", dev), "platform:coretemp\n")?;
    t.link(s, &alloc::format!("{}/subsystem", dev), "../../../bus/platform")?;
    t.link(s, "/sys/bus/platform/devices/coretemp.0", "../../../devices/platform/coretemp.0")?;
    t.file(s, &alloc::format!("{}/name", hw), "coretemp\n")?;
    t.file(s, &alloc::format!("{}/uevent", hw), "")?;
    for (i, label) in &temps {
        t.file(s, &alloc::format!("{}/temp{}_label", hw, i), &alloc::format!("{}\n", label))?;
        for f in ["input", "max", "crit", "crit_alarm"] {
            t.file(s, &alloc::format!("{}/temp{}_{}", hw, i, f), "0\n")?;
        }
    }
    t.link(s, &alloc::format!("{}/device", hw), "../../../coretemp.0")?;
    t.link(s, &alloc::format!("{}/subsystem", hw), "../../../../../class/hwmon")?;
    t.link(s, "/sys/class/hwmon/hwmon0", "../../devices/platform/coretemp.0/hwmon/hwmon0")?;
    if pkg {
        for (f, v) in [("type", "x86_pkg_temp\n"), ("temp", "0\n"), ("mode", "enabled\n"), ("policy", "step_wise\n"), ("available_policies", "step_wise\n"), ("uevent", "")] {
            t.file(s, &alloc::format!("{}/{}", zone, f), v)?;
        }
        t.link(s, &alloc::format!("{}/subsystem", zone), "../../../../class/thermal")?;
        t.link(s, "/sys/class/thermal/thermal_zone0", "../../devices/virtual/thermal/thermal_zone0")?;
    } else {
        remove_stale(t, s, "/sys/class/thermal", &|n| n == "thermal_zone0")?;
        remove_stale(t, s, "/sys/devices/virtual/thermal", &|n| n == "thermal_zone0")?;
    }
    Ok(())
}
// wave15 GE end

// wave15 GD begin
/// The hardware information files of [`super::hwinfo`] (DMI tables and ids, every PCI
/// function, the USB buses and disks, `/dev/bus/usb`), after removing what a previous boot
/// left that no longer exists.
fn hwinfo_stale(t: &mut Tree, s: &mut ZfsServer, stale: &[super::hwinfo::Stale]) -> Result<(), i64> {
    for st in stale {
        remove_stale(t, s, &st.dir, &|n| n.starts_with(st.prefix.as_str()) && !st.keep.iter().any(|k| k == n))?;
    }
    Ok(())
}

fn hwinfo_tree(t: &mut Tree, s: &mut ZfsServer, entries: alloc::vec::Vec<super::hwinfo::Entry>) -> Result<(), i64> {
    for e in entries {
        match e {
            super::hwinfo::Entry::Dir(p) => {
                t.dir(s, &p)?;
            }
            super::hwinfo::Entry::File(p, c, mode) => t.file_bytes(s, &p, &c, mode)?,
            super::hwinfo::Entry::Link(p, target) => t.link(s, &p, &target)?,
            super::hwinfo::Entry::Node(p, rdev, mode) => t.node_mode(s, &p, rdev, 0, mode)?,
            super::hwinfo::Entry::NodeGid(p, rdev, gid, mode) => t.node_mode(s, &p, rdev, gid, mode)?, // w26-d
        }
    }
    Ok(())
}
// wave15 GD end

// wave8 GH begin: one udev record per device, for the database files written above and
// for the announcements after a device service's crash (`crate::lx::hotplug`), so a device
// announced again has exactly the properties and tags it had at boot

/// When udev "initialized" the devices: one second after boot (`USEC_INITIALIZED`).
pub const INIT_USEC: u64 = 1_000_000;

/// The record of input device `dev` (its `event` node; the keyboard is 0, pointers 1..).
pub fn input_record(dev: usize, usec: u64) -> crate::lx::uevent::DevRecord {
    let port = dev.min(1);
    let p = |k: &str, v: &str| (String::from(k), String::from(v));
    let mut props = alloc::vec![p("ID_INPUT", "1")];
    if dev == 0 {
        props.extend([p("ID_INPUT_KEY", "1"), p("ID_INPUT_KEYBOARD", "1"), p("XKBMODEL", "pc105"), p("XKBLAYOUT", "us")]);
    } else {
        props.push(p("ID_INPUT_MOUSE", "1"));
    }
    let path = alloc::format!("platform-i8042-serio-{}", port);
    props.extend([p("ID_BUS", "i8042"), p("ID_SERIAL", "noserial"), p("ID_PATH", &path), p("ID_PATH_TAG", &path)]);
    crate::lx::uevent::DevRecord {
        devpath: alloc::format!("/devices/platform/i8042/serio{}/input/input{}/event{}", port, dev, dev),
        subsystem: "input",
        devtype: None,
        node: Some((alloc::format!("input/event{}", dev), 13, 64 + dev as u32)),
        props,
        tags: alloc::vec!["seat", "uaccess"],
        usec,
    }
}

/// Every input device's record.
pub fn input_records(usec: u64) -> Vec<crate::lx::uevent::DevRecord> {
    (0..super::evdev::device_count()).map(|d| input_record(d, usec)).collect()
}

/// The sound card's nodes: (name, minor).
fn sound_nodes(capture: bool) -> Vec<(&'static str, u64)> {
    let mut nodes = alloc::vec![("controlC0", 0u64), ("pcmC0D0p", 16)];
    if capture {
        nodes.push(("pcmC0D0c", 24));
    }
    nodes
}

/// The sound card's records: the card first, then its nodes (none without a card).
pub fn sound_records(usec: u64) -> Vec<crate::lx::uevent::DevRecord> {
    let Some((slot, vendor, device, _)) = super::snd::controller() else { return Vec::new() };
    let path_tag: String = slot.chars().map(|c| if c == ':' || c == '.' { '_' } else { c }).collect();
    let p = |k: &str, v: String| (String::from(k), v);
    let card_path = alloc::format!("/devices/pci0000:00/{}/sound/card0", slot);
    let mut v = alloc::vec![crate::lx::uevent::DevRecord {
        devpath: card_path.clone(),
        subsystem: "sound",
        devtype: None,
        node: None,
        props: alloc::vec![
            p("ID_PATH", alloc::format!("pci-{}", slot)),
            p("ID_PATH_TAG", alloc::format!("pci-{}", path_tag)),
            p("SOUND_INITIALIZED", String::from("1")),
            p("SOUND_FORM_FACTOR", String::from("internal")),
            p("ID_BUS", String::from("pci")),
            p("ID_VENDOR_ID", alloc::format!("0x{:04x}", vendor)),
            p("ID_MODEL_ID", alloc::format!("0x{:04x}", device)),
            p("ID_VENDOR_FROM_DATABASE", String::from("Intel Corporation")),
            p("ID_MODEL_FROM_DATABASE", String::from("High Definition Audio Controller")),
        ],
        tags: alloc::vec!["seat"],
        usec,
    }];
    for (name, minor) in sound_nodes(super::snd::has_dir(1)) {
        v.push(crate::lx::uevent::DevRecord {
            devpath: alloc::format!("{}/{}", card_path, name),
            subsystem: "sound",
            devtype: None,
            node: Some((alloc::format!("snd/{}", name), 116, minor as u32)),
            props: alloc::vec![p("ID_PATH", alloc::format!("pci-{}", slot)), p("ID_PATH_TAG", alloc::format!("pci-{}", path_tag))],
            tags: alloc::vec!["seat", "uaccess"],
            usec,
        });
    }
    v
}
// wave8 GH end

/// The sound card (`super::snd`): `/dev/snd` nodes, its sysfs devices (PipeWire finds cards
/// through libudev, subsystem "sound"), their udev records, and the `/proc/asound`
/// directories (the files are served by `super::snd::proc_text`; the ones here only make
/// them show in directory listings). Without a card, the records a previous boot wrote are
/// removed, so nothing looks for it.
fn sound_tree(t: &mut Tree, s: &mut ZfsServer, usec: u64) -> Result<(), i64> {
    let Some((slot, vendor, device, subsys)) = super::snd::controller() else {
        for path in ["/run/udev/data/+sound:card0", "/sys/class/sound/card0", "/sys/class/sound/controlC0", "/sys/class/sound/pcmC0D0p", "/sys/class/sound/pcmC0D0c"] {
            let (parent, name) = split(path);
            if let Some(dir) = lookup_path(s, t.root, parent) {
                if s.lookup(dir, name.as_bytes()).is_ok() {
                    let _ = s.unlink(dir, name.as_bytes());
                    t.changed = true;
                }
            }
        }
        return Ok(());
    };
    let capture = super::snd::has_dir(1);
    // PipeWire's settings for Hydra:
    // - no realtime module: it asks RTKit for realtime threads over D-Bus; Hydra has no
    //   working RTKit, and the call blocked the audio thread for D-Bus's 25 s timeout;
    // - cycles of at least 1024 frames (21 ms), for the server and for PulseAudio clients
    //   (Wine, Firefox): shorter ones underran under load (gaps of silence in Wine's sound)
    for (conf, extra) in [
        ("pipewire", "    default.clock.min-quantum = 1024
"),
        ("client", ""),
        ("pipewire-pulse", ""),
    ] {
        let mut text = alloc::format!("# Written by Hydra (see src/compat/linux/devices.rs, sound_tree)
context.properties = {{
    module.rt = false
{}}}
", extra);
        if conf == "pipewire-pulse" {
            text.push_str("pulse.properties = {
    pulse.min.req = 1024/48000
    pulse.min.frag = 1024/48000
    pulse.min.quantum = 1024/48000
}
");
        }
        t.file(s, &alloc::format!("/etc/pipewire/{}.conf.d/50-hydra-sound.conf", conf), &text)?;
        // The name of an earlier version of this file
        if let Some(dir) = lookup_path(s, t.root, &alloc::format!("/etc/pipewire/{}.conf.d", conf)) {
            if s.lookup(dir, b"50-hydra-no-rtkit.conf").is_ok() {
                let _ = s.unlink(dir, b"50-hydra-no-rtkit.conf");
                t.changed = true;
            }
        }
    }
    let pci = alloc::format!("/sys/devices/pci0000:00/{}", slot);
    let (sub_vendor, sub_device) = (subsys as u16, (subsys >> 16) as u16);
    t.file(
        s,
        &alloc::format!("{}/uevent", pci),
        &alloc::format!(
            "DRIVER=snd_hda_intel\nPCI_CLASS=40300\nPCI_ID={:04X}:{:04X}\nPCI_SUBSYS_ID={:04X}:{:04X}\nPCI_SLOT_NAME={}\nMODALIAS=pci:v{:08X}d{:08X}sv{:08X}sd{:08X}bc04sc03i00\n",
            vendor, device, sub_vendor, sub_device, slot, vendor, device, sub_vendor, sub_device
        ),
    )?;
    for (name, value) in [
        ("vendor", alloc::format!("0x{:04x}\n", vendor)),
        ("device", alloc::format!("0x{:04x}\n", device)),
        ("subsystem_vendor", alloc::format!("0x{:04x}\n", sub_vendor)),
        ("subsystem_device", alloc::format!("0x{:04x}\n", sub_device)),
        ("class", String::from("0x040300\n")),
        ("enable", String::from("1\n")),
    ] {
        t.file(s, &alloc::format!("{}/{}", pci, name), &value)?;
    }
    t.link(s, &alloc::format!("{}/subsystem", pci), "../../../bus/pci")?;
    t.link(s, &alloc::format!("{}/driver", pci), "../../../bus/pci/drivers/snd_hda_intel")?;
    t.dir(s, "/sys/bus/pci/drivers/snd_hda_intel")?;
    t.link(s, &alloc::format!("/sys/bus/pci/devices/{}", slot), &alloc::format!("../../../devices/pci0000:00/{}", slot))?;

    let card = alloc::format!("{}/sound/card0", pci);
    t.file(s, &alloc::format!("{}/uevent", card), "")?;
    t.file(s, &alloc::format!("{}/id", card), "Intel\n")?;
    t.file(s, &alloc::format!("{}/number", card), "0\n")?;
    t.link(s, &alloc::format!("{}/subsystem", card), "../../../../../class/sound")?;
    t.link(s, &alloc::format!("{}/device", card), &alloc::format!("../../../{}", slot))?;
    t.link(s, "/sys/class/sound/card0", &alloc::format!("../../devices/pci0000:00/{}/sound/card0", slot))?;
    // wave8 GH: the card's and its nodes' records (the same ones announce them again after a
    // sound service crash)
    let recs = sound_records(usec);
    for rec in &recs {
        t.file(s, &alloc::format!("/run/udev/data/{}", rec.db_name()), &rec.db_text())?;
    }
    for (name, minor) in sound_nodes(capture) {
        let dir = alloc::format!("{}/{}", card, name);
        t.file(s, &alloc::format!("{}/uevent", dir), &alloc::format!("MAJOR=116\nMINOR={}\nDEVNAME=snd/{}\n", minor, name))?;
        t.file(s, &alloc::format!("{}/dev", dir), &alloc::format!("116:{}\n", minor))?;
        if name.starts_with("pcm") {
            t.file(s, &alloc::format!("{}/pcm_class", dir), "generic\n")?;
        }
        t.link(s, &alloc::format!("{}/subsystem", dir), "../../../../../../class/sound")?;
        t.link(s, &alloc::format!("{}/device", dir), "../../card0")?;
        let rel = alloc::format!("../../devices/pci0000:00/{}/sound/card0/{}", slot, name);
        t.link(s, &alloc::format!("/sys/class/sound/{}", name), &rel)?;
        t.link(s, &alloc::format!("/sys/dev/char/116:{}", minor), &rel)?;
        // Anyone may play sound: a desktop's user owns the seat
        t.node_mode(s, &alloc::format!("/dev/snd/{}", name), super::chardev::makedev(116, minor), 29, 0o666)?;
    }
    t.link(s, &alloc::format!("/dev/snd/by-path/pci-{}", slot), "../controlC0")?;

    // /proc/asound: directories and placeholders (contents from super::snd)
    t.link(s, "/proc/asound/Intel", "card0")?;
    for f in ["cards", "devices", "pcm", "version", "card0/id", "card0/codec#0"] {
        t.file(s, &alloc::format!("/proc/asound/{}", f), "")?;
    }
    for d in if capture { &["p", "c"][..] } else { &["p"][..] } {
        for f in ["info", "sub0/info", "sub0/status", "sub0/hw_params", "sub0/sw_params"] {
            t.file(s, &alloc::format!("/proc/asound/card0/pcm0{}/{}", d, f), "")?;
        }
    }
    Ok(())
}

// ----------------------------------------------------------------------
// Block devices: /dev/sdX, their sysfs devices and udev records
// ----------------------------------------------------------------------

/// The root the device tree was last written into (for [`refresh_block_tree`]).
static LINUX_ROOT: spin::Mutex<Option<String>> = spin::Mutex::new(None);

// wave16 GM: the file system probes (FAT, NTFS, exFAT with their labels) live in `fsprobe`
use super::fsprobe::FsInfo;

/// What is on partition `start..start+len` of disk `i` (`fsprobe::probe`), reads bounded
/// to the partition.
/// wave17 GB (review 1): a USB stick's reads are queued calls (callers hold no kernel lock:
/// the change task, a `uevent` write, the boot's tree): no hand-off waits for a slow stick.
fn probe_part(i: usize, start: u64, len: u64) -> Option<FsInfo> {
    // (wave16 GM: checked, the probes take offsets from the volume's own numbers)
    let mut read = |off: u64, buf: &mut [u8]| {
        off.checked_add(buf.len() as u64).is_some_and(|end| end <= len) && start.checked_add(off).is_some_and(|at| crate::fs::blockdev::queued_io(|| crate::fs::blockdev::read_at(i, at, buf)).is_ok_and(|n| n == buf.len()))
    };
    super::fsprobe::probe(&mut read)
}

/// The disks and what is on their partitions (read before the tree is written: the disk
/// reads must not happen inside a file server session). wave16 GM: unplugged disks keep
/// their place (no reads); a disk without a partition table gets its whole-disk file system
/// (a "superfloppy" stick) as its only entry.
fn block_facts() -> Vec<(crate::fs::blockdev::Disk, Vec<Option<FsInfo>>)> {
    let disks = crate::fs::blockdev::disks();
    disks
        .into_iter()
        .enumerate()
        .map(|(i, d)| {
            if d.gone {
                return (d, Vec::new());
            }
            // (review: a USB disk while the USB driver restarted is not read: its reads wait
            // for the rescan, which may be this task's own next step; its records go without
            // the file system's)
            // (review 2: nor while the driver is away: each read would wait 15 s)
            let usb = crate::ipc::protocol::ENDPOINT_USB_DISK;
            if d.endpoint == usb && (crate::fs::blockdev::usb_restarted() || !crate::ipc::service::is_online(usb)) {
                let n = if d.parts.is_empty() && d.table.is_none() { 1 } else { d.parts.len() };
                return (d, alloc::vec![None; n]);
            }
            if d.parts.is_empty() && d.table.is_none() && d.pool.is_none() && d.nvme.is_none() {
                let f = probe_part(i, 0, d.bytes);
                return (d, alloc::vec![f]);
            }
            let fs = d
                .parts
                .iter()
                .map(|p| {
                    if d.touches_pool(p.start, p.start + p.len) {
                        return Some(FsInfo { ty: "zfs_member", version: "5000", uuid: String::new(), label: String::from("hydrapool") });
                    }
                    probe_part(i, p.start, p.len)
                })
                .collect();
            (d, fs)
        })
        .collect()
}

/// PCI slot of the disk controller (the sysfs parent of the disks).
fn disk_controller_slot() -> String {
    use crate::arch::pci;
    pci::find_class(0x01, 0x06)
        .or_else(|| pci::find_class(0x01, 0x01))
        .map_or_else(|| String::from("0000:00:01.1"), |d| alloc::format!("0000:{:02x}:{:02x}.{}", d.bus, d.device, d.function))
}

/// `name` with characters udev does not keep in `ID_MODEL`/`ID_SERIAL` replaced by `_`.
fn udev_safe(name: &str) -> String {
    name.trim().chars().map(|c| if c.is_ascii_alphanumeric() || "-._".contains(c) { c } else { '_' }).collect()
}

/// Removes `name` in directory `dir`, a directory with everything below it included.
fn remove_all(t: &mut Tree, s: &mut ZfsServer, dir: u64, name: &str) -> Result<(), i64> {
    let ino = match s.lookup(dir, name.as_bytes()) {
        Ok(i) => i,
        Err(ENOENT) => return Ok(()),
        Err(e) => return Err(e),
    };
    t.changed = true;
    if s.getattr(ino)?.mode & S_IFMT != 0o040000 {
        return s.unlink(dir, name.as_bytes());
    }
    loop {
        let entries = s.readdir(ino, 0, 64)?;
        let names: Vec<Vec<u8>> = entries.into_iter().map(|e| e.name).filter(|n| n != b"." && n != b"..").collect();
        if names.is_empty() {
            break;
        }
        for n in names {
            remove_all(t, s, ino, core::str::from_utf8(&n).unwrap_or(""))?;
        }
    }
    s.rmdir(dir, name.as_bytes())
}

// wave18 G18-A begin
/// Removes the group directories below cgroup directory `dir` (group path `group`, `""` for
/// the top) that the kernel's table does not have (`known`): what an earlier boot left in the
/// pool (directories only; other entries are left alone, vfs-server makes none). A known group
/// is kept and searched below (16 levels at most, as vfs-server's group paths). The number of
/// group directories removed; one that cannot be removed is left for hydra-logind's sweep.
/// `complete` becomes false when a directory could not be listed.
fn sweep_stale_groups(t: &mut Tree, s: &mut ZfsServer, dir: u64, group: &str, depth: u32, known: &dyn Fn(&str) -> bool, complete: &mut bool) -> usize {
    if depth > 16 {
        return 0;
    }
    let mut dirs = Vec::new();
    let mut cookie = 0;
    loop {
        let Ok(entries) = s.readdir(dir, cookie, 64) else {
            *complete = false;
            break;
        };
        let Some(last) = entries.last() else { break };
        cookie = last.next_cookie;
        for e in &entries {
            // (DT_UNKNOWN: the type asked)
            let is_dir = e.dtype == DT_DIR || (e.dtype == 0 && s.getattr(e.ino).is_ok_and(|a| a.mode & S_IFMT == 0o040000));
            if e.name != b"." && e.name != b".." && is_dir {
                if let Ok(n) = core::str::from_utf8(&e.name) {
                    dirs.push((String::from(n), e.ino));
                }
            }
        }
    }
    let mut removed = 0;
    for (name, ino) in dirs {
        let g = alloc::format!("{}/{}", group, name);
        if known(&g) {
            removed += sweep_stale_groups(t, s, ino, &g, depth + 1, known, complete);
        } else if remove_all(t, s, dir, &name).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// `DT_DIR`: a directory entry's type.
const DT_DIR: u8 = 4;
// wave18 G18-A end

/// Removes the entries of directory `path` that `stale` picks.
fn remove_stale(t: &mut Tree, s: &mut ZfsServer, path: &str, stale: &dyn Fn(&str) -> bool) -> Result<(), i64> {
    let Some(dir) = lookup_path(s, t.root, path) else { return Ok(()) };
    let mut gone = Vec::new();
    let mut cookie = 0;
    loop {
        let entries = s.readdir(dir, cookie, 64)?;
        if entries.is_empty() {
            break;
        }
        for e in &entries {
            let n = String::from_utf8_lossy(&e.name).into_owned();
            if n != "." && n != ".." && stale(&n) {
                gone.push(n);
            }
        }
        cookie = entries.last().unwrap().next_cookie;
    }
    for n in gone {
        remove_all(t, s, dir, &n)?;
    }
    Ok(())
}

// wave16 GP begin
/// The polkit rule that lets the local administrator restart or power off while other users
/// are logged in (`userland/hydra-logind/70-hydra-power.rules`), a relaxation of Ubuntu's
/// policy awaiting the owner's decision (review 1). To drop it: `None` here (the kernel then
/// removes the copy from the pool at the next boot), delete the rules file and the line in
/// tests/host-t28/tests/devices.rs that looks for it; nothing else
/// uses it (the multiple-sessions action then asks for the password, or logind ends the
/// session when there is no one to ask, see hydra-logind's after_refusal).
const HYDRA_POWER_RULE: Option<&str> = Some(include_str!("../../../userland/hydra-logind/70-hydra-power.rules"));
// wave16 GP end

// wave16 GM begin
/// One block device node as sysfs and udev show it (a disk or a partition).
pub struct BlockNode {
    /// Below `/sys` (`/devices/.../block/sdb/sdb1`).
    pub devpath: String,
    /// `sdb1`.
    pub name: String,
    /// Minor number (major 8).
    pub minor: u32,
    /// `disk` or `partition`.
    pub devtype: &'static str,
    /// The `uevent` file's text.
    pub uevent: String,
    /// The udev database text (`/run/udev/data/b8:<minor>`).
    pub db: String,
}

impl BlockNode {
    /// The uevent record (properties from the udev database text).
    pub fn record(&self) -> crate::lx::uevent::DevRecord {
        let mut usec = 0;
        let mut props = Vec::new();
        for l in self.db.lines() {
            if let Some(v) = l.strip_prefix("I:") {
                usec = v.parse().unwrap_or(0);
            } else if let Some((k, v)) = l.strip_prefix("E:").and_then(|kv| kv.split_once('=')) {
                props.push((String::from(k), String::from(v)));
            }
        }
        // (the kernel's own uevent keys besides MAJOR/MINOR/DEVNAME/DEVTYPE: DISKSEQ, PARTN, PARTNAME)
        let mut kernel = Vec::new();
        for l in self.uevent.lines() {
            if let Some((k, v)) = l.split_once('=') {
                if !matches!(k, "MAJOR" | "MINOR" | "DEVNAME" | "DEVTYPE") {
                    kernel.push((String::from(k), String::from(v)));
                }
            }
        }
        kernel.extend(props);
        crate::lx::uevent::DevRecord {
            devpath: self.devpath.clone(),
            subsystem: "block",
            devtype: Some(self.devtype),
            node: Some((self.name.clone(), 8, self.minor)),
            props: kernel,
            tags: alloc::vec!["systemd"],
            usec,
        }
    }
}

/// Where SCSI disk `d` (number `k`, its name's) sits and the udev properties of its bus: the
/// SCSI device directory (absolute), the `ID_PATH`, and the udev lines naming the drive. A
/// USB disk sits below its USB interface (`ID_BUS=usb`, what udisks takes for a removable
/// USB drive); the others below the disk controller as ATA disks.
fn sd_place(k: usize, d: &crate::fs::blockdev::Disk, ctrl_slot: &str) -> (String, String, String, Option<String>) {
    let usb = (d.endpoint == crate::ipc::protocol::ENDPOINT_USB_DISK).then(|| super::hwinfo::usb_disk_place((d.unit - 1) as u32)).flatten();
    let model = if d.model.is_empty() { "Disk" } else { &d.model };
    if let Some((iface, slot, u)) = usb {
        let dev = alloc::format!("{}/host{}/target{}:0:0/{}:0:0:0", iface, k, k, k);
        let path_id = super::hwinfo::usb_id_path(&slot, &u);
        let vendor = if u.inq_vendor.is_empty() { String::from("USB") } else { udev_safe(&u.inq_vendor) };
        let product = if u.inq_product.is_empty() { udev_safe(model) } else { udev_safe(&u.inq_product) };
        let serial = if u.serial.is_empty() { alloc::format!("{:04x}{:04x}{}", u.vid, u.pid, k) } else { udev_safe(&u.serial) };
        let rec = alloc::format!(
            "E:ID_BUS=usb\nE:ID_TYPE=disk\nE:ID_VENDOR={v}\nE:ID_VENDOR_ENC={ve}\nE:ID_VENDOR_ID={vid:04x}\nE:ID_MODEL={p}\nE:ID_MODEL_ENC={pe}\nE:ID_MODEL_ID={pid:04x}\nE:ID_REVISION={rev}\nE:ID_SERIAL={v}_{p}_{s}-0:0\nE:ID_SERIAL_SHORT={s}\nE:ID_INSTANCE=0:0\nE:ID_USB_VENDOR={v}\nE:ID_USB_VENDOR_ID={vid:04x}\nE:ID_USB_MODEL={p}\nE:ID_USB_MODEL_ID={pid:04x}\nE:ID_USB_SERIAL={v}_{p}_{s}-0:0\nE:ID_USB_SERIAL_SHORT={s}\nE:ID_USB_REVISION={rev}\nE:ID_USB_TYPE=disk\nE:ID_USB_INSTANCE=0:0\nE:ID_USB_INTERFACES=:080650:\nE:ID_USB_INTERFACE_NUM={ifn:02x}\nE:ID_USB_DRIVER=usb-storage\nE:ID_PATH={path}\nE:ID_PATH_TAG={tag}\n",
            v = vendor,
            ve = super::udev_names::encode(&u.inq_vendor),
            vid = u.vid,
            p = product,
            pe = super::udev_names::encode(&u.inq_product),
            pid = u.pid,
            rev = udev_safe(&u.inq_rev),
            s = serial,
            ifn = u.iface,
            path = path_id,
            tag = path_id.replace([':', '.'], "_"),
        );
        let attrs = alloc::format!("{:<8}\n|{:<16}\n|{:<4}\n", u.inq_vendor, u.inq_product, u.inq_rev);
        return (dev, path_id, rec, Some(attrs));
    }
    let ctrl = alloc::format!("/sys/devices/pci0000:00/{}", ctrl_slot);
    let dev = alloc::format!("{}/ata{}/host{}/target{}:0:0/{}:0:0:0", ctrl, k + 1, k, k, k);
    let id_model = udev_safe(model);
    let path_id = alloc::format!("pci-{}-ata-{}", ctrl_slot, k + 1);
    let rec = alloc::format!(
        "E:ID_ATA=1\nE:ID_TYPE=disk\nE:ID_BUS=ata\nE:ID_MODEL={}\nE:ID_SERIAL={}_HYDRA{}\nE:ID_SERIAL_SHORT=HYDRA{}\nE:ID_PATH={}\nE:ID_PATH_TAG={}\n",
        id_model,
        id_model,
        k,
        k,
        path_id,
        path_id.replace([':', '.'], "_")
    );
    (dev, path_id, rec, None)
}

/// The block nodes of SCSI disk `d` (its partitions' file systems `fs`): the disk, then
/// each partition. `ctrl_slot` is the disk controller's PCI slot.
pub fn sd_nodes(d: &crate::fs::blockdev::Disk, fs: &[Option<FsInfo>], usec: u64, ctrl_slot: &str) -> Vec<BlockNode> {
    let k = crate::fs::blockdev::sd_index(&d.name).unwrap_or(0);
    let (dev, path_id, bus_rec, _) = sd_place(k, d, ctrl_slot);
    let blk = alloc::format!("{}/block/{}", dev, d.name);
    let minor = (k * 16) as u32;
    let ignore = if d.pool.is_some() { "E:UDISKS_IGNORE=1\nE:UDISKS_SYSTEM=1\n" } else { "" };
    let mut rec = alloc::format!("I:{}\n{}{}", usec, bus_rec, ignore);
    if let Some((kind, guid)) = d.table {
        match kind {
            crate::fs::gpt::Kind::Gpt => rec.push_str(&alloc::format!("E:ID_PART_TABLE_TYPE=gpt\nE:ID_PART_TABLE_UUID={}\n", crate::fs::gpt::guid_string(&guid))),
            crate::fs::gpt::Kind::Mbr => rec.push_str(&alloc::format!("E:ID_PART_TABLE_TYPE=dos\nE:ID_PART_TABLE_UUID={:08x}\n", u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]))),
        }
    } else if let Some(Some(f)) = fs.first().filter(|_| d.parts.is_empty()) {
        // (a file system on the whole disk, no partition table: a "superfloppy" stick)
        push_fs(&mut rec, f);
    }
    rec.push_str("G:systemd\nQ:systemd\nV:1\n");
    let mut out = alloc::vec![BlockNode {
        devpath: String::from(&blk["/sys".len()..]),
        name: d.name.clone(),
        minor,
        devtype: "disk",
        uevent: alloc::format!("MAJOR=8\nMINOR={}\nDEVNAME={}\nDEVTYPE=disk\nDISKSEQ={}\n", minor, d.name, d.id),
        db: rec,
    }];
    for (p, f) in d.parts.iter().zip(fs.iter()) {
        let pname = alloc::format!("{}{}", d.name, p.number);
        let pminor = minor + p.number;
        let label = p.entry.as_ref().map_or(String::new(), |e| e.name.clone());
        let mut ue = alloc::format!("MAJOR=8\nMINOR={}\nDEVNAME={}\nDEVTYPE=partition\nDISKSEQ={}\nPARTN={}\n", pminor, pname, d.id, p.number);
        if !label.is_empty() {
            // (wave16 GM: never a line break or other control character, whatever the table)
            ue.push_str(&alloc::format!("PARTNAME={}\n", label.chars().filter(|c| !c.is_control()).collect::<String>()));
        }
        let mut rec = alloc::format!("I:{}\n{}E:ID_PATH={}-part{}\n{}", usec, bus_rec.lines().filter(|l| !l.starts_with("E:ID_PATH")).map(|l| alloc::format!("{}\n", l)).collect::<String>(), path_id, p.number, ignore);
        if let (Some(e), Some((kind, _))) = (&p.entry, d.table) {
            if kind == crate::fs::gpt::Kind::Gpt {
                rec.push_str(&alloc::format!(
                    "E:ID_PART_ENTRY_SCHEME=gpt\nE:ID_PART_ENTRY_UUID={}\nE:ID_PART_ENTRY_TYPE={}\n",
                    crate::fs::gpt::guid_string(&e.part_guid),
                    crate::fs::gpt::guid_string(&e.type_guid)
                ));
                // wave13 G13C: encoded as udev's blkid builtin does (UDisks decodes it), and
                // left out when it is only a partitioning tool's default name for the type
                // and the file system has no label: Solid then names the volume by the
                // drive ("<size> Internal Drive (<model>)"), not "Basic data partition"
                let label_set = f.as_ref().is_some_and(|f| !f.label.is_empty());
                if !e.name.is_empty() && (label_set || !super::udev_names::generic_part_name(&e.name)) {
                    rec.push_str(&alloc::format!("E:ID_PART_ENTRY_NAME={}\n", super::udev_names::encode(&e.name)));
                }
            } else {
                rec.push_str(&alloc::format!("E:ID_PART_ENTRY_SCHEME=dos\nE:ID_PART_ENTRY_TYPE=0x{:x}\n", e.mbr_type));
            }
        }
        rec.push_str(&alloc::format!(
            "E:ID_PART_ENTRY_NUMBER={}\nE:ID_PART_ENTRY_OFFSET={}\nE:ID_PART_ENTRY_SIZE={}\nE:ID_PART_ENTRY_DISK=8:{}\n",
            p.number,
            p.start / 512,
            p.len / 512,
            minor
        ));
        if let Some(f) = f {
            push_fs(&mut rec, f);
        }
        rec.push_str("G:systemd\nQ:systemd\nV:1\n");
        out.push(BlockNode { devpath: alloc::format!("{}/{}", &blk["/sys".len()..], pname), name: pname, minor: pminor, devtype: "partition", uevent: ue, db: rec });
    }
    out
}

/// The `ID_FS_*` lines of a file system.
fn push_fs(rec: &mut String, f: &FsInfo) {
    // (w20-k: an encrypted container's usage is "crypto")
    rec.push_str(&alloc::format!("E:ID_FS_TYPE={}\nE:ID_FS_USAGE={}\nE:ID_FS_VERSION={}\n", f.ty, super::fsprobe::usage(f.ty), f.version));
    if !f.uuid.is_empty() {
        rec.push_str(&alloc::format!("E:ID_FS_UUID={}\nE:ID_FS_UUID_ENC={}\n", f.uuid, f.uuid));
    }
    if !f.label.is_empty() {
        // (wave13 G13C: the _ENC form encoded as udev's, not the raw label)
        rec.push_str(&alloc::format!("E:ID_FS_LABEL={}\nE:ID_FS_LABEL_ENC={}\n", udev_safe(&f.label), super::udev_names::encode(&f.label)));
    }
}
// wave16 GM end

/// wave17 GB: the `proc_name` of a SCSI disk's host (`/sys/class/scsi_host/hostN/proc_name`):
/// `usb-storage` for a USB disk; for the others the disk controller's driver as Linux names it
/// (`ahci` when there is an AHCI controller, as on the NUC, else `ata_piix`, the IDE one).
fn scsi_proc_name(usb: bool) -> &'static str {
    if usb {
        "usb-storage\n"
    } else if crate::arch::pci::find_class(0x01, 0x06).is_some() {
        "ahci\n"
    } else {
        "ata_piix\n"
    }
}

/// Writes the block devices: for SCSI disk `sdX` (number `k`, from its name) the SCSI
/// device `/sys/devices/pci0000:00/<controller>/ata<k+1>/host<k>/target<k>:0:0/<k>:0:0:0`
/// (wave16 GM: a USB disk's below its USB interface, `.../usbB/B-P/B-P:1.I/host<k>/...`) with
/// `block/sdX` (and `block/sdX/sdXN` for its partitions) below it, the `/sys/block`,
/// `/sys/class/block` and `/sys/dev/block` links, the `/dev` nodes (group `disk`) and the
/// udev records `/run/udev/data/b8:<minor>`. What a previous boot, a partition table or an
/// unplugged disk left that no longer exists is removed.
fn block_tree(t: &mut Tree, s: &mut ZfsServer, usec: u64, facts: &[(crate::fs::blockdev::Disk, Vec<Option<FsInfo>>)]) -> Result<(), i64> {
    use crate::fs::blockdev::sd_index;
    let disk_gid = group_id(s, t.root, "disk", 6);
    let slot = disk_controller_slot();
    let ctrl = alloc::format!("/sys/devices/pci0000:00/{}", slot);
    let live = |d: &crate::fs::blockdev::Disk| !d.gone;
    let names: Vec<String> = facts.iter().filter(|(d, _)| live(d)).map(|(d, _)| d.name.clone()).collect();
    let mut nodes: Vec<String> = Vec::new();
    for (d, _) in facts.iter().filter(|(d, _)| live(d)) {
        nodes.push(d.name.clone());
        for p in &d.parts {
            nodes.push(crate::fs::blockdev::part_name(&d.name, p.number as u32)); // wave15 GE: nvme0n1p1, not nvme0n11
        }
    }
    let minors: Vec<String> = facts.iter().filter(|(d, _)| live(d) && d.nvme.is_none()).flat_map(|(d, _)| {
        let k = sd_index(&d.name).unwrap_or(0);
        core::iter::once(alloc::format!("8:{}", k * 16)).chain(d.parts.iter().map(move |p| alloc::format!("8:{}", k * 16 + p.number as usize)))
    }).collect();
    // ATA places in use (the USB disks are below their USB interfaces)
    let atas: Vec<String> = facts
        .iter()
        .filter(|(d, _)| live(d) && d.nvme.is_none() && d.endpoint != crate::ipc::protocol::ENDPOINT_USB_DISK)
        .map(|(d, _)| alloc::format!("ata{}", sd_index(&d.name).unwrap_or(0) + 1))
        .collect();
    // wave15 GE: the NVMe namespaces (`nvme0n1`, `nvme0n1p1`) and the controller
    nvme_tree(t, s, usec, facts, disk_gid)?;
    // What no longer exists
    let is_sd = |n: &str| n.len() >= 3 && n.starts_with("sd") && n.as_bytes()[2].is_ascii_lowercase();
    remove_stale(t, s, "/dev", &|n| is_sd(n) && !nodes.iter().any(|x| x == n))?;
    // (w20-k: the device-mapper's dm-N entries are its own, `dm_write`/`dm_unwrite`)
    remove_stale(t, s, "/sys/block", &|n| !n.starts_with("dm-") && !names.iter().any(|x| x == n))?;
    remove_stale(t, s, "/sys/class/block", &|n| !n.starts_with("dm-") && !nodes.iter().any(|x| x == n))?;
    remove_stale(t, s, "/sys/dev/block", &|n| n.starts_with("8:") && !minors.iter().any(|x| x == n))?;
    remove_stale(t, s, "/run/udev/data", &|n| n.starts_with("b8:") && !minors.iter().any(|x| &x[..] == &n[1..]))?;
    remove_stale(t, s, &ctrl, &|n| n.starts_with("ata") && n[3..].parse::<usize>().is_ok() && !atas.iter().any(|x| x == n))?;
    // wave17 GB: the SCSI bus and host class links of the live SCSI disks (lsblk's TRAN)
    let hosts: Vec<usize> = facts.iter().filter(|(d, _)| live(d) && d.nvme.is_none()).map(|(d, _)| sd_index(&d.name).unwrap_or(0)).collect();
    remove_stale(t, s, "/sys/bus/scsi/devices", &|n| !hosts.iter().any(|k| n == alloc::format!("{}:0:0:0", k)))?;
    remove_stale(t, s, "/sys/class/scsi_host", &|n| !hosts.iter().any(|k| n == alloc::format!("host{}", k)))?;

    if !atas.is_empty() {
        t.file(s, &alloc::format!("{}/uevent", ctrl), "DRIVER=ahci\n")?;
        t.link(s, &alloc::format!("{}/subsystem", ctrl), "../../../bus/pci")?;
    }
    t.dir(s, "/sys/class/block")?;
    t.dir(s, "/sys/dev/block")?;
    for (d, fs) in facts.iter() {
        if d.nvme.is_some() || d.gone {
            continue; // wave15 GE: nvme_tree; wave16 GM: unplugged
        }
        let k = sd_index(&d.name).unwrap_or(0);
        let (dev, _, _, usb_attrs) = sd_place(k, d, &slot);
        let host = String::from(dev.rsplitn(3, '/').nth(2).unwrap_or(""));
        let target = String::from(dev.rsplitn(2, '/').nth(1).unwrap_or(""));
        let blk = alloc::format!("{}/block/{}", dev, d.name);
        let rel = &blk["/sys/".len()..];
        if usb_attrs.is_none() {
            t.file(s, &alloc::format!("{}/uevent", host.rsplitn(2, '/').nth(1).unwrap_or("")), "")?;
        }
        t.file(s, &alloc::format!("{}/uevent", host), "DEVTYPE=scsi_host\n")?;
        t.file(s, &alloc::format!("{}/uevent", target), "DEVTYPE=scsi_target\n")?;
        // wave17 GB: lsblk's TRAN column: "usb" when the SCSI device's path under
        // /sys/bus/scsi/devices goes through a USB device, "sata"/"ata" from the host's
        // proc_name (/sys/class/scsi_host), as util-linux's sysfs_blkdev_scsi_* read them
        let proc_name = scsi_proc_name(usb_attrs.is_some());
        t.file(s, &alloc::format!("{}/proc_name", host), proc_name)?;
        t.link(s, &alloc::format!("/sys/bus/scsi/devices/{}:0:0:0", k), &alloc::format!("../../../{}", &dev["/sys/".len()..]))?;
        t.link(s, &alloc::format!("/sys/class/scsi_host/host{}", k), &alloc::format!("../../{}", &host["/sys/".len()..]))?;
        t.file(s, &alloc::format!("{}/uevent", dev), "DEVTYPE=scsi_device\nDRIVER=sd\nMODALIAS=scsi:t-0x00\n")?;
        let up_dev = "../".repeat(dev["/sys/".len()..].split('/').count());
        t.link(s, &alloc::format!("{}/subsystem", dev), &alloc::format!("{}bus/scsi", up_dev))?;
        let model = if d.model.is_empty() { "Disk" } else { &d.model };
        let (vendor, product, rev) = match &usb_attrs {
            // wave16 GM: a USB disk's INQUIRY fields (udisks names the drive by them)
            Some(a) => {
                let mut it = a.split('|');
                (String::from(it.next().unwrap_or("")), String::from(it.next().unwrap_or("")), String::from(it.next().unwrap_or("")))
            }
            None => (String::from("ATA     \n"), alloc::format!("{}\n", model), String::from("1.0\n")),
        };
        for (f, v) in [
            ("model", product),
            ("vendor", vendor),
            ("rev", rev),
            ("type", String::from("0\n")),
            ("state", String::from("running\n")),
            ("device_blocked", String::from("0\n")),
            ("queue_depth", String::from("32\n")),
        ] {
            t.file(s, &alloc::format!("{}/{}", dev, f), &v)?;
        }
        let views = sd_nodes(d, fs, usec, &slot);
        let minor = views[0].minor;
        let sectors = d.bytes / 512;
        let ssz = d.sector_size;
        let disc = crate::fs::blockdev::discard_max_of_id(d.id); // w31-s
        t.file(s, &alloc::format!("{}/uevent", blk), &views[0].uevent)?;
        for (f, v) in [
            ("dev", alloc::format!("8:{}\n", minor)),
            ("size", alloc::format!("{}\n", sectors)),
            ("ro", String::from("0\n")),
            ("removable", alloc::format!("{}\n", d.removable as u8)),
            ("range", String::from("16\n")),
            ("ext_range", String::from("256\n")),
            ("capability", String::from(if d.removable { "1\n" } else { "0\n" })),
            ("hidden", String::from("0\n")),
            ("alignment_offset", String::from("0\n")),
            ("discard_alignment", String::from("0\n")),
            ("diskseq", alloc::format!("{}\n", d.id)),
            ("events", String::from(if d.removable { "media_change\n" } else { "\n" })),
            ("events_async", String::from("\n")),
            ("events_poll_msecs", String::from("-1\n")),
            ("stat", String::from("       0        0        0        0        0        0        0        0        0        0        0        0        0        0        0        0        0\n")),
            ("inflight", String::from("       0        0\n")),
            ("queue/logical_block_size", alloc::format!("{}\n", ssz)),
            ("queue/physical_block_size", alloc::format!("{}\n", ssz.max(4096))),
            ("queue/hw_sector_size", alloc::format!("{}\n", ssz)),
            ("queue/minimum_io_size", alloc::format!("{}\n", ssz.max(4096))),
            ("queue/optimal_io_size", String::from("0\n")),
            ("queue/rotational", String::from("0\n")),
            ("queue/read_ahead_kb", String::from("128\n")),
            ("queue/max_sectors_kb", String::from(if usb_attrs.is_some() { "120\n" } else { "256\n" })),
            ("queue/max_hw_sectors_kb", String::from(if usb_attrs.is_some() { "120\n" } else { "256\n" })),
            // w31-s: a disk that takes discards (TRIM, UNMAP) says so, as Linux does
            ("queue/discard_granularity", String::from(if disc > 0 { "4096\n" } else { "0\n" })),
            ("queue/discard_max_bytes", alloc::format!("{}\n", disc)),
            ("queue/discard_max_hw_bytes", alloc::format!("{}\n", disc)),
            ("queue/discard_zeroes_data", String::from("0\n")),
            ("queue/zoned", String::from("none\n")),
            ("queue/nr_requests", String::from("64\n")),
            ("queue/scheduler", String::from("[none]\n")),
            ("queue/add_random", String::from("0\n")),
            ("queue/dax", String::from("0\n")),
            ("queue/write_cache", String::from("write back\n")),
        ] {
            t.file(s, &alloc::format!("{}/{}", blk, f), &v)?;
        }
        let up = "../".repeat(rel.split('/').count());
        t.link(s, &alloc::format!("{}/subsystem", blk), &alloc::format!("{}class/block", up))?;
        t.link(s, &alloc::format!("{}/device", blk), &alloc::format!("../../../{}:0:0:0", k))?;
        t.link(s, &alloc::format!("/sys/block/{}", d.name), &alloc::format!("../{}", rel))?;
        t.link(s, &alloc::format!("/sys/class/block/{}", d.name), &alloc::format!("../../{}", rel))?;
        t.link(s, &alloc::format!("/sys/dev/block/8:{}", minor), &alloc::format!("../../{}", rel))?;
        let idx = crate::fs::blockdev::by_ordinal(false, k).unwrap_or(k);
        t.block_node(s, &alloc::format!("/dev/{}", d.name), super::blockdev::rdev(idx, 0), disk_gid)?;
        // Partitions of the table no longer there
        let parts: Vec<String> = d.parts.iter().map(|p| alloc::format!("{}{}", d.name, p.number)).collect();
        remove_stale(t, s, &blk, &|n| is_sd(n) && !parts.iter().any(|x| x == n))?;
        t.file(s, &alloc::format!("/run/udev/data/b8:{}", minor), &views[0].db)?;
        for (p, v) in d.parts.iter().zip(views.iter().skip(1)) {
            let pdir = alloc::format!("/sys{}", v.devpath);
            let prel = &pdir["/sys/".len()..];
            t.file(s, &alloc::format!("{}/uevent", pdir), &v.uevent)?;
            for (f, val) in [
                ("dev", alloc::format!("8:{}\n", v.minor)),
                ("partition", alloc::format!("{}\n", p.number)),
                ("start", alloc::format!("{}\n", p.start / 512)),
                ("size", alloc::format!("{}\n", p.len / 512)),
                ("ro", String::from("0\n")),
                ("alignment_offset", String::from("0\n")),
                ("discard_alignment", String::from("0\n")),
                ("stat", String::from("       0        0        0        0        0        0        0        0        0        0        0        0        0        0        0        0        0\n")),
                ("inflight", String::from("       0        0\n")),
            ] {
                t.file(s, &alloc::format!("{}/{}", pdir, f), &val)?;
            }
            t.link(s, &alloc::format!("{}/subsystem", pdir), &alloc::format!("../{}class/block", up))?;
            t.link(s, &alloc::format!("/sys/class/block/{}", v.name), &alloc::format!("../../{}", prel))?;
            t.link(s, &alloc::format!("/sys/dev/block/8:{}", v.minor), &alloc::format!("../../{}", prel))?;
            t.block_node(s, &alloc::format!("/dev/{}", v.name), super::blockdev::rdev(idx, p.number), disk_gid)?;
            t.file(s, &alloc::format!("/run/udev/data/b8:{}", v.minor), &v.db)?;
        }
    }
    Ok(())
}

// wave15 GE begin
/// The NVMe controller and its namespaces, as Linux's nvme driver shows them (what
/// `nvme list`, `smartctl --scan`, `lsblk` and udisks read):
/// `/sys/devices/pci0000:00/<slot>/nvme/nvme0` (the controller: `dev` 241:0, `model`,
/// `serial`, `firmware_rev`, `transport`, `address`, `cntlid`, `state`, ...) with
/// `nvme0nN` (block 259:16k) and its partitions `nvme0nNpM` below it; `/sys/class/nvme`,
/// `/sys/class/nvme-subsystem/nvme-subsys0`, `/sys/block`, `/sys/class/block`,
/// `/sys/dev/{block,char}` links; `/dev/nvme0` (root only) and the block nodes (group
/// `disk`); udev records `b259:<minor>`. What no longer exists is removed.
fn nvme_tree(t: &mut Tree, s: &mut ZfsServer, usec: u64, facts: &[(crate::fs::blockdev::Disk, Vec<Option<FsInfo>>)], disk_gid: u32) -> Result<(), i64> {
    use crate::fs::blockdev::part_name;
    let nv: Vec<(usize, &crate::fs::blockdev::Disk, &Vec<Option<FsInfo>>)> = facts.iter().enumerate().filter(|(_, (d, _))| d.nvme.is_some()).map(|(i, (d, f))| (i, d, f)).collect();
    let mut nodes: Vec<String> = Vec::new();
    let mut minors: Vec<String> = Vec::new();
    for (k, (_, d, _)) in nv.iter().enumerate() {
        nodes.push(d.name.clone());
        minors.push(alloc::format!("259:{}", k * 16));
        for p in &d.parts {
            nodes.push(part_name(&d.name, p.number));
            minors.push(alloc::format!("259:{}", k * 16 + p.number as usize));
        }
    }
    let is_nvme = |n: &str| n.starts_with("nvme") && n.len() > 4 && n.as_bytes()[4].is_ascii_digit();
    remove_stale(t, s, "/dev", &|n| is_nvme(n) && n != "nvme0" && !nodes.iter().any(|x| x == n))?;
    remove_stale(t, s, "/sys/dev/block", &|n| n.starts_with("259:") && !minors.iter().any(|x| x == n))?;
    remove_stale(t, s, "/run/udev/data", &|n| n.starts_with("b259:") && !minors.iter().any(|x| &x[..] == &n[1..]))?;
    let Some((_, first, _)) = nv.first() else {
        remove_stale(t, s, "/dev", &|n| n == "nvme0")?;
        remove_stale(t, s, "/sys/class/nvme", &|_| true)?;
        remove_stale(t, s, "/sys/class/nvme-subsystem", &|_| true)?;
        return Ok(());
    };
    let f = first.nvme.clone().unwrap_or_default();
    let slot = crate::arch::pci::find_all_class(0x01, 0x08)
        .into_iter()
        .find(|d| crate::arch::pci::pci_read_u8(d.bus, d.device, d.function, 0x09) == 0x02)
        .map_or_else(|| String::from("0000:00:04.0"), |d| alloc::format!("0000:{:02x}:{:02x}.{}", d.bus, d.device, d.function));
    let pci = alloc::format!("/sys/devices/pci0000:00/{}", slot);
    let ctrl = alloc::format!("{}/nvme/nvme0", pci);
    let crel = &ctrl["/sys/".len()..];
    let model = if first.model.is_empty() { String::from("NVMe disk") } else { first.model.clone() };
    let nqn = alloc::format!("nqn.2014.08.org.nvmexpress:{:04x}{:04x}{}{}", f.vid, f.vid, f.serial, model);
    t.file(s, &alloc::format!("{}/uevent", pci), "DRIVER=nvme\n")?;
    t.dir(s, "/sys/bus/pci/slots")?; // (libnvme looks for the slot names there; none)
    t.link(s, &alloc::format!("{}/subsystem", pci), "../../../bus/pci")?;
    t.file(s, &alloc::format!("{}/uevent", ctrl), "MAJOR=241\nMINOR=0\nDEVNAME=nvme0\nNVME_TRTYPE=pcie\n")?;
    for (name, v) in [
        ("dev", String::from("241:0\n")),
        ("model", alloc::format!("{}\n", model)),
        ("serial", alloc::format!("{}\n", f.serial)),
        ("firmware_rev", alloc::format!("{}\n", f.firmware)),
        ("transport", String::from("pcie\n")),
        ("address", alloc::format!("{}\n", slot)),
        ("cntlid", alloc::format!("{}\n", f.cntlid)),
        ("state", String::from("live\n")),
        ("numa_node", String::from("-1\n")),
        ("subsysnqn", alloc::format!("{}\n", nqn)),
        ("queue_count", String::from("2\n")),
        ("sqsize", String::from("63\n")),
        ("kato", String::from("0\n")),
        ("cntrltype", String::from("io\n")),
        ("dctype", String::from("none\n")),
    ] {
        t.file(s, &alloc::format!("{}/{}", ctrl, name), &v)?;
    }
    t.link(s, &alloc::format!("{}/device", ctrl), &alloc::format!("../../../{}", slot))?;
    t.link(s, &alloc::format!("{}/subsystem", ctrl), "../../../../../class/nvme")?;
    t.link(s, "/sys/class/nvme/nvme0", &alloc::format!("../../{}", crel))?;
    t.link(s, "/sys/dev/char/241:0", &alloc::format!("../../{}", crel))?;
    t.node_mode(s, "/dev/nvme0", super::chardev::makedev(super::blockdev::NVME_CHR_MAJOR, 0), 0, 0o600)?;
    // The subsystem (one controller): libnvme lists namespaces through it
    let subsys = "/sys/devices/virtual/nvme-subsystem/nvme-subsys0";
    for (name, v) in [
        ("subsysnqn", alloc::format!("{}\n", nqn)),
        ("model", alloc::format!("{}\n", model)),
        ("serial", alloc::format!("{}\n", f.serial)),
        ("firmware_rev", alloc::format!("{}\n", f.firmware)),
        ("subsystype", String::from("nvm\n")),
        ("iopolicy", String::from("numa\n")),
        ("uevent", String::from("NVME_SUBSYS=1\n")),
    ] {
        t.file(s, &alloc::format!("{}/{}", subsys, name), &v)?;
    }
    t.link(s, &alloc::format!("{}/nvme0", subsys), &alloc::format!("../../../../{}", crel))?;
    t.link(s, "/sys/class/nvme-subsystem/nvme-subsys0", "../../devices/virtual/nvme-subsystem/nvme-subsys0")?;
    let path_id = alloc::format!("pci-{}-nvme-1", slot);
    for (k, (_, d, fs)) in nv.iter().enumerate() {
        let nf = d.nvme.clone().unwrap_or_default();
        let blk = alloc::format!("{}/{}", ctrl, d.name);
        let rel = &blk["/sys/".len()..];
        let minor = k * 16;
        let ssz = d.sector_size;
        t.file(s, &alloc::format!("{}/uevent", blk), &alloc::format!("MAJOR=259\nMINOR={}\nDEVNAME={}\nDEVTYPE=disk\nDISKSEQ={}\n", minor, d.name, 100 + k))?;
        let wwid = alloc::format!("nvme.{:04x}-{}-{}-{:08x}", nf.vid, hex(&nf.serial), hex(&model), nf.nsid);
        for (name, v) in [
            ("dev", alloc::format!("259:{}\n", minor)),
            ("size", alloc::format!("{}\n", d.bytes / 512)),
            ("nsid", alloc::format!("{}\n", nf.nsid)),
            ("wwid", alloc::format!("{}\n", wwid)),
            ("ro", String::from("0\n")),
            ("removable", String::from("0\n")),
            ("range", String::from("0\n")),
            ("ext_range", String::from("256\n")),
            ("capability", String::from("0\n")),
            ("hidden", String::from("0\n")),
            ("alignment_offset", String::from("0\n")),
            ("discard_alignment", String::from("0\n")),
            ("diskseq", alloc::format!("{}\n", 100 + k)),
            ("stat", String::from("       0        0        0        0        0        0        0        0        0        0        0        0        0        0        0        0        0\n")),
            ("inflight", String::from("       0        0\n")),
            ("queue/logical_block_size", alloc::format!("{}\n", ssz)),
            ("queue/physical_block_size", alloc::format!("{}\n", ssz)),
            ("queue/hw_sector_size", alloc::format!("{}\n", ssz)),
            ("queue/minimum_io_size", alloc::format!("{}\n", ssz)),
            ("queue/optimal_io_size", String::from("0\n")),
            ("queue/rotational", String::from("0\n")),
            ("queue/read_ahead_kb", String::from("128\n")),
            ("queue/max_sectors_kb", String::from("256\n")),
            ("queue/max_hw_sectors_kb", String::from("256\n")),
            ("queue/discard_granularity", String::from("0\n")),
            ("queue/discard_max_bytes", String::from("0\n")),
            ("queue/zoned", String::from("none\n")),
            ("queue/nr_requests", String::from("64\n")),
            ("queue/scheduler", String::from("[none]\n")),
            ("queue/write_cache", String::from("write back\n")),
        ] {
            t.file(s, &alloc::format!("{}/{}", blk, name), &v)?;
        }
        let up = "../".repeat(rel.split('/').count());
        t.link(s, &alloc::format!("{}/subsystem", blk), &alloc::format!("{}class/block", up))?;
        t.link(s, &alloc::format!("{}/device", blk), "../../nvme0")?;
        t.link(s, &alloc::format!("/sys/block/{}", d.name), &alloc::format!("../{}", rel))?;
        t.link(s, &alloc::format!("/sys/class/block/{}", d.name), &alloc::format!("../../{}", rel))?;
        t.link(s, &alloc::format!("/sys/dev/block/259:{}", minor), &alloc::format!("../../{}", rel))?;
        t.link(s, &alloc::format!("{}/{}", subsys, d.name), &alloc::format!("../../../../{}", rel))?;
        t.block_node(s, &alloc::format!("/dev/{}", d.name), makedev(259, minor as u64), disk_gid)?;
        let parts: Vec<String> = d.parts.iter().map(|p| part_name(&d.name, p.number)).collect();
        remove_stale(t, s, &blk, &|n| n.starts_with(&d.name[..]) && n.len() > d.name.len() && !parts.iter().any(|x| x == n))?;
        let ignore = if d.pool.is_some() { "E:UDISKS_IGNORE=1\nE:UDISKS_SYSTEM=1\n" } else { "" };
        let id_model = udev_safe(&model);
        let mut rec = alloc::format!(
            "I:{}\nE:ID_TYPE=disk\nE:ID_MODEL={}\nE:ID_SERIAL={}_{}\nE:ID_SERIAL_SHORT={}\nE:ID_WWN={}\nE:ID_NSID={}\nE:ID_PATH={}\nE:ID_PATH_TAG={}\n{}",
            usec,
            id_model,
            id_model,
            udev_safe(&nf.serial),
            udev_safe(&nf.serial),
            wwid,
            nf.nsid,
            path_id,
            path_id.replace([':', '.'], "_"),
            ignore
        );
        if let Some((kind, guid)) = d.table {
            match kind {
                crate::fs::gpt::Kind::Gpt => rec.push_str(&alloc::format!("E:ID_PART_TABLE_TYPE=gpt\nE:ID_PART_TABLE_UUID={}\n", crate::fs::gpt::guid_string(&guid))),
                crate::fs::gpt::Kind::Mbr => rec.push_str(&alloc::format!("E:ID_PART_TABLE_TYPE=dos\nE:ID_PART_TABLE_UUID={:08x}\n", u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]))),
            }
        }
        rec.push_str("G:systemd\nQ:systemd\nV:1\n");
        t.file(s, &alloc::format!("/run/udev/data/b259:{}", minor), &rec)?;
        for (p, fsi) in d.parts.iter().zip(fs.iter()) {
            let pname = part_name(&d.name, p.number);
            let pdir = alloc::format!("{}/{}", blk, pname);
            let prel = &pdir["/sys/".len()..];
            let pminor = minor + p.number as usize;
            t.file(s, &alloc::format!("{}/uevent", pdir), &alloc::format!("MAJOR=259\nMINOR={}\nDEVNAME={}\nDEVTYPE=partition\nDISKSEQ={}\nPARTN={}\n", pminor, pname, 100 + k, p.number))?;
            for (name, v) in [
                ("dev", alloc::format!("259:{}\n", pminor)),
                ("partition", alloc::format!("{}\n", p.number)),
                ("start", alloc::format!("{}\n", p.start / 512)),
                ("size", alloc::format!("{}\n", p.len / 512)),
                ("ro", String::from("0\n")),
                ("alignment_offset", String::from("0\n")),
                ("discard_alignment", String::from("0\n")),
                ("stat", String::from("       0        0        0        0        0        0        0        0        0        0        0        0        0        0        0        0        0\n")),
                ("inflight", String::from("       0        0\n")),
            ] {
                t.file(s, &alloc::format!("{}/{}", pdir, name), &v)?;
            }
            t.link(s, &alloc::format!("{}/subsystem", pdir), &alloc::format!("../{}class/block", up))?;
            t.link(s, &alloc::format!("/sys/class/block/{}", pname), &alloc::format!("../../{}", prel))?;
            t.link(s, &alloc::format!("/sys/dev/block/259:{}", pminor), &alloc::format!("../../{}", prel))?;
            t.block_node(s, &alloc::format!("/dev/{}", pname), makedev(259, pminor as u64), disk_gid)?;
            let mut rec = alloc::format!("I:{}\nE:ID_PATH={}-part{}\n{}", usec, path_id, p.number, ignore);
            if let (Some(e), Some((crate::fs::gpt::Kind::Gpt, _))) = (&p.entry, d.table) {
                rec.push_str(&alloc::format!(
                    "E:ID_PART_ENTRY_SCHEME=gpt\nE:ID_PART_ENTRY_UUID={}\nE:ID_PART_ENTRY_TYPE={}\n",
                    crate::fs::gpt::guid_string(&e.part_guid),
                    crate::fs::gpt::guid_string(&e.type_guid)
                ));
            }
            rec.push_str(&alloc::format!("E:ID_PART_ENTRY_NUMBER={}\nE:ID_PART_ENTRY_OFFSET={}\nE:ID_PART_ENTRY_SIZE={}\nE:ID_PART_ENTRY_DISK=259:{}\n", p.number, p.start / 512, p.len / 512, minor));
            if let Some(fi) = fsi {
                rec.push_str(&alloc::format!("E:ID_FS_TYPE={}\nE:ID_FS_USAGE={}\nE:ID_FS_VERSION={}\n", fi.ty, super::fsprobe::usage(fi.ty), fi.version)); // w31-s: crypto for LUKS/BitLocker
                if !fi.uuid.is_empty() {
                    rec.push_str(&alloc::format!("E:ID_FS_UUID={}\nE:ID_FS_UUID_ENC={}\n", fi.uuid, fi.uuid));
                }
            }
            rec.push_str("G:systemd\nQ:systemd\nV:1\n");
            t.file(s, &alloc::format!("/run/udev/data/b259:{}", pminor), &rec)?;
        }
    }
    Ok(())
}

/// `text` as hex digits (Linux's NVMe `wwid` form).
fn hex(text: &str) -> String {
    text.bytes().map(|b| alloc::format!("{:02x}", b)).collect()
}

/// `makedev` for the NVMe nodes.
fn makedev(major: u64, minor: u64) -> u64 {
    super::chardev::makedev(major, minor)
}
// wave15 GE end

/// `/run/hydra/live` (the live session), `/run/hydra/setup.conf` (first-boot settings,
/// readable by root only) and `/run/hydra/boot-disk` (the disk holding the pool, e.g.
/// `sda`): from the boot volume, see [`crate::arch::bootdisk`]. Absent when not so.
fn boot_flag_files(t: &mut Tree, s: &mut ZfsServer, facts: &[(crate::fs::blockdev::Disk, Vec<Option<FsInfo>>)]) -> Result<(), i64> {
    let info = crate::arch::bootdisk::info();
    let boot_disk = facts.iter().find(|(d, _)| d.pool.is_some() && !d.gone).map(|(d, _)| alloc::format!("{}
", d.name));
    // wave11 GH: /run/hydra/nettest with the boot word nettest (hydra-live-setup then runs
    // hydra-nettest a minute after the session starts)
    let nettest = crate::arch::bootopts::say(&[b"nettest"]).then(|| b"1\n".to_vec());
    let wanted: [(&str, Option<Vec<u8>>, u32); 5] = [
        ("nettest", nettest, 0o644),
        ("live", info.live.then(|| b"1
".to_vec()), 0o644),
        ("setup.conf", info.setup_conf.clone(), 0o600),
        ("boot-disk", boot_disk.map(|n| n.into_bytes()), 0o644),
        // wave15 GR: the live session copied into RAM (mode, state, whether the stick may go)
        ("toram", crate::fs::toram::run_file(), 0o644),
    ];
    for (name, content, perm) in wanted {
        let path = alloc::format!("/run/hydra/{}", name);
        match content {
            // (w25-l review: the toram file whole at once, for the desktop's notice)
            Some(c) if name == "toram" => t.file_bytes_replace(s, &path, &c, perm)?,
            Some(c) => t.file_bytes(s, &path, &c, perm)?,
            None => {
                if let Some(dir) = lookup_path(s, t.root, "/run/hydra") {
                    remove_all(t, s, dir, name)?;
                }
            }
        }
    }
    Ok(())
}

/// `/sys/firmware/efi`: the firmware's bitness and the variables as efivarfs files (see
/// [`super::efivars`]); stale variable files are removed.
fn efivars_tree(t: &mut Tree, s: &mut ZfsServer, vars: Option<&[(String, Vec<u8>)]>) -> Result<(), i64> {
    t.file(s, "/sys/firmware/efi/fw_platform_size", "64
")?;
    let Some(vars) = vars else { return Ok(()) };
    let dir = t.dir(s, super::efivars::DIR)?;
    super::efivars::DIR_INO.store(dir, core::sync::atomic::Ordering::Relaxed);
    remove_stale(t, s, super::efivars::DIR, &|n| !vars.iter().any(|(v, _)| v == n))?;
    for (name, content) in vars {
        t.file_bytes(s, &alloc::format!("{}/{}", super::efivars::DIR, name), content, 0o644)?;
    }
    Ok(())
}

// w24-t begin: the Bluetooth adapter (Bluetooth step 1)
/// `/dev/rfkill` (always: programs open it to learn that there is no switch). 24-T review 1
/// (M4): mode 0664, root's, so only root (and processes it gives the file to) may switch
/// radios; as on Ubuntu (udev's `uaccess` tag on rfkill) the user of the active session gets
/// it from hydra-logind (`grant_seat_devices`: the `G:uaccess` record below and the
/// `/sys/dev/char/10:242` link it finds the node by), so the desktop's Bluetooth switch
/// (BluezQt writes `/dev/rfkill`) works for them and for nobody else. Written with the other
/// nodes at every `populate`; after the boot's first one an existing node keeps the owner
/// hydra-logind gave it ([`BOOTED`]), and the Bluetooth tree's refresh never touches it.
fn rfkill_node(t: &mut Tree, s: &mut ZfsServer) -> Result<(), i64> {
    t.node_mode(s, "/dev/rfkill", super::rfkill::RDEV, 0, 0o664)?;
    const MISC: &str = "/sys/devices/virtual/misc/rfkill";
    t.file(s, &alloc::format!("{}/uevent", MISC), "MAJOR=10\nMINOR=242\nDEVNAME=rfkill\n")?;
    t.file(s, &alloc::format!("{}/dev", MISC), "10:242\n")?;
    t.link(s, "/sys/dev/char/10:242", "../../devices/virtual/misc/rfkill")?;
    t.link(s, "/sys/class/misc/rfkill", "../../devices/virtual/misc/rfkill")?;
    t.file(s, "/run/udev/data/c10:242", "I:1000000\nG:uaccess\nQ:uaccess\nV:1\n")?;
    Ok(())
}

// w25-t begin
/// `/dev/uhid` (bluetoothd's HID over GATT makes its LE keyboards and mice there): root's
/// alone, mode 0600, as on Ubuntu.
fn uhid_node(t: &mut Tree, s: &mut ZfsServer) -> Result<(), i64> {
    t.node_mode(s, "/dev/uhid", super::uhid::RDEV, 0, 0o600)?;
    const MISC: &str = "/sys/devices/virtual/misc/uhid";
    t.file(s, &alloc::format!("{}/uevent", MISC), "MAJOR=10\nMINOR=239\nDEVNAME=uhid\n")?;
    t.file(s, &alloc::format!("{}/dev", MISC), "10:239\n")?;
    t.link(s, "/sys/dev/char/10:239", "../../devices/virtual/misc/uhid")?;
    t.link(s, "/sys/class/misc/uhid", "../../devices/virtual/misc/uhid")?;
    Ok(())
}
// w25-t end

// w31-q begin
/// `/dev/ntsync` (Wine's and Proton's NT synchronization objects): mode 0666, as Linux's
/// misc device makes it (every Wine prefix opens it as its user).
fn ntsync_node(t: &mut Tree, s: &mut ZfsServer) -> Result<(), i64> {
    t.node_mode(s, "/dev/ntsync", super::ntsync::RDEV, 0, 0o666)?;
    const MISC: &str = "/sys/devices/virtual/misc/ntsync";
    t.file(s, &alloc::format!("{}/uevent", MISC), "MAJOR=10\nMINOR=125\nDEVNAME=ntsync\n")?;
    t.file(s, &alloc::format!("{}/dev", MISC), "10:125\n")?;
    t.link(s, "/sys/dev/char/10:125", "../../devices/virtual/misc/ntsync")?;
    t.link(s, "/sys/class/misc/ntsync", "../../devices/virtual/misc/ntsync")?;
    Ok(())
}
// w31-q end

// w28-v begin
/// `/dev/net/tun` (10:200, lx-net's): mode 0666 as on Ubuntu (making an interface needs
/// `CAP_NET_ADMIN`; lx-net checks).
fn tun_node(t: &mut Tree, s: &mut ZfsServer) -> Result<(), i64> {
    t.node_mode(s, "/dev/net/tun", super::chardev::makedev(10, 200), 0, 0o666)?;
    const MISC: &str = "/sys/devices/virtual/misc/tun";
    t.file(s, &alloc::format!("{}/uevent", MISC), "MAJOR=10\nMINOR=200\nDEVNAME=net/tun\n")?;
    t.file(s, &alloc::format!("{}/dev", MISC), "10:200\n")?;
    t.link(s, "/sys/dev/char/10:200", "../../devices/virtual/misc/tun")?;
    t.link(s, "/sys/class/misc/tun", "../../devices/virtual/misc/tun")?;
    Ok(())
}
// w28-v end

/// While the Bluetooth service has an adapter: its `hci0` device with its rfkill switch, as
/// Linux's Bluetooth and rfkill classes show them (under `/sys/devices/virtual`, the USB
/// place is not told): `/sys/class/bluetooth/hci0`, `/sys/class/rfkill/rfkill0` (`name`,
/// `type`, `index`, `state`, `soft`, `hard`, `persistent`, `uevent`). Without an adapter
/// they are removed.
fn bt_tree(t: &mut Tree, s: &mut ZfsServer, present: bool, soft: bool) -> Result<(), i64> {
    const HCI: &str = "/sys/devices/virtual/bluetooth/hci0";
    if !present {
        for (dir, name) in [("/sys/class/bluetooth", "hci0"), ("/sys/class/rfkill", "rfkill0"), ("/sys/devices/virtual/bluetooth", "hci0")] {
            if let Some(d) = lookup_path(s, t.root, dir) {
                remove_all(t, s, d, name)?;
            }
        }
        return Ok(());
    }
    t.file(s, &alloc::format!("{}/uevent", HCI), "DEVTYPE=host\n")?;
    t.file(s, &alloc::format!("{}/type", HCI), "USB\n")?;
    let rf = alloc::format!("{}/rfkill0", HCI);
    let state = if soft { "0" } else { "1" };
    for (name, value) in [
        ("name", String::from("hci0\n")),
        ("type", String::from("bluetooth\n")),
        ("index", String::from("0\n")),
        ("state", alloc::format!("{}\n", state)),
        ("soft", alloc::format!("{}\n", soft as u8)),
        ("hard", String::from("0\n")),
        ("hard_block_reasons", String::from("0x0\n")),
        ("persistent", String::from("0\n")),
        ("uevent", alloc::format!("RFKILL_NAME=hci0\nRFKILL_TYPE=bluetooth\nRFKILL_STATE={}\n", state)),
    ] {
        t.file(s, &alloc::format!("{}/{}", rf, name), &value)?;
    }
    t.link(s, "/sys/class/bluetooth/hci0", "../../devices/virtual/bluetooth/hci0")?;
    t.link(s, "/sys/class/rfkill/rfkill0", "../../devices/virtual/bluetooth/hci0/rfkill0")?;
    Ok(())
}

/// Rewrites the Bluetooth entries (the adapter came, went or was blocked; a kernel task of
/// `rfkill.rs`).
#[cfg(target_os = "uefi")]
pub fn refresh_bt_tree(present: bool, soft: bool) {
    let Some(root) = LINUX_ROOT.lock().clone() else { return };
    let Ok(root_ino) = crate::fs::ZfsClient::resolve(0, root.as_bytes(), true) else { return };
    let mut tree = Tree { root: root_ino, changed: false, at: String::new() };
    if let Err(e) = crate::fs::zfs::with_server(|s| bt_tree(&mut tree, s, present, soft)) {
        crate::kprintln!("[devices] rewriting the Bluetooth entries failed at {}: errno {}", tree.at, -e);
    }
}
// w24-t end

// w26-n begin: /sys/class/net
/// The `statistics` files of a network interface (Linux's `netstat_attrs`); linux-server
/// serves the counters the network service keeps (`pseudo::sys::NET_STATS`), the rest read
/// these placeholders' 0.
#[cfg(target_os = "uefi")]
const NET_STAT_FILES: [&str; 24] = [
    "collisions", "multicast", "rx_bytes", "rx_compressed", "rx_crc_errors", "rx_dropped", "rx_errors", "rx_fifo_errors", "rx_frame_errors", "rx_length_errors", "rx_missed_errors", "rx_nohandler",
    "rx_over_errors", "rx_packets", "tx_aborted_errors", "tx_bytes", "tx_carrier_errors", "tx_compressed", "tx_dropped", "tx_errors", "tx_fifo_errors", "tx_heartbeat_errors", "tx_packets", "tx_window_errors",
];

/// The net-sysfs task runs (started once, by `populate`).
#[cfg(target_os = "uefi")]
static NET_TASK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// What `/sys/class/net` shows of an interface (a change rewrites its entries).
#[cfg(target_os = "uefi")]
fn net_sig(i: &crate::net::client::IfEntry) -> (u32, String, u32, u32, [u8; 6]) {
    (i.index, i.name.clone(), i.flags, i.mtu, i.mac)
}

/// Every 3 s: the network service's interfaces; when they changed, their `/sys` entries are
/// written again (interfaces gone are removed). Review 1: only the interfaces whose state
/// changed are written (a Wi-Fi link going up and down rewrites its own few files, those
/// whose content changed); no interface at all (not even `lo`: the service is gone or
/// restarting) in two looks in a row removes them all.
#[cfg(target_os = "uefi")]
fn net_sysfs_task() {
    let mut last: Option<Vec<(u32, String, u32, u32, [u8; 6])>> = None;
    let mut empty = 0u32;
    loop {
        let ifs = crate::net::client::iflist();
        let sig: Vec<_> = ifs.iter().map(net_sig).collect();
        empty = if ifs.is_empty() { empty.saturating_add(1) } else { 0 };
        if (!ifs.is_empty() || empty == 2) && last.as_ref() != Some(&sig) {
            refresh_net_tree(&ifs, last.as_deref());
            last = Some(sig);
        }
        crate::task::sleep_ms(3000);
    }
}

/// Rewrites `/sys/class/net` and `/sys/devices/virtual/net` for interfaces `ifs` (those
/// whose state `before` shows unchanged keep their files).
#[cfg(target_os = "uefi")]
fn refresh_net_tree(ifs: &[crate::net::client::IfEntry], before: Option<&[(u32, String, u32, u32, [u8; 6])]>) {
    let Some(root) = LINUX_ROOT.lock().clone() else { return };
    let Ok(root_ino) = crate::fs::ZfsClient::resolve(0, root.as_bytes(), true) else { return };
    let mut tree = Tree { root: root_ino, changed: false, at: String::new() };
    if let Err(e) = crate::fs::zfs::with_server(|s| net_tree(&mut tree, s, ifs, before.unwrap_or(&[]))) {
        crate::kprintln!("[devices] rewriting /sys/class/net failed at {}: errno {}", tree.at, -e);
    }
}

/// The `/sys` entries of network interfaces `ifs` (Linux's `net_class` attributes; every
/// interface as a virtual device, as for a USB or wireless one the links matter, not where
/// they lead).
#[cfg(target_os = "uefi")]
fn net_tree(t: &mut Tree, s: &mut ZfsServer, ifs: &[crate::net::client::IfEntry], before: &[(u32, String, u32, u32, [u8; 6])]) -> Result<(), i64> {
    const IFF_UP: u32 = 0x1;
    const IFF_LOOPBACK: u32 = 0x8;
    const IFF_RUNNING: u32 = 0x40;
    for dir in ["/sys/class/net", "/sys/devices/virtual/net"] {
        let Some(d) = lookup_path(s, t.root, dir) else { continue };
        let mut gone = Vec::new();
        let mut cookie = 0;
        loop {
            let Ok(entries) = s.readdir(d, cookie, 64) else { break };
            let Some(last) = entries.last() else { break };
            if last.next_cookie == cookie {
                break;
            }
            cookie = last.next_cookie;
            for e in &entries {
                if e.name != b"." && e.name != b".." && !ifs.iter().any(|i| i.name.as_bytes() == &e.name[..]) {
                    gone.push(String::from_utf8_lossy(&e.name).into_owned());
                }
            }
        }
        for n in gone {
            remove_all(t, s, d, &n)?;
        }
    }
    for i in ifs {
        if i.name.is_empty() || i.name.contains('/') || i.name.starts_with('.') {
            continue;
        }
        if before.contains(&net_sig(i)) {
            continue;
        }
        let d = alloc::format!("/sys/devices/virtual/net/{}", i.name);
        let lo = i.flags & IFF_LOOPBACK != 0;
        let mac = |m: &[u8; 6]| alloc::format!("{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}\n", m[0], m[1], m[2], m[3], m[4], m[5]);
        let up = i.flags & IFF_UP != 0;
        let running = up && i.flags & IFF_RUNNING != 0;
        let oper = if lo { "unknown" } else if running { "up" } else { "down" };
        let wlan = i.name.starts_with("wl");
        let uevent = alloc::format!("{}INTERFACE={}\nIFINDEX={}\n", if wlan { "DEVTYPE=wlan\n" } else { "" }, i.name, i.index);
        for (name, value) in [
            ("ifindex", alloc::format!("{}\n", i.index)),
            ("iflink", alloc::format!("{}\n", i.index)),
            ("type", String::from(if lo { "772\n" } else { "1\n" })),
            ("address", mac(&i.mac)),
            ("broadcast", if lo { mac(&[0; 6]) } else { mac(&[0xff; 6]) }),
            ("addr_len", String::from("6\n")),
            ("addr_assign_type", String::from("0\n")),
            ("dev_id", String::from("0x0\n")),
            ("dev_port", String::from("0\n")),
            ("mtu", alloc::format!("{}\n", i.mtu)),
            ("flags", alloc::format!("{:#x}\n", i.flags & 0xFFFF)),
            ("operstate", alloc::format!("{}\n", oper)),
            ("carrier", String::from(if running || lo { "1\n" } else { "0\n" })),
            ("dormant", String::from("0\n")),
            ("tx_queue_len", String::from(if lo { "1000\n" } else { "1000\n" })),
            ("uevent", uevent),
        ] {
            t.file(s, &alloc::format!("{}/{}", d, name), &value)?;
        }
        for st in NET_STAT_FILES {
            t.file(s, &alloc::format!("{}/statistics/{}", d, st), "0\n")?;
        }
        t.link(s, &alloc::format!("/sys/class/net/{}", i.name), &alloc::format!("../../devices/virtual/net/{}", i.name))?;
    }
    Ok(())
}
// w26-n end

// w25-l begin
/// Rewrites `/run/hydra/toram` (the copy into RAM behind the desktop moved on or ended:
/// `fs::toram`'s follower).
#[cfg(target_os = "uefi")]
pub fn refresh_toram() {
    let Some(root) = LINUX_ROOT.lock().clone() else { return };
    let Ok(root_ino) = crate::fs::ZfsClient::resolve(0, root.as_bytes(), true) else { return };
    let Some(content) = crate::fs::toram::run_file() else { return };
    let mut tree = Tree { root: root_ino, changed: false, at: String::new() };
    if let Err(e) = crate::fs::zfs::with_server(|s| tree.file_bytes_replace(s, "/run/hydra/toram", &content, 0o644)) {
        crate::kprintln!("[devices] rewriting /run/hydra/toram failed at {}: errno {}", tree.at, -e);
    }
}
// w25-l end

/// Rewrites the UEFI variable files (after a variable changed).
pub fn refresh_efivars() {
    let Some(root) = LINUX_ROOT.lock().clone() else { return };
    let Ok(root_ino) = crate::fs::ZfsClient::resolve(0, root.as_bytes(), true) else { return };
    let vars = super::efivars::snapshot();
    let mut tree = Tree { root: root_ino, changed: false, at: String::new() };
    if let Err(e) = crate::fs::zfs::with_server(|s| efivars_tree(&mut tree, s, vars.as_deref())) {
        crate::kprintln!("[devices] rewriting the UEFI variables failed at {}: errno {}", tree.at, -e);
    }
}

/// Rewrites the block devices in the Linux root (after `BLKRRPART`/`BLKPG` changed a
/// partition list).
pub fn refresh_block_tree() {
    let Some(root) = LINUX_ROOT.lock().clone() else { return };
    let Ok(root_ino) = crate::fs::ZfsClient::resolve(0, root.as_bytes(), true) else { return };
    let facts = block_facts();
    let mut tree = Tree { root: root_ino, changed: false, at: String::new() };
    let usec = crate::arch::pit::ticks() * 10_000;
    if let Err(e) = crate::fs::zfs::with_server(|s| block_tree(&mut tree, s, usec, &facts)) {
        crate::kprintln!("[devices] rewriting the block devices failed at {}: errno {}", tree.at, -e);
    }
}

// wave16 GM begin
/// The block nodes of disk `idx` (none for an NVMe namespace), from `facts`.
fn nodes_of(facts: &[(crate::fs::blockdev::Disk, Vec<Option<FsInfo>>)], idx: usize, usec: u64) -> Vec<BlockNode> {
    match facts.get(idx) {
        Some((d, fs)) if d.nvme.is_none() => sd_nodes(d, fs, usec, &disk_controller_slot()),
        _ => Vec::new(),
    }
}

/// USB disks plugged in or pulled out (the USB driver's disk generation changed): the disk
/// list is made again (`fs::blockdev::usb_rescan`), the USB and block parts of the device
/// tree rewritten, and "remove" (the pulled disks, partitions first) and "add" (the new
/// ones, the disk first) announced, as udev would after the kernel's events: udisks then
/// shows or drops the drive.
pub fn usb_hotplug() {
    let usec = crate::arch::pit::ticks() * 10_000;
    let Some((added, removed)) = crate::fs::blockdev::usb_rescan() else { return };
    if added.is_empty() && removed.is_empty() {
        return;
    }
    // The pulled disks' records while their USB places are still known (review 2: no
    // reads: the entries keep their partitions; a "remove" needs no file system facts)
    let mut gone = Vec::new();
    for &i in &removed {
        let mut n: Vec<_> = crate::fs::blockdev::disk(i).filter(|d| d.nvme.is_none()).map(|mut d| {
            d.gone = false;
            let fs = alloc::vec![None; d.parts.len().max(1)];
            sd_nodes(&d, &fs, usec, &disk_controller_slot())
        }).unwrap_or_default();
        n.reverse();
        gone.extend(n.iter().map(|b| b.record()));
    }
    super::hwinfo::capture_usb();
    let facts = block_facts();
    if let Some(root) = LINUX_ROOT.lock().clone() {
        if let Ok(root_ino) = crate::fs::ZfsClient::resolve(0, root.as_bytes(), true) {
            let mut tree = Tree { root: root_ino, changed: false, at: String::new() };
            let (usb, usb_stale) = super::hwinfo::usb_part();
            if let Err(e) = crate::fs::zfs::with_server(|s| {
                hwinfo_stale(&mut tree, s, &usb_stale)?;
                hwinfo_tree(&mut tree, s, usb)?;
                block_tree(&mut tree, s, usec, &facts)
            }) {
                crate::kprintln!("[devices] rewriting the USB disks failed at {}: errno {}", tree.at, -e);
            }
        }
    }
    let mut new = Vec::new();
    for &i in &added {
        new.extend(nodes_of(&facts, i, usec).iter().map(|b| b.record()));
    }
    // w19-b: a disk plugged in while udisks2-inhibit's rule exists is ignored by udisks too
    if !new.is_empty() {
        apply_inhibit(&mut new, udisks_inhibited());
    }
    crate::lx::hotplug::announce_now("remove", &gone);
    crate::lx::hotplug::announce_now("add", &new);
}

// w26-d begin
/// The USB part of the device tree written again (USB printers came or went:
/// `usblp::on_signal`'s task, a kernel task holding no lock).
pub fn usb_rewrite() {
    let Some(root) = LINUX_ROOT.lock().clone() else { return };
    let Ok(root_ino) = crate::fs::ZfsClient::resolve(0, root.as_bytes(), true) else { return };
    let mut tree = Tree { root: root_ino, changed: false, at: String::new() };
    let (usb, usb_stale) = super::hwinfo::usb_part();
    if let Err(e) = crate::fs::zfs::with_server(|s| {
        hwinfo_stale(&mut tree, s, &usb_stale)?;
        hwinfo_tree(&mut tree, s, usb)
    }) {
        crate::kprintln!("[devices] rewriting the USB devices failed at {}: errno {}", tree.at, -e);
    }
}
// w26-d end

/// A writer closed disk `idx` (partition `part`, 0: the whole disk): the change task
/// rewrites the block devices' records and announces "change" for it, as udev's `watch`
/// rule does on Linux, so udisks reads the new file system or table. The closing program
/// does not wait (review: reading every disk's file systems, or a USB driver restarting,
/// could hold its close for seconds); closes of one device before the task runs make one
/// announcement.
pub fn written_closed(idx: usize, part: u32) {
    {
        let mut c = CLOSED.lock();
        if !c.contains(&(idx, part)) {
            c.push((idx, part));
        }
    }
    start_change_task();
}

/// Disk `idx` (still the disk `id`) could not empty its write cache now (its USB driver
/// restarting): the change task does it once the driver is back (review 2: SYNCHRONIZE
/// CACHE is not dropped).
pub fn flush_later(idx: usize, id: u64) {
    {
        let mut f = FLUSHES.lock();
        if !f.contains(&(idx, id)) {
            f.push((idx, id));
        }
    }
    start_change_task();
}

/// Devices closed after writing, waiting for the change task: (disk, partition), each once
/// (so at most one per device).
static CLOSED: spin::Mutex<Vec<(usize, u32)>> = spin::Mutex::new(Vec::new());
/// Flushes left to the change task: (disk, id), each once.
static FLUSHES: spin::Mutex<Vec<(usize, u64)>> = spin::Mutex::new(Vec::new());

/// Synthetic uevents waiting at most (a writer of `uevent` files faster than the network
/// service is told `EAGAIN`).
const CHANGES_MAX: usize = 64;

/// "change" for disk `idx` (partition `part`, 0: the whole disk), from the change task.
fn announce_change(idx: usize, part: u32, inhibit: bool) {
    let Some(d) = crate::fs::blockdev::disk(idx) else { return };
    if d.gone || d.nvme.is_some() || LINUX_ROOT.lock().is_none() {
        return;
    }
    let facts = block_facts();
    let usec = crate::arch::pit::ticks() * 10_000;
    let nodes = nodes_of(&facts, idx, usec);
    let mut recs: Vec<_> = nodes.iter().filter(|b| part == 0 || b.name == crate::fs::blockdev::part_name(&d.name, part)).map(|b| b.record()).collect();
    apply_inhibit(&mut recs, inhibit); // w19-b
    if !recs.is_empty() {
        crate::lx::hotplug::announce_now("change", &recs);
    }
}

/// Announcements waiting for the change task, oldest first: (action, records).
static CHANGES: spin::Mutex<Vec<(&'static str, Vec<crate::lx::uevent::DevRecord>)>> = spin::Mutex::new(Vec::new());
static CHANGE_TASK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Queues an `action` announcement of `recs` for the change task (the caller does not wait
/// for the network service); `false` when [`CHANGES_MAX`] wait already.
fn queue_announce(action: &'static str, recs: Vec<crate::lx::uevent::DevRecord>) -> bool {
    {
        let mut q = CHANGES.lock();
        if q.len() >= CHANGES_MAX {
            return false;
        }
        q.push((action, recs));
    }
    start_change_task();
    true
}

fn start_change_task() {
    if !CHANGE_TASK.swap(true, core::sync::atomic::Ordering::AcqRel) {
        crate::task::spawn("uevent-change", change_task, crate::task::TaskPriority::Normal);
    }
}

/// What the change task does: devices closed after writing (their records rewritten once,
/// then "change" for each), then the queued announcements, until nothing waits.
pub fn run_changes() {
    loop {
        let flushes = core::mem::take(&mut *FLUSHES.lock());
        for (idx, id) in flushes {
            if crate::fs::blockdev::alive(idx, id) {
                // wave18 GB: a kernel task holding no lock: queued, not a hand-off
                if let Err(e) = crate::fs::blockdev::queued_io(|| crate::fs::blockdev::flush(idx)) {
                    crate::kprintln!("[devices] disk {}: write cache flush after the driver's restart failed: errno {}", idx, -e);
                }
            }
        }
        let closed = core::mem::take(&mut *CLOSED.lock());
        if !closed.is_empty() {
            refresh_block_tree();
            let inhibit = udisks_inhibited(); // w19-b
            for (idx, part) in closed {
                announce_change(idx, part, inhibit);
            }
            continue;
        }
        let next = {
            let mut q = CHANGES.lock();
            if q.is_empty() { None } else { Some(q.remove(0)) }
        };
        match next {
            Some((action, mut r)) => {
                // w19-b: udisks2-inhibit's rule read again (`udevadm trigger` follows each
                // `udevadm control --reload`; its "change" requests come this way)
                if r.iter().any(|x| x.subsystem == "block") {
                    apply_inhibit(&mut r, udisks_inhibited());
                }
                crate::lx::hotplug::announce_now(action, &r);
            }
            None => break,
        }
    }
}

fn change_task() {
    use core::sync::atomic::Ordering;
    loop {
        run_changes();
        CHANGE_TASK.store(false, Ordering::Release);
        if (CHANGES.lock().is_empty() && CLOSED.lock().is_empty() && FLUSHES.lock().is_empty()) || CHANGE_TASK.swap(true, Ordering::AcqRel) {
            break;
        }
    }
    crate::task::exit();
}

/// A device's `uevent` file in `/sys` opened write-only: what is written asks for an event
/// (udisks' synthetic uevents, `udevadm trigger`), as on Linux, and the file's text stays.
/// Block devices announce it; for the others the write is taken and nothing happens.
/// (udisks writes `change <UUID> UDISKSSERIAL=0` after each mount and waits for the event:
/// written into the file, the device's `MAJOR=`/`MINOR=` were lost and udisks took the
/// mounted stick for gone.)
struct UeventFile {
    /// Below `/sys` (`/devices/.../block/sdb/sdb1`).
    devpath: String,
}

/// Opens `abs` (`/sys/.../uevent`, an existing file) for writing: the caller needs
/// `CAP_DAC_OVERRIDE` (the file is root's, mode 0644).
pub fn uevent_file(abs: &str) -> Result<alloc::sync::Arc<dyn super::chardev::CharDevice>, i64> {
    let may = crate::task::with_current_task_mut(|t| t.caps.effective & (1 << 1) != 0 && !t.caps.in_userns).unwrap_or(false);
    if !may {
        return Err(-13);
    }
    let devpath = abs.strip_prefix("/sys").and_then(|p| p.strip_suffix("/uevent")).unwrap_or("");
    Ok(alloc::sync::Arc::new(UeventFile { devpath: String::from(devpath) }))
}

// w23-u begin: a USB device's `remove` (udisks2's PowerOff)
/// The `remove` file of a USB device directory opened for writing (`abs` its path; root's
/// file, as on Linux: `CAP_DAC_OVERRIDE` outside a user namespace, else `EACCES`).
pub fn remove_file(abs: &str) -> Result<alloc::sync::Arc<dyn super::chardev::CharDevice>, i64> {
    let may = crate::task::with_current_task_mut(|t| t.caps.effective & (1 << 1) != 0 && !t.caps.in_userns).unwrap_or(false);
    if !may {
        return Err(-13);
    }
    let dir = abs.strip_suffix("/remove").unwrap_or("");
    Ok(alloc::sync::Arc::new(RemoveFile { dir: String::from(dir) }))
}

/// A USB device's `remove` file: `1` written powers the USB disk there off
/// (`fs::blockdev::eject`: cache flushed, unit stopped, port disabled) and has the hot-plug
/// task take it out of the lists, as an unplugged stick.
struct RemoveFile {
    dir: String,
}

impl super::chardev::CharDevice for RemoveFile {
    fn read(&self, _buf: &mut [u8]) -> i64 {
        -9 // (EBADF: write-only)
    }

    fn write(&self, data: &[u8]) -> i64 {
        if core::str::from_utf8(data).map(|s| s.trim()) != Ok("1") {
            return -22;
        }
        let Some(n) = super::hwinfo::usb_disk_at(&self.dir) else { return -19 };
        let idx = crate::fs::blockdev::disks()
            .iter()
            .position(|d| d.endpoint == crate::ipc::protocol::ENDPOINT_USB_DISK && !d.gone && d.unit >= 1 && (d.unit - 1) as u32 == n);
        let Some(idx) = idx else { return -19 };
        let r = crate::fs::blockdev::queued_io(|| crate::fs::blockdev::eject(idx));
        crate::kprintln!("[devices] {}: power-off asked: {}", self.dir, if r.is_ok() { "done" } else { "failed" });
        // (a disk powered off already by START STOP UNIT: `eject` answers Ok)
        usb_rescan_soon();
        match r {
            Ok(()) => data.len() as i64,
            Err(e) => e,
        }
    }

    fn poll_events(&self) -> u32 {
        0x4
    }

    fn add_wait_queues(&self, _waits: &mut crate::task::wait::WaitSet) {}

    fn rdev(&self) -> u64 {
        0
    }

    fn path(&self) -> String {
        alloc::format!("{}/remove", self.dir)
    }

    fn set_nonblock(&self, _on: bool) {}

    fn nonblock(&self) -> bool {
        false
    }

    fn stat(&self) -> super::types::LinuxStat {
        let mut st = super::types::LinuxStat::default();
        st.st_dev = 0x17; // (sysfs, 0:23)
        st.st_ino = 0x5359_5400 ^ (self.dir.len() as u64) << 32;
        st.st_mode = 0o100200;
        st.st_nlink = 1;
        st.st_size = 4096;
        st.st_blksize = 4096;
        st
    }
}
// w23-u end

impl super::chardev::CharDevice for UeventFile {
    fn read(&self, _buf: &mut [u8]) -> i64 {
        -9 // (EBADF: write-only)
    }

    fn write(&self, data: &[u8]) -> i64 {
        let Some((action, extra)) = crate::lx::uevent::parse_synth(data) else { return -22 };
        let facts = block_facts();
        let usec = crate::arch::pit::ticks() * 10_000;
        let mut recs = Vec::new();
        for i in 0..facts.len() {
            if facts[i].0.gone {
                continue;
            }
            for b in nodes_of(&facts, i, usec) {
                if b.devpath == self.devpath {
                    let mut r = b.record();
                    r.props.extend(extra.iter().cloned());
                    recs.push(r);
                }
            }
        }
        if !recs.is_empty() && !queue_announce(action, recs) {
            return -11; // (EAGAIN: too many waiting)
        }
        data.len() as i64
    }

    fn poll_events(&self) -> u32 {
        0x4
    }

    fn add_wait_queues(&self, _waits: &mut crate::task::wait::WaitSet) {}

    fn rdev(&self) -> u64 {
        0
    }

    fn path(&self) -> String {
        alloc::format!("/sys{}/uevent", self.devpath)
    }

    fn set_nonblock(&self, _on: bool) {}

    fn nonblock(&self) -> bool {
        false
    }

    fn stat(&self) -> super::types::LinuxStat {
        let mut st = super::types::LinuxStat::default();
        st.st_dev = 0x17; // (sysfs, 0:23)
        st.st_ino = 0x5359_5300 ^ (self.devpath.len() as u64) << 32;
        st.st_mode = 0o100644;
        st.st_nlink = 1;
        st.st_size = 4096;
        st.st_blksize = 4096;
        st
    }
}

/// A rescan is wanted (the USB driver's disk generation changed).
static USB_PENDING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static USB_TASK: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The USB input task's reply word (`MSG_INPUT_REPLY` args[3]: 1 + the USB driver's disk
/// generation; 0 from a driver without it): a change since the disk list was made starts
/// the hot-plug task ([`usb_hotplug`]).
pub fn usb_generation(word: u64) {
    use core::sync::atomic::Ordering;
    let seen = crate::fs::blockdev::USB_GEN_SEEN.load(Ordering::Relaxed);
    // (a restarted driver may count from where the old one was: it is looked at anyway)
    if seen == u64::MAX || ((word == 0 || word - 1 == seen) && !crate::fs::blockdev::usb_restarted()) {
        return;
    }
    usb_rescan_soon();
}

/// Has the hot-plug task make the USB disk list again soon ([`usb_hotplug`]): the USB
/// driver's disks changed, or it restarted (`fs::blockdev::usb_restarted`; its disk
/// requests wait for this).
pub fn usb_rescan_soon() {
    use core::sync::atomic::Ordering;
    USB_PENDING.store(true, Ordering::Release);
    if !USB_TASK.swap(true, Ordering::AcqRel) {
        crate::task::spawn("usb-disks", usb_task, crate::task::TaskPriority::Normal);
    }
}

fn usb_task() {
    use core::sync::atomic::Ordering;
    loop {
        // (a moment for the driver to finish with several disks plugged in together; review
        // 2: longer after looks that left a disk to look at again, up to 3.2 s)
        let n = crate::fs::blockdev::USB_INCOMPLETE.load(Ordering::Relaxed).min(4);
        crate::task::sleep_ms(200 << n);
        USB_PENDING.store(false, Ordering::Release);
        // wave18 GB: this task holds no kernel lock: its requests to the USB driver (the disk
        // list, a new disk's size and partition table) are queued calls. As hand-offs they
        // stopped every other kernel task and Hydra service until the driver answered: on the
        // NUC (2026-12-18) the driver answered the list only after a slow stick's 30 s set-up,
        // and the input task, the desktop and the supervisor's sweeps stood still meanwhile.
        crate::fs::blockdev::queued_io(usb_hotplug);
        if !USB_PENDING.load(Ordering::Acquire) {
            USB_TASK.store(false, Ordering::Release);
            if !USB_PENDING.load(Ordering::Acquire) || USB_TASK.swap(true, Ordering::AcqRel) {
                break;
            }
        }
    }
    crate::task::exit();
}
// wave16 GM end

// w20-k begin: the device-mapper's devices (`super::dm`) in sysfs, /dev and udev's records
/// A mapped device as sysfs and udev show it.
pub struct DmNode {
    /// `dm-<minor>`, block device 253:minor.
    pub minor: u32,
    /// The device-mapper name (`/dev/mapper/<name>`).
    pub name: String,
    /// The device-mapper UUID (`CRYPT-BITLK-...`; empty: none).
    pub uuid: String,
    /// Size in 512-byte sectors.
    pub sectors: u64,
    /// Read-only table.
    pub ro: bool,
    /// Suspended.
    pub suspended: bool,
    /// Logical block size (the largest crypt sector of its table, else 512).
    pub block: u32,
    /// Unique per device this boot (`diskseq`).
    pub diskseq: u64,
    /// The block devices it maps to (`slaves`), as `stat` numbers them.
    pub slaves: Vec<u64>,
    /// What is on it.
    pub fs: Option<FsInfo>,
}

/// The device path of `dm-<minor>` below `/sys`.
pub fn dm_devpath(minor: u32) -> String {
    alloc::format!("/devices/virtual/block/dm-{}", minor)
}

/// The `/dev` links udev's rules (10-dm.rules, 13-dm-disk.rules) make for a mapped device,
/// relative to `/dev`.
fn dm_links(n: &DmNode) -> Vec<String> {
    let mut v = alloc::vec![alloc::format!("mapper/{}", n.name), alloc::format!("disk/by-id/dm-name-{}", n.name)];
    if !n.uuid.is_empty() {
        v.push(alloc::format!("disk/by-id/dm-uuid-{}", n.uuid));
    }
    v
}

/// The udev properties of a mapped device (10-dm.rules, 13-dm-disk.rules, blkid's).
fn dm_props(n: &DmNode) -> Vec<(String, String)> {
    let mut p = alloc::vec![
        (String::from("DM_UDEV_DISABLE_LIBRARY_FALLBACK_FLAG"), String::from("1")),
        (String::from("DM_UDEV_PRIMARY_SOURCE_FLAG"), String::from("1")),
        (String::from("DM_UDEV_RULES_VSN"), String::from("2")),
        (String::from("DM_NAME"), n.name.clone()),
    ];
    if !n.uuid.is_empty() {
        p.push((String::from("DM_UUID"), n.uuid.clone()));
    }
    p.push((String::from("DM_SUSPENDED"), String::from(if n.suspended { "1" } else { "0" })));
    if cleartext_hidden(&n.uuid) {
        p.push((String::from("UDISKS_IGNORE"), String::from("1")));
    }
    if let Some(f) = &n.fs {
        let mut t = String::new();
        push_fs(&mut t, f);
        for l in t.lines() {
            if let Some((k, v)) = l.strip_prefix("E:").and_then(|kv| kv.split_once('=')) {
                p.push((String::from(k), String::from(v)));
            }
        }
    }
    p
}

/// w21-u: whether the cleartext device of an unlocked encrypted volume is hidden from the
/// desktop (udev property `UDISKS_IGNORE=1`, udisks2's `HintIgnore`). For the dm-crypt UUIDs
/// udisks2 links to their encrypted container (`CryptoBackingDevice`: LUKS, BitLocker,
/// TrueCrypt), KDE (Solid 6.24, KIO's places) lists an unlocked volume twice, the container
/// and the cleartext device, and ejecting the cleartext entry only unmounts it, the volume
/// staying unlocked: KDE's open bug 402690 (and 458934), the same on Linux. Hidden, the
/// container is the one entry: it opens the cleartext device's mount, and its eject unmounts,
/// locks and powers the stick off, as Windows' and GNOME's single entry do. Plain dm-crypt
/// mappings (no container udisks2 knows) stay visible. Tested in tools/automount.
pub fn cleartext_hidden(uuid: &str) -> bool {
    ["CRYPT-LUKS", "CRYPT-BITLK", "CRYPT-TCRYPT"].iter().any(|p| uuid.starts_with(p))
}

/// The uevent record of a mapped device.
pub fn dm_record(n: &DmNode, usec: u64) -> crate::lx::uevent::DevRecord {
    let mut props = alloc::vec![(String::from("DISKSEQ"), alloc::format!("{}", n.diskseq))];
    props.extend(dm_props(n));
    let links: Vec<String> = dm_links(n).iter().map(|l| alloc::format!("/dev/{}", l)).collect();
    props.push((String::from("DEVLINKS"), links.join(" ")));
    crate::lx::uevent::DevRecord {
        devpath: dm_devpath(n.minor),
        subsystem: "block",
        devtype: Some("disk"),
        node: Some((alloc::format!("dm-{}", n.minor), super::dm::DM_MAJOR as u32, n.minor)),
        props,
        tags: alloc::vec!["systemd"],
        usec,
    }
}

/// The udev database text of a mapped device (`/run/udev/data/b253:<minor>`).
pub fn dm_db(n: &DmNode, usec: u64) -> String {
    let mut t = alloc::format!("I:{}\n", usec);
    for l in dm_links(n) {
        t.push_str(&alloc::format!("S:{}\n", l));
    }
    for (k, v) in dm_props(n) {
        t.push_str(&alloc::format!("E:{}={}\n", k, v));
    }
    t.push_str("G:systemd\nQ:systemd\nV:1\n");
    t
}

/// `to` relative to directory `from` (both absolute).
pub fn rel_path(from: &str, to: &str) -> String {
    let a: Vec<&str> = from.split('/').filter(|c| !c.is_empty()).collect();
    let b: Vec<&str> = to.split('/').filter(|c| !c.is_empty()).collect();
    let common = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
    let mut r = "../".repeat(a.len() - common);
    r.push_str(&b[common..].join("/"));
    r
}

/// `path` with `.` and `..` resolved (absolute).
fn normalize(path: &str) -> String {
    let mut out: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            c => out.push(c),
        }
    }
    alloc::format!("/{}", out.join("/"))
}

/// The sysfs directory (`/sys/devices/...`) of block device `rdev`, from its
/// `/sys/dev/block/<major>:<minor>` link.
fn sys_block_dir(t: &mut Tree, s: &mut ZfsServer, rdev: u64) -> Option<String> {
    let (major, minor) = ((rdev >> 8) & 0xfff, (rdev & 0xff) | ((rdev >> 12) & 0xfff00));
    let dir = lookup_path(s, t.root, "/sys/dev/block")?;
    let ino = s.lookup(dir, alloc::format!("{}:{}", major, minor).as_bytes()).ok()?;
    let target = s.readlink(ino).ok()?;
    let target = core::str::from_utf8(&target).ok()?;
    Some(normalize(&alloc::format!("/sys/dev/block/{}", target)))
}

/// The name of a block device's sysfs directory (`sdb1`).
fn base_name(dir: &str) -> &str {
    dir.rsplit('/').next().unwrap_or("")
}

fn dm_tree(t: &mut Tree, s: &mut ZfsServer, n: &DmNode, usec: u64, disk_gid: u32) -> Result<(), i64> {
    let dev = alloc::format!("/sys{}", dm_devpath(n.minor));
    let name = alloc::format!("dm-{}", n.minor);
    let zeros = "       0        0        0        0        0        0        0        0        0        0        0        0        0        0        0        0        0\n";
    let disc = super::dm::discard_max_bytes(n.minor); // w31-s
    t.file(s, &alloc::format!("{}/uevent", dev), &alloc::format!("MAJOR={}\nMINOR={}\nDEVNAME={}\nDEVTYPE=disk\nDISKSEQ={}\n", super::dm::DM_MAJOR, n.minor, name, n.diskseq))?;
    for (f, v) in [
        ("dev", alloc::format!("{}:{}\n", super::dm::DM_MAJOR, n.minor)),
        ("size", alloc::format!("{}\n", n.sectors)),
        ("ro", alloc::format!("{}\n", n.ro as u8)),
        ("removable", String::from("0\n")),
        ("range", String::from("1\n")),
        ("ext_range", String::from("1\n")),
        ("capability", String::from("0\n")),
        ("hidden", String::from("0\n")),
        ("alignment_offset", String::from("0\n")),
        ("discard_alignment", String::from("0\n")),
        ("diskseq", alloc::format!("{}\n", n.diskseq)),
        ("events", String::from("\n")),
        ("events_async", String::from("\n")),
        ("events_poll_msecs", String::from("-1\n")),
        ("stat", String::from(zeros)),
        ("inflight", String::from("       0        0\n")),
        ("dm/name", alloc::format!("{}\n", n.name)),
        ("dm/uuid", alloc::format!("{}\n", n.uuid)),
        ("dm/suspended", alloc::format!("{}\n", n.suspended as u8)),
        ("dm/use_blk_mq", String::from("0\n")),
        ("dm/rq_based_seq_io_merge_deadline", String::from("0\n")),
        ("queue/logical_block_size", alloc::format!("{}\n", n.block)),
        ("queue/physical_block_size", alloc::format!("{}\n", n.block.max(4096))),
        ("queue/hw_sector_size", alloc::format!("{}\n", n.block)),
        ("queue/minimum_io_size", alloc::format!("{}\n", n.block.max(4096))),
        ("queue/optimal_io_size", String::from("0\n")),
        ("queue/rotational", String::from("0\n")),
        ("queue/read_ahead_kb", String::from("128\n")),
        ("queue/max_sectors_kb", String::from("128\n")),
        ("queue/max_hw_sectors_kb", String::from("128\n")),
        // w31-s: discards pass when every target passes them (a crypt target only with
        // allow_discards)
        ("queue/discard_granularity", String::from(if disc > 0 { "4096\n" } else { "0\n" })),
        ("queue/discard_max_bytes", alloc::format!("{}\n", disc)),
        ("queue/discard_max_hw_bytes", alloc::format!("{}\n", disc)),
        ("queue/discard_zeroes_data", String::from("0\n")),
        ("queue/zoned", String::from("none\n")),
        ("queue/nr_requests", String::from("128\n")),
        ("queue/scheduler", String::from("none\n")),
        ("queue/add_random", String::from("0\n")),
        ("queue/dax", String::from("0\n")),
        ("queue/write_cache", String::from("write back\n")),
    ] {
        t.file(s, &alloc::format!("{}/{}", dev, f), &v)?;
    }
    t.link(s, &alloc::format!("{}/subsystem", dev), "../../../../class/block")?;
    t.dir(s, &alloc::format!("{}/holders", dev))?;
    // The devices it maps to, and its name in their `holders`
    let mut slaves = Vec::new();
    for &r in &n.slaves {
        if let Some(sd) = sys_block_dir(t, s, r) {
            if !slaves.iter().any(|x: &String| x == &sd) {
                slaves.push(sd);
            }
        }
    }
    let names: Vec<String> = slaves.iter().map(|d| String::from(base_name(d))).collect();
    remove_stale(t, s, &alloc::format!("{}/slaves", dev), &|x| !names.iter().any(|y| y == x))?;
    t.dir(s, &alloc::format!("{}/slaves", dev))?;
    for sd in &slaves {
        t.link(s, &alloc::format!("{}/slaves/{}", dev, base_name(sd)), &rel_path(&alloc::format!("{}/slaves", dev), sd))?;
        t.link(s, &alloc::format!("{}/holders/{}", sd, name), &rel_path(&alloc::format!("{}/holders", sd), &dev))?;
    }
    t.link(s, &alloc::format!("/sys/block/{}", name), &alloc::format!("../devices/virtual/block/{}", name))?;
    t.link(s, &alloc::format!("/sys/class/block/{}", name), &alloc::format!("../../devices/virtual/block/{}", name))?;
    t.link(s, &alloc::format!("/sys/dev/block/{}:{}", super::dm::DM_MAJOR, n.minor), &alloc::format!("../../devices/virtual/block/{}", name))?;
    t.block_node(s, &alloc::format!("/dev/{}", name), super::chardev::makedev(super::dm::DM_MAJOR, n.minor as u64), disk_gid)?;
    // /dev/mapper/<name> (a link, as udev makes it; an older name of the same device goes)
    let target = alloc::format!("../{}", name);
    let mine = |t: &mut Tree, s: &mut ZfsServer, dir: &str, x: &str, want: &str| -> bool {
        lookup_path(s, t.root, &alloc::format!("{}/{}", dir, x)).is_some() && {
            let d = lookup_path(s, t.root, dir);
            d.and_then(|d| s.lookup(d, x.as_bytes()).ok()).and_then(|i| s.readlink(i).ok()).is_some_and(|l| l == want.as_bytes())
        }
    };
    let mut old = Vec::new();
    if let Some(d) = lookup_path(s, t.root, "/dev/mapper") {
        let mut cookie = 0;
        loop {
            let entries = s.readdir(d, cookie, 64)?;
            if entries.is_empty() {
                break;
            }
            for e in &entries {
                let x = String::from_utf8_lossy(&e.name).into_owned();
                if x != "." && x != ".." && x != "control" && x != n.name {
                    old.push(x);
                }
            }
            cookie = entries.last().unwrap().next_cookie;
        }
    }
    for x in old {
        if mine(t, s, "/dev/mapper", &x, &target) {
            if let Some(d) = lookup_path(s, t.root, "/dev/mapper") {
                remove_all(t, s, d, &x)?;
            }
        }
    }
    t.link(s, &alloc::format!("/dev/mapper/{}", n.name), &target)?;
    t.link(s, &alloc::format!("/dev/disk/by-id/dm-name-{}", n.name), &alloc::format!("../../{}", name))?;
    if !n.uuid.is_empty() {
        t.link(s, &alloc::format!("/dev/disk/by-id/dm-uuid-{}", n.uuid), &alloc::format!("../../{}", name))?;
    }
    t.file(s, &alloc::format!("/run/udev/data/b{}:{}", super::dm::DM_MAJOR, n.minor), &dm_db(n, usec))?;
    Ok(())
}

/// Removes what [`dm_tree`] wrote for `dm-<minor>` (named `name`, UUID `uuid`, mapping to
/// `slaves`).
fn dm_untree(t: &mut Tree, s: &mut ZfsServer, minor: u32, name: &str, uuid: &str, slaves: &[u64]) -> Result<(), i64> {
    let dn = alloc::format!("dm-{}", minor);
    for &r in slaves {
        if let Some(sd) = sys_block_dir(t, s, r) {
            if let Some(h) = lookup_path(s, t.root, &alloc::format!("{}/holders", sd)) {
                remove_all(t, s, h, &dn)?;
            }
        }
    }
    let target = alloc::format!("../{}", dn);
    for (dir, x, want) in [
        ("/dev/mapper", String::from(name), target.clone()),
        ("/dev/disk/by-id", alloc::format!("dm-name-{}", name), alloc::format!("../../{}", dn)),
        ("/dev/disk/by-id", alloc::format!("dm-uuid-{}", uuid), alloc::format!("../../{}", dn)),
    ] {
        if x.is_empty() || x == "dm-uuid-" {
            continue;
        }
        if let Some(d) = lookup_path(s, t.root, dir) {
            // (only a link to this device: a name reused meanwhile stays)
            if s.lookup(d, x.as_bytes()).ok().and_then(|i| s.readlink(i).ok()).is_some_and(|l| l == want.as_bytes()) {
                remove_all(t, s, d, &x)?;
            }
        }
    }
    for (dir, x) in [
        ("/dev", dn.clone()),
        ("/sys/block", dn.clone()),
        ("/sys/class/block", dn.clone()),
        ("/sys/dev/block", alloc::format!("{}:{}", super::dm::DM_MAJOR, minor)),
        ("/run/udev/data", alloc::format!("b{}:{}", super::dm::DM_MAJOR, minor)),
        ("/sys/devices/virtual/block", dn.clone()),
    ] {
        if let Some(d) = lookup_path(s, t.root, dir) {
            remove_all(t, s, d, &x)?;
        }
    }
    Ok(())
}

/// What an earlier boot (or a device removed while the tree could not be written) left of
/// mapped devices that no longer exist, and `/dev/mapper/control`; at every `populate`.
fn dm_boot_tree(t: &mut Tree, s: &mut ZfsServer) -> Result<(), i64> {
    let live = super::dm::live();
    let minor_live = |x: &str| x.parse::<u32>().is_ok_and(|m| live.iter().any(|(lm, _, _)| *lm == m));
    let dm_live = |x: &str| x.strip_prefix("dm-").is_some_and(|m| minor_live(m));
    t.node_mode(s, "/dev/mapper/control", super::chardev::makedev(10, super::dm::CONTROL_MINOR), 0, 0o600)?;
    remove_stale(t, s, "/dev/mapper", &|x| x != "control" && !live.iter().any(|(_, n, _)| n == x))?;
    remove_stale(t, s, "/dev", &|x| x.starts_with("dm-") && !dm_live(x))?;
    remove_stale(t, s, "/dev/disk/by-id", &|x| {
        (x.starts_with("dm-name-") && !live.iter().any(|(_, n, _)| x == alloc::format!("dm-name-{}", n)))
            || (x.starts_with("dm-uuid-") && !live.iter().any(|(_, _, u)| !u.is_empty() && x == alloc::format!("dm-uuid-{}", u)))
    })?;
    for dir in ["/sys/devices/virtual/block", "/sys/block", "/sys/class/block"] {
        remove_stale(t, s, dir, &|x| x.starts_with("dm-") && !dm_live(x))?;
    }
    let pre = alloc::format!("{}:", super::dm::DM_MAJOR);
    remove_stale(t, s, "/sys/dev/block", &|x| x.strip_prefix(&pre[..]).is_some_and(|m| !minor_live(m)))?;
    let bpre = alloc::format!("b{}:", super::dm::DM_MAJOR);
    remove_stale(t, s, "/run/udev/data", &|x| x.strip_prefix(&bpre[..]).is_some_and(|m| !minor_live(m)))?;
    // Holders of the disks and partitions that name a device no longer there
    let mut blocks = Vec::new();
    if let Some(d) = lookup_path(s, t.root, "/sys/dev/block") {
        let mut cookie = 0;
        loop {
            let entries = s.readdir(d, cookie, 64)?;
            if entries.is_empty() {
                break;
            }
            for e in &entries {
                let x = String::from_utf8_lossy(&e.name).into_owned();
                if let Some((a, b)) = x.split_once(':') {
                    if let (Ok(a), Ok(b)) = (a.parse::<u64>(), b.parse::<u64>()) {
                        blocks.push(super::chardev::makedev(a, b));
                    }
                }
            }
            cookie = entries.last().unwrap().next_cookie;
        }
    }
    for r in blocks {
        if let Some(sd) = sys_block_dir(t, s, r) {
            remove_stale(t, s, &alloc::format!("{}/holders", sd), &|x| x.starts_with("dm-") && !dm_live(x))?;
        }
    }
    Ok(())
}

/// Writes mapped device `n` into the Linux root's sysfs, `/dev` and udev records.
pub fn dm_write(n: &DmNode, usec: u64) {
    let Some(root) = LINUX_ROOT.lock().clone() else { return };
    let Ok(root_ino) = crate::fs::ZfsClient::resolve(0, root.as_bytes(), true) else { return };
    let mut tree = Tree { root: root_ino, changed: false, at: String::new() };
    if let Err(e) = crate::fs::zfs::with_server(|s| {
        let gid = group_id(s, tree.root, "disk", 6);
        dm_tree(&mut tree, s, n, usec, gid)
    }) {
        crate::kprintln!("[devices] writing dm-{} failed at {}: errno {}", n.minor, tree.at, -e);
    }
}

/// Removes mapped device `dm-<minor>` from the Linux root's sysfs, `/dev` and udev records.
pub fn dm_unwrite(minor: u32, name: &str, uuid: &str, slaves: &[u64]) {
    let Some(root) = LINUX_ROOT.lock().clone() else { return };
    let Ok(root_ino) = crate::fs::ZfsClient::resolve(0, root.as_bytes(), true) else { return };
    let mut tree = Tree { root: root_ino, changed: false, at: String::new() };
    if let Err(e) = crate::fs::zfs::with_server(|s| dm_untree(&mut tree, s, minor, name, uuid, slaves)) {
        crate::kprintln!("[devices] removing dm-{} failed at {}: errno {}", minor, tree.at, -e);
    }
}

/// Removes the `/dev/mapper/<name>` and `/dev/disk/by-id/dm-*` links of `dm-<minor>` made
/// for `name` and `uuid` (a rename: the new ones come with the next [`dm_write`]).
pub fn dm_unwrite_links(minor: u32, name: &str, uuid: &str) {
    let Some(root) = LINUX_ROOT.lock().clone() else { return };
    let Ok(root_ino) = crate::fs::ZfsClient::resolve(0, root.as_bytes(), true) else { return };
    let mut tree = Tree { root: root_ino, changed: false, at: String::new() };
    let dn = alloc::format!("dm-{}", minor);
    let r = crate::fs::zfs::with_server(|s| {
        for (dir, x, want) in [
            ("/dev/mapper", String::from(name), alloc::format!("../{}", dn)),
            ("/dev/disk/by-id", alloc::format!("dm-name-{}", name), alloc::format!("../../{}", dn)),
            ("/dev/disk/by-id", alloc::format!("dm-uuid-{}", uuid), alloc::format!("../../{}", dn)),
        ] {
            if name.is_empty() || x == "dm-uuid-" {
                continue;
            }
            if let Some(d) = lookup_path(s, tree.root, dir) {
                if s.lookup(d, x.as_bytes()).ok().and_then(|i| s.readlink(i).ok()).is_some_and(|l| l == want.as_bytes()) {
                    remove_all(&mut tree, s, d, &x)?;
                }
            }
        }
        Ok(())
    });
    if let Err(e) = r {
        crate::kprintln!("[devices] removing the old links of dm-{} failed: errno {}", minor, -e);
    }
}

/// Announces `action` for a mapped device (the change task delivers it: the caller does not
/// wait for the network service). `false`: too many announcements wait.
pub fn dm_announce(action: &'static str, rec: crate::lx::uevent::DevRecord) -> bool {
    queue_announce(action, alloc::vec![rec])
}

/// Whether there is a Linux root (its device tree written).
pub fn has_linux_root() -> bool {
    LINUX_ROOT.lock().is_some()
}
// w20-k end
