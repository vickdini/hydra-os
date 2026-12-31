// w30-u begin (the whole file)
//! # The USB camera's device files (docs/uvc.md, "Device files and permissions")
//!
//! video-server (`userland/drivers/video-server`) serves `/dev/video0` (V4L2, 81:0) for the
//! USB camera it picks ([`camera`]: the lowest handle with a camera usable by
//! `usbgen::uvc::parse`, the service's own choice). The kernel keeps the files around the
//! node, rewritten with the rest of the USB tree (`usbdevfs::tree`):
//! - the node `crw-rw---- root video` (as Ubuntu's `50-udev-default.rules`), and its udev
//!   record `/run/udev/data/c81:0` tagged `seat` and `uaccess`, so hydra-logind gives it to
//!   the active session's user (Ubuntu: systemd-logind's ACL);
//! - sysfs `.../1-N/1-N:C.I/video4linux/video0` (`uevent`, `dev`, `name`, `index`),
//!   `/sys/class/video4linux/video0`, `/sys/dev/char/81:0`;
//! - the record's properties PipeWire's V4L2 monitor and KDE's Solid look for:
//!   `ID_V4L_CAPABILITIES=:capture:`, `ID_V4L_PRODUCT`, `ID_V4L_VERSION=2`, `ID_BUS`,
//!   `ID_VENDOR_ID`, `ID_MODEL_ID`, `ID_PATH`, `ID_USB_DRIVER=uvcvideo`;
//! - "add" and "remove" uevents when the camera comes and goes ([`announce`]).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::hwinfo::{Entry, Stale};
use super::usbdevfs::GenDev;
use super::usbgen::uvc;

/// Ubuntu's fixed group `video`.
const VIDEO_GID: u32 = 44;
const MAJOR: u32 = 81;

/// The camera video-server serves: the lowest handle with a usable camera.
pub fn camera(list: &[GenDev]) -> Option<(GenDev, uvc::Camera)> {
    let mut cands: Vec<(u32, uvc::Camera)> = Vec::new();
    let mut devs: Vec<GenDev> = Vec::new();
    for d in list {
        if d.internal || d.dev == 0 {
            continue;
        }
        if let Some(c) = uvc::parse(&d.conf(d.config_value())) {
            cands.push((d.handle, c));
            devs.push(d.clone());
        }
    }
    let i = uvc::pick(&cands)?;
    Some((devs.swap_remove(i), cands.swap_remove(i).1))
}

/// `video0`'s sysfs path below `/sys` (under the VideoControl interface, as Linux).
fn video_path(d: &GenDev, cam: &uvc::Camera, slot: &str) -> String {
    let name = d.sysname();
    format!("devices/pci0000:00/{}/usb{}/{}/{}:{}.{}/video4linux/video0", slot, d.bus, name, name, d.config_value(), cam.vc_iface)
}

fn card(d: &GenDev) -> String {
    uvc::card_name(&d.strings[1], d.vid, d.pid)
}

/// The udev record of `video0`.
fn record(d: &GenDev, cam: &uvc::Camera, slot: &str, usec: u64) -> crate::lx::uevent::DevRecord {
    let p = |k: &str, v: String| (String::from(k), v);
    let id_path = format!("pci-{}-usb-0:{}:{}.{}", slot, d.sysname().split_once('-').map_or("1", |x| x.1), d.config_value(), cam.vc_iface);
    let tag: String = id_path.chars().map(|c| if c.is_ascii_alphanumeric() { c } else { '_' }).collect();
    let model = if d.strings[1].is_empty() { format!("{:04x}", d.pid) } else { d.strings[1].replace(' ', "_") };
    let vendor = if d.strings[0].is_empty() { format!("{:04x}", d.vid) } else { d.strings[0].replace(' ', "_") };
    let mut props = alloc::vec![
        p("ID_V4L_VERSION", String::from("2")),
        p("ID_V4L_PRODUCT", card(d)),
        p("ID_V4L_CAPABILITIES", String::from(":capture:")),
        p("ID_BUS", String::from("usb")),
        p("ID_VENDOR_ID", format!("{:04x}", d.vid)),
        p("ID_MODEL_ID", format!("{:04x}", d.pid)),
        p("ID_REVISION", format!("{:04x}", d.bcd)),
        p("ID_VENDOR", vendor.clone()),
        p("ID_MODEL", model.clone()),
        p("ID_SERIAL", if d.strings[2].is_empty() { format!("{}_{}", vendor, model) } else { format!("{}_{}_{}", vendor, model, d.strings[2].replace(' ', "_")) }),
        p("ID_TYPE", String::from("video")),
        p("ID_USB_INTERFACES", String::from(":0e0100:0e0200:")),
        p("ID_USB_INTERFACE_NUM", format!("{:02x}", cam.vc_iface)),
        p("ID_USB_DRIVER", String::from("uvcvideo")),
        p("ID_PATH", id_path),
        p("ID_PATH_TAG", tag.clone()),
        p("ID_FOR_SEAT", format!("video4linux-{}", tag)),
    ];
    if !d.strings[2].is_empty() {
        props.push(p("ID_SERIAL_SHORT", d.strings[2].replace(' ', "_")));
    }
    crate::lx::uevent::DevRecord {
        devpath: format!("/{}", video_path(d, cam, slot)),
        subsystem: "video4linux",
        devtype: None,
        node: Some((String::from("video0"), MAJOR, 0)),
        props,
        tags: alloc::vec!["seat", "uaccess"],
        usec,
    }
}

/// `video0`'s sysfs files, node and udev record; the stale lists take them away with the
/// camera.
pub fn entries(list: &[GenDev], slot: &str, out: &mut Vec<Entry>, stale: &mut Vec<Stale>) {
    let file = |path: String, content: &str, mode: u32| Entry::File(path, content.as_bytes().to_vec(), mode);
    let mut keep: Vec<String> = Vec::new();
    if let Some((d, cam)) = camera(list) {
        let rel = video_path(&d, &cam, slot);
        let vdir = format!("/sys/{}", rel);
        out.push(file(format!("{}/uevent", vdir), &format!("MAJOR={}\nMINOR=0\nDEVNAME=video0\n", MAJOR), 0o644));
        out.push(file(format!("{}/dev", vdir), &format!("{}:0\n", MAJOR), 0o444));
        out.push(file(format!("{}/name", vdir), &format!("{}\n", card(&d)), 0o444));
        out.push(file(format!("{}/index", vdir), "0\n", 0o444));
        out.push(file(format!("{}/dev_debug", vdir), "0\n", 0o644));
        out.push(Entry::Link(format!("{}/subsystem", vdir), String::from("../../../../../../../../class/video4linux")));
        out.push(Entry::Link(format!("{}/device", vdir), format!("../../../{}:{}.{}", d.sysname(), d.config_value(), cam.vc_iface)));
        out.push(Entry::Link(String::from("/sys/class/video4linux/video0"), format!("../../{}", rel)));
        out.push(Entry::Link(format!("/sys/dev/char/{}:0", MAJOR), format!("../../{}", rel)));
        out.push(Entry::NodeGid(String::from("/dev/video0"), super::chardev::makedev(MAJOR as u64, 0), VIDEO_GID, 0o660));
        let rec = record(&d, &cam, slot, 1_000_000);
        out.push(file(format!("/run/udev/data/{}", rec.db_name()), &rec.db_text(), 0o644));
        keep.push(rec.db_name());
    }
    // (what is kept: the camera's names while there is one, nothing once it went)
    let have = !keep.is_empty();
    let one = |n: &str| if have { alloc::vec![String::from(n)] } else { Vec::new() };
    stale.push(Stale { dir: String::from("/sys/class/video4linux"), prefix: String::from("video0"), keep: one("video0") });
    stale.push(Stale { dir: String::from("/dev"), prefix: String::from("video0"), keep: one("video0") });
    stale.push(Stale { dir: String::from("/sys/dev/char"), prefix: format!("{}:0", MAJOR), keep: one(&format!("{}:0", MAJOR)) });
    stale.push(Stale { dir: String::from("/run/udev/data"), prefix: format!("c{}:0", MAJOR), keep: one(&format!("c{}:0", MAJOR)) });
}

/// The records to announce when the device list goes from `old` to `new`: those that went
/// ("remove", before their device's) and those that came ("add", after it). The same
/// camera on both sides is no change.
pub fn announce(old: &[GenDev], new: &[GenDev], slot: &str, usec: u64) -> (Vec<crate::lx::uevent::DevRecord>, Vec<crate::lx::uevent::DevRecord>) {
    let (was, now) = (camera(old), camera(new));
    let same = matches!((&was, &now), (Some((a, _)), Some((b, _))) if a.handle == b.handle && a.gen == b.gen);
    if same {
        return (Vec::new(), Vec::new());
    }
    let gone = was.map(|(d, c)| alloc::vec![record(&d, &c, slot, usec)]).unwrap_or_default();
    let came = now.map(|(d, c)| alloc::vec![record(&d, &c, slot, usec)]).unwrap_or_default();
    (gone, came)
}
// w30-u end
