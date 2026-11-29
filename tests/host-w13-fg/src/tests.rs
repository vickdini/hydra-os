//! Tests of Group FG's pure files.

use crate::personality::fbsd_fg_xlat as gx;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const EINVAL: i64 = -22;
const ENAMETOOLONG: i64 = -36;

const ROOT: gx::Who = gx::Who { euid: 0, egid: 0 };
const ME: gx::Who = gx::Who { euid: 1000, egid: 1000 };
const GRP: gx::Who = gx::Who { euid: 1001, egid: 1000 };
const OTHER: gx::Who = gx::Who { euid: 65534, egid: 65534 };

fn req(path: u64, flags: u64, shm: u64) -> gx::OpenReq {
    gx::check_open(path, flags, shm).unwrap()
}

#[test]
fn open_flags_checked_as_freebsd() {
    // memfd_create's call: SHM_ANON, O_RDWR | O_CLOEXEC, sealing allowed
    let r = req(gx::SHM_ANON, gx::O_RDWR | gx::O_CLOEXEC, gx::SHM_ALLOW_SEALING);
    assert!(r.anon && r.write && r.create && r.cloexec && !r.trunc);
    assert_eq!(r.seals, 0);
    // without SHM_ALLOW_SEALING the object starts with F_SEAL_SEAL
    assert_eq!(req(gx::SHM_ANON, gx::O_RDWR, 0).seals, gx::F_SEAL_SEAL);
    assert_eq!(req(gx::SHM_ANON, gx::O_RDWR, gx::SHM_GROW_ON_WRITE).seals, gx::F_SEAL_SEAL);
    // SHM_ANON read-only, unknown open flags, a bad access mode, unknown shmflags, large pages
    assert_eq!(gx::check_open(gx::SHM_ANON, gx::O_RDONLY, 0), Err(EINVAL));
    assert_eq!(gx::check_open(0x1000, gx::O_RDWR | 0x4 /* O_NONBLOCK */, 0), Err(EINVAL));
    assert_eq!(gx::check_open(0x1000, 1 /* O_WRONLY */, 0), Err(EINVAL));
    assert_eq!(gx::check_open(0x1000, 3, 0), Err(EINVAL));
    assert_eq!(gx::check_open(0x1000, gx::O_RDWR, 0x8), Err(EINVAL));
    assert_eq!(gx::check_open(0x1000, gx::O_RDWR, gx::SHM_LARGEPAGE), Err(EINVAL));
    // named: O_CREAT only when asked; O_TRUNC only with O_RDWR
    let r = req(0x1000, gx::O_RDONLY | gx::O_TRUNC, 0);
    assert!(!r.anon && !r.create && !r.write && !r.trunc);
    let r = req(0x1000, gx::O_RDWR | gx::O_CREAT | gx::O_EXCL | gx::O_TRUNC, 0);
    assert!(r.create && r.excl && r.trunc && r.write);
}

#[test]
fn path_rules() {
    assert_eq!(gx::check_path(b"/x"), Ok(()));
    assert_eq!(gx::check_path(b"/"), Ok(()));
    assert_eq!(gx::check_path(b"x"), Err(EINVAL));
    assert_eq!(gx::check_path(b""), Err(EINVAL));
    let long = [b'/'; gx::MAXPATHLEN];
    assert_eq!(gx::check_path(&long), Err(ENAMETOOLONG));
    assert_eq!(gx::check_path(&long[..gx::MAXPATHLEN - 1]), Ok(()));
}

#[test]
fn access_bits() {
    // owner rw, group r, other none
    assert!(gx::access(1000, 1000, 0o640, ME, true));
    assert!(gx::access(1000, 1000, 0o640, GRP, false));
    assert!(!gx::access(1000, 1000, 0o640, GRP, true));
    assert!(!gx::access(1000, 1000, 0o640, OTHER, false));
    assert!(gx::access(1000, 1000, 0o000, ROOT, true));
    // the owner's bits rule for the owner even when "other" would allow more
    assert!(!gx::access(1000, 1000, 0o066, ME, false));
    // write-only bits do not open (read is always needed)
    assert!(!gx::access(1000, 1000, 0o200, ME, true));
}

#[test]
fn named_table_open_create_excl() {
    let mut t: gx::Names<u32> = gx::Names::new();
    let mut n = 0;
    let mut mk = || {
        n += 1;
        n
    };
    let create = req(0x1000, gx::O_RDWR | gx::O_CREAT, 0);
    let excl = req(0x1000, gx::O_RDWR | gx::O_CREAT | gx::O_EXCL, 0);
    let plain = req(0x1000, gx::O_RDWR, 0);
    let ro = req(0x1000, gx::O_RDONLY, 0);
    assert_eq!(t.open(b"/a", &plain, 0o600, 0o022, ME, &mut mk), Err(ENOENT));
    assert_eq!(t.open(b"/a", &excl, 0o666, 0o022, ME, &mut mk), Ok((1, true)));
    assert_eq!(t.open(b"/a", &excl, 0o666, 0o022, ME, &mut mk), Err(EEXIST));
    assert_eq!(t.open(b"/a", &create, 0o666, 0o022, ME, &mut mk), Ok((1, false)));
    assert_eq!(t.open(b"/a", &plain, 0, 0, ME, &mut mk), Ok((1, false)));
    // mode 0666 & ~022 = 0644: the group reads, does not write; others read
    assert_eq!(t.open(b"/a", &plain, 0, 0, GRP, &mut mk), Err(EACCES));
    assert_eq!(t.open(b"/a", &ro, 0, 0, GRP, &mut mk), Ok((1, false)));
    assert_eq!(t.open(b"/a", &ro, 0, 0, OTHER, &mut mk), Ok((1, false)));
    assert_eq!(t.open(b"a", &create, 0o600, 0, ME, &mut mk), Err(EINVAL));
    // a second name is a second object owned by its maker
    assert_eq!(t.open(b"/b", &create, 0o600, 0, OTHER, &mut mk), Ok((2, true)));
    assert_eq!(t.open(b"/b", &ro, 0, 0, ME, &mut mk), Err(EACCES));
    assert_eq!(t.open(b"/b", &plain, 0, 0, ROOT, &mut mk), Ok((2, false)));
    assert_eq!(t.len(), 2);
}

#[test]
fn named_table_unlink_and_rename() {
    let mut t: gx::Names<u32> = gx::Names::new();
    let create = req(0x1000, gx::O_RDWR | gx::O_CREAT, 0);
    let plain = req(0x1000, gx::O_RDWR, 0);
    t.open(b"/a", &create, 0o644, 0, ME, || 1).unwrap();
    t.open(b"/b", &create, 0o644, 0, ME, || 2).unwrap();
    // another user cannot remove or rename (needs read and write)
    assert_eq!(t.unlink(b"/a", OTHER), Err(EACCES));
    assert_eq!(t.rename(b"/a", b"/c", 0, OTHER), Err(EACCES));
    // flags
    assert_eq!(t.rename(b"/a", b"/c", gx::SHM_RENAME_NOREPLACE | gx::SHM_RENAME_EXCHANGE, ME), Err(EINVAL));
    assert_eq!(t.rename(b"/a", b"/c", 4, ME), Err(EINVAL));
    assert_eq!(t.rename(b"/a", b"c", 0, ME), Err(EINVAL));
    assert_eq!(t.rename(b"/zz", b"/c", 0, ME), Err(ENOENT));
    // onto itself: nothing changes
    assert_eq!(t.rename(b"/a", b"/a", gx::SHM_RENAME_NOREPLACE, ME), Ok(()));
    assert_eq!(t.rename(b"/a", b"/b", gx::SHM_RENAME_NOREPLACE, ME), Err(EEXIST));
    // exchange swaps
    assert_eq!(t.rename(b"/a", b"/b", gx::SHM_RENAME_EXCHANGE, ME), Ok(()));
    assert_eq!(t.open(b"/a", &plain, 0, 0, ME, || 9), Ok((2, false)));
    assert_eq!(t.open(b"/b", &plain, 0, 0, ME, || 9), Ok((1, false)));
    // exchange with a missing target is ENOENT (nothing moves); a plain rename moves
    assert_eq!(t.rename(b"/a", b"/c", gx::SHM_RENAME_EXCHANGE, ME), Err(ENOENT));
    assert_eq!(t.open(b"/a", &plain, 0, 0, ME, || 9), Ok((2, false)));
    assert_eq!(t.rename(b"/a", b"/c", 0, ME), Ok(()));
    assert_eq!(t.open(b"/a", &plain, 0, 0, ME, || 9), Err(ENOENT));
    // the flags are a C int: upper register bits are ignored
    assert_eq!(t.rename(b"/c", b"/d", 0xffff_ffff_0000_0000, ME), Ok(()));
    assert_eq!(t.rename(b"/d", b"/c", 0, ME), Ok(()));
    // a plain rename replaces the target (whose object is dropped)
    assert_eq!(t.rename(b"/b", b"/c", 0, ME), Ok(()));
    assert_eq!(t.open(b"/c", &plain, 0, 0, ME, || 9), Ok((1, false)));
    assert_eq!(t.len(), 1);
    // replacing another user's object needs access to it too
    t.open(b"/o", &create, 0o600, 0, OTHER, || 7).unwrap();
    assert_eq!(t.rename(b"/c", b"/o", 0, ME), Err(EACCES));
    assert_eq!(t.unlink(b"/c", ME), Ok(1));
    assert_eq!(t.unlink(b"/c", ME), Err(ENOENT));
    assert_eq!(t.unlink(b"c", ME), Err(EINVAL));
    assert_eq!(t.unlink(b"/o", ROOT), Ok(7));
    assert_eq!(t.len(), 0);
}

#[test]
fn truncate_on_open_honours_seals() {
    assert_eq!(gx::trunc_allowed(0, 4096), Ok(true));
    assert_eq!(gx::trunc_allowed(gx::F_SEAL_SHRINK, 4096), Err(EPERM));
    assert_eq!(gx::trunc_allowed(gx::F_SEAL_SHRINK, 0), Ok(false));
    assert_eq!(gx::trunc_allowed(gx::F_SEAL_SEAL, 1), Ok(true));
}

#[test]
fn shown_names() {
    assert_eq!(gx::shown_name(None, Some(b"memfd:wayland-shm")), b"wayland-shm".to_vec());
    assert_eq!(gx::shown_name(None, Some(b"plain")), b"plain".to_vec());
    assert_eq!(gx::shown_name(None, Some(b"")), b"shm anon".to_vec());
    assert_eq!(gx::shown_name(None, None), b"shm anon".to_vec());
    assert_eq!(gx::shown_name(Some(b"/x"), Some(b"memfd:y")), b"/x".to_vec());
    assert_eq!(gx::shown_name(None, Some(&[b'a'; 400])).len(), 249);
}

#[test]
fn specialfd_requests() {
    let ev = |init: u32, f: u32| [init.to_le_bytes(), f.to_le_bytes()].concat();
    // eventfd(3, EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE) -> eventfd2(3, 0x80000|0x800|1)
    assert_eq!(gx::specialfd(gx::SPECIALFD_EVENTFD, &ev(3, gx::EFD_CLOEXEC | gx::EFD_NONBLOCK | gx::EFD_SEMAPHORE)), Ok((290, [3, 0x80801])));
    assert_eq!(gx::specialfd(gx::SPECIALFD_EVENTFD, &ev(0, 0)), Ok((290, [0, 0])));
    assert_eq!(gx::specialfd(gx::SPECIALFD_EVENTFD, &ev(0, 0x8)), Err(EINVAL));
    assert_eq!(gx::specialfd(gx::SPECIALFD_EVENTFD, &ev(0, 0)[..4]), Err(EINVAL));
    // inotify_init1(IN_NONBLOCK) -> Linux inotify_init1(0x800)
    assert_eq!(gx::specialfd(gx::SPECIALFD_INOTIFY, &gx::EFD_NONBLOCK.to_le_bytes()), Ok((294, [0x800, 0])));
    assert_eq!(gx::specialfd(gx::SPECIALFD_INOTIFY, &gx::EFD_CLOEXEC.to_le_bytes()), Ok((294, [0x80000, 0])));
    assert_eq!(gx::specialfd(gx::SPECIALFD_INOTIFY, &gx::EFD_SEMAPHORE.to_le_bytes()), Err(EINVAL));
    assert_eq!(gx::specialfd(9, &ev(0, 0)), Err(EINVAL));
}

#[test]
fn drm_ioctl_commands_from_freebsd() {
    use crate::display_fbsd::{command, to_linux, PERS_FREEBSD};
    // DRM_IOCTL_VERSION = _IOWR('d', 0x00, struct drm_version) (64 bytes): both ways equal
    assert_eq!(to_linux(0xC040_6400), Some(0xC040_6400));
    // DRM_IOCTL_MODE_CREATE_DUMB = _IOWR('d', 0xB2, 32 bytes)
    assert_eq!(to_linux(0xC020_64B2), Some(0xC020_64B2));
    // _IOW('d', 0x0d, 16 bytes) DRM_IOCTL_SET_CLIENT_CAP: FreeBSD IOC_IN 0x8.. -> Linux 0x4..
    assert_eq!(to_linux(0x8010_640D), Some(0x4010_640D));
    // _IOR('d', 0x01, 8) GET_UNIQUE-like: FreeBSD IOC_OUT 0x4.. -> Linux 0x8..
    assert_eq!(to_linux(0x4008_6401), Some(0x8008_6401));
    // DRM_IOCTL_DROP_MASTER = _IO('d', 0x1f): IOC_VOID -> 0
    assert_eq!(to_linux(0x2000_641F), Some(0x0000_641F));
    // _IOWINT (IOC_VOID with a length), no direction, high bits: not decodable
    assert_eq!(to_linux(0x2004_6400), None);
    assert_eq!(to_linux(0x0000_6400), None);
    assert_eq!(to_linux(0x1_C040_6400), None);
    // the largest FreeBSD length (8191) keeps its 13 bits
    assert_eq!(to_linux(0xDFFF_6412), Some(0xDFFF_6412 & 0x1FFF_FFFF | 0xC000_0000));
    // Linux callers are untouched; an undecodable FreeBSD one becomes 0 (ENOTTY)
    assert_eq!(command(0, 0x4010_640D), 0x4010_640D);
    assert_eq!(command(PERS_FREEBSD, 0x8010_640D), 0x4010_640D);
    assert_eq!(command(PERS_FREEBSD, 0x0000_6400), 0);
}

#[test]
fn int_arguments_truncated() {
    // garbage in the upper half of flags/shmflags (C ints) does not change the answer
    let r = gx::check_open(gx::SHM_ANON, 0xdead_beef_0000_0000 | gx::O_RDWR, 0x1234_5678_0000_0000 | gx::SHM_ALLOW_SEALING).unwrap();
    assert!(r.write && r.anon);
    assert_eq!(r.seals, 0);
    assert_eq!(gx::specialfd(0xffff_ffff_0000_0000 | gx::SPECIALFD_INOTIFY, &0u32.to_le_bytes()), Ok((294, [0, 0])));
}

#[test]
fn named_table_is_capped() {
    let mut t: gx::Names<u32> = gx::Names::new();
    let create = req(0x1000, gx::O_RDWR | gx::O_CREAT, 0);
    for i in 0..gx::MAX_NAMES {
        let name = format!("/n{}", i);
        assert_eq!(t.open(name.as_bytes(), &create, 0o600, 0, ME, || i as u32).map(|x| x.1), Ok(true));
    }
    assert_eq!(t.open(b"/one-more", &create, 0o600, 0, ME, || 0), Err(-23)); // ENFILE
    // an existing name still opens
    assert_eq!(t.open(b"/n7", &create, 0o600, 0, ME, || 0), Ok((7, false)));
    assert!(t.contains(b"/n7") && !t.contains(b"/one-more"));
    assert_eq!(t.objects().count(), gx::MAX_NAMES);
}
