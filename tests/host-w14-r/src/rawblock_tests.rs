//! zfs-server's [`FS_RAW_BLOCK`](crate::zfs::fsproto::FS_RAW_BLOCK): the kernel's disk
//! requests (the boot log) made through the server, so they never share the disk driver's
//! window with the server's own pool I/O (NUC run B: 28 KiB of a pool write in the log, a
//! pool block failing its checksum).

use crate::rawblock::*;
use crate::zfs::fsproto::RAW_MAX;

const DISK: u32 = 40;
const READ: u32 = 1;
const WRITE: u32 = 2;

/// A disk of 4 KiB blocks behind a driver that works only through its window `dw`.
struct Disk {
    blocks: Vec<[u8; 4096]>,
    dw: Vec<u8>,
    calls: Vec<(u32, [u64; 4])>,
}

impl Disk {
    fn new() -> Self {
        Disk { blocks: vec![[0u8; 4096]; 64], dw: vec![0u8; 192 * 1024], calls: Vec::new() }
    }
    /// The driver: unit 1, blocks from `args[0]`, `args[1]` of them, data at window offset 0.
    fn driver(blocks: &mut [[u8; 4096]], dw: &[u8], dwo: Option<&mut [u8]>, label: u32, a: [u64; 4]) -> i64 {
        assert_eq!(a[2], 0, "data at the window's start");
        let (b, n) = (a[0] as usize, a[1] as usize);
        if b + n > blocks.len() {
            return -5;
        }
        match label {
            WRITE => {
                for i in 0..n {
                    blocks[b + i].copy_from_slice(&dw[i * 4096..(i + 1) * 4096]);
                }
            }
            _ => {
                let o = dwo.unwrap();
                for i in 0..n {
                    o[i * 4096..(i + 1) * 4096].copy_from_slice(&blocks[b + i]);
                }
            }
        }
        0
    }
    /// One FS_RAW_BLOCK request from the kernel with its data in `kwin`.
    fn raw(&mut self, kwin: &mut [u8], a: [u64; 4]) -> i64 {
        let blocks = &mut self.blocks;
        let calls = &mut self.calls;
        let dwp = self.dw.as_mut_ptr();
        let dwl = self.dw.len();
        serve(kwin, a, Some(DISK), Some(&mut self.dw), READ, WRITE, |ep, label, args| {
            assert_eq!(ep, DISK);
            calls.push((label, args));
            // (the driver reads and writes the same window serve filled)
            let dw = unsafe { core::slice::from_raw_parts_mut(dwp, dwl) };
            let copy = dw.to_vec();
            Ok(Disk::driver(blocks, &copy, Some(dw), label, args))
        })
    }
}

fn pattern(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| seed ^ (i as u8).wrapping_mul(31) ^ (i >> 8) as u8).collect()
}

#[test]
fn the_kernel_writes_and_reads_its_blocks_through_the_server() {
    let mut d = Disk::new();
    let data = pattern(7, 3 * 4096);
    let mut kwin = vec![0u8; 192 * 1024];
    kwin[..data.len()].copy_from_slice(&data);
    assert_eq!(d.raw(&mut kwin, [data.len() as u64, 0, 10, how(DISK, 1, true)]), 0);
    assert_eq!(d.calls.last().unwrap(), &(WRITE, [10, 3, 0, 1]));
    assert_eq!(&d.blocks[11][..], &data[4096..8192]);
    let mut back = vec![0u8; 192 * 1024];
    assert_eq!(d.raw(&mut back, [data.len() as u64, 0, 10, how(DISK, 1, false)]), 0);
    assert_eq!(&back[..data.len()], &data[..]);
}

#[test]
fn server_io_between_kernel_requests_never_lands_in_the_log() {
    // run B's race: the server's own pool write and the kernel's log write each fill the
    // driver's window. Through the server they are one at a time: each disk call sees only
    // its own data.
    let mut d = Disk::new();
    let pool = pattern(0xA5, 7 * 4096); // "libspa-v4l2.so.dpkg-new"
    let log = vec![b'\n'; 8 * 4096];
    for round in 0..20u64 {
        // the server's own write (unit 0, the pool view) as its loop makes it
        d.dw[..pool.len()].copy_from_slice(&pool);
        let snap = d.dw.clone();
        Disk::driver(&mut d.blocks, &snap, None, WRITE, [32, 7, 0, 0]);
        // then the kernel's log write, served between the server's requests
        let mut kwin = vec![0u8; 192 * 1024];
        kwin[..log.len()].copy_from_slice(&log);
        assert_eq!(d.raw(&mut kwin, [log.len() as u64, 0, 0, how(DISK, 1, true)]), 0, "round {round}");
        for b in 0..8 {
            assert!(d.blocks[b].iter().all(|&c| c == b'\n'), "log block {b} clean in round {round}");
        }
        for b in 0..7 {
            assert_eq!(&d.blocks[32 + b][..], &pool[b * 4096..(b + 1) * 4096], "pool block {b} in round {round}");
        }
    }
}

#[test]
fn bad_requests_are_refused_without_touching_the_disk() {
    let mut d = Disk::new();
    let mut kwin = vec![1u8; 192 * 1024];
    // not whole blocks, nothing, too much, more than the kernel's window
    for len in [0u64, 100, 4097, (RAW_MAX + 4096) as u64] {
        assert_eq!(d.raw(&mut kwin, [len, 0, 0, how(DISK, 1, true)]), EINVAL, "len {len}");
    }
    let mut small = vec![0u8; 4096];
    assert_eq!(d.raw(&mut small, [8192, 0, 0, how(DISK, 1, false)]), EINVAL);
    // the pool view is the server's alone
    assert_eq!(d.raw(&mut kwin, [4096, 0, 0, how(DISK, 0, true)]), EPERM);
    // another disk: the kernel goes on directly (its own window, no race)
    assert_eq!(d.raw(&mut kwin, [4096, 0, 0, how(DISK + 1, 1, true)]), ENXIO);
    assert!(d.calls.is_empty());
    assert!(d.blocks.iter().all(|b| b.iter().all(|&c| c == 0)));
}

#[test]
fn no_disk_attached_or_driver_errors() {
    let mut kwin = vec![0u8; 8192];
    let mut dw = vec![0u8; 8192];
    let never = |_: u32, _: u32, _: [u64; 4]| -> Result<i64, i64> { panic!("no call") };
    assert_eq!(serve(&mut kwin, [4096, 0, 0, how(DISK, 1, false)], None, Some(&mut dw), READ, WRITE, never), ENXIO);
    assert_eq!(serve(&mut kwin, [4096, 0, 0, how(DISK, 1, false)], Some(DISK), None, READ, WRITE, never), ENXIO);
    // a failed read leaves the kernel's buffer alone
    kwin.fill(9);
    dw.fill(3);
    assert_eq!(serve(&mut kwin, [4096, 0, 0, how(DISK, 1, false)], Some(DISK), Some(&mut dw), READ, WRITE, |_, _, _| Ok(-5)), -5);
    assert!(kwin.iter().all(|&c| c == 9));
    assert_eq!(serve(&mut kwin, [4096, 0, 0, how(DISK, 1, false)], Some(DISK), Some(&mut dw), READ, WRITE, |_, _, _| Err(-110)), EIO);
    assert!(kwin.iter().all(|&c| c == 9));
}

#[test]
fn the_request_encoding_matches_the_kernels() {
    // fs/blockdev.rs builds args[3] as endpoint<<32 | unit<<1 | write
    for (ep, unit, w) in [(40u32, 1u64, true), (7, 0, false), (u32::MAX, 0x7FFF_FFFF, true)] {
        let k = (ep as u64) << 32 | (unit & 0x7FFF_FFFF) << 1 | w as u64;
        assert_eq!(how(ep, unit, w), k);
        let (_, _, e, u, ww) = decode([0, 0, 0, k]);
        assert_eq!((e, u, ww), (ep, unit, w));
    }
}
