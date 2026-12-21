//! Disks as the kernel sees them (`src/fs/blockdev.rs`) against fake block drivers, and the
//! partition tables it reads with `src/fs/gpt.rs`: scanning, byte-granular reads and
//! writes split into blocks and window-sized requests, the pool guard, BLKPG edits, re-reads.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Mutex;

use hydra_hosttests_t33::fake;
use hydra_hosttests_t33::fakefs;
use hydra_hosttests_t33::fs::blockdev::{self, BLOCK};
use hydra_hosttests_t33::fs::gpt::{self, crc32, guid_string, parse_guid, Kind, ESP_TYPE, HYDRA_POOL_TYPE};
use hydra_hosttests_t33::ipc::protocol::{ENDPOINT_BLOCK_DEV, ENDPOINT_USB_DISK, MSG_BLOCK_FLUSH, MSG_BLOCK_GET_SIZE, MSG_BLOCK_READ, MSG_BLOCK_REPLY, MSG_BLOCK_WRITE};
use hydra_hosttests_t33::ipc::service::WINDOW_SIZE;
use hydra_hosttests_t33::ipc::Message;

/// The disk list is global: one test at a time.
fn serial() -> std::sync::MutexGuard<'static, ()> {
    static L: Mutex<()> = Mutex::new(());
    let g = L.lock().unwrap_or_else(|e| e.into_inner());
    fake::reset();
    g
}

#[derive(Clone)]
struct FakeDisk {
    unit: u64,
    data: Vec<u8>,
    model: &'static str,
    removable: bool,
    pool: Option<(u64, u64)>,
}

/// Requests seen by the drivers: (endpoint, label, args).
type Log = Rc<RefCell<Vec<(u32, u32, [u64; 4])>>>;

/// Installs a block driver on `ep` serving `disks` (by unit); returns the shared disks and
/// the request log.
fn driver(ep: u32, disks: Vec<FakeDisk>) -> (Rc<RefCell<Vec<FakeDisk>>>, Log) {
    let disks = Rc::new(RefCell::new(disks));
    let log: Log = Rc::new(RefCell::new(Vec::new()));
    let (d2, l2) = (disks.clone(), log.clone());
    fakefs::set_handler(
        ep,
        Box::new(move |m: &Message, w: &mut [u8]| {
            l2.borrow_mut().push((ep, m.label, m.args));
            let unit = m.args[3];
            let mut disks = d2.borrow_mut();
            let Some(d) = disks.iter_mut().find(|d| d.unit == unit) else {
                return Ok(Message::with_args(MSG_BLOCK_REPLY, [(-19i64) as u64, 0, 0, 0]));
            };
            match m.label {
                MSG_BLOCK_GET_SIZE => {
                    w[..64].fill(0);
                    w[..d.model.len()].copy_from_slice(d.model.as_bytes());
                    w[40..44].copy_from_slice(&0u32.to_le_bytes());
                    let flags = d.removable as u32 | (d.pool.is_some() as u32) << 1;
                    w[44..48].copy_from_slice(&flags.to_le_bytes());
                    let (pb, pn) = d.pool.unwrap_or((0, 0));
                    w[48..56].copy_from_slice(&pb.to_le_bytes());
                    w[56..64].copy_from_slice(&pn.to_le_bytes());
                    Ok(Message::with_args(MSG_BLOCK_REPLY, [0, d.data.len() as u64 / BLOCK, 0, 0]))
                }
                MSG_BLOCK_READ | MSG_BLOCK_WRITE => {
                    let (at, n) = (m.args[0] as usize * BLOCK as usize, m.args[1] as usize * BLOCK as usize);
                    assert!(n <= WINDOW_SIZE, "one request fits the window");
                    if at + n > d.data.len() {
                        return Ok(Message::with_args(MSG_BLOCK_REPLY, [(-5i64) as u64, 0, 0, 0]));
                    }
                    if m.label == MSG_BLOCK_READ {
                        w[..n].copy_from_slice(&d.data[at..at + n]);
                    } else {
                        d.data[at..at + n].copy_from_slice(&w[..n]);
                    }
                    Ok(Message::with_args(MSG_BLOCK_REPLY, [0, m.args[1], 0, 0]))
                }
                MSG_BLOCK_FLUSH => Ok(Message::with_args(MSG_BLOCK_REPLY, [0; 4])),
                _ => Ok(Message::with_args(0x1, [0; 4])),
            }
        }),
    );
    (disks, log)
}

fn put_mbr(d: &mut [u8], slot: usize, ty: u8, start_lba: u32, sectors: u32) {
    let e = &mut d[446 + slot * 16..446 + slot * 16 + 16];
    e[4] = ty;
    e[8..12].copy_from_slice(&start_lba.to_le_bytes());
    e[12..16].copy_from_slice(&sectors.to_le_bytes());
    d[510] = 0x55;
    d[511] = 0xAA;
    d[440..444].copy_from_slice(&0xDEADBEEFu32.to_le_bytes());
}

/// A GPT (512-byte sectors) with an ESP and a pool partition.
fn put_gpt(d: &mut [u8]) {
    let mut ent = vec![0u8; 128 * 128];
    let mut put = |i: usize, ty: [u8; 16], uniq: u8, first: u64, last: u64, name: &str| {
        let e = &mut ent[i * 128..(i + 1) * 128];
        e[0..16].copy_from_slice(&ty);
        e[16..32].copy_from_slice(&[uniq; 16]);
        e[32..40].copy_from_slice(&first.to_le_bytes());
        e[40..48].copy_from_slice(&last.to_le_bytes());
        for (k, c) in name.encode_utf16().enumerate() {
            e[56 + 2 * k..58 + 2 * k].copy_from_slice(&c.to_le_bytes());
        }
    };
    put(0, ESP_TYPE, 0x11, 2048, 4095, "EFI");
    put(1, HYDRA_POOL_TYPE, 0x22, 4096, 8191, "Hydra");
    put(2, HYDRA_POOL_TYPE, 0x33, 9000, 8999, "backwards"); // skipped: last < first
    d[1024..1024 + ent.len()].copy_from_slice(&ent);
    let ecrc = crc32(&ent);
    let h = &mut d[512..512 + 92];
    h[0..8].copy_from_slice(b"EFI PART");
    h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
    h[12..16].copy_from_slice(&92u32.to_le_bytes());
    h[56..72].copy_from_slice(&[0xAB; 16]);
    h[72..80].copy_from_slice(&2u64.to_le_bytes());
    h[80..84].copy_from_slice(&128u32.to_le_bytes());
    h[84..88].copy_from_slice(&128u32.to_le_bytes());
    h[88..92].copy_from_slice(&ecrc.to_le_bytes());
    let hc = crc32(&d[512..604]);
    d[528..532].copy_from_slice(&hc.to_le_bytes());
}

fn disk(unit: u64, mib: usize, model: &'static str) -> FakeDisk {
    FakeDisk { unit, data: vec![0u8; mib << 20], model, removable: false, pool: None }
}

#[test]
fn scan_finds_every_drivers_disks_and_their_tables() {
    let _g = serial();
    let mut a = disk(1, 8, "QEMU HARDDISK");
    put_gpt(&mut a.data);
    a.pool = Some((512, 512)); // the pool at 2..4 MiB
    let mut b = disk(2, 4, "SECOND");
    put_mbr(&mut b.data, 0, 0x83, 2048, 2048);
    put_mbr(&mut b.data, 1, 0x0C, 4096, 1024);
    let (_ata, _) = driver(ENDPOINT_BLOCK_DEV, vec![a, b]);
    // A USB stick as unit 3 (units 1 and 2 missing: gaps are looked past)
    let mut u = disk(3, 2, "USB STICK");
    u.removable = true;
    let (_usb, _) = driver(ENDPOINT_USB_DISK, vec![u]);
    blockdev::scan();
    let all = blockdev::disks();
    assert_eq!(all.iter().map(|d| d.name.as_str()).collect::<Vec<_>>(), vec!["sda", "sdb", "sdc"]);
    let sda = &all[0];
    assert_eq!((sda.model.as_str(), sda.bytes, sda.sector_size, sda.removable), ("QEMU HARDDISK", 8 << 20, 512, false));
    assert_eq!(sda.pool, Some((2 << 20, 4 << 20)));
    assert_eq!(sda.table.map(|t| t.0), Some(Kind::Gpt));
    assert_eq!(sda.parts.len(), 2);
    assert_eq!(sda.part(1).unwrap().entry.as_ref().unwrap().name, "EFI");
    assert_eq!((sda.part(2).unwrap().start, sda.part(2).unwrap().len), (4096 * 512, 4096 * 512));
    assert!(sda.part(3).is_none());
    let sdb = &all[1];
    assert_eq!(sdb.table.map(|t| t.0), Some(Kind::Mbr));
    assert_eq!(sdb.table.unwrap().1[..4], 0xDEADBEEFu32.to_le_bytes());
    assert_eq!(sdb.parts.iter().map(|p| p.entry.as_ref().unwrap().mbr_type).collect::<Vec<_>>(), vec![0x83, 0x0C]);
    let sdc = &all[2];
    assert_eq!((sdc.endpoint, sdc.unit, sdc.removable, sdc.table.is_none()), (ENDPOINT_USB_DISK, 3, true, true));
    assert!(blockdev::disk(3).is_none());
    assert!(fake::klog_take().contains("[disks] sda: 'QEMU HARDDISK' 8 MiB on endpoint 0x21 unit 1, 2 partitions, the pool at 2..4 MiB"));
    // The table helpers
    let t = gpt::read_table(&mut |off, buf| blockdev::read_at(0, off, buf).map_or(false, |n| n == buf.len()), 8 << 20).unwrap();
    assert_eq!(t.by_type(&HYDRA_POOL_TYPE).unwrap().number, 2);
    assert_eq!(t.by_guid(&[0x11; 16]).unwrap().number, 1);
    assert!(t.by_guid(&[0x99; 16]).is_none());
}

#[test]
fn disk_names_go_past_z() {
    let _g = serial();
    // 28 small disks on one driver: sda..sdz, sdaa, sdab
    let disks: Vec<FakeDisk> = (1..=28).map(|u| disk(u, 0, "D")).map(|mut d| {
        d.data = vec![0u8; 16384];
        d
    }).collect();
    driver(ENDPOINT_BLOCK_DEV, disks);
    fakefs::set_offline(ENDPOINT_USB_DISK, true);
    blockdev::scan();
    let names: Vec<String> = blockdev::disks().into_iter().map(|d| d.name).collect();
    assert_eq!(names.len(), 28);
    assert_eq!((names[25].as_str(), names[26].as_str(), names[27].as_str()), ("sdz", "sdaa", "sdab"));
}

#[test]
fn unaligned_reads_and_writes_are_split_into_blocks() {
    let _g = serial();
    let mut a = disk(1, 4, "RW");
    for (i, b) in a.data.iter_mut().enumerate() {
        *b = (i % 253) as u8;
    }
    let (disks, log) = driver(ENDPOINT_BLOCK_DEV, vec![a]);
    fakefs::set_offline(ENDPOINT_USB_DISK, true);
    blockdev::scan();
    let size = 4u64 << 20;
    // An unaligned read across blocks and windows
    let mut buf = vec![0u8; 600_000];
    assert_eq!(blockdev::read_at(0, 1000, &mut buf), Ok(600_000));
    assert!(buf.iter().enumerate().all(|(i, &b)| b == ((i + 1000) % 253) as u8));
    // At the end: fewer bytes; past it: none
    let mut tail = vec![0u8; 100];
    assert_eq!(blockdev::read_at(0, size - 10, &mut tail), Ok(10));
    assert_eq!(blockdev::read_at(0, size, &mut tail), Ok(0));
    assert_eq!(blockdev::read_at(7, 0, &mut tail), Err(-19));
    // Writes: partial blocks are read, changed and written back
    log.borrow_mut().clear();
    let data = vec![0xEEu8; 9000];
    assert_eq!(blockdev::write_at(0, 4090, &data), Ok(9000));
    let d = disks.borrow()[0].data.clone();
    assert!(d[4090..13090].iter().all(|&b| b == 0xEE));
    assert_eq!(d[4089], (4089 % 253) as u8);
    assert_eq!(d[13090], (13090 % 253) as u8);
    let reads = log.borrow().iter().filter(|r| r.1 == MSG_BLOCK_READ).count();
    assert_eq!(reads, 2, "the first and the last block were partial");
    // A big aligned write goes a window at a time
    log.borrow_mut().clear();
    let big = vec![0x11u8; 600 * 1024];
    assert_eq!(blockdev::write_at(0, 0, &big), Ok(big.len()));
    let writes: Vec<u64> = log.borrow().iter().filter(|r| r.1 == MSG_BLOCK_WRITE).map(|r| r.2[1]).collect();
    assert_eq!(writes, vec![64, 64, 22]);
    // Past the end
    assert_eq!(blockdev::write_at(0, size, b"x"), Err(-28));
    assert_eq!(blockdev::write_at(0, size, b""), Ok(0));
    assert_eq!(blockdev::write_at(0, size - 2, b"abcd"), Ok(2));
    // zero_range
    blockdev::zero_range(0, 100, 5000).unwrap();
    assert!(disks.borrow()[0].data[100..5100].iter().all(|&b| b == 0));
    assert_eq!(disks.borrow()[0].data[5100], 0x11);
    // flush
    log.borrow_mut().clear();
    blockdev::flush(0).unwrap();
    assert_eq!(log.borrow()[0].1, MSG_BLOCK_FLUSH);
    assert_eq!(blockdev::flush(5), Err(-19));
}

#[test]
fn the_pool_is_never_written_and_its_disk_is_busy() {
    let _g = serial();
    let mut a = disk(1, 4, "POOL");
    a.pool = Some((256, 256)); // 1..2 MiB
    put_mbr(&mut a.data, 0, 0x83, 2048, 2048); // 1..2 MiB: the pool's partition
    let b = disk(2, 4, "OTHER");
    let (_d, log) = driver(ENDPOINT_BLOCK_DEV, vec![a, b]);
    fakefs::set_offline(ENDPOINT_USB_DISK, true);
    blockdev::scan();
    let d = blockdev::disk(0).unwrap();
    assert!(d.touches_pool(1 << 20, (1 << 20) + 1));
    assert!(!d.touches_pool(0, 1 << 20));
    assert_eq!(blockdev::write_at(0, (1 << 20) - 1, b"xx"), Err(-16));
    assert_eq!(blockdev::write_at(0, 0, b"ok"), Ok(2));
    assert_eq!(blockdev::reread(0), Err(-16));
    assert_eq!(blockdev::reread(9), Err(-19));
    assert_eq!(blockdev::blkpg(0, 2, 1, 0, 0), Err(-16), "the pool's partition stays");
    // flush_all skips the pool's disk
    log.borrow_mut().clear();
    blockdev::flush_all();
    let flushed: Vec<u64> = log.borrow().iter().filter(|r| r.1 == MSG_BLOCK_FLUSH).map(|r| r.2[3]).collect();
    assert_eq!(flushed, vec![2]);
}

#[test]
fn blkpg_edits_and_reread_restores_the_table() {
    let _g = serial();
    let mut a = disk(1, 4, "EDIT");
    put_mbr(&mut a.data, 0, 0x83, 2048, 1024);
    let (disks, _) = driver(ENDPOINT_BLOCK_DEV, vec![a]);
    fakefs::set_offline(ENDPOINT_USB_DISK, true);
    blockdev::scan();
    let gen = blockdev::disk(0).unwrap().generation;
    let mib = 1u64 << 20;
    assert_eq!(blockdev::blkpg(0, 1, 0, mib, mib), Err(-22), "number 0");
    assert_eq!(blockdev::blkpg(0, 1, 16, mib, mib), Err(-22), "number 16");
    assert_eq!(blockdev::blkpg(0, 1, 1, 2 * mib, mib), Err(-16), "1 exists");
    assert_eq!(blockdev::blkpg(0, 1, 2, mib + 4096, mib), Err(-22), "overlaps 1");
    assert_eq!(blockdev::blkpg(0, 1, 2, 2 * mib + 1, mib), Err(-22), "not sector aligned");
    assert_eq!(blockdev::blkpg(0, 1, 2, 3 * mib, 2 * mib), Err(-22), "past the end");
    assert_eq!(blockdev::blkpg(0, 1, 2, 2 * mib, 0), Err(-22), "empty");
    assert_eq!(blockdev::blkpg(0, 1, 3, 3 * mib, mib), Ok(()));
    assert_eq!(blockdev::blkpg(0, 1, 2, 2 * mib, mib), Ok(()));
    let d = blockdev::disk(0).unwrap();
    assert_eq!(d.parts.iter().map(|p| p.number).collect::<Vec<_>>(), vec![1, 2, 3], "kept in number order");
    assert!(d.part(2).unwrap().entry.is_none(), "not in the table");
    assert_eq!(d.generation, gen + 2);
    // resize
    assert_eq!(blockdev::blkpg(0, 3, 2, 2 * mib, mib / 2), Ok(()));
    assert_eq!(blockdev::disk(0).unwrap().part(2).unwrap().len, mib / 2);
    assert_eq!(blockdev::blkpg(0, 3, 2, 2 * mib + 512, mib), Err(-22), "the start may not move");
    assert_eq!(blockdev::blkpg(0, 3, 2, 2 * mib, 8 * mib), Err(-22));
    assert_eq!(blockdev::blkpg(0, 3, 9, 0, mib), Err(-6));
    // delete
    assert_eq!(blockdev::blkpg(0, 2, 3, 0, 0), Ok(()));
    assert_eq!(blockdev::blkpg(0, 2, 3, 0, 0), Err(-6));
    assert_eq!(blockdev::blkpg(0, 7, 1, 0, 0), Err(-22), "unknown operation");
    assert_eq!(blockdev::blkpg(4, 1, 1, 0, 0), Err(-19));
    // A new table on the disk, read again
    put_mbr(&mut disks.borrow_mut()[0].data, 1, 0x07, 4096, 2048);
    let g2 = blockdev::disk(0).unwrap().generation;
    blockdev::reread(0).unwrap();
    let d = blockdev::disk(0).unwrap();
    assert_eq!(d.parts.iter().map(|p| p.number).collect::<Vec<_>>(), vec![1, 2]);
    assert_eq!(d.generation, g2 + 1);
}

#[test]
fn driver_failures() {
    let _g = serial();
    let mut a = disk(1, 1, "FLAKY");
    a.data.truncate(8192 + 4096);
    driver(ENDPOINT_BLOCK_DEV, vec![a]);
    fakefs::set_offline(ENDPOINT_USB_DISK, true);
    blockdev::scan();
    assert_eq!(blockdev::disks().len(), 1);
    // The driver goes away
    fakefs::set_offline(ENDPOINT_BLOCK_DEV, true);
    let mut b = [0u8; 16];
    assert_eq!(blockdev::read_at(0, 0, &mut b), Err(-19));
    fakefs::set_offline(ENDPOINT_BLOCK_DEV, false);
    // A reply with another label; a reply with an error status
    fakefs::set_handler(ENDPOINT_BLOCK_DEV, Box::new(|_: &Message, _: &mut [u8]| Ok(Message::with_args(0x77, [0; 4]))));
    assert_eq!(blockdev::read_at(0, 0, &mut b), Err(-5));
    fakefs::set_handler(ENDPOINT_BLOCK_DEV, Box::new(|_: &Message, _: &mut [u8]| Ok(Message::with_args(MSG_BLOCK_REPLY, [(-30i64) as u64, 0, 0, 0]))));
    assert_eq!(blockdev::write_at(0, 0, &[1u8; 4096]), Err(-30));
    assert_eq!(blockdev::flush(0), Err(-30));
    // The window disappears
    fakefs::drop_window(ENDPOINT_BLOCK_DEV);
    assert_eq!(blockdev::read_at(0, 0, &mut b), Err(-19));
}

#[test]
fn guid_text_and_odd_tables() {
    assert_eq!(guid_string(&ESP_TYPE), "c12a7328-f81f-11d2-ba4b-00a0c93ec93b");
    assert_eq!(parse_guid(&guid_string(&HYDRA_POOL_TYPE)), Some(HYDRA_POOL_TYPE));
    assert_eq!(parse_guid("7685a0b8-df41-47eb-af4f-02ce6fb0187"), None);
    assert_eq!(parse_guid("zz85a0b8-df41-47eb-af4f-02ce6fb01879"), None);
    let mut rd = |img: &Vec<u8>| {
        let img = img.clone();
        let len = img.len() as u64;
        gpt::read_table(&mut |off, buf: &mut [u8]| {
            let o = off as usize;
            if o + buf.len() > img.len() {
                return false;
            }
            buf.copy_from_slice(&img[o..o + buf.len()]);
            true
        }, len)
    };
    // Too small, no signature, a FAT boot sector, a bad boot flag, a lone protective entry
    assert!(rd(&vec![0u8; 4096]).is_none());
    assert!(rd(&vec![0u8; 1 << 20]).is_none());
    let mut fat = vec![0u8; 1 << 20];
    put_mbr(&mut fat, 0, 0x0C, 1, 100);
    fat[82..87].copy_from_slice(b"FAT32");
    assert!(rd(&fat).is_none());
    let mut flag = vec![0u8; 1 << 20];
    put_mbr(&mut flag, 0, 0x83, 1, 100);
    flag[446] = 0x12;
    assert!(rd(&flag).is_none());
    let mut prot = vec![0u8; 1 << 20];
    put_mbr(&mut prot, 0, 0xEE, 1, 100);
    assert!(rd(&prot).is_none());
    // A GPT whose header checksum is wrong falls back to the MBR
    let mut g = vec![0u8; 8 << 20];
    put_gpt(&mut g);
    put_mbr(&mut g, 0, 0x83, 2048, 100);
    g[530] ^= 0xFF;
    assert_eq!(rd(&g).unwrap().kind, Kind::Mbr);
}

// wave16 GM begin: review round 1, wrong-disk I/O after a restart of the USB driver

/// A USB stick as usb-driver serves it: its number, generation, model and data.
struct Stick {
    disk: u32,
    generation: u32,
    model: &'static str,
    data: Vec<u8>,
}

/// A fake usb-driver: `MSG_BLOCK_LIST`, and block requests whose unit word carries the
/// generation the kernel means (refused with `ENODEV` when another stick is there).
fn usb_driver(sticks: Vec<Stick>) -> (Rc<RefCell<Vec<Stick>>>, Log) {
    use hydra_hosttests_t33::ipc::protocol::{BLOCK_LIST_RECORD, MSG_BLOCK_LIST};
    let sticks = Rc::new(RefCell::new(sticks));
    let log: Log = Rc::new(RefCell::new(Vec::new()));
    let (s2, l2) = (sticks.clone(), log.clone());
    fakefs::set_handler(
        ENDPOINT_USB_DISK,
        Box::new(move |m: &Message, w: &mut [u8]| {
            l2.borrow_mut().push((ENDPOINT_USB_DISK, m.label, m.args));
            let mut sticks = s2.borrow_mut();
            let reply = |s: i64, v: u64| Ok(Message::with_args(MSG_BLOCK_REPLY, [s as u64, v, 0, 0]));
            if m.label == MSG_BLOCK_LIST {
                for (i, s) in sticks.iter().enumerate() {
                    let r = &mut w[i * BLOCK_LIST_RECORD..(i + 1) * BLOCK_LIST_RECORD];
                    r.fill(0);
                    r[0..4].copy_from_slice(&s.disk.to_le_bytes());
                    r[4..8].copy_from_slice(&s.generation.to_le_bytes());
                    r[8..16].copy_from_slice(&(s.data.len() as u64 / BLOCK).to_le_bytes());
                    r[23] = 1 | 4;
                }
                return Ok(Message::with_args(MSG_BLOCK_REPLY, [0, sticks.len() as u64, 7, 0]));
            }
            let (unit, want) = (m.args[3] & 0xFFFF_FFFF, (m.args[3] >> 32) as u32);
            let Some(s) = sticks.iter_mut().find(|s| s.disk as u64 + 1 == unit) else { return reply(-19, 0) };
            if want != 0 && want != s.generation {
                return reply(-19, 0);
            }
            if m.label == 0x2009 {
                // MSG_BLOCK_EJECT (w23-u review 2): what the kernel's other tasks do meanwhile
                if let Some(f) = ON_EJECT.take() {
                    f();
                }
                return reply(0, 0);
            }
            match m.label {
                MSG_BLOCK_GET_SIZE if s.model == "NO SIZE" => reply(-5, 0),
                MSG_BLOCK_GET_SIZE => {
                    w[..64].fill(0);
                    w[..s.model.len()].copy_from_slice(s.model.as_bytes());
                    w[44..48].copy_from_slice(&1u32.to_le_bytes());
                    reply(0, s.data.len() as u64 / BLOCK)
                }
                MSG_BLOCK_READ | MSG_BLOCK_WRITE => {
                    let (at, n) = (m.args[0] as usize * BLOCK as usize, m.args[1] as usize * BLOCK as usize);
                    if m.label == MSG_BLOCK_READ {
                        w[..n].copy_from_slice(&s.data[at..at + n]);
                    } else {
                        s.data[at..at + n].copy_from_slice(&w[..n]);
                    }
                    reply(0, m.args[1])
                }
                _ => reply(0, 0),
            }
        }),
    );
    (sticks, log)
}

thread_local! {
    /// Run by the fake usb-driver while it powers a disk off (`MSG_BLOCK_EJECT`).
    static ON_EJECT: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
}

// w23-u review 2: while the USB driver powers a stick off (up to 15 s) its writes are not
// gathered and reported done, to be thrown away after: they fail, as reads do; what was
// gathered before is written first
#[test]
fn writes_while_a_stick_is_powered_off_fail_instead_of_being_lost() {
    let _g = serial();
    rescan_mode(false);
    fakefs::set_offline(ENDPOINT_BLOCK_DEV, true);
    let (sticks, log) = usb_driver(vec![stick(0, 0x8000_00A1, "STICK A", 0)]);
    blockdev::scan();
    assert_eq!(blockdev::write_buffered(0, 512, &[7u8; 512]), Ok(512));
    assert!(log.borrow().iter().all(|r| r.1 != MSG_BLOCK_WRITE), "gathered");
    let seen = Rc::new(RefCell::new(Vec::new()));
    let s2 = seen.clone();
    ON_EJECT.set(Some(Box::new(move || {
        let mut b = [0u8; 512];
        s2.borrow_mut().push((blockdev::write_buffered(0, 8192, &[9u8; 512]), blockdev::read_at(0, 0, &mut b), blockdev::flush(0)));
    })));
    assert_eq!(blockdev::eject(0), Ok(()));
    assert!(ON_EJECT.take().is_none(), "the driver was asked");
    assert_eq!(*seen.borrow(), vec![(Err(-19), Err(-19), Err(-19))]);
    let s = sticks.borrow();
    assert!(s[0].data[512..1024].iter().all(|&x| x == 7), "written before the power-off");
    assert!(s[0].data[8192..8704].iter().all(|&x| x == 0));
    drop(s);
    assert_eq!(blockdev::write_buffered(0, 0, &[1u8; 512]), Err(-19));
    assert!(blockdev::powered_off(0));
    assert!(!fake::klog_take().contains("lost"));
}

// w23-u review 2: past the 12 MiB all sticks may hold, the runs of the stick that gathered
// first go out, not the small write's own
#[test]
fn past_the_shared_limit_the_oldest_sticks_writes_go_out() {
    let _g = serial();
    rescan_mode(false);
    fakefs::set_offline(ENDPOINT_BLOCK_DEV, true);
    let sticks: Vec<Stick> = (0..5).map(|i| Stick { disk: i, generation: 0x8000_0100 + i, model: "STICK", data: vec![0u8; 8 << 20] }).collect();
    let (sticks, log) = usb_driver(sticks);
    blockdev::scan();
    assert_eq!(blockdev::disks().len(), 5);
    let chunk = vec![5u8; 64 << 10];
    for d in 0..4 {
        fake::TICKS.set(fake::TICKS.get() + 10); // (disk 0 gathered first)
        // (three runs of 1 MiB, apart: a full run is not written out until it would grow)
        for k in 0..48u64 {
            let at = (k / 16) * (2 << 20) + (k % 16) * chunk.len() as u64;
            assert_eq!(blockdev::write_buffered(d, at, &chunk), Ok(chunk.len()));
        }
    }
    let writes = |unit: u64| log.borrow().iter().filter(|r| r.1 == MSG_BLOCK_WRITE && r.2[3] & 0xFFFF_FFFF == unit).count();
    assert_eq!((0..5).map(|d| writes(d + 1)).sum::<usize>(), 0, "12 MiB gathered, none written yet: {:?}", (0..5).map(|d| writes(d + 1)).collect::<Vec<_>>());
    assert_eq!(blockdev::write_buffered(4, 100, &[6u8; 512]), Ok(512));
    assert!(writes(1) > 0, "the oldest stick's runs written");
    assert_eq!((writes(2), writes(3), writes(4), writes(5)), (0, 0, 0, 0));
    assert!((0..3).all(|r| sticks.borrow()[0].data[r * (2 << 20)..r * (2 << 20) + (1 << 20)].iter().all(|&x| x == 5)));
    for d in 0..5 {
        assert_eq!(blockdev::flush(d), Ok(()));
    }
    assert!(sticks.borrow()[4].data[100..612].iter().all(|&x| x == 6));
}

// w23-u review 2: the same stick plugged in again before the rescan after its power-off ran
// (same number, generation, size and model) is a new disk, not the powered-off one, whose
// requests all fail
#[test]
fn a_stick_plugged_in_again_before_the_rescan_is_a_new_disk() {
    let _g = serial();
    rescan_mode(false);
    fakefs::set_offline(ENDPOINT_BLOCK_DEV, true);
    let (_sticks, _log) = usb_driver(vec![stick(0, 0x8000_00A1, "STICK A", 0xAA)]);
    blockdev::scan();
    assert_eq!(blockdev::eject(0), Ok(()));
    let mut b = [0u8; 512];
    assert_eq!(blockdev::read_at(0, 0, &mut b), Err(-19));
    blockdev::USB_GEN_SEEN.store(6, std::sync::atomic::Ordering::Release);
    let (added, removed) = blockdev::usb_rescan().unwrap();
    assert_eq!((added, removed), (vec![1], vec![0]));
    let all = blockdev::disks();
    assert!(all[0].gone && !all[1].gone);
    assert_eq!(blockdev::read_at(1, 0, &mut b), Ok(512));
    assert!(b.iter().all(|&x| x == 0xAA));
    assert!(!blockdev::powered_off(1));
}

fn stick(disk: u32, generation: u32, model: &'static str, fill: u8) -> Stick {
    Stick { disk, generation, model, data: vec![fill; 1 << 20] }
}

fn rescan_mode(runs: bool) {
    use hydra_hosttests_t33::compat::linux::devices::{RESCANS_ASKED, RESCAN_RUNS};
    RESCAN_RUNS.set(runs);
    RESCANS_ASKED.set(0);
}

#[test]
fn usb_requests_carry_the_disks_generation() {
    let _g = serial();
    rescan_mode(false);
    fakefs::set_offline(ENDPOINT_BLOCK_DEV, true);
    let (_s, log) = usb_driver(vec![stick(0, 0x8000_00A1, "STICK A", 0xAA), stick(1, 0x0000_0B02, "STICK B", 0xBB)]);
    blockdev::scan();
    let all = blockdev::disks();
    assert_eq!(all.iter().map(|d| (d.name.as_str(), d.unit, d.usb_gen)).collect::<Vec<_>>(), vec![("sda", 1, 0x8000_00A1), ("sdb", 2, 0x0B02)]);
    log.borrow_mut().clear();
    let mut b = [0u8; 512];
    assert_eq!(blockdev::read_at(1, 4096, &mut b), Ok(512));
    assert!(b.iter().all(|&x| x == 0xBB));
    let reads: Vec<u64> = log.borrow().iter().filter(|r| r.1 == MSG_BLOCK_READ).map(|r| r.2[3]).collect();
    assert_eq!(reads, vec![0x0B02u64 << 32 | 2]);
    assert!(blockdev::flush(0).is_ok());
    assert_eq!(log.borrow().last().unwrap().2[3], 0x8000_00A1u64 << 32 | 1);
    rescan_mode(false);
}

#[test]
fn no_usb_request_before_the_list_is_made_again_after_a_restart() {
    let _g = serial();
    rescan_mode(false);
    fakefs::set_offline(ENDPOINT_BLOCK_DEV, true);
    let (sticks, log) = usb_driver(vec![stick(0, 0x8000_00A1, "STICK A", 0xAA), stick(1, 0x8000_00B2, "STICK B", 0xBB)]);
    blockdev::scan();
    // The driver restarts and numbers the sticks the other way round; its list generation
    // counts as before (no change to see there)
    {
        let mut s = sticks.borrow_mut();
        s[0].disk = 1;
        s[1].disk = 0;
    }
    fakefs::set_server(ENDPOINT_USB_DISK, 2);
    assert!(blockdev::usb_restarted());
    log.borrow_mut().clear();
    // Nobody makes the list: the request waits, then fails, and never reached the driver
    let mut b = [0u8; 4096];
    assert_eq!(blockdev::read_at(0, 0, &mut b), Err(-19));
    assert!(log.borrow().iter().all(|r| r.1 != MSG_BLOCK_READ && r.1 != MSG_BLOCK_WRITE));
    assert!(hydra_hosttests_t33::compat::linux::devices::RESCANS_ASKED.get() > 0);
    // The hot-plug task makes it: both sticks keep their names under their new numbers
    rescan_mode(true);
    assert_eq!(blockdev::write_at(0, 0, &[0x5A; 4096]), Ok(4096));
    assert!(!blockdev::usb_restarted());
    let all = blockdev::disks();
    assert_eq!(all.iter().map(|d| (d.name.as_str(), d.unit, d.gone)).collect::<Vec<_>>(), vec![("sda", 2, false), ("sdb", 1, false)]);
    assert_eq!(sticks.borrow()[0].data[..4096], [0x5A; 4096]);
    assert!(sticks.borrow()[1].data.iter().all(|&x| x == 0xBB), "stick B untouched");
    assert!(fake::klog_take().contains("[disks] sda: 'STICK A' is USB disk 1 now (was 0): kept"));
    rescan_mode(false);
}

#[test]
fn a_stick_without_a_serial_is_new_after_a_restart() {
    let _g = serial();
    rescan_mode(true);
    fakefs::set_offline(ENDPOINT_BLOCK_DEV, true);
    let (sticks, _log) = usb_driver(vec![stick(0, 0x0000_1234, "NO SERIAL", 0x11), stick(1, 0x8000_00B2, "STICK B", 0xBB)]);
    blockdev::scan();
    // The restarted driver: the weak stick gets a new generation, the strong one moved to
    // number 0, and another stick of the strong one's generation but another model at 2
    {
        let mut s = sticks.borrow_mut();
        s[0].generation = 0x0000_7777;
        s[0].disk = 1;
        s[1].disk = 0;
    }
    fakefs::set_server(ENDPOINT_USB_DISK, 2);
    let mut b = [0u8; 4096];
    // the weak one is gone: its requests fail, never served by whatever is at its number
    assert_eq!(blockdev::read_at(0, 0, &mut b), Err(-19));
    let all = blockdev::disks();
    assert!(all[0].gone);
    assert_eq!((all[1].name.as_str(), all[1].unit, all[1].gone), ("sdb", 1, false));
    // and it is there again as a new disk with the lowest free name
    assert_eq!((all[2].name.as_str(), all[2].unit, all[2].usb_gen, all[2].gone), ("sda", 2, 0x7777, false));
    assert_eq!(blockdev::read_at(1, 0, &mut b), Ok(4096));
    assert!(b.iter().all(|&x| x == 0xBB));
    rescan_mode(false);
}

#[test]
fn a_strong_generation_with_another_size_or_model_is_another_disk() {
    let _g = serial();
    rescan_mode(true);
    fakefs::set_offline(ENDPOINT_BLOCK_DEV, true);
    let (sticks, _log) = usb_driver(vec![stick(0, 0x8000_00A1, "STICK A", 0xAA)]);
    blockdev::scan();
    {
        let mut s = sticks.borrow_mut();
        s[0].disk = 3;
        s[0].model = "OTHER";
    }
    fakefs::set_server(ENDPOINT_USB_DISK, 2);
    let mut b = [0u8; 4096];
    assert_eq!(blockdev::read_at(0, 0, &mut b), Err(-19));
    let all = blockdev::disks();
    assert!(all[0].gone);
    assert_eq!((all[1].name.as_str(), all[1].unit, all[1].model.as_str()), ("sda", 4, "OTHER"));
    rescan_mode(false);
}

// review 2: a disk whose size never comes is looked at a few times, then left out
#[test]
fn a_disk_without_a_size_is_left_out_after_three_looks() {
    let _g = serial();
    rescan_mode(false);
    fakefs::set_offline(ENDPOINT_BLOCK_DEV, true);
    let (sticks, _log) = usb_driver(vec![stick(0, 0x8000_00A1, "STICK A", 0xAA)]);
    blockdev::scan();
    sticks.borrow_mut().push(stick(1, 0x8000_00C3, "NO SIZE", 0));
    let seen = blockdev::USB_GEN_SEEN.load(std::sync::atomic::Ordering::Acquire);
    // the list generation of the fake is always 7: make it look changed
    blockdev::USB_GEN_SEEN.store(6, std::sync::atomic::Ordering::Release);
    for k in 1..=3 {
        assert_eq!(blockdev::usb_rescan(), Some((vec![], vec![])));
        let now = blockdev::USB_GEN_SEEN.load(std::sync::atomic::Ordering::Acquire);
        assert_eq!(now == 7, k == 3, "look {k}: seen {now}");
    }
    assert!(fake::klog_take().contains("[disks] USB disk 1: no size after 3 tries: left out"));
    assert_eq!(blockdev::disks().len(), 1);
    let _ = seen;
}

// review 2: a stick with the same serial (generation), size and model but another
// partition table is another disk
#[test]
fn a_cloned_serial_with_another_table_is_another_disk() {
    let _g = serial();
    rescan_mode(true);
    fakefs::set_offline(ENDPOINT_BLOCK_DEV, true);
    let mut a = stick(0, 0x8000_00A1, "STICK A", 0);
    a.data = vec![0u8; 8 << 20];
    put_gpt(&mut a.data);
    let (sticks, _log) = usb_driver(vec![a]);
    blockdev::scan();
    assert!(blockdev::disk(0).unwrap().table.is_some());
    {
        let mut s = sticks.borrow_mut();
        s[0].disk = 2;
        s[0].data[512 + 56] ^= 0xFF; // another disk GUID (the header checksum made again)
        let hc = gpt::crc32(&{
            let mut h = s[0].data[512..604].to_vec();
            h[16..20].fill(0);
            h
        });
        s[0].data[528..532].copy_from_slice(&hc.to_le_bytes());
    }
    fakefs::set_server(ENDPOINT_USB_DISK, 2);
    let mut b = [0u8; 4096];
    assert_eq!(blockdev::read_at(0, 0, &mut b), Err(-19));
    let all = blockdev::disks();
    assert!(all[0].gone);
    assert_eq!((all[1].name.as_str(), all[1].unit, all[1].table.is_some()), ("sda", 3, true));
    rescan_mode(false);
}

// review 2: the rescan reads a new stick's table even if the driver restarts meanwhile
// (no wait for a rescan only this task could run)
#[test]
fn a_new_sticks_table_is_read_during_a_restart() {
    let _g = serial();
    rescan_mode(false);
    fakefs::set_offline(ENDPOINT_BLOCK_DEV, true);
    let (sticks, _log) = usb_driver(vec![]);
    blockdev::scan();
    let mut a = stick(0, 0x8000_00A1, "STICK A", 0);
    a.data = vec![0u8; 8 << 20];
    put_gpt(&mut a.data);
    sticks.borrow_mut().push(a);
    // the driver "restarts" while the rescan reads (its server changes at the first read)
    let inner = fakefs::take_handler(ENDPOINT_USB_DISK).unwrap();
    let inner = RefCell::new(inner);
    fakefs::set_handler(
        ENDPOINT_USB_DISK,
        Box::new(move |m: &Message, w: &mut [u8]| {
            if m.label == MSG_BLOCK_READ {
                fakefs::set_server(ENDPOINT_USB_DISK, 5);
            }
            (inner.borrow_mut())(m, w)
        }),
    );
    let t0 = fake::TICKS.get();
    let (added, _) = blockdev::usb_rescan().unwrap();
    assert_eq!(added, vec![0]);
    assert_eq!(blockdev::disk(0).unwrap().parts.len(), 2, "the table was read");
    assert!(fake::TICKS.get() - t0 < 1000, "no wait");
}
// wave16 GM end

// wave16 GM begin: review round 1, partition names and numbers from the disk
#[test]
fn gpt_names_lose_control_characters_and_huge_entries_are_skipped() {
    let mut d = vec![0u8; 8 << 20];
    let mut ent = vec![0u8; 128 * 128];
    let mut put = |i: usize, first: u64, last: u64, name: &str| {
        let e = &mut ent[i * 128..(i + 1) * 128];
        e[0..16].copy_from_slice(&ESP_TYPE);
        e[16..32].copy_from_slice(&[i as u8 + 1; 16]);
        e[32..40].copy_from_slice(&first.to_le_bytes());
        e[40..48].copy_from_slice(&last.to_le_bytes());
        for (k, c) in name.encode_utf16().enumerate() {
            e[56 + 2 * k..58 + 2 * k].copy_from_slice(&c.to_le_bytes());
        }
    };
    put(0, 2048, 4095, "Data\nPARTN=9\r\tX\u{7f}");
    put(1, u64::MAX / 256, u64::MAX / 256 + 10, "huge");
    put(2, 0, u64::MAX, "everything");
    d[1024..1024 + ent.len()].copy_from_slice(&ent);
    let ecrc = crc32(&ent);
    let h = &mut d[512..512 + 92];
    h[0..8].copy_from_slice(b"EFI PART");
    h[12..16].copy_from_slice(&92u32.to_le_bytes());
    h[72..80].copy_from_slice(&2u64.to_le_bytes());
    h[80..84].copy_from_slice(&128u32.to_le_bytes());
    h[84..88].copy_from_slice(&128u32.to_le_bytes());
    h[88..92].copy_from_slice(&ecrc.to_le_bytes());
    let hc = crc32(&d[512..604]);
    d[528..532].copy_from_slice(&hc.to_le_bytes());
    let len = d.len() as u64;
    let mut rd = |off: u64, buf: &mut [u8]| {
        let o = off as usize;
        o.checked_add(buf.len()).is_some_and(|e| e <= d.len()) && {
            buf.copy_from_slice(&d[o..o + buf.len()]);
            true
        }
    };
    let t = gpt::read_table(&mut rd, len).unwrap();
    assert_eq!(t.parts.iter().map(|p| (p.number, p.name.as_str())).collect::<Vec<_>>(), vec![(1, "DataPARTN=9X")]);
    // a header whose entry array lies past 2^64 bytes: no table, no overflow
    let mut d2 = vec![0u8; 8 << 20];
    d2[512..520].copy_from_slice(b"EFI PART");
    d2[524..528].copy_from_slice(&92u32.to_le_bytes());
    d2[584..592].copy_from_slice(&(u64::MAX / 512).to_le_bytes());
    d2[592..596].copy_from_slice(&128u32.to_le_bytes());
    d2[596..600].copy_from_slice(&128u32.to_le_bytes());
    let hc = crc32(&d2[512..604]);
    d2[528..532].copy_from_slice(&hc.to_le_bytes());
    let mut rd2 = |off: u64, buf: &mut [u8]| {
        let o = off as usize;
        o.checked_add(buf.len()).is_some_and(|e| e <= d2.len()) && {
            buf.copy_from_slice(&d2[o..o + buf.len()]);
            true
        }
    };
    assert!(gpt::read_table(&mut rd2, 8 << 20).is_none());
}
// wave16 GM end
