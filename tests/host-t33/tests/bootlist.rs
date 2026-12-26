//! w24-b: the listing of the boot volume's `\bin` and `FILES.TXT` (`src/fs/bootlist.rs`), with
//! fake firmware directories: one that fails at entry K (the NUC listed 55 of 257 files and
//! stopped at the first long name), one that wants a bigger buffer, one whose name's NUL lies
//! past the size it reports, one that never ends.

use hydra_hosttests_t33::fs::bootlist::*;

/// An `EFI_FILE_INFO` record for `name`.
fn record(name: &str, size: u64, dir: bool) -> Vec<u8> {
    let mut b = vec![0u8; NAME_OFFSET];
    let units: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let total = NAME_OFFSET + units.len() * 2;
    b[0..8].copy_from_slice(&(total as u64).to_le_bytes());
    b[8..16].copy_from_slice(&size.to_le_bytes());
    b[16..24].copy_from_slice(&size.to_le_bytes());
    b[72..80].copy_from_slice(&(if dir { ATTR_DIRECTORY } else { 0x20 }).to_le_bytes());
    for u in units {
        b.extend_from_slice(&u.to_le_bytes());
    }
    b
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// Every read works.
    Good,
    /// Reads of entry K and after fail with DEVICE_ERROR, without moving on (the NUC case,
    /// as far as the log shows).
    FailFrom(usize),
    /// Entry K fails with DEVICE_ERROR on the normal buffer only, then works.
    FailOnceAt(usize),
    /// Entry K fails every try but the firmware moves past it.
    SkipAt(usize),
    /// Entry K reports a size without the name's NUL (the uefi crate refuses that).
    ShortReportAt(usize),
    /// Entries with long names need a bigger buffer than the first (BUFFER_TOO_SMALL).
    WantsMore,
    /// Never says "end": the same entry again and again.
    Endless,
}

struct FakeDir {
    entries: Vec<(String, u64, bool)>,
    pos: usize,
    mode: Mode,
    tries_at_pos: usize,
    reads: usize,
}

impl FakeDir {
    fn new(n: usize, mode: Mode) -> Self {
        let mut entries = vec![(".".to_string(), 0, true), ("..".to_string(), 0, true)];
        for i in 0..n {
            // every 4th name is long (an LFN entry on FAT)
            let name = if i % 4 == 3 { format!("a-rather-long-program-name-{i}.elf") } else { format!("p{i}.elf") };
            entries.push((name, 100 + i as u64, false));
        }
        FakeDir { entries, pos: 0, mode, tries_at_pos: 0, reads: 0 }
    }
}

impl DirReader for FakeDir {
    fn read(&mut self, size: usize, _fallback: bool) -> ReadOut {
        self.reads += 1;
        let fail = |s: &mut Self| {
            s.tries_at_pos += 1;
            ReadOut { status: EFI_DEVICE_ERROR, reported: 0, data: vec![0; size] }
        };
        if self.mode == Mode::Endless {
            let r = record("again.elf", 1, false);
            let mut data = vec![0; size];
            data[..r.len()].copy_from_slice(&r);
            return ReadOut { status: 0, reported: r.len(), data };
        }
        if self.pos >= self.entries.len() {
            return ReadOut { status: 0, reported: 0, data: vec![0; size] };
        }
        match self.mode {
            Mode::FailFrom(k) if self.pos >= k => return fail(self),
            Mode::FailOnceAt(k) if self.pos == k && self.tries_at_pos == 0 => return fail(self),
            Mode::SkipAt(k) if self.pos == k => {
                self.tries_at_pos += 1;
                if self.tries_at_pos == 3 {
                    self.pos += 1;
                    self.tries_at_pos = 0;
                }
                return ReadOut { status: EFI_DEVICE_ERROR, reported: 0, data: vec![0; size] };
            }
            _ => {}
        }
        let (name, fsize, dir) = self.entries[self.pos].clone();
        let r = record(&name, fsize, dir);
        let need = if self.mode == Mode::WantsMore && name.len() > 12 { 2000 } else { r.len() };
        if size < need {
            return ReadOut { status: EFI_BUFFER_TOO_SMALL, reported: need, data: vec![0; size] };
        }
        let mut data = vec![0; size];
        data[..r.len()].copy_from_slice(&r);
        let reported = if matches!(self.mode, Mode::ShortReportAt(k) if k == self.pos) { r.len() - 4 } else { r.len() };
        self.pos += 1;
        self.tries_at_pos = 0;
        ReadOut { status: 0, reported, data }
    }
}

fn names(l: &Listing) -> Vec<String> {
    l.files.iter().map(|e| e.name.clone()).collect()
}

#[test]
fn a_good_directory_lists_every_file_and_ends() {
    let mut d = FakeDir::new(260, Mode::Good);
    let l = list(&mut d);
    assert!(l.complete);
    assert_eq!(l.files.len(), 260, "no . or ..");
    assert_eq!(l.records, 262);
    assert!(l.failures.is_empty());
    assert_eq!(l.files[3].name, "a-rather-long-program-name-3.elf");
    assert_eq!(l.files[3].size, 103);
}

#[test]
fn a_firmware_that_fails_at_entry_k_gives_up_after_logging_each_try() {
    // The NUC: 55 entries, then nothing
    let mut d = FakeDir::new(257, Mode::FailFrom(57));
    let l = list(&mut d);
    assert!(!l.complete, "not mistaken for the end");
    assert_eq!(l.files.len(), 55);
    assert_eq!(l.skipped, MAX_BAD_IN_A_ROW);
    // three tries per entry, every one recorded with its buffer
    assert_eq!(l.failures.len(), 3 * MAX_BAD_IN_A_ROW);
    assert_eq!((l.failures[0].index, l.failures[0].attempt, l.failures[0].buf, l.failures[0].status), (57, 0, FIRST_BUF, EFI_DEVICE_ERROR));
    assert_eq!((l.failures[1].attempt, l.failures[1].buf), (1, 4096));
    assert_eq!((l.failures[2].attempt, l.failures[2].buf), (2, 8192));
    assert_eq!(d.reads, 57 + 3 * MAX_BAD_IN_A_ROW, "bounded");
    // each skipped entry has its own position
    assert_eq!(l.failures[3].index, 58);
    assert_eq!(l.failures.last().unwrap().index, 57 + MAX_BAD_IN_A_ROW - 1);
}

#[test]
fn a_read_that_fails_once_is_retried_with_the_spare_buffer() {
    let mut d = FakeDir::new(100, Mode::FailOnceAt(57));
    let l = list(&mut d);
    assert!(l.complete);
    assert_eq!(l.files.len(), 100);
    assert_eq!(l.failures.len(), 1);
    assert_eq!(l.skipped, 0);
}

#[test]
fn an_entry_that_always_fails_is_skipped_and_the_rest_listed() {
    let mut d = FakeDir::new(100, Mode::SkipAt(10));
    let l = list(&mut d);
    assert!(l.complete);
    assert_eq!(l.files.len(), 99);
    assert_eq!(l.skipped, 1);
    assert!(!names(&l).contains(&"p8.elf".to_string()), "entry 10 is p8 (after . and ..)");
}

#[test]
fn buffer_too_small_is_answered_with_the_size_asked() {
    let mut d = FakeDir::new(20, Mode::WantsMore);
    let l = list(&mut d);
    assert!(l.complete);
    assert_eq!(l.files.len(), 20);
    let f = l.failures[0];
    assert_eq!((f.status, f.reported, f.buf), (EFI_BUFFER_TOO_SMALL, 2000, FIRST_BUF));
    assert_eq!(l.failures.len(), 5, "one per long name");
}

#[test]
fn a_name_whose_nul_lies_past_the_reported_size_is_still_read() {
    let mut d = FakeDir::new(10, Mode::ShortReportAt(5));
    let l = list(&mut d);
    assert!(l.complete && l.failures.is_empty());
    assert_eq!(l.files[3].name, "a-rather-long-program-name-3.elf");
}

#[test]
fn a_directory_that_never_ends_stops_at_the_record_limit() {
    let mut d = FakeDir::new(0, Mode::Endless);
    let l = list(&mut d);
    assert!(!l.complete);
    assert_eq!(l.records, MAX_RECORDS);
}

#[test]
fn records_are_parsed_leniently_but_not_blindly() {
    let r = record("x.elf", 7, false);
    assert_eq!(parse_info(&r, r.len()), Some(Entry { name: "x.elf".into(), size: 7, dir: false }));
    assert_eq!(parse_info(&r, 0), None, "0 bytes is the end, not a record");
    assert_eq!(parse_info(&r[..NAME_OFFSET], NAME_OFFSET), None);
    // no NUL in the buffer at all
    let mut no_nul = r.clone();
    no_nul.truncate(r.len() - 2);
    assert_eq!(parse_info(&no_nul, no_nul.len()), None);
    // an empty name
    let e = record("", 0, false);
    assert_eq!(parse_info(&e, e.len()), None);
    assert!(parse_info(&record("dir", 0, true), 90).unwrap().dir);
}

const TXT: &[u8] = b"# comment\r\n0000abcd 100 p0.elf\r\n12345678 5 a-rather-long-program-name-3.elf\r\nbogus line\r\n00000001 9 only-in-files-txt.elf\r\n00000002 3 sub/dir.elf\r\n\r\n00000003 4 notes.txt\n";

#[test]
fn files_txt_is_read_line_by_line() {
    let (m, bad) = parse_files_txt(TXT);
    assert_eq!(bad, 2, "the bogus line and the one with a slash");
    assert_eq!(m.len(), 4);
    assert_eq!(m[0], ManEntry { name: "p0.elf".into(), size: 100, crc: 0xabcd });
    assert_eq!(m[3].name, "notes.txt");
}

#[test]
fn the_listing_and_files_txt_merge_without_case_and_without_doubles() {
    let (m, _) = parse_files_txt(TXT);
    let listed = vec![
        Entry { name: "P0.ELF".into(), size: 100, dir: false },
        Entry { name: "p1.elf".into(), size: 1, dir: false },
        Entry { name: "p1.elf".into(), size: 1, dir: false },
        Entry { name: "readme.txt".into(), size: 1, dir: false },
    ];
    let want = |n: &str| n.ends_with(".elf");
    let c = merge(&listed, &m, &want);
    let got: Vec<(&str, bool, bool)> = c.iter().map(|c| (c.name.as_str(), c.listed, c.expect.is_some())).collect();
    assert_eq!(
        got,
        vec![
            ("p1.elf", true, false),
            // the upper-case listing is not wanted as it is: FILES.TXT's spelling brings it in
            ("p0.elf", true, true),
            ("a-rather-long-program-name-3.elf", false, true),
            ("only-in-files-txt.elf", false, true),
        ]
    );
    assert_eq!(c[1].expect, Some((100, 0xabcd)));
}

#[test]
fn a_wanted_listed_name_keeps_the_listings_spelling() {
    // (the pool path it always had: no reimport, no orphaned copy)
    let (m, _) = parse_files_txt(b"00000001 5 Mixed.elf\n");
    let listed = vec![Entry { name: "mixed.elf".into(), size: 5, dir: false }];
    let c = merge(&listed, &m, &|n: &str| n.ends_with(".elf"));
    assert_eq!(c.len(), 1);
    assert_eq!((c[0].name.as_str(), c[0].expect), ("mixed.elf", Some((5, 1))));
}

#[test]
fn a_listed_8_3_alias_of_a_files_txt_name_is_not_imported_twice() {
    let (m, _) = parse_files_txt(b"00000001 5 fc_static.elf\n00000002 6 FC_OTHER.ELF\n");
    let listed = vec![
        Entry { name: "FC_STA~1.ELF".into(), size: 5, dir: false },
        // the alias of a new file FILES.TXT does not know (another size): kept
        Entry { name: "FC_STA~2.ELF".into(), size: 77, dir: false },
        Entry { name: "zz_lone~1.elf".into(), size: 1, dir: false },
    ];
    let mut notes = Vec::new();
    let c = merge_noted(&listed, &m, &|n: &str| n.to_ascii_lowercase().ends_with(".elf"), &mut notes);
    let names: Vec<&str> = c.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(names, vec!["FC_STA~2.ELF", "zz_lone~1.elf", "fc_static.elf", "FC_OTHER.ELF"]);
    assert_eq!(notes, vec!["FC_STA~1.ELF listed: taken as the 8.3 alias of fc_static.elf (5 bytes), not imported twice".to_string()]);
}

#[test]
fn the_list_file_and_its_leftover_are_not_boot_files() {
    struct D(Vec<Vec<u8>>);
    impl DirReader for D {
        fn read(&mut self, size: usize, _f: bool) -> ReadOut {
            let mut data = vec![0; size];
            if self.0.is_empty() {
                return ReadOut { status: 0, reported: 0, data };
            }
            let r = self.0.remove(0);
            data[..r.len()].copy_from_slice(&r);
            ReadOut { status: 0, reported: r.len(), data }
        }
    }
    let mut d = D(vec![record("FILES.TXT", 1, false), record("FILES.TXT.new", 1, false), record("a.elf", 1, false)]);
    let l = list(&mut d);
    assert_eq!(names(&l), vec!["a.elf"]);
    assert_eq!(l.records, 3);
}

#[test]
fn buffer_too_small_forever_still_ends_after_max_tries() {
    struct Greedy(usize);
    impl DirReader for Greedy {
        fn read(&mut self, size: usize, _f: bool) -> ReadOut {
            self.0 += 1;
            // always wants a little more than it got
            ReadOut { status: EFI_BUFFER_TOO_SMALL, reported: size + 8, data: vec![0; size] }
        }
    }
    let mut g = Greedy(0);
    let l = list(&mut g);
    assert!(!l.complete);
    assert_eq!(g.0, MAX_TRIES as usize * MAX_BAD_IN_A_ROW);
    assert!(l.failures.iter().all(|f| f.attempt < MAX_TRIES));
}

#[test]
fn the_nuc_case_files_txt_fills_in_what_the_listing_lost() {
    // 257 files; the listing stops after 55; FILES.TXT names all 257
    let mut d = FakeDir::new(257, Mode::FailFrom(57));
    let l = list(&mut d);
    let all = FakeDir::new(257, Mode::Good).entries;
    let txt: String = all.iter().filter(|e| !e.2).map(|(n, s, _)| format!("00000000 {s} {n}\r\n")).collect();
    let (m, bad) = parse_files_txt(txt.as_bytes());
    assert_eq!((m.len(), bad), (257, 0));
    let c = merge(&l.files, &m, &|n: &str| n.ends_with(".elf"));
    assert_eq!(c.len(), 257);
    assert_eq!(c.iter().filter(|c| c.listed).count(), 55);
    // the report's summary line carries the counts the lead greps for
    let r = ReadReport { listing: Some(l), manifest: Some(257), not_listed: 202, wanted: 257, read: 257, fail_at: Some(55), ..Default::default() };
    let lines = r.lines();
    let last = lines.last().unwrap();
    assert!(last.starts_with("[boot] boot files: 55 listed, 257 in FILES.TXT (202 not listed), 257 wanted, 257 read, 0 failed (LISTING STOPPED after 57 records"), "{last}");
    assert!(lines[0].contains("TEST SWITCH bootfiles-failat=55"));
    assert!(lines[1].contains("listing entry 58 try 1 (1024-byte buffer): status 0x8000000000000007"), "{}", lines[1]);
    assert_eq!(lines.len(), 1 + MAX_FAILURE_LINES + 1 + 1, "switch, 9 failures, the rest in one line, the summary");
    assert_eq!(lines[1 + MAX_FAILURE_LINES], format!("[boot] boot files: ... {} more failed reads, the last at entry {} (status 0x8000000000000007)", 3 * MAX_BAD_IN_A_ROW - MAX_FAILURE_LINES, 57 + MAX_BAD_IN_A_ROW));
}

#[test]
fn a_report_without_failures_says_complete() {
    let mut d = FakeDir::new(3, Mode::Good);
    let r = ReadReport { listing: Some(list(&mut d)), manifest: None, wanted: 3, read: 2, problems: vec!["cannot open \\bin\\p1.elf (status 0x800000000000000e)".into()], ..Default::default() };
    let lines = r.lines();
    assert_eq!(lines[0], "[boot] boot files: cannot open \\bin\\p1.elf (status 0x800000000000000e)");
    assert_eq!(lines[1], "[boot] boot files: 3 listed, no FILES.TXT, 3 wanted, 2 read, 1 failed (listing complete, 5 records)");
}

#[test]
fn long_names_get_the_8_3_aliases_fat_gives_them() {
    assert_eq!(short_aliases("fc_static.elf", 2), vec!["FC_STA~1.ELF", "FC_STA~2.ELF"]);
    assert_eq!(short_aliases("thread_test.elf", 1), vec!["THREAD~1.ELF"]);
    assert!(short_aliases("hydra-nm.elf", 4).is_empty(), "8.3 already (the NUC listed it as such)");
    assert_eq!(short_aliases("libfoo.so.1", 1), vec!["LIBFOO~1.1"]);
    assert_eq!(short_aliases("a b+c.json", 1), vec!["AB_C~1.JSO"]);
    assert!(short_aliases("hello.elf", 4).is_empty(), "an 8.3 name has none");
    assert!(short_aliases("README", 4).is_empty());
}

#[test]
fn crc32_is_zlibs() {
    assert_eq!(crc32(b""), 0);
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32(b"The quick brown fox jumps over the lazy dog"), 0x414F_A339);
}

// w28-u: the kernel's stamp and its own boot-file directory

fn payload(s: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; KSTAMP_LEN - KSTAMP_HEAD];
    p[..s.len()].copy_from_slice(s);
    p
}

#[test]
fn kstamp_unstamped_build_is_none() {
    assert_eq!(&KSTAMP[..KSTAMP_HEAD], b"HYDRA-KSTAMP-01:");
    assert!(KSTAMP[KSTAMP_HEAD..].iter().all(|&b| b == 0));
    assert_eq!(parse_kstamp(&kstamp_payload()), None);
}

#[test]
fn kstamp_parses_id_and_version() {
    let (id, ver) = parse_kstamp(&payload(b"0A1B2C3D 0.28.1+g1234abc")).unwrap();
    assert_eq!(id, "0A1B2C3D");
    assert_eq!(ver, "0.28.1+g1234abc");
    assert_eq!(parse_kstamp(&payload(b"DEADBEEF 1:2.0~rc1-3")).unwrap().1, "1:2.0~rc1-3");
}

#[test]
fn kstamp_refuses_bad_stamps() {
    for bad in [
        &b"0a1b2c3d 1.0"[..],     // lower-case ID
        b"0A1B2C3 1.0",           // 7 digits
        b"0A1B2C3D0 1.0",         // 9 digits
        b"0A1B2C3G 1.0",          // not hex
        b"0A1B2C3D",              // no version
        b"0A1B2C3D ",             // empty version
        b"0A1B2C3D 1.0 x",        // a space in the version
        b"0A1B2C3D 1/0",          // a slash
        b"0A1B2C3D 1.0\\x",       // a backslash
    ] {
        assert_eq!(parse_kstamp(&payload(bad)), None, "{:?}", core::str::from_utf8(bad));
    }
    // too long a version (49)
    let mut v = b"0A1B2C3D ".to_vec();
    v.extend(std::iter::repeat(b'1').take(49));
    assert_eq!(parse_kstamp(&payload(&v)), None);
    v.pop();
    assert!(parse_kstamp(&payload(&v)).is_some());
    // bytes after the NUL
    let mut p = payload(b"0A1B2C3D 1.0");
    p[40] = b'x';
    assert_eq!(parse_kstamp(&p), None);
    // no NUL at all (the payload full)
    assert_eq!(parse_kstamp(&[b'1'; KSTAMP_LEN - KSTAMP_HEAD]), None);
}

#[test]
fn bin_dir_choice() {
    let st = (String::from("0A1B2C3D"), String::from("0.28.1"));
    let mut asked = Vec::new();
    let (d, line) = choose_bin_dir(Some(&st), &mut |p| {
        asked.push(p.to_string());
        true
    });
    assert_eq!(d, r"\hydra\kbin\0A1B2C3D");
    assert_eq!(asked, vec![r"\hydra\kbin\0A1B2C3D".to_string()]);
    assert!(line.contains("this kernel's own"), "{}", line);
    let (d, line) = choose_bin_dir(Some(&st), &mut |_| false);
    assert_eq!(d, r"\bin");
    assert!(line.contains(r"no \hydra\kbin\0A1B2C3D\FILES.TXT"), "{}", line);
    let mut called = false;
    let (d, _) = choose_bin_dir(None, &mut |_| {
        called = true;
        true
    });
    assert_eq!(d, r"\bin");
    assert!(!called);
}

#[test]
fn fixed_files_follow_the_dir() {
    assert_eq!(in_bin_dir(r"\bin\ld-hydra.so", r"\hydra\kbin\0A1B2C3D"), r"\hydra\kbin\0A1B2C3D\ld-hydra.so");
    assert_eq!(in_bin_dir(r"\bin\ld-hydra.so", r"\bin"), r"\bin\ld-hydra.so");
    assert_eq!(in_bin_dir(r"\etc\passwd", r"\hydra\kbin\0A1B2C3D"), r"\etc\passwd");
}
