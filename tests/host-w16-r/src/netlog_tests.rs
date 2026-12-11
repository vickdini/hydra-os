//! The UDP boot log (`src/arch/netlog.rs`): reading the log ring as one stream, lines,
//! datagrams.

use crate::arch::logring::{self, Header};
use crate::arch::netlog::*;

fn region() -> Vec<u8> {
    let mut r = vec![0u8; logring::REGION];
    logring::set_header(&mut r, &Header::new(3));
    r
}

/// Everything from `pos` on, in rounds of `max` bytes.
fn drain(r: &[u8], mut pos: u64, max: usize) -> (Vec<u8>, u64, u64) {
    let mut all = Vec::new();
    let mut skipped = 0;
    loop {
        let (b, next, s) = bytes_from(r, &logring::header(r), pos, max);
        skipped += s;
        if b.is_empty() {
            return (all, next, skipped);
        }
        all.extend_from_slice(&b);
        pos = next;
    }
}

#[test]
fn head_only() {
    let mut r = region();
    logring::append(&mut r, b"one\ntwo\n");
    let (b, next, skipped) = bytes_from(&r, &logring::header(&r), 0, 1 << 20);
    assert_eq!(b, b"one\r\ntwo\r\n");
    assert_eq!((next, skipped), (10, 0));
    // nothing new
    let (b, next2, _) = bytes_from(&r, &logring::header(&r), next, 100);
    assert!(b.is_empty());
    assert_eq!(next2, next);
    // small rounds give the same stream
    assert_eq!(drain(&r, 0, 3).0, b"one\r\ntwo\r\n");
}

#[test]
fn invalid_header_gives_nothing() {
    let r = vec![0u8; logring::REGION];
    let (b, next, s) = bytes_from(&r, &logring::header(&r), 5, 100);
    assert!(b.is_empty());
    assert_eq!((next, s), (5, 0));
}

#[test]
fn head_then_ring_is_one_stream() {
    let mut r = region();
    let line = b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde\n"; // 64 + CR
    let n = logring::HEAD / 65 + 100;
    let mut want = Vec::new();
    for _ in 0..n {
        logring::append(&mut r, line);
        want.extend_from_slice(&line[..63]);
        want.extend_from_slice(b"\r\n");
    }
    let h = logring::header(&r);
    assert_eq!(h.head_len as usize, logring::HEAD);
    assert!(h.ring_written > 0);
    let (all, next, skipped) = drain(&r, 0, 50_000);
    assert_eq!(skipped, 0);
    assert_eq!(all, want);
    assert_eq!(next, logring::HEAD as u64 + h.ring_written);
}

#[test]
fn overwritten_ring_text_is_skipped() {
    let mut r = region();
    let chunk = vec![b'x'; 4095];
    let mut c = chunk.clone();
    c.push(b'\n');
    // fill the head, then 3 rings' worth
    let total = logring::HEAD + 3 * logring::RING;
    let mut written = 0;
    while written < total {
        logring::append(&mut r, &c);
        written += 4097;
    }
    let h = logring::header(&r);
    assert!(logring::wrapped(&h));
    // a reader that stopped right after the head lost all but the last RING bytes
    let (all, next, skipped) = drain(&r, logring::HEAD as u64, 1 << 20);
    assert_eq!(skipped, h.ring_written - logring::RING as u64);
    assert_eq!(all.len(), logring::RING);
    assert_eq!(next, logring::HEAD as u64 + h.ring_written);
}

#[test]
fn lines_and_cutting() {
    let mut p = b"a\r\nbb\nccc".to_vec();
    let l = take_lines(&mut p);
    assert_eq!(l, vec![b"a".to_vec(), b"bb".to_vec()]);
    assert_eq!(p, b"ccc");
    p.extend_from_slice(b"c\r\n");
    assert_eq!(take_lines(&mut p), vec![b"cccc".to_vec()]);
    assert!(p.is_empty());
    // a long line is cut at MAX_LINE with "..."
    let mut p = vec![b'y'; MAX_LINE + 10];
    p.push(b'\n');
    let l = take_lines(&mut p);
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].len(), MAX_LINE);
    assert!(l[0].ends_with(b"..."));
    // an unfinished line longer than 4 lines' worth goes out anyway
    let mut p = vec![b'z'; 4 * MAX_LINE + 1];
    let l = take_lines(&mut p);
    assert_eq!(l.len(), 1);
    assert!(p.is_empty());
    // an unfinished short line waits
    let mut p = b"wait".to_vec();
    assert!(take_lines(&mut p).is_empty());
    assert_eq!(p, b"wait");
}

#[test]
fn datagram_form() {
    assert_eq!(frame(0xDEADBEEF, 0, b"[boot] hi"), b"HYDRA-LOG deadbeef 0 [boot] hi");
    assert_eq!(frame(1, 123456, b""), b"HYDRA-LOG 00000001 123456 ");
}
