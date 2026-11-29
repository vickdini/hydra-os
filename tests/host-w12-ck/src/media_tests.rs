//! Media keys (wave 12, Group CK): the USB consumer page in usb-driver (`hid::parse_consumer`,
//! `Consumer::pressed`, `consumer_changes`) becomes the `E0`-prefixed set-1 codes PS/2
//! laptop keyboards send, which input-server turns into `KEY_VOLUMEUP` and the like.

use crate::hid::{consumer_changes, consumer_set1, parse_consumer};
use crate::protocol::{InputRec, INPUT_REC_KEY};
use crate::xlate::{capabilities, per_dev, Translator, EV_KEY};

/// A keyboard's media interface: report ID 3, one 16-bit array slot, usages 0..0x3FF (the
/// usual layout), after a system-control report with ID 2.
const ARRAY_DESC: &[u8] = &[
    0x05, 0x01, 0x09, 0x80, 0xA1, 0x01, 0x85, 0x02, // system control, ID 2
    0x19, 0x81, 0x29, 0x83, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x03, 0x81, 0x02, 0x95, 0x05, 0x81, 0x01, 0xC0,
    0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x03, // consumer control, ID 3
    0x19, 0x00, 0x2A, 0xFF, 0x03, 0x15, 0x00, 0x26, 0xFF, 0x03, 0x75, 0x10, 0x95, 0x01, 0x81, 0x00, 0xC0,
];

/// A bitmap layout without report IDs: vol+, vol-, mute, play/pause, 4 bits of padding.
const VAR_DESC: &[u8] = &[
    0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x04, //
    0x09, 0xE9, 0x09, 0xEA, 0x09, 0xE2, 0x09, 0xCD, 0x81, 0x02, 0x95, 0x04, 0x81, 0x01, 0xC0,
];

fn bytes(prev: &[u16], cur: &[u16]) -> Vec<u8> {
    let mut v = Vec::new();
    consumer_changes(prev, cur, |b| v.push(b));
    v
}

#[test]
fn consumer_usages_map_to_laptop_e0_codes() {
    assert_eq!(consumer_set1(0xE9), 0x30);
    assert_eq!(consumer_set1(0xEA), 0x2E);
    assert_eq!(consumer_set1(0xE2), 0x20);
    assert_eq!(consumer_set1(0xCD), 0x22);
    assert_eq!(consumer_set1(0xB5), 0x19);
    assert_eq!(consumer_set1(0xB6), 0x10);
    assert_eq!(consumer_set1(0xB7), 0x24);
    assert_eq!(consumer_set1(0x6F), 0x70);
    assert_eq!(consumer_set1(0x70), 0x6F);
    assert_eq!(consumer_set1(0x223), 0, "AC Home: not mapped");
}

#[test]
fn array_layout_with_report_ids() {
    let c = parse_consumer(ARRAY_DESC).expect("a consumer field");
    assert_eq!(c.pressed(&[3, 0xE9, 0x00]), Some(vec![0xE9]));
    assert_eq!(c.pressed(&[3, 0x00, 0x00]), Some(vec![]), "all keys up");
    assert_eq!(c.pressed(&[3, 0x23, 0x02]), Some(vec![0x223]));
    assert_eq!(c.pressed(&[2, 0x01]), None, "the system-control report is not ours");
}

#[test]
fn bitmap_layout_without_ids() {
    let c = parse_consumer(VAR_DESC).expect("consumer bits");
    assert_eq!(c.pressed(&[0b0001]), Some(vec![0xE9]));
    assert_eq!(c.pressed(&[0b1100]), Some(vec![0xE2, 0xCD]));
    assert_eq!(c.pressed(&[0b1111_0000]), Some(vec![]), "padding is no key");
}

#[test]
fn a_mouse_or_boot_keyboard_descriptor_has_no_media_keys() {
    // A wheel mouse: buttons, X, Y, wheel on the generic desktop and button pages
    let mouse: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03,
        0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7F,
        0x75, 0x08, 0x95, 0x03, 0x81, 0x06, 0xC0, 0xC0,
    ];
    assert!(parse_consumer(mouse).is_none());
}

#[test]
fn press_and_release_bytes() {
    assert_eq!(bytes(&[], &[0xE9]), vec![0xE0, 0x30]);
    assert_eq!(bytes(&[0xE9], &[]), vec![0xE0, 0xB0]);
    // Releases first, then presses; unmapped usages send nothing
    assert_eq!(bytes(&[0xE9, 0x223], &[0xE2, 0x224]), vec![0xE0, 0xB0, 0xE0, 0x20]);
    assert_eq!(bytes(&[0xCD], &[0xCD]), Vec::<u8>::new());
    assert_eq!(bytes(&[], &[0x6F]), vec![0xE0, 0x70]);
}

#[test]
fn input_server_turns_the_e0_codes_into_media_key_codes() {
    let cases: &[(u8, u16)] = &[(0x30, 115), (0x2E, 114), (0x20, 113), (0x22, 164), (0x19, 163), (0x10, 165), (0x24, 166), (0x6F, 224), (0x70, 225)];
    for &(code, key) in cases {
        let mut t = Translator::new();
        let mut out = per_dev();
        for b in [0xE0, code, 0xE0, code | 0x80] {
            t.feed(&InputRec { time: 5, kind: INPUT_REC_KEY, code: b, ..InputRec::default() }, &mut out);
        }
        let keys: Vec<(u16, i32)> = out[0]
            .iter()
            .filter(|e| u16::from_le_bytes([e[16], e[17]]) == EV_KEY)
            .map(|e| (u16::from_le_bytes([e[18], e[19]]), i32::from_le_bytes([e[20], e[21], e[22], e[23]])))
            .collect();
        assert_eq!(keys, vec![(key, 1), (key, 0)], "E0 {code:#x}");
        // and the keyboard says it has the key (KWin ignores keys it does not advertise)
        let caps = capabilities(0, EV_KEY);
        assert!(caps[key as usize / 8] & (1 << (key % 8)) != 0, "capability {key}");
    }
}

#[test]
fn boot_keyboard_volume_usages() {
    // The keyboard page's mute / volume up / volume down (QEMU's usb-kbd, some keyboards)
    assert_eq!(crate::hid::set1_of(0x7F), 0x120);
    assert_eq!(crate::hid::set1_of(0x80), 0x130);
    assert_eq!(crate::hid::set1_of(0x81), 0x12E);
    assert_eq!(crate::hid::set1_of(0x04), 0x1E, "a");
    assert_eq!(crate::hid::set1_of(0x66), 0, "power: not mapped");
    let mut v = Vec::new();
    crate::hid::keyboard_changes(&[0; 8], &[0, 0, 0x80, 0, 0, 0, 0, 0], |b| v.push(b));
    crate::hid::keyboard_changes(&[0, 0, 0x80, 0, 0, 0, 0, 0], &[0; 8], |b| v.push(b));
    assert_eq!(v, vec![0xE0, 0x30, 0xE0, 0xB0]);
}

#[test]
fn hostile_report_counts_and_sizes_stay_bounded() {
    // Report Count 0xFFFFFFFF, Report Size 0xFFFFFFFF on the consumer page, variable and
    // array items, then a normal one-bit field: parsing ends quickly with bounded lists and
    // no overflow
    let desc: &[u8] = &[
        0x05, 0x0C, 0x15, 0x00, 0x25, 0x01, //
        0x77, 0xFF, 0xFF, 0xFF, 0xFF, 0x97, 0xFF, 0xFF, 0xFF, 0xFF, 0x09, 0xE9, 0x81, 0x02, // variable
        0x19, 0x00, 0x29, 0xFF, 0x81, 0x00, // array (size too large: skipped)
        0x75, 0x01, 0x95, 0x01, 0x09, 0xEA, 0x81, 0x02,
    ];
    let c = parse_consumer(desc).expect("fields");
    // At most MAX_REPORT_COUNT fields per item; decoding a short report finds nothing
    assert_eq!(c.pressed(&[0xFF; 8]).map(|v| v.len() <= crate::hid::CONSUMER_HELD), Some(true));
    // The pointer parser takes the same bounds
    let ptr: &[u8] = &[0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x75, 0x08, 0x97, 0xFF, 0xFF, 0xFF, 0xFF, 0x81, 0x06];
    let _ = crate::hid::parse(ptr);
    assert_eq!(crate::hid::MAX_REPORT_COUNT, 64);
}
