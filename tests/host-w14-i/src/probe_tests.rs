//! The probe against the register model.

use crate::igfx_probe::*;
use crate::model::*;

fn run_probe(m: &mut Model) -> (Summary, Vec<String>) {
    let mut lines = Vec::new();
    let s = run(m, Some((0xE000_0000, 8_294_400, 1920, 1080, 1920)), &mut |l| lines.push(l.to_string()));
    (s, lines)
}

/// Registers the probe may write: GMBUS0..5 and the AUX control/data registers.
fn write_allowed(off: u32) -> bool {
    (GMBUS0..=GMBUS5).contains(&off) || AUX_CHANNELS.iter().any(|(_, c)| off >= *c && off < c + 0x18)
}

#[test]
fn pte_decoding() {
    assert_eq!(pte_addr(0), None);
    assert_eq!(pte_addr(0x1234_5001), Some(0x1234_5000));
    // address bits 39:32 sit in entry bits 11:4
    assert_eq!(pte_addr(0x1234_5011 | 0x20), Some(0x3_1234_5000));
}

#[test]
fn aux_packing_round_trip() {
    let b: Vec<u8> = (1..=20).collect();
    let r = aux_pack(&b);
    assert_eq!(r[0], 0x0102_0304);
    let mut o = [0u8; 20];
    aux_unpack(&r, 20, &mut o);
    assert_eq!(&o[..], &b[..]);
}

#[test]
fn edid_checks() {
    let e = edid(0, 7);
    assert!(edid_header_ok(&e) && edid_block_ok(&e));
    let mut bad = e.clone();
    bad[20] ^= 1;
    assert!(!edid_block_ok(&bad));
}

#[test]
fn port_a_divider_from_lcpll() {
    assert_eq!(aux_div_port_a(0), 225); // 450 MHz
    assert_eq!(aux_div_port_a(1 << 26), 270);
    assert_eq!(aux_div_port_a(2 << 26), 169); // 337.5 MHz
    assert_eq!(aux_div_port_a(1 << 21), 400); // FCLK
}

#[test]
fn gmbus_reads_edid_with_extension() {
    let mut m = Model::new();
    m.ddc.insert(5, edid(1, 0x42));
    let e = gmbus_edid(&mut m, 5).unwrap();
    assert_eq!(e.len(), 256);
    assert_eq!(e[8], 0x42);
    assert_eq!(e[128], 0x02);
    assert_eq!(m.reg(GMBUS0), 0, "GMBUS0 left at 0");
}

#[test]
fn gmbus_nak_without_monitor() {
    let mut m = Model::new();
    assert_eq!(gmbus_edid(&mut m, 4), Err(GmbusErr::Nak));
    // the error was cleared the PRM's way
    assert!(m.writes.iter().any(|w| *w == (GMBUS1, GMBUS1_SW_CLR_INT)));
    assert_eq!(m.reg(GMBUS0), 0);
}

#[test]
fn aux_dpcd_and_edid() {
    let mut m = Model::new();
    let mut s = Sink::default();
    s.dpcd.insert(0, 0x12);
    s.dpcd.insert(1, 0x14);
    s.dpcd.insert(2, 0x84);
    s.edid = edid(1, 0x33);
    s.defers = 2;
    m.sinks.insert(0xE4210, s);
    let mut caps = [0u8; 16];
    dpcd_read(&mut m, 0xE4210, AUX_DIV_PCH, 0, &mut caps).unwrap();
    assert_eq!(&caps[..3], &[0x12, 0x14, 0x84]);
    let e = aux_edid(&mut m, 0xE4210, AUX_DIV_PCH).unwrap();
    assert_eq!(e.len(), 256);
    assert_eq!(e[8], 0x33);
    // the control word: size, precharge 5, divider 63
    let ctl = m.writes.iter().find(|w| w.0 == 0xE4210 && w.1 & AUX_SEND_BUSY != 0).unwrap().1;
    assert_eq!(ctl & 0x7FF, 63);
    assert_eq!((ctl >> AUX_PRECHARGE_SHIFT) & 0xF, 5);
    assert_eq!((ctl >> AUX_SIZE_SHIFT) & 0x1F, 4);
}

#[test]
fn aux_without_sink_times_out_quickly() {
    let mut m = Model::new();
    let mut caps = [0u8; 16];
    let t0 = m.now;
    assert_eq!(dpcd_read(&mut m, 0xE4110, AUX_DIV_PCH, 0, &mut caps), Err(AuxErr::Timeout));
    assert!(m.now - t0 < 20_000, "bounded: {} us", m.now - t0);
}

#[test]
fn whole_probe_on_a_nuc_like_model() {
    let mut m = Model::new();
    let vbt = b"$VBT HASWELL        rest of the table";
    m.set_opregion(0xBAF0_0000, vbt);
    m.ddc.insert(5, edid(1, 0x51)); // HDMI on port B
    let mut s = Sink::default();
    s.dpcd.insert(0, 0x12);
    s.edid = edid(0, 0x61);
    m.sinks.insert(0xE4210, s); // DisplayPort on port C
    // pipe A running with its plane on, 1920x1080 at surface 0
    m.running_counters.push(0);
    m.regs.insert(0x70180, 0x9800_0000);
    m.regs.insert(0x70188, 7680);
    m.regs.insert(0x6001C, (1919 << 16) | 1079);
    for k in 0..2025u32 {
        m.regs.insert(GTT_OFFSET + 4 * k, 0xBB80_0001 + k * 4096);
    }
    let (sum, lines) = run_probe(&mut m);
    assert_eq!(sum.ids, 0x0A26_8086);
    assert_eq!(sum.mmio, 0xF780_0000);
    assert!(sum.opregion);
    assert_eq!(sum.running, vec!['A']);
    assert_eq!(sum.dp_sinks, vec!['C']);
    assert!(sum.edids.contains(&("gmbus-dpb".to_string(), 256)));
    assert!(sum.edids.contains(&("aux-C".to_string(), 128)));
    assert!(lines[0].starts_with("[igfx] probe begin v"));
    assert!(lines.last().unwrap().starts_with("[igfx] probe end"));
    assert!(lines.iter().any(|l| l.contains("2025 contiguous, 0 invalid")), "gtt summary");
    assert!(lines.iter().any(|l| l.starts_with("[igfx] hex opregion 0400 2456425420484153")), "vbt dumped");
    // every line is short enough for the log and starts with the tag
    assert!(lines.iter().all(|l| l.starts_with("[igfx] ") && l.len() < 160));
    // writes only to GMBUS and AUX registers
    for (off, v) in &m.writes {
        assert!(write_allowed(*off), "write to {:#x} = {:#x}", off, v);
    }
    // the GMBUS semaphore given back, GMBUS0 at 0
    assert!(m.writes.contains(&(GMBUS2, GMBUS2_INUSE)));
    assert_eq!(m.reg(GMBUS0), 0);
}

#[test]
fn probe_without_opregion_or_mmio() {
    let mut m = Model::new();
    m.cfg.insert((0, 2, 0x10), 0);
    let (sum, lines) = run_probe(&mut m);
    assert!(!sum.opregion);
    assert!(lines.iter().any(|l| l.contains("opregion none")));
    assert!(lines.iter().any(|l| l.contains("out of reach: registers skipped")));
    assert!(m.writes.is_empty());
}

#[test]
fn port_a_only_with_its_strap() {
    let mut m = Model::new();
    let (_, lines) = run_probe(&mut m);
    assert!(lines.iter().any(|l| l == "[igfx] aux A: skipped (no port A strap)"));
    let mut m = Model::new();
    m.regs.insert(0x64000, 1);
    let (_, lines) = run_probe(&mut m);
    assert!(lines.iter().any(|l| l.starts_with("[igfx] aux A: no sink")));
}

/// With IGFX_SAMPLE=FILE: writes the NUC-like model's block there (for tools/nuc/igfx_parse.py).
#[test]
fn sample_block_for_the_parser() {
    let Ok(path) = std::env::var("IGFX_SAMPLE") else { return };
    let mut m = Model::new();
    let mut vbt = vec![0u8; 0x200];
    vbt[..12].copy_from_slice(b"$VBT HASWELL");
    vbt[28..32].copy_from_slice(&48u32.to_le_bytes());
    vbt[48..64].copy_from_slice(b"BIOS_DATA_BLOCK ");
    vbt[64..66].copy_from_slice(&174u16.to_le_bytes());
    vbt[66..68].copy_from_slice(&22u16.to_le_bytes());
    vbt[68..70].copy_from_slice(&200u16.to_le_bytes());
    // block 2 with one child: DP-C, ddc pin 4, aux C
    let o = 48 + 22;
    vbt[o] = 2;
    vbt[o + 1..o + 3].copy_from_slice(&(5u16 + 33).to_le_bytes());
    vbt[o + 3 + 4] = 33;
    let c = o + 3 + 5;
    vbt[c..c + 2].copy_from_slice(&0x40u16.to_le_bytes());
    vbt[c + 2..c + 4].copy_from_slice(&0x68C6u16.to_le_bytes());
    vbt[c + 16] = 8;
    vbt[c + 19] = 4;
    vbt[c + 25] = 0x20;
    m.set_opregion(0xBAF0_0000, &vbt);
    m.ddc.insert(5, edid(1, 0x51));
    m.running_counters.push(0);
    m.regs.insert(0x60400, 0x9100_0000 | (2 << 20));
    let (_, lines) = run_probe(&mut m);
    std::fs::write(path, lines.join("\r\n")).unwrap();
}
