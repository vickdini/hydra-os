//! Real crocus batches replayed through the checker. `captures/*.bin` were recorded from
//! Ubuntu 26.04's own Mesa 26.0.8 crocus (the one Hydra runs) on Mesa's Intel no-op drm-shim
//! posing as the NUC's GPU (HD 5000, 0x0A26), patched to dump every execbuffer
//! (tools/crocus_capture/; tests/linux/crocus_capture.c drives the GL paths). Each file is a
//! list of records: u32 'HYBA', u32 dword count, u32 exec flags, u32 batch start offset, then
//! the batch's dwords.

use crate::render::*;
use std::collections::BTreeMap;

const PHASES: &[&str] = &["clear", "draw", "blit", "query", "compute", "kwin"];

fn records(name: &str) -> Vec<Vec<u32>> {
    let path = format!("{}/captures/{}.bin", env!("CARGO_MANIFEST_DIR"), name);
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let w: Vec<u32> = bytes.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < w.len() {
        assert_eq!(w[i], 0x4142_5948, "{name}: record magic at dword {i}");
        let n = w[i + 1] as usize;
        out.push(w[i + 4..i + 4 + n].to_vec());
        i += 4 + n;
    }
    out
}

/// The commands of a batch, in order, as the checker decodes them (up to the end).
fn commands(b: &[u32]) -> Vec<(&'static str, u32)> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let (name, n) = command(b[i]).unwrap_or(("?", 1));
        v.push((name, b[i]));
        if b[i] == 0x0500_0000 {
            break;
        }
        i += n;
    }
    v
}

#[test]
fn every_captured_crocus_batch_passes_the_checker() {
    let mut total = 0;
    for ph in PHASES {
        let recs = records(ph);
        assert!(!recs.is_empty(), "{ph}: no batches");
        for (k, b) in recs.iter().enumerate() {
            if let Err(r) = check_batch(b) {
                let around: Vec<String> = commands(b).iter().map(|c| format!("{}:{:08x}", c.0, c.1)).collect();
                panic!("{ph} batch {k} ({} dwords) refused: {r:?}\n{}", b.len(), around.join(" "));
            }
            total += 1;
        }
    }
    assert!(total >= 20, "only {total} batches captured");
}

#[test]
fn the_captures_cover_the_paths_they_were_taken_for() {
    let mut seen: BTreeMap<&str, BTreeMap<&'static str, usize>> = BTreeMap::new();
    for ph in PHASES {
        for b in records(ph) {
            for (name, _) in commands(&b) {
                *seen.entry(ph).or_default().entry(name).or_default() += 1;
            }
        }
    }
    let has = |ph: &str, name: &str| seen[ph].keys().any(|k| k.contains(name));
    for ph in PHASES {
        assert!(has(ph, "3DPRIMITIVE") || has(ph, "GPGPU_WALKER"), "{ph}: no draw or dispatch");
        assert!(has(ph, "PIPE_CONTROL"), "{ph}: no PIPE_CONTROL");
        assert!(has(ph, "STATE_BASE_ADDRESS"), "{ph}: no STATE_BASE_ADDRESS");
    }
    // query: occlusion counts and transform feedback reach the registers and memory
    assert!(has("query", "MI_STORE_REGISTER_MEM") || has("query", "MI_LOAD_REGISTER"), "query: no register access");
    assert!(has("query", "3DSTATE_SO"), "query: no stream output");
    // compute goes through the GPGPU pipeline
    assert!(has("compute", "GPGPU_WALKER"), "compute: no walker");
    assert!(has("compute", "MEDIA_VFE_STATE"), "compute: no MEDIA_VFE_STATE");
    // the dump itself, for the record (cargo test -- --nocapture)
    for (ph, m) in &seen {
        let list: Vec<String> = m.iter().map(|(k, v)| format!("{k} x{v}")).collect();
        println!("{ph}: {}", list.join(", "));
    }
}

#[test]
fn a_corrupted_captured_batch_is_refused() {
    // flip a real KWin batch into what an attacker would send: the first register load
    // retargeted, a GGTT store, a chain, a lost end
    let b = records("kwin").into_iter().max_by_key(|b| b.len()).unwrap();
    assert_eq!(check_batch(&b), Ok(()));
    let mut i = 0;
    let mut first_lri = None;
    while i < b.len() && b[i] != 0x0500_0000 {
        if b[i] >> 23 == 0x22 && first_lri.is_none() {
            first_lri = Some(i);
        }
        i += command_len(b[i]).unwrap();
    }
    let end = i;
    if let Some(l) = first_lri {
        let mut x = b.clone();
        x[l + 1] = 0x2080; // a ring register
        assert!(matches!(check_batch(&x), Err(Refused::Register(..))));
    }
    let mut x = b.clone();
    x[end] = 0x1040_0002; // MI_STORE_DATA_IMM with the GGTT bit
    x.extend_from_slice(&[0, 0, 0, 0x0500_0000]);
    assert!(matches!(check_batch(&x), Err(Refused::GlobalGtt(_))));
    let mut x = b.clone();
    x[end] = 0x1880_0000; // MI_BATCH_BUFFER_START
    x.extend_from_slice(&[0, 0x0500_0000]);
    assert!(matches!(check_batch(&x), Err(Refused::Chain(_))));
    let x = b[..end].to_vec();
    assert_eq!(check_batch(&x), Err(Refused::NoEnd));
}
