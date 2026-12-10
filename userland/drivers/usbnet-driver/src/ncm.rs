// wave16 GN begin (the whole file)
//! CDC-NCM transfer blocks (NTB16: an `NCMH` header, then datagram pointer tables `NCM0`
//! listing the Ethernet frames inside the block), as newer Android phones and many USB 3
//! Ethernet adapters send them, and the `GET_NTB_PARAMETERS` answer. Pure; a hostile
//! device's offsets and lengths are all checked (`tests/host-w16-n`).

use alloc::vec::Vec;

const NTH16_SIG: u32 = 0x484D_434E; // "NCMH"
const NDP16_SIG_NOCRC: u32 = 0x304D_434E; // "NCM0"
const NDP16_SIG_CRC: u32 = 0x314D_434E; // "NCM1"
pub const NTH16_LEN: usize = 12;
/// Most datagram pointer tables followed in one block (a loop of `wNextNdpIndex` ends).
const MAX_NDPS: usize = 32;

/// Class requests (CDC NCM 6.2).
pub const GET_NTB_PARAMETERS: u8 = 0x80;
pub const SET_NTB_INPUT_SIZE: u8 = 0x86;

fn u16_at(d: &[u8], at: usize) -> Option<usize> {
    d.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize)
}

fn u32_at(d: &[u8], at: usize) -> Option<u32> {
    d.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The NTB parameters a device gives (`GET_NTB_PARAMETERS`, 28 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub in_max: u32,
    pub out_max: u32,
    pub out_divisor: u16,
    pub out_remainder: u16,
    pub out_align: u16,
    pub out_max_datagrams: u16,
}

pub fn parse_params(d: &[u8]) -> Option<Params> {
    if d.len() < 28 {
        return None;
    }
    Some(Params {
        in_max: u32_at(d, 4)?,
        out_max: u32_at(d, 16)?,
        out_divisor: u16_at(d, 20)? as u16,
        out_remainder: u16_at(d, 22)? as u16,
        out_align: u16_at(d, 24)? as u16,
        out_max_datagrams: u16_at(d, 26)? as u16,
    })
}

/// The Ethernet frames of NTB16 block `d`: `(offset, length)` each.
pub fn unwrap(d: &[u8]) -> Vec<(usize, usize)> {
    let mut v = Vec::new();
    if u32_at(d, 0) != Some(NTH16_SIG) || u16_at(d, 4) != Some(NTH16_LEN) {
        return v;
    }
    let block = u16_at(d, 8).unwrap_or(0).min(d.len());
    let block = if block == 0 { d.len() } else { block };
    let mut ndp = u16_at(d, 10).unwrap_or(0);
    for _ in 0..MAX_NDPS {
        if ndp < NTH16_LEN || ndp + 8 > block {
            break;
        }
        let sig = u32_at(d, ndp).unwrap_or(0);
        let len = u16_at(d, ndp + 4).unwrap_or(0);
        if (sig != NDP16_SIG_NOCRC && sig != NDP16_SIG_CRC) || len < 16 || ndp + len > block {
            break;
        }
        let mut e = ndp + 8;
        while e + 4 <= ndp + len {
            let (off, n) = (u16_at(d, e).unwrap_or(0), u16_at(d, e + 2).unwrap_or(0));
            if off == 0 || n == 0 {
                break;
            }
            if off >= NTH16_LEN && off + n <= block && n >= 14 {
                v.push((off, n));
            }
            e += 4;
        }
        ndp = u16_at(d, ndp + 6).unwrap_or(0);
    }
    v
}

/// The pointer table's alignment the device asks for (`wNdpOutAlignment`): a power of two
/// from 4 to 512; anything else counts as 4.
pub fn ndp_align(p: &Params) -> usize {
    let a = p.out_align as usize;
    if a.is_power_of_two() && (4..=512).contains(&a) { a } else { 4 }
}

/// One block carrying `frame` (one datagram), its pointer table aligned as the device wants
/// (`wNdpOutAlignment`) and its datagram placed as it wants (`wNdpOutDivisor`,
/// `wNdpOutPayloadRemainder`); appended to `out`. `false` (nothing appended): the block would
/// be larger than the device takes (`dwNtbOutMaxSize`, when it gives one of at least 2048).
pub fn wrap(frame: &[u8], seq: u16, p: &Params, out: &mut Vec<u8>) -> bool {
    let base = out.len();
    let align = ndp_align(p);
    let ndp = NTH16_LEN.div_ceil(align) * align;
    let ndp_len = 16; // header + one entry + the terminating zero entry
    let div = (p.out_divisor as usize).clamp(1, 512);
    let rem = (p.out_remainder as usize) % div;
    let mut data = ndp + ndp_len;
    while data % div != rem {
        data += 1;
    }
    let total = data + frame.len();
    // (one byte less: the caller may add one so that the transfer does not end on a full
    // packet)
    let max = if p.out_max >= 2048 { (p.out_max as usize).min(u16::MAX as usize) } else { u16::MAX as usize } - 1;
    if total > max {
        return false;
    }
    out.resize(base + total, 0);
    let b = &mut out[base..];
    b[0..4].copy_from_slice(&NTH16_SIG.to_le_bytes());
    b[4..6].copy_from_slice(&(NTH16_LEN as u16).to_le_bytes());
    b[6..8].copy_from_slice(&seq.to_le_bytes());
    b[8..10].copy_from_slice(&(total as u16).to_le_bytes());
    b[10..12].copy_from_slice(&(ndp as u16).to_le_bytes());
    b[ndp..ndp + 4].copy_from_slice(&NDP16_SIG_NOCRC.to_le_bytes());
    b[ndp + 4..ndp + 6].copy_from_slice(&(ndp_len as u16).to_le_bytes());
    b[ndp + 8..ndp + 10].copy_from_slice(&(data as u16).to_le_bytes());
    b[ndp + 10..ndp + 12].copy_from_slice(&(frame.len() as u16).to_le_bytes());
    b[data..data + frame.len()].copy_from_slice(frame);
    true
}
// wave16 GN end
