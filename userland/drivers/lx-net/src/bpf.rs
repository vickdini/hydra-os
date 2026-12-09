//! # Classic BPF socket filters (wave 15, Group E)
//!
//! `SO_ATTACH_FILTER` on an `AF_PACKET` socket: the program is checked as Linux's
//! `bpf_check_classic` does ([`check`]) and run on every frame the socket would take
//! ([`run`]); its answer is how many bytes to keep (0: the frame is not for this socket).
//! tcpdump's filters (libpcap compiles them) and the DHCP clients' (isc-dhcp, udhcpc) are of
//! this kind.
//!
//! Pure code (no system calls): `tests/host-w15-e` runs it on the host.

#![allow(dead_code)]

use alloc::vec::Vec;

/// One instruction (`struct sock_filter`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Insn {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

/// Most instructions in a program (`BPF_MAXINSNS`).
pub const MAX_INSNS: usize = 4096;
/// Scratch memory words (`BPF_MEMWORDS`).
const MEMWORDS: usize = 16;

// Classes
const LD: u16 = 0x00;
const LDX: u16 = 0x01;
const ST: u16 = 0x02;
const STX: u16 = 0x03;
const ALU: u16 = 0x04;
const JMP: u16 = 0x05;
const RET: u16 = 0x06;
const MISC: u16 = 0x07;
// Sizes
const W: u16 = 0x00;
const H: u16 = 0x08;
const B: u16 = 0x10;
// Modes
const IMM: u16 = 0x00;
const ABS: u16 = 0x20;
const IND: u16 = 0x40;
const MEM: u16 = 0x60;
const LEN: u16 = 0x80;
const MSH: u16 = 0xa0;
// Sources
const K: u16 = 0x00;
const X: u16 = 0x08;
const A: u16 = 0x10;

/// Ancillary loads start here (`SKF_AD_OFF`), loads relative to the network header at
/// `SKF_NET_OFF`, to the link-layer header at `SKF_LL_OFF`.
const SKF_AD_OFF: i32 = -0x1000;
const SKF_NET_OFF: i32 = -0x100000;
const SKF_LL_OFF: i32 = -0x200000;
const AD_PROTOCOL: u32 = 0;
const AD_PKTTYPE: u32 = 4;
const AD_IFINDEX: u32 = 8;
const AD_HATYPE: u32 = 28;
const AD_VLAN_TAG: u32 = 44;
const AD_VLAN_TAG_PRESENT: u32 = 48;
const AD_PAY_OFFSET: u32 = 52;
const AD_VLAN_TPID: u32 = 60;
const AD_MAX: u32 = 64;

/// The instructions of a `struct sock_fprog`'s array (8 bytes each).
pub fn parse(bytes: &[u8]) -> Vec<Insn> {
    bytes
        .chunks_exact(8)
        .map(|c| Insn { code: u16::from_le_bytes([c[0], c[1]]), jt: c[2], jf: c[3], k: u32::from_le_bytes([c[4], c[5], c[6], c[7]]) })
        .collect()
}

/// Whether `prog` is a valid program (Linux's checks: known codes, jumps inside, memory
/// words in range, no division by a constant 0, a return at the end).
pub fn check(prog: &[Insn]) -> bool {
    let n = prog.len();
    if n == 0 || n > MAX_INSNS {
        return false;
    }
    for (pc, i) in prog.iter().enumerate() {
        let class = i.code & 0x07;
        let ok = match class {
            LD | LDX => {
                let mode = i.code & 0xe0;
                let size = i.code & 0x18;
                match (class, mode) {
                    (LD, IMM) | (LD, LEN) | (LDX, IMM) | (LDX, LEN) => size == W,
                    (LD, ABS) | (LD, IND) => size != 0x18,
                    (_, MEM) => size == W && (i.k as usize) < MEMWORDS,
                    (LDX, MSH) => size == B,
                    _ => false,
                }
            }
            ST | STX => i.code & !0x07 == 0 && (i.k as usize) < MEMWORDS,
            ALU => {
                let op = i.code & 0xf0;
                let src = i.code & 0x08;
                i.code & 0x07 == ALU
                    && op <= 0xa0
                    && i.code & !0xff == 0
                    && !((op == 0x30 || op == 0x90) && src == K && i.k == 0)
            }
            JMP => {
                let op = i.code & 0xf0;
                if i.code & !0xff != 0 || op > 0x40 {
                    false
                } else if op == 0x00 {
                    // BPF_JA
                    i.code == (JMP | 0x00) && (i.k as usize) < n - pc - 1
                } else {
                    (i.jt as usize) < n - pc - 1 && (i.jf as usize) < n - pc - 1
                }
            }
            RET => matches!(i.code & !0x07, K | A | X),
            _ => matches!(i.code, 0x07 | 0x87), // TAX, TXA
        };
        if !ok {
            return false;
        }
    }
    matches!(prog[n - 1].code, c if c & 0x07 == RET)
}

/// What a frame looks like to the filter.
pub struct Frame<'a> {
    /// The whole Ethernet frame.
    pub bytes: &'a [u8],
    /// Where the socket's data starts (0 for `SOCK_RAW`, 14 for `SOCK_DGRAM`).
    pub start: usize,
    /// The ethertype (host order).
    pub proto: u16,
    /// The Linux packet type.
    pub pkttype: u8,
    /// The interface index.
    pub ifindex: u32,
}

/// Runs `prog` on `f`: how many bytes to keep (0: drop). A load out of the frame ends the
/// program with 0, as on Linux.
pub fn run(prog: &[Insn], f: &Frame) -> u32 {
    let data = f.bytes.get(f.start..).unwrap_or(&[]);
    let (mut a, mut x) = (0u32, 0u32);
    let mut mem = [0u32; MEMWORDS];
    let mut pc = 0usize;
    // A load at offset `off` (signed, as the program gives it) of `size` bytes
    let load = |off: i64, size: usize| -> Option<u32> {
        let (buf, at) = if off >= 0 {
            (data, off as usize)
        } else if off >= SKF_NET_OFF as i64 && off < SKF_AD_OFF as i64 {
            (f.bytes.get(14..).unwrap_or(&[]), (off - SKF_NET_OFF as i64) as usize)
        } else if off >= SKF_LL_OFF as i64 && off < SKF_NET_OFF as i64 {
            (f.bytes, (off - SKF_LL_OFF as i64) as usize)
        } else {
            return None;
        };
        let b = buf.get(at..at.checked_add(size)?)?;
        Some(match size {
            4 => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            2 => u16::from_be_bytes([b[0], b[1]]) as u32,
            _ => b[0] as u32,
        })
    };
    let ancillary = |k: u32| -> Option<u32> {
        let off = k.wrapping_sub(SKF_AD_OFF as u32);
        if off >= AD_MAX {
            return None;
        }
        Some(match off {
            AD_PROTOCOL => f.proto as u32,
            AD_PKTTYPE => f.pkttype as u32,
            AD_IFINDEX => f.ifindex,
            AD_HATYPE => 1, // ARPHRD_ETHER
            AD_VLAN_TAG | AD_VLAN_TAG_PRESENT | AD_VLAN_TPID => 0,
            AD_PAY_OFFSET => 14,
            _ => 0,
        })
    };
    // (`check` bounds the jumps; the step count bounds a bad program anyway)
    for _ in 0..prog.len() + 1 {
        let Some(i) = prog.get(pc) else { return 0 };
        pc += 1;
        let size = match i.code & 0x18 {
            W => 4,
            H => 2,
            _ => 1,
        };
        match i.code & 0x07 {
            LD => match i.code & 0xe0 {
                IMM => a = i.k,
                LEN => a = data.len() as u32,
                MEM => a = mem[i.k as usize % MEMWORDS],
                ABS if (i.k as i32) >= SKF_AD_OFF && (i.k as i32) < 0 => match ancillary(i.k) {
                    Some(v) => a = v,
                    None => return 0,
                },
                ABS => match load(i.k as i32 as i64, size) {
                    Some(v) => a = v,
                    None => return 0,
                },
                IND => match load(x as i64 + i.k as i32 as i64, size) {
                    Some(v) => a = v,
                    None => return 0,
                },
                _ => return 0,
            },
            LDX => match i.code & 0xe0 {
                IMM => x = i.k,
                LEN => x = data.len() as u32,
                MEM => x = mem[i.k as usize % MEMWORDS],
                MSH => match load(i.k as i32 as i64, 1) {
                    Some(v) => x = (v & 0xf) * 4,
                    None => return 0,
                },
                _ => return 0,
            },
            ST => mem[i.k as usize % MEMWORDS] = a,
            STX => mem[i.k as usize % MEMWORDS] = x,
            ALU => {
                let v = if i.code & X != 0 { x } else { i.k };
                a = match i.code & 0xf0 {
                    0x00 => a.wrapping_add(v),
                    0x10 => a.wrapping_sub(v),
                    0x20 => a.wrapping_mul(v),
                    0x30 if v == 0 => return 0,
                    0x30 => a / v,
                    0x40 => a | v,
                    0x50 => a & v,
                    0x60 => if v >= 32 { 0 } else { a << v },
                    0x70 => if v >= 32 { 0 } else { a >> v },
                    0x80 => a.wrapping_neg(),
                    0x90 if v == 0 => return 0,
                    0x90 => a % v,
                    0xa0 => a ^ v,
                    _ => return 0,
                };
            }
            JMP => {
                let v = if i.code & X != 0 { x } else { i.k };
                let op = i.code & 0xf0;
                if op == 0x00 {
                    pc += i.k as usize;
                } else {
                    let t = match op {
                        0x10 => a == v,
                        0x20 => a > v,
                        0x30 => a >= v,
                        0x40 => a & v != 0,
                        _ => return 0,
                    };
                    pc += if t { i.jt } else { i.jf } as usize;
                }
            }
            RET => {
                return match i.code & 0x18 {
                    A => a,
                    X => x,
                    _ => i.k,
                }
            }
            _ => {
                if i.code & 0x80 != 0 {
                    a = x; // TXA
                } else {
                    x = a; // TAX
                }
            }
        }
    }
    0
}
