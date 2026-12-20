// w22-f begin (the whole file)
//! Random bytes for the 4-way handshake's SNonce (step W3): the CPU's RDRAND (Intel since
//! Ivy Bridge: the NUC's Haswell has it), mixed through SHA-256 with the time stamp counter
//! and a running state. Without RDRAND the time stamp counter's jitter and the state are
//! all there is (weak, but a nonce must be fresh above all; the log says so once). Written
//! for Hydra.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static STATE: AtomicU64 = AtomicU64::new(0x6a09_e667_f3bc_c908);
static COUNTER: AtomicU64 = AtomicU64::new(0);

fn has_rdrand() -> bool {
    static CHECKED: AtomicBool = AtomicBool::new(false);
    static HAS: AtomicBool = AtomicBool::new(false);
    if !CHECKED.load(Ordering::Relaxed) {
        let r = core::arch::x86_64::__cpuid(1);
        HAS.store(r.ecx & (1 << 30) != 0, Ordering::Relaxed);
        CHECKED.store(true, Ordering::Relaxed);
    }
    HAS.load(Ordering::Relaxed)
}

#[target_feature(enable = "rdrand")]
unsafe fn rdrand() -> Option<u64> {
    for _ in 0..10 {
        let mut v = 0u64;
        if core::arch::x86_64::_rdrand64_step(&mut v) == 1 {
            return Some(v);
        }
    }
    None
}

fn tsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// Whether the CPU gives hardware random numbers (`wifi status` says so if not).
pub fn hardware() -> bool {
    has_rdrand()
}

/// Fills `out` with random bytes.
pub fn fill(out: &mut [u8]) {
    let mut at = 0;
    while at < out.len() {
        let mut seed = [0u8; 64];
        let c = COUNTER.fetch_add(1, Ordering::Relaxed);
        seed[..8].copy_from_slice(&STATE.load(Ordering::Relaxed).to_le_bytes());
        seed[8..16].copy_from_slice(&c.to_le_bytes());
        seed[16..24].copy_from_slice(&tsc().to_le_bytes());
        if has_rdrand() {
            for i in 0..4 {
                let v = unsafe { rdrand() }.unwrap_or_else(tsc);
                seed[24 + 8 * i..32 + 8 * i].copy_from_slice(&v.to_le_bytes());
            }
        } else {
            for i in 0..4 {
                seed[24 + 8 * i..32 + 8 * i].copy_from_slice(&tsc().rotate_left(13 * i as u32).to_le_bytes());
            }
        }
        let h = crate::sha256::digest(&seed);
        crate::crypto::wipe(&mut seed);
        // half of the hash goes out, the other half feeds the state
        STATE.store(u64::from_le_bytes(h[24..32].try_into().unwrap()) ^ c, Ordering::Relaxed);
        let n = (out.len() - at).min(16);
        out[at..at + n].copy_from_slice(&h[..n]);
        at += n;
    }
}
// w22-f end
