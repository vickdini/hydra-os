//! # AES-NI for dm-crypt (wave 31, group 31-S)
//!
//! AES with the CPU's AES instructions (`AESENC`, `AESENCLAST`, `AESDEC`, `AESDECLAST`,
//! `AESIMC`, `AESKEYGENASSIST`) when CPUID says it has them (leaf 1, ECX bit 25) and the boot
//! word `aesni=off` is not given; dm-crypt ([`super::crypt`]) falls back to the `aes` crate's
//! constant-time software AES otherwise. The kernel says which at the first crypt table
//! (`[dm] crypt: AES-NI`).
//! The modes dm-crypt needs are whole routines here, four blocks at a time where the mode
//! allows it (the AES unit is pipelined): ECB, CBC (encryption is serial by nature) and XTS
//! with the tweak doubled in the SSE registers. No PCLMULQDQ: none of these modes multiplies
//! in GF(2^128) beyond XTS's doubling, which is two shifts and an XOR.
//!
//! The key schedule is FIPS-197's key expansion, with `SubWord` done by `AESKEYGENASSIST`
//! (constant time, no table): 128, 192 and 256-bit keys alike. The decryption schedule is
//! the "equivalent inverse cipher" one (`AESIMC` of the middle round keys, reversed), which
//! is what `AESDEC` expects.
//!
//! ## The SSE registers in the kernel
//!
//! The kernel is built soft-float: compiled code never touches the SSE registers, so each
//! routine is one `asm!` block that loads what it needs from memory, works in `xmm0`..`xmm15`
//! and stores its results before it ends; nothing lives in a register between blocks. What the
//! registers held before belongs to the thread that entered the kernel, and it is safe:
//! - a system call saves the caller's x87/SSE/AVX state on entry and restores it on the way
//!   out (`arch/syscall.rs`), and every trap or interrupt, from user or kernel mode, saves
//!   the interrupted state in its frame and restores it before `iretq` (`arch/idt.rs`);
//! - so an interrupt in the middle of a routine saves the routine's registers and gives them
//!   back, also when the scheduler runs another task meanwhile, on this CPU or another (the
//!   task's state moves with the frame, `Scheduler::schedule`);
//! - the one switch that moves no FPU state, the direct IPC switch, happens only inside an
//!   IPC call, never inside a routine here.
//!
//! The SSE instructions need only CR4.OSFXSR, which every CPU sets at start (user programs
//! use SSE). Each routine clears the registers it used before it returns, so no round key or
//! plaintext stays in a register after it (a later state restore would overwrite them, but a
//! kernel thread's state is whatever the registers last held). The AVX upper halves are not
//! touched (legacy SSE encodings keep them).
//!
//! The host build (unit tests) runs the same instructions, with the registers declared as
//! clobbered (the host compiler does use them).

use core::sync::atomic::{AtomicU8, Ordering};

/// Whether the CPU has AES-NI: 0 not asked yet, 1 yes, 2 no.
static HAVE: AtomicU8 = AtomicU8::new(0);

/// Whether this CPU has the AES instructions (CPUID leaf 1, ECX bit 25) and SSE2. (Every
/// CPU of one machine is the same model.)
pub fn available() -> bool {
    match HAVE.load(Ordering::Relaxed) {
        1 => true,
        2 => false,
        _ => {
            let id = cpuid1();
            let yes = id.0 & (1 << 25) != 0 && id.1 & (1 << 26) != 0 && !off_by_boot_word();
            HAVE.store(if yes { 1 } else { 2 }, Ordering::Relaxed);
            yes
        }
    }
}

/// The boot word `aesni=off`: software AES even on a CPU with AES-NI (to compare, or to rule
/// the instructions out).
#[cfg(target_os = "uefi")]
fn off_by_boot_word() -> bool {
    crate::arch::bootopts::say(&[b"aesni=off"])
}
#[cfg(not(target_os = "uefi"))]
fn off_by_boot_word() -> bool {
    false
}

/// `(ECX, EDX)` of CPUID leaf 1.
fn cpuid1() -> (u32, u32) {
    // (CPUID is always there on x86_64)
    let r = core::arch::x86_64::__cpuid(1);
    (r.ecx, r.edx)
}

/// Test hook: pretend the CPU has no AES-NI (`false`) or ask it again (`true`).
#[cfg(not(target_os = "uefi"))]
pub fn set_available(yes: bool) {
    HAVE.store(if yes { 0 } else { 2 }, Ordering::Relaxed);
}

// The asm blocks (operands end with a comma): on the kernel target the SSE registers cannot be named as operands (no SSE
// feature), and nothing compiled uses them; on the host they are declared clobbered.
#[cfg(target_os = "uefi")]
macro_rules! ni_asm {
    ($($t:tt)*) => {
        core::arch::asm!($($t)* options(nostack))
    };
}
#[cfg(not(target_os = "uefi"))]
macro_rules! ni_asm {
    ($($t:tt)*) => {
        core::arch::asm!($($t)*
            out("xmm0") _, out("xmm1") _, out("xmm2") _, out("xmm3") _, out("xmm4") _, out("xmm5") _, out("xmm6") _, out("xmm7") _,
            out("xmm8") _, out("xmm9") _, out("xmm10") _, out("xmm11") _, out("xmm12") _, out("xmm13") _, out("xmm14") _, out("xmm15") _,
            options(nostack))
    };
}

/// Clears every SSE register a routine may have used.
macro_rules! clear_xmm {
    () => {
        "pxor xmm0, xmm0\n pxor xmm1, xmm1\n pxor xmm2, xmm2\n pxor xmm3, xmm3\n pxor xmm4, xmm4\n pxor xmm5, xmm5\n pxor xmm6, xmm6\n pxor xmm7, xmm7\n pxor xmm8, xmm8\n pxor xmm9, xmm9\n pxor xmm10, xmm10\n pxor xmm11, xmm11\n pxor xmm12, xmm12\n pxor xmm13, xmm13\n pxor xmm14, xmm14\n pxor xmm15, xmm15"
    };
}

/// All rounds over `xmm0`..`xmm3` with the schedule at `rdi` (`ecx` rounds; `rax`, `r8`
/// scratch): `$op` / `$last` are `aesenc` / `aesenclast` or `aesdec` / `aesdeclast`.
macro_rules! rounds4 {
    ($op:literal, $last:literal) => {
        concat!(
            "movdqu xmm4, [rdi]\n pxor xmm0, xmm4\n pxor xmm1, xmm4\n pxor xmm2, xmm4\n pxor xmm3, xmm4\n",
            "lea rax, [rdi + 16]\n mov r8d, ecx\n dec r8d\n",
            "22:\n movdqu xmm4, [rax]\n ",
            $op, " xmm0, xmm4\n ", $op, " xmm1, xmm4\n ", $op, " xmm2, xmm4\n ", $op, " xmm3, xmm4\n",
            "add rax, 16\n dec r8d\n jnz 22b\n",
            "movdqu xmm4, [rax]\n ",
            $last, " xmm0, xmm4\n ", $last, " xmm1, xmm4\n ", $last, " xmm2, xmm4\n ", $last, " xmm3, xmm4\n"
        )
    };
}

/// All rounds over `xmm0` alone (as [`rounds4`]).
macro_rules! rounds1 {
    ($op:literal, $last:literal) => {
        concat!(
            "movdqu xmm4, [rdi]\n pxor xmm0, xmm4\n",
            "lea rax, [rdi + 16]\n mov r8d, ecx\n dec r8d\n",
            "23:\n movdqu xmm4, [rax]\n ",
            $op, " xmm0, xmm4\n",
            "add rax, 16\n dec r8d\n jnz 23b\n",
            "movdqu xmm4, [rax]\n ",
            $last, " xmm0, xmm4\n"
        )
    };
}

/// XTS's tweak times x in GF(2^128) (little endian, polynomial x^128 + x^7 + x^2 + x + 1),
/// in register `$t`; `xmm13` holds [`XTS_MASK`], `xmm14` is scratch.
macro_rules! xts_double {
    ($t:literal) => {
        concat!(
            "movdqa xmm14, ", $t, "\n psrad xmm14, 31\n pshufd xmm14, xmm14, 0x13\n pand xmm14, xmm13\n",
            "paddq ", $t, ", ", $t, "\n pxor ", $t, ", xmm14\n"
        )
    };
}

/// The doubling's carries, as dwords: bit 127 comes back as 0x87 in the low dword, bit 63
/// moves to bit 64 (see [`xts_double`]: the sign of dword 3 lands in dword 0, of dword 1 in
/// dword 2).
static XTS_MASK: [u32; 4] = [0x87, 0, 1, 0];

/// One block of round keys.
type Rk = [u8; 16];

/// An expanded AES key for the AES instructions: encryption and decryption schedules,
/// wiped when dropped.
pub struct NiKey {
    enc: [Rk; 15],
    dec: [Rk; 15],
    /// 10, 12 or 14.
    rounds: u32,
}

impl Drop for NiKey {
    fn drop(&mut self) {
        for r in self.enc.iter_mut().chain(self.dec.iter_mut()) {
            for b in r.iter_mut() {
                // SAFETY: a byte of this key
                unsafe { core::ptr::write_volatile(b, 0) };
            }
        }
        core::sync::atomic::compiler_fence(Ordering::SeqCst);
    }
}

/// `SubWord(w)` (the S-box on each byte) by `AESKEYGENASSIST`: the word in every dword, the
/// instruction's low dword is `SubWord` of dword 1.
fn sub_word(w: u32) -> u32 {
    let out: u32;
    // SAFETY: register-only SSE instructions (the CPU has them: `available`)
    unsafe {
        ni_asm!(
            "movd xmm0, {w:e}",
            "pshufd xmm0, xmm0, 0",
            "aeskeygenassist xmm1, xmm0, 0",
            "movd {o:e}, xmm1",
            "pxor xmm0, xmm0",
            "pxor xmm1, xmm1",
            w = in(reg) w,
            o = lateout(reg) out,
        );
    }
    out
}

/// `AESIMC` of one round key.
fn inv_mix(rk: &Rk) -> Rk {
    let mut out = [0u8; 16];
    // SAFETY: 16 bytes read and 16 written, SSE only
    unsafe {
        ni_asm!(
            "movdqu xmm0, [{i}]",
            "aesimc xmm0, xmm0",
            "movdqu [{o}], xmm0",
            "pxor xmm0, xmm0",
            i = in(reg) rk.as_ptr(),
            o = in(reg) out.as_mut_ptr(),
        );
    }
    out
}

impl NiKey {
    /// The schedules of a 16, 24 or 32-byte key; `None` for another size or a CPU without
    /// AES-NI.
    pub fn new(key: &[u8]) -> Option<NiKey> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return None,
        };
        if !available() {
            return None;
        }
        let rounds = nk + 6;
        let total = 4 * (rounds + 1);
        // FIPS-197 5.2, on little-endian words (byte 0 of a word is its low byte: RotWord is
        // a rotation right by 8, Rcon goes into the low byte)
        let mut w = [0u32; 60];
        for i in 0..nk {
            w[i] = u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        let mut rcon = 1u32;
        for i in nk..total {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t = sub_word(t.rotate_right(8)) ^ rcon;
                rcon = if rcon & 0x80 != 0 { ((rcon << 1) ^ 0x1b) & 0xff } else { rcon << 1 };
            } else if nk > 6 && i % nk == 4 {
                t = sub_word(t);
            }
            w[i] = w[i - nk] ^ t;
        }
        let mut k = NiKey { enc: [[0; 16]; 15], dec: [[0; 16]; 15], rounds: rounds as u32 };
        for r in 0..=rounds {
            for j in 0..4 {
                k.enc[r][4 * j..4 * j + 4].copy_from_slice(&w[4 * r + j].to_le_bytes());
            }
        }
        for x in w.iter_mut() {
            // SAFETY: a word of the local schedule
            unsafe { core::ptr::write_volatile(x, 0) };
        }
        k.dec[0] = k.enc[rounds];
        for r in 1..rounds {
            k.dec[r] = inv_mix(&k.enc[rounds - r]);
        }
        k.dec[rounds] = k.enc[0];
        Some(k)
    }

    /// Encrypts whole blocks in place (ECB).
    pub fn encrypt(&self, buf: &mut [u8]) {
        debug_assert!(buf.len() % 16 == 0);
        // SAFETY: `buf` holds `len / 16` blocks; the schedule `rounds + 1` round keys
        unsafe { ecb(self.enc.as_ptr() as *const u8, self.rounds, buf.as_mut_ptr(), buf.len() / 16, true) }
    }

    /// Decrypts whole blocks in place (ECB).
    pub fn decrypt(&self, buf: &mut [u8]) {
        debug_assert!(buf.len() % 16 == 0);
        // SAFETY: as `encrypt`
        unsafe { ecb(self.dec.as_ptr() as *const u8, self.rounds, buf.as_mut_ptr(), buf.len() / 16, false) }
    }

    /// CBC encryption of whole blocks in place from IV `iv`.
    pub fn cbc_encrypt(&self, iv: &[u8; 16], buf: &mut [u8]) {
        debug_assert!(buf.len() % 16 == 0);
        let n = buf.len() / 16;
        if n == 0 {
            return;
        }
        // SAFETY: as `encrypt`; `iv` is 16 bytes
        unsafe {
            ni_asm!(
                "movdqu xmm8, [{iv}]",
                "24:",
                "movdqu xmm0, [rsi]",
                "pxor xmm0, xmm8",
                rounds1!("aesenc", "aesenclast"),
                "movdqa xmm8, xmm0",
                "movdqu [rsi], xmm0",
                "add rsi, 16",
                "dec rdx",
                "jnz 24b",
                clear_xmm!(),
                iv = in(reg) iv.as_ptr(),
                in("rdi") self.enc.as_ptr(),
                in("ecx") self.rounds,
                inout("rsi") buf.as_mut_ptr() => _,
                inout("rdx") n => _,
                out("rax") _,
                out("r8") _,
            );
        }
    }

    /// CBC decryption of whole blocks in place from IV `iv`, four blocks at a time.
    pub fn cbc_decrypt(&self, iv: &[u8; 16], buf: &mut [u8]) {
        debug_assert!(buf.len() % 16 == 0);
        let n = buf.len() / 16;
        if n == 0 {
            return;
        }
        // SAFETY: as `encrypt`
        unsafe {
            ni_asm!(
                "movdqu xmm8, [{iv}]",
                "25:",
                "cmp rdx, 4",
                "jb 26f",
                "movdqu xmm0, [rsi]",
                "movdqu xmm1, [rsi + 16]",
                "movdqu xmm2, [rsi + 32]",
                "movdqu xmm3, [rsi + 48]",
                "movdqa xmm9, xmm0",
                "movdqa xmm10, xmm1",
                "movdqa xmm11, xmm2",
                "movdqa xmm12, xmm3",
                rounds4!("aesdec", "aesdeclast"),
                "pxor xmm0, xmm8",
                "pxor xmm1, xmm9",
                "pxor xmm2, xmm10",
                "pxor xmm3, xmm11",
                "movdqa xmm8, xmm12",
                "movdqu [rsi], xmm0",
                "movdqu [rsi + 16], xmm1",
                "movdqu [rsi + 32], xmm2",
                "movdqu [rsi + 48], xmm3",
                "add rsi, 64",
                "sub rdx, 4",
                "jmp 25b",
                "26:",
                "test rdx, rdx",
                "jz 27f",
                "movdqu xmm0, [rsi]",
                "movdqa xmm9, xmm0",
                rounds1!("aesdec", "aesdeclast"),
                "pxor xmm0, xmm8",
                "movdqa xmm8, xmm9",
                "movdqu [rsi], xmm0",
                "add rsi, 16",
                "dec rdx",
                "jmp 26b",
                "27:",
                clear_xmm!(),
                iv = in(reg) iv.as_ptr(),
                in("rdi") self.dec.as_ptr(),
                in("ecx") self.rounds,
                inout("rsi") buf.as_mut_ptr() => _,
                inout("rdx") n => _,
                out("rax") _,
                out("r8") _,
            );
        }
    }

    /// XTS over whole blocks in place with this key as the data key, from tweak `t` (the
    /// tweak key's encryption of the sector's IV): `C = E(P ^ T) ^ T`, `T` doubled per block.
    pub fn xts(&self, t: &[u8; 16], buf: &mut [u8], enc: bool) {
        debug_assert!(buf.len() % 16 == 0);
        let n = buf.len() / 16;
        if n == 0 {
            return;
        }
        // SAFETY: as `encrypt`
        unsafe {
            if enc {
                xts_enc(self.enc.as_ptr() as *const u8, self.rounds, t, buf.as_mut_ptr(), n)
            } else {
                xts_dec(self.dec.as_ptr() as *const u8, self.rounds, t, buf.as_mut_ptr(), n)
            }
        }
    }
}

/// ECB over `n` blocks at `buf` with the schedule at `rk` (encryption or decryption).
///
/// # Safety
/// `rk` holds `rounds + 1` round keys, `buf` `n` blocks; the CPU has AES-NI.
unsafe fn ecb(rk: *const u8, rounds: u32, buf: *mut u8, n: usize, enc: bool) {
    if n == 0 {
        return;
    }
    macro_rules! ecb_body {
        ($op:literal, $last:literal) => {
            ni_asm!(
                "28:",
                "cmp rdx, 4",
                "jb 29f",
                "movdqu xmm0, [rsi]",
                "movdqu xmm1, [rsi + 16]",
                "movdqu xmm2, [rsi + 32]",
                "movdqu xmm3, [rsi + 48]",
                rounds4!($op, $last),
                "movdqu [rsi], xmm0",
                "movdqu [rsi + 16], xmm1",
                "movdqu [rsi + 32], xmm2",
                "movdqu [rsi + 48], xmm3",
                "add rsi, 64",
                "sub rdx, 4",
                "jmp 28b",
                "29:",
                "test rdx, rdx",
                "jz 30f",
                "movdqu xmm0, [rsi]",
                rounds1!($op, $last),
                "movdqu [rsi], xmm0",
                "add rsi, 16",
                "dec rdx",
                "jmp 29b",
                "30:",
                clear_xmm!(),
                in("rdi") rk,
                in("ecx") rounds,
                inout("rsi") buf => _,
                inout("rdx") n => _,
                out("rax") _,
                out("r8") _,
            )
        };
    }
    if enc {
        ecb_body!("aesenc", "aesenclast");
    } else {
        ecb_body!("aesdec", "aesdeclast");
    }
}

macro_rules! xts_fn {
    ($name:ident, $op:literal, $last:literal) => {
        /// XTS over `n` blocks at `buf` from tweak `t` with the data schedule at `rk`.
        ///
        /// # Safety
        /// As [`ecb`]; `t` is the first block's tweak.
        unsafe fn $name(rk: *const u8, rounds: u32, t: &[u8; 16], buf: *mut u8, n: usize) {
            ni_asm!(
                "movdqu xmm8, [{t}]",
                "movdqu xmm13, [{mask}]",
                "31:",
                "cmp rdx, 4",
                "jb 32f",
                "movdqa xmm9, xmm8",
                xts_double!("xmm8"),
                "movdqa xmm10, xmm8",
                xts_double!("xmm8"),
                "movdqa xmm11, xmm8",
                xts_double!("xmm8"),
                "movdqa xmm12, xmm8",
                xts_double!("xmm8"),
                "movdqu xmm0, [rsi]",
                "movdqu xmm1, [rsi + 16]",
                "movdqu xmm2, [rsi + 32]",
                "movdqu xmm3, [rsi + 48]",
                "pxor xmm0, xmm9",
                "pxor xmm1, xmm10",
                "pxor xmm2, xmm11",
                "pxor xmm3, xmm12",
                rounds4!($op, $last),
                "pxor xmm0, xmm9",
                "pxor xmm1, xmm10",
                "pxor xmm2, xmm11",
                "pxor xmm3, xmm12",
                "movdqu [rsi], xmm0",
                "movdqu [rsi + 16], xmm1",
                "movdqu [rsi + 32], xmm2",
                "movdqu [rsi + 48], xmm3",
                "add rsi, 64",
                "sub rdx, 4",
                "jmp 31b",
                "32:",
                "test rdx, rdx",
                "jz 33f",
                "movdqu xmm0, [rsi]",
                "pxor xmm0, xmm8",
                rounds1!($op, $last),
                "pxor xmm0, xmm8",
                "movdqu [rsi], xmm0",
                xts_double!("xmm8"),
                "add rsi, 16",
                "dec rdx",
                "jmp 32b",
                "33:",
                clear_xmm!(),
                t = in(reg) t.as_ptr(),
                mask = in(reg) XTS_MASK.as_ptr(),
                in("rdi") rk,
                in("ecx") rounds,
                inout("rsi") buf => _,
                inout("rdx") n => _,
                out("rax") _,
                out("r8") _,
            );
        }
    };
}

xts_fn!(xts_enc, "aesenc", "aesenclast");
xts_fn!(xts_dec, "aesdec", "aesdeclast");
