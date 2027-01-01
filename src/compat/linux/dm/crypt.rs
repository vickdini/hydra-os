//! # dm-crypt's ciphers (wave 20, group 20-K)
//!
//! The sector ciphers of Linux's `crypt` device-mapper target, as cryptsetup names them in a
//! table line (`aes-xts-plain64`, `aes-cbc-eboiv`, `aes-cbc-elephant`, or the kernel crypto
//! API form `capi:xts(aes)-plain64`):
//!
//! | mode | IV generators | used by |
//! |---|---|---|
//! | `xts` | `plain`, `plain64`, `plain64be`, `null` | LUKS (default), BitLocker (Windows 10+) |
//! | `cbc` | `plain`, `plain64`, `plain64be`, `null`, `essiv:sha256` | LUKS1 (old default `essiv`) |
//! | `cbc` | `eboiv` | BitLocker AES-CBC without the diffuser (Windows 8+) |
//! | `cbc` | `elephant` | BitLocker AES-CBC with the Elephant diffuser (Vista, Windows 7) |
//! | `ecb` | (none) | plain dm-crypt tables |
//!
//! Only AES (128, 192 and 256-bit keys). The behaviour follows Linux's `drivers/md/dm-crypt.c`
//! (independently written; the BitLocker test images of cryptsetup's test suite decrypt to the
//! checksums cryptsetup expects):
//!
//! - the IV sector is the target's `iv_offset` plus the 512-byte sector within the target,
//!   divided by the crypt sector size when `iv_large_sectors` is set;
//! - `eboiv`: the IV is the volume key's AES encryption of the sector's byte offset (IV sector
//!   times the crypt sector size), little endian, in a 16-byte block;
//! - `elephant`: the key's second half is the Elephant key; the sector key is
//!   `E(Ke, offset) || E(Ke, offset with byte 15 = 0x80)`. Reading: CBC decryption (IV as
//!   `eboiv`), then diffuser B and A undone, then the sector key XORed over every 32 bytes;
//!   writing: the reverse;
//! - XTS: IEEE P1619 with the key's halves as data and tweak keys (no ciphertext stealing:
//!   sectors are whole blocks).
//!
//! The keys are wiped when a [`Crypter`] goes (the `aes` crate's round keys with its
//! `zeroize` feature, the raw key in a [`Secret`]); nothing here prints a key.
//!
//! The kernel uses the `aes` crate's constant-time (bitsliced) software AES only: the kernel
//! target is soft-float, and the crate's AES-NI backend (SSE registers, `target_feature`
//! detection) does not build or run there. `.cargo/config.toml` sets `--cfg aes_force_soft`
//! for the UEFI target; a `RUSTFLAGS` or `build.rustflags` setting replaces that list
//! silently, so the build stops below unless the cfg is set (review 1). The host tests run
//! with and without it (the crate's AES-NI path on the host must agree with the soft one).

// The `aes` crate's AES-NI backend on the soft-float kernel target: refuse to build.
#[cfg(all(target_os = "uefi", not(aes_force_soft)))]
compile_error!("dm-crypt: build the kernel with `--cfg aes_force_soft` (.cargo/config.toml sets it; RUSTFLAGS or build.rustflags replace that list: add it there too)");

use alloc::string::String;
use alloc::vec::Vec;

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};

/// AES's block.
type Block = aes::Block;

/// Bytes kept secret: zeroed when dropped.
pub struct Secret(Vec<u8>);

impl Secret {
    /// Keeps `bytes` (zeroed when dropped).
    pub fn new(bytes: Vec<u8>) -> Self {
        Secret(bytes)
    }
    /// The bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
    /// The bytes, to change in place (a scratch buffer of plaintext; the length stays).
    pub fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        for b in self.0.iter_mut() {
            // (volatile: the compiler may not drop the stores of a buffer about to be freed)
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// Zeroes a buffer that held key material or plaintext of key material.
pub fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// AES with a 128, 192 or 256-bit key: the CPU's AES instructions where it has them
/// (w31-s, [`super::aesni`]), else the `aes` crate's software AES.
enum Aes {
    A128(aes::Aes128),
    A192(aes::Aes192),
    A256(aes::Aes256),
    Ni(super::aesni::NiKey),
}

/// `buf` (a multiple of 16 bytes) as AES blocks.
fn blocks(buf: &mut [u8]) -> &mut [Block] {
    debug_assert!(buf.len() % 16 == 0);
    // SAFETY: `Block` is `GenericArray<u8, U16>`, a transparent wrapper of `[u8; 16]`
    // (alignment 1), so a byte slice of whole blocks is a slice of blocks.
    unsafe { core::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut Block, buf.len() / 16) }
}

impl Aes {
    fn new(key: &[u8]) -> Option<Aes> {
        if let Some(k) = super::aesni::NiKey::new(key) {
            return Some(Aes::Ni(k));
        }
        Some(match key.len() {
            16 => Aes::A128(aes::Aes128::new_from_slice(key).ok()?),
            24 => Aes::A192(aes::Aes192::new_from_slice(key).ok()?),
            32 => Aes::A256(aes::Aes256::new_from_slice(key).ok()?),
            _ => return None,
        })
    }

    /// Encrypts whole blocks in place (several at once where the CPU allows).
    fn encrypt(&self, buf: &mut [u8]) {
        if let Aes::Ni(k) = self {
            return k.encrypt(buf);
        }
        let b = blocks(buf);
        match self {
            Aes::A128(c) => c.encrypt_blocks(b),
            Aes::A192(c) => c.encrypt_blocks(b),
            Aes::A256(c) => c.encrypt_blocks(b),
            Aes::Ni(_) => {}
        }
    }

    /// Decrypts whole blocks in place.
    fn decrypt(&self, buf: &mut [u8]) {
        if let Aes::Ni(k) = self {
            return k.decrypt(buf);
        }
        let b = blocks(buf);
        match self {
            Aes::A128(c) => c.decrypt_blocks(b),
            Aes::A192(c) => c.decrypt_blocks(b),
            Aes::A256(c) => c.decrypt_blocks(b),
            Aes::Ni(_) => {}
        }
    }
}

/// The block cipher mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Cipher block chaining.
    Cbc,
    /// IEEE P1619 XTS (whole blocks).
    Xts,
    /// Electronic codebook.
    Ecb,
}

/// The IV generator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IvGen {
    /// No IV (ECB).
    None,
    /// The low 32 bits of the IV sector, little endian.
    Plain,
    /// The IV sector, little endian.
    Plain64,
    /// The IV sector, big endian, in the last 8 bytes.
    Plain64Be,
    /// Zeros.
    Null,
    /// `essiv:sha256`: the plain64 IV encrypted with SHA-256 of the key.
    EssivSha256,
    /// BitLocker: the byte offset encrypted with the volume key.
    Eboiv,
    /// BitLocker with the Elephant diffuser.
    Elephant,
}

/// A parsed cipher specification (`aes-xts-plain64`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CipherSpec {
    /// The mode.
    pub mode: Mode,
    /// The IV generator.
    pub iv: IvGen,
}

/// Parses the cipher part of a crypt table line: `aes-MODE-IV` (`aes-xts-plain64`,
/// `aes-cbc-essiv:sha256`, `aes-ecb`) or `capi:MODE(aes)-IV`. Only AES.
pub fn parse_cipher(s: &str) -> Result<CipherSpec, &'static str> {
    let (mode, iv) = if let Some(rest) = s.strip_prefix("capi:") {
        // capi:xts(aes)-plain64, capi:ecb(aes)
        let (alg, iv) = match rest.rsplit_once(')') {
            Some((a, tail)) => (a, tail.strip_prefix('-').unwrap_or(tail)),
            None => return Err("bad crypto API cipher"),
        };
        let (mode, cipher) = alg.split_once('(').ok_or("bad crypto API cipher")?;
        if cipher != "aes" {
            return Err("only AES is supported");
        }
        (mode, iv)
    } else {
        let mut it = s.splitn(3, '-');
        let cipher = it.next().unwrap_or("");
        if cipher != "aes" {
            return Err("only AES is supported");
        }
        let mode = it.next().unwrap_or("cbc");
        (mode, it.next().unwrap_or(""))
    };
    let mode = match mode {
        "cbc" => Mode::Cbc,
        "xts" => Mode::Xts,
        "ecb" => Mode::Ecb,
        _ => return Err("unsupported cipher mode"),
    };
    let iv = match (mode, iv) {
        (Mode::Ecb, "") => IvGen::None,
        (Mode::Ecb, _) => return Err("ECB takes no IV"),
        (_, "plain") => IvGen::Plain,
        (_, "plain64") => IvGen::Plain64,
        (_, "plain64be") => IvGen::Plain64Be,
        (_, "null") => IvGen::Null,
        (Mode::Cbc, "essiv:sha256") => IvGen::EssivSha256,
        (Mode::Cbc, "eboiv") => IvGen::Eboiv,
        (Mode::Cbc, "elephant") => IvGen::Elephant,
        (_, "") => return Err("an IV mode is needed"),
        _ => return Err("unsupported IV mode"),
    };
    Ok(CipherSpec { mode, iv })
}

/// One crypt target's sector cipher with its expanded keys.
pub struct Crypter {
    spec: CipherSpec,
    /// The data key (XTS: the first half).
    data: Aes,
    /// XTS: the tweak key; ESSIV: the IV key (SHA-256 of the key); Elephant: the Elephant key.
    second: Option<Aes>,
    /// Bytes per crypt sector (512..4096, a power of two).
    pub sector_size: u32,
    /// IV sectors count crypt sectors, not 512-byte ones.
    pub iv_large: bool,
}

/// Largest crypt sector.
pub const MAX_SECTOR: usize = 4096;

impl Crypter {
    /// A crypter for `spec` with `key` (as many bytes as the mode needs: XTS and Elephant two
    /// AES keys, the others one).
    pub fn new(spec: &CipherSpec, key: &[u8], sector_size: u32, iv_large: bool) -> Result<Crypter, &'static str> {
        if !(512..=MAX_SECTOR as u32).contains(&sector_size) || !sector_size.is_power_of_two() {
            return Err("bad sector size");
        }
        let bad = "invalid key size";
        let (data, second) = match (spec.mode, spec.iv) {
            (Mode::Xts, _) | (Mode::Cbc, IvGen::Elephant) => {
                if key.len() % 2 != 0 {
                    return Err(bad);
                }
                let (a, b) = key.split_at(key.len() / 2);
                (Aes::new(a).ok_or(bad)?, Some(Aes::new(b).ok_or(bad)?))
            }
            (Mode::Cbc, IvGen::EssivSha256) => {
                use sha2::Digest;
                let mut salt = sha2::Sha256::digest(key);
                let s = Aes::new(&salt).ok_or(bad);
                wipe(&mut salt);
                (Aes::new(key).ok_or(bad)?, Some(s?))
            }
            _ => (Aes::new(key).ok_or(bad)?, None),
        };
        if spec.mode == Mode::Xts && key.len() == 48 {
            return Err(bad); // (XTS-AES is 128 or 256)
        }
        Ok(Crypter { spec: spec.clone(), data, second, sector_size, iv_large })
    }

    /// w31-s: whether the data key runs on the CPU's AES instructions.
    pub fn uses_aesni(&self) -> bool {
        matches!(self.data, Aes::Ni(_))
    }

    /// The IV sector of the crypt sector starting at 512-byte sector `sector512` (already
    /// counted from the target's `iv_offset`).
    pub fn iv_sector(&self, sector512: u64) -> u64 {
        if self.iv_large {
            sector512 >> (self.sector_size.trailing_zeros() - 9)
        } else {
            sector512
        }
    }

    /// The IV of IV sector `s`.
    fn iv(&self, s: u64) -> [u8; 16] {
        let mut iv = [0u8; 16];
        match self.spec.iv {
            IvGen::None | IvGen::Null => {}
            IvGen::Plain => iv[..4].copy_from_slice(&(s as u32).to_le_bytes()),
            IvGen::Plain64 => iv[..8].copy_from_slice(&s.to_le_bytes()),
            IvGen::Plain64Be => iv[8..].copy_from_slice(&s.to_be_bytes()),
            IvGen::EssivSha256 => {
                iv[..8].copy_from_slice(&s.to_le_bytes());
                if let Some(k) = &self.second {
                    k.encrypt(&mut iv);
                }
            }
            IvGen::Eboiv | IvGen::Elephant => {
                iv[..8].copy_from_slice(&s.wrapping_mul(self.sector_size as u64).to_le_bytes());
                self.data.encrypt(&mut iv);
            }
        }
        iv
    }

    /// Decrypts one crypt sector (`buf.len() == sector_size`) whose IV sector is `s`.
    pub fn decrypt_sector(&self, s: u64, buf: &mut [u8]) {
        debug_assert_eq!(buf.len(), self.sector_size as usize);
        match self.spec.mode {
            Mode::Ecb => self.data.decrypt(buf),
            Mode::Xts => self.xts(s, buf, false),
            Mode::Cbc if matches!(self.data, Aes::Ni(_)) => {
                let mut iv = self.iv(s);
                if let Aes::Ni(k) = &self.data {
                    k.cbc_decrypt(&iv, buf);
                }
                wipe(&mut iv);
                if self.spec.iv == IvGen::Elephant {
                    self.elephant(s, buf, false);
                }
            }
            Mode::Cbc => {
                let mut iv = self.iv(s);
                let mut prev = [0u8; MAX_SECTOR];
                let n = buf.len();
                prev[..16].copy_from_slice(&iv);
                prev[16..n].copy_from_slice(&buf[..n - 16]);
                self.data.decrypt(buf);
                for (b, p) in buf.iter_mut().zip(prev[..n].iter()) {
                    *b ^= *p;
                }
                wipe(&mut iv);
                if self.spec.iv == IvGen::Elephant {
                    self.elephant(s, buf, false);
                }
            }
        }
    }

    /// Encrypts one crypt sector whose IV sector is `s`.
    pub fn encrypt_sector(&self, s: u64, buf: &mut [u8]) {
        debug_assert_eq!(buf.len(), self.sector_size as usize);
        match self.spec.mode {
            Mode::Ecb => self.data.encrypt(buf),
            Mode::Xts => self.xts(s, buf, true),
            Mode::Cbc => {
                if self.spec.iv == IvGen::Elephant {
                    self.elephant(s, buf, true);
                }
                if let Aes::Ni(k) = &self.data {
                    let mut iv = self.iv(s);
                    k.cbc_encrypt(&iv, buf);
                    wipe(&mut iv);
                    return;
                }
                let mut prev = self.iv(s);
                for chunk in buf.chunks_exact_mut(16) {
                    for (b, p) in chunk.iter_mut().zip(prev.iter()) {
                        *b ^= *p;
                    }
                    self.data.encrypt(chunk);
                    prev.copy_from_slice(chunk);
                }
            }
        }
    }

    /// XTS over one sector: `C = E(P ^ T) ^ T`, the tweak `T` starting as the tweak key's
    /// encryption of the IV and multiplied by x (GF(2^128), little endian) per block.
    fn xts(&self, s: u64, buf: &mut [u8], enc: bool) {
        let mut t = self.iv(s);
        if let Some(k) = &self.second {
            k.encrypt(&mut t);
        }
        if let Aes::Ni(k) = &self.data {
            k.xts(&t, buf, enc);
            wipe(&mut t);
            return;
        }
        let mut tweaks = [0u8; MAX_SECTOR];
        let n = buf.len();
        for chunk in tweaks[..n].chunks_exact_mut(16) {
            chunk.copy_from_slice(&t);
            // t *= x
            let carry = t[15] >> 7;
            for i in (1..16).rev() {
                t[i] = (t[i] << 1) | (t[i - 1] >> 7);
            }
            t[0] = (t[0] << 1) ^ if carry != 0 { 0x87 } else { 0 };
        }
        for (b, w) in buf.iter_mut().zip(tweaks[..n].iter()) {
            *b ^= *w;
        }
        if enc {
            self.data.encrypt(buf);
        } else {
            self.data.decrypt(buf);
        }
        for (b, w) in buf.iter_mut().zip(tweaks[..n].iter()) {
            *b ^= *w;
        }
        wipe(&mut tweaks[..n]);
        wipe(&mut t);
    }

    /// The Elephant diffuser and sector key over a CBC plaintext sector: before encrypting
    /// (`enc`) the sector key, then diffuser A and B; after decrypting the reverse.
    fn elephant(&self, s: u64, buf: &mut [u8], enc: bool) {
        let Some(ke) = &self.second else { return };
        let mut ks = [0u8; 32];
        ks[..8].copy_from_slice(&s.wrapping_mul(self.sector_size as u64).to_le_bytes());
        ks[16..24].copy_from_slice(&s.wrapping_mul(self.sector_size as u64).to_le_bytes());
        ks[31] = 0x80;
        ke.encrypt(&mut ks);
        let n = buf.len() / 4;
        let mut d = [0u32; MAX_SECTOR / 4];
        for (i, w) in buf.chunks_exact(4).enumerate() {
            d[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let ksw: [u32; 8] = core::array::from_fn(|i| u32::from_le_bytes([ks[4 * i], ks[4 * i + 1], ks[4 * i + 2], ks[4 * i + 3]]));
        if enc {
            for (i, w) in d[..n].iter_mut().enumerate() {
                *w ^= ksw[i % 8];
            }
            diffuser_a_encrypt(&mut d[..n]);
            diffuser_b_encrypt(&mut d[..n]);
        } else {
            diffuser_b_decrypt(&mut d[..n]);
            diffuser_a_decrypt(&mut d[..n]);
            for (i, w) in d[..n].iter_mut().enumerate() {
                *w ^= ksw[i % 8];
            }
        }
        for (i, w) in buf.chunks_exact_mut(4).enumerate() {
            w.copy_from_slice(&d[i].to_le_bytes());
        }
        for w in d[..n].iter_mut() {
            unsafe { core::ptr::write_volatile(w, 0) };
        }
        wipe(&mut ks);
    }
}

// The Elephant diffusers (Niels Ferguson, "AES-CBC + Elephant diffuser", Microsoft 2006):
// diffuser A runs 5 cycles with rotations (9, 0, 13, 0), B 3 cycles with (0, 10, 0, 25);
// decryption adds, encryption subtracts, each over the 32-bit little-endian words of the
// sector, indexes taken modulo the word count.

const ROT_A: [u32; 4] = [9, 0, 13, 0];
const ROT_B: [u32; 4] = [0, 10, 0, 25];

/// One diffuser's decryption direction: for `cycles` rounds, `d[i] += d[i - 2] ^ rot(d[i - 5])`
/// (A) or `d[i] += d[i + 2] ^ rot(d[i + 5])` (B), `i` going up.
fn diffuse_dec(d: &mut [u32], cycles: usize, back: bool, rot: &[u32; 4]) {
    let n = d.len();
    if n < 8 {
        return diffuse_slow(d, cycles, back, rot, true);
    }
    // (w31-s: the wrapping indexes only at the ends, the middle without them)
    for _ in 0..cycles {
        if back {
            for i in 0..5 {
                d[i] = d[i].wrapping_add(d[(i + n - 2) % n] ^ d[(i + n - 5) % n].rotate_left(rot[i & 3]));
            }
            for i in 5..n {
                d[i] = d[i].wrapping_add(d[i - 2] ^ d[i - 5].rotate_left(rot[i & 3]));
            }
        } else {
            for i in 0..n - 5 {
                d[i] = d[i].wrapping_add(d[i + 2] ^ d[i + 5].rotate_left(rot[i & 3]));
            }
            for i in n - 5..n {
                d[i] = d[i].wrapping_add(d[(i + 2) % n] ^ d[(i + 5) % n].rotate_left(rot[i & 3]));
            }
        }
    }
}

/// The inverse of [`diffuse_dec`]: `i` going down, subtracting.
fn diffuse_enc(d: &mut [u32], cycles: usize, back: bool, rot: &[u32; 4]) {
    let n = d.len();
    if n < 8 {
        return diffuse_slow(d, cycles, back, rot, false);
    }
    for _ in 0..cycles {
        if back {
            for i in (5..n).rev() {
                d[i] = d[i].wrapping_sub(d[i - 2] ^ d[i - 5].rotate_left(rot[i & 3]));
            }
            for i in (0..5).rev() {
                d[i] = d[i].wrapping_sub(d[(i + n - 2) % n] ^ d[(i + n - 5) % n].rotate_left(rot[i & 3]));
            }
        } else {
            for i in (n - 5..n).rev() {
                d[i] = d[i].wrapping_sub(d[(i + 2) % n] ^ d[(i + 5) % n].rotate_left(rot[i & 3]));
            }
            for i in (0..n - 5).rev() {
                d[i] = d[i].wrapping_sub(d[i + 2] ^ d[i + 5].rotate_left(rot[i & 3]));
            }
        }
    }
}

/// Both diffuser directions with every index taken modulo the word count (tiny inputs).
fn diffuse_slow(d: &mut [u32], cycles: usize, back: bool, rot: &[u32; 4], dec: bool) {
    let n = d.len();
    for _ in 0..cycles {
        for step in 0..n {
            let i = if dec { step } else { n - 1 - step };
            let (j, k) = if back { ((i + n - 2) % n, (i + n - 5) % n) } else { ((i + 2) % n, (i + 5) % n) };
            let x = d[j] ^ d[k].rotate_left(rot[i % 4]);
            d[i] = if dec { d[i].wrapping_add(x) } else { d[i].wrapping_sub(x) };
        }
    }
}

/// Undoes diffuser A (reading).
pub fn diffuser_a_decrypt(d: &mut [u32]) {
    diffuse_dec(d, 5, true, &ROT_A);
}
/// Diffuser A (writing).
pub fn diffuser_a_encrypt(d: &mut [u32]) {
    diffuse_enc(d, 5, true, &ROT_A);
}
/// Undoes diffuser B (reading).
pub fn diffuser_b_decrypt(d: &mut [u32]) {
    diffuse_dec(d, 3, false, &ROT_B);
}
/// Diffuser B (writing).
pub fn diffuser_b_encrypt(d: &mut [u32]) {
    diffuse_enc(d, 3, false, &ROT_B);
}

/// Hex digits (lower case) of `bytes`, for the table status (root only, as Linux shows it).
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap_or('0'));
        s.push(char::from_digit((b & 15) as u32, 16).unwrap_or('0'));
    }
    s
}

/// Bytes from hex digits; `None` for anything else or an odd count.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for p in b.chunks_exact(2) {
        let h = (p[0] as char).to_digit(16)?;
        let l = (p[1] as char).to_digit(16)?;
        out.push((h * 16 + l) as u8);
    }
    Some(out)
}
