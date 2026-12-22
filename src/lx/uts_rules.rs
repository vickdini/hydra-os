//! # `/proc/sys/kernel/hostname` and `domainname` writes (w25-s)
//!
//! The plain rule of a write to the two files, as Linux's `proc_dostring` (strict mode, the
//! default): the new name is the text up to the first newline or NUL (`echo NAME >` writes
//! one newline), cut at 64 bytes; the whole write counts as taken. A write at an offset
//! continues the name there (the bytes before it kept); one past the name's end changes
//! nothing. Hydra keeps the names as text: a name that is not UTF-8 is refused (`EINVAL`),
//! and one cut inside a character (at 64 bytes) loses that character. Who may write is the
//! kernel's check (`CAP_SYS_ADMIN`, as `sethostname`; the files are 0644; the capability of
//! the writer's own user namespace is not asked for: noted in docs/systemd-system-units.md).
//! Host-tested in `tests/host-w25-s` and `tests/host-t29`.

/// The longest name (`__NEW_UTS_LEN`).
pub const UTS_LEN: usize = 64;

/// `CAP_SYS_ADMIN`'s bit.
pub const CAP_SYS_ADMIN: u64 = 21;

/// Whether a writer with the effective capabilities `effective` may set the names.
pub fn uts_may_write(effective: u64) -> bool {
    effective & (1 << CAP_SYS_ADMIN) != 0
}

/// The name a write of `data` (at offset 0) sets.
pub fn uts_value(data: &[u8]) -> &[u8] {
    let end = data.iter().position(|&c| c == b'\n' || c == 0).unwrap_or(data.len());
    &data[..end.min(UTS_LEN)]
}

/// A write of `data` at offset `off` to a file whose name is now `cur`.
///
/// # Returns
/// `Ok(Some(n))`: the new name is `out[..n]`; `Ok(None)`: the name stays (the offset is past
/// its end); `Err(())`: the new name would not be UTF-8 (`EINVAL`).
pub fn uts_apply(cur: &[u8], off: u64, data: &[u8], out: &mut [u8; UTS_LEN]) -> Result<Option<usize>, ()> {
    let cl = cur.len().min(UTS_LEN);
    if off > cl as u64 {
        return Ok(None);
    }
    let off = off as usize;
    out[..off].copy_from_slice(&cur[..off]);
    let v = uts_value(data);
    let n = (off + v.len()).min(UTS_LEN);
    out[off..n].copy_from_slice(&v[..n - off]);
    match core::str::from_utf8(&out[..n]) {
        Ok(_) => Ok(Some(n)),
        // (a character cut at the end: the name ends before it)
        Err(e) if e.error_len().is_none() => Ok(Some(e.valid_up_to())),
        Err(_) => Err(()),
    }
}
