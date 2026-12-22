//! # `/proc/sys/kernel/hostname` and `domainname` writes (w25-s)
//!
//! The plain rule of a write to the two files, as Linux's `proc_dostring`: the new name is
//! the text up to the first newline or NUL (`echo NAME >` writes one newline), cut at 64
//! bytes; the whole write counts as taken. Who may write is the kernel's check
//! (`CAP_SYS_ADMIN`, as `sethostname`; the files are 0644). Host-tested in
//! `tests/host-w25-s`.

/// The name a write of `data` sets.
pub fn uts_value(data: &[u8]) -> &[u8] {
    let end = data.iter().position(|&c| c == b'\n' || c == 0).unwrap_or(data.len());
    &data[..end.min(64)]
}
