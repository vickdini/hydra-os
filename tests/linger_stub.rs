// wave22 22-C: *stub* lingering open references (`src/fs/zfs/mod.rs`): off on the host.
pub static LINGER_ON: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub fn linger_boot_words(_words: &[u8]) {}
pub fn linger_drop(_ino: u64) {}
pub fn linger_flush() {}
pub fn linger_stop() {}
pub fn linger_summary() -> alloc::string::String {
    alloc::string::String::from("open references linger off (host)")
}
pub fn linger_expire() {}
// wave24 24-O: *stub* opens of a reused object number refused (kernel count, file server)
pub static STALE_OPENS: [core::sync::atomic::AtomicU64; 2] = [const { core::sync::atomic::AtomicU64::new(0) }; 2];
