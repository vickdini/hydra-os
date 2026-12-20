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
