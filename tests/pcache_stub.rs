// wave22 22-C: *stub* the kernel's path cache (`src/lx/pcache.rs`; its tables are tested in
// host-w22-c): never on, on the host.
pub fn set_on(_on: bool) {}
pub fn flush() {}
pub fn reset_stats() {}
pub fn kernel_changed(_ino: u64) {}
pub fn vfs_online(_online: bool) {}
pub fn summary() -> alloc::string::String {
    alloc::string::String::from("path cache off (host)")
}
// wave23 23-D: readdir-plus (never on, on the host)
pub static PLUS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
pub fn set_plus_max(_n: u64) {}
pub struct ListTok;
pub fn listing_begin(_ino: u64, _mnt: usize, _foreign: bool, _cookie: u64) -> Option<ListTok> {
    None
}
pub fn listing_fill<T>(_dir: u64, _ents: &[T], _tok: ListTok) {}
