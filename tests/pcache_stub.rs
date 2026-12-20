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
