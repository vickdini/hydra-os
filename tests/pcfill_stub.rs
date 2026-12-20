// wave22 22-C: *stub* vfs-server's fills of the kernel's path cache (`pcfill.rs`): nothing
// to tell on the host.
pub fn forget_name(_dir: u64, _name: &[u8]) {}
pub fn forget_dir(_dir: u64) {}
pub fn forget_attr(_ino: u64) {}
pub fn forget_object(_ino: u64) {}
pub fn forget_names() {}
pub fn forget_all() {}
