//! Group D's host build (wave 15, diagnostics stick D1): the pure files compiled from their
//! own sources at the module paths they use.
//! - `src/fs/atacmd.rs`: the ATA allow list, `SG_IO` / ATA PASS-THROUGH / `HDIO_*` parsing,
//!   sense data, the emulated SCSI commands (also built into ahci-driver);
//! - zfs-server's `rawata.rs`: the kernel's ATA command relayed through the shared window;
//! - `src/compat/linux/hwinfo.rs` with `src/arch/hwsnap.rs` (host half): SMBIOS/DMI, the PCI
//!   and USB sysfs files, `/dev/bus/usb` reads.
#![allow(dead_code)]

extern crate alloc;

pub mod fs {
    #[path = "../../../../src/fs/atacmd.rs"]
    pub mod atacmd;
    pub mod zfs {
        #[path = "../../../../../src/fs/zfs/types.rs"]
        pub mod types;
        #[path = "../../../../../src/fs/zfs/fsproto.rs"]
        pub mod fsproto;
    }
}

#[path = "../../../userland/drivers/zfs-server/src/rawata.rs"]
pub mod rawata;

pub mod ipc {
    #[path = "../../../../src/ipc/protocol.rs"]
    pub mod protocol;
}

pub mod arch {
    #[path = "../../../../src/arch/hwsnap.rs"]
    pub mod hwsnap;
}

pub mod task {
    pub mod wait {
        /// *stub*
        pub struct WaitSet;
    }
}

pub mod compat {
    pub mod linux {
        #[path = "../../../../../src/compat/linux/hwinfo.rs"]
        pub mod hwinfo;

        /// *stub* The parts of the kernel's character device layer `hwinfo.rs` uses.
        pub mod chardev {
            pub const fn makedev(major: u64, minor: u64) -> u64 {
                ((major & 0xFFF) << 8) | (minor & 0xFF) | ((minor & !0xFF) << 12)
            }
            pub trait CharDevice: Send + Sync {
                fn read(&self, buf: &mut [u8]) -> i64;
                fn write(&self, _data: &[u8]) -> i64 {
                    -22
                }
                fn pread(&self, _buf: &mut [u8], _offset: u64) -> Option<i64> {
                    None
                }
                fn seek(&self, _offset: i64, _whence: u32) -> Option<i64> {
                    None
                }
                fn poll_events(&self) -> u32;
                fn add_wait_queues(&self, waits: &mut crate::task::wait::WaitSet);
                fn rdev(&self) -> u64;
                fn path(&self) -> alloc::string::String;
                fn set_nonblock(&self, on: bool);
                fn nonblock(&self) -> bool;
                fn stat(&self) -> super::types::LinuxStat;
            }
        }

        /// *stub*
        pub mod types {
            #[derive(Default, Debug)]
            pub struct LinuxStat {
                pub st_dev: u64,
                pub st_ino: u64,
                pub st_mode: u32,
                pub st_nlink: u64,
                pub st_rdev: u64,
                pub st_size: i64,
                pub st_blksize: i64,
            }
        }
    }
}

#[cfg(test)]
mod ata_tests;
#[cfg(test)]
mod hwinfo_tests;
