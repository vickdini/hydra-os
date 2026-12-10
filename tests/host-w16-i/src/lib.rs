//! Group I's host build (wave 16, 32-bit programs): the pure ia32 files compiled from their
//! own sources under their kernel names, with small stand-ins for the kernel items they
//! name (`memory::vm`'s low window, `task::elf`'s program header). Tests in `tests.rs`.
#![allow(dead_code)]

extern crate alloc;

/// The Linux layer's pure files.
pub mod compat {
    pub mod linux {
        #[path = "../../../../../src/compat/linux/types.rs"]
        pub mod types;
        pub mod ia32 {
            #[path = "../../../../../../src/compat/linux/ia32/frame.rs"]
            pub mod frame;
            #[path = "../../../../../../src/compat/linux/ia32/table.rs"]
            pub mod table;
            #[path = "../../../../../../src/compat/linux/ia32/xlat.rs"]
            pub mod xlat;
        }
    }
}

/// Stand-ins for `memory::vm`: a 2 GiB low window (what `low_user_end` gives without a
/// kernel slot below 2 GiB).
pub mod memory {
    pub mod vm {
        pub const PAGE_SIZE: u64 = 4096;
        pub const LOW_USER_START: u64 = 0x1_0000;
        pub const STACK_SIZE: u64 = 8 * 1024 * 1024;
        pub fn low_user_end() -> u64 {
            0x8000_0000
        }
        pub fn stack_top32() -> u64 {
            low_user_end() - PAGE_SIZE
        }
        pub fn mmap_top32() -> u64 {
            stack_top32() - STACK_SIZE - 0x400_0000
        }
        pub fn is_user_range(start: u64, len: u64) -> bool {
            start.checked_add(len).is_some_and(|e| e <= 0x0000_8000_0000_0000) && start >= LOW_USER_START
        }
    }
}

/// `task::elf`'s program header and errors (as in src/task/elf.rs), and the ELF32 file.
pub mod task {
    pub mod elf {
        #[derive(Debug, Clone, Copy)]
        pub struct Elf64ProgramHeader {
            pub p_type: u32,
            pub p_flags: u32,
            pub p_offset: u64,
            pub p_vaddr: u64,
            pub p_paddr: u64,
            pub p_filesz: u64,
            pub p_memsz: u64,
            pub p_align: u64,
        }
        impl Elf64ProgramHeader {
            pub fn check_load(&self, file_len: u64) -> Result<(), ElfError> {
                let in_file = self.p_offset.checked_add(self.p_filesz).is_some_and(|end| end <= file_len);
                if !in_file || self.p_filesz > self.p_memsz || self.p_vaddr.checked_add(self.p_memsz).is_none() {
                    return Err(ElfError::SegmentOutOfBounds);
                }
                Ok(())
            }
        }
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ElfError {
            BufferTooSmall,
            InvalidMagic,
            Not64Bit,
            NotLittleEndian,
            UnsupportedMachine,
            UnsupportedType,
            ProgramHeaderOutOfBounds,
            NoLoadableSegments,
            SegmentOutOfBounds,
            AllocationFailed,
            PagingError(&'static str),
            InterpreterNotFound,
        }
    }
    #[path = "../../../../src/task/elf32.rs"]
    pub mod elf32;
}

#[cfg(test)]
mod tests;
