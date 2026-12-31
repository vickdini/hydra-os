// Ported from Intel's e1000 shared code (FreeBSD sys/dev/e1000/e1000_ich8lan.c); its notice:
//
//   SPDX-License-Identifier: BSD-3-Clause
//
//   Copyright (c) 2001-2020, Intel Corporation
//   All rights reserved.
//
//   Redistribution and use in source and binary forms, with or without
//   modification, are permitted provided that the following conditions are met:
//
//    1. Redistributions of source code must retain the above copyright notice,
//       this list of conditions and the following disclaimer.
//
//    2. Redistributions in binary form must reproduce the above copyright
//       notice, this list of conditions and the following disclaimer in the
//       documentation and/or other materials provided with the distribution.
//
//    3. Neither the name of the Intel Corporation nor the names of its
//       contributors may be used to endorse or promote products derived from
//       this software without specific prior written permission.
//
//   THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
//   AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
//   IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
//   ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
//   LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
//   CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
//   SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
//   INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
//   CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
//   ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
//   POSSIBILITY OF SUCH DAMAGE.
//
// Hydra's changes and the rest of this file: GPL-3.0-only.

//! # The PCH LAN's NVM through the flash registers (w30-n)
//!
//! A port of the NVM read path of Intel's BSD-3-Clause e1000 shared code as FreeBSD carries
//! it (`sys/dev/e1000/e1000_ich8lan.c`; the notice is in `main.rs` at the PCH register block
//! and in `THIRD-PARTY.md`), for Lynx Point (I217/I218, `e1000_pch_lpt`), whose GbE flash
//! region is reached through the flash registers of BAR1:
//! - `e1000_init_nvm_params_ich8lan` (the region's base and bank size from GFPREG): [`Nvm::init`];
//! - `e1000_valid_nvm_bank_detect_ich8lan` (the default case: the signature byte of word
//!   0x13 in each bank): [`Nvm::bank`];
//! - `e1000_read_nvm_ich8lan` (no shadow RAM: this driver never writes the NVM),
//!   `e1000_read_flash_word_ich8lan`, `e1000_read_flash_byte_ich8lan`,
//!   `e1000_read_flash_data_ich8lan`, `e1000_flash_cycle_init_ich8lan`,
//!   `e1000_flash_cycle_ich8lan`: [`Nvm::read_word`];
//! - the loop of `e1000_sw_lcd_config_ich8lan` over the extended configuration region (the
//!   PHY page-select entries kept for the writes that follow): [`lcd_entries`].
//!
//! The waits are bounded by the clock the caller gives ([`Flash::now_us`]) instead of the
//! shared code's microsecond loop counts. Pure logic over [`Flash`]: host-tested in
//! `tests/host-w29-n`.

use alloc::vec::Vec;

/// Flash register offsets in BAR1 (`ICH_FLASH_*`).
pub const ICH_FLASH_GFPREG: usize = 0x0000;
pub const ICH_FLASH_HSFSTS: usize = 0x0004;
pub const ICH_FLASH_HSFCTL: usize = 0x0006;
pub const ICH_FLASH_FADDR: usize = 0x0008;
pub const ICH_FLASH_FDATA0: usize = 0x0010;
pub const ICH_FLASH_LINEAR_ADDR_MASK: u32 = 0x00FF_FFFF;
pub const ICH_FLASH_CYCLE_REPEAT_COUNT: u32 = 10;
pub const ICH_CYCLE_READ: u16 = 0;
pub const FLASH_GFPREG_BASE_MASK: u32 = 0x1FFF;
pub const FLASH_SECTOR_ADDR_SHIFT: u32 = 12;
pub const E1000_ICH_NVM_SIG_WORD: u32 = 0x13;
pub const E1000_ICH_NVM_VALID_SIG_MASK: u8 = 0xC0;
pub const E1000_ICH_NVM_SIG_VALUE: u8 = 0x80;
pub const E1000_SHADOW_RAM_WORDS: u32 = 2048;
/// HSFSTS bits (`union ich8_hws_flash_status`).
pub const HSFSTS_FLCDONE: u16 = 1 << 0;
pub const HSFSTS_FLCERR: u16 = 1 << 1;
pub const HSFSTS_DAEL: u16 = 1 << 2;
pub const HSFSTS_FLCINPROG: u16 = 1 << 5;
pub const HSFSTS_FLDESVALID: u16 = 1 << 14;
/// HSFCTL fields (`union ich8_hws_flash_ctrl`).
pub const HSFCTL_FLCGO: u16 = 1 << 0;
pub const HSFCTL_FLCYCLE_SHIFT: u16 = 1;
pub const HSFCTL_FLCYCLE_MASK: u16 = 3 << 1;
pub const HSFCTL_FLDBCOUNT_SHIFT: u16 = 8;
pub const HSFCTL_FLDBCOUNT_MASK: u16 = 3 << 8;
/// `IGP01E1000_PHY_PAGE_SELECT`, `PHY_REG_MASK`.
pub const IGP01E1000_PHY_PAGE_SELECT: u16 = 0x1F;
pub const PHY_REG_MASK: u16 = 0x1F;
/// How long a flash cycle may take (the shared code polls ICH_FLASH_READ_COMMAND_TIMEOUT
/// times with 1 us waits; a read takes microseconds).
pub const CYCLE_TIMEOUT_US: u64 = 100_000;

/// The flash registers and a clock.
pub trait Flash {
    fn r16(&mut self, off: usize) -> u16;
    fn w16(&mut self, off: usize, v: u16);
    fn r32(&mut self, off: usize) -> u32;
    fn w32(&mut self, off: usize, v: u32);
    /// Microseconds of some monotonic clock.
    fn now_us(&mut self) -> u64;
    /// Waits about `us` microseconds.
    fn delay_us(&mut self, us: u64);
}

/// The GbE region of the flash (`hw->nvm`'s `flash_base_addr`, `flash_bank_size`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Nvm {
    /// The region's first byte in the flash's linear addresses.
    pub base: u32,
    /// One bank's size, in words.
    pub bank_words: u32,
}

impl Nvm {
    /// `e1000_init_nvm_params_ich8lan` (before SPT): from GFPREG. `None`: no region (a
    /// GFPREG of all ones, or an empty one: the flash registers are not there).
    pub fn init(f: &mut impl Flash) -> Option<Nvm> {
        let gfpreg = f.r32(ICH_FLASH_GFPREG);
        if gfpreg == u32::MAX {
            return None;
        }
        let sector_base = gfpreg & FLASH_GFPREG_BASE_MASK;
        let sector_end = ((gfpreg >> 16) & FLASH_GFPREG_BASE_MASK) + 1;
        if sector_end <= sector_base {
            return None;
        }
        let bank_bytes = ((sector_end - sector_base) << FLASH_SECTOR_ADDR_SHIFT) / 2;
        Some(Nvm { base: sector_base << FLASH_SECTOR_ADDR_SHIFT, bank_words: bank_bytes / 2 })
    }

    /// `e1000_flash_cycle_init_ich8lan`.
    fn cycle_init(f: &mut impl Flash) -> bool {
        let mut hsfsts = f.r16(ICH_FLASH_HSFSTS);
        // the flash descriptor must be valid (else software sequencing: not supported)
        if hsfsts & HSFSTS_FLDESVALID == 0 {
            return false;
        }
        // FCERR and DAEL cleared by writing 1
        hsfsts |= HSFSTS_FLCERR | HSFSTS_DAEL;
        f.w16(ICH_FLASH_HSFSTS, hsfsts);
        if hsfsts & HSFSTS_FLCINPROG == 0 {
            f.w16(ICH_FLASH_HSFSTS, hsfsts | HSFSTS_FLCDONE);
            return true;
        }
        // a cycle in progress: wait for its end, then set Flash Cycle Done
        let end = f.now_us() + CYCLE_TIMEOUT_US;
        loop {
            hsfsts = f.r16(ICH_FLASH_HSFSTS);
            if hsfsts & HSFSTS_FLCINPROG == 0 {
                f.w16(ICH_FLASH_HSFSTS, hsfsts | HSFSTS_FLCDONE);
                return true;
            }
            if f.now_us() >= end {
                return false;
            }
            f.delay_us(1);
        }
    }

    /// `e1000_flash_cycle_ich8lan`: Flash Cycle Go, then FDONE awaited; true without FCERR.
    fn cycle(f: &mut impl Flash) -> bool {
        let ctl = f.r16(ICH_FLASH_HSFCTL) | HSFCTL_FLCGO;
        f.w16(ICH_FLASH_HSFCTL, ctl);
        let end = f.now_us() + CYCLE_TIMEOUT_US;
        let mut hsfsts;
        loop {
            hsfsts = f.r16(ICH_FLASH_HSFSTS);
            if hsfsts & HSFSTS_FLCDONE != 0 || f.now_us() >= end {
                break;
            }
            f.delay_us(1);
        }
        hsfsts & HSFSTS_FLCDONE != 0 && hsfsts & HSFSTS_FLCERR == 0
    }

    /// `e1000_read_flash_data_ich8lan`: `size` (1 or 2) bytes at byte `offset` of the region.
    pub fn read_data(&self, f: &mut impl Flash, offset: u32, size: u8) -> Option<u16> {
        if !(1..=2).contains(&size) || offset > ICH_FLASH_LINEAR_ADDR_MASK {
            return None;
        }
        let linear = (ICH_FLASH_LINEAR_ADDR_MASK & offset) + self.base;
        let mut count = 0;
        loop {
            f.delay_us(1);
            if !Self::cycle_init(f) {
                return None;
            }
            let mut ctl = f.r16(ICH_FLASH_HSFCTL);
            ctl = (ctl & !HSFCTL_FLDBCOUNT_MASK) | ((size as u16 - 1) << HSFCTL_FLDBCOUNT_SHIFT);
            ctl = (ctl & !HSFCTL_FLCYCLE_MASK) | (ICH_CYCLE_READ << HSFCTL_FLCYCLE_SHIFT);
            f.w16(ICH_FLASH_HSFCTL, ctl);
            f.w32(ICH_FLASH_FADDR, linear);
            if Self::cycle(f) {
                let d = f.r32(ICH_FLASH_FDATA0);
                return Some(if size == 1 { (d & 0xFF) as u16 } else { (d & 0xFFFF) as u16 });
            }
            // FCERR: the whole sequence again, a few times; no FDONE: a timeout, given up
            if f.r16(ICH_FLASH_HSFSTS) & HSFSTS_FLCERR == 0 {
                return None;
            }
            count += 1;
            if count > ICH_FLASH_CYCLE_REPEAT_COUNT {
                return None;
            }
        }
    }

    /// `e1000_valid_nvm_bank_detect_ich8lan` (the signature byte, the default case): the
    /// valid bank; `None` when neither has the signature.
    pub fn bank(&self, f: &mut impl Flash) -> Option<u32> {
        let act = E1000_ICH_NVM_SIG_WORD * 2 + 1;
        let bank1 = self.bank_words * 2;
        for (b, off) in [(0, act), (1, act + bank1)] {
            let sig = self.read_data(f, off, 1)? as u8;
            if sig & E1000_ICH_NVM_VALID_SIG_MASK == E1000_ICH_NVM_SIG_VALUE {
                return Some(b);
            }
        }
        None
    }

    /// `e1000_read_nvm_ich8lan` for one word at word `offset` of the valid bank (bank 0 when
    /// none is valid, as there).
    pub fn read_word(&self, f: &mut impl Flash, offset: u32) -> Option<u16> {
        if offset >= E1000_SHADOW_RAM_WORDS {
            return None;
        }
        let bank = self.bank(f).unwrap_or(0);
        let act = if bank == 1 { self.bank_words } else { 0 } + offset;
        self.read_data(f, act << 1, 2)
    }
}

/// The PHY register writes of the NVM's extended configuration region (the loop of
/// `e1000_sw_lcd_config_ich8lan`): `size` entries of two words (data, then the register)
/// from word `word_addr`; an entry for the page-select register sets the page of the
/// writes that follow (no write of its own). Each write as `(page, register, data)`, the
/// page as the shared code's offset gives it (`BM_PHY_REG_PAGE`). `None`: a word could not
/// be read (the shared code stops there with an error; nothing of the region is written).
pub fn lcd_entries(mut word: impl FnMut(u32) -> Option<u16>, word_addr: u32, size: u32) -> Option<Vec<(u16, u16, u16)>> {
    let mut out = Vec::new();
    let mut phy_page: u16 = 0;
    for i in 0..size {
        let data = word(word_addr + i * 2)?;
        let reg = word(word_addr + i * 2 + 1)?;
        if reg == IGP01E1000_PHY_PAGE_SELECT {
            phy_page = data;
            continue;
        }
        let offset = (reg & PHY_REG_MASK) as u32 | phy_page as u32;
        out.push((((offset >> 5) & 0xFFFF) as u16, (offset & 0x1F) as u16, data));
    }
    Some(out)
}
