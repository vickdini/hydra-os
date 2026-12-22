//! A register-level model of the RTL8821CU for the bring-up tests: a byte-addressed
//! register file plus the few behaviours the bring-up waits for (power state machine,
//! efuse reads, the reserved-page "beacon valid" handshake, DDMA, LLT, firmware start, the
//! hardware feature report). Every transfer is recorded in order.

use std::collections::HashMap;

use crate::hw::{Bus, Error, Res};
use crate::regs::*;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    R(u16, u8, u32),
    W(u16, u8, u32),
    Bulk(usize, Vec<u8>),
    Delay(u32),
}

/// One DDMA copy the driver started: source, destination, control word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ddma {
    pub src: u32,
    pub dst: u32,
    pub ctrl: u32,
}

pub struct Model {
    pub regs: HashMap<u32, u8>,
    pub efuse: Vec<u8>,
    pub trace: Vec<Op>,
    pub ddma: Vec<Ddma>,
    /// Bytes received through the reserved-page path since the last download start.
    pub pages: usize,
    /// The firmware starts when the CPU is enabled after a download.
    pub fw_starts: bool,
    pub hw_feature: [u8; 13],
    /// Fail every transfer after this many (error-path tests).
    pub fail_after: Option<usize>,
    /// w25-w review 1: frames stay in the chip's TX queues (the free page counts at
    /// `REG_FIFOPAGE_INFO_n + 2` never reach the reserved ones); otherwise they read as
    /// drained at once.
    pub tx_stuck: bool,
    /// w25-w review 2: bulk OUT transfers never reported finished ([`Bus::wait_out`]).
    pub out_pending: bool,
    /// Calls of [`Bus::wait_out`].
    pub out_waits: usize,
}

impl Model {
    pub fn new(efuse: Vec<u8>) -> Model {
        let mut m = Model { regs: HashMap::new(), efuse, trace: Vec::new(), ddma: Vec::new(), pages: 0, fw_starts: true, hw_feature: [0; 13], fail_after: None, tx_stuck: false, out_pending: false, out_waits: 0 };
        // chip version: cut B (1), 1T1R; the MAC off (REG_CR reads 0xea); power poll bit
        m.set32(REG_SYS_CFG1, 1 << 12);
        m.set8(REG_CR, 0xea);
        m.set8(0x0006, 0x02);
        m.hw_feature = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd];
        m
    }

    pub fn get8(&self, a: u32) -> u8 {
        *self.regs.get(&a).unwrap_or(&0)
    }
    pub fn set8(&mut self, a: u32, v: u8) {
        self.regs.insert(a, v);
    }
    pub fn get32(&self, a: u32) -> u32 {
        u32::from_le_bytes([self.get8(a), self.get8(a + 1), self.get8(a + 2), self.get8(a + 3)])
    }
    pub fn set32(&mut self, a: u32, v: u32) {
        for (i, b) in v.to_le_bytes().iter().enumerate() {
            self.set8(a + i as u32, *b);
        }
    }
    fn covers(addr: u32, len: u8, reg: u32) -> bool {
        reg >= addr && reg < addr + len as u32
    }

    fn check_fail(&self) -> Res<()> {
        if let Some(n) = self.fail_after {
            if self.trace.len() >= n {
                return Err(Error::new("model: transfer failed", 0));
            }
        }
        Ok(())
    }

    fn after_write(&mut self, addr: u32, len: u8, val: u32) {
        let c = |r: u32| Model::covers(addr, len, r);
        // power: APFM_ONMAC (0x05 bit 0) and APFM_OFFMAC (bit 1) finish at once
        if c(0x05) {
            let v = self.get8(0x05);
            if v & 1 != 0 {
                self.set8(REG_CR, 0x00);
            }
            if v & 2 != 0 {
                self.set8(REG_CR, 0xea);
            }
            self.set8(0x05, v & !3);
        }
        // efuse: a read of the address written
        if c(REG_EFUSE_CTRL) || c(REG_EFUSE_CTRL + 1) || c(REG_EFUSE_CTRL + 3) {
            let ctl = self.get32(REG_EFUSE_CTRL);
            if ctl & BIT_EF_FLAG == 0 {
                let a = ((ctl >> BIT_SHIFT_EF_ADDR) & BIT_MASK_EF_ADDR) as usize;
                let d = *self.efuse.get(a).unwrap_or(&0xff) as u32;
                self.set32(REG_EFUSE_CTRL, (ctl & !BIT_MASK_EF_DATA) | d | BIT_EF_FLAG);
            }
        }
        // DDMA: done at once, checksum fine
        if c(REG_DDMA_CH0CTRL + 3) && len == 4 {
            let ctl = self.get32(REG_DDMA_CH0CTRL);
            if ctl & BIT_DDMACH0_OWN != 0 {
                self.ddma.push(Ddma { src: self.get32(REG_DDMA_CH0SA), dst: self.get32(REG_DDMA_CH0DA), ctrl: ctl });
            }
            self.set32(REG_DDMA_CH0CTRL, ctl & !(BIT_DDMACH0_OWN | BIT_DDMACH0_CHKSUM_STS));
        }
        // reserved page: writing BCN_VALID clears it
        if c(REG_FIFOPAGE_CTRL_2 + 1) && val & BIT_BCN_VALID_V1 != 0 && len >= 2 {
            let v = self.get32(REG_FIFOPAGE_CTRL_2) & !BIT_BCN_VALID_V1;
            self.set32(REG_FIFOPAGE_CTRL_2, v);
        }
        // LLT initialisation finishes at once
        if c(REG_AUTO_LLT_V1) {
            let v = self.get8(REG_AUTO_LLT_V1) & !(BIT_AUTO_INIT_LLT_V1 as u8);
            self.set8(REG_AUTO_LLT_V1, v);
        }
        // the CPU on after a download: the firmware runs (and answers the feature dump)
        if c(REG_SYS_FUNC_EN + 1) && self.get8(REG_SYS_FUNC_EN + 1) & BIT_FEN_CPUEN as u8 != 0 && self.pages > 0 && self.fw_starts {
            let v = (self.get32(REG_MCUFW_CTRL) & !FW_READY_MASK) | FW_READY;
            self.set32(REG_MCUFW_CTRL, v);
            if self.get8(REG_C2HEVT) == 0xfd {
                self.set8(REG_C2HEVT, 0x19);
                for i in 0..13 {
                    self.set8(REG_C2HEVT + 2 + i, self.hw_feature[i as usize]);
                }
            }
            self.pages = 0;
        }
    }

    /// The registers' contents as the trace shows them (to rebuild state).
    pub fn writes(&self) -> impl Iterator<Item = (u16, u8, u32)> + '_ {
        self.trace.iter().filter_map(|o| if let Op::W(a, l, v) = o { Some((*a, *l, *v)) } else { None })
    }

    pub fn bulks(&self) -> impl Iterator<Item = (usize, &Vec<u8>)> + '_ {
        self.trace.iter().filter_map(|o| if let Op::Bulk(p, d) = o { Some((*p, d)) } else { None })
    }
}

impl Bus for Model {
    fn read(&mut self, addr: u16, len: u8) -> Res<u32> {
        self.check_fail()?;
        let a = addr as u32;
        if Model::covers(a, len, LTECOEX_ACCESS_CTRL + 3) {
            let v = self.get32(LTECOEX_ACCESS_CTRL) | LTECOEX_READY;
            self.set32(LTECOEX_ACCESS_CTRL, v);
        }
        let mut b = [0u8; 4];
        for i in 0..len as u32 {
            b[i as usize] = self.get8(a + i);
        }
        // w25-w review 1: the priority queues' free pages (16 bits, 2 bytes after the
        // reserved count): all free unless `tx_stuck`
        if len == 2 && [REG_FIFOPAGE_INFO_1, REG_FIFOPAGE_INFO_2, REG_FIFOPAGE_INFO_3, REG_FIFOPAGE_INFO_4].contains(&(a.wrapping_sub(2))) {
            let rsvd = self.get8(a - 2) as u16 | (self.get8(a - 1) as u16) << 8;
            let free = if self.tx_stuck { rsvd.wrapping_sub(1) } else { rsvd };
            b[..2].copy_from_slice(&free.to_le_bytes());
        }
        let v = u32::from_le_bytes(b);
        self.trace.push(Op::R(addr, len, v));
        Ok(v)
    }

    fn write(&mut self, addr: u16, len: u8, val: u32) -> Res<()> {
        self.check_fail()?;
        assert!(matches!(len, 1 | 2 | 4));
        self.trace.push(Op::W(addr, len, val));
        for i in 0..len as u32 {
            self.set8(addr as u32 + i, (val >> (8 * i)) as u8);
        }
        self.after_write(addr as u32, len, val);
        Ok(())
    }

    fn bulk_out(&mut self, pipe: usize, data: &[u8]) -> Res<()> {
        self.check_fail()?;
        self.trace.push(Op::Bulk(pipe, data.to_vec()));
        let qsel = (u32::from_le_bytes([data[4], data[5], data[6], data[7]]) >> 8) & 0x1f;
        if qsel == 16 {
            self.pages += data.len();
            let v = self.get32(REG_FIFOPAGE_CTRL_2) | BIT_BCN_VALID_V1;
            self.set32(REG_FIFOPAGE_CTRL_2, v);
        }
        Ok(())
    }

    fn delay_us(&mut self, us: u32) {
        self.trace.push(Op::Delay(us));
    }

    fn flush(&mut self) -> Res<()> {
        Ok(())
    }

    fn wait_out(&mut self, _max_ms: u32) -> Res<bool> {
        self.check_fail()?;
        self.out_waits += 1;
        Ok(!self.out_pending)
    }
}

/// A physical efuse map whose logical map holds `log` (bytes other than 0xff are written,
/// in 8-byte blocks with 1- or 2-byte headers, as `rtw_dump_logical_efuse_map` reads them).
pub fn efuse_image(log: &[u8]) -> Vec<u8> {
    let mut phy = Vec::new();
    for blk in 0..log.len() / 8 {
        let b = &log[blk * 8..blk * 8 + 8];
        let mut word_en = 0u8;
        for w in 0..4 {
            if b[2 * w] == 0xff && b[2 * w + 1] == 0xff {
                word_en |= 1 << w;
            }
        }
        if word_en == 0xf {
            continue;
        }
        if blk < 15 {
            phy.push(((blk as u8) << 4) | word_en);
        } else {
            phy.push((((blk & 7) as u8) << 5) | 0x0f);
            phy.push((((blk >> 3) as u8) << 4) | word_en);
        }
        for w in 0..4 {
            if word_en & (1 << w) == 0 {
                phy.push(b[2 * w]);
                phy.push(b[2 * w + 1]);
            }
        }
    }
    phy.resize(512, 0xff);
    phy
}
