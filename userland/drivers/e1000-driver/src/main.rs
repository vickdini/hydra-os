// Hydra's own code in this file is GPL-3.0-only; the parts ported from Intel's e1000 shared
// code (FreeBSD sys/dev/e1000) are BSD-3-Clause: see the notice below and THIRD-PARTY.md.
//! # Hydra e1000 network driver
//!
//! Drives an Intel gigabit network adapter of the e1000 families from Ring 3, in an
//! address space of its own: its registers are the device memory the supervisor granted
//! (PCI `BAR0`), its descriptor rings and packet buffers DMA memory it allocates. The
//! kernel enumerates PCI (enabling bus mastering) and starts it with
//! `bar0=<phys> irq=<line> model=<family>`, the family being
//! - `82540`: the 8254x (QEMU's `e1000`, an 82540EM);
//! - `82574`: the 82574L (QEMU's `e1000e`);
//! - `pch`: the PHYs built into Intel chipsets' MAC (I217, I218, I219: "PCH LAN"), such as
//!   the I218-V of a Haswell NUC.
//! All three take the legacy descriptor formats and the same queue registers; they differ
//! in reset and in how the link comes up (see [`Nic::init`]).
//!
//! The driver only answers requests; its client is net-server (`net-server`), which takes
//! the frames through this driver's window. When the adapter interrupts, the kernel masks
//! the line (or, for a message-signalled interrupt, just counts it) and notifies
//! net-server, which asks for the received frames; the driver acknowledges the interrupt
//! causes and unmasks the line then.
//!
//! Requests on [`ENDPOINT_NET_DEV`] (frames travel through the service window):
//! - `MSG_NET_TRANSMIT [len]`: send the frame at the start of the window;
//! - `MSG_NET_TRANSMIT_BATCH [count]`: send `count` frames, laid out in the window as
//!   `MSG_NET_RECEIVE` returns them; reply `[0, frames sent]`;
//! - `MSG_NET_RECEIVE`: fill the window with received frames, each a 16-bit little-endian
//!   length then its bytes; reply `[0, frame count]`;
//! - `MSG_NET_GET_MAC`: reply `[0, MAC bytes 0..4, MAC bytes 4..6]`;
//! - `MSG_NET_GET_STATUS`: reply `[0, link up]`;
//! - `MSG_NET_DMA_TEST [phys]` (test only, with the argument `dma_test=1`): the adapter
//!   reads 64 bytes at physical `phys` by DMA (a transmit descriptor pointing there), as
//!   a rogue driver would; the IOMMU should block it.

#![no_std]
#![no_main]

extern crate alloc;

use hydra_rt::protocol::{
    ENDPOINT_NET_DEV, MSG_NET_DMA_TEST, MSG_NET_GET_MAC, MSG_NET_GET_STATUS, MSG_NET_RECEIVE, MSG_NET_REPLY,
    MSG_NET_TRANSMIT, MSG_NET_TRANSMIT_BATCH,
};
use hydra_rt::{println, sys, Message, Server, WINDOW_SIZE};
use hydra_rt::protocol::{MSG_POWER_REPLY, MSG_POWER_RESUME, MSG_POWER_SUSPEND}; // w26-p
use hydra_rt::protocol::POWER_PHASE_SUSPENDING; // w28-f

hydra_rt::entry!(main);

mod rxwatch; // w28-f
mod pchseq; // w29-n review 3
mod pchnvm; // w30-n: the NVM through BAR1's flash registers

const REG_CTRL: usize = 0x0000;
const REG_STATUS: usize = 0x0008;
const REG_CTRL_EXT: usize = 0x0018;
const REG_MDIC: usize = 0x0020;
const REG_FEXTNVM3: usize = 0x003C;
const REG_EXTCNF_CTRL: usize = 0x0F00;
/// wave11 GH: the management firmware's status (PCH): FW_VALID (bit 15) when the chipset's
/// firmware runs, RSPCIPHY (bit 6) clear when it blocks PHY resets.
const REG_FWSM: usize = 0x5B54;
const FWSM_FW_VALID: u32 = 1 << 15;
const FWSM_RSPCIPHY: u32 = 1 << 6;
/// CTRL_EXT: the MAC talks to the PHY over SMBus (its low-power path), not MDIO.
const CTRL_EXT_FORCE_SMBUS: u32 = 1 << 11;
const REG_ICR: usize = 0x00C0;
const REG_IMS: usize = 0x00D0;
const REG_IMC: usize = 0x00D8;
const REG_RDTR: usize = 0x2820;
const REG_RCTL: usize = 0x0100;
const REG_TCTL: usize = 0x0400;
const REG_TIPG: usize = 0x0410;
const REG_RDBAL: usize = 0x2800;
const REG_RDBAH: usize = 0x2804;
const REG_RDLEN: usize = 0x2808;
const REG_RDH: usize = 0x2810;
const REG_RDT: usize = 0x2818;
const REG_TDBAL: usize = 0x3800;
const REG_TDBAH: usize = 0x3804;
const REG_TDLEN: usize = 0x3808;
const REG_TDH: usize = 0x3810;
const REG_TDT: usize = 0x3818;
const REG_RAL0: usize = 0x5400;
const REG_RAH0: usize = 0x5404;

const CTRL_FD: u32 = 1 << 0;
const CTRL_ASDE: u32 = 1 << 5;
const CTRL_SLU: u32 = 1 << 6;
const CTRL_SPEED_1000: u32 = 2 << 8;
const CTRL_FRCSPD: u32 = 1 << 11;
const CTRL_FRCDPX: u32 = 1 << 12;
const CTRL_RST: u32 = 1 << 26;
const CTRL_LANPHYPC_OVERRIDE: u32 = 1 << 16;
const CTRL_LANPHYPC_VALUE: u32 = 1 << 17;
const CTRL_PHY_RST: u32 = 1 << 31;
const CTRL_EXT_LPCD: u32 = 1 << 2;
const CTRL_EXT_DRV_LOAD: u32 = 1 << 28;
const STATUS_LU: u32 = 1 << 1;
const STATUS_LAN_INIT_DONE: u32 = 1 << 9;
const EXTCNF_SWFLAG: u32 = 1 << 5;
const MDIC_READ: u32 = 2 << 26;
const MDIC_WRITE: u32 = 1 << 26;
const MDIC_READY: u32 = 1 << 28;
const MDIC_ERROR: u32 = 1 << 30;
/// PHY control register (IEEE 802.3 clause 22 register 0) and its bits.
const PHY_BMCR: u32 = 0;
const BMCR_POWER_DOWN: u16 = 1 << 11;
const BMCR_ANEG_ENABLE: u16 = 1 << 12;
const BMCR_ANEG_RESTART: u16 = 1 << 9;
const RCTL_EN: u32 = 1 << 1;
const RCTL_SBP: u32 = 1 << 2;
const RCTL_UPE: u32 = 1 << 3;
const RCTL_MPE: u32 = 1 << 4;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_SECRC: u32 = 1 << 26;
const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;

const INT_LSC: u32 = 1 << 2;
const INT_RXDMT0: u32 = 1 << 4;
const INT_RXO: u32 = 1 << 6;
const INT_RXT0: u32 = 1 << 7;
/// The causes the network task is woken for.
const INT_CAUSES: u32 = INT_RXT0 | INT_RXO | INT_RXDMT0 | INT_LSC;

const NUM_TX: usize = 32;
const NUM_RX: usize = 256;
const BUF: usize = 2048;
/// Size of the register window mapped.
const MMIO_LEN: usize = 128 * 1024;

// The PCH LAN code of this driver (Lynx/Wildcat Point: I217, I218) follows Intel's
// BSD-licensed e1000 shared code as FreeBSD carries it (sys/dev/e1000: e1000_ich8lan.{c,h},
// e1000_phy.{c,h}, e1000_mac.c, e1000_defines.h, e1000_regs.h, e1000_hw.h). Register names
// and values below are that code's. Ported, function by function (w29-n review 2 checked
// the wave-11 and wave-28 parts against it; see docs/nuc-fixes-w29.md section 2):
//   e1000_acquire_swflag_ich8lan / e1000_release_swflag_ich8lan  (Nic::acquire_swflag, release_swflag)
//   e1000_check_reset_block_ich8lan                               (Nic::reset_blocked)
//   e1000_toggle_lanphypc_pch_lpt                                 (Nic::toggle_lanphypc)
//   e1000_get_phy_id, e1000_phy_is_accessible_pchlan              (Nic::phy_id, phy_accessible_locked)
//   e1000_init_phy_workarounds_pchlan                             (Nic::phy_make_reachable_locked, pch_resume)
//   e1000_disable_ulp_lpt_lp, e1000_resume_workarounds_pchlan     (Nic::pch_resume)
//   e1000_phy_hw_reset_generic, e1000_get_cfg_done_ich8lan,
//   e1000_post_phy_reset_ich8lan                                  (Nic::phy_reset)
//   e1000_oem_bits_config_ich8lan                                 (Nic::pch_oem_bits)
//   e1000_initialize_hw_bits_ich8lan                              (Nic::pch_hw_bits)
//   e1000_read/write_kmrn_reg_locked                              (Nic::kmrn)
//   e1000_k1_workaround_lpt_lp                                    (Nic::link_check)
//   e1000_reset_hw_ich8lan, e1000_disable_pcie_master_generic     (Nic::reset)
// w30-n:
//   e1000_enable/disable_phy_wakeup_reg_access_bm,
//   e1000_access_phy_wakeup_reg_bm, __e1000_read/write_phy_reg_hv  (Nic::wuc_phy, hv_phy_sc)
//   e1000_resume_workarounds_pchlan's "Disable Proxy"             (Nic::pch_resume)
//   e1000_sw_lcd_config_ich8lan, e1000_write_smbus_addr           (Nic::sw_lcd_config)
//   e1000_init_nvm_params_ich8lan, e1000_read_nvm_ich8lan and the
//   flash cycle functions under it                                 (src/pchnvm.rs)
// Its notice, for these parts:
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
// (wave11 GH, NUC run 13: https timed out while ping worked: these registers came first)
const REG_KMRNCTRLSTA: usize = 0x0034;
const REG_FEXTNVM6: usize = 0x0010;
const REG_TXDCTL0: usize = 0x3828;
const REG_TXDCTL1: usize = 0x3928;
/// CTRL_EXT: PHY power-down when the MAC is at D3 without wake-up (pchlan and later).
const CTRL_EXT_PHYPDEN: u32 = 1 << 20;
const REG_TARC0: usize = 0x3840;
const REG_TARC1: usize = 0x3940;
const REG_RFCTL: usize = 0x5008;
const REG_PBECCSTS: usize = 0x100C;
const E1000_FEXTNVM: usize = 0x00028;
const E1000_FEXTNVM7: usize = 0x000E4;
const E1000_PHY_CTRL: usize = 0x00F10;
const E1000_H2ME: usize = 0x05B50;
const E1000_H2ME_ULP: u32 = 0x0000_0800;
const E1000_H2ME_ENFORCE_SETTINGS: u32 = 0x0000_1000;
const E1000_FWSM_ULP_CFG_DONE: u32 = 0x0000_0400;
const E1000_FEXTNVM_SW_CONFIG_ICH8M: u32 = 1 << 27;
const E1000_FEXTNVM7_DISABLE_SMB_PERST: u32 = 0x0000_0020;
const E1000_PHY_CTRL_D0A_LPLU: u32 = 0x0000_0002;
const E1000_PHY_CTRL_GBE_DISABLE: u32 = 0x0000_0040;
/// PHY registers as (page, register) (the shared code's PHY_REG(page, reg)); pages of 768
/// and up are at PHY address 1.
const CV_SMB_CTRL: (u16, u32) = (769, 23);
const CV_SMB_CTRL_FORCE_SMBUS: u16 = 0x0001;
/// BM_PORT_GEN_CFG = PHY_REG(BM_PORT_CTRL_PAGE 769, 17); BM_WUC_HOST_WU_BIT.
const BM_PORT_GEN_CFG: (u16, u32) = (769, 17);
const BM_WUC_HOST_WU_BIT: u16 = 1 << 4;
const HV_PM_CTRL: (u16, u32) = (770, 17);
const HV_PM_CTRL_K1_ENABLE: u16 = 0x4000;
const HV_OEM_BITS: (u16, u32) = (768, 25);
const HV_OEM_BITS_LPLU: u16 = 0x0004;
const HV_OEM_BITS_GBE_DIS: u16 = 0x0040;
const HV_OEM_BITS_RESTART_AN: u16 = 0x0400;
const I218_ULP_CONFIG1: (u16, u32) = (779, 16);
const I218_ULP_CONFIG1_START: u16 = 0x0001;
/// The bits e1000_disable_ulp_lpt_lp clears: IND, STICKY_ULP, RESET_TO_SMBUS, WOL_HOST,
/// INBAND_EXIT, EN_ULP_LANPHYPC, DIS_CLR_STICKY_ON_PERST, DISABLE_SMB_PERST.
const I218_ULP_CONFIG1_CLEAR: u16 = 0x0004 | 0x0010 | 0x0100 | 0x0040 | 0x0020 | 0x0400 | 0x0800 | 0x1000;
const I217_LPI_GPIO_CTRL: (u16, u32) = (772, 18);
const I217_LPI_GPIO_CTRL_AUTO_EN_LPI: u16 = 0x0800;
const I217_MEMPWR: (u16, u32) = (772, 26);
const I217_MEMPWR_DISABLE_SMB_RELEASE: u16 = 0x0010;
const I217_CGFREG: (u16, u32) = (772, 29);
const I217_CGFREG_ENABLE_MTA_RESET: u16 = 0x0002;
/// Device IDs for which e1000_disable_ulp_lpt_lp does nothing (I217-LM/V, I218-LM2/V2).
const ULP_SKIP_IDS: [u16; 4] = [0x153A, 0x153B, 0x15A0, 0x15A1];
/// The Lynx/Wildcat Point devices whose PHY is the shared code's e1000_phy_i217 (I217,
/// I218): the iRST part of e1000_resume_workarounds_pchlan applies to them.
const PHY_I217_IDS: [u16; 8] = [0x153A, 0x153B, 0x155A, 0x1559, 0x15A0, 0x15A1, 0x15A2, 0x15A3];
const PHY_PAGE_SELECT: u32 = 0x1F;
const E1000_FEXTNVM3_PHY_CFG_COUNTER_MASK: u32 = 0x0C00_0000;
const E1000_FEXTNVM3_PHY_CFG_COUNTER_50MSEC: u32 = 0x0800_0000;
const E1000_FEXTNVM6_ENABLE_K1_ENTRY_CONDITION: u32 = 0x0000_0200;
const I217_INBAND_CTRL: (u16, u32) = (770, 18);
const I217_INBAND_CTRL_LINK_STAT_TX_TIMEOUT_MASK: u16 = 0x3F00;
const I217_INBAND_CTRL_LINK_STAT_TX_TIMEOUT_SHIFT: u16 = 8;
const E1000_KABGTXD: usize = 0x03004;
const E1000_KABGTXD_BGSQLBIAS: u32 = 0x0005_0000;
const E1000_CTRL_GIO_MASTER_DISABLE: u32 = 0x0000_0004;
const E1000_STATUS_GIO_MASTER_ENABLE: u32 = 0x0008_0000;
const E1000_STATUS_PHYRA: u32 = 0x0000_0400;
const E1000_EXTCNF_SIZE: usize = 0x00F08;
const E1000_EXTCNF_SIZE_EXT_PCIE_LENGTH_MASK: u32 = 0x00FF_0000;
const E1000_EXTCNF_SIZE_EXT_PCIE_LENGTH_SHIFT: u32 = 16;
const E1000_STATUS_SPEED_100: u32 = 0x0000_0040;
// w30-n begin: the wake-up register page, the LCD configuration (same source)
/// BM_PORT_CTRL_PAGE, BM_WUC_PAGE, BM_WUC_ADDRESS_OPCODE, BM_WUC_DATA_OPCODE,
/// BM_WUC_ENABLE_REG, BM_WUC_ENABLE_BIT, BM_WUC_ME_WU_BIT (e1000_phy.h).
const BM_PORT_CTRL_PAGE: u16 = 769;
const BM_WUC_PAGE: u16 = 800;
const BM_WUC_ADDRESS_OPCODE: u32 = 0x11;
const BM_WUC_DATA_OPCODE: u32 = 0x12;
const BM_WUC_ENABLE_REG: u32 = 17;
const BM_WUC_ENABLE_BIT: u16 = 1 << 2;
const BM_WUC_ME_WU_BIT: u16 = 1 << 5;
/// I217_PROXY_CTRL = BM_PHY_REG(BM_WUC_PAGE, 70).
const I217_PROXY_CTRL_REG: u16 = 70;
/// HV_INTC_FC_PAGE_START, MAX_PHY_MULTI_PAGE_REG.
const HV_INTC_FC_PAGE_START: u16 = 768;
const MAX_PHY_MULTI_PAGE_REG: u32 = 0xF;
const E1000_EXTCNF_CTRL_EXT_CNF_POINTER_MASK: u32 = 0x0FFF_0000;
const E1000_EXTCNF_CTRL_EXT_CNF_POINTER_SHIFT: u32 = 16;
const E1000_STRAP: usize = 0x0000C;
const E1000_STRAP_SMBUS_ADDRESS_MASK: u32 = 0x00FE_0000;
const E1000_STRAP_SMBUS_ADDRESS_SHIFT: u32 = 17;
const E1000_STRAP_SMT_FREQ_MASK: u32 = 0x0000_3000;
const E1000_STRAP_SMT_FREQ_SHIFT: u32 = 12;
const E1000_LEDCTL: usize = 0x00E00;
const HV_SMB_ADDR: (u16, u32) = (768, 26);
const HV_SMB_ADDR_MASK: u16 = 0x007F;
const HV_SMB_ADDR_PEC_EN: u16 = 0x0200;
const HV_SMB_ADDR_VALID: u16 = 0x0080;
const HV_SMB_ADDR_FREQ_MASK: u16 = 0x1100;
const HV_SMB_ADDR_FREQ_LOW_SHIFT: u16 = 8;
const HV_SMB_ADDR_FREQ_HIGH_SHIFT: u16 = 12;
const HV_LED_CONFIG: (u16, u32) = (768, 30);
/// The flash register window (BAR1 on Lynx Point) the driver maps.
const FLASH_LEN: usize = 4096;
// w30-n end
const E1000_STATUS_FD: u32 = 0x0000_0001;
const PHY_REVISION_MASK: u32 = 0xFFFF_FFF0;
const KMRN_K1_CONFIG: u32 = 0x7;
const KMRN_K1_ENABLE: u16 = 0x2;
const FEXTNVM6_REQ_PLL_CLK: u32 = 1 << 8;
const CTRL_MEHE: u32 = 1 << 19;
const TCTL_MULR: u32 = 1 << 28;
/// RX descriptor status: end of packet.
const RXD_EOP: u8 = 1 << 1;
/// RX descriptor errors that mean a bad frame (CRC, symbol, sequence, carrier extension,
/// RX data error); the checksum errors (bits 5, 6) are left to the network stack.
const RXD_FRAME_ERRORS: u8 = 0x01 | 0x02 | 0x04 | 0x10 | 0x80;
/// The devices for which the shared code's e1000_check_for_copper_link_ich8lan runs
/// e1000_k1_workaround_lpt_lp ("I218 hang"): I218-LM/V of Lynx Point LP, I218-LM3/V3 of
/// Wildcat Point. The NUC's I218-V is 0x1559.
const K1_WORKAROUND_IDS: &[u16] = &[0x155A, 0x1559, 0x15A2, 0x15A3];
/// Statistics registers (clear on read) for the periodic log line.
const STATS: &[(usize, &str)] = &[
    (0x4074, "rx"), (0x4080, "tx"), (0x4000, "crc-err"), (0x400C, "rx-err"), (0x4010, "missed"),
    (0x40A0, "no-buf"), (0x40A4, "undersize"), (0x40AC, "oversize"), (0x4040, "len-err"),
    (0x4018, "tx-excess-col"), (0x4020, "tx-late-col"),
];

const EIO: i64 = -5;
const EINVAL: i64 = -22;
const EAGAIN: i64 = -11; // w28-f

/// A legacy transmit or receive descriptor (16 bytes; the fields differ by direction).
#[repr(C)]
#[derive(Clone, Copy)]
struct Desc {
    addr: u64,
    length: u16,
    /// TX: checksum offset; RX: checksum.
    cso_or_csum_lo: u8,
    /// TX: command; RX: checksum high byte.
    cmd_or_csum_hi: u8,
    status: u8,
    /// TX: checksum start; RX: errors.
    css_or_errors: u8,
    special: u16,
}

/// Adapter family (see the module documentation).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Model {
    I82540,
    I82574,
    Pch,
}

impl Model {
    /// The PHY's address on the adapter's MDIO bus.
    fn phy_addr(self) -> u32 {
        match self {
            Model::Pch => 2,
            _ => 1,
        }
    }

    /// Name for the log.
    fn name(self) -> &'static str {
        match self {
            Model::I82540 => "82540EM",
            Model::I82574 => "82574L",
            Model::Pch => "PCH LAN (I217/I218/I219)",
        }
    }
}

struct Nic {
    model: Model,
    regs: *mut u8,
    /// DMA memory: RX descriptors, TX descriptors, RX buffers, TX buffers.
    mem: *mut u8,
    mem_phys: u64,
    mac: [u8; 6],
    tx_cur: usize,
    rx_cur: usize,
    irq: Option<u8>,
    // wave11 GH begin
    /// The adapter's PCI device ID (the `dev=` argument; 0 without it).
    dev_id: u16,
    /// STATUS link bits (LU, speed, duplex) last seen.
    link_bits: u32,
    /// Totals of [`STATS`] since start, and frames this driver dropped for errors.
    stats: [u64; 11],
    dropped: u64,
    /// When the statistics were last logged (uptime ticks).
    stats_at: u64,
    /// Inside a frame that spans descriptors (without EOP): its pieces are dropped.
    in_long: bool,
    // wave11 GH end
    /// w28-f: the receive-path watchdog ([`rxwatch`]).
    watch: rxwatch::RxWatch,
    /// w28-f: the sleep test word `rxdead=net_driver` (suspend test code 3): after the next
    /// wake the receive filter is left shut, as the NUC's dead receive path looked.
    rxdead_test: bool,
    /// w28-f review 1: a re-init the watchdog asked for, done after the reply (try, PHY
    /// power cycle).
    reinit_due: Option<(u32, bool)>,
    /// w28-f review 2: the watchdog's log line, written after the reply with the register
    /// dump ([`Nic::rx_state`] takes the PHY semaphore): its start, `true` for the give-up.
    rx_note: Option<(alloc::string::String, bool)>,
    /// w29-n: the cable's replug after a wake ([`rxwatch::Replug`]) and its re-init, asked
    /// for (done after the reply).
    replug: rxwatch::Replug,
    replug_due: bool,
    /// w29-n: when to log the receive side once after a wake (10 s on), and the frames
    /// received since the wake.
    resume_note_at: Option<u64>,
    rx_since_wake: u64,
    /// w29-n: transmits that never completed (they count as frames out for the watchdog).
    tx_timeouts: u64,
    /// w30-n: the flash registers (BAR1, `bar1=`; null without them) and the NVM's GbE
    /// region found there.
    flash: *mut u8,
    nvm: Option<pchnvm::Nvm>,
    /// w30-n: the boot word `e1000lcd=on` (`lcdcfg=1`): with FEXTNVM.SW_CONFIG and an NVM
    /// extended configuration the PHY is reset and the configuration loaded from the NVM
    /// (e1000_sw_lcd_config_ich8lan); without it no PHY reset, as before (the
    /// configuration is only read, for the log).
    lcd_load: bool,
}

/// w30-n: the flash registers of BAR1 and the clock, for [`pchnvm`].
struct FlashRegs(*mut u8);

impl pchnvm::Flash for FlashRegs {
    fn r16(&mut self, off: usize) -> u16 {
        // SAFETY: `off` is below FLASH_LEN (pchnvm's register offsets), the window mapped
        unsafe { core::ptr::read_volatile(self.0.add(off) as *const u16) }
    }
    fn w16(&mut self, off: usize, v: u16) {
        // SAFETY: as r16
        unsafe { core::ptr::write_volatile(self.0.add(off) as *mut u16, v) }
    }
    fn r32(&mut self, off: usize) -> u32 {
        // SAFETY: as r16
        unsafe { core::ptr::read_volatile(self.0.add(off) as *const u32) }
    }
    fn w32(&mut self, off: usize, v: u32) {
        // SAFETY: as r16
        unsafe { core::ptr::write_volatile(self.0.add(off) as *mut u32, v) }
    }
    fn now_us(&mut self) -> u64 {
        // (the uptime's 10 ms ticks: only the bounds of the waits use it)
        sys::uptime_ticks() * 10_000
    }
    fn delay_us(&mut self, _us: u64) {
        core::hint::spin_loop();
    }
}

const RX_DESC_OFF: usize = 0;
const TX_DESC_OFF: usize = NUM_RX * 16;
const RX_BUF_OFF: usize = 8192;
const TX_BUF_OFF: usize = RX_BUF_OFF + NUM_RX * BUF;
const DMA_LEN: usize = TX_BUF_OFF + NUM_TX * BUF;

impl Nic {
    /// Reads a 32-bit MMIO register from the controller.
    ///
    /// # Arguments
    /// * `reg` - Register byte offset.
    ///
    /// # Returns
    /// 32-bit register value.
    fn read(&self, reg: usize) -> u32 {
        unsafe { core::ptr::read_volatile(self.regs.add(reg) as *const u32) }
    }

    /// Writes a 32-bit MMIO register on the controller.
    ///
    /// # Arguments
    /// * `reg` - Register byte offset.
    /// * `v` - Value to write.
    fn write(&self, reg: usize, v: u32) {
        unsafe { core::ptr::write_volatile(self.regs.add(reg) as *mut u32, v) }
    }

    /// Returns a pointer to the receive descriptor at index `i`.
    ///
    /// # Arguments
    /// * `i` - Descriptor ring index.
    ///
    /// # Returns
    /// Raw pointer to descriptor structure.
    fn rx_desc(&self, i: usize) -> *mut Desc {
        unsafe { self.mem.add(RX_DESC_OFF + i * 16) as *mut Desc }
    }

    /// Returns a pointer to the transmit descriptor at index `i`.
    ///
    /// # Arguments
    /// * `i` - Descriptor ring index.
    ///
    /// # Returns
    /// Raw pointer to descriptor structure.
    fn tx_desc(&self, i: usize) -> *mut Desc {
        unsafe { self.mem.add(TX_DESC_OFF + i * 16) as *mut Desc }
    }

    /// Waits up to `ms` milliseconds for `(read(reg) & mask) == want`.
    fn wait_reg(&self, reg: usize, mask: u32, want: u32, ms: u64) -> bool {
        let end = sys::uptime_ticks() + ms.div_ceil(10) + 1;
        loop {
            if self.read(reg) & mask == want {
                return true;
            }
            if sys::uptime_ticks() >= end {
                return false;
            }
            sys::sleep_ms(1);
        }
    }

    /// Takes the software semaphore that PCH adapters share with the chipset's management
    /// firmware for the PHY and the reset: e1000_acquire_swflag_ich8lan (up to 100 ms
    /// (PHY_CFG_TIMEOUT) for it to be free, up to 1 s (SW_FLAG_TIMEOUT) for the flag to
    /// stick; when it does not, the request is withdrawn).
    fn acquire_swflag(&self) -> bool {
        if self.model != Model::Pch {
            return true;
        }
        if !self.wait_reg(REG_EXTCNF_CTRL, EXTCNF_SWFLAG, 0, 100) {
            println!("[e1000-driver] the PHY semaphore stays taken");
            return false;
        }
        self.write(REG_EXTCNF_CTRL, self.read(REG_EXTCNF_CTRL) | EXTCNF_SWFLAG);
        if !self.wait_reg(REG_EXTCNF_CTRL, EXTCNF_SWFLAG, EXTCNF_SWFLAG, 1000) {
            println!("[e1000-driver] the PHY semaphore cannot be taken: FWSM {:#x}", self.read(REG_FWSM));
            self.write(REG_EXTCNF_CTRL, self.read(REG_EXTCNF_CTRL) & !EXTCNF_SWFLAG);
            return false;
        }
        true
    }

    /// PHY resets blocked by the management firmware (FWSM.RSPCIPHY clear), as
    /// e1000_check_reset_block_ich8lan: asked again every 10 ms for up to some 300 ms.
    fn reset_blocked(&self) -> bool {
        for i in 0..31 {
            if self.read(REG_FWSM) & FWSM_RSPCIPHY != 0 {
                return false;
            }
            if i < 30 {
                sys::sleep_ms(10);
            }
        }
        true
    }

    /// Gives the semaphore of [`Nic::acquire_swflag`] back (e1000_release_swflag_ich8lan).
    fn release_swflag(&self) {
        if self.model == Model::Pch {
            self.write(REG_EXTCNF_CTRL, self.read(REG_EXTCNF_CTRL) & !EXTCNF_SWFLAG);
        }
    }

    /// One MDIO access to PHY register `reg` (a read when `write` is `None`).
    fn mdic(&self, reg: u32, write: Option<u16>) -> Option<u16> {
        if !self.acquire_swflag() {
            return None;
        }
        let r = self.mdic_raw(self.model.phy_addr(), reg, write);
        self.release_swflag();
        r
    }

    /// w29-n: PHY register `(page, reg)` of a PCH PHY (pages of 768 and up at address 1, the
    /// page selected first for registers above 15). The caller holds the semaphore.
    fn hv_phy(&self, at: (u16, u32), write: Option<u16>) -> Option<u16> {
        let (page, reg) = at;
        let addr = if page >= 768 { 1 } else { 2 };
        if reg > 15 {
            self.mdic_raw(addr, PHY_PAGE_SELECT, Some(page << 5))?;
        }
        self.mdic_raw(addr, reg, write)
    }

    /// One MDIO access at PHY address `addr` without the semaphore (w29-n: split out of
    /// [`Nic::mdic`] for the paged accesses, which take it once around both steps).
    fn mdic_raw(&self, addr: u32, reg: u32, write: Option<u16>) -> Option<u16> {
        let op = match write {
            Some(v) => MDIC_WRITE | v as u32,
            None => MDIC_READ,
        };
        self.write(REG_MDIC, op | (reg & 0x1F) << 16 | addr << 21);
        let mut result = None;
        // MDIO runs at about 2.5 MHz: an access takes some 50 microseconds; allow 100 ms
        let end = sys::uptime_ticks() + 11;
        loop {
            let m = self.read(REG_MDIC);
            if m & MDIC_READY != 0 {
                if m & MDIC_ERROR == 0 {
                    result = Some(m as u16);
                }
                break;
            }
            if sys::uptime_ticks() >= end {
                break;
            }
            core::hint::spin_loop();
        }
        result
    }

    /// Wakes a PCH PHY that the firmware or a previous operating system left in its
    /// ultra-low-power state, where it does not answer on MDIO: toggles the LANPHYPC pin,
    /// which power-cycles the PHY (e1000_toggle_lanphypc_pch_lpt, Lynx Point and later: the
    /// PHY configuration counter at 50 ms, the toggle, then up to 100 ms for LPCD and
    /// 30 ms). The caller holds the semaphore.
    fn toggle_lanphypc(&self) {
        let f = self.read(REG_FEXTNVM3);
        self.write(REG_FEXTNVM3, (f & !E1000_FEXTNVM3_PHY_CFG_COUNTER_MASK) | E1000_FEXTNVM3_PHY_CFG_COUNTER_50MSEC);
        let ctrl = self.read(REG_CTRL);
        self.write(REG_CTRL, (ctrl | CTRL_LANPHYPC_OVERRIDE) & !CTRL_LANPHYPC_VALUE);
        self.read(REG_STATUS);
        sys::sleep_ms(1);
        self.write(REG_CTRL, self.read(REG_CTRL) & !CTRL_LANPHYPC_OVERRIDE);
        self.read(REG_STATUS);
        // The adapter reports the PHY's configuration done
        if !self.wait_reg(REG_CTRL_EXT, CTRL_EXT_LPCD, CTRL_EXT_LPCD, 100) {
            println!("[e1000-driver] the PHY did not report its configuration done after a power cycle");
        }
        sys::sleep_ms(30);
    }

    // wave11 GH begin (w29-n review 2: aligned with the shared code)
    /// The PHY's identifier (registers 2 and 3, the revision in the low 4 bits), when the
    /// PHY answers on MDIO: e1000_get_phy_id (two tries; all-ones or zero is no answer).
    fn phy_id(&self) -> Option<u32> {
        for _ in 0..2 {
            let hi = self.mdic(2, None)?;
            let lo = self.mdic(3, None)?;
            let id = (hi as u32) << 16 | lo as u32;
            if id & PHY_REVISION_MASK != 0 && id & PHY_REVISION_MASK != PHY_REVISION_MASK {
                return Some(id);
            }
        }
        None
    }

    /// Makes a PCH PHY reachable on MDIO at the first start: the logged FWSM, then
    /// [`Nic::phy_make_reachable_locked`] (e1000_init_phy_workarounds_pchlan's Lynx Point
    /// part) under the semaphore. Logs what it found: the NUC run's log tells.
    fn pch_phy_reachable(&self) -> bool {
        let fwsm = self.read(REG_FWSM);
        println!(
            "[e1000-driver] PCH: FWSM {:#x} (management firmware {}, PHY resets {}), STATUS {:#x}, CTRL_EXT {:#x}",
            fwsm,
            if fwsm & FWSM_FW_VALID != 0 { "running" } else { "off" },
            if fwsm & FWSM_RSPCIPHY == 0 { "blocked" } else { "allowed" },
            self.read(REG_STATUS),
            self.read(REG_CTRL_EXT)
        );
        if !self.acquire_swflag() {
            return false;
        }
        let (id, how) = self.phy_make_reachable_locked();
        self.release_swflag();
        match id {
            Some(id) => println!("[e1000-driver] PHY {:#010x} {}", id, how),
            None => println!("[e1000-driver] the PHY {}", how),
        }
        id.is_some()
    }

    /// The MAC-PHY interconnect may be in SMBus mode: e1000_init_phy_workarounds_pchlan for
    /// Lynx Point and later, as [`pchseq::make_reachable`] (review 3: never left with the MAC
    /// forced to SMBus). The caller holds the semaphore. Returns the PHY ID (none: not
    /// reachable) and how, for the log.
    fn phy_make_reachable_locked(&self) -> (Option<u32>, &'static str) {
        pchseq::make_reachable(&mut NicBus(self))
    }
    // wave11 GH end

    /// Makes sure the PHY is powered and negotiating (82574 and PCH: the MAC follows the
    /// speed and duplex the PHY negotiated).
    fn phy_up(&self) {
        // wave11 GH: the PCH PHY reachable first (SMBus / low-power mode, see pch_phy_reachable)
        if self.model == Model::Pch {
            self.pch_phy_reachable();
        }
        let bmcr = self.mdic(PHY_BMCR, None);
        match bmcr {
            Some(b) if b != 0xFFFF => {
                if b & BMCR_POWER_DOWN != 0 || b & BMCR_ANEG_ENABLE == 0 {
                    let v = (b & !BMCR_POWER_DOWN) | BMCR_ANEG_ENABLE | BMCR_ANEG_RESTART;
                    let _ = self.mdic(PHY_BMCR, Some(v));
                }
            }
            _ => println!("[e1000-driver] cannot reach the PHY; the link may stay down"),
        }
    }

    /// Resets the MAC. On 82574 and PCH adapters the receive and transmit units are
    /// stopped and drained first, and PCH ones reset under the firmware semaphore and
    /// then reload their configuration from the NVM. PCH: e1000_reset_hw_ich8lan for Lynx
    /// Point (with e1000_disable_pcie_master_generic first, KABGTXD's BGSQLBIAS after), but
    /// a MAC-only reset: the shared code resets the PHY with it (CTRL.PHY_RST) and then
    /// loads the PHY's NVM configuration again (e1000_sw_lcd_config_ich8lan), which this
    /// driver does not have (it needs the NVM flash, BAR1). Not done either: the
    /// configuration-space read before and after the reset (the STRAP write; 20 ms instead).
    fn reset(&self) {
        if self.model == Model::Pch {
            // (DMA requests stopped: up to 80 ms for those in flight)
            self.write(REG_CTRL, self.read(REG_CTRL) | E1000_CTRL_GIO_MASTER_DISABLE);
            if !self.wait_reg(REG_STATUS, E1000_STATUS_GIO_MASTER_ENABLE, 0, 80) {
                println!("[e1000-driver] PCI-E master requests still pending before the reset");
            }
        }
        self.write(REG_IMC, 0xFFFF_FFFF);
        if self.model != Model::I82540 {
            self.write(REG_RCTL, 0);
            self.write(REG_TCTL, TCTL_PSP);
            self.read(REG_STATUS);
            sys::sleep_ms(10);
        }
        // (review 3: GIO_MASTER_DISABLE not carried into the CTRL written back)
        let mut ctrl = (self.read(REG_CTRL) & !E1000_CTRL_GIO_MASTER_DISABLE) | CTRL_RST;
        if self.model == Model::Pch {
            // The semaphore is released by the reset itself
            self.acquire_swflag();
            ctrl &= !CTRL_PHY_RST;
        }
        self.write(REG_CTRL, ctrl);
        if self.model != Model::I82540 {
            // Reading registers while the reset runs can hang PCH adapters
            sys::sleep_ms(20);
        }
        if !self.wait_reg(REG_CTRL, CTRL_RST, 0, 1000) {
            println!("[e1000-driver] the adapter did not finish its reset");
        }
        if self.model == Model::Pch && !self.wait_reg(REG_STATUS, STATUS_LAN_INIT_DONE, STATUS_LAN_INIT_DONE, 150) {
            println!("[e1000-driver] the adapter did not report its NVM configuration loaded");
        }
        self.write(REG_IMC, 0xFFFF_FFFF);
        self.read(REG_ICR);
        if self.model == Model::Pch {
            self.write(E1000_KABGTXD, self.read(E1000_KABGTXD) | E1000_KABGTXD_BGSQLBIAS);
        }
        if self.model != Model::I82540 {
            // Tells the management firmware an operating system driver runs the adapter
            self.write(REG_CTRL_EXT, self.read(REG_CTRL_EXT) | CTRL_EXT_DRV_LOAD);
        }
    }

    /// Resets the adapter and sets up both rings.
    fn init(&mut self) {
        self.reset();
        if self.model == Model::Pch {
            self.pch_hw_bits();
        }
        let (ral, rah) = (self.read(REG_RAL0), self.read(REG_RAH0));
        self.mac = [ral as u8, (ral >> 8) as u8, (ral >> 16) as u8, (ral >> 24) as u8, rah as u8, (rah >> 8) as u8];

        for i in 0..NUM_TX {
            unsafe {
                self.tx_desc(i).write_volatile(Desc {
                    addr: self.mem_phys + (TX_BUF_OFF + i * BUF) as u64,
                    length: 0,
                    cso_or_csum_lo: 0,
                    cmd_or_csum_hi: 0,
                    status: 1, // free
                    css_or_errors: 0,
                    special: 0,
                })
            };
        }
        for i in 0..NUM_RX {
            unsafe {
                self.rx_desc(i).write_volatile(Desc {
                    addr: self.mem_phys + (RX_BUF_OFF + i * BUF) as u64,
                    length: 0,
                    cso_or_csum_lo: 0,
                    cmd_or_csum_hi: 0,
                    status: 0,
                    css_or_errors: 0,
                    special: 0,
                })
            };
        }
        let tx = self.mem_phys + TX_DESC_OFF as u64;
        self.write(REG_TDBAL, tx as u32);
        self.write(REG_TDBAH, (tx >> 32) as u32);
        self.write(REG_TDLEN, (NUM_TX * 16) as u32);
        self.write(REG_TDH, 0);
        self.write(REG_TDT, 0);
        self.write(REG_TCTL, TCTL_EN | TCTL_PSP | (15 << 4) | (0x40 << 12));
        self.write(REG_TIPG, 0x0060_200A);

        let rx = self.mem_phys + RX_DESC_OFF as u64;
        self.write(REG_RDBAL, rx as u32);
        self.write(REG_RDBAH, (rx >> 32) as u32);
        self.write(REG_RDLEN, (NUM_RX * 16) as u32);
        self.write(REG_RDH, 0);
        self.write(REG_RDT, (NUM_RX - 1) as u32);
        // wave11 GH: PCH adapters do not store bad frames (SBP off): only good frames reach
        // the ring, which is what the adapter is set up for elsewhere too
        let sbp = if self.model == Model::Pch { 0 } else { RCTL_SBP };
        self.write(REG_RCTL, RCTL_EN | sbp | RCTL_UPE | RCTL_MPE | RCTL_BAM | RCTL_SECRC);

        let ctrl = self.read(REG_CTRL) & !(CTRL_RST | E1000_CTRL_GIO_MASTER_DISABLE);
        let ctrl = if self.model == Model::I82540 {
            ctrl | CTRL_SLU | CTRL_ASDE | CTRL_FD | CTRL_SPEED_1000 | CTRL_FRCSPD | CTRL_FRCDPX
        } else {
            // The MAC takes speed and duplex from the PHY's negotiation
            (ctrl | CTRL_SLU) & !(CTRL_FRCSPD | CTRL_FRCDPX)
        };
        self.write(REG_CTRL, ctrl);
        if self.model != Model::I82540 {
            self.phy_up();
        }
        self.read(REG_ICR);

        // Negotiation on a real link takes 2 to 3 s; the network stack retries DHCP, so
        // only a short wait here

        for _ in 0..100 {
            if self.link_up() {
                break;
            }
            sys::sleep_ms(10);
        }
    }

    /// Checks whether link is established.
    ///
    /// # Returns
    /// `true` if link is up, `false` otherwise.
    fn link_up(&self) -> bool {
        self.read(REG_STATUS) & STATUS_LU != 0
    }

    /// Routes the adapter's interrupt to this driver and enables the causes the kernel's
    /// network task waits for.
    ///
    /// # Arguments
    /// * `irq` - Hardware IRQ line number.
    fn enable_interrupts(&mut self, irq: u8) {
        if sys::irq_register(irq).is_err() {
            println!("[e1000-driver] interrupt line {} unavailable; the network is polled", irq);
            return;
        }
        self.irq = Some(irq);
        self.write(REG_RDTR, 0); // an interrupt per frame
        self.read(REG_ICR);
        self.write(REG_IMS, INT_CAUSES);
    }

    /// Transmits an Ethernet frame via DMA.
    ///
    /// # Arguments
    /// * `frame` - Raw Ethernet frame bytes.
    ///
    /// # Returns
    /// `Ok(())` on success.
    ///
    /// # Errors
    /// Static error string if frame length is invalid or transmit times out.
    fn transmit(&mut self, frame: &[u8]) -> Result<(), &'static str> {
        if frame.is_empty() || frame.len() > BUF {
            return Err("bad frame length");
        }
        let cur = self.tx_cur;
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), self.mem.add(TX_BUF_OFF + cur * BUF), frame.len());
            let d = self.tx_desc(cur);
            let mut desc = d.read_volatile();
            desc.length = frame.len() as u16;
            desc.cmd_or_csum_hi = (1 << 0) | (1 << 1) | (1 << 3); // EOP | IFCS | RS
            desc.status = 0;
            d.write_volatile(desc);
        }
        self.tx_cur = (cur + 1) % NUM_TX;
        self.write(REG_TDT, self.tx_cur as u32);
        for _ in 0..100_000 {
            if unsafe { self.tx_desc(cur).read_volatile().status } & 1 != 0 {
                self.watch.sent(1); // w28-f
                return Ok(());
            }
            core::hint::spin_loop();
        }
        for _ in 0..100 {
            if unsafe { self.tx_desc(cur).read_volatile().status } & 1 != 0 {
                self.watch.sent(1); // w28-f
                return Ok(());
            }
            sys::sleep_ms(2);
        }
        // w29-n: a frame that never went out is still a frame out for the watchdog (a dead
        // MAC-PHY path may stall both directions: before, it saw "nothing sent")
        self.watch.sent(1);
        self.tx_timeouts += 1;
        if self.tx_timeouts <= 3 {
            println!("[e1000-driver] transmit timed out (TDH {} TDT {}; {} so far)", self.read(REG_TDH), self.read(REG_TDT), self.tx_timeouts);
        }
        Err("transmit timed out")
    }

    /// Test only: sends one 64-byte frame whose buffer is at physical `phys` (outside this
    /// driver's DMA memory), then puts the descriptor's own buffer address back.
    ///
    /// # Errors
    /// Static error string if the descriptor does not complete.
    fn rogue_dma(&mut self, phys: u64) -> Result<(), &'static str> {
        let cur = self.tx_cur;
        let own = self.mem_phys + (TX_BUF_OFF + cur * BUF) as u64;
        unsafe {
            let d = self.tx_desc(cur);
            let mut desc = d.read_volatile();
            desc.addr = phys;
            desc.length = 64;
            desc.cmd_or_csum_hi = (1 << 0) | (1 << 1) | (1 << 3); // EOP | IFCS | RS
            desc.status = 0;
            d.write_volatile(desc);
        }
        self.tx_cur = (cur + 1) % NUM_TX;
        self.write(REG_TDT, self.tx_cur as u32);
        let mut done = false;
        for _ in 0..200 {
            if unsafe { self.tx_desc(cur).read_volatile().status } & 1 != 0 {
                done = true;
                break;
            }
            sys::sleep_ms(2);
        }
        unsafe {
            let d = self.tx_desc(cur);
            let mut desc = d.read_volatile();
            desc.addr = own;
            d.write_volatile(desc);
        }
        if done { Ok(()) } else { Err("the test descriptor did not complete") }
    }

    /// Moves received frames into `out` (length-prefixed); returns how many. Acknowledges
    /// the interrupt and unmasks the line.
    ///
    /// # Arguments
    /// * `out` - Destination buffer to store received frames.
    ///
    /// # Returns
    /// Count of complete frames stored.
    fn receive(&mut self, out: &mut [u8]) -> usize {
        // Acknowledge: the adapter stops asserting the line. Reading clears the causes on
        // the 8254x; the 82574 and PCH adapters clear on read only in some interrupt
        // modes, so the causes read are also written back (write 1 to clear)
        let icr = self.read(REG_ICR);
        if self.model != Model::I82540 && icr != 0 {
            self.write(REG_ICR, icr);
        }
        let (mut count, mut at) = (0, 0);
        let mut seen = 0u64; // w28-f: frames the hardware stored, good or bad
        loop {
            let d = self.rx_desc(self.rx_cur);
            let mut desc = unsafe { d.read_volatile() };
            if desc.status & 1 == 0 {
                break;
            }
            let len = desc.length as usize;
            seen += 1;
            // wave11 GH: frames with errors, and frames over more than one descriptor (longer
            // than a buffer), are dropped and counted instead of handed on
            let eop = desc.status & RXD_EOP != 0;
            let bad = self.in_long || !eop || desc.css_or_errors & RXD_FRAME_ERRORS != 0 || len > BUF;
            if bad {
                self.dropped += 1;
                self.in_long = !eop;
            } else {
                if at + 2 + len > out.len() {
                    break; // the rest waits for the next request
                }
                out[at..at + 2].copy_from_slice(&(len as u16).to_le_bytes());
                unsafe { core::ptr::copy_nonoverlapping(self.mem.add(RX_BUF_OFF + self.rx_cur * BUF), out[at + 2..].as_mut_ptr(), len) };
                at += 2 + len;
                count += 1;
            }
            desc.status = 0;
            unsafe { d.write_volatile(desc) };
            self.write(REG_RDT, self.rx_cur as u32);
            self.rx_cur = (self.rx_cur + 1) % NUM_RX;
        }
        if let Some(irq) = self.irq {
            let _ = sys::irq_ack(irq);
        }
        if seen != 0 {
            self.replug.received(); // w29-n
            self.rx_since_wake += seen;
        }
        // w28-f: frames came in: the receive path works
        let fixed = self.watch.received(seen, sys::uptime_ticks());
        if fixed != 0 {
            println!("[e1000-driver] receive path back after {} re-init(s): {} frame(s) received", fixed, seen);
        }
        self.link_check();
        self.log_stats(false);
        count
    }

    // wave11 GH begin
    /// The "hardware bits" the shared code sets on ICH/PCH adapters after every reset
    /// (e1000_initialize_hw_bits_ich8lan, the pchlan-and-later branches, bit by bit), with
    /// the Lynx Point packet-buffer ECC and memory error handling.
    fn pch_hw_bits(&self) {
        self.write(REG_CTRL_EXT, self.read(REG_CTRL_EXT) | 1 << 22 | CTRL_EXT_PHYPDEN);
        self.write(REG_TXDCTL0, self.read(REG_TXDCTL0) | 1 << 22);
        self.write(REG_TXDCTL1, self.read(REG_TXDCTL1) | 1 << 22);
        self.write(REG_TARC0, self.read(REG_TARC0) | 1 << 23 | 1 << 24 | 1 << 26 | 1 << 27);
        let mut tarc1 = self.read(REG_TARC1) | 1 << 24 | 1 << 26 | 1 << 30;
        if self.read(REG_TCTL) & TCTL_MULR != 0 {
            tarc1 &= !(1 << 28);
        } else {
            tarc1 |= 1 << 28;
        }
        self.write(REG_TARC1, tarc1);
        // No NFS read/write filtering (RFCTL NFSW_DIS | NFSR_DIS: descriptor corruption with NFSv2 UDP)
        self.write(REG_RFCTL, self.read(REG_RFCTL) | 1 << 6 | 1 << 7);
        self.write(REG_PBECCSTS, self.read(REG_PBECCSTS) | 1 << 16);
        self.write(REG_CTRL, self.read(REG_CTRL) | CTRL_MEHE);
    }

    /// A Kumeran (MAC-PHY interconnect) register: read when `write` is `None`
    /// (e1000_read/write_kmrn_reg_locked: the offset in KMRNCTRLSTA bits 20:16, REN for a
    /// read, at least 2 microseconds before the result). The caller holds the semaphore.
    fn kmrn(&self, offset: u32, write: Option<u16>) -> u16 {
        let off = (offset << 16) & 0x001F_0000;
        match write {
            Some(v) => {
                self.write(REG_KMRNCTRLSTA, off | v as u32);
                self.read(REG_STATUS);
                for _ in 0..2000 {
                    core::hint::spin_loop();
                }
                v
            }
            None => {
                self.write(REG_KMRNCTRLSTA, off | 1 << 21);
                self.read(REG_STATUS);
                for _ in 0..2000 {
                    core::hint::spin_loop();
                }
                self.read(REG_KMRNCTRLSTA) as u16
            }
        }
    }

    /// After a link change: e1000_k1_workaround_lpt_lp on the devices of
    /// [`K1_WORKAROUND_IDS`]: at 1 Gb/s, K1 (a power state of the MAC-PHY link) off while
    /// the PLL clock request is set (without it the I218 drops or stalls traffic); else the
    /// request cleared, and on PHY revisions up to 5 at 10 Mb/s or 100 Mb/s half duplex the
    /// in-band link-status timeout and the K1 entry latency set as there. Logs the link.
    fn link_check(&mut self) {
        let status = self.read(REG_STATUS);
        let bits = status & (STATUS_LU | 3 << 6 | 1);
        if bits == self.link_bits {
            return;
        }
        self.link_bits = bits;
        let up = status & STATUS_LU != 0;
        let speed = match (status >> 6) & 3 {
            0 => 10,
            1 => 100,
            _ => 1000,
        };
        if up {
            println!("[e1000-driver] link up: {} Mb/s, {} duplex", speed, if status & 1 != 0 { "full" } else { "half" });
        } else {
            println!("[e1000-driver] link down");
        }
        // w29-n: a replug after a wake with nothing received since: the re-init (after the reply)
        if self.replug.link(up) {
            println!("[e1000-driver] the link came back (a replug) and nothing came in since the wake: re-initialising the adapter after this request");
            self.replug_due = true;
        }
        if self.model != Model::Pch || !K1_WORKAROUND_IDS.contains(&self.dev_id) {
            return;
        }
        let fextnvm6 = self.read(REG_FEXTNVM6);
        if up && speed == 1000 {
            if !self.acquire_swflag() {
                return;
            }
            let k1 = self.kmrn(KMRN_K1_CONFIG, None);
            self.kmrn(KMRN_K1_CONFIG, Some(k1 & !KMRN_K1_ENABLE));
            for _ in 0..20000 {
                core::hint::spin_loop();
            }
            self.write(REG_FEXTNVM6, fextnvm6 | FEXTNVM6_REQ_PLL_CLK);
            self.kmrn(KMRN_K1_CONFIG, Some(k1));
            self.release_swflag();
            println!("[e1000-driver] I218 at 1 Gb/s: K1 workaround applied (K1 config {:#x})", k1);
        } else {
            let mut f6 = fextnvm6 & !FEXTNVM6_REQ_PLL_CLK;
            let full100 = status & E1000_STATUS_SPEED_100 != 0 && status & E1000_STATUS_FD != 0;
            // w29-n review 2: the in-band timeout part of the shared code (review 3: the PHY's
            // revision asked only when it matters)
            if up && !full100 && self.phy_id().is_some_and(|id| id & 0xF <= 5) && self.acquire_swflag() {
                if let Some(v) = self.hv_phy(I217_INBAND_CTRL, None) {
                    let mut v = v & !I217_INBAND_CTRL_LINK_STAT_TX_TIMEOUT_MASK;
                    if status & E1000_STATUS_SPEED_100 != 0 {
                        v |= 5 << I217_INBAND_CTRL_LINK_STAT_TX_TIMEOUT_SHIFT;
                        f6 &= !E1000_FEXTNVM6_ENABLE_K1_ENTRY_CONDITION;
                    } else {
                        v |= 50 << I217_INBAND_CTRL_LINK_STAT_TX_TIMEOUT_SHIFT;
                        f6 |= E1000_FEXTNVM6_ENABLE_K1_ENTRY_CONDITION;
                    }
                    self.hv_phy(I217_INBAND_CTRL, Some(v));
                }
                self.release_swflag();
            }
            self.write(REG_FEXTNVM6, f6);
        }
    }

    /// Every 60 s (or when `now`): the adapter's statistics counters since start, and the
    /// frames this driver dropped, in one log line.
    fn log_stats(&mut self, now: bool) {
        // (review: the counters are read, which clears them, only when the line is due:
        // 32-bit counters do not wrap within a minute at gigabit rates)
        let t = sys::uptime_ticks();
        if !now && t < self.stats_at + 6000 {
            return;
        }
        self.stats_at = t;
        self.sample_stats();
        let mut line = alloc::string::String::from("[e1000-driver] counters:");
        for (i, (_, name)) in STATS.iter().enumerate() {
            line.push_str(&alloc::format!(" {} {}", name, self.stats[i]));
        }
        line.push_str(&alloc::format!(", dropped by the driver {}, rx ring head {} tail {} next {}", self.dropped, self.read(REG_RDH), self.read(REG_RDT), self.rx_cur));
        println!("{}", line);
    }
    // wave11 GH end

    // w28-f begin: the receive-path watchdog and the counters across resets
    /// Adds the adapter's statistics counters (clear on read, and cleared by a reset or
    /// S3) to the totals.
    fn sample_stats(&mut self) {
        for (i, (reg, _)) in STATS.iter().enumerate() {
            self.stats[i] += self.read(*reg) as u64;
        }
    }

    /// The registers that tell why frames do not come in, for the log.
    fn rx_state(&mut self) -> alloc::string::String {
        let before = self.stats;
        self.sample_stats();
        let d = |i: usize| self.stats[i] - before[i];
        let mut s = alloc::format!(
            "RCTL {:#x} CTRL {:#x} STATUS {:#x} CTRL_EXT {:#x} RDBA {:#x}:{:#x} RDLEN {} RDH {} RDT {} next {} RAH0 {:#x} IMS {:#x}; since the last count: rx {} missed {} no-buf {} crc-err {} rx-err {}",
            self.read(REG_RCTL), self.read(REG_CTRL), self.read(REG_STATUS), self.read(REG_CTRL_EXT),
            self.read(REG_RDBAH), self.read(REG_RDBAL), self.read(REG_RDLEN), self.read(REG_RDH), self.read(REG_RDT), self.rx_cur,
            self.read(REG_RAH0), self.read(REG_IMS), d(0), d(4), d(5), d(2), d(3)
        );
        if self.model != Model::I82540 {
            let bmsr = self.mdic(1, None).unwrap_or(0xFFFF);
            let bmcr = self.mdic(PHY_BMCR, None).unwrap_or(0xFFFF);
            s.push_str(&alloc::format!("; PHY BMCR {:#x} BMSR {:#x}", bmcr, bmsr));
        }
        if self.model == Model::Pch {
            let k1 = if self.acquire_swflag() {
                let v = self.kmrn(KMRN_K1_CONFIG, None);
                self.release_swflag();
                alloc::format!("{:#x}", v)
            } else {
                alloc::string::String::from("?")
            };
            s.push_str(&alloc::format!(", FEXTNVM6 {:#x} FWSM {:#x} K1 config {}", self.read(REG_FEXTNVM6), self.read(REG_FWSM), k1));
        }
        s
    }

    /// The adapter set up again from scratch (the counters kept), as after a wake; with
    /// `phy_cycle` the PCH PHY is power-cycled first (LANPHYPC).
    fn reinit(&mut self, phy_cycle: bool) {
        self.sample_stats();
        // w29-n: the resume sequence (with its LANPHYPC power cycle) only for the tries that
        // ask for the PHY power cycle (review 1: rxwatch::PHY_CYCLE_TO; a wake runs it itself)
        if self.model == Model::Pch && phy_cycle {
            println!("[e1000-driver] re-init (PCH resume sequence): {}", self.pch_resume());
        }
        self.tx_cur = 0;
        self.rx_cur = 0;
        self.in_long = false;
        self.link_bits = u32::MAX;
        self.init();
        if self.model == Model::Pch {
            println!("[e1000-driver] re-init (PCH): {}", self.pch_oem_bits());
        }
        if self.irq.is_some() {
            self.write(REG_RDTR, 0);
            self.read(REG_ICR);
            self.write(REG_IMS, INT_CAUSES);
        }
        self.replug.reinit();
        self.watch.restart(sys::uptime_ticks(), self.read(REG_RDH));
    }

    /// The watchdog's check (status requests and transmits): a dead receive path is
    /// logged with its registers and the adapter re-initialised.
    fn rx_check(&mut self) {
        let rctl = self.read(REG_RCTL);
        let act = self.watch.check(sys::uptime_ticks(), self.link_up(), rctl & RCTL_EN != 0, self.read(REG_RDH));
        if let rxwatch::Action::Back(n) = act {
            println!("[e1000-driver] receive path back after {} re-init(s)", n);
        }
        if let rxwatch::Action::GaveUp(n) = act {
            self.rx_note = Some((alloc::format!("[e1000-driver] receive path still dead after {} re-init(s): no more re-inits until a frame comes in", n), true));
        }
        if let rxwatch::Action::Reinit { attempt, phy_cycle, silent_ticks, tx, rx_off } = act {
            self.rx_note = Some((
                alloc::format!(
                    "[e1000-driver] RECEIVE PATH DEAD: {} ({} frame(s) sent, none received in {} s, link up)",
                    if rx_off { "the receive unit is off" } else { "nothing comes in" },
                    tx,
                    silent_ticks / rxwatch::HZ
                ),
                false,
            ));
            // (review 1: after the reply, see `reinit_due`: the caller may be in a hand-off)
            self.reinit_due = Some((attempt, phy_cycle));
        }
    }

    /// After a request's reply: the watchdog's log line (with the register dump) and the
    /// re-init [`Nic::rx_check`] asked for. (Review 2: requests that come meanwhile wait in
    /// the endpoint's queue; this driver is one thread, so it cannot answer them EAGAIN
    /// while the re-init runs. At most 6 re-inits per dead spell, the first 30 s apart.)
    fn reinit_pending(&mut self) {
        if let Some((line, gave_up)) = self.rx_note.take() {
            if gave_up {
                println!("{} ({})", line, self.rx_state());
            } else {
                println!("{}: {}", line, self.rx_state());
            }
        }
        // w29-n: the replug's re-init
        if core::mem::take(&mut self.replug_due) && self.reinit_due.is_none() {
            self.reinit(false);
            println!("[e1000-driver] re-init after the replug done: link {}; {}", if self.link_up() { "up" } else { "down" }, self.rx_regs());
        }
        // w29-n: the receive side once, 10 s after the wake (the next NUC run's data)
        if self.resume_note_at.is_some_and(|t| sys::uptime_ticks() >= t) {
            self.resume_note_at = None;
            let n = self.rx_since_wake;
            println!("[e1000-driver] 10 s after the wake: {} frame(s) received since, link {}; {}", n, if self.link_up() { "up" } else { "down" }, self.rx_state());
        }
        let Some((attempt, phy_cycle)) = self.reinit_due.take() else { return };
        println!("[e1000-driver] re-initialising the adapter (try {}{})", attempt, if phy_cycle && self.model == Model::Pch { ", PCH resume sequence" } else { "" });
        self.reinit(phy_cycle);
        println!("[e1000-driver] re-init {} done: link {}", attempt, if self.link_up() { "up" } else { "down" });
    }

    // w29-n begin: the PCH resume sequence (review 1: ported from Intel's BSD-licensed shared
    // code, see the notice at the constants above)
    /// The PHY answers on MDIO: e1000_phy_is_accessible_pchlan for Lynx Point and later
    /// (two tries of the ID registers, all ones = no answer; once it answers, without
    /// management firmware, SMBus unforced in the PHY and the MAC). Not ported: the
    /// comparison with an ID read earlier, the slow MDIO mode (older PCHs only) and the
    /// PHY retry-mechanism switch. The caller holds the semaphore. Returns the PHY ID.
    fn phy_accessible_locked(&self) -> Option<u32> {
        let ok = |v: Option<u16>| v.filter(|&v| v != 0xFFFF);
        let mut id = None;
        for _ in 0..2 {
            let Some(hi) = ok(self.mdic_raw(2, 2, None)) else { continue };
            let Some(lo) = ok(self.mdic_raw(2, 3, None)) else { continue };
            id = Some((hi as u32) << 16 | lo as u32);
            break;
        }
        let id = id?;
        if self.read(REG_FWSM) & FWSM_FW_VALID == 0 {
            if let Some(v) = self.hv_phy(CV_SMB_CTRL, None) {
                self.hv_phy(CV_SMB_CTRL, Some(v & !CV_SMB_CTRL_FORCE_SMBUS));
            }
            self.write(REG_CTRL_EXT, self.read(REG_CTRL_EXT) & !CTRL_EXT_FORCE_SMBUS);
        }
        Some(id)
    }

    /// Before the set-up after a wake (and before a watchdog re-init that asks for the PHY
    /// power cycle) on PCH adapters: e1000_resume_workarounds_pchlan for Lynx Point:
    /// 1. e1000_disable_ulp_lpt_lp(force) (not for I217-LM/V, I218-LM2/V2): with management
    ///    firmware (FWSM.FW_VALID) ME is asked to undo ULP (H2ME) and its "ULP configuration
    ///    done" awaited; without, LANPHYPC toggled, SMBus mode off in the PHY (forcing the MAC
    ///    to SMBus for a moment if the PHY does not answer) and the MAC, K1 on, the ULP
    ///    set-up cleared and committed (START), FEXTNVM7's DISABLE_SMB_PERST cleared, a PHY
    ///    reset and 50 ms;
    /// 2. the PHY made reachable ([`Nic::phy_make_reachable_locked`]); when it is not, the
    ///    rest is skipped (the shared code returns there too);
    /// 3. [`Nic::phy_reset`];
    /// 4. I217/I218 (iRST): automatic LPI off; without management firmware the SMBus release
    ///    kept off; the multicast table's reset bit cleared. (The shared code also writes
    ///    I217_PROXY_CTRL on page 800 without management firmware: that page needs the
    ///    wake-up register access this driver does not have; not done.)
    /// Not ported: the automatic PHY configuration gate and the retry-mechanism switch.
    /// Returns a summary for the log.
    fn pch_resume(&self) -> alloc::string::String {
        use alloc::format;
        let hx = |v: Option<u16>| v.map_or(alloc::string::String::from("?"), |v| format!("{:#x}", v));
        let fwsm = self.read(REG_FWSM);
        let fw = fwsm & FWSM_FW_VALID != 0;
        // (review 3: the values that decide the PHY reset, for the NUC's log)
        let mut s = format!("FEXTNVM {:#x} EXTCNF_SIZE {:#x}; ", self.read(E1000_FEXTNVM), self.read(E1000_EXTCNF_SIZE));
        // 1. ULP off
        if ULP_SKIP_IDS.contains(&self.dev_id) {
            s.push_str("ULP: not on this device");
        } else if fw {
            self.write(E1000_H2ME, (self.read(E1000_H2ME) & !E1000_H2ME_ULP) | E1000_H2ME_ENFORCE_SETTINGS);
            let done = self.wait_reg(REG_FWSM, E1000_FWSM_ULP_CFG_DONE, 0, 2500);
            self.write(E1000_H2ME, self.read(E1000_H2ME) & !E1000_H2ME_ENFORCE_SETTINGS);
            s.push_str(if done { "ULP: undone by the management firmware" } else { "ULP: the management firmware did not finish" });
        } else if self.acquire_swflag() {
            self.toggle_lanphypc();
            let mut smb = self.hv_phy(CV_SMB_CTRL, None);
            if smb.is_none() {
                self.write(REG_CTRL_EXT, self.read(REG_CTRL_EXT) | CTRL_EXT_FORCE_SMBUS);
                sys::sleep_ms(50);
                smb = self.hv_phy(CV_SMB_CTRL, None);
            }
            let (mut pm, mut ulp, mut f7) = (None, None, None);
            if let Some(v) = smb {
                self.hv_phy(CV_SMB_CTRL, Some(v & !CV_SMB_CTRL_FORCE_SMBUS));
                self.write(REG_CTRL_EXT, self.read(REG_CTRL_EXT) & !CTRL_EXT_FORCE_SMBUS);
                pm = self.hv_phy(HV_PM_CTRL, None);
                if let Some(v) = pm {
                    self.hv_phy(HV_PM_CTRL, Some(v | HV_PM_CTRL_K1_ENABLE));
                    ulp = self.hv_phy(I218_ULP_CONFIG1, None);
                    if let Some(v) = ulp {
                        let v = v & !I218_ULP_CONFIG1_CLEAR;
                        self.hv_phy(I218_ULP_CONFIG1, Some(v));
                        self.hv_phy(I218_ULP_CONFIG1, Some(v | I218_ULP_CONFIG1_START));
                        let r = self.read(E1000_FEXTNVM7);
                        self.write(E1000_FEXTNVM7, r & !E1000_FEXTNVM7_DISABLE_SMB_PERST);
                        f7 = Some(r);
                    }
                }
            }
            self.release_swflag();
            let reset = self.phy_reset();
            sys::sleep_ms(50);
            s.push_str(&format!("ULP off: LANPHYPC toggled, CV_SMB_CTRL {}, HV_PM_CTRL {}, ULP_CONFIG1 {}, FEXTNVM7 {}, {}", hx(smb), hx(pm), hx(ulp), f7.map_or(alloc::string::String::from("?"), |v| format!("{:#x}", v)), reset));
        } else {
            s.push_str("ULP: the PHY semaphore stayed taken");
        }
        // 2. the PHY reachable
        if !self.acquire_swflag() {
            s.push_str("; the PHY semaphore stayed taken: nothing else done");
            return s;
        }
        let (id, how) = self.phy_make_reachable_locked();
        self.release_swflag();
        match id {
            Some(id) => s.push_str(&format!("; PHY {:#010x} {}", id, how)),
            None => {
                s.push_str(&format!("; the PHY {}: no PHY reset, nothing else done", how));
                return s;
            }
        }
        // 3. the PHY reset
        s.push_str(&format!("; {}", self.phy_reset()));
        // 4. iRST (I217/I218)
        if PHY_I217_IDS.contains(&self.dev_id) && self.acquire_swflag() {
            let lpi = self.hv_phy(I217_LPI_GPIO_CTRL, None);
            if let Some(v) = lpi {
                self.hv_phy(I217_LPI_GPIO_CTRL, Some(v & !I217_LPI_GPIO_CTRL_AUTO_EN_LPI));
            }
            let mut mem = None;
            let mut proxy = None;
            if !fw {
                mem = self.hv_phy(I217_MEMPWR, None);
                if let Some(v) = mem {
                    self.hv_phy(I217_MEMPWR, Some(v | I217_MEMPWR_DISABLE_SMB_RELEASE));
                    // w30-n: "Disable Proxy": I217_PROXY_CTRL on the wake-up page (as there:
                    // after the MEMPWR write, which a failed read skips)
                    proxy = Some(self.wuc_phy(I217_PROXY_CTRL_REG, Some(0)).is_some());
                }
            }
            let cg = self.hv_phy(I217_CGFREG, None);
            if let Some(v) = cg {
                self.hv_phy(I217_CGFREG, Some(v & !I217_CGFREG_ENABLE_MTA_RESET));
            }
            self.release_swflag();
            s.push_str(&format!(
                "; I217 LPI_GPIO {} MEMPWR {} PROXY_CTRL {} CGFREG {}",
                hx(lpi),
                if fw { alloc::string::String::from("(firmware)") } else { hx(mem) },
                match proxy {
                    Some(true) => "0 (written)",
                    Some(false) => "not written (page 800 not reached)",
                    None => "(firmware, or no MEMPWR)",
                },
                hx(cg)
            ));
        }
        s
    }

    /// A PHY reset: e1000_phy_hw_reset_generic (CTRL.PHY_RST under the semaphore, unless
    /// the management firmware blocks resets), e1000_get_cfg_done_ich8lan (10 ms, up to
    /// 150 ms for LAN_INIT_DONE, which is then cleared, and the PHY-reset-asserted bit
    /// cleared) and the Lynx Point part of e1000_post_phy_reset_ich8lan (10 ms, the host
    /// wake-up bit cleared; the OEM bits follow after the set-up, [`Nic::pch_oem_bits`]).
    /// Review 2/3: not when the PHY's configuration is software's (FEXTNVM.SW_CONFIG) AND
    /// the NVM has an extended configuration for it (EXTCNF_SIZE's length not 0): the shared
    /// code then loads it after every reset (e1000_sw_lcd_config_ich8lan, the SMBus address
    /// and LEDs too), which needs the NVM flash (BAR1) this driver does not have; the PHY
    /// keeps its settings instead. With a length of 0 the shared code loads nothing either,
    /// and the reset is done. What happened, for the log.
    /// w30-n: with the boot word `e1000lcd=on` and the NVM readable (BAR1), such a PHY is
    /// reset too and the configuration loaded again ([`Nic::sw_lcd_config`]); without the
    /// word the NVM's configuration is only read and its size logged.
    fn phy_reset(&self) -> alloc::string::String {
        use alloc::string::String;
        let lcd = self.lcd_config_needed();
        if lcd && !(self.lcd_load && self.nvm.is_some()) {
            let region = match (self.nvm.is_some(), self.lcd_region()) {
                (false, _) => String::from("no NVM access"),
                (true, None) => String::from("the NVM region could not be read"),
                (true, Some(w)) => alloc::format!("the NVM region has {} PHY register write(s); boot word e1000lcd=on loads it", w.len()),
            };
            return alloc::format!("no PHY reset (FEXTNVM.SW_CONFIG with an NVM extended configuration: {})", region);
        }
        if self.reset_blocked() {
            return String::from("no PHY reset (blocked)");
        }
        if !self.acquire_swflag() {
            return String::from("no PHY reset (the semaphore stayed taken)");
        }
        let ctrl = self.read(REG_CTRL);
        self.write(REG_CTRL, ctrl | CTRL_PHY_RST);
        self.read(REG_STATUS);
        sys::sleep_ms(1);
        self.write(REG_CTRL, ctrl & !CTRL_PHY_RST);
        self.read(REG_STATUS);
        self.release_swflag();
        sys::sleep_ms(10);
        let done = self.wait_reg(REG_STATUS, STATUS_LAN_INIT_DONE, STATUS_LAN_INIT_DONE, 150);
        self.write(REG_STATUS, self.read(REG_STATUS) & !STATUS_LAN_INIT_DONE);
        let st = self.read(REG_STATUS);
        if st & E1000_STATUS_PHYRA != 0 {
            self.write(REG_STATUS, st & !E1000_STATUS_PHYRA);
        }
        if self.reset_blocked() {
            return String::from("PHY reset (then blocked by the management firmware)");
        }
        sys::sleep_ms(10);
        if self.acquire_swflag() {
            if let Some(v) = self.hv_phy(BM_PORT_GEN_CFG, None) {
                self.hv_phy(BM_PORT_GEN_CFG, Some(v & !BM_WUC_HOST_WU_BIT));
            }
            self.release_swflag();
        }
        let r = String::from(if done { "PHY reset" } else { "PHY reset (no LAN_INIT_DONE)" });
        // w30-n: e1000_post_phy_reset_ich8lan's next step, e1000_sw_lcd_config_ich8lan
        if lcd {
            return alloc::format!("{}, {}", r, self.sw_lcd_config());
        }
        r
    }

    /// w29-n review 3: e1000_sw_lcd_config_ich8lan would load something after a PHY reset:
    /// FEXTNVM.SW_CONFIG set and EXTCNF_SIZE's extended-configuration length not 0.
    fn lcd_config_needed(&self) -> bool {
        self.read(E1000_FEXTNVM) & E1000_FEXTNVM_SW_CONFIG_ICH8M != 0
            && (self.read(E1000_EXTCNF_SIZE) & E1000_EXTCNF_SIZE_EXT_PCIE_LENGTH_MASK) >> E1000_EXTCNF_SIZE_EXT_PCIE_LENGTH_SHIFT != 0
    }

    // w30-n begin: the wake-up register page and the LCD configuration from the NVM
    /// A register of the PHY's wake-up page 800 (e1000_access_phy_wakeup_reg_bm with
    /// e1000_enable_phy_wakeup_reg_access_bm and e1000_disable_phy_wakeup_reg_access_bm
    /// around it): at PHY address 1, page 769 selected, BM_WUC_ENABLE_REG's enable bit set
    /// and the ME and host wake-up bits cleared (no power state change meanwhile), page 800
    /// selected, the register's number written with the address opcode and its value read
    /// or written with the data opcode, then page 769 and the enable register as it was.
    /// The caller holds the semaphore.
    fn wuc_phy(&self, reg: u16, write: Option<u16>) -> Option<u16> {
        self.mdic_raw(1, PHY_PAGE_SELECT, Some(BM_PORT_CTRL_PAGE << 5))?;
        let saved = self.mdic_raw(1, BM_WUC_ENABLE_REG, None)?;
        let temp = (saved | BM_WUC_ENABLE_BIT) & !(BM_WUC_ME_WU_BIT | BM_WUC_HOST_WU_BIT);
        let r = self
            .mdic_raw(1, BM_WUC_ENABLE_REG, Some(temp))
            .and_then(|_| self.mdic_raw(1, PHY_PAGE_SELECT, Some(BM_WUC_PAGE << 5)))
            .and_then(|_| self.mdic_raw(1, BM_WUC_ADDRESS_OPCODE, Some(reg)))
            .and_then(|_| self.mdic_raw(1, BM_WUC_DATA_OPCODE, write));
        // (restored also after a failed step, from the enable write on (review 1: also when
        // selecting page 800 failed): the shared code returns at once there, but leaving the
        // wake-up access enabled and ME/host wake-up cleared is the worse state)
        // (review 2: not when page 769 could not be selected again: register 17 would then be
        // the wake-up page's)
        if self.mdic_raw(1, PHY_PAGE_SELECT, Some(BM_PORT_CTRL_PAGE << 5)).is_some() {
            let _ = self.mdic_raw(1, BM_WUC_ENABLE_REG, Some(saved));
        }
        r
    }

    /// A PCH PHY register `(page, reg)` as __e1000_read_phy_reg_hv / __e1000_write_phy_reg_hv
    /// reach it (for the registers the NVM's extended configuration names, any page): page
    /// 800 through [`Nic::wuc_phy`]; pages 1 to 767 (the debug registers) not supported
    /// (`None`); page 768 selected as page 0; the page selected only for registers above 15;
    /// PHY address 1 from page 768 on, else 2. The caller holds the semaphore.
    fn hv_phy_sc(&self, at: (u16, u32), write: Option<u16>) -> Option<u16> {
        let (page, reg) = at;
        if page == BM_WUC_PAGE {
            return self.wuc_phy(reg as u16, write);
        }
        if page > 0 && page < HV_INTC_FC_PAGE_START {
            return None;
        }
        let addr = if page >= HV_INTC_FC_PAGE_START { 1 } else { 2 };
        if reg > MAX_PHY_MULTI_PAGE_REG {
            let sel = if page == HV_INTC_FC_PAGE_START { 0 } else { page };
            self.mdic_raw(addr, PHY_PAGE_SELECT, Some(sel << 5))?;
        }
        self.mdic_raw(addr, reg & 0x1F, write)
    }

    /// e1000_write_smbus_addr: the PHY's SMBus address (HV_SMB_ADDR) from the MAC's STRAP,
    /// PEC and valid set, and for I217/I218 the SMBus frequency. The caller holds the
    /// semaphore.
    fn write_smbus_addr(&self) -> Option<u16> {
        let strap = self.read(E1000_STRAP);
        let freq = (strap & E1000_STRAP_SMT_FREQ_MASK) >> E1000_STRAP_SMT_FREQ_SHIFT;
        let addr = (strap & E1000_STRAP_SMBUS_ADDRESS_MASK) >> E1000_STRAP_SMBUS_ADDRESS_SHIFT;
        let mut v = self.hv_phy_sc(HV_SMB_ADDR, None)?;
        v &= !HV_SMB_ADDR_MASK;
        v |= addr as u16 | HV_SMB_ADDR_PEC_EN | HV_SMB_ADDR_VALID;
        if PHY_I217_IDS.contains(&self.dev_id) && freq != 0 {
            let f = (freq - 1) as u16;
            v &= !HV_SMB_ADDR_FREQ_MASK;
            v |= (f & 1) << HV_SMB_ADDR_FREQ_LOW_SHIFT;
            v |= (f & 2) << (HV_SMB_ADDR_FREQ_HIGH_SHIFT - 1);
        }
        self.hv_phy_sc(HV_SMB_ADDR, Some(v))
    }

    /// The writes of the NVM's extended configuration region (EXTCNF_CTRL's pointer, in
    /// dwords; EXTCNF_SIZE's length, in entries), read through the flash registers
    /// ([`pchnvm`]). `None`: no NVM, or a word could not be read.
    fn lcd_region(&self) -> Option<alloc::vec::Vec<(u16, u16, u16)>> {
        let nvm = self.nvm?;
        let size = (self.read(E1000_EXTCNF_SIZE) & E1000_EXTCNF_SIZE_EXT_PCIE_LENGTH_MASK) >> E1000_EXTCNF_SIZE_EXT_PCIE_LENGTH_SHIFT;
        let base = (self.read(REG_EXTCNF_CTRL) & E1000_EXTCNF_CTRL_EXT_CNF_POINTER_MASK) >> E1000_EXTCNF_CTRL_EXT_CNF_POINTER_SHIFT;
        let mut f = FlashRegs(self.flash);
        pchnvm::lcd_entries(|w| nvm.read_word(&mut f, w), base << 1, size)
    }

    /// e1000_sw_lcd_config_ich8lan for Lynx Point, after a PHY reset (its place in
    /// e1000_post_phy_reset_ich8lan): with FEXTNVM.SW_CONFIG and a non-empty extended
    /// configuration, under the semaphore: the SMBus address and the LED configuration
    /// (HV_LED_CONFIG from LEDCTL: done by software on these parts), then each register
    /// write of the region. The region is read first (the shared code reads each word as it
    /// writes: a read failing halfway leaves part of it written; here nothing is written
    /// then). What happened, for the log.
    fn sw_lcd_config(&self) -> alloc::string::String {
        use alloc::format;
        if !self.lcd_config_needed() {
            return alloc::string::String::from("no NVM extended configuration to load");
        }
        let Some(writes) = self.lcd_region() else {
            return alloc::string::String::from("the NVM extended configuration could not be read: not loaded");
        };
        if !self.acquire_swflag() {
            return alloc::string::String::from("NVM extended configuration not loaded (the semaphore stayed taken)");
        }
        let smb = self.write_smbus_addr();
        let led = self.hv_phy_sc(HV_LED_CONFIG, Some(self.read(E1000_LEDCTL) as u16));
        let mut done = 0;
        for &(page, reg, data) in &writes {
            if self.hv_phy_sc((page, reg as u32), Some(data)).is_none() {
                break;
            }
            done += 1;
        }
        self.release_swflag();
        format!(
            "NVM extended configuration: {} of {} PHY register write(s) done{}{}",
            done,
            writes.len(),
            if smb.is_none() { ", SMBus address not written" } else { "" },
            if led.is_none() { ", LED configuration not written" } else { "" }
        )
    }
    // w30-n end

    /// After the set-up: e1000_oem_bits_config_ich8lan for D0: the PHY's gigabit-disable and
    /// LPLU bits (HV_OEM_BITS) from the MAC's PHY_CTRL. As there only when the PHY's
    /// configuration is software's (FEXTNVM.SW_CONFIG); review 1: never with management
    /// firmware running or PHY resets blocked (then nothing is written and no negotiation
    /// restarted). Written only when the bits differ. Returns a summary.
    fn pch_oem_bits(&self) -> alloc::string::String {
        let pc = self.read(E1000_PHY_CTRL);
        let fwsm = self.read(REG_FWSM);
        if fwsm & FWSM_FW_VALID != 0 {
            return alloc::format!("PHY_CTRL {:#x}, OEM bits left to the management firmware", pc);
        }
        if fwsm & FWSM_RSPCIPHY == 0 {
            return alloc::format!("PHY_CTRL {:#x}, OEM bits not written (PHY resets blocked)", pc);
        }
        if self.read(E1000_FEXTNVM) & E1000_FEXTNVM_SW_CONFIG_ICH8M == 0 {
            return alloc::format!("PHY_CTRL {:#x}, OEM bits the hardware's (no SW_CONFIG)", pc);
        }
        if !self.acquire_swflag() {
            return alloc::format!("PHY_CTRL {:#x}", pc);
        }
        let mut want = 0;
        if pc & E1000_PHY_CTRL_GBE_DISABLE != 0 {
            want |= HV_OEM_BITS_GBE_DIS;
        }
        if pc & E1000_PHY_CTRL_D0A_LPLU != 0 {
            want |= HV_OEM_BITS_LPLU;
        }
        let oem = self.hv_phy(HV_OEM_BITS, None);
        let mut wrote = false;
        if let Some(v) = oem {
            if v & (HV_OEM_BITS_GBE_DIS | HV_OEM_BITS_LPLU) != want {
                self.hv_phy(HV_OEM_BITS, Some((v & !(HV_OEM_BITS_GBE_DIS | HV_OEM_BITS_LPLU)) | want | HV_OEM_BITS_RESTART_AN));
                wrote = true;
            }
        }
        self.release_swflag();
        alloc::format!("PHY_CTRL {:#x}, OEM bits {}{}", pc, oem.map_or(alloc::string::String::from("?"), |v| alloc::format!("{:#x}", v)), if wrote { " (set as PHY_CTRL asks, negotiation restarted)" } else { "" })
    }

    /// The receive side's registers in one short line (no PHY access: safe anywhere).
    fn rx_regs(&self) -> alloc::string::String {
        alloc::format!(
            "RCTL {:#x} RDBA {:#x}:{:#x} RDLEN {} RDH {} RDT {} CTRL {:#x} CTRL_EXT {:#x} STATUS {:#x}",
            self.read(REG_RCTL), self.read(REG_RDBAH), self.read(REG_RDBAL), self.read(REG_RDLEN), self.read(REG_RDH), self.read(REG_RDT), self.read(REG_CTRL), self.read(REG_CTRL_EXT), self.read(REG_STATUS)
        )
    }
    // w29-n end

    /// The `rxdead=` sleep test: the receive filter shut (no unicast match, no promiscuous,
    /// multicast or broadcast frames), with the receive unit still on, so nothing comes in
    /// while the link is up and frames go out.
    fn shut_receive_filter(&self) {
        self.write(REG_RAH0, self.read(REG_RAH0) & !(1 << 31));
        self.write(REG_RCTL, self.read(REG_RCTL) & !(RCTL_UPE | RCTL_MPE | RCTL_BAM));
        println!("[e1000-driver] test (rxdead): the receive filter is shut after this wake");
    }
    // w28-f end
}

/// Constructs a network service reply message.
///
/// # Arguments
/// * `args` - Array of 4 argument words.
///
/// # Returns
/// Formatted reply [`Message`].
/// w29-n review 3: the adapter as [`pchseq::PhyBus`] (the caller holds the PHY semaphore).
struct NicBus<'a>(&'a Nic);

impl pchseq::PhyBus for NicBus<'_> {
    fn accessible(&mut self) -> Option<u32> {
        self.0.phy_accessible_locked()
    }
    fn force_smbus(&mut self, on: bool) {
        let v = self.0.read(REG_CTRL_EXT);
        self.0.write(REG_CTRL_EXT, if on { v | CTRL_EXT_FORCE_SMBUS } else { v & !CTRL_EXT_FORCE_SMBUS });
    }
    fn sleep_ms(&mut self, ms: u64) {
        sys::sleep_ms(ms);
    }
    fn reset_blocked(&mut self) -> bool {
        self.0.reset_blocked()
    }
    fn toggle_lanphypc(&mut self) {
        self.0.toggle_lanphypc();
    }
}

fn reply(args: [u64; 4]) -> Message {
    Message::new(MSG_NET_REPLY as u64, args)
}

/// Value of a `key=<number>` argument (decimal or `0x` hex).
///
/// # Arguments
/// * `args` - Argument string list.
/// * `key` - Key name to search for.
///
/// # Returns
/// Parsed integer value if found, or `None`.
fn arg(args: &[&str], key: &str) -> Option<u64> {
    let v = args.iter().find_map(|a| a.strip_prefix(key)?.strip_prefix('='))?;
    match v.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    }
}

/// Driver entry point that configures the Intel 8254x NIC and services packet I/O requests.
///
/// # Arguments
/// * `args` - Command-line argument strings.
fn main(args: &[&str]) {
    let Some(bar0) = arg(args, "bar0") else {
        println!("[e1000-driver] no adapter given (bar0=...)");
        return;
    };
    let regs = match sys::physmap(bar0, MMIO_LEN) {
        Ok(r) => r,
        Err(e) => {
            println!("[e1000-driver] cannot map the registers at {:#x}: error {}", bar0, e);
            return;
        }
    };
    let (mem, mem_phys) = match sys::dma_alloc(DMA_LEN) {
        Ok(m) => m,
        Err(e) => {
            println!("[e1000-driver] no DMA memory: error {}", e);
            return;
        }
    };
    let model = match args.iter().find_map(|a| a.strip_prefix("model=")) {
        Some("82574") => Model::I82574,
        Some("pch") => Model::Pch,
        _ => Model::I82540,
    };
    // Test only (QEMU opt/hydra/iommu=test): accept MSG_NET_DMA_TEST
    let dma_test = arg(args, "dma_test") == Some(1);
    let dev_id = arg(args, "dev").unwrap_or(0) as u16;
    let mut nic = Nic { model, regs, mem, mem_phys, mac: [0; 6], tx_cur: 0, rx_cur: 0, irq: None, dev_id, link_bits: u32::MAX, stats: [0; 11], dropped: 0, stats_at: 0, in_long: false, watch: rxwatch::RxWatch::new(0), rxdead_test: false, reinit_due: None, rx_note: None, replug: rxwatch::Replug::default(), replug_due: false, resume_note_at: None, rx_since_wake: 0, tx_timeouts: 0, flash: core::ptr::null_mut(), nvm: None, lcd_load: arg(args, "lcdcfg") == Some(1) };
    // w30-n: the PCH's flash registers (BAR1: the NVM, for e1000_sw_lcd_config_ich8lan)
    if model == Model::Pch {
        if let Some(bar1) = arg(args, "bar1") {
            match sys::physmap(bar1, FLASH_LEN) {
                Ok(p) => {
                    nic.flash = p;
                    nic.nvm = pchnvm::Nvm::init(&mut FlashRegs(p));
                    let bank = nic.nvm.map(|n| n.bank(&mut FlashRegs(p)));
                    println!(
                        "[e1000-driver] NVM flash (BAR1): {}; FEXTNVM.SW_CONFIG {}, extended configuration {} entr(ies){}",
                        match (nic.nvm, bank) {
                            (Some(n), Some(Some(b))) => alloc::format!("GbE region at {:#x}, {} words a bank, bank {} valid", n.base, n.bank_words, b),
                            (Some(n), _) => alloc::format!("GbE region at {:#x}, no valid bank", n.base),
                            (None, _) => alloc::string::String::from("no GbE region (GFPREG)"),
                        },
                        if nic.read(E1000_FEXTNVM) & E1000_FEXTNVM_SW_CONFIG_ICH8M != 0 { "on" } else { "off" },
                        (nic.read(E1000_EXTCNF_SIZE) & E1000_EXTCNF_SIZE_EXT_PCIE_LENGTH_MASK) >> E1000_EXTCNF_SIZE_EXT_PCIE_LENGTH_SHIFT,
                        if nic.lcd_load { ", loaded after PHY resets (e1000lcd=on)" } else { "" }
                    );
                }
                Err(e) => println!("[e1000-driver] cannot map the flash registers at {:#x}: error {}", bar1, e),
            }
        }
    }
    nic.init();
    nic.watch = rxwatch::RxWatch::new(sys::uptime_ticks()); // w28-f
    if let Some(irq) = arg(args, "irq") {
        nic.enable_interrupts(irq as u8);
    }
    let mut server = match Server::register(ENDPOINT_NET_DEV) {
        Ok(s) => s,
        Err(e) => {
            println!("[e1000-driver] cannot register on endpoint {:#x}: error {}", ENDPOINT_NET_DEV, e);
            return;
        }
    };
    let m = nic.mac;
    println!(
        "[e1000-driver] {}: MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, link {}, {}",
        nic.model.name(),
        m[0], m[1], m[2], m[3], m[4], m[5],
        if nic.link_up() { "up" } else { "down" },
        match nic.irq {
            Some(i) if i >= 16 => "MSI interrupt",
            Some(_) => "interrupt line",
            None => "polled",
        }
    );
    let mut asleep = false; // w26-p: suspended for a sleep (S3)
    server.serve_after(|srv, msg| {
    // w28-f review 1: after each reply: a re-init the watchdog asked for
    if msg.label == hydra_rt::SERVE_AFTER {
        nic.reinit_pending();
        return reply([0; 4]);
    }
    // w26-p: the sleep's messages; any other request first brings a suspended adapter back
    if let Some(r) = power_msg(&mut asleep, &mut nic, msg) {
        return r;
    }
    match msg.label as u32 {
        MSG_NET_TRANSMIT => {
            let len = msg.args[0] as usize;
            if len == 0 || len > BUF.min(WINDOW_SIZE) {
                return reply([EINVAL as u64, 0, 0, 0]);
            }
            let r = match nic.transmit(&srv.window()[..len]) {
                Ok(()) => reply([0, len as u64, 0, 0]),
                Err(_) => reply([EIO as u64, 0, 0, 0]),
            };
            nic.rx_check(); // w28-f
            r
        }
        MSG_NET_TRANSMIT_BATCH => {
            // Frames as MSG_NET_RECEIVE returns them: a 16-bit length, then the frame
            let count = msg.args[0] as usize;
            let (mut at, mut sent) = (0usize, 0u64);
            for _ in 0..count {
                let w = srv.window();
                if at + 2 > WINDOW_SIZE {
                    return reply([EINVAL as u64, sent, 0, 0]);
                }
                let len = u16::from_le_bytes([w[at], w[at + 1]]) as usize;
                if len == 0 || len > BUF || at + 2 + len > WINDOW_SIZE {
                    return reply([EINVAL as u64, sent, 0, 0]);
                }
                if nic.transmit(&w[at + 2..at + 2 + len]).is_err() {
                    nic.rx_check(); // w29-n: a stalled transmit is a check too
                    return reply([EIO as u64, sent, 0, 0]);
                }
                at += 2 + len;
                sent += 1;
            }
            nic.rx_check(); // w28-f
            reply([0, sent, 0, 0])
        }
        MSG_NET_RECEIVE => {
            let n = nic.receive(srv.window());
            reply([0, n as u64, 0, 0])
        }
        MSG_NET_GET_MAC => {
            let m = nic.mac;
            reply([0, u32::from_le_bytes([m[0], m[1], m[2], m[3]]) as u64, u16::from_le_bytes([m[4], m[5]]) as u64, 0])
        }
        MSG_NET_GET_STATUS => {
            nic.link_check(); // wave11 GH
            nic.log_stats(false);
            nic.rx_check(); // w28-f
            let d = unsafe { nic.rx_desc(nic.rx_cur).read_volatile() };
            reply([0, nic.link_up() as u64, nic.read(REG_RDH) as u64 | (nic.read(REG_RDT) as u64) << 16, nic.rx_cur as u64 | (d.status as u64) << 16 | (d.length as u64) << 32 | (d.css_or_errors as u64) << 48])
        }
        MSG_NET_DMA_TEST if dma_test => {
            println!("[e1000-driver] DMA test: pointing a transmit descriptor at {:#x}", msg.args[0]);
            match nic.rogue_dma(msg.args[0]) {
                Ok(()) => reply([0, 0, 0, 0]),
                Err(_) => reply([EIO as u64, 0, 0, 0]),
            }
        }
        _ => reply([(-38i64) as u64, 0, 0, 0]),
    }
    })
}

// w26-p begin: sleep (suspend to RAM), docs/sleep-power.md
/// `MSG_POWER_SUSPEND`: interrupts masked, receive and transmit off (no DMA).
/// `MSG_POWER_RESUME`: the adapter reset and set up again as at the start, its interrupt
/// causes on again (the line stays registered; MSI comes back with the PCI configuration).
/// Another request while suspended resumes first once the machine is back (the phase is
/// past suspending); w28-f: while it is still going to sleep (or asleep) the request is
/// answered at once without the adapter ([`asleep_reply`]). It used to wait for the wake
/// (`power_wait`): a status request net-server made inside a hand-off call then held every
/// other task for the call's 5 s, twice, on the NUC (to sleep in 11 s). None: not a sleep
/// message.
fn power_msg(asleep: &mut bool, nic: &mut Nic, msg: &Message) -> Option<Message> {
    let preply = |s: i64| Message::new(MSG_POWER_REPLY as u64, [s as u64, 0, 0, 0]);
    match msg.label as u32 {
        MSG_POWER_SUSPEND => {
            if msg.args[0] == 1 {
                println!("[e1000-driver] suspend refused (the sleep's test switch)");
                return Some(preply(-16));
            }
            if !*asleep {
                nic.sample_stats(); // w28-f: the counters, before S3 clears them
                nic.write(REG_IMC, 0xFFFF_FFFF);
                nic.write(REG_RCTL, 0);
                nic.write(REG_TCTL, 0);
                nic.read(REG_STATUS);
                sys::sleep_ms(2);
                nic.read(REG_ICR);
                *asleep = true;
            }
            nic.rxdead_test = msg.args[0] == 3; // w28-f: the `rxdead=` test
            Some(preply(0))
        }
        MSG_POWER_RESUME => {
            if *asleep {
                wake(nic);
            }
            *asleep = false;
            Some(preply(0))
        }
        _ => {
            if *asleep {
                if sys::power_state().0 == POWER_PHASE_SUSPENDING {
                    return Some(asleep_reply(nic, msg));
                }
                wake(nic);
                *asleep = false;
            }
            None
        }
    }
}

/// w28-f: the answer to request `msg` while the adapter is suspended and the machine not
/// back yet: no frames, its MAC; the status and sending are refused (`EAGAIN`: net-server
/// keeps the link state it knew, so a sleep is no carrier change).
fn asleep_reply(nic: &Nic, msg: &Message) -> Message {
    match msg.label as u32 {
        MSG_NET_RECEIVE => reply([0, 0, 0, 0]),
        MSG_NET_GET_MAC => {
            let m = nic.mac;
            reply([0, u32::from_le_bytes([m[0], m[1], m[2], m[3]]) as u64, u16::from_le_bytes([m[4], m[5]]) as u64, 0])
        }
        _ => reply([EAGAIN as u64, 0, 0, 0]),
    }
}

/// Sets the adapter up again after a sleep.
fn wake(nic: &mut Nic) {
    nic.sample_stats(); // w28-f (a sleep without S3 keeps them)
    // w29-n: the PCH resume sequence first (the MAC-PHY interconnect out of ULP/SMBus)
    let pch = if nic.model == Model::Pch { Some(nic.pch_resume()) } else { None };
    nic.tx_cur = 0;
    nic.rx_cur = 0;
    nic.link_bits = u32::MAX;
    nic.init();
    let oem = if nic.model == Model::Pch { Some(nic.pch_oem_bits()) } else { None };
    if nic.irq.is_some() {
        nic.write(REG_RDTR, 0);
        nic.read(REG_ICR);
        nic.write(REG_IMS, INT_CAUSES);
    }
    println!("[e1000-driver] resumed: link {}", if nic.link_up() { "up" } else { "down" });
    // w29-n: what the resume did and the receive side's registers, at once and 10 s later
    if let (Some(p), Some(o)) = (&pch, &oem) {
        println!("[e1000-driver] resume (PCH): {}; {}", p, o);
    }
    println!("[e1000-driver] resume: {}", nic.rx_regs());
    nic.replug.wake();
    nic.rx_since_wake = 0;
    nic.resume_note_at = Some(sys::uptime_ticks() + 10 * rxwatch::HZ);
    // w28-f: the watchdog's clock starts again; the `rxdead=` test shuts the filter now
    if core::mem::take(&mut nic.rxdead_test) {
        nic.shut_receive_filter();
    }
    nic.watch.restart(sys::uptime_ticks(), nic.read(REG_RDH));
}
// w26-p end
