//! The chip's firmware: the file, its check and its download.
//!
//! The firmware is Realtek's `rtw88/rtw8821c_fw.bin` from linux-firmware (Ubuntu's package
//! `linux-firmware-realtek` installs it zstd-compressed as
//! `/usr/lib/firmware/rtw88/rtw8821c_fw.bin.zst`). Hydra does not ship it: the kernel reads it
//! from the pool's Ubuntu root for this driver (`SYS_FIRMWARE`). It is used only if its
//! SHA-256 (of the decompressed file) is one of [`KNOWN`].
//!
//! The header layout, the size check and the download (`__rtw_download_firmware` and its
//! helpers in Linux's `mac.c`, `rtw_fw_write_data_rsvd_page` in `fw.c`) are ported under
//! the BSD-3-Clause licence (see `THIRD-PARTY.md`). The download goes through the chip's
//! reserved TX pages: each chunk (at most 4 KiB) is sent as a "beacon" packet on the bulk OUT
//! endpoint of the high queue, then the chip's DDMA engine copies it from the TX buffer into
//! the CPU's instruction or data memory, checksumming as it goes. No byte goes on the air.

use alloc::vec;
use alloc::vec::Vec;

use crate::hw::{Bus, Error, Hw, Res};
use crate::regs::*;
use crate::txdesc;

/// The firmware's name below `lib/firmware`.
pub const NAME: &str = "rtw88/rtw8821c_fw.bin";

/// SHA-256 of the firmware files taken (decompressed), with their origin.
/// (Add a line when Ubuntu ships another build: the hash of the decompressed file, as
/// `sha256sum` prints it after `zstd -d`.)
pub const KNOWN: &[([u8; 32], &str)] = &[(
    // linux-firmware 20260319.git217ca6e4 (Ubuntu 26.04 linux-firmware-realtek
    // 20260319.git217ca6e4-0ubuntu1): firmware v24.11.0 of 2022-01-10, 139472 bytes
    hex32("2ef409bc418549fcf294061dd0cae1fc22fd9da79b60524950b25de18732f3f0"),
    "rtw8821c_fw.bin v24.11.0 (linux-firmware 20260319)",
)];

/// 64 hex digits as 32 bytes (compile time).
pub const fn hex32(s: &str) -> [u8; 32] {
    let b = s.as_bytes();
    assert!(b.len() == 64);
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        out[i] = (nib(b[2 * i]) << 4) | nib(b[2 * i + 1]);
        i += 1;
    }
    out
}

const fn nib(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        b'A'..=b'F' => c - b'A' + 10,
        _ => panic!("not a hex digit"),
    }
}

/// The origin of a known firmware file, by its hash.
pub fn known(hash: &[u8; 32]) -> Option<&'static str> {
    KNOWN.iter().find(|k| &k.0 == hash).map(|k| k.1)
}

/// The largest firmware file accepted (the 8821C's is about 140 KiB).
pub const MAX_SIZE: usize = 512 * 1024;

/// A zstd frame's magic number.
const ZSTD_MAGIC: [u8; 4] = [0x28, 0xB5, 0x2F, 0xFD];

/// The firmware file's bytes: `data` itself, or decompressed if it is zstd (`.zst`).
pub fn unpack(data: &[u8]) -> Result<Vec<u8>, &'static str> {
    if !data.starts_with(&ZSTD_MAGIC) {
        if data.len() > MAX_SIZE {
            return Err("the firmware file is too large");
        }
        return Ok(data.to_vec());
    }
    zstd_check(data)?;
    let mut out = vec![0u8; MAX_SIZE];
    let n = ruzstd::FrameDecoder::new().decode_all(data, &mut out).map_err(|_| "the firmware file does not decompress (zstd)")?;
    out.truncate(n);
    Ok(out)
}

/// The largest compressed firmware file decoded (the real one is 54 KB).
pub const MAX_COMPRESSED: usize = 320 * 1024;
/// The largest zstd window accepted (a frame header may ask for up to 3.75 TiB; the
/// decoder allocates what the header asks for).
pub const MAX_WINDOW: u64 = 4 * 1024 * 1024;

/// Review 1 L3: the zstd file's frames are walked before the decoder sees them: each frame's
/// window (or content size, for a single-segment frame) at most [`MAX_WINDOW`], no
/// dictionary, the blocks inside the file, at most [`MAX_COMPRESSED`] bytes in all.
pub fn zstd_check(data: &[u8]) -> Result<(), &'static str> {
    const BAD: &str = "the firmware file is not a zstd file Hydra decodes";
    if data.len() > MAX_COMPRESSED {
        return Err("the compressed firmware file is too large");
    }
    let mut pos = 0usize;
    let mut frames = 0;
    while pos < data.len() {
        let magic = u32::from_le_bytes(data.get(pos..pos + 4).ok_or(BAD)?.try_into().unwrap());
        pos += 4;
        if magic & 0xFFFF_FFF0 == 0x184D_2A50 {
            // a skippable frame
            let n = u32::from_le_bytes(data.get(pos..pos + 4).ok_or(BAD)?.try_into().unwrap()) as usize;
            pos = pos.checked_add(4 + n).filter(|&p| p <= data.len()).ok_or(BAD)?;
            continue;
        }
        if magic != u32::from_le_bytes(ZSTD_MAGIC) {
            return Err(BAD);
        }
        frames += 1;
        let fhd = *data.get(pos).ok_or(BAD)?;
        pos += 1;
        let single = fhd & 0x20 != 0;
        if fhd & 0x08 != 0 || fhd & 0x03 != 0 {
            return Err(BAD); // reserved bit, or a dictionary
        }
        let window = if single {
            0
        } else {
            let wd = *data.get(pos).ok_or(BAD)?;
            pos += 1;
            let base = 1u64 << (10 + (wd >> 3));
            base + (base / 8) * (wd & 7) as u64
        };
        let fcs_len = match fhd >> 6 {
            0 => single as usize,
            1 => 2,
            2 => 4,
            _ => 8,
        };
        let f = data.get(pos..pos + fcs_len).ok_or(BAD)?;
        pos += fcs_len;
        let mut b = [0u8; 8];
        b[..fcs_len].copy_from_slice(f);
        let fcs = u64::from_le_bytes(b) + if fcs_len == 2 { 256 } else { 0 };
        if window > MAX_WINDOW || (single && fcs > MAX_WINDOW) || (fcs_len > 0 && fcs > MAX_SIZE as u64) {
            return Err("the firmware file asks for too much memory (zstd window)");
        }
        loop {
            let h = data.get(pos..pos + 3).ok_or(BAD)?;
            pos += 3;
            let h = h[0] as u32 | (h[1] as u32) << 8 | (h[2] as u32) << 16;
            let size = (h >> 3) as usize;
            let body = match (h >> 1) & 3 {
                0 | 2 => size, // raw, compressed
                1 => 1,        // RLE
                _ => return Err(BAD),
            };
            if body > 128 * 1024 {
                return Err(BAD);
            }
            pos = pos.checked_add(body).filter(|&p| p <= data.len()).ok_or(BAD)?;
            if h & 1 != 0 {
                break;
            }
        }
        if fhd & 0x04 != 0 {
            pos = pos.checked_add(4).filter(|&p| p <= data.len()).ok_or(BAD)?;
        }
    }
    if frames == 0 {
        return Err(BAD);
    }
    Ok(())
}

/// `FW_HDR_SIZE`, `FW_HDR_CHKSUM_SIZE`.
pub const HDR_SIZE: usize = 64;
pub const CHKSUM_SIZE: u32 = 8;

/// The header fields used (`struct rtw_fw_hdr`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub signature: u16,
    pub version: u16,
    pub subversion: u8,
    pub subindex: u8,
    pub feature: u32,
    pub date: (u16, u8, u8),
    pub mem_usage: u8,
    pub h2c_fmt_ver: u16,
    pub dmem_addr: u32,
    pub dmem_size: u32,
    pub imem_size: u32,
    pub emem_size: u32,
    pub emem_addr: u32,
    pub imem_addr: u32,
}

impl Header {
    /// The parts' sizes with their checksums: `(dmem, imem, emem)`.
    pub fn sizes(&self) -> (u32, u32, u32) {
        let emem = if self.mem_usage & (1 << 4) != 0 { self.emem_size } else { 0 };
        (
            self.dmem_size.saturating_add(CHKSUM_SIZE),
            self.imem_size.saturating_add(CHKSUM_SIZE),
            if emem != 0 { emem.saturating_add(CHKSUM_SIZE) } else { 0 },
        )
    }
}

fn le16(d: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([d[o], d[o + 1]])
}
fn le32(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}

/// The header of firmware `data`, if its parts add up to the file's size exactly
/// (`check_firmware_size`).
pub fn header(data: &[u8]) -> Option<Header> {
    if data.len() < HDR_SIZE {
        return None;
    }
    let h = Header {
        signature: le16(data, 0),
        version: le16(data, 4),
        subversion: data[6],
        subindex: data[7],
        feature: le32(data, 0x0c),
        date: (le16(data, 0x14), data[0x10], data[0x11]),
        mem_usage: data[0x18],
        h2c_fmt_ver: le16(data, 0x1c),
        dmem_addr: le32(data, 0x20),
        dmem_size: le32(data, 0x24),
        imem_size: le32(data, 0x30),
        emem_size: le32(data, 0x34),
        emem_addr: le32(data, 0x38),
        imem_addr: le32(data, 0x3c),
    };
    let (d, i, e) = h.sizes();
    let total = (HDR_SIZE as u64) + d as u64 + i as u64 + e as u64;
    (total == data.len() as u64).then_some(h)
}

/// Downloads firmware `data` (whose [`header`] is `h`) into the chip's CPU and starts it
/// (`__rtw_download_firmware`). `rsvd_boundary` is the reserved-page boundary known so far
/// (0 before the MAC was configured, as in Linux at both downloads), `hi_pipe` the bulk OUT
/// pipe of the high queue.
pub fn download<B: Bus>(hw: &mut Hw<B>, data: &[u8], h: &Header, rsvd_boundary: u16, hi_pipe: usize) -> Res<()> {
    // LTE coexistence register 0x38 is kept across the download
    let lte = hw.ltecoex_read(0x38)?;
    // the WLAN CPU off
    hw.w8_clr(REG_SYS_FUNC_EN + 1, BIT_FEN_CPUEN as u8)?;
    hw.w8_clr(REG_RSV_CTRL + 1, BIT_WLMCU_IOIF as u8)?;
    let backup = backup_regs(hw)?;
    // reset the platform
    hw.w8_clr(REG_CPU_DMEM_CON + 2, (BIT_WL_PLATFORM_RST >> 16) as u8)?;
    hw.w8_clr(REG_SYS_CLK_CTRL + 1, (BIT_CPU_CLK_EN >> 8) as u8)?;
    hw.w8_set(REG_CPU_DMEM_CON + 2, (BIT_WL_PLATFORM_RST >> 16) as u8)?;
    hw.w8_set(REG_SYS_CLK_CTRL + 1, (BIT_CPU_CLK_EN >> 8) as u8)?;
    if let Err(e) = start(hw, data, h, rsvd_boundary, hi_pipe) {
        // (dlfw_fail)
        let _ = hw.w8_clr(REG_MCUFW_CTRL, BIT_MCUFWDL_EN as u8);
        let _ = hw.w8_set(REG_SYS_FUNC_EN + 1, BIT_FEN_CPUEN as u8);
        return Err(e);
    }
    for &(len, reg, val) in backup.iter() {
        match len {
            1 => hw.w8(reg, val as u8)?,
            2 => hw.w16(reg, val as u16)?,
            _ => hw.w32(reg, val)?,
        }
    }
    // end flow
    hw.w32(REG_TXDMA_STATUS, BTI_PAGE_OVF)?;
    let ctrl = hw.r16(REG_MCUFW_CTRL)?;
    if ctrl as u32 & BIT_CHECK_SUM_OK == BIT_CHECK_SUM_OK {
        hw.w16(REG_MCUFW_CTRL, ((ctrl as u32 | BIT_FW_DW_RDY) & !BIT_MCUFWDL_EN) as u16)?;
    }
    // the WLAN CPU on
    hw.w8_set(REG_RSV_CTRL + 1, BIT_WLMCU_IOIF as u8)?;
    hw.w8_set(REG_SYS_FUNC_EN + 1, BIT_FEN_CPUEN as u8)?;
    hw.ltecoex_write(0x38, lte)?;
    // validate
    if !hw.ready(REG_MCUFW_CTRL, FW_READY_MASK, FW_READY)? {
        let key = hw.r32(REG_FW_DBG7)? & FW_KEY_MASK;
        let _ = hw.w8_clr(REG_MCUFW_CTRL, BIT_MCUFWDL_EN as u8);
        let _ = hw.w8_set(REG_SYS_FUNC_EN + 1, BIT_FEN_CPUEN as u8);
        return Err(Error::new(if key == ILLEGAL_KEY_GROUP { "firmware not started: invalid key" } else { "firmware not started" }, key));
    }
    Ok(())
}

/// `download_firmware_reg_backup`: `(length, register, value)` to put back afterwards.
fn backup_regs<B: Bus>(hw: &mut Hw<B>) -> Res<[(u8, u32, u32); 6]> {
    let mut b = [(0u8, 0u32, 0u32); 6];
    // HIQ to high priority
    b[0] = (1, REG_TXDMA_PQ_MAP + 1, hw.r8(REG_TXDMA_PQ_MAP + 1)? as u32);
    hw.w8(REG_TXDMA_PQ_MAP + 1, (3u8) << 6)?; // RTW_DMA_MAPPING_HIGH << 6
    b[1] = (1, REG_CR, hw.r8(REG_CR)? as u32);
    b[2] = (4, REG_H2CQ_CSR, BIT_H2CQ_FULL);
    hw.w8(REG_CR, (BIT_HCI_TXDMA_EN | BIT_TXDMA_EN) as u8)?;
    hw.w32(REG_H2CQ_CSR, BIT_H2CQ_FULL)?;
    // high and public queue pages
    b[3] = (2, REG_FIFOPAGE_INFO_1, hw.r16(REG_FIFOPAGE_INFO_1)? as u32);
    b[4] = (4, REG_RQPN_CTRL_2, hw.r32(REG_RQPN_CTRL_2)? | BIT_LD_RQPN);
    hw.w16(REG_FIFOPAGE_INFO_1, 0x200)?;
    hw.w32(REG_RQPN_CTRL_2, b[4].2)?;
    // beacon functions off
    let bcn = hw.r8(REG_BCN_CTRL)?;
    b[5] = (1, REG_BCN_CTRL, bcn as u32);
    hw.w8(REG_BCN_CTRL, (bcn & !(BIT_EN_BCN_FUNCTION as u8)) | BIT_DIS_TSF_UDT as u8)?;
    Ok(b)
}

/// `start_download_firmware`: data memory, instruction memory, extended memory.
fn start<B: Bus>(hw: &mut Hw<B>, data: &[u8], h: &Header, rsvd_boundary: u16, hi_pipe: usize) -> Res<()> {
    let (dmem, imem, emem) = h.sizes();
    let val = (hw.r16(REG_MCUFW_CTRL)? & 0x3800) | BIT_MCUFWDL_EN as u16;
    hw.w16(REG_MCUFW_CTRL, val)?;
    let mut at = HDR_SIZE;
    for (size, addr) in [(dmem, h.dmem_addr), (imem, h.imem_addr), (emem, h.emem_addr)] {
        if size == 0 {
            continue;
        }
        let end = at + size as usize;
        to_mem(hw, data, at, end, addr & !(1 << 31), rsvd_boundary, hi_pipe)?;
        at = end;
    }
    Ok(())
}

/// `download_firmware_to_mem`: `data[from..to]` to chip memory `dst`, in 4 KiB chunks.
fn to_mem<B: Bus>(hw: &mut Hw<B>, data: &[u8], from: usize, to: usize, dst: u32, rsvd_boundary: u16, hi_pipe: usize) -> Res<()> {
    const MAX: usize = 0x1000;
    let v = hw.r32(REG_DDMA_CH0CTRL)? | BIT_DDMACH0_RESET_CHKSUM_STS;
    hw.w32(REG_DDMA_CH0CTRL, v)?;
    let mut off = 0usize;
    let mut first = true;
    while from + off < to {
        let n = (to - from - off).min(MAX);
        let chunk = &data[from + off..from + off + n];
        // (USB: a transfer of a multiple of 512 bytes gets one byte more: the next byte of
        // the file, as Linux's kmemdup of `size + 1` takes it)
        let mut pkt: Vec<u8> = chunk.to_vec();
        if (n + txdesc::SIZE) % 512 == 0 {
            pkt.push(data.get(from + off + n).copied().unwrap_or(0));
        }
        write_rsvd_page(hw, 0, &pkt, rsvd_boundary, hi_pipe)?;
        // iddma_download_firmware: from the TX buffer (after the descriptor) to memory
        if !hw.ready(REG_DDMA_CH0CTRL, BIT_DDMACH0_OWN, 0)? {
            return Err(Error::new("DDMA busy", dst + off as u32));
        }
        let mut ctrl = BIT_DDMACH0_CHKSUM_EN | BIT_DDMACH0_OWN | (n as u32 & BIT_MASK_DDMACH0_DLEN);
        if !first {
            ctrl |= BIT_DDMACH0_CHKSUM_CONT;
        }
        hw.w32(REG_DDMA_CH0SA, OCPBASE_TXBUF_88XX + txdesc::SIZE as u32)?;
        hw.w32(REG_DDMA_CH0DA, dst + off as u32)?;
        hw.w32(REG_DDMA_CH0CTRL, ctrl)?;
        if !hw.ready(REG_DDMA_CH0CTRL, BIT_DDMACH0_OWN, 0)? {
            return Err(Error::new("DDMA copy did not finish", dst + off as u32));
        }
        first = false;
        off += n;
    }
    // check_fw_checksum
    let mut fw_ctrl = hw.r8(REG_MCUFW_CTRL)?;
    let bad = hw.r32(REG_DDMA_CH0CTRL)? & BIT_DDMACH0_CHKSUM_STS != 0;
    let (dw_ok, sum_ok) = if dst < OCPBASE_DMEM_88XX { (BIT_IMEM_DW_OK, BIT_IMEM_CHKSUM_OK) } else { (BIT_DMEM_DW_OK, BIT_DMEM_CHKSUM_OK) };
    if bad {
        fw_ctrl = (fw_ctrl | dw_ok as u8) & !(sum_ok as u8);
        hw.w8(REG_MCUFW_CTRL, fw_ctrl)?;
        return Err(Error::new("firmware checksum wrong", dst));
    }
    hw.w8(REG_MCUFW_CTRL, fw_ctrl | (dw_ok | sum_ok) as u8)?;
    Ok(())
}

/// `rtw_fw_write_data_rsvd_page` (USB, 3081 CPU): `buf` with a TX descriptor to reserved
/// page `pg_addr` through the beacon queue.
pub fn write_rsvd_page<B: Bus>(hw: &mut Hw<B>, pg_addr: u16, buf: &[u8], rsvd_boundary: u16, hi_pipe: usize) -> Res<()> {
    if buf.is_empty() {
        return Err(Error::new("empty reserved page", 0));
    }
    let bcn_ctrl = hw.r8(REG_BCN_CTRL)?;
    let pg = (pg_addr as u32 & BIT_MASK_BCN_HEAD_1_V1) | BIT_BCN_VALID_V1;
    hw.w16(REG_FIFOPAGE_CTRL_2, pg as u16)?;
    let cr1 = hw.r8(REG_CR + 1)?;
    hw.w8(REG_CR + 1, cr1 | (BIT_ENSWBCN >> 8) as u8)?;
    hw.w8(REG_BCN_CTRL, (bcn_ctrl & !(BIT_EN_BCN_FUNCTION as u8)) | BIT_DIS_TSF_UDT as u8)?;
    let pkt = txdesc::rsvd_page_packet(buf);
    let mut r = hw.bus.bulk_out(hi_pipe, &pkt);
    if r.is_ok() && !hw.ready(REG_FIFOPAGE_CTRL_2, BIT_BCN_VALID_V1, 1)? {
        r = Err(Error::new("reserved page not taken (beacon valid)", pg_addr as u32));
    }
    // restore
    hw.w16(REG_FIFOPAGE_CTRL_2, (rsvd_boundary as u32 | BIT_BCN_VALID_V1) as u16)?;
    hw.w8(REG_BCN_CTRL, bcn_ctrl)?;
    hw.w8(REG_CR + 1, cr1)?;
    r
}
