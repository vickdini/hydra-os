//! The TX descriptor that heads every packet to the chip (`rtw_tx_fill_tx_desc` of Linux's
//! `tx.c`, `fill_txdesc_checksum_common` of `tx.h`), and the H2C ("host to chip") commands
//! to the firmware: the 32-byte packets of the H2C queue (`fw.h`, `fw.c`) and the 8-byte
//! mailbox commands. Ported under the BSD-3-Clause licence (see `THIRD-PARTY.md`).
//!
//! In this step the driver sends the chip only firmware chunks (reserved pages) and H2C
//! packets: data and management frames, which would go on the air, are not built.

use alloc::vec::Vec;

/// `tx_pkt_desc_sz` of the 8821C.
pub const SIZE: usize = 48;

/// Queue selectors (`enum rtw_tx_desc_queue_select`).
pub const QSEL_BEACON: u32 = 16;
pub const QSEL_HIGH: u32 = 17;
pub const QSEL_MGMT: u32 = 18;
pub const QSEL_H2C: u32 = 19;

/// The fields this driver sets.
#[derive(Clone, Copy, Debug, Default)]
pub struct Info {
    pub pkt_size: u32,
    pub offset: u32,
    pub ls: bool,
    pub qsel: u32,
}

/// A descriptor for `info` (with its checksum).
pub fn fill(info: &Info) -> [u8; SIZE] {
    let mut w = [0u32; 10];
    w[0] = (info.pkt_size & 0xffff) | (info.offset & 0xff) << 16 | (info.ls as u32) << 26;
    w[1] = (info.qsel & 0x1f) << 8 | ((info.qsel == QSEL_HIGH) as u32) << 29;
    let mut d = [0u8; SIZE];
    for (i, v) in w.iter().enumerate() {
        d[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    checksum(&mut d);
    d
}

/// `fill_txdesc_checksum_common(desc, 16)`: the XOR of the first 16 16-bit words (with the
/// checksum field zero) into word 7's low half.
pub fn checksum(d: &mut [u8; SIZE]) {
    d[28] = 0;
    d[29] = 0;
    let mut sum = 0u16;
    for i in 0..16 {
        sum ^= u16::from_le_bytes([d[2 * i], d[2 * i + 1]]);
    }
    d[28..30].copy_from_slice(&sum.to_le_bytes());
}

/// A reserved-page packet (`rtw_usb_write_data_rsvd_page`): descriptor, then `buf`.
pub fn rsvd_page_packet(buf: &[u8]) -> Vec<u8> {
    let info = Info { pkt_size: buf.len() as u32, offset: SIZE as u32, ls: true, qsel: QSEL_BEACON };
    let mut p = Vec::with_capacity(SIZE + buf.len());
    p.extend_from_slice(&fill(&info));
    p.extend_from_slice(buf);
    p
}

/// An H2C packet with its descriptor (`rtw_usb_write_data_h2c`: offset 0, as Linux).
pub fn h2c_packet(pkt: &[u8; H2C_PKT_SIZE]) -> Vec<u8> {
    let info = Info { pkt_size: H2C_PKT_SIZE as u32, offset: 0, ls: false, qsel: QSEL_H2C };
    let mut p = Vec::with_capacity(SIZE + H2C_PKT_SIZE);
    p.extend_from_slice(&fill(&info));
    p.extend_from_slice(pkt);
    p
}

/// `H2C_PKT_SIZE`, `H2C_PKT_HDR_SIZE`.
pub const H2C_PKT_SIZE: usize = 32;
pub const H2C_PKT_HDR_SIZE: u16 = 8;
/// H2C packet sub-commands.
pub const H2C_PKT_GENERAL_INFO: u16 = 0x0D;
pub const H2C_PKT_PHYDM_INFO: u16 = 0x11;

fn put(p: &mut [u8; H2C_PKT_SIZE], word: usize, mask: u32, v: u32) {
    let o = 4 * word;
    let old = u32::from_le_bytes([p[o], p[o + 1], p[o + 2], p[o + 3]]);
    let shift = mask.trailing_zeros();
    let new = (old & !mask) | ((v << shift) & mask);
    p[o..o + 4].copy_from_slice(&new.to_le_bytes());
}

/// An H2C packet's header: category 1, command 0xFF, `sub_id`, total length `len`,
/// sequence number `seq` (`rtw_h2c_pkt_set_header`, `SET_PKT_H2C_TOTAL_LEN`,
/// `FW_OFFLOAD_H2C_SET_SEQ_NUM`).
fn header(sub_id: u16, len: u16, seq: u16) -> [u8; H2C_PKT_SIZE] {
    let mut p = [0u8; H2C_PKT_SIZE];
    put(&mut p, 0, 0x7f, 0x01);
    put(&mut p, 0, 0xff00, 0xff);
    put(&mut p, 0, 0xffff_0000, sub_id as u32);
    put(&mut p, 1, 0xffff, len as u32);
    put(&mut p, 1, 0xffff_0000, seq as u32);
    p
}

/// `rtw_fw_send_general_info`: the firmware's TX buffer boundary.
pub fn general_info(seq: u16, fw_tx_boundary: u8) -> [u8; H2C_PKT_SIZE] {
    let mut p = header(H2C_PKT_GENERAL_INFO, H2C_PKT_HDR_SIZE + 4, seq);
    put(&mut p, 2, 0x00ff_0000, fw_tx_boundary as u32);
    p
}

/// `FW_RF_1T1R`, `FW_RF_2T2R`.
pub const FW_RF_1T1R: u8 = 4;
pub const FW_RF_2T2R: u8 = 2;

/// `rtw_fw_send_phydm_info`. (As Linux, the RX antenna field takes the TX antennas and the
/// other way round; for the 8821C both are path A.)
pub fn phydm_info(seq: u16, rfe: u8, rf_type: u8, cut: u8, antenna_tx: u8, antenna_rx: u8) -> [u8; H2C_PKT_SIZE] {
    let mut p = header(H2C_PKT_PHYDM_INFO, H2C_PKT_HDR_SIZE + 8, seq);
    put(&mut p, 2, 0xff, rfe as u32);
    put(&mut p, 2, 0xff00, rf_type as u32);
    put(&mut p, 2, 0x00ff_0000, cut as u32);
    put(&mut p, 2, 0x0f00_0000, antenna_tx as u32);
    put(&mut p, 2, 0xf000_0000, antenna_rx as u32);
    p
}

// w21-w begin: data and management frames, mailbox H2C commands, IQK (step W2)

/// What a frame's descriptor says (`struct rtw_tx_pkt_info`, the fields this driver sets),
/// filled as `rtw_tx_fill_tx_desc` does.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pkt {
    pub size: u32,
    /// 8-byte units of padding between the descriptor and the frame (`pkt_offset`).
    pub pkt_offset: u8,
    pub bmc: bool,
    pub mac_id: u8,
    pub qsel: u32,
    pub rate_id: u8,
    pub sec_type: u8,
    pub hw_ssn_sel: u8,
    pub use_rate: bool,
    pub dis_rate_fallback: bool,
    pub rate: u8,
    pub bw: u8,
    pub short_gi: bool,
    pub dis_qselseq: bool,
    pub en_hwseq: bool,
    pub seq: u16,
    /// w25-w: reserved pages (`rtw_tx_rsvd_page_pkt_info_update`): PS-Poll's NAV from its
    /// header (`RTW_TX_DESC_W3_NAVUSEHDR`), QoS Null's `RTW_TX_DESC_W2_BT_NULL`.
    pub nav_use_hdr: bool,
    pub bt_null: bool,
}

/// `rtw_tx_fill_tx_desc` + the 8821C's checksum, for a frame (`ls` set; `offset` the
/// descriptor plus the padding).
pub fn fill_pkt(p: &Pkt) -> [u8; SIZE] {
    let mut w = [0u32; 10];
    let offset = SIZE as u32 + 8 * p.pkt_offset as u32;
    w[0] = (p.size & 0xffff) | (offset & 0xff) << 16 | (p.bmc as u32) << 24 | 1 << 26 | (p.dis_qselseq as u32) << 31;
    w[1] = p.mac_id as u32 | (p.qsel & 0x1f) << 8 | (p.rate_id as u32 & 0x1f) << 16 | (p.sec_type as u32 & 3) << 22 | (p.pkt_offset as u32 & 0x1f) << 24 | ((p.qsel == QSEL_HIGH) as u32) << 29;
    w[2] = (p.bt_null as u32) << 23; // w25-w
    w[3] = (p.hw_ssn_sel as u32 & 3) << 6 | (p.use_rate as u32) << 8 | (p.dis_rate_fallback as u32) << 10 | (p.nav_use_hdr as u32) << 15;
    w[4] = p.rate as u32 & 0x7f;
    w[5] = (p.short_gi as u32) << 4 | (p.bw as u32 & 3) << 5;
    w[8] = (p.en_hwseq as u32) << 15;
    w[9] = (p.seq as u32 & 0xfff) << 12;
    let mut d = [0u8; SIZE];
    for (i, v) in w.iter().enumerate() {
        d[4 * i..4 * i + 4].copy_from_slice(&v.to_le_bytes());
    }
    checksum(&mut d);
    d
}

/// Rate IDs (`enum rtw_rate_id`) used here.
pub const RATEID_BGN_20M_1SS: u8 = 3;
pub const RATEID_GN_N1SS: u8 = 5;
pub const RATEID_BG: u8 = 6;
pub const RATEID_G: u8 = 7;
pub const RATEID_B_20M: u8 = 8;

/// A management frame's descriptor (`rtw_tx_mgmt_pkt_info_update`: the lowest rate of the
/// band, no fallback, hardware sequence numbers) for `len` bytes on the management queue.
pub fn mgmt_pkt(len: usize, band5: bool, bmc: bool) -> Pkt {
    Pkt {
        size: len as u32,
        bmc,
        qsel: QSEL_MGMT,
        rate_id: if band5 { RATEID_G } else { RATEID_B_20M },
        rate: if band5 { 0x04 } else { 0x00 },
        use_rate: true,
        dis_rate_fallback: true,
        dis_qselseq: true,
        en_hwseq: true,
        ..Pkt::default()
    }
}

/// A data frame's descriptor (`rtw_tx_data_pkt_info_update`): TID `tid`'s queue, the
/// station's rate ID, the firmware's rate adaptation (no fixed rate), software sequence
/// number `seq` (it is in the frame's header too).
pub fn data_pkt(len: usize, tid: u8, rate_id: u8, top_rate: u8, seq: u16) -> Pkt {
    Pkt { size: len as u32, qsel: (tid & 7) as u32, rate_id, rate: top_rate, seq, ..Pkt::default() }
}

/// A frame with its descriptor, as one bulk OUT transfer. A transfer whose length is a
/// multiple of the endpoint's packet size `mps` would need a zero-length packet after it
/// (Linux: `URB_ZERO_PACKET`), which usb-driver does not send: such a frame gets 8 bytes of
/// padding after the descriptor instead (`pkt_offset` 1, as Realtek's own USB drivers do).
pub fn packet(mut p: Pkt, frame: &[u8], mps: usize) -> Vec<u8> {
    p.size = frame.len() as u32;
    p.pkt_offset = 0;
    if mps > 0 && (SIZE + frame.len()) % mps == 0 {
        p.pkt_offset = 1;
    }
    let pad = 8 * p.pkt_offset as usize;
    let mut v = Vec::with_capacity(SIZE + pad + frame.len());
    v.extend_from_slice(&fill_pkt(&p));
    v.resize(SIZE + pad, 0);
    v.extend_from_slice(frame);
    v
}

/// An 8-byte mailbox H2C command (`rtw_fw_send_h2c_command`): `(msg, msg_ext)`.
pub type Mailbox = (u32, u32);

/// `H2C_CMD_MEDIA_STATUS_RPT` (`rtw_fw_media_status_report`).
pub fn media_status(mac_id: u8, connect: bool) -> Mailbox {
    (0x01 | (connect as u32) << 8 | (mac_id as u32) << 16, 0)
}

/// `H2C_CMD_DEFAULT_PORT` (`rtw_fw_default_port`).
pub fn default_port(port: u8, mac_id: u8) -> Mailbox {
    (0x2c | (port as u32) << 8 | (mac_id as u32) << 16, 0)
}

/// The firmware's rate adaptation for one station (`rtw_fw_send_ra_info`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RaInfo {
    pub mac_id: u8,
    pub rate_id: u8,
    pub init_ra_lv: u8,
    pub sgi: bool,
    pub bw: u8,
    pub ldpc: bool,
    pub no_update: bool,
    pub vht: u8,
    pub mask: u32,
}

/// `H2C_CMD_RA_INFO` (`disable_pt` set, as Linux).
pub fn ra_info(r: &RaInfo) -> Mailbox {
    let w0 = 0x40
        | (r.mac_id as u32) << 8
        | (r.rate_id as u32 & 0x1f) << 16
        | (r.init_ra_lv as u32 & 3) << 21
        | (r.sgi as u32) << 23
        | (r.bw as u32 & 3) << 24
        | (r.ldpc as u32) << 26
        | (r.no_update as u32) << 27
        | (r.vht as u32 & 3) << 28
        | 1 << 30;
    (w0, r.mask)
}

/// `H2C_PKT_IQK`.
pub const H2C_PKT_IQK: u16 = 0x0E;

/// `rtw_fw_do_iqk`: the firmware's IQ calibration.
pub fn iqk(seq: u16, clear: bool, segment: bool) -> [u8; H2C_PKT_SIZE] {
    let mut p = header(H2C_PKT_IQK, H2C_PKT_HDR_SIZE + 1, seq);
    put(&mut p, 2, 1, clear as u32);
    put(&mut p, 2, 2, segment as u32);
    p
}
// w21-w end
