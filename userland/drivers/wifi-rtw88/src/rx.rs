//! The receive path: a bulk IN transfer holds one or more packets, each a 24-byte RX
//! descriptor, the PHY status ("driver info"), a shift, then the 802.11 frame with its FCS.
//! Ported from Linux's `rx.c` (`rtw_rx_query_rx_desc`), `rx.h` (the descriptor fields),
//! `usb.c` (`rtw_usb_rx_handler`: walking the packets) and `rtw8821c.c`
//! (`query_phy_status_page0/1`, `get_cck_rx_pwr`, the LNA gain tables) under the
//! BSD-3-Clause licence (see `THIRD-PARTY.md`). Every length is checked against the buffer.

/// `rx_pkt_desc_sz`.
pub const DESC_SIZE: usize = 24;
/// `PHY_STATUS_SIZE` (in 8-byte units).
pub const PHY_STATUS_UNITS: u32 = 4;
/// `IEEE80211_MAX_MPDU_LEN_VHT_11454`.
pub const MAX_MPDU: usize = 11454;
/// `FCS_LEN`.
pub const FCS_LEN: usize = 4;
/// `DESC_RATE_MAX`: rates 0..=0x53.
pub const DESC_RATE_MAX: u32 = 0x54;

/// A packet's descriptor and PHY status.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub pkt_len: usize,
    pub crc_err: bool,
    pub icv_err: bool,
    pub drv_info_sz: usize,
    pub shift: usize,
    pub phy_status: bool,
    pub decrypted: bool,
    pub is_c2h: bool,
    pub rate: u8,
    pub bw: u8,
    pub tsf_low: u32,
    /// The received power in dBm (from the PHY status), if there was one.
    pub signal: Option<i8>,
}

fn le32(b: &[u8], w: usize) -> u32 {
    u32::from_le_bytes([b[4 * w], b[4 * w + 1], b[4 * w + 2], b[4 * w + 3]])
}

/// `rtw_rx_query_rx_desc`: the descriptor at the start of `d` (at least [`DESC_SIZE`]
/// bytes). `None`: a field is out of range (Linux's -EINVAL).
pub fn query(d: &[u8]) -> Option<Stat> {
    if d.len() < DESC_SIZE {
        return None;
    }
    let (w0, w2, w3, w4, w5) = (le32(d, 0), le32(d, 2), le32(d, 3), le32(d, 4), le32(d, 5));
    let enc = (w0 >> 20) & 7;
    let swdec = w0 & (1 << 27) != 0;
    let mut s = Stat {
        pkt_len: (w0 & 0x3fff) as usize,
        crc_err: w0 & (1 << 14) != 0,
        icv_err: w0 & (1 << 15) != 0,
        drv_info_sz: ((w0 >> 16) & 0xf) as usize,
        shift: ((w0 >> 24) & 3) as usize,
        phy_status: w0 & (1 << 26) != 0,
        decrypted: !swdec && enc != 0,
        is_c2h: w2 & (1 << 28) != 0,
        rate: (w3 & 0x7f) as u8,
        bw: ((w4 >> 4) & 3) as u8,
        tsf_low: w5,
        signal: None,
    };
    if s.rate as u32 >= DESC_RATE_MAX {
        return None;
    }
    if s.drv_info_sz != 0 && s.drv_info_sz as u32 != PHY_STATUS_UNITS {
        return None;
    }
    if s.phy_status && s.drv_info_sz == 0 {
        return None;
    }
    if s.pkt_len > MAX_MPDU {
        return None;
    }
    s.drv_info_sz *= 8;
    if !s.is_c2h && s.pkt_len <= FCS_LEN {
        return None;
    }
    Some(s)
}

/// The LNA gain tables (`lna_gain_table_0` for RFE type 0, `_1` for the others).
const LNA_GAIN_0: [i8; 8] = [22, 8, -6, -22, -31, -40, -46, -52];
const LNA_GAIN_1: [i8; 16] = [10, 6, 2, -2, -6, -10, -14, -17, -20, -24, -28, -31, -34, -37, -40, -44];

/// The received power (dBm) of PHY status `p` (`query_phy_status`): page 0 (CCK) from the
/// LNA and VGA indexes, page 1 (OFDM) from PWDB.
pub fn phy_power(p: &[u8], rfe_option: u8) -> Option<i8> {
    if p.len() < 16 {
        return None;
    }
    match p[0] & 0xf {
        0 => {
            let w3 = le32(p, 3);
            let vga = ((w3 >> 8) & 0x1f) as i32;
            let lna = (((w3 >> 23) & 1) << 3 | ((w3 >> 13) & 7)) as usize;
            let gain = if rfe_option == 0 { LNA_GAIN_0.get(lna).copied() } else { LNA_GAIN_1.get(lna).copied() };
            // (an LNA index outside the table: Linux's -120)
            Some(gain.map_or(-120, |g| (g as i32 - 2 * vga).clamp(-128, 127) as i8))
        }
        1 => {
            let pwdb = ((le32(p, 0) >> 8) & 0xff) as i32;
            Some((pwdb - 110).max(-120) as i8)
        }
        _ => None,
    }
}

/// The packets of bulk IN transfer `buf` (`rtw_usb_rx_handler`): `f(stat, body)`, `body`
/// being the 802.11 frame with its FCS (or a C2H message). Packets with a bad descriptor
/// end the walk; packets that run past the transfer are dropped. Returns the packets seen.
pub fn walk(buf: &[u8], rfe_option: u8, mut f: impl FnMut(&Stat, &[u8])) -> usize {
    let mut at = 0usize;
    let mut n = 0;
    loop {
        let Some(d) = buf.get(at..) else { break };
        let Some(mut s) = query(d) else { break };
        let offset = DESC_SIZE + s.drv_info_sz + s.shift;
        let len = s.pkt_len + offset;
        if len <= d.len() && len <= DESC_SIZE + (PHY_STATUS_UNITS as usize) * 8 + MAX_MPDU {
            if !s.is_c2h && s.phy_status {
                let ps = &d[DESC_SIZE + s.shift..DESC_SIZE + s.shift + s.drv_info_sz];
                s.signal = phy_power(ps, rfe_option);
            }
            f(&s, &d[offset..len]);
            n += 1;
        }
        let next = (len + 7) & !7;
        at = match at.checked_add(next) {
            Some(x) => x,
            None => break,
        };
        if at + DESC_SIZE >= buf.len() {
            break;
        }
    }
    n
}
