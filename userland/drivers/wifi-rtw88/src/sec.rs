// w22-f begin (the whole file)
//! The chip's key table (the security CAM) for WPA2 (step W3): pairwise and group keys go
//! into CAM entries, the chip then encrypts frames whose TX descriptor asks for it
//! (`sec_type`) and decrypts received protected frames (the RX descriptor's `decrypted`).
//! Ported from Linux rtw88's `sec.c` (`rtw_sec_write_cam`, `rtw_sec_clear_cam`,
//! `rtw_sec_get_free_cam`) and `mac80211.c` (`rtw_ops_set_key`: the CAM entry of a pairwise
//! key is the first free one after the four default-key entries, a group key's entry is
//! its key ID; key types from `main.h`) under the BSD-3-Clause licence (see
//! `THIRD-PARTY.md`). The security engine itself is switched on in the start
//! (`mac::sec_engine`, `rtw_sec_enable_sec_engine`, default key search).

use crate::chip::Chip;
use crate::hw::{Bus, Error, Res};
use crate::regs::*;

/// `RTW_CAM_TKIP`, `RTW_CAM_AES` (`enum rtw_sec_key_type` of `main.h`).
pub const CAM_TKIP: u8 = 2;
pub const CAM_AES: u8 = 4;
/// The descriptor's `sec_type` for CCMP (`rtw_tx_pkt_info_update_sec`).
pub const SEC_TYPE_CCMP: u8 = 3;
/// The CAM entries: 32; the first [`RTW_SEC_DEFAULT_KEY_NUM`] are the default keys (the
/// group keys by key ID) under default key search.
pub const CAM_ENTRIES: u8 = RTW_MAX_SEC_CAM_NUM as u8;

/// The eight 32-bit words of a CAM entry as `rtw_sec_write_cam` builds them, in the order
/// it writes them (word 7 first, word 0 last: the valid bit goes in last).
pub fn cam_words(key_id: u8, key_type: u8, group: bool, addr: &[u8; 6], key: &[u8; 16]) -> [(u32, u32); 8] {
    let mut out = [(0u32, 0u32); 8];
    for (n, i) in (0..8u32).rev().enumerate() {
        let content = match i {
            0 => (key_id as u32 & 3) | (key_type as u32 & 7) << 2 | (group as u32) << 6 | 1 << 15 | (addr[0] as u32) << 16 | (addr[1] as u32) << 24,
            1 => addr[2] as u32 | (addr[3] as u32) << 8 | (addr[4] as u32) << 16 | (addr[5] as u32) << 24,
            6 | 7 => 0,
            _ => {
                let j = ((i - 2) << 2) as usize;
                u32::from_le_bytes([key[j], key[j + 1], key[j + 2], key[j + 3]])
            }
        };
        out[n] = (i, content);
    }
    out
}

impl<B: Bus> Chip<B> {
    /// `rtw_sec_write_cam`: key `key` (the first 16 bytes: the temporal key) of type
    /// `key_type` into CAM entry `idx`, for peer `addr` (broadcast for a group key).
    pub fn write_cam(&mut self, idx: u8, key_id: u8, key_type: u8, group: bool, addr: &[u8; 6], key: &[u8; 16]) -> Res<()> {
        if idx >= CAM_ENTRIES {
            return Err(Error::new("no such key table entry", idx as u32));
        }
        let base = (idx as u32) << RTW_SEC_CAM_ENTRY_SHIFT;
        let cmd = RTW_SEC_CMD_WRITE_ENABLE | RTW_SEC_CMD_POLLING;
        let mut words = cam_words(key_id, key_type, group, addr, key);
        let mut r = Ok(());
        for (i, content) in words.iter() {
            r = self.hw.w32(RTW_SEC_WRITE_REG, *content).and_then(|()| self.hw.w32(RTW_SEC_CMD_REG, cmd | (base + i)));
            if r.is_err() {
                break;
            }
        }
        // (the key words do not stay in this process's memory)
        for w in words.iter_mut() {
            unsafe { core::ptr::write_volatile(&mut w.1, 0) };
        }
        r?;
        self.cam_used |= 1 << idx;
        Ok(())
    }

    /// `rtw_sec_clear_cam`: entry `idx` invalid (word 0 written as zero).
    pub fn clear_cam(&mut self, idx: u8) -> Res<()> {
        if idx >= CAM_ENTRIES {
            return Err(Error::new("no such key table entry", idx as u32));
        }
        let base = (idx as u32) << RTW_SEC_CAM_ENTRY_SHIFT;
        self.hw.w32(RTW_SEC_WRITE_REG, 0)?;
        self.hw.w32(RTW_SEC_CMD_REG, RTW_SEC_CMD_WRITE_ENABLE | RTW_SEC_CMD_POLLING | base)?;
        self.cam_used &= !(1 << idx);
        Ok(())
    }

    /// `rtw_sec_get_free_cam` with default key search: the first free entry after the
    /// default keys.
    pub fn free_cam(&self) -> Option<u8> {
        (RTW_SEC_DEFAULT_KEY_NUM as u8..CAM_ENTRIES).find(|i| self.cam_used & (1 << i) == 0)
    }

    /// The pairwise CCMP key for the access point `bssid` (`rtw_ops_set_key` SET_KEY with
    /// a pairwise key). A new pairwise key replaces the old entry.
    pub fn set_pairwise_key(&mut self, bssid: &[u8; 6], tk: &[u8; 16]) -> Res<()> {
        let idx = match self.pairwise_cam {
            Some(i) => i,
            None => self.free_cam().ok_or(Error::new("the key table is full", 0))?,
        };
        self.write_cam(idx, 0, CAM_AES, false, bssid, tk)?;
        self.pairwise_cam = Some(idx);
        Ok(())
    }

    /// A group key (`rtw_ops_set_key` with a group key: the entry is the key ID, the address
    /// broadcast). `tkip`: a TKIP group key (its first 16 bytes; Michael is the driver's).
    pub fn set_group_key(&mut self, key_id: u8, key: &[u8; 16], tkip: bool) -> Res<()> {
        let idx = key_id & 3;
        self.write_cam(idx, key_id & 3, if tkip { CAM_TKIP } else { CAM_AES }, true, &[0xff; 6], key)
    }

    /// Every key entry this driver wrote, cleared (leaving the network).
    pub fn clear_keys(&mut self) -> Res<()> {
        let mut r = Ok(());
        for i in 0..CAM_ENTRIES {
            if self.cam_used & (1 << i) != 0 {
                let x = self.clear_cam(i);
                if r.is_ok() {
                    r = x;
                }
            }
        }
        self.pairwise_cam = None;
        r
    }
}
// w22-f end
