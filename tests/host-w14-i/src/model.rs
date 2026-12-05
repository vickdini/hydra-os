//! A register model of the Haswell display for the probe's tests: plain registers that
//! read back what was written (or what the test preset), a GMBUS controller with I2C
//! devices behind its pin pairs, DisplayPort AUX channels with sinks (DPCD + EDID over
//! I2C-over-AUX), PCI configuration space and physical memory (the OpRegion).
//! Every MMIO write is logged, so tests can check the probe wrote only where it may.

use crate::igfx_probe::*;
use std::collections::HashMap;

/// A DisplayPort sink on an AUX channel.
#[derive(Clone, Default)]
pub struct Sink {
    /// DPCD bytes by address.
    pub dpcd: HashMap<u32, u8>,
    /// The EDID behind I2C address 0x50.
    pub edid: Vec<u8>,
    /// DEFER replies to give before answering (each request).
    pub defers: u32,
    /// The I2C offset pointer.
    ptr: usize,
    /// Refuses native writes.
    pub read_only: bool,
    /// Native writes seen (address, bytes).
    pub writes: Vec<(u32, Vec<u8>)>,
}

#[derive(Default)]
pub struct Model {
    pub regs: HashMap<u32, u32>,
    pub cfg: HashMap<(u8, u8, u8), u32>,
    pub mem: HashMap<u64, u8>,
    /// EDIDs on GMBUS pin pairs.
    pub ddc: HashMap<u32, Vec<u8>>,
    /// Sinks on AUX channels (by control register).
    pub sinks: HashMap<u32, Sink>,
    pub now: u64,
    pub writes: Vec<(u32, u32)>,
    // GMBUS transfer state
    gm_data: Vec<u8>,
    gm_pos: usize,
    gm_nak: bool,
    gm_active: bool,
    gm_inuse: bool,
    /// Frame counters advance on every read of them (a running pipe).
    pub running_counters: Vec<u32>,
}

impl Model {
    pub fn new() -> Self {
        let mut m = Self::default();
        // 00:02.0 Haswell ULT GT3 (8086:0a26), class 030000 rev 09
        m.cfg.insert((0, 2, 0), 0x0A26_8086);
        m.cfg.insert((0, 2, 8), 0x0300_0009);
        m.cfg.insert((0, 2, 0x10), 0xF780_0004);
        m.cfg.insert((0, 2, 0x14), 0);
        m.cfg.insert((0, 2, 0x18), 0xE000_000C);
        m.cfg.insert((0, 2, 0x1C), 0);
        m.cfg.insert((0, 2, 0x50), 0x0000_0211);
        m.cfg.insert((0, 2, 0x5C), 0xBB80_0001);
        m
    }

    pub fn set_opregion(&mut self, pa: u64, vbt: &[u8]) {
        self.cfg.insert((0, 2, CFG_ASLS), pa as u32);
        let mut r = vec![0u8; 8192];
        r[..16].copy_from_slice(b"IntelGraphicsMem");
        r[0x10..0x14].copy_from_slice(&8u32.to_le_bytes());
        r[0x14..0x18].copy_from_slice(&0x0200_0000u32.to_le_bytes());
        r[0x58..0x5C].copy_from_slice(&0x1Du32.to_le_bytes());
        r[0x400..0x400 + vbt.len()].copy_from_slice(vbt);
        for (i, b) in r.iter().enumerate() {
            self.mem.insert(pa + i as u64, *b);
        }
    }

    pub fn reg(&self, off: u32) -> u32 {
        *self.regs.get(&off).unwrap_or(&0)
    }

    fn gmbus_cmd(&mut self, v: u32) {
        if v & GMBUS1_SW_CLR_INT != 0 {
            self.gm_nak = false;
            self.gm_active = false;
            return;
        }
        if v & GMBUS1_SW_RDY == 0 {
            return;
        }
        if v & GMBUS1_CYCLE_STOP != 0 {
            self.gm_active = false;
            return;
        }
        let pin = self.reg(GMBUS0) & 7;
        let addr = ((v >> 1) & 0x7F) as u8;
        let len = ((v >> 16) & 0x1FF) as usize;
        let index = ((v >> 8) & 0xFF) as usize;
        self.gm_active = true;
        self.gm_pos = 0;
        match (addr, self.ddc.get(&pin)) {
            (0x50, Some(e)) if v & GMBUS1_READ != 0 => {
                let mut d = vec![0u8; len];
                for (i, b) in d.iter_mut().enumerate() {
                    *b = *e.get(index + i).unwrap_or(&0xFF);
                }
                self.gm_data = d;
                self.gm_nak = false;
            }
            _ => {
                self.gm_data.clear();
                self.gm_nak = true;
            }
        }
    }

    fn gmbus_status(&mut self) -> u32 {
        let mut s = 0;
        if self.gm_inuse {
            s |= GMBUS2_INUSE;
        }
        self.gm_inuse = true;
        if self.gm_active {
            s |= GMBUS2_ACTIVE;
            if self.gm_nak {
                s |= GMBUS2_NAK;
            } else if self.gm_pos < self.gm_data.len() {
                s |= GMBUS2_HW_RDY;
            } else {
                s |= GMBUS2_HW_WAIT;
            }
        }
        s
    }

    fn aux_send(&mut self, ctl: u32, v: u32) {
        let size = ((v >> AUX_SIZE_SHIFT) & 0x1F) as usize;
        let mut regs = [0u32; 5];
        for (i, r) in regs.iter_mut().enumerate() {
            *r = self.reg(ctl + 4 + 4 * i as u32);
        }
        let mut msg = [0u8; 20];
        aux_unpack(&regs, size, &mut msg);
        let msg = &msg[..size];
        let Some(sink) = self.sinks.get_mut(&ctl) else {
            self.regs.insert(ctl, AUX_DONE | AUX_TIME_OUT_ERROR);
            return;
        };
        let mut reply: Vec<u8>;
        if sink.defers > 0 {
            sink.defers -= 1;
            reply = vec![0x20];
        } else {
            let req = msg[0] >> 4;
            let addr = ((msg[0] as u32 & 0xF) << 16) | ((msg[1] as u32) << 8) | msg[2] as u32;
            match req {
                0x9 => {
                    let len = msg[3] as u32 + 1;
                    reply = vec![0];
                    for i in 0..len {
                        reply.push(*sink.dpcd.get(&(addr + i)).unwrap_or(&0));
                    }
                }
                0x8 => {
                    // native writes: stored (link training), or NACK when the sink is read-only
                    if sink.read_only {
                        reply = vec![0x10];
                    } else {
                        let len = msg[3] as usize + 1;
                        for i in 0..len {
                            if let Some(b) = msg.get(4 + i) {
                                sink.dpcd.insert(addr + i as u32, *b);
                            }
                        }
                        sink.writes.push((addr, msg[4..].to_vec()));
                        reply = vec![0];
                    }
                }
                0x4 | 0x0 if addr == 0x50 => {
                    if size > 4 {
                        sink.ptr = msg[4] as usize;
                    }
                    reply = vec![0];
                }
                0x5 | 0x1 if addr == 0x50 => {
                    reply = vec![0];
                    if size > 3 {
                        let len = msg[3] as usize + 1;
                        for _ in 0..len {
                            reply.push(*sink.edid.get(sink.ptr).unwrap_or(&0xFF));
                            sink.ptr += 1;
                        }
                    }
                }
                _ => reply = vec![0x40], // I2C NACK
            }
        }
        let packed = aux_pack(&reply);
        for (i, d) in packed.iter().enumerate() {
            self.regs.insert(ctl + 4 + 4 * i as u32, *d);
        }
        self.regs.insert(ctl, AUX_DONE | ((reply.len() as u32) << AUX_SIZE_SHIFT));
    }
}

impl Hw for Model {
    fn cfg_r32(&mut self, dev: u8, func: u8, off: u8) -> u32 {
        let _ = func;
        *self.cfg.get(&(0, dev, off)).unwrap_or(&if dev == 2 || dev == 0 || dev == 31 { 0 } else { 0xFFFF_FFFF })
    }
    fn mmio_r32(&mut self, off: u32) -> u32 {
        if off == GMBUS2 {
            return self.gmbus_status();
        }
        if off == GMBUS3 {
            let mut v = 0u32;
            for k in 0..4 {
                if self.gm_pos < self.gm_data.len() {
                    v |= (self.gm_data[self.gm_pos] as u32) << (8 * k);
                    self.gm_pos += 1;
                }
            }
            return v;
        }
        if let Some(i) = [0x70040u32, 0x71040, 0x72040].iter().position(|r| *r == off) {
            if self.running_counters.contains(&(i as u32)) {
                let v = self.reg(off).wrapping_add(6);
                self.regs.insert(off, v);
                return v;
            }
        }
        self.reg(off)
    }
    fn mmio_w32(&mut self, off: u32, v: u32) {
        self.writes.push((off, v));
        if off == GMBUS1 {
            self.gmbus_cmd(v);
            return;
        }
        if off == GMBUS2 {
            if v & GMBUS2_INUSE != 0 {
                self.gm_inuse = false;
            }
            return;
        }
        if let Some((_, ctl)) = AUX_CHANNELS.iter().find(|(_, c)| *c == off) {
            if v & AUX_SEND_BUSY != 0 {
                self.aux_send(*ctl, v);
            } else {
                // Status bits are write-1-to-clear
                let cur = self.reg(off);
                self.regs.insert(off, cur & !(v & (AUX_DONE | AUX_TIME_OUT_ERROR | AUX_RECEIVE_ERROR)));
            }
            return;
        }
        // Pipes and the power well: their state follows their request at once
        if [0x70008u32, 0x71008, 0x72008, 0x7F008].contains(&off) {
            let v = if v & (1 << 31) != 0 { v | (1 << 30) } else { v & !(1 << 30) };
            self.regs.insert(off, v);
            return;
        }
        if off == 0x45404 {
            let v = if v & (1 << 31) != 0 { v | (1 << 30) } else { v & !(1 << 30) };
            self.regs.insert(off, v);
            return;
        }
        // DDI buffers: idle when disabled
        if (0x64000..0x64500).contains(&off) && off & 0xFF == 0 {
            let v = if v & (1 << 31) != 0 { v & !(1 << 7) } else { v | (1 << 7) };
            self.regs.insert(off, v);
            return;
        }
        self.regs.insert(off, v);
    }
    fn phys_r8(&mut self, pa: u64) -> Option<u8> {
        if pa >= 4 << 30 {
            return None;
        }
        Some(*self.mem.get(&pa).unwrap_or(&0))
    }
    fn now_us(&mut self) -> u64 {
        self.now += 1;
        self.now
    }
    fn delay_us(&mut self, us: u64) {
        self.now += us;
    }
}

/// A valid 128-byte EDID (header, a name, checksum) with `ext` extension blocks announced.
pub fn edid(ext: u8, tag: u8) -> Vec<u8> {
    let mut e = vec![0u8; 128];
    e[..8].copy_from_slice(&[0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0]);
    e[8] = tag;
    e[126] = ext;
    let sum = e.iter().fold(0u8, |a, x| a.wrapping_add(*x));
    e[127] = 0u8.wrapping_sub(sum);
    if ext > 0 {
        let mut b = vec![0u8; 128];
        b[0] = 0x02;
        b[1] = tag;
        let s = b.iter().fold(0u8, |a, x| a.wrapping_add(*x));
        b[127] = 0u8.wrapping_sub(s);
        e.extend_from_slice(&b);
    }
    e
}
