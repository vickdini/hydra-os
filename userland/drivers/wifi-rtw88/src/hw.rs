//! Register access to the chip over USB, as Linux rtw88's `usb.c` and `hci.h` do it (ported
//! under the BSD-3-Clause licence, see `THIRD-PARTY.md`).
//!
//! The chip's registers are reached with vendor control transfers on the default endpoint:
//! request `0x05`, `0xC0` to read and `0x40` to write, the register address as `wValue`.
//! Every access to a register of the "on" section (`0x00..=0xFF`, `0x1000..=0x10FF`) is
//! followed by a one-byte write of the same value to `0x4E0` (Linux's `rtw_usb_reg_sec`,
//! done for the 8822C, 8822B and 8821C).
//!
//! [`Bus`] is the transport: the USB device protocol in the service, a recording register
//! model in the host tests. [`Hw`] adds the register helpers (`set`, `clr`, `mask`, polls).

/// A failed step of the bring-up: what failed and the register or value involved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    pub what: &'static str,
    pub at: u32,
}

impl Error {
    pub const fn new(what: &'static str, at: u32) -> Error {
        Error { what, at }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} ({:#x})", self.what, self.at)
    }
}

pub type Res<T> = Result<T, Error>;

/// The transport to the chip.
pub trait Bus {
    /// A vendor read of `len` bytes (1, 2 or 4) at `addr` (little-endian value).
    fn read(&mut self, addr: u16, len: u8) -> Res<u32>;
    /// A vendor write of the low `len` bytes (1, 2 or 4) of `val` to `addr`. May be queued:
    /// queued writes go out, in order, before the next read or bulk transfer, at a
    /// [`Bus::flush`] and before a delay of a millisecond or more.
    fn write(&mut self, addr: u16, len: u8, val: u32) -> Res<()>;
    /// A bulk OUT transfer on the `pipe`th bulk OUT endpoint (in descriptor order).
    fn bulk_out(&mut self, pipe: usize, data: &[u8]) -> Res<()>;
    /// Waits `us` microseconds (after the queued writes went out). Waits shorter than the
    /// time a control transfer takes (125 µs and more) may be no-ops.
    fn delay_us(&mut self, us: u32);
    /// Sends the queued writes.
    fn flush(&mut self) -> Res<()>;
    /// w25-w review 2: waits, at most `max_ms`, until every bulk OUT transfer queued so far
    /// has finished on the bus (the controller reports it). `false`: some are still pending
    /// (or the bus cannot tell), so the frames may not have reached the chip yet.
    fn wait_out(&mut self, max_ms: u32) -> Res<bool>;
}

/// Register helpers over a [`Bus`] (Linux's `rtw_read*`, `rtw_write*`, `check_hw_ready`).
pub struct Hw<B: Bus> {
    pub bus: B,
}

/// The lowest set bit's position of `mask` (`__ffs`).
pub fn ffs(mask: u32) -> u32 {
    if mask == 0 {
        0
    } else {
        mask.trailing_zeros()
    }
}

fn on_section(addr: u32) -> bool {
    addr <= 0xff || (0x1000..=0x10ff).contains(&addr)
}

impl<B: Bus> Hw<B> {
    pub fn new(bus: B) -> Hw<B> {
        Hw { bus }
    }

    fn addr(addr: u32) -> Res<u16> {
        u16::try_from(addr).map_err(|_| Error::new("register address out of range", addr))
    }

    fn read(&mut self, addr: u32, len: u8) -> Res<u32> {
        let v = self.bus.read(Self::addr(addr)?, len)?;
        if on_section(addr) {
            self.bus.write(0x4e0, 1, v & 0xff)?;
        }
        Ok(v)
    }

    fn write(&mut self, addr: u32, len: u8, v: u32) -> Res<()> {
        self.bus.write(Self::addr(addr)?, len, v)?;
        if on_section(addr) {
            self.bus.write(0x4e0, 1, v & 0xff)?;
        }
        Ok(())
    }

    pub fn r8(&mut self, addr: u32) -> Res<u8> {
        Ok(self.read(addr, 1)? as u8)
    }
    pub fn r16(&mut self, addr: u32) -> Res<u16> {
        Ok(self.read(addr, 2)? as u16)
    }
    pub fn r32(&mut self, addr: u32) -> Res<u32> {
        self.read(addr, 4)
    }
    pub fn w8(&mut self, addr: u32, v: u8) -> Res<()> {
        self.write(addr, 1, v as u32)
    }
    pub fn w16(&mut self, addr: u32, v: u16) -> Res<()> {
        self.write(addr, 2, v as u32)
    }
    pub fn w32(&mut self, addr: u32, v: u32) -> Res<()> {
        self.write(addr, 4, v)
    }

    pub fn w8_set(&mut self, addr: u32, bits: u8) -> Res<()> {
        let v = self.r8(addr)?;
        self.w8(addr, v | bits)
    }
    pub fn w8_clr(&mut self, addr: u32, bits: u8) -> Res<()> {
        let v = self.r8(addr)?;
        self.w8(addr, v & !bits)
    }
    pub fn w16_set(&mut self, addr: u32, bits: u16) -> Res<()> {
        let v = self.r16(addr)?;
        self.w16(addr, v | bits)
    }
    pub fn w16_clr(&mut self, addr: u32, bits: u16) -> Res<()> {
        let v = self.r16(addr)?;
        self.w16(addr, v & !bits)
    }
    pub fn w32_set(&mut self, addr: u32, bits: u32) -> Res<()> {
        let v = self.r32(addr)?;
        self.w32(addr, v | bits)
    }
    pub fn w32_clr(&mut self, addr: u32, bits: u32) -> Res<()> {
        let v = self.r32(addr)?;
        self.w32(addr, v & !bits)
    }

    /// `rtw_write32_mask`: the bits of `mask` set to `data` (shifted to the mask's place).
    pub fn w32_mask(&mut self, addr: u32, mask: u32, data: u32) -> Res<()> {
        let shift = ffs(mask);
        let orig = self.r32(addr)?;
        self.w32(addr, (orig & !mask) | ((data << shift) & mask))
    }

    /// `rtw_write8_mask`.
    pub fn w8_mask(&mut self, addr: u32, mask: u32, data: u8) -> Res<()> {
        let mask = mask & 0xff;
        let shift = ffs(mask);
        let orig = self.r8(addr)? as u32;
        self.w8(addr, ((orig & !mask) | (((data as u32) << shift) & mask)) as u8)
    }

    /// `rtw_read32_mask`.
    pub fn r32_mask(&mut self, addr: u32, mask: u32) -> Res<u32> {
        Ok((self.r32(addr)? & mask) >> ffs(mask))
    }

    /// `rtw_read8_mask`.
    pub fn r8_mask(&mut self, addr: u32, mask: u32) -> Res<u32> {
        Ok((self.r8(addr)? as u32 & mask) >> ffs(mask))
    }

    /// `check_hw_ready`: whether the masked field of `addr` became `target` within 1000
    /// reads (Linux: 1000 reads 10 µs apart; over USB each read takes longer than that).
    pub fn ready(&mut self, addr: u32, mask: u32, target: u32) -> Res<bool> {
        for _ in 0..1000 {
            if self.r32_mask(addr, mask)? == target {
                return Ok(true);
            }
            self.bus.delay_us(10);
        }
        Ok(false)
    }

    pub fn delay_us(&mut self, us: u32) {
        self.bus.delay_us(us);
    }

    pub fn delay_ms(&mut self, ms: u32) {
        self.bus.delay_us(ms * 1000);
    }

    /// `ltecoex_read_reg` (the LTE coexistence registers, through an indirect window).
    pub fn ltecoex_read(&mut self, offset: u16) -> Res<u32> {
        use crate::regs::*;
        if !self.ready(LTECOEX_ACCESS_CTRL, LTECOEX_READY, 1)? {
            return Err(Error::new("LTE coexistence registers not ready", offset as u32));
        }
        self.w32(LTECOEX_ACCESS_CTRL, 0x800F0000 | offset as u32)?;
        self.r32(LTECOEX_READ_DATA)
    }

    /// `ltecoex_reg_write`.
    pub fn ltecoex_write(&mut self, offset: u16, value: u32) -> Res<()> {
        use crate::regs::*;
        if !self.ready(LTECOEX_ACCESS_CTRL, LTECOEX_READY, 1)? {
            return Err(Error::new("LTE coexistence registers not ready", offset as u32));
        }
        self.w32(LTECOEX_WRITE_DATA, value)?;
        self.w32(LTECOEX_ACCESS_CTRL, 0xC00F0000 | offset as u32)
    }
}
