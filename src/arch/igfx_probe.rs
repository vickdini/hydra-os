//! # The Intel display's read-only probe (wave 14, Group I: NUC run 1)
//!
//! Hydra has no Intel display driver yet. Before writing one, this probe records what the
//! user's NUC (Core i5-4250U, HD Graphics 5000: Haswell GT3, Gen 7.5, Lynx Point LP south
//! display) really has, so the driver can be written against facts instead of guesses:
//! - PCI configuration space of the graphics device (00:02.0), the host bridge (00:00.0)
//!   and the PCH's LPC bridge (00:1f.0): ids, BARs, stolen memory, the OpRegion address;
//! - the display registers the firmware's GOP driver left programmed: power wells, clocks
//!   and PLLs (LCPLL, SPLL, WRPLL, port and transcoder clock selects), transcoders and their
//!   timings, DDI ports and DisplayPort training state, pipes, planes, cursors, panel
//!   fitters, interrupt and hot-plug registers, fuses and straps;
//! - whether each pipe is running (its frame counter read twice 100 ms apart) and the
//!   global GTT entries behind the scanout surface (where the picture lives in memory);
//! - the ACPI OpRegion and, inside it, the Video BIOS Table (VBT), in hex: the ports the
//!   board wires, their AUX channels and DDC pins (parsed offline by the driver's code);
//! - the monitor's EDID over every GMBUS pin pair (HDMI/DVI DDC) and over DisplayPort AUX
//!   on every DDI port, plus the DisplayPort receiver's capabilities and link status.
//!
//! **Read only:** registers and memory are only read, except the GMBUS and AUX registers
//! that an EDID/DPCD read needs (the same transactions every operating system makes when
//! it asks a monitor for its EDID; they change nothing on the screen). The probe never
//! touches a PLL, a pipe, a plane, a port or a power well.
//!
//! It runs only with the boot word `igfxprobe` and only with an Intel display device,
//! in a low-priority kernel task a few seconds after the boot log's writer started, and is
//! bounded in time (every wait has a timeout). Its output is one block of `[igfx]` lines in
//! the boot log, between `[igfx] probe begin` and `[igfx] probe end`, parsed by
//! `tools/nuc/igfx_parse.py`.
//!
//! Register offsets and bit layouts: Intel's public "Intel OpenSource HD Graphics
//! Programmer's Reference Manual (PRM) for the 2013 Intel Core Processor Family (Haswell)",
//! Volume 2c (Registers, display engine) and Volume 12 (Display); OpRegion layout from
//! Intel's "IGD OpRegion/Software SCI" specification. The steps are plain logic over
//! [`Hw`], so host tests (`tests/host-w14-i`) run them against a model.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Format version of the `[igfx]` block (bump when lines change meaning).
pub const BLOCK_VERSION: u32 = 1;

/// What the probe needs from the machine.
pub trait Hw {
    /// A dword of PCI configuration space of bus 0, device `dev`, function `func`.
    fn cfg_r32(&mut self, dev: u8, func: u8, off: u8) -> u32;
    /// A dword of the graphics device's MMIO window (BAR 0, `GTTMMADR`) at `off`
    /// (the first 2 MiB are registers, the second 2 MiB the global GTT).
    fn mmio_r32(&mut self, off: u32) -> u32;
    /// Writes a register of the MMIO window (GMBUS and AUX only).
    fn mmio_w32(&mut self, off: u32, v: u32);
    /// A byte of physical memory (RAM below 4 GiB: the OpRegion), `None` if out of reach.
    fn phys_r8(&mut self, pa: u64) -> Option<u8>;
    /// Microseconds since some fixed point.
    fn now_us(&mut self) -> u64;
    /// Waits about `us` microseconds.
    fn delay_us(&mut self, us: u64);
}

/// The graphics device's place on the bus.
pub const IGD_DEV: u8 = 2;
/// The MMIO window's size (registers + GTT) on Gen 7.5.
pub const MMIO_SIZE: u64 = 4 << 20;
/// Where the global GTT starts in the MMIO window.
pub const GTT_OFFSET: u32 = 2 << 20;

// PCI configuration space of 00:02.0 (PRM vol 2c, "PCI configuration registers").
/// GMCH graphics control (stolen memory size, GTT size).
pub const CFG_GGC: u8 = 0x50;
/// Base of data stolen memory.
pub const CFG_BDSM: u8 = 0x5C;
/// ASL storage: the OpRegion's physical address.
pub const CFG_ASLS: u8 = 0xFC;

// GMBUS (south display, PRM vol 2c "GMBUS0-5").
/// GMBUS0: pin pair select and rate.
pub const GMBUS0: u32 = 0xC5100;
/// GMBUS1: command and status.
pub const GMBUS1: u32 = 0xC5104;
/// GMBUS2: status.
pub const GMBUS2: u32 = 0xC5108;
/// GMBUS3: data (four bytes, first byte lowest).
pub const GMBUS3: u32 = 0xC510C;
/// GMBUS4: interrupt mask.
pub const GMBUS4: u32 = 0xC5110;
/// GMBUS5: two-byte index.
pub const GMBUS5: u32 = 0xC5120;
/// GMBUS1: software clear interrupt.
pub const GMBUS1_SW_CLR_INT: u32 = 1 << 31;
/// GMBUS1: software ready (starts a cycle).
pub const GMBUS1_SW_RDY: u32 = 1 << 30;
/// GMBUS1 bus cycle: wait.
pub const GMBUS1_CYCLE_WAIT: u32 = 1 << 25;
/// GMBUS1 bus cycle: index.
pub const GMBUS1_CYCLE_INDEX: u32 = 2 << 25;
/// GMBUS1 bus cycle: stop.
pub const GMBUS1_CYCLE_STOP: u32 = 4 << 25;
/// GMBUS1: read direction.
pub const GMBUS1_READ: u32 = 1;
/// GMBUS2: in use (a semaphore: a read of 0 sets it, a write of 1 clears it).
pub const GMBUS2_INUSE: u32 = 1 << 15;
/// GMBUS2: hardware wait phase.
pub const GMBUS2_HW_WAIT: u32 = 1 << 14;
/// GMBUS2: hardware ready.
pub const GMBUS2_HW_RDY: u32 = 1 << 11;
/// GMBUS2: slave acknowledge timeout (NAK).
pub const GMBUS2_NAK: u32 = 1 << 10;
/// GMBUS2: GMBUS active.
pub const GMBUS2_ACTIVE: u32 = 1 << 9;

// DisplayPort AUX channel control (PRM vol 2c "DDI_AUX_CTL" / "PCH_DP_AUX_CTL").
/// AUX control: send/busy.
pub const AUX_SEND_BUSY: u32 = 1 << 31;
/// AUX control: done (write 1 to clear).
pub const AUX_DONE: u32 = 1 << 30;
/// AUX control: time-out error (write 1 to clear).
pub const AUX_TIME_OUT_ERROR: u32 = 1 << 28;
/// AUX control: 400 us time-out.
pub const AUX_TIME_OUT_400US: u32 = 0;
/// AUX control: receive error (write 1 to clear).
pub const AUX_RECEIVE_ERROR: u32 = 1 << 25;
/// AUX control: precharge time field (in 2 us units).
pub const AUX_PRECHARGE_SHIFT: u32 = 16;
/// AUX control: message size field.
pub const AUX_SIZE_SHIFT: u32 = 20;
/// The 2x bit clock divider of the PCH's AUX channels: the 125 MHz raw clock / 2 MHz.
pub const AUX_DIV_PCH: u32 = 63;

/// One AUX channel: the port's letter and its control register (data registers follow).
pub const AUX_CHANNELS: [(char, u32); 4] = [('A', 0x64010), ('B', 0xE4110), ('C', 0xE4210), ('D', 0xE4310)];

/// The GMBUS pin pairs of the Lynx Point PCH (2 VGA DDC, 3 panel, 4 port C, 5 port B,
/// 6 port D) and their names.
pub const GMBUS_PINS: [(u32, &str); 5] = [(2, "vga"), (3, "panel"), (4, "dpc"), (5, "dpb"), (6, "dpd")];

/// The register ranges dumped: name, first offset, dword count.
pub const RANGES: &[(&str, u32, u32)] = &[
    ("vga", 0x41000, 1),
    ("chicken+fuse", 0x42000, 64),
    ("fpga-dbg", 0x42300, 1),
    ("ips", 0x43408, 1),
    ("de-int", 0x44000, 16),
    ("arb", 0x45000, 8),
    ("wm", 0x45100, 16),
    ("pwr-well", 0x45400, 8),
    ("clocks", 0x46000, 128),
    ("rstwrn", 0x46400, 4),
    ("blc-cpu", 0x48250, 4),
    ("trans-a", 0x60000, 32),
    ("ddi-func-a", 0x60400, 8),
    ("trans-b", 0x61000, 32),
    ("ddi-func-b", 0x61400, 8),
    ("trans-c", 0x62000, 32),
    ("ddi-func-c", 0x62400, 8),
    ("trans-edp", 0x6F000, 32),
    ("ddi-func-edp", 0x6F400, 8),
    ("ddi-a", 0x64000, 24),
    ("ddi-b", 0x64100, 24),
    ("ddi-c", 0x64200, 24),
    ("ddi-d", 0x64300, 24),
    ("ddi-e", 0x64400, 24),
    ("psr", 0x64800, 4),
    ("ddi-buf-trans", 0x64E00, 64),
    ("pf-a", 0x68060, 12),
    ("pf-b", 0x68860, 12),
    ("pf-c", 0x69060, 12),
    ("pipe-a", 0x70000, 24),
    ("cur-a", 0x70080, 12),
    ("plane-a", 0x70180, 12),
    ("pipe-b", 0x71000, 24),
    ("cur-b", 0x71080, 12),
    ("plane-b", 0x71180, 12),
    ("pipe-c", 0x72000, 24),
    ("cur-c", 0x72080, 12),
    ("plane-c", 0x72180, 12),
    ("pipe-edp", 0x7F000, 4),
    ("lcpll", 0x130040, 4),
    ("d-comp", 0x138144, 1),
    ("sfuse", 0xC2000, 8),
    ("sde-int", 0xC4000, 16),
    // GMBUS0..1 only: reading GMBUS2 takes its "in use" semaphore (see `gmbus_edid`)
    ("gmbus", 0xC5100, 2),
    ("sbi+pixclk", 0xC6000, 12),
    ("pch-pp", 0xC7200, 5),
    ("blc-pch", 0xC8250, 2),
    ("pch-trans-a", 0xE0000, 8),
    ("pch-transconf", 0xF0008, 2),
    ("aux-b", 0xE4110, 6),
    ("aux-c", 0xE4210, 6),
    ("aux-d", 0xE4310, 6),
];

/// The pipes: letter, frame counter, plane control, plane stride, plane surface,
/// pipe source size.
const PIPES: [(char, u32, u32, u32, u32, u32); 3] = [
    ('A', 0x70040, 0x70180, 0x70188, 0x7019C, 0x6001C),
    ('B', 0x71040, 0x71180, 0x71188, 0x7119C, 0x6101C),
    ('C', 0x72040, 0x72180, 0x72188, 0x7219C, 0x6201C),
];

/// Most GTT entries walked behind one scanout surface (a 4K picture is about 8,100 pages).
const MAX_FB_PAGES: u32 = 9000;

/// The global GTT entry's page address (Haswell layout: address bits 31:12 in place, bits
/// 39:32 in entry bits 11:4), or `None` for an invalid entry.
pub fn pte_addr(pte: u32) -> Option<u64> {
    if pte & 1 == 0 {
        return None;
    }
    Some((pte & 0xFFFF_F000) as u64 | (((pte & 0x7F0) as u64) << 28))
}

/// Hex of `b`, two digits a byte, no separators.
pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{:02x}", x));
    }
    s
}

/// A block of bytes as `[igfx] hex NAME OFFSET HEX` lines of 32 bytes.
fn dump_bytes(out: &mut dyn FnMut(&str), name: &str, b: &[u8]) {
    for (i, chunk) in b.chunks(32).enumerate() {
        out(&format!("[igfx] hex {} {:04x} {}", name, i * 32, hex(chunk)));
    }
}

/// The EDID checksum (a 128-byte block's bytes add up to 0 mod 256).
pub fn edid_block_ok(b: &[u8]) -> bool {
    b.len() == 128 && b.iter().fold(0u8, |a, x| a.wrapping_add(*x)) == 0
}

/// Whether `b` starts with the EDID header 00 ff ff ff ff ff ff 00.
pub fn edid_header_ok(b: &[u8]) -> bool {
    b.len() >= 8 && b[..8] == [0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0]
}

/// Waits until `cond` holds for register `reg`, at most `timeout_us`: the last value read
/// and whether it held.
fn wait_reg(hw: &mut dyn Hw, reg: u32, timeout_us: u64, cond: &dyn Fn(u32) -> bool) -> (u32, bool) {
    let start = hw.now_us();
    // A bound on the reads too, in case the clock does not move
    for _ in 0..200_000 {
        let v = hw.mmio_r32(reg);
        if cond(v) {
            return (v, true);
        }
        if hw.now_us().saturating_sub(start) > timeout_us {
            return (v, false);
        }
        hw.delay_us(10);
    }
    (hw.mmio_r32(reg), false)
}

/// Why a GMBUS read failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GmbusErr {
    /// Nobody answered at the address (NAK): no monitor, or not on this pin pair.
    Nak,
    /// The controller did not get ready in time.
    Timeout,
    /// The controller was busy before we started (someone else uses it).
    Busy,
}

/// Reads `buf.len()` (at most 256) bytes from I2C address `addr` at index `index` over GMBUS
/// pin pair `pin` (100 kHz), as the PRM's "GMBUS programming" sequence: index cycle with
/// wait, data from GMBUS3 four bytes at a time, then a STOP cycle. Leaves GMBUS0 at 0.
pub fn gmbus_read(hw: &mut dyn Hw, pin: u32, addr: u8, index: u8, buf: &mut [u8]) -> Result<(), GmbusErr> {
    let len = buf.len().min(256) as u32;
    hw.mmio_w32(GMBUS0, pin & 7); // rate bits 10:8 = 0: 100 kHz
    hw.mmio_w32(GMBUS1, GMBUS1_SW_RDY | GMBUS1_CYCLE_INDEX | GMBUS1_CYCLE_WAIT | (len << 16) | ((index as u32) << 8) | ((addr as u32) << 1) | GMBUS1_READ);
    let mut got = 0usize;
    let mut result = Ok(());
    while got < len as usize {
        let (st, ok) = wait_reg(hw, GMBUS2, 50_000, &|v| v & (GMBUS2_HW_RDY | GMBUS2_NAK) != 0);
        if st & GMBUS2_NAK != 0 {
            result = Err(GmbusErr::Nak);
            break;
        }
        if !ok {
            result = Err(GmbusErr::Timeout);
            break;
        }
        let mut v = hw.mmio_r32(GMBUS3);
        for _ in 0..4 {
            if got < len as usize {
                buf[got] = v as u8;
                got += 1;
            }
            v >>= 8;
        }
    }
    match result {
        Ok(()) => {
            let (st, _) = wait_reg(hw, GMBUS2, 50_000, &|v| v & (GMBUS2_HW_WAIT | GMBUS2_NAK) != 0);
            if st & GMBUS2_NAK != 0 {
                result = Err(GmbusErr::Nak);
            }
            hw.mmio_w32(GMBUS1, GMBUS1_SW_RDY | GMBUS1_CYCLE_STOP);
            wait_reg(hw, GMBUS2, 10_000, &|v| v & GMBUS2_ACTIVE == 0);
        }
        Err(_) => {
            // Clear the error as the PRM says: SW_CLR_INT, wait for idle, then clear it again
            hw.mmio_w32(GMBUS1, GMBUS1_SW_CLR_INT);
            wait_reg(hw, GMBUS2, 10_000, &|v| v & GMBUS2_ACTIVE == 0);
            hw.mmio_w32(GMBUS1, 0);
        }
    }
    hw.mmio_w32(GMBUS0, 0);
    result
}

/// The EDID over GMBUS pin pair `pin`: block 0 and, when it says so, block 1.
pub fn gmbus_edid(hw: &mut dyn Hw, pin: u32) -> Result<Vec<u8>, GmbusErr> {
    let mut e = alloc::vec![0u8; 128];
    gmbus_read(hw, pin, 0x50, 0, &mut e)?;
    if edid_header_ok(&e) && edid_block_ok(&e) && e[126] > 0 {
        let mut b1 = alloc::vec![0u8; 128];
        if gmbus_read(hw, pin, 0x50, 128, &mut b1).is_ok() {
            e.extend_from_slice(&b1);
        }
    }
    Ok(e)
}

/// Why an AUX transaction failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuxErr {
    /// No reply in time on every try: nothing connected (or not DisplayPort).
    Timeout,
    /// Replies came back garbled on every try.
    Receive,
    /// The channel stayed busy.
    Busy,
    /// The sink said NACK.
    Nack,
    /// The sink said DEFER too often.
    Defer,
    /// A reply of the wrong size.
    Short,
}

/// Packs up to 20 bytes into the five AUX data registers (first byte in bits 31:24).
pub fn aux_pack(b: &[u8]) -> [u32; 5] {
    let mut r = [0u32; 5];
    for (i, x) in b.iter().take(20).enumerate() {
        r[i / 4] |= (*x as u32) << ((3 - (i % 4)) * 8);
    }
    r
}

/// Unpacks `n` bytes from the AUX data registers.
pub fn aux_unpack(r: &[u32; 5], n: usize, out: &mut [u8]) {
    for i in 0..n.min(20).min(out.len()) {
        out[i] = (r[i / 4] >> ((3 - (i % 4)) * 8)) as u8;
    }
}

/// One raw AUX transaction on the channel whose control register is `ctl` with 2x bit
/// clock divider `div`: sends `msg`, returns the reply's length (its bytes in `reply`).
/// Retries timeouts and receive errors (5 tries, as DisplayPort asks).
pub fn aux_xfer(hw: &mut dyn Hw, ctl: u32, div: u32, msg: &[u8], reply: &mut [u8; 20]) -> Result<usize, AuxErr> {
    let (_, idle) = wait_reg(hw, ctl, 10_000, &|v| v & AUX_SEND_BUSY == 0);
    if !idle {
        return Err(AuxErr::Busy);
    }
    let data = aux_pack(msg);
    let mut last = AuxErr::Timeout;
    for _ in 0..5 {
        for (i, d) in data.iter().enumerate() {
            hw.mmio_w32(ctl + 4 + 4 * i as u32, *d);
        }
        hw.mmio_w32(
            ctl,
            AUX_SEND_BUSY | AUX_DONE | AUX_TIME_OUT_ERROR | AUX_TIME_OUT_400US | AUX_RECEIVE_ERROR | ((msg.len() as u32) << AUX_SIZE_SHIFT) | (5 << AUX_PRECHARGE_SHIFT) | (div & 0x7FF),
        );
        let (st, done) = wait_reg(hw, ctl, 10_000, &|v| v & AUX_SEND_BUSY == 0);
        // The status bits clear by writing them back
        hw.mmio_w32(ctl, st | AUX_DONE | AUX_TIME_OUT_ERROR | AUX_RECEIVE_ERROR);
        if !done {
            return Err(AuxErr::Busy);
        }
        if st & AUX_TIME_OUT_ERROR != 0 {
            last = AuxErr::Timeout;
            hw.delay_us(500);
            continue;
        }
        if st & AUX_RECEIVE_ERROR != 0 {
            last = AuxErr::Receive;
            hw.delay_us(500);
            continue;
        }
        if st & AUX_DONE != 0 {
            let n = ((st >> AUX_SIZE_SHIFT) & 0x1F) as usize;
            let mut regs = [0u32; 5];
            for (i, r) in regs.iter_mut().enumerate() {
                *r = hw.mmio_r32(ctl + 4 + 4 * i as u32);
            }
            aux_unpack(&regs, n, reply);
            return Ok(n.min(20));
        }
    }
    Err(last)
}

/// A native AUX read of `buf.len()` (at most 16) DPCD bytes at `addr`, DEFERs retried.
pub fn dpcd_read(hw: &mut dyn Hw, ctl: u32, div: u32, addr: u32, buf: &mut [u8]) -> Result<(), AuxErr> {
    let len = buf.len().clamp(1, 16);
    let msg = [0x90 | ((addr >> 16) & 0xF) as u8, (addr >> 8) as u8, addr as u8, (len - 1) as u8];
    for _ in 0..8 {
        let mut r = [0u8; 20];
        let n = aux_xfer(hw, ctl, div, &msg, &mut r)?;
        if n == 0 {
            return Err(AuxErr::Short);
        }
        match (r[0] >> 4) & 3 {
            0 => {
                if n < len + 1 {
                    return Err(AuxErr::Short);
                }
                buf[..len].copy_from_slice(&r[1..len + 1]);
                return Ok(());
            }
            1 => return Err(AuxErr::Nack),
            _ => hw.delay_us(500),
        }
    }
    Err(AuxErr::Defer)
}

/// A native AUX write of `b` (1 to 16 bytes) to DPCD `addr` (the driver's link training;
/// the probe never writes the sink), DEFERs retried.
pub fn dpcd_write(hw: &mut dyn Hw, ctl: u32, div: u32, addr: u32, b: &[u8]) -> Result<(), AuxErr> {
    if b.is_empty() || b.len() > 16 {
        return Err(AuxErr::Short);
    }
    let mut msg: Vec<u8> = alloc::vec![0x80 | ((addr >> 16) & 0xF) as u8, (addr >> 8) as u8, addr as u8, (b.len() - 1) as u8];
    msg.extend_from_slice(b);
    for _ in 0..8 {
        let mut r = [0u8; 20];
        let n = aux_xfer(hw, ctl, div, &msg, &mut r)?;
        if n == 0 {
            return Err(AuxErr::Short);
        }
        match (r[0] >> 4) & 3 {
            0 => return Ok(()),
            1 => return Err(AuxErr::Nack),
            _ => hw.delay_us(500),
        }
    }
    Err(AuxErr::Defer)
}

/// One I2C-over-AUX request to address `i2c`: `req` is the request nibble (0 write, 1 read,
/// with 4 = middle-of-transaction), `data` the bytes written (or the read length in
/// `read_len`); returns the bytes read. DEFERs (native and I2C) retried.
fn i2c_aux(hw: &mut dyn Hw, ctl: u32, div: u32, req: u8, i2c: u8, data: &[u8], read_len: usize, out: &mut [u8]) -> Result<usize, AuxErr> {
    let mut msg: Vec<u8> = alloc::vec![req << 4, 0, i2c];
    if !data.is_empty() {
        msg.push((data.len() - 1) as u8);
        msg.extend_from_slice(data);
    } else if read_len > 0 {
        msg.push((read_len - 1) as u8);
    }
    for _ in 0..8 {
        let mut r = [0u8; 20];
        let n = aux_xfer(hw, ctl, div, &msg, &mut r)?;
        if n == 0 {
            return Err(AuxErr::Short);
        }
        let reply = r[0] >> 4;
        match (reply & 3, (reply >> 2) & 3) {
            (0, 0) => {
                let k = (n - 1).min(out.len());
                out[..k].copy_from_slice(&r[1..1 + k]);
                return Ok(k);
            }
            (1, _) | (0, 1) => return Err(AuxErr::Nack),
            _ => hw.delay_us(500),
        }
    }
    Err(AuxErr::Defer)
}

/// The EDID over the AUX channel (I2C address 0x50): offset 0 written, then reads of 16
/// bytes, block 1 when block 0 says so; ends with an address-only stop.
pub fn aux_edid(hw: &mut dyn Hw, ctl: u32, div: u32) -> Result<Vec<u8>, AuxErr> {
    let mut e = Vec::new();
    let mut scratch = [0u8; 16];
    i2c_aux(hw, ctl, div, 0x4, 0x50, &[0], 0, &mut scratch)?;
    let mut want = 128;
    let mut result = Ok(());
    while e.len() < want {
        let mut b = [0u8; 16];
        match i2c_aux(hw, ctl, div, 0x5, 0x50, &[], 16, &mut b) {
            Ok(0) => {
                result = Err(AuxErr::Short);
                break;
            }
            Ok(k) => e.extend_from_slice(&b[..k]),
            Err(x) => {
                result = Err(x);
                break;
            }
        }
        if e.len() >= 128 && want == 128 && edid_header_ok(&e) && edid_block_ok(&e[..128]) && e[126] > 0 {
            want = 256;
        }
    }
    // Stop: an address-only read without middle-of-transaction
    let _ = i2c_aux(hw, ctl, div, 0x1, 0x50, &[], 0, &mut scratch);
    match result {
        Ok(()) => Ok(e),
        Err(x) if e.is_empty() => Err(x),
        Err(_) => Ok(e),
    }
}

/// The AUX 2x bit clock divider for port A, from the CD clock the LCPLL register gives
/// (CD clock in kHz / 2000); the PCH ports use [`AUX_DIV_PCH`].
pub fn aux_div_port_a(lcpll: u32) -> u32 {
    let khz = if lcpll & (1 << 21) != 0 {
        800_000 // CD clock from FCLK
    } else {
        match (lcpll >> 26) & 3 {
            0 => 450_000,
            1 => 540_000,
            2 => 337_500,
            _ => 675_000,
        }
    };
    (khz + 1000) / 2000
}

/// Everything the probe found that its caller may want besides the log (tests use it).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// The graphics device's PCI ids (vendor | device << 16).
    pub ids: u32,
    /// BAR 0's physical address.
    pub mmio: u64,
    /// Pipes found running (letters).
    pub running: Vec<char>,
    /// EDIDs found: where ("gmbus-dpb", "aux-C", ...) and how many bytes.
    pub edids: Vec<(String, usize)>,
    /// DisplayPort sinks that answered on AUX (port letters).
    pub dp_sinks: Vec<char>,
    /// Whether an OpRegion with its signature was found.
    pub opregion: bool,
}

/// Reads up to `max` bytes of physical memory at `pa` (stops at the first unreachable byte).
fn phys_bytes(hw: &mut dyn Hw, pa: u64, max: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(max);
    for i in 0..max as u64 {
        match hw.phys_r8(pa + i) {
            Some(b) => v.push(b),
            None => break,
        }
    }
    v
}

fn le32(b: &[u8], off: usize) -> u32 {
    if off + 4 > b.len() {
        return 0;
    }
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn le64(b: &[u8], off: usize) -> u64 {
    le32(b, off) as u64 | (le32(b, off + 4) as u64) << 32
}

/// The OpRegion at `asls`: header checked, the whole region dumped (at most 8 KiB), and the
/// VBT that mailbox 3 points to outside it (OpRegion 2.0+ `RVDA`/`RVDS`), when there is one.
fn probe_opregion(hw: &mut dyn Hw, asls: u64, out: &mut dyn FnMut(&str), sum: &mut Summary) {
    if asls == 0 || asls == 0xFFFF_FFFF {
        out("[igfx] opregion none (ASLS is 0)");
        return;
    }
    let head = phys_bytes(hw, asls, 0x400);
    if head.len() < 0x100 || &head[..16] != b"IntelGraphicsMem" {
        out(&format!("[igfx] opregion at {:#x}: no signature (read {} bytes)", asls, head.len()));
        if !head.is_empty() {
            dump_bytes(out, "opregion-head", &head[..head.len().min(64)]);
        }
        return;
    }
    sum.opregion = true;
    let kb = le32(&head, 0x10) as usize;
    let ver = le32(&head, 0x14);
    let mbox = le32(&head, 0x58);
    let size = (kb * 1024).clamp(0x400, 8192);
    out(&format!("[igfx] opregion at {:#x}: size {} KiB, version {:#x}, mailboxes {:#x}", asls, kb, ver, mbox));
    let all = phys_bytes(hw, asls, size);
    dump_bytes(out, "opregion", &all);
    // Mailbox 3 (ASLE, at 0x300): RVDA (0x3BA, 8 bytes) and RVDS (0x3C2, 4 bytes) for a
    // VBT too big for mailbox 4; absolute in version 2.0, relative to the OpRegion from 2.1
    if all.len() >= 0x3C6 {
        let rvda = le64(&all, 0x3BA);
        let rvds = le32(&all, 0x3C2) as usize;
        if rvda != 0 && rvds != 0 {
            let major_minor = ver >> 16;
            let pa = if major_minor >= 0x0201 { asls.wrapping_add(rvda) } else { rvda };
            out(&format!("[igfx] opregion rvda {:#x} rvds {} -> {:#x}", rvda, rvds, pa));
            let vbt = phys_bytes(hw, pa, rvds.min(16384));
            dump_bytes(out, "vbt-rvda", &vbt);
        }
    }
}

/// Dumps the register ranges, four dwords a line: `[igfx] reg OFFSET V0 V1 V2 V3`.
fn dump_ranges(hw: &mut dyn Hw, out: &mut dyn FnMut(&str)) {
    for (name, start, count) in RANGES {
        out(&format!("[igfx] range {} {:#x} {}", name, start, count));
        let mut i = 0;
        while i < *count {
            let mut line = format!("[igfx] reg {:06x}", start + 4 * i);
            for k in 0..4 {
                if i + k < *count {
                    line.push_str(&format!(" {:08x}", hw.mmio_r32(start + 4 * (i + k))));
                }
            }
            out(&line);
            i += 4;
        }
    }
}

/// Pipes: frame counters twice (100 ms apart), and for each enabled primary plane the GTT
/// entries behind its surface (first ones, contiguity, last one).
fn probe_pipes(hw: &mut dyn Hw, out: &mut dyn FnMut(&str), sum: &mut Summary) {
    let first: Vec<u32> = PIPES.iter().map(|p| hw.mmio_r32(p.1)).collect();
    hw.delay_us(100_000);
    for (i, p) in PIPES.iter().enumerate() {
        let second = hw.mmio_r32(p.1);
        let running = second != first[i];
        if running {
            sum.running.push(p.0);
        }
        let ctl = hw.mmio_r32(p.2);
        let stride = hw.mmio_r32(p.3);
        let surf = hw.mmio_r32(p.4);
        let src = hw.mmio_r32(p.5);
        let (w, h) = (((src >> 16) & 0xFFF) + 1, (src & 0xFFF) + 1);
        out(&format!(
            "[igfx] pipe {} frames {} -> {} ({}), plane ctl {:08x} {}, stride {}, surface {:#x}, source {}x{}",
            p.0,
            first[i],
            second,
            if running { "running" } else { "still" },
            ctl,
            if ctl & (1 << 31) != 0 { "on" } else { "off" },
            stride,
            surf,
            w,
            h
        ));
        if ctl & (1 << 31) == 0 {
            continue;
        }
        let pages = ((stride as u64 * h as u64 + 4095) / 4096).min(MAX_FB_PAGES as u64) as u32;
        let base_idx = surf >> 12;
        let mut first_addr = None;
        let mut contiguous = 0u32;
        let mut invalid = 0u32;
        let mut last = 0u32;
        for k in 0..pages {
            let idx = base_idx + k;
            if (idx as u64) * 4 >= (MMIO_SIZE - GTT_OFFSET as u64) {
                break;
            }
            let pte = hw.mmio_r32(GTT_OFFSET + idx * 4);
            last = pte;
            if k < 4 {
                out(&format!("[igfx] pipe {} gtt[{}] = {:08x}", p.0, idx, pte));
            }
            match (pte_addr(pte), first_addr) {
                (None, _) => invalid += 1,
                (Some(a), None) => {
                    first_addr = Some(a);
                    contiguous = 1;
                }
                (Some(a), Some(f)) => {
                    if a == f + k as u64 * 4096 {
                        contiguous += 1;
                    }
                }
            }
        }
        out(&format!(
            "[igfx] pipe {} surface pages {}: first page {:#x}, {} contiguous, {} invalid, last entry {:08x}",
            p.0,
            pages,
            first_addr.unwrap_or(0),
            contiguous,
            invalid,
            last
        ));
    }
}

/// EDID over every GMBUS pin pair. GMBUS2's "in use" semaphore is taken by the first read
/// of GMBUS2 and given back at the end (a write of 1).
fn probe_gmbus(hw: &mut dyn Hw, out: &mut dyn FnMut(&str), sum: &mut Summary) {
    let st = hw.mmio_r32(GMBUS2);
    out(&format!("[igfx] gmbus2 at start {:08x}", st));
    if st & GMBUS2_ACTIVE != 0 {
        out("[igfx] gmbus busy at start: skipped");
        return;
    }
    for (pin, name) in GMBUS_PINS {
        let t0 = hw.now_us();
        match gmbus_edid(hw, pin) {
            Ok(e) => {
                let ok = edid_header_ok(&e) && edid_block_ok(&e[..128]);
                out(&format!("[igfx] edid gmbus-{} pin {}: {} bytes, {} ({} us)", name, pin, e.len(), if ok { "valid" } else { "BAD checksum/header" }, hw.now_us() - t0));
                dump_bytes(out, &format!("edid-gmbus-{}", name), &e);
                sum.edids.push((format!("gmbus-{}", name), e.len()));
            }
            Err(x) => out(&format!("[igfx] edid gmbus-{} pin {}: none ({:?}, {} us)", name, pin, x, hw.now_us() - t0)),
        }
    }
    // Give the semaphore back
    hw.mmio_w32(GMBUS2, GMBUS2_INUSE);
}

/// DPCD and EDID over every AUX channel (port A only when the strap says it is there).
fn probe_aux(hw: &mut dyn Hw, out: &mut dyn FnMut(&str), sum: &mut Summary) {
    let ddi_a = hw.mmio_r32(0x64000);
    let lcpll = hw.mmio_r32(0x130040);
    for (port, ctl) in AUX_CHANNELS {
        let div = if port == 'A' {
            // DDI_BUF_CTL_A bit 0: "port A (eDP) present" strap
            if ddi_a & 1 == 0 {
                out("[igfx] aux A: skipped (no port A strap)");
                continue;
            }
            aux_div_port_a(lcpll)
        } else {
            AUX_DIV_PCH
        };
        let t0 = hw.now_us();
        let mut caps = [0u8; 16];
        match dpcd_read(hw, ctl, div, 0x000, &mut caps) {
            Err(x) => {
                out(&format!("[igfx] aux {}: no sink ({:?}, {} us)", port, x, hw.now_us() - t0));
                continue;
            }
            Ok(()) => {
                sum.dp_sinks.push(port);
                out(&format!("[igfx] aux {}: sink answered: dpcd rev {}.{}, max rate {:#x}, max lanes {}", port, caps[0] >> 4, caps[0] & 0xF, caps[1], caps[2] & 0x1F));
                out(&format!("[igfx] hex dpcd-{}-000 0000 {}", port, hex(&caps)));
            }
        }
        for (addr, len) in [(0x010u32, 16usize), (0x100, 16), (0x200, 16), (0x600, 1), (0x400, 12)] {
            let mut b = [0u8; 16];
            match dpcd_read(hw, ctl, div, addr, &mut b[..len]) {
                Ok(()) => out(&format!("[igfx] hex dpcd-{}-{:03x} 0000 {}", port, addr, hex(&b[..len]))),
                Err(x) => out(&format!("[igfx] dpcd {} {:#05x}: {:?}", port, addr, x)),
            }
        }
        let t1 = hw.now_us();
        match aux_edid(hw, ctl, div) {
            Ok(e) => {
                let ok = e.len() >= 128 && edid_header_ok(&e) && edid_block_ok(&e[..128]);
                out(&format!("[igfx] edid aux-{}: {} bytes, {} ({} us)", port, e.len(), if ok { "valid" } else { "BAD checksum/header" }, hw.now_us() - t1));
                dump_bytes(out, &format!("edid-aux-{}", port), &e);
                sum.edids.push((format!("aux-{}", port), e.len()));
            }
            Err(x) => out(&format!("[igfx] edid aux-{}: none ({:?})", port, x)),
        }
    }
}

/// The whole probe: writes the `[igfx]` block through `out`. `fb` is the firmware
/// framebuffer (physical address, bytes, width, height, stride in pixels) as the kernel
/// got it from the GOP.
pub fn run(hw: &mut dyn Hw, fb: Option<(u64, u64, usize, usize, usize)>, out: &mut dyn FnMut(&str)) -> Summary {
    let mut sum = Summary::default();
    let t0 = hw.now_us();
    out(&format!("[igfx] probe begin v{}", BLOCK_VERSION));
    let ids = hw.cfg_r32(IGD_DEV, 0, 0);
    sum.ids = ids;
    let class = hw.cfg_r32(IGD_DEV, 0, 8);
    out(&format!("[igfx] device 00:02.0 {:04x}:{:04x} class {:06x} rev {:02x}", ids & 0xFFFF, ids >> 16, class >> 8, class & 0xFF));
    for (name, dev, func) in [("00:02.0", IGD_DEV, 0u8), ("00:00.0", 0, 0), ("00:1f.0", 31, 0)] {
        let mut b = [0u8; 256];
        for off in (0..256).step_by(4) {
            b[off..off + 4].copy_from_slice(&hw.cfg_r32(dev, func, off as u8).to_le_bytes());
        }
        dump_bytes(out, &format!("cfg-{}", name), &b);
    }
    let bar0 = (hw.cfg_r32(IGD_DEV, 0, 0x10) & !0xF) as u64 | (hw.cfg_r32(IGD_DEV, 0, 0x14) as u64) << 32;
    let bar2 = (hw.cfg_r32(IGD_DEV, 0, 0x18) & !0xF) as u64 | (hw.cfg_r32(IGD_DEV, 0, 0x1C) as u64) << 32;
    let ggc = hw.cfg_r32(IGD_DEV, 0, CFG_GGC) & 0xFFFF;
    let bdsm = hw.cfg_r32(IGD_DEV, 0, CFG_BDSM);
    let asls = hw.cfg_r32(IGD_DEV, 0, CFG_ASLS) as u64;
    sum.mmio = bar0;
    out(&format!("[igfx] bar0 (mmio+gtt) {:#x}, bar2 (aperture) {:#x}, ggc {:#06x}, bdsm {:#x}, asls {:#x}", bar0, bar2, ggc, bdsm, asls));
    if let Some((pa, bytes, w, h, stride)) = fb {
        out(&format!("[igfx] gop framebuffer {:#x} {} bytes {}x{} stride {} px", pa, bytes, w, h, stride));
    }
    probe_opregion(hw, asls, out, &mut sum);
    if bar0 == 0 || bar0 >= 4 << 30 {
        out(&format!("[igfx] mmio window {:#x} out of reach: registers skipped", bar0));
    } else {
        dump_ranges(hw, out);
        probe_pipes(hw, out, &mut sum);
        probe_gmbus(hw, out, &mut sum);
        probe_aux(hw, out, &mut sum);
        // The live hot-plug state after the EDID reads (SDEISR, DEISR)
        out(&format!("[igfx] after: sdeisr {:08x} deisr {:08x} pwr-well bios {:08x} driver {:08x}", hw.mmio_r32(0xC4000), hw.mmio_r32(0x44000), hw.mmio_r32(0x45400), hw.mmio_r32(0x45404)));
    }
    out(&format!(
        "[igfx] probe end: {} ms, running pipes {:?}, edids {:?}, dp sinks {:?}, opregion {}",
        (hw.now_us() - t0) / 1000,
        sum.running,
        sum.edids,
        sum.dp_sinks,
        sum.opregion
    ));
    sum
}

// ---------------------------------------------------------------- the kernel's side

/// The machine: configuration space by port I/O, the MMIO window and RAM through the
/// direct map (the first 4 GiB are always in it).
#[cfg(target_os = "uefi")]
struct Machine {
    regs: *mut u32,
}

#[cfg(target_os = "uefi")]
impl Hw for Machine {
    fn cfg_r32(&mut self, dev: u8, func: u8, off: u8) -> u32 {
        super::pci::pci_read_u32(0, dev, func, off)
    }
    fn mmio_r32(&mut self, off: u32) -> u32 {
        if off as u64 >= MMIO_SIZE {
            return 0;
        }
        // SAFETY: inside the 4 MiB window of BAR 0, below 4 GiB (checked by the caller)
        unsafe { self.regs.add(off as usize / 4).read_volatile() }
    }
    fn mmio_w32(&mut self, off: u32, v: u32) {
        if off as u64 >= MMIO_SIZE {
            return;
        }
        // SAFETY: as above
        unsafe { self.regs.add(off as usize / 4).write_volatile(v) }
    }
    fn phys_r8(&mut self, pa: u64) -> Option<u8> {
        if pa >= 4 << 30 {
            return None;
        }
        // SAFETY: the direct map covers the first 4 GiB
        Some(unsafe { crate::memory::frame_allocator::phys_to_virt(pa).read_volatile() })
    }
    fn now_us(&mut self) -> u64 {
        super::pit::now_ns() / 1000
    }
    fn delay_us(&mut self, us: u64) {
        let end = super::pit::now_ns().saturating_add(us * 1000);
        let mut spins = us.saturating_mul(10_000);
        while super::pit::now_ns() < end && spins > 0 {
            core::hint::spin_loop();
            spins -= 1;
        }
    }
}

/// Whether an Intel display device sits at 00:02.0 (vendor 8086, class 03).
#[cfg(target_os = "uefi")]
pub fn present() -> bool {
    let ids = super::pci::pci_read_u32(0, IGD_DEV, 0, 0);
    let class = super::pci::pci_read_u32(0, IGD_DEV, 0, 8) >> 24;
    ids & 0xFFFF == 0x8086 && class == 0x03
}

/// With the boot word `igfxprobe` and an Intel display device: starts the probe in a
/// low-priority task (after the boot log's writer, so its block reaches the file).
#[cfg(target_os = "uefi")]
pub fn start() {
    // w19-c: also by itself on a start without a screen (no GOP framebuffer) on an Intel
    // display: the evidence why (hot-plug state, the monitor's EDID over DDC, what the
    // firmware left programmed), read only, in the boot log; `noigfxprobe` turns that off
    let headless = crate::video::gop::framebuffer_phys().is_none() && present() && !super::bootopts::say(&[b"noigfxprobe"]);
    if !super::bootopts::say(&[b"igfxprobe"]) && !headless {
        return;
    }
    if headless {
        crate::kprintln!("[igfx] no screen at this start: the read-only display probe runs (boot word noigfxprobe: not)");
    }
    if !present() {
        crate::kprintln!("[igfx] probe asked for, but no Intel display device at 00:02.0");
        return;
    }
    // The driver (on by default since 14-R) owns GMBUS, AUX and hot plug: a probe beside it would race
    // its transactions (the driver logs the link, EDID and modes itself)
    if super::igfx::wanted().is_some() {
        crate::kprintln!("[igfx] probe skipped: the Intel display driver runs (add nointelgpu for the probe)");
        return;
    }
    crate::task::spawn("igfx-probe", probe_task, crate::task::TaskPriority::Low);
}

#[cfg(target_os = "uefi")]
fn probe_task() {
    // Let the boot settle (the desktop's first frames); the firmware's state does not change
    crate::task::sleep_ms(5_000);
    let bar0 = (super::pci::pci_read_u32(0, IGD_DEV, 0, 0x10) & !0xF) as u64 | (super::pci::pci_read_u32(0, IGD_DEV, 0, 0x14) as u64) << 32;
    let regs = if bar0 != 0 && bar0 < 4 << 30 { crate::memory::frame_allocator::phys_to_virt(bar0) as *mut u32 } else { core::ptr::null_mut() };
    let fb = crate::video::gop::framebuffer_phys().map(|(pa, bytes)| {
        let (w, h, s) = crate::video::gop::get_video_info().map(|v| (v.width, v.height, v.stride)).unwrap_or((0, 0, 0));
        (pa, bytes, w, h, s)
    });
    let mut m = Machine { regs };
    run(&mut m, fb, &mut |l| crate::kprintln!("{}", l));
    crate::task::exit();
}
