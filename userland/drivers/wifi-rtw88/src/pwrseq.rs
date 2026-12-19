//! The 8821C's power sequences (`card_enable_flow_8821c`, `card_disable_flow_8821c` of
//! Linux's `rtw8821c.c`) and their interpreter (`rtw_pwr_seq_parser` of `mac.c`). Ported
//! under the BSD-3-Clause licence (see `THIRD-PARTY.md`); every step is kept, also those for
//! PCIe and SDIO, and the interpreter takes the USB ones.

use crate::hw::{Bus, Error, Hw, Res};

/// Interface masks of a step.
pub const INTF_SDIO: u8 = 1 << 0;
pub const INTF_USB: u8 = 1 << 1;
pub const INTF_PCI: u8 = 1 << 2;
pub const INTF_ALL: u8 = INTF_SDIO | INTF_USB | INTF_PCI;

/// A step: read-modify-write, poll, delay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmd {
    /// The `mask` bits of the byte at the offset become those of the value.
    Write(u8, u8),
    /// Waits until the `mask` bits of the byte are those of the value.
    Poll(u8, u8),
    /// Waits this many microseconds (`RTW_PWR_DELAY_US`) ...
    DelayUs,
    /// ... or milliseconds (`RTW_PWR_DELAY_MS`): the offset is the time.
    DelayMs,
}

/// `(offset, interfaces, SDIO-local address, command)` (all cut versions: the 8821C's
/// sequences have only `RTW_PWR_CUT_ALL_MSK` steps).
pub type Step = (u16, u8, bool, Cmd);

/// SDIO-local registers (`SDIO_LOCAL_OFFSET`; only SDIO steps use them, never taken here).
const SDIO_LOCAL_OFFSET: u32 = 0x10250000;

use Cmd::*;

pub const CARDDIS_TO_CARDEMU: &[Step] = &[
    (0x0086, INTF_SDIO, true, Write(1 << 0, 0)),
    (0x0086, INTF_SDIO, true, Poll(1 << 1, 1 << 1)),
    (0x004A, INTF_USB, false, Write(1 << 0, 0)),
    (0x0005, INTF_ALL, false, Write((1 << 3) | (1 << 4) | (1 << 7), 0)),
    (0x0300, INTF_PCI, false, Write(0xFF, 0)),
    (0x0301, INTF_PCI, false, Write(0xFF, 0)),
];

pub const CARDEMU_TO_ACT: &[Step] = &[
    (0x0020, INTF_USB | INTF_SDIO, false, Write(1 << 0, 1 << 0)),
    (0x0001, INTF_USB | INTF_SDIO, false, DelayMs),
    (0x0000, INTF_USB | INTF_SDIO, false, Write(1 << 5, 0)),
    (0x0005, INTF_ALL, false, Write((1 << 4) | (1 << 3) | (1 << 2), 0)),
    (0x0075, INTF_PCI, false, Write(1 << 0, 1 << 0)),
    (0x0006, INTF_ALL, false, Poll(1 << 1, 1 << 1)),
    (0x0075, INTF_PCI, false, Write(1 << 0, 0)),
    (0x0006, INTF_ALL, false, Write(1 << 0, 1 << 0)),
    (0x0005, INTF_ALL, false, Write(1 << 7, 0)),
    (0x0005, INTF_ALL, false, Write((1 << 4) | (1 << 3), 0)),
    (0x10C3, INTF_USB, false, Write(1 << 0, 1 << 0)),
    (0x0005, INTF_ALL, false, Write(1 << 0, 1 << 0)),
    (0x0005, INTF_ALL, false, Poll(1 << 0, 0)),
    (0x0020, INTF_ALL, false, Write(1 << 3, 1 << 3)),
    (0x0074, INTF_PCI, false, Write(1 << 5, 1 << 5)),
    (0x0022, INTF_PCI, false, Write(1 << 1, 0)),
    (0x0062, INTF_PCI, false, Write((1 << 7) | (1 << 6) | (1 << 5), (1 << 7) | (1 << 6) | (1 << 5))),
    (0x0061, INTF_PCI, false, Write((1 << 7) | (1 << 6) | (1 << 5), 0)),
    (0x007C, INTF_ALL, false, Write(1 << 1, 0)),
];

pub const ACT_TO_CARDEMU: &[Step] = &[
    (0x0093, INTF_ALL, false, Write(1 << 3, 0)),
    (0x001F, INTF_ALL, false, Write(0xFF, 0)),
    (0x0049, INTF_ALL, false, Write(1 << 1, 0)),
    (0x0006, INTF_ALL, false, Write(1 << 0, 1 << 0)),
    (0x0002, INTF_ALL, false, Write(1 << 1, 0)),
    (0x10C3, INTF_USB, false, Write(1 << 0, 0)),
    (0x0005, INTF_ALL, false, Write(1 << 1, 1 << 1)),
    (0x0005, INTF_ALL, false, Poll(1 << 1, 0)),
    (0x0020, INTF_ALL, false, Write(1 << 3, 0)),
    (0x0000, INTF_USB | INTF_SDIO, false, Write(1 << 5, 1 << 5)),
];

pub const CARDEMU_TO_CARDDIS: &[Step] = &[
    (0x0007, INTF_USB | INTF_SDIO, false, Write(0xFF, 0x20)),
    (0x0067, INTF_ALL, false, Write(1 << 5, 0)),
    (0x0005, INTF_PCI, false, Write(1 << 2, 1 << 2)),
    (0x004A, INTF_USB, false, Write(1 << 0, 0)),
    (0x0067, INTF_SDIO, false, Write(1 << 5, 0)),
    (0x0067, INTF_SDIO, false, Write(1 << 4, 0)),
    (0x004F, INTF_SDIO, false, Write(1 << 0, 0)),
    (0x0067, INTF_SDIO, false, Write(1 << 1, 0)),
    (0x0046, INTF_SDIO, false, Write(1 << 6, 1 << 6)),
    (0x0067, INTF_SDIO, false, Write(1 << 2, 0)),
    (0x0046, INTF_SDIO, false, Write(1 << 7, 1 << 7)),
    (0x0062, INTF_SDIO, false, Write(1 << 4, 1 << 4)),
    (0x0081, INTF_ALL, false, Write((1 << 7) | (1 << 6), 0)),
    (0x0005, INTF_USB | INTF_SDIO, false, Write((1 << 3) | (1 << 4), 1 << 3)),
    (0x0086, INTF_SDIO, true, Write(1 << 0, 1 << 0)),
    (0x0086, INTF_SDIO, true, Poll(1 << 1, 0)),
    (0x0090, INTF_USB | INTF_PCI, false, Write(1 << 1, 0)),
    (0x0044, INTF_SDIO, true, Write(0xFF, 0)),
    (0x0040, INTF_SDIO, true, Write(0xFF, 0x90)),
    (0x0041, INTF_SDIO, true, Write(0xFF, 0x00)),
    (0x0042, INTF_SDIO, true, Write(0xFF, 0x04)),
];

/// Power on: card disabled -> card emulation -> active.
pub const CARD_ENABLE: &[&[Step]] = &[CARDDIS_TO_CARDEMU, CARDEMU_TO_ACT];
/// Power off: active -> card emulation -> card disabled.
pub const CARD_DISABLE: &[&[Step]] = &[ACT_TO_CARDEMU, CARDEMU_TO_CARDDIS];

/// Reads of a polled byte. Linux reads up to `RTW_PWR_POLLING_CNT` (20000) times 50 µs
/// apart (one second); over USB a read takes longer, so fewer reads cover that time.
const POLLS: u32 = 5000;

/// Runs the USB steps of `flow` (`rtw_pwr_seq_parser`).
pub fn run<B: Bus>(hw: &mut Hw<B>, flow: &[&[Step]]) -> Res<()> {
    for seq in flow {
        for &(offset, intf, sdio, cmd) in seq.iter() {
            if intf & INTF_USB == 0 {
                continue;
            }
            let addr = if sdio { offset as u32 | SDIO_LOCAL_OFFSET } else { offset as u32 };
            match cmd {
                Write(mask, value) => {
                    let v = hw.r8(addr)?;
                    hw.w8(addr, (v & !mask) | (value & mask))?;
                }
                Poll(mask, value) => {
                    let target = value & mask;
                    let mut ok = false;
                    for _ in 0..POLLS {
                        if hw.r8(addr)? & mask == target {
                            ok = true;
                            break;
                        }
                        hw.delay_us(50);
                    }
                    if !ok {
                        return Err(Error::new("power sequence poll timed out", addr));
                    }
                }
                DelayUs => hw.delay_us(offset as u32),
                DelayMs => hw.delay_ms(offset as u32),
            }
        }
    }
    Ok(())
}
