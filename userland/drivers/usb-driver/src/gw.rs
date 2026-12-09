// wave15 GW begin (the whole file)
//! Wave 15 group W's proof step (see `docs/wifi-plan.md`, "Proof step"): what a USB Wi-Fi
//! (or USB Ethernet) driver needs from this driver, measured on QEMU's `usb-net` (vendor
//! 0525, product a4a2) in its CDC Ethernet configuration:
//! 1. the rate of control transfers (an RTL8821CU's registers are read and written by
//!    vendor control requests, its firmware is loaded in 196-byte control writes);
//! 2. configuring a second configuration, an alternate setting and a bulk IN/OUT pair on
//!    a device that is neither a disk nor HID;
//! 3. Ethernet frames out and in over bulk endpoints: a DHCP DISCOVER to QEMU's user
//!    network and its OFFER back;
//! 4. the rate of bulk OUT transfers, one at a time and with several queued.
//!
//! It runs once, while the device is set up, and only for that vendor and product (the
//! Linux USB gadget's ID, which QEMU's `usb-net` uses); it prints `[usb-driver] GW ...`
//! lines and leaves the device configured but unused. Nothing else in the driver uses it.

use alloc::vec::Vec;

use crate::ecm::{self, EcmFunc};
use crate::{println, sys, Dma, Ring, Xhci, DEV_CTL_BUF, DEV_IN_CTX, PAGE, TRB_CONFIGURE_EP, TRB_IOC, TRB_ISP, TRB_NORMAL};

/// QEMU's `usb-net` (the Linux gadget's RNDIS/Ethernet ID).
pub const VENDOR: u16 = 0x0525;
pub const PRODUCT: u16 = 0xA4A2;

/// Control transfers timed in each loop.
const CONTROL_ROUNDS: u64 = 500;
/// Bulk OUT frames timed in each loop.
const BULK_ROUNDS: u64 = 400;
/// Frames queued at once in the queued loop.
const QUEUED: usize = 16;

/// Nanoseconds now (the wall clock; only differences are used).
fn now_ns() -> u64 {
    let (s, ns) = sys::clock();
    s * 1_000_000_000 + ns as u64
}

impl Xhci {
    /// Waits for transfer `trb` of `len` bytes on endpoint `dci` of device `di`; returns the
    /// bytes moved, or the completion code (0: timed out or the device is gone). As
    /// `storage.rs`'s bulk wait, for one TRB.
    fn gw_wait(&mut self, di: usize, dci: u32, trbs: &[(u64, u32)], ms: u64) -> Result<usize, u32> {
        let (slot, (trb, len)) = (self.devices[di].slot, trbs[0]);
        let d = crate::Deadline::after_ms(ms);
        loop {
            self.drain_events();
            if let Some(pos) = self.bulk_done.iter().position(|x| x.slot == slot && x.dci == dci && x.trb == trb) {
                let x = self.bulk_done.remove(pos);
                return match x.code {
                    crate::CC_SUCCESS => Ok(len as usize),
                    crate::CC_SHORT_PACKET => Ok((len as usize).saturating_sub(x.residual as usize)),
                    code => Err(code),
                };
            }
            if self.device_gone(di) || d.expired() {
                return Err(0);
            }
            self.pause();
        }
    }

    /// The proof step for device `di` (QEMU's `usb-net`).
    pub(crate) fn gw_proof(&mut self, di: usize) -> Result<(), &'static str> {
        let loc = self.loc(di);
        // 1. Control transfers: GET_DESCRIPTOR(DEVICE), 18 bytes IN; then one with no data
        // stage, CLEAR_FEATURE(DEVICE_REMOTE_WAKEUP), which every device accepts
        let t = now_ns();
        let mut ok = 0;
        for _ in 0..CONTROL_ROUNDS {
            if self.control(di, 0x80, 6, 0x0100, 0, 18).is_ok() {
                ok += 1;
            }
        }
        let (per_s, _) = ecm::rates(CONTROL_ROUNDS, 18, now_ns() - t);
        println!("[usb-driver] GW {}: control IN (18 bytes): {} of {} done, {} per second", loc, ok, CONTROL_ROUNDS, per_s);
        let t = now_ns();
        let mut ok = 0;
        for _ in 0..CONTROL_ROUNDS {
            if self.control(di, 0x00, 1, 1, 0, 0).is_ok() {
                ok += 1;
            }
        }
        let (per_s, _) = ecm::rates(CONTROL_ROUNDS, 0, now_ns() - t);
        println!("[usb-driver] GW {}: control OUT (no data): {} of {} done, {} per second", loc, ok, CONTROL_ROUNDS, per_s);

        // 2. The CDC Ethernet configuration: the second one (index 1)
        let mut func: Option<EcmFunc> = None;
        for index in 0..2u16 {
            self.control(di, 0x80, 6, 0x0200 | index, 0, 9)?;
            let head = self.devices[di].mem.bytes(DEV_CTL_BUF, 4);
            let total = (u16::from_le_bytes([head[2], head[3]]) as usize).min(PAGE);
            let got = self.control(di, 0x80, 6, 0x0200 | index, 0, total as u16)?;
            let conf: Vec<u8> = self.devices[di].mem.bytes(DEV_CTL_BUF, got).to_vec();
            if let Some(f) = ecm::find_ecm(&conf) {
                func = Some(f);
                break;
            }
        }
        let Some(f) = func else {
            println!("[usb-driver] GW {}: no CDC Ethernet configuration", loc);
            return Ok(());
        };
        let mut mac_str = [b' '; 12];
        let n = self.string_descriptor(di, f.mac_string, &mut mac_str);
        let dev_mac = ecm::mac_of_string(&mac_str[..n]);
        println!(
            "[usb-driver] GW {}: CDC Ethernet in configuration {}: interfaces {} and {} (alternate {}), bulk IN {:#x} ({} bytes), OUT {:#x} ({} bytes), device MAC {:02x?}",
            loc, f.config_value, f.comm_iface, f.data_iface, f.data_alt, f.ep_in, f.mps_in, f.ep_out, f.mps_out, dev_mac
        );
        let (dci_in, dci_out) = ((f.ep_in as u32 & 0xF) * 2 + 1, (f.ep_out as u32 & 0xF) * 2);
        let rings = Dma::alloc(2)?;
        let mut ring_in = Ring::new(rings);
        let mut ring_out = Ring::new(rings.at(PAGE));
        // The frames: page 0 receives, page 1 sends
        let bufs = Dma::alloc(2)?;
        let slot = self.devices[di].slot;
        self.gw_eps = Some((slot, dci_in, dci_out));
        self.clear_in_ctx(di);
        self.in_ctx(di, 0).w32(4, 1 | 1 << dci_in | 1 << dci_out);
        self.write_slot_ctx(di, dci_in.max(dci_out));
        for (dci, ty, mps, ring) in [(dci_in, 6u32, f.mps_in, &ring_in), (dci_out, 2u32, f.mps_out, &ring_out)] {
            let ep = self.in_ctx(di, 1 + dci as usize);
            ep.w32(0, 0);
            ep.w32(4, 3 << 1 | ty << 3 | (mps as u32) << 16);
            ep.w64(8, ring.dequeue_pointer());
            ep.w32(16, 1514);
        }
        let input = self.devices[di].mem.phys + DEV_IN_CTX as u64;
        self.command(input, TRB_CONFIGURE_EP << 10 | slot << 24, 1000)?;
        self.control(di, 0x00, 9, f.config_value as u16, 0, 0)?;
        self.control(di, 0x01, 11, f.data_alt as u16, f.data_iface as u16, 0)?;
        // SET_ETHERNET_PACKET_FILTER: directed, broadcast, all multicast
        let _ = self.control(di, 0x21, 0x43, 0x000E, f.comm_iface as u16, 0);

        // 3. DHCP DISCOVER out, the OFFER in
        let mac = [0x02, 0x00, 0x00, 0x47, 0x57, 0x01];
        let xid = 0x4757_0001;
        let len = ecm::dhcp_discover(mac, xid, bufs.bytes_mut(PAGE, PAGE));
        let t = now_ns();
        let trb = ring_out.push(bufs.phys + PAGE as u64, len as u32, TRB_NORMAL << 10 | TRB_IOC);
        self.ring_doorbell(slot, dci_out);
        let sent = self.gw_wait(di, dci_out, &[(trb, len as u32)], 1000);
        println!("[usb-driver] GW {}: DHCP DISCOVER ({} bytes) out: {:?}", loc, len, sent);
        let mut offer = None;
        let mut frames = 0;
        let deadline = crate::Deadline::after_ms(3000);
        while offer.is_none() && !deadline.expired() {
            let trb = ring_in.push(bufs.phys, 2048, TRB_NORMAL << 10 | TRB_ISP | TRB_IOC);
            self.ring_doorbell(slot, dci_in);
            match self.gw_wait(di, dci_in, &[(trb, 2048)], 3000) {
                Ok(n) => {
                    frames += 1;
                    offer = ecm::dhcp_offer(bufs.bytes(0, n), xid);
                }
                Err(code) => {
                    println!("[usb-driver] GW {}: bulk IN failed: completion code {}", loc, code);
                    break;
                }
            }
        }
        let us = (now_ns() - t) / 1000;
        match offer {
            Some((ip, server)) => println!("[usb-driver] GW {}: DHCP OFFER of {:?} from {:?} after {} frame(s), {} us after the DISCOVER", loc, ip, server, frames, us),
            None => println!("[usb-driver] GW {}: no DHCP OFFER ({} frame(s) in)", loc, frames),
        }

        // 4. Bulk OUT rate: frames of 196 bytes (an RTL8821CU firmware chunk's size) and of
        // 1514 bytes (a full Ethernet frame), to a made-up EtherType the network drops,
        // one at a time and QUEUED at a time
        for size in [196usize, 1514] {
            let f = bufs.bytes_mut(PAGE, size);
            f.fill(0);
            f[0..6].copy_from_slice(&mac);
            f[6..12].copy_from_slice(&mac);
            f[12..14].copy_from_slice(&0x88B5u16.to_be_bytes()); // IEEE local experimental
            for queued in [1usize, QUEUED] {
                let t = now_ns();
                let mut done = 0u64;
                let mut failed = None;
                while done < BULK_ROUNDS && failed.is_none() {
                    let mut trbs = Vec::new();
                    for _ in 0..queued.min((BULK_ROUNDS - done) as usize) {
                        trbs.push((ring_out.push(bufs.phys + PAGE as u64, size as u32, TRB_NORMAL << 10 | TRB_IOC), size as u32));
                    }
                    self.ring_doorbell(slot, dci_out);
                    for t in &trbs {
                        match self.gw_wait(di, dci_out, core::slice::from_ref(t), 1000) {
                            Ok(_) => done += 1,
                            Err(code) => {
                                failed = Some(code);
                                break;
                            }
                        }
                    }
                }
                let (per_s, kib_s) = ecm::rates(done, size as u64, now_ns() - t);
                println!(
                    "[usb-driver] GW {}: bulk OUT {} bytes, {} queued: {} frames, {} per second, {} KiB/s{}",
                    loc,
                    size,
                    queued,
                    done,
                    per_s,
                    kib_s,
                    if failed.is_some() { " (stopped by an error)" } else { "" }
                );
                if failed.is_some() {
                    return Ok(());
                }
            }
        }
        println!("[usb-driver] GW {}: proof done", loc);
        Ok(())
    }
}
// wave15 GW end
