// w29-n review 3 begin (the whole file)
//! The PCH PHY's "make it reachable" sequence as plain logic over a [`PhyBus`], so the host
//! tests (`tests/host-w29-n`) can drive it with a fake. Ported from Intel's BSD-licensed e1000
//! shared code (FreeBSD sys/dev/e1000/e1000_ich8lan.c, e1000_init_phy_workarounds_pchlan for
//! Lynx Point and later; Copyright (c) 2001-2020, Intel Corporation, BSD-3-Clause: the notice
//! is in `main.rs` and `THIRD-PARTY.md`), with one deliberate difference: the shared code
//! resets the PHY right after it, which also brings a MAC left forced to SMBus back to its
//! PCIe data path. Hydra's first start does no PHY reset, so this sequence never returns with
//! the MAC still forced to SMBus (CTRL_EXT.FORCE_SMBUS): a PHY that answers only while the
//! MAC is forced is asked again with the MAC unforced, and when it does not answer then, the
//! LANPHYPC toggle follows.

/// What the sequence needs from the adapter. The caller holds the PHY semaphore.
pub trait PhyBus {
    /// e1000_phy_is_accessible_pchlan: the PHY's ID when it answers on MDIO (without
    /// management firmware it also unforces SMBus in the PHY and the MAC).
    fn accessible(&mut self) -> Option<u32>;
    /// CTRL_EXT.FORCE_SMBUS on or off.
    fn force_smbus(&mut self, on: bool);
    fn sleep_ms(&mut self, ms: u64);
    /// e1000_check_reset_block_ich8lan.
    fn reset_blocked(&mut self) -> bool;
    /// e1000_toggle_lanphypc_pch_lpt.
    fn toggle_lanphypc(&mut self);
}

/// The sequence: the PHY's ID (none: not reachable) and how, for the log. Never leaves the
/// MAC forced to SMBus.
pub fn make_reachable<B: PhyBus>(b: &mut B) -> (Option<u32>, &'static str) {
    if let Some(id) = b.accessible() {
        return (Some(id), "answers");
    }
    // Before toggling LANPHYPC: the PHY through SMBus (50 ms for the MAC's retries)
    b.force_smbus(true);
    b.sleep_ms(50);
    if b.accessible().is_some() {
        // (it answers through SMBus: the MAC back to PCIe and asked again)
        b.force_smbus(false);
        if let Some(id) = b.accessible() {
            return (Some(id), "answers after the SMBus switch (MAC back out of SMBus)");
        }
    }
    if b.reset_blocked() {
        b.force_smbus(false);
        return (None, "does not answer, and the management firmware blocks the LANPHYPC toggle");
    }
    b.toggle_lanphypc();
    // (the toggle takes the PHY out of SMBus mode: the MAC too, before asking)
    b.force_smbus(false);
    if let Some(id) = b.accessible() {
        return (Some(id), "answers after a LANPHYPC toggle");
    }
    (None, "does not answer after a LANPHYPC toggle")
}
// w29-n review 3 end
