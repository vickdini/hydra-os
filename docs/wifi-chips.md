# Other Wi-Fi chips: a survey (wave 25, group 25-W)

This is a survey only: no code, and no hardware purchase before Steam step S4
(`docs/driver-compat-plan.md`, the decisions of 2026-12-10). Today Hydra drives one chip, the
RTL8821CU (USB, Wi-Fi 5 1x1 + Bluetooth 4.2), with `userland/drivers/wifi-rtw88`. That
driver is a port of Linux rtw88 under its BSD-3-Clause option, on Hydra's own 802.11
station (`sta.rs`, `link.rs`, `eapol.rs`, `sae.rs`, `pmf.rs`, `pmksa.rs`, `roam.rs`).
Hydra ports no GPL-2-only code (`docs/driver-compat-plan.md`: native drivers only), so a
chip family is only worth it when its Linux driver is dual-licensed or permissive, or when a
BSD driver exists.

The licences below are the SPDX lines of the Linux tree as they were known at the time of
writing. Before any port, each file must be checked again, as `tools/wifi/rtw88_gen.py`
does for rtw88: it refuses any file whose SPDX line is not the expected one.

## What any new chip reuses

The Wi-Fi stack above the chip is Hydra's own and chip-neutral. It is reused unchanged:

- the 802.11 station: scan, join, association, reassociation;
- WPA2-PSK, WPA3-SAE, PMF, PMKSA caching, roaming;
- the regulatory rules (`regd.rs`; only the TX power tables are per chip);
- net-server's wlan0, `/dev/hydra-wifi` and hydra-nm.

A new chip needs these:

1. **Transport.** USB through `usb-driver`'s device protocol (`MSG_USBDEV_*`, done); or
   PCIe with DMA rings, which means a ring-3 driver with DMA and the IOMMU. e1000e and xHCI
   already do this, but no Wi-Fi driver does yet.
2. **Bring-up.** Power sequence, efuse, firmware download, MAC/BB/RF tables.
3. **TX/RX descriptors**, the key table (hardware CCMP; or `sw-crypto`, which already works
   for any chip), and the firmware's mailbox commands: media status, rate adaptation,
   power save, coexistence.
4. **Firmware.** It is taken from Ubuntu's `linux-firmware` packages in the pool, as for
   rtw88 (it is not shipped by Hydra; its SHA-256 is pinned).

The `Chip` seam in `wifi-rtw88` (`join.rs`, `scan.rs`, `txdesc.rs`, `lps.rs`, `coex.rs`) is
where a second chip would plug in. The host test model (`tests/host-w20-w/src/model.rs`) is
per chip.

## The candidates

| Family | Linux driver licence | Chips (bus) | Firmware and its licence | What is new for Hydra | Effort (waves) |
|---|---|---|---|---|---|
| **rtw88, other USB chips** | `GPL-2.0 OR BSD-3-Clause` (as today) | RTL8822BU (Wi-Fi 5 2x2), RTL8822CU (Wi-Fi 5 2x2 + BT 5), RTL8723DU (Wi-Fi 4 1x1 + BT 4.2), RTL8821AU/8812AU (newer rtw88_88xxa) | `rtw88/rtw8822b_fw.bin`, `rtw8822c_fw.bin`, `rtw8723d_fw.bin`; Realtek's `LICENCE.rtlwifi_firmware.txt` (redistribution as is, no reverse engineering) | Per-chip files only: `rtw8822b.c`/`rtw8822c.c`/`rtw8723d.c` and their tables (power sequences, efuse layout, channel switch, IQK/DPK calibration, TX power), and the 2x2 paths (two RF paths, MIMO rate masks). MAC, firmware download, H2C, descriptors and coex are the same layer | **1–2 per chip**; 8822BU first (the cheapest: same generation as 8821C, no DPK) |
| **rtw89** | `GPL-2.0 OR BSD-3-Clause` | RTL8852AE/BE/CE (PCIe Wi-Fi 6/6E), RTL8851BE, RTL8922AE (Wi-Fi 7); USB variants (RTL8852BU, RTL8851BU) only in recent kernels | `rtw89/*.bin`, the same Realtek licence | A new MAC generation (the "AX" MAC: different register map, firmware command and event format (H2C/C2H over a new header), new TX descriptor, the CMAC/DMAC split); HE (802.11ax) rates and OFDMA as a station; 6 GHz regulatory (power types, AFC are out of scope). The station layer is reused | **4–6** for the first chip (more if PCIe DMA first) |
| **iwlwifi (Intel)** | `GPL-2.0 OR BSD-3-Clause` (iwlwifi's files; FreeBSD uses them through LinuxKPI). OpenBSD's `iwm`/`iwx` (ISC) are a smaller, independent route | Intel 7260/3160/8260/8265/9260/9560 (`mvm`, Wi-Fi 5), AX200/AX201/AX210/AX211 (`mvm`, Wi-Fi 6/6E), BE200 (Wi-Fi 7); all PCIe (M.2/mini-PCIe) | `iwlwifi-*.ucode`, Intel's `LICENCE.iwlwifi_firmware` (redistribution as is, no reverse engineering) | PCIe DMA rings (TFD/RBD queues, the context-info boot of newer parts) and the IOMMU path. A large command set: the firmware runs most of the MAC (scan offload, rate scaling, power save, BT coex all inside firmware), so less chip-level PHY work than Realtek, but many commands and per-generation API versions. Linux mvm leans on mac80211 (GPL-2 only), so its upper half must be rewritten on Hydra's station rather than ported; iwm/iwx show a self-contained shape | **4–6** (iwm-like scope: one generation, 7260–9560) |
| **mt76 (MediaTek)** | `ISC` (most files; some newer ones `BSD-3-Clause-Clear`) | MT7601U (Wi-Fi 4 1x1, USB), MT7610U/MT7612U (Wi-Fi 5, USB), MT7921AU (Wi-Fi 6/6E 2x2, USB: the common "Linux-friendly" AX adapter), MT7921E/MT7922 (PCIe, in many AMD laptops), MT7925 (Wi-Fi 7) | `mediatek/*.bin`; MediaTek's licence in linux-firmware (redistribution as is) | For MT7921AU: the "connac2" MCU command interface (firmware does scanning and much of the MAC), USB bulk transport (as today), HE rates. mt76's common layer is permissive and small; like iwlwifi it sits on mac80211, so only the chip half is ported | **3–4** for MT7921AU; MT7612U **2–3** |

## Users per effort

- **Most users for the least work:** the rtw88 USB family. It reuses everything, and the
  per-chip work is bounded (1–2 waves). The RTL8822BU and RTL8822CU are in many cheap AC1200
  sticks. The 8723DU is the low end (N150 + Bluetooth), and the 8822CU also brings
  Bluetooth 5 for `bt-hci`. Order: **RTL8822BU → RTL8822CU → RTL8723DU**.
- **Laptops:** Intel. Most laptops and NUCs since 2014 have an Intel card, the lab NUC's
  model was usually sold with a 7260 (check with `lspci`). It is the biggest group of users, but it needs PCIe DMA Wi-Fi first and
  is the largest single effort. Do it as one generation (the `mvm` 7260–9560 range, modelled
  on OpenBSD's ISC `iwm`). Only then do AX2xx (`iwx`-like).
- **Wi-Fi 6 USB:** MT7921AU. It is the adapter Linux users are told to buy. It needs one
  new command interface, and its permissive licence makes the port straightforward. A good
  second family after the rtw88 USB chips if Wi-Fi 6 is wanted without PCIe.
- **rtw89:** later. It is a new MAC generation with large per-chip calibration code, and
  most rtw89 chips are PCIe laptop cards. Users on those laptops are better served after
  PCIe Wi-Fi exists (for Intel).

**Recommendation.** After S4:

1. rtw88 RTL8822BU, then RTL8822CU (one stick each, about 15–25 EUR).
2. In parallel, the PCIe DMA path for Wi-Fi, followed by Intel 7260-class `iwm` scope (the
   NUC's internal card if `lspci` shows one, so no purchase).
3. MT7921AU if a Wi-Fi 6 USB adapter is wanted.

None of these needs GPL-2-only code. For iwlwifi and mt76, the mac80211-dependent halves
are rewritten on Hydra's station, which is already done for rtw88.

## Licence notes

- **Dual GPL-2.0 OR BSD-3-Clause** (rtw88, rtw89, iwlwifi): ported under BSD-3-Clause with
  the notice kept (as `wifi-rtw88/THIRD-PARTY.md`). Only files with that SPDX line are used.
- **ISC** (mt76, OpenBSD iwm/iwx): ported with the ISC notice. This is compatible with
  GPL-3.0.
- **GPL-2.0-only** (mac80211, cfg80211, some vendor out-of-tree drivers such as Realtek's
  `88x2bu`, `8821cu` and `rtl8812au` trees): never copied. They may be read only for
  register facts that are also in a permissive source, and the dual-licensed in-tree driver
  is always the source.
- **Firmware** blobs stay Ubuntu's (`linux-firmware`), read from the pool, pinned by
  SHA-256, and never redistributed by Hydra (as for rtw88). Their licences forbid reverse
  engineering; the drivers only send them to the chip.
