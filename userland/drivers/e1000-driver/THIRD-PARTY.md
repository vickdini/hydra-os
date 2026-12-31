# Third-party code in e1000-driver

Hydra is GPL-3.0-only. This driver's PCH LAN code (the Lynx Point and Wildcat Point
adapters, I217 and I218: the `pch` model) is **ported from Intel's e1000 shared code as
FreeBSD carries it** (`sys/dev/e1000/`, freebsd-src main, December 2026). Those files carry
`SPDX-License-Identifier: BSD-3-Clause` (checked on every file used); BSD-3-Clause is
compatible with GPL-3.0. The notice below is kept as that licence requires; it is also in
`src/main.rs`, at the PCH register block. Hydra's own code in this directory (and Hydra's
changes to the ported code) is GPL-3.0-only.

No code of Linux's e1000e driver (GPL-2.0) is used. (The wave-11 and wave-28 PCH code once
cited Linux e1000e in its comments; w29-n review 2 checked each of those parts against the
FreeBSD functions below, aligned them where they differed and replaced the references.)

## The files used and their SPDX lines

| File | SPDX-License-Identifier |
|---|---|
| `e1000_ich8lan.c` | `BSD-3-Clause` |
| `e1000_ich8lan.h` | `BSD-3-Clause` |
| `e1000_phy.c` | `BSD-3-Clause` |
| `e1000_phy.h` | `BSD-3-Clause` |
| `e1000_mac.c` | `BSD-3-Clause` |
| `e1000_defines.h` | `BSD-3-Clause` |
| `e1000_regs.h` | `BSD-3-Clause` |
| `e1000_hw.h` | `BSD-3-Clause` |

## The BSD-3-Clause notice

```
Copyright (c) 2001-2020, Intel Corporation
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

 1. Redistributions of source code must retain the above copyright notice,
    this list of conditions and the following disclaimer.

 2. Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in the
    documentation and/or other materials provided with the distribution.

 3. Neither the name of the Intel Corporation nor the names of its
    contributors may be used to endorse or promote products derived from
    this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
POSSIBILITY OF SUCH DAMAGE.
```

## What was ported

| `src/main.rs` | From the shared code |
|---|---|
| PCH register and bit constants | `e1000_ich8lan.h`, `e1000_defines.h`, `e1000_regs.h`, `e1000_phy.h`; device IDs from `e1000_hw.h` |
| `Nic::acquire_swflag`, `release_swflag` | `e1000_acquire_swflag_ich8lan`, `e1000_release_swflag_ich8lan` |
| `Nic::reset_blocked` | `e1000_check_reset_block_ich8lan` |
| `Nic::toggle_lanphypc` | `e1000_toggle_lanphypc_pch_lpt` |
| `Nic::phy_id`, `phy_accessible_locked` | `e1000_get_phy_id`, `e1000_phy_is_accessible_pchlan` |
| `Nic::phy_make_reachable_locked`, `pch_phy_reachable` | `e1000_init_phy_workarounds_pchlan` (Lynx Point part) |
| `Nic::pch_resume` | `e1000_resume_workarounds_pchlan`, `e1000_disable_ulp_lpt_lp`, `e1000_init_phy_workarounds_pchlan` |
| `Nic::phy_reset` | `e1000_phy_hw_reset_generic`, `e1000_get_cfg_done_ich8lan`, `e1000_post_phy_reset_ich8lan` (Lynx Point part) |
| `Nic::pch_oem_bits` | `e1000_oem_bits_config_ich8lan` (D0) |
| `Nic::pch_hw_bits` | `e1000_initialize_hw_bits_ich8lan` |
| `Nic::kmrn` | `e1000_read_kmrn_reg_locked`, `e1000_write_kmrn_reg_locked` |
| `Nic::link_check` (K1 part), `K1_WORKAROUND_IDS` | `e1000_k1_workaround_lpt_lp`, its call in `e1000_check_for_copper_link_ich8lan` |
| `Nic::reset` (PCH part) | `e1000_reset_hw_ich8lan`, `e1000_disable_pcie_master_generic` |
| `Nic::wuc_phy`, `hv_phy_sc` (w30-n) | `e1000_enable_phy_wakeup_reg_access_bm`, `e1000_disable_phy_wakeup_reg_access_bm`, `e1000_access_phy_wakeup_reg_bm`, `__e1000_read_phy_reg_hv` / `__e1000_write_phy_reg_hv` (the page 800 case) |
| `Nic::pch_resume`'s proxy step (w30-n) | `e1000_resume_workarounds_pchlan` ("Disable Proxy": `I217_PROXY_CTRL` = 0 without firmware) |
| `Nic::sw_lcd_config`, `write_smbus_addr`, `lcd_region` (w30-n) | `e1000_sw_lcd_config_ich8lan`, `e1000_write_smbus_addr` |

| `src/pchnvm.rs` (w30-n) | From the shared code |
|---|---|
| `Nvm::init` | `e1000_init_nvm_params_ich8lan` (the flash region from GFPREG) |
| `Nvm::bank` | `e1000_valid_nvm_bank_detect_ich8lan` (the signature byte case) |
| `Nvm::read_word`, `read_data`, `cycle_init`, `cycle` | `e1000_read_nvm_ich8lan`, `e1000_read_flash_word_ich8lan`, `e1000_read_flash_data_ich8lan`, `e1000_flash_cycle_init_ich8lan`, `e1000_flash_cycle_ich8lan` |
| `lcd_entries` | the extended configuration walk of `e1000_sw_lcd_config_ich8lan` |

What is not ported, and where the driver differs, is listed in `docs/nuc-fixes-w29.md`
(section 2) and `docs/nuc-fixes-w30.md` (section 2). Hydra's own: the 8254x/82574 code, the rings, the request loop, `src/rxwatch.rs`
(the receive-path watchdog and the replug logic) and the logging.
