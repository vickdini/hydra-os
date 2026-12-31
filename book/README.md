# Hydra: Design and Implementation

> *A Modern Microkernel Operating System in Rust*  
> Inspired by the classic textbook **Operating Systems: Design and Implementation** by Andrew S. Tanenbaum.

---

## Overview

This repository holds the complete LaTeX source for the textbook **"Hydra: Design and Implementation"**. It follows the pedagogical structure of Tanenbaum's MINIX book, modernized for the 2020s with:

1. **Memory-Safe Systems Programming in Rust:** Eliminating buffer overflows, use-after-free, and data races in Ring 0.
2. **64-bit Microkernel Architecture (x86_64 Long Mode & UEFI):** Preemptive scheduling, task control blocks, and high-performance synchronous rendezvous IPC.
3. **Enterprise OpenZFS Storage Engine:** Pool-based storage (`hydrapool`), 32-slot Uberblock Ring, Merkle-tree integrity checks (Fletcher-4), and crash-consistent Copy-on-Write (CoW) transactions.
4. **Ring 3 Isolated Driver Architecture:** Hardware drivers (ATA/AHCI DMA, Intel 82540EM Gigabit NIC, USB, audio) running as unprivileged user-space processes.
5. **Full Linux Binary Compatibility Subsystem:** Hardware `SYSCALL`/`SYSRET` dispatching, POSIX credentials, virtual filesystems (`/proc`, `/sys`, `/dev`) served by ring-3 services, and the ability to run **SDDM, KWin Wayland, KDE Plasma 6, Firefox and Chromium** unmodified on bare metal.
6. **A desktop system around it:** suspend to RAM, Wi-Fi and VPNs, Bluetooth, containers, FreeBSD/macOS/Windows programs, and updates through trial boots (book status: wave 29, December 2026).

---

## Directory Structure

```
book/
├── Makefile                          # Build targets: all, pdf, clean, watch
├── main.tex                          # Master document
├── preamble.tex                      # Typography, packages, TikZ styles, Rust listings
├── references.bib                    # Bibliography
├── main.pdf                          # The compiled book
├── frontmatter/
│   ├── titlepage.tex                 # Title page
│   ├── dedication.tex                # Dedication
│   └── preface.tex                   # Motivation, history, scope, structure
├── chapters/
│   ├── 01_introduction.tex           # Ch 1: OS concepts, microkernel vs monolithic
│   ├── 02_processes_and_threads.tex  # Ch 2: processes, context switching, scheduling, IPC
│   ├── 03_memory_management.tex      # Ch 3: 4-level paging, frame allocator, CoW, memory objects
│   ├── 04_file_systems_zfs.tex       # Ch 4: OpenZFS, TXGs, dnodes, storage services
│   ├── 05_io_and_device_drivers.tex  # Ch 5: DMA, ring-3 drivers, graphics, USB, disks, BitLocker, sound, Bluetooth, printers
│   ├── 06_network_subsystem.tex      # Ch 6: e1000, protocol pipeline, routing, PCH, Wi-Fi, discovery, namespaces, VPN
│   ├── 07_linux_compatibility.tex    # Ch 7: Linux ABI and services, systemd stand-ins, personalities, containers
│   ├── 08_security_and_capabilities.tex # Ch 8: capabilities, least privilege, Linux security interfaces, ABAC
│   ├── 15_power_and_updates.tex      # Ch 9: S3 sleep, restart, boot files, trial boots, updater, live stick
│   ├── 09_source_core.tex            # Ch 10: kernel core, annotated
│   ├── 10_source_storage.tex         # Ch 11: storage engine, annotated
│   ├── 11_source_linux_compat.tex    # Ch 12: Linux ABI and desktop services, annotated
│   ├── 12_source_drivers.tex         # Ch 13: drivers (e1000, receive watchdog, display service), annotated
│   ├── 13_source_linux_engine.tex    # Ch 14: Linux system call implementation, annotated
│   ├── 14_labs.tex                   # Ch 15: laboratory projects
│   └── 09_source_code_tour.tex       # (not included in main.tex; an older source tour)
└── appendices/
    ├── app_a_building_and_running.tex    # App A: toolchains, build, media, VMs, tests
    ├── app_b_syscall_reference.tex       # App B: Linux system calls in Hydra
    ├── app_c_hardware_cheatsheet.tex     # App C: x86_64 registers, MSRs, CRs
    ├── app_d_shell_and_diagnostics.tex   # App D: the console shell's commands, panic triage
    └── app_e_tanenbaum_comparison.tex    # App E: MINIX 3 compared with Hydra
```

File names keep their first numbering; the chapter numbers follow the order of `main.tex`.

---

## Compiling the Book

### Using `make` (Linux / macOS / WSL)
```bash
cd book
make pdf
```

### Using `latexmk`
```bash
latexmk -pdf -synctex=1 main.tex
```

### Using Overleaf / TeX Live / MiKTeX
Simply open or upload the `book/` directory to Overleaf or open `main.tex` in TeXstudio / VS Code with LaTeX Workshop. Set `main.tex` as the root document.

