# Intel Haswell rendering (wave 14, Group R)

Mesa's `crocus` driver (Gen 7.5) on Hydra: the i915 render node, the render engine in the
`intel_gpu` driver, and the security of user batches. This document records what crocus
needs, where each part lives, what keeps one program's GPU work away from memory that is
not its own, and what is still open.

## 1. What crocus calls (the trace)

Traced from **Mesa 26.0.8's source** (the version in the pool's Ubuntu 26.04) and libdrm,
not from `strace` on a Linux machine (no Haswell Linux box was at hand). In order:

1. **Device:** `DRM_IOCTL_VERSION` (the name "i915" chooses the Intel path), libdrm's
   `drmGetDevice2` through sysfs (`/sys/dev/char/226:128/device/{vendor,device,...}`: the
   loader picks crocus from the PCI id), `GETPARAM` CHIPSET_ID (4), REVISION (32),
   CS_TIMESTAMP_FREQUENCY (51), MMAP_GTT_VERSION (40), HAS_CONTEXT_ISOLATION (50) and the
   optional ones (HAS_USERPTR_PROBE, slice/subslice/EU counts: "not supported" is fine on
   Gen 7), `QUERY` (topology: "not supported" makes Mesa use its tables),
   `GET_APERTURE`, `CONTEXT_GETPARAM` GTT_SIZE.
2. **Buffers:** `GEM_CREATE`, `SET_TILING`/`GET_TILING` (and a create, tile, get, close at
   start to learn the bit-6 swizzle), `GEM_CLOSE`, `MMAP_OFFSET` then `mmap` of the node,
   `SET_DOMAIN`, `SET_CACHING`, `BUSY`, `GEM_WAIT`, `MADVISE`; PRIME export/import.
3. **Contexts:** `CONTEXT_CREATE`, `CONTEXT_SETPARAM` RECOVERABLE and PRIORITY,
   `GET_RESET_STATS`, `CONTEXT_DESTROY`.
4. **Work:** `EXECBUFFER2` with RENDER | NO_RELOC | BATCH_FIRST | HANDLE_LUT and a fence
   array of syncobjs (in the cliprects fields), with relocations; crocus never chains
   batches and uses the render ring only (no blitter ring).
5. **Sync objects:** `SYNCOBJ_CREATE`/`DESTROY`/`WAIT`/`HANDLE_TO_FD`/`FD_TO_HANDLE`.
6. **Other:** `REG_READ` of the timestamp (0x2358 | 1), `USERPTR` (optional: refused).

What crocus emits into batches (it matters for the checker, §4): 3D state and primitives,
PIPE_CONTROL, MI_STORE_DATA_IMM, MI_LOAD_REGISTER_IMM/MEM/REG and MI_STORE_REGISTER_MEM
on the L3 configuration (0xB010-0xB038, 0xE49C), stream output (0x5200-0x52FF),
MI_PREDICATE and the indirect-draw registers (0x2400-0x2447), the CS general registers
(0x2600-0x267F) and the statistics and timestamp (0x2310-0x237F), MI_MATH, MI_PREDICATE.
It never sets the global-GTT bits.

## 2. Where things live

```
Mesa (crocus) --ioctl--> renderD128 --> display-server (i915.rs: the i915 uAPI)
                                          |  buffers: DMA memory objects (contiguous,
                                          |  coherent through the LLC), relocations,
                                          |  syncobjs, per-file address spaces
                                          v  MSG_GPU_I915_* (+ the 1 MiB staging buffer)
                                       intel_gpu (engine.rs, render.rs: the render engine)
                                          |  checks and copies each batch, maps buffers
                                          v  into the file's PPGTT, rings, contexts, hangs
                                       Haswell render engine (RCS)
```

- **The render node is display-server's,** as for 14-V's virgl: display-server already
  serves 226:128, owns the DRM files and their buffers (dumb, PRIME), and KWin's later
  PRIME scanout of GPU-rendered buffers stays in one process. display-server answers the
  i915 calls itself (`userland/drivers/display-server/src/i915.rs`) and forwards only what
  needs the hardware to `intel_gpu` (`MSG_GPU_I915_VM`, `CTX`, `MAP`, `EXEC`, `WAIT`,
  `HWS`, `TIMESTAMP`; protocol GR block, 0xB080-0xB086, `GPU_F_I915`). Which back end
  the node speaks is decided at start: virgl when a virtio-gpu renders 3D, i915 when
  `intel_gpu` offers its render engine; 14-V's virgl path is unchanged.
- **The render engine is the driver's** (`userland/drivers/intel-gpu/src/engine.rs`):
  forcewake, the render ring and its status page, hardware contexts (`MI_SET_CONTEXT`),
  per-file address spaces (full PPGTT), sequence numbers with a user interrupt after each
  batch, hang detection and reset. It starts with the boot word `intelrender`
  (`intelrender=test` adds the self tests; off by default until NUC run A proves it).
- **Batches** come to the driver as dwords in the staging buffer. The driver checks them
  (§4) and copies them into a **shadow** buffer of its own, mapped into the file's address
  space above the range display-server hands out (the top 64 MiB of the 2 GiB space);
  the ring starts the shadow, never the program's buffer.
- **Completion:** the driver writes each batch's sequence number into the status page;
  display-server maps that page read-only (`MSG_GPU_I915_HWS`) and answers BUSY and
  short waits without a message.
- **Memory:** buffers are display-server's DMA memory objects (contiguous; at most 16 MiB
  each, the kernel's `DMA_MAX`). Before mapping one into a PPGTT the driver asks the kernel
  that display-server holds that memory (`LX_MEM_DMA_HELD`, 14-I's check), so neither
  process can make the GPU reach memory that is not a graphics buffer.
- **The kernel** stops the render engine (`igfx::render_stop`: ring stopped, render reset)
  when `intel_gpu` or display-server goes, before their memory is freed, so a running
  batch never writes into freed pages.

## 3. The security question

The display engine only reads memory; the render engine writes it. Hydra leaves the
graphics DMAR unit off (14-I), so the GPU's addresses are physical. The requirement:
**a program's batch must not read or write memory outside its own buffers, and must never
get the global GTT or privileged registers.**

### The choice: (b) full PPGTT per file + batches without privileges + a checker

1. **Full PPGTT per DRM file.** Each file gets its own Gen 7 page directory (512 entries,
   2 GiB). Only that file's buffers are mapped; every other entry points at one scratch
   page. Batches run from the PPGTT (`MI_BATCH_BUFFER_START` with Haswell's PPGTT bit), so
   every address a 3D or MI command uses without the global-GTT bit is translated through
   that file's tables. Context switches load the file's directory (PP_DIR_BASE/DCLV) on the
   ring before its batch.
2. **Batches without privileges** (`MI_BATCH_BUFFER_START` with the non-secure bit). The
   hardware then refuses privileged commands and the global-GTT bits in the batch (Gen 7's
   "non-secure batch" rules).
3. **A checker of our own** (`render::check_batch`, written from the PRMs, not from i915's
   command parser) in front of every user batch: every command must have a known length
   and run on the render engine; MI commands only from an allowed list (no
   MI_BATCH_BUFFER_START: no chaining; no MI_SET_CONTEXT, MI_UPDATE_GTT, MI_DISPLAY_FLIP,
   semaphores, MI_REPORT_PERF_COUNT, ...); no global-GTT bit on MI_STORE_DATA_IMM,
   MI_STORE/LOAD_REGISTER_MEM or PIPE_CONTROL; registers in MI_LOAD_REGISTER_* /
   MI_STORE_REGISTER_MEM only from crocus's list (§1); 2D (blitter) commands refused; the
   batch must end. A refused batch fails with EACCES and is counted.
4. **Shadow copies:** the checked dwords are copied into the driver's own buffer, so a
   program cannot change a batch from the CPU after the check.
5. **Hangs:** a batch whose sequence number does not move for 6 s, or whose command address
   does not move for 1.5 s, is a hang: the engine is reset (GDRST), the guilty context is
   banned (Mesa sees the reset through GET_RESET_STATS and makes a new context), other
   contexts are counted innocent and go on. Proven on the model; run A shows it on Haswell.

### What each part protects against

| Threat | Stopped by |
|---|---|
| A batch writes/reads another program's or the kernel's memory by address | the PPGTT (only the file's buffers and the scratch page are mapped) |
| A batch uses a global-GTT address (the framebuffer, other files' directories, the ring) | the hardware (non-secure batch) and the checker (refuses the bit) |
| A batch loads a privileged register (ring, GTT, PP_DIR_BASE, display) | the hardware (non-secure LRI rules) and the checker (register list) |
| A batch jumps to code that was not checked | the checker (no MI_BATCH_BUFFER_START), shadow copies |
| A program rewrites its batch after the check (CPU) | shadow copies |
| A program maps memory that is not a graphics buffer into its space | display-server's buffers only, and the kernel's `LX_MEM_DMA_HELD` check in the driver |
| A batch hangs the GPU | hang detection, engine reset, the context banned |
| The driver or display-server dies while the GPU runs | the kernel stops the render engine before their memory goes |

### Why (a), the graphics DMAR unit, is not part of this step

(a) would bound the *driver's* mistakes too (a wrong page-table entry written by
`intel_gpu` itself), but not one program's batch against another program's buffers: all
graphics memory is in one DMAR domain. It needs the stolen-memory and GTT reserved
regions mapped before translation starts and the integrated-GPU remapping errata handled
(14-I's notes in `src/arch/igfx.rs`), and a NUC run of its own to prove the display still
works. (b) is what keeps programs apart; (a) is defence in depth against the driver and is
left for a later step (it needs no change to (b)).

### What NUC run A showed (2026-12-07, HD 5000)

- A global-GTT write from a batch without privileges is **dropped by the hardware** (the
  `ggtt` canary stayed); the checker refuses it as well.
- In such a batch Haswell **drops MI_LOAD_REGISTER_IMM** but runs MI_STORE_REGISTER_MEM
  (`regs`: GPR0 not loaded, the timestamp stored). So crocus's register loads (L3 setup,
  stream-output offsets, indirect-draw and predicate registers) do nothing today.
- Everything else passed: own batches, unmapped addresses, isolation between two address
  spaces, 20 context switches, the hang found after 6 s and reset in 10 ms with only the
  guilty context banned, 69 us per small batch waited for.
- Run A2 adds `regs-secure`: the same commands in a batch of the driver's, started **with
  privileges from the global GTT** (Linux's way for checked batches on Haswell). If LRI
  runs there and plain stores still go through the PPGTT, checked user batches move to
  that way (the checker becomes the line that keeps registers and the global GTT out, and
  the shadow copies must then be out of the batch's own reach).

### What is left open

- **The GPU can write the shadow.** Gen 7 PTEs have no read-only bit, so the shadow pages
  are writable in the file's PPGTT: a batch could, from the GPU, overwrite a later batch's
  checked copy (of the same file) before it runs. That batch still runs without
  privileges and still sees only its own address space, so this undoes only the checker's
  layer, not the PPGTT or the hardware's checks. Run A's `ggtt` and `regs` lines say what
  Haswell itself enforces in non-secure batches; if the hardware dropped neither, the
  shadows would have to move out of the program's reach (run checked shadows from the
  global GTT as Linux does on Haswell, which needs the checker to be complete).
- **Register commands may be dropped by the hardware** in non-secure batches (Haswell runs
  Linux's parsed batches *with* privileges for that reason). If run A's `regs` line shows
  LRI/SRM dropped, crocus's L3 setup, transform feedback, indirect draws and some queries
  degrade (plain GL drawing does not need them). The fix then is the same as above.
- **No DMAR** (above). A bug in the driver's page-table code can still point the GPU at any
  physical page.
- **Denial of service:** a program can keep the GPU busy with long, legal batches; only
  hangs (no progress) are cut. There is no time slicing between contexts.
- **The blitter ring** is not brought up (crocus does not use it).

## 4. Limits of this version

- Waits for the GPU (SET_DOMAIN, GEM_WAIT longer than the status page answers) block one of
  display-server's two workers while it holds the KMS lock.
- 16 MiB per buffer (DMA objects); 128 MiB of global GTT carved for page directories and
  shadows: about 60 address spaces (open render-node files) at once.
- Sync objects stay inside their file: HANDLE_TO_FD/FD_TO_HANDLE and sync files are
  refused (EOPNOTSUPP); crocus needs them only to share fences with other processes
  (needed for KWin in step 4).
- Swizzling is reported as none, and there are no fence registers: the CPU sees tiled
  buffers as they are in memory (crocus maps them with MMAP_OFFSET and handles tiling).
- A restart of `intel_gpu` loses every context and address space: running GL programs get
  errors (as after a GPU reset in Linux) and must start again; the desktop's KWin will
  need to handle that (step 4).

## 5. Tests

- `tests/host-w14-r`: the engine and the render node against a model Haswell
  (`model.rs`: registers, forcewake, the global GTT, a command streamer that runs the ring
  from the global GTT and batches through the PPGTT and drops privileged parts of
  non-secure batches, GDRST): bring-up, address spaces, isolation, context switches, the
  checker, hangs and bans, a crocus-like ioctl session end to end through display-server's
  i915 layer, bad calls refused.
- The driver's self tests (`intelrender=test`, `selftest.rs`), the same on the model and
  on the NUC: `store`, `ggtt` (INFO), `ggtt-checker`, `regs` (INFO), `unmapped`,
  `isolation`, `switch`, `hang`, `banned`, `after-reset`, `innocent`, `rate`.
- `tests/linux/i915gl.c`: EGL surfaceless + GLES 2 through crocus (clears, a textured quad
  through shaders, a 1024x1024 buffer), run at boot on the NUC by the boot word `gltest`
  (`src/admin/gltest.rs`); its output goes to the boot log.
