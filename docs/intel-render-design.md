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
  (§3) and copies them into a **shadow** buffer of its own, mapped only in the global GTT;
  the ring starts the shadow (with privileges, from the global GTT), never the program's
  buffer.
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

### The choice: (b) full PPGTT per file + a complete checker + privileged shadows

This is Linux's scheme on Haswell, written anew from the PRMs and Mesa's genxml. It was
first built with batches *without* privileges; NUC run A showed that Haswell then drops
MI_LOAD_REGISTER_IMM, which crocus needs, and run A2 showed that a privileged batch from
the global GTT runs it while its plain addresses still go through the PPGTT.

1. **Full PPGTT per DRM file.** Each file gets its own Gen 7 page directory (512 entries,
   2 GiB). Only that file's buffers are mapped; every other entry points at one scratch
   page. Every address a 3D, media or MI command uses without the global-GTT bit is
   translated through that file's tables. Context switches load the file's directory
   (PP_DIR_BASE/DCLV) on the ring before its batch.
2. **A complete checker** (`render::check_batch`) in front of every user batch:
   - lengths from Mesa's genxml for Gen 7.5 (`tools/genxml_lengths.py` generates
     `gen75_cmds.rs`; the table crocus's own encoders come from), so the walk can never
     take data for a header; render-engine commands only (no 2D, no video engine);
   - MI commands only: NOOP, ARB_CHECK, BATCH_BUFFER_END, PREDICATE, MATH,
     STORE_DATA_IMM, LOAD_REGISTER_IMM/MEM/REG, STORE_REGISTER_MEM (what crocus, blorp and
     mi_builder emit on Haswell); no BATCH_BUFFER_START (no chaining), no SET_CONTEXT,
     UPDATE_GTT, STORE_DATA_INDEX, semaphores, REPORT_PERF_COUNT, ...;
   - no global-GTT bit on MI_STORE_DATA_IMM, MI_LOAD/STORE_REGISTER_MEM or PIPE_CONTROL,
     and no PIPE_CONTROL Store Data Index (a write into the status page) or LRI post-sync
     operation (a register write);
   - registers only from crocus's list: statistics and the timestamp, MI_PREDICATE and
     3DPRIM_*, GPGPU_DISPATCHDIM*, CS_GPR*, the stream-output counters and offsets, the L3
     configuration, SCRATCH1, CHICKEN3;
   - the batch must end. A refused batch fails with EACCES (as Linux's parser does; crocus
     then aborts, as on Linux) and the driver logs the command and the dwords around it.
3. **Privileged shadows in the global GTT:** the checked dwords are copied into the driver's
   own buffer, mapped only in the global GTT, and started from there with privileges
   (`MI_BATCH_BUFFER_START` without the PPGTT and non-secure bits). The program can change
   the copy neither from the CPU (its memory is the driver's) nor from the GPU (the global
   GTT is out of its batches' reach: every way to address it is refused).
4. **Hangs:** a batch whose sequence number does not move for 6 s, or whose command address
   does not move for 1.5 s, is a hang: the engine is reset (GDRST), the guilty context is
   banned (Mesa sees the reset through GET_RESET_STATS and makes a new context), other
   contexts are counted innocent and go on (NUC run A: found after 6.0 s, reset in 10 ms).

### What each part protects against

| Threat | Stopped by |
|---|---|
| A batch writes/reads another program's or the kernel's memory by address | the PPGTT (only the file's buffers and the scratch page are mapped) |
| A batch uses a global-GTT address (the framebuffer, other files' directories, the ring, the shadows) | the checker (every global-GTT bit, Store Data Index) |
| A batch loads a privileged register (ring, GTT, PP_DIR_BASE, display) | the checker (register list, no LRI post-sync) |
| A batch jumps to code that was not checked | the checker (no MI_BATCH_BUFFER_START; lengths from genxml) |
| A program rewrites its batch after the check (CPU or GPU) | shadow copies in the driver's memory, mapped only in the global GTT |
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
- **Run A2** (`regs-secure`): in a batch of the driver's started with privileges from the
  global GTT, LRI and SRM run and the plain store went through the PPGTT. crocus loaded
  (`Mesa Intel(R) HD Graphics 5000 (HSW GT3)`, ES 3.2), but its first batch was refused:
  3DSTATE_VF_STATISTICS (0x680B) had been decoded as two dwords, and the checker read data
  as a header. Lengths now come from genxml, and user batches run the privileged way.

### What is left open

- **The checker is the line** for registers and the global GTT (batches run with
  privileges, as Linux's parsed batches do on Haswell). It is complete by construction for
  lengths (genxml) and small for the rest (an allow list), and host tests run every
  render command of genxml and every MI command through it.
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
- Swizzling is reported as none, and since run A3 it is turned off in the hardware too
  (TILECTL, ARB_MODE, DISP_ARB_CTL; the firmware's values are logged). There are no fence
  registers: every mmap kind, MMAP_GTT included, gives the buffer as it is in memory.
  crocus reads and writes tiled images with MAP_RAW and (de)tiles them itself, so this is
  right for its transfers; only a non-RAW map of a tiled buffer (`crocus_bo_map` then
  expects a detiled GTT view) would see tiles. None of the captured paths does that.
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
  through shaders; since run A3 big read-backs with every pixel checked and position-coded
  pictures, below), run at boot on the NUC by the boot word `gltest`
  (`src/admin/gltest.rs`); its output goes to the boot log.
- Real crocus batches (`tests/host-w14-r/captures`, `capture_tests.rs`): recorded from
  Ubuntu 26.04's own Mesa 26.0.8 crocus on Mesa's Intel no-op drm-shim posing as the NUC's
  HD 5000 (0x0A26), patched to dump every execbuffer and to export/import PRIME buffers
  (`tools/crocus_capture/`; built only under `/opt/u2604/tmp/os93-mesa` from pip wheels,
  no apt, folder deleted afterwards). `tests/linux/crocus_capture.c` drives six phases:
  clears (colour, depth/stencil, scissored, masked), draws (shaders, mipmaps, blending,
  indexed + instanced, UBOs, stencil, lines, points), blorp blits (BlitFramebuffer same
  size/scaled/flipped, CopyTexSubImage, ReadPixels, PBOs, CopyBufferSubData), queries
  (occlusion, fences, transform feedback), compute (direct and indirect dispatch) and
  KWin 6's DRM path (X-tiled GBM scanout buffers imported as EGLImages and rendered
  through FBOs, a client dma-buf imported as a texture, blended window quads). All 29
  batches pass the checker unchanged; a captured KWin batch with a ring register, a GGTT
  store, a chain or no end is refused. Crocus itself was not rebuilt (it needs LLVM/CLC);
  only the shim was.

## 6. Step 4: KWin composites on the GPU

- **card0 speaks i915** when the render engine is up (KWin opens the card node, not the
  render node): GEM, contexts, execbuffer and sync objects as on renderD128.
- **A crocus buffer becomes a framebuffer** (ADDFB2 of a GEM handle): X-tiled when
  SET_TILING said so or the modifier is `I915_FORMAT_MOD_X_TILED`; the pitch must be a
  multiple of 512 and the buffer hold whole tile rows. The buffer is remapped **uncached**
  in every address space that has it (the display engine does not see the LLC; crocus
  marks such buffers as external, so its MOCS defers to the PTE), and what the LLC holds of
  it is flushed once. No CPU flush per frame after that (`Fb.gpu_drawn`).
- **Flips wait for the drawing:** a flip to a buffer the render engine still writes waits
  for its sequence number (at most 200 ms); while it waits the screen thread polls every
  250 us. `intel_gpu` scans tiled planes out with DSP_TILED and DSPTILEOFF
  (`GPU_RES_X_TILED` in the resource's format word).
- **The gate:** KWin stays on QPainter (`KWIN_COMPOSE=Q` in /etc/environment) unless this
  boot's GL test passed. `gltest` (boot word) runs i915gl twice; when both runs print
  `I915GL PASS` (the whole test; since run C) and the boot word `kwingl` is given, the
  kernel writes this boot's ID to `/run/hydra-kwin-gl` in /ubuntu, and
  `/etc/xdg/plasma-workspace/env/hydra-kwin-gl.sh` (written at every boot) then clears
  `KWIN_COMPOSE`, so KWin tries OpenGL (falling back to QPainter itself). An old marker
  (another boot ID) or an old kernel counts for nothing.

### What NUC run A3 showed (2026-12-07)

- crocus renders on the NUC: self tests 0 failed, clears PASS, draw PASS, no batch
  refused (i915 totals: 64 batches, 58 relocations, 30 binds, 10 waits).
- The **1024x1024 test failed with exactly 1640 of 2560 samples wrong in both runs**
  (about 64%). A uniform clear colour hides any reordering of pixels, so the wrong samples
  held something that was not written, not something moved: stale or unwritten data, not
  tiling or swizzling. Deterministic counts point away from a race.
- Open candidates: CPU/GPU cache coherency on the read-back (64% is close to the share of a
  4 MiB buffer the NUC's 3 MiB LLC can hold), a mapping problem of big buffers, or the
  read-back path crocus takes for big surfaces. They cannot be told apart without the NUC.
- **For run B:** i915gl checks every pixel of 1024x1024 buffers six ways (clear, clear +
  glFinish, a drawn fill, a scissored clear, read in bands, read through a PBO) and of
  128..2048 buffers, and says what the wrong pixels hold (the previous colour, the
  program's 0x11 fill = never written, zero, other), which rows, how many 64-byte lines are
  partly wrong, and the first and last; position-coded pictures (drawn by a shader, and
  uploaded as a texture then drawn) show placement errors as "x,y holds x',y'".
  display-server logs where buffers of 1 MiB or more are bound, and `intel_gpu` logs the
  firmware's swizzle settings before turning swizzling off.
- **(Until run C) the gate did not wait for the big test** (it could not be made sure of without the NUC):
  KWin's GL compositing needs the clears and draw tests (`I915GL BASIC PASS`) in both runs.
  The full result (`I915GL PASS` or `FAIL big`/`pattern`) is in the log next to the gate's
  line.

### What NUC run B showed (2026-12-07)

- **KWin composited on the GPU** (gate ON): i915 totals up to 9819 batches, 2 scanout
  buffers, no `60s gpu flush` lines while KWin drew (no CPU flush per frame); presents 245
  to 1846 a minute with 9.8 to 20 ms average. kwin_wayland used 3.5 to 7% CPU, Firefox with
  WebGL open about 24%. Flips never waited for the render engine: KWin finishes its frame
  before it commits (the wait itself is covered by `kwin_shows_a_buffer_crocus_drew`).
- **`service kill intel_gpu` took KDE down:** the restarted driver kept the picture, but
  every kwin_wayland (the session's and the greeter's, 66 starts) aborted. Cause: the render
  node kept the dead driver's staging memory, status page, address-space and context ids;
  batches went through memory the new driver never reads and were refused, and crocus
  aborts on any execbuffer error but EIO. Fixed: display-server notices a new run of the
  driver (`I915Hw::instance`, the generation's top bits = its process id), forgets every
  space, binding and context (buffers are its own memory and stay), finds the staging memory
  and status page again, treats old fences as done, and fails each context's next batch
  with EIO once; crocus then makes a new context, sends its whole state again and reports
  the reset (GET_RESET_STATS: innocent). A context made while the driver is down gets its
  driver context at its first batch. The driver refuses any call made for an earlier run
  (ESTALE), so an old id never reaches whatever has that id now. Host test:
  `crocus_goes_on_after_the_driver_restarts`.
- **Fallback:** if kwin_wayland still dies by a signal in a GPU-compositing boot, the marker
  becomes "off": new sessions (the next login) composite in software.
- **The gltest results were lost from the log:** 28 KiB of `boot007.txt` (file offsets
  0x4000 to 0xAFFF) held other data (an ELF file, `libspa-v4l2.so`, and dpkg names) instead
  of the log, and the same boot logged a ZFS checksum failure. The results now go into the
  log twice more (`[gltest again]`, 2 and 10 minutes later), and the CPU samples into the
  log only. **Cause (not the GPU):** zfs-server attaches the USB disk driver's window and
  fills it for its own pool I/O at any time; the kernel's block layer (the boot-log writer,
  every 20 s) used the same window, guarded only by kernel-side holds, so each overwrote the
  other's data: the log got a pool write (a dpkg file being installed) and a pool block got
  log text. The bad range is aligned to the file's 4 KiB clusters, not to the log's pages in
  RAM (the log starts 64 bytes into its page), and the slots held only line ends before, so
  it came in by a disk write. Fixed: the kernel sends its requests for zfs-server's disk to
  zfs-server (`FS_RAW_BLOCK`, `zfs-server/src/rawblock.rs`), which makes them between its
  own; it refuses writes to the pool view and requests from vfs-server's clients. The first
  one logs `[blockdev] ... requests go through zfs-server`; a checksum failure now logs
  `[!!!] OpenZFS: CHECKSUM ERROR in pool block N`. Host tests: `rawblock_tests`.
  The GPU side was checked too: buffers stay bound while busy, a closed file's pages now stay
  until its last batch has ended even past the close's 5 s wait
  (`a_file_closed_on_a_hung_batch_keeps_its_pages_until_the_reset`), a dead driver's work
  is stopped by the kernel before display-server forgets its spaces, and the driver maps
  only display-server's held DMA objects.
- **The "Install Hydra" icon** (a 256x256 PNG) did not show under GPU compositing; theme
  icons did. Not found yet; i915gl now also draws a 256x256 texture with GPU-made mipmaps
  at 48x48 (`test mipmap`), the path Plasma takes for such an icon.

### What NUC run C showed (2026-12-08) and the merged state

- **Storage fixed:** `[blockdev] ... requests go through zfs-server`, no checksum errors,
  the gltest lines intact.
- **Swizzling was not the change:** the firmware's DISP_ARB_CTL 0x16661056 has bit 13
  clear and TILECTL and ARB_MODE were 0: swizzling was already off.
- **Big, pattern and mipmap failed almost completely:** writes lost from a 4 MiB boundary
  on (`clear #0`: rows 736 to 1023 zero; later buffers all zero; drawn fills of a buffer
  already reached passed). Cause: Haswell keeps the page-directory entries it read when
  PP_DIR_BASE was loaded; the engine loaded it only at context switches, so a page table
  added for a running context was not seen and its writes went to the scratch page. Fixed:
  a space with a new table is loaded again before its next batch (`pd_dirty`, as Linux's
  pd_dirty_rings). Host test: `a_new_page_table_reaches_the_gpu_without_a_context_switch`
  (the model GPU now caches the directory like the hardware).
- **The hang:** FAULT 0x1000a819 = valid, global GTT (bit 11), page 0x1000a000, the page
  of ACTHD 0x1000a23c: the command streamer fetched a shadow batch through a global-GTT
  entry its TLB still held from before (the shadow's address was reused). The driver never
  emptied the global GTT's TLB (Linux writes GFX_FLSH_CNTL after each change). Fixed:
  `ggtt_invalidate` after every map and unmap, before the memory goes back. Host test:
  `shadows_at_reused_global_addresses_never_fault` (the model has a global-GTT TLB). The
  head value 0xa05b14 is the wrap count (bits 21 up) and offset 0x5b14: not a bad read.
  Context 115's owner is not in the log; the hang came about 10 s after Firefox started.
- **The freeze (not proven):** a stale global-GTT entry that still pointed at a freed
  shadow page would run whatever the page held by then as a privileged batch (register
  loads, global-GTT writes): a way to corrupt memory or the GPU's state with no panic,
  and the run C fault shows such stale entries existed. Also, one driver call at a time:
  a wait of up to 60 s held up every flip (`call to 0x33 ... no reply`); display-server
  now waits in 20 ms slices.
- **Merged state:** the Intel display stays the default on Haswell; the render engine and
  the i915 render node only with the boot word `intelrender`; KWin's GPU compositing only
  with `gltest kwingl` and now only when the whole GL test passed in both runs. Without
  `intelrender`, crocus clients (Firefox, apps) never reach the render engine.
