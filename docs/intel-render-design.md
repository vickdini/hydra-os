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
  hangs (no progress) are cut. w31-g: the driver schedules between contexts at batch
  boundaries (§7): the compositor goes first, the others take turns, and a batch that holds
  the GPU for 2 s while another program waits is reset. Haswell cannot preempt inside a
  batch, so one batch of up to 2 s can still delay the desktop.
- **The blitter ring** is not brought up (crocus does not use it: w31-g checked Mesa
  26.0.8's source, crocus and hasvk submit to the render ring only).

## 4. Limits of this version

- Waits for the GPU (SET_DOMAIN, GEM_WAIT longer than the status page answers) block one of
  display-server's workers. w31-g review 3: without the KMS lock for programs' calls
  (GEM_WAIT, SET_DOMAIN, syncobj WAIT end with the internal `EDEFER`; the worker waits
  in the driver and runs the call again, the deadline kept from the call's start);
  closing a file still waits under the lock (at most 5 s per ticket). Review 4:
  display-server has four workers (`workers=4` from the supervisor) and at most three
  wait outside the lock at once: a fourth such call is answered EAGAIN at once (Mesa's
  `intel_ioctl` and libdrm's `drmIoctl` repeat it), so the compositor always finds a
  worker. The runs again wait for the tickets the first run took (a buffer submitted to
  again, or a sync object destroyed, reset or fenced again meanwhile, changes nothing; a
  driver restart ends the wait), a signal answers EINTR between 20 ms slices, a restart
  (ESTALE) runs the call again and any other error of the wait is the answer. A GEM_WAIT
  with a timeout that gets EAGAIN starts its timeout again when Mesa repeats it.
- 16 MiB per buffer (DMA objects); 128 MiB of global GTT carved for page directories and
  shadows: about 60 address spaces (open render-node files) at once.
- w31-g: sync objects and sync files cross processes (§7). Timeline syncobjs
  (TIMELINE_WAIT, QUERY, TRANSFER, the execbuffer's timeline-fence extension) are still
  refused: crocus does not use them; hasvk (Vulkan) needs them (`docs/vulkan-plan.md`).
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

## 7. Wave 31 (31-G): sharing, fairness, hangs, the default switch

What crocus really uses (Mesa 26.0.8's source, the version the pool's Ubuntu ships, read
in w31-g): **sync files across processes** (KWin's `EGL_ANDROID_native_fence_sync` and
Firefox's DMA-BUF surfaces: `crocus_fence_get_fd` = SYNCOBJ_HANDLE_TO_FD with
EXPORT_SYNC_FILE, SYNC_IOC_MERGE, FD_TO_HANDLE with IMPORT_SYNC_FILE; the execbuffer's
FENCE_IN/FENCE_OUT and fence array), **context priorities** (LOW/MEDIUM/HIGH through
CONTEXT_SETPARAM PRIORITY; `EGL_IMG_context_priority`, KWin asks for HIGH), and **reset
reports** (GET_RESET_STATS: a guilty context, or `-EIO` from the execbuffer, makes crocus
replace its hardware context and report a reset to the program; any other error aborts).
It uses neither the blitter ring nor timeline syncobjs. The DMA_BUF sync-file ioctls
(EXPORT/IMPORT_SYNC_FILE) are used by Vulkan's window system code, zink, llvmpipe and
Venus, not by crocus; they are served too (hasvk refuses to start without them).

### Sync files and shared syncobjs

- A syncobj holds a fence (the batch tickets it waits for, one per context). Its
  descriptor (HANDLE_TO_FD without flags, `"/syncobj"`) can be imported by any process:
  both files then name one object (reference counted, freed at the last close).
- A sync file (HANDLE_TO_FD with EXPORT_SYNC_FILE, EXECBUFFER2's FENCE_OUT, DMA_BUF
  EXPORT_SYNC_FILE, `"/sync_file"`) holds a copy of the fence. Both descriptors are
  display-server objects of the new kind `LX_OBJ_KIND_SYNCFILE` (88); `poll` says POLLIN when every ticket is
  done (display-server looks every 1 ms while one waits), SYNC_IOC_MERGE joins two,
  SYNC_IOC_FILE_INFO reports the status. FENCE_IN, IMPORT_SYNC_FILE and DMA_BUF
  IMPORT_SYNC_FILE make a later batch wait for it.
- Implicit sync as Linux does it: a batch that uses a buffer another context wrote last
  waits for that batch (EXEC_OBJECT_WRITE is not trusted: every use counts).

### Fairness: the scheduler in `intel_gpu`

Haswell's render engine has no resumable preemption, so the driver schedules at batch
boundaries. A submit returns a **ticket** (what display-server and Mesa see as the
sequence number); the batch waits in its context's queue and reaches the ring when it is
picked. Tickets are written to 256 status-page slots (HWS 0x800, the slot of ticket t is
t mod 256; a new ticket skips a slot whose ticket is unfinished, so a slot is never
reused while its ticket is awaited); the ring's own sequence numbers stay internal.
Limits (review round 1): one context has at most 48 unfinished tickets, and the contexts
outside the compositor's class 192 together (the compositor keeps the rest). A submit
over its limit gets EAGAIN from the driver at once (one look at what finished and one
fill of the ring first, no wait: the driver serves one call at a time and display-server
holds its KMS lock during the call). display-server then waits 1 ms with the KMS lock
free before it answers (review 3: one worker at a time; the other yields), and Mesa's
`intel_ioctl` repeats the call. So the program over
its limit slows down, and the compositor's calls, flips and the cursor go on meanwhile.
(Before review round 1, one window for everybody let a long batch plus 191 small ones
hold up the compositor's submits for 2 s and then fail them. In round 1 the driver waited
up to 20 ms for room inside the call, with the KMS lock held: review round 2 moved the
wait out.)

- Picking: the highest class first (the DRM master's contexts, KWin, get class 1; a
  program may lower its own priority, raising it needs the master or CAP_SYS_NICE, else
  EPERM), the others in turn (round robin). A batch whose dependencies (implicit or
  explicit, other contexts' tickets) have not reached the ring waits, so the order the
  programs asked for holds across contexts.
- Depth: with one busy context up to 8 batches sit in the ring (no cost), with several at
  most 2, so a compositor batch waits for at most two client batches. A compositor batch
  that arrives while one program alone filled the ring waits behind up to 8 of its
  batches once.
- A reset blames the batch that was first unfinished when the hang was found: if it
  ended just before the engine stopped, nobody is banned and everything unfinished runs
  again.
- Round robin keeps one position per class, so the compositor's turns do not reset the
  clients' order (review round 1: with ids A < B < compositor, B starved).
- No priority inheritance: a compositor batch that depends on a client's batch waits
  until that batch reached the ring in the client's turn (at most one round).
- Watchdog: a batch that runs for 2 s while another context's batch waits (or another
  context waited for room in the last 50 ms) is a hang ("one batch held the GPU for 2 s
  while another program waited"). A long batch alone is never cut.
- Freeing (review round 1): a context that goes drops its waiting batches at once; the
  ones in the ring run on, and its image is kept until the ring switched away from it
  (or a reset). An address space waits only for its own batches; a batch that does not
  end is left to the hang detector, which blames a batch for its own run time. Before,
  every free waited up to 2 s for the whole engine and then reset and banned whatever ran.
- The driver looks at the ring and the hang detector after every request too (frequent
  requests, the cursor's, kept the 10 ms timeout from passing).

### Hangs and resets

One line per hang, from the driver: `[intel-gpu] render: GPU hang: engine reset: ...;
guilty context N (reason); K batches of other contexts run again, D dropped; reset in X
us`, and one from display-server naming the process: `[display] i915: GPU hang: a context
of process PID (file F) hung the GPU and is banned: its batches fail with EIO (Mesa makes
a new context)`. The engine reset (GDRST) comes first; if it fails nothing changes and
the wait reports the failure. What finished is read only after the engine stopped (a
batch is over when its ticket is written): the head may end just before the reset, and
is then neither blamed nor run again. Then the guilty context's batches are dropped and it is
banned (its later submits: `-EIO`, which makes crocus make a new context, and
GET_RESET_STATS reports it guilty), and every other context's batches that were in the
ring run again in their order (`run again`), so the desktop keeps what it drew. Totals go
into the driver's report: `[intel-gpu] render totals: batches ..., switches ..., resets
... (watchdog ...), run again ..., dropped ..., overtakes ..., longest wait for the ring
... us (compositor ... us), now in the ring ..., waiting ...`.

### The default switch

- `src/arch/igfx.rs`: **`INTELRENDER_DEFAULT`** (committed `false`): the one constant to
  flip once the NUC test passed.
- Boot words: `intelrender=on` (or the default) runs the engine with a quick check at the
  driver's start (`selftest::run_quick`: bring-up, isolation, switches, 50 batches; no
  hang, well under a second on the model); a failure gives the engine up (`[intel-gpu]
  render: the start's check failed (N tests): the render engine is given up, software
  rendering`). `intelrender=off` and safe mode keep software rendering. `intelrender`
  alone keeps its old meaning (engine, no check, KWin only with `gltest kwingl`),
  `intelrender=test` runs the full self tests (with a hang).
- The kernel's default gate (`admin::gltest::default_gate`, before the desktop) asks the
  driver (`MSG_GPU_I915_STATE`) and lets KWin composite on the GPU when the engine is up
  and the check passed, unless `kwingl=off`: `[gltest] default gate: render engine up,
  start check passed, kwingl=off not given: KWin GPU compositing ON`. It asks for at most
  20 s in all (a driver that never answers: the desktop starts 20 s later, in software).
  A KWin death by a signal sends new sessions back to software, as with `gltest`.
- Giving the engine up (S3, a failed start check, a failed bring-up) stops the ring and
  resets the engine first, then finishes every ticket (no sync file waits for ever), then
  frees its memory and the batches' shadows (kept if the reset did not finish), and
  releases forcewake. A new display-server's `forget_all` keeps the same order. The
  trade-off when the reset does not finish: the tickets finish all the same (nothing
  waits for ever on an engine that no longer answers), so display-server may free its
  own buffers that a batch still running maps; only the driver's own memory is kept. A
  reset that does not finish in 500 ms has not been seen on Haswell, and the driver logs
  it (`the render engine did not stop`).
- GEM_WAIT and SET_DOMAIN wait for all of a buffer's fences under one deadline (-ETIME
  when it passes). An address space the driver cannot free yet (a batch of it still
  runs) keeps its buffers alive and is tried again later: one space per close or reap,
  without waiting (`MSG_GPU_I915_VM` op 2: `-EAGAIN` while a batch of it is in the
  ring); a driver restart forgets the kept spaces (their ids are the old driver's).
- A context's image counts as saved (`ran`: a reset's replay restores it) only once a
  batch of another context finished after one of its own, or began and was found guilty
  at a reset (review 4): the hardware writes the image at the switch away, not at the end
  of the batch.
- A sync file that starts to wait wakes display-server's screen thread at once (before,
  it could sleep up to a second until its next deadline): not host-testable (the screen
  thread), to check on the NUC with an idle desktop (FENCE_OUT, then poll).

### Proven on the host model, and what only the NUC can show

- Host model (`tests/host-w14-r`): sync files and shared syncobjs between two files,
  FENCE_IN/OUT, DMA_BUF sync files, the order of two contexts sharing a buffer, priority
  rules, the compositor overtaking a client with many queued batches, turns between two
  clients, dependencies across contexts, the watchdog (and a long batch alone not cut),
  the ticket slots' limit, a hang's reset with the innocent batches run again in order,
  the ban and its log line, the quick check (no hang, nothing left behind). The boot
  words and the gate's decision: `tests/host-w14-i`, `tests/host-t34`.
- Only the NUC: that KWin and Firefox actually run with these sync paths on crocus, the
  real reset of a real hang (GDRST on HD 5000 while other contexts have work), the
  timing (how long a reset takes, how much a compositor batch waits behind Firefox),
  and whether 2 s is the right watchdog for real programs. The model's times are not
  the hardware's.
- No graphics DMAR: not needed for the NUC (the IOMMU suite runs with the graphics unit
  off, as before); it stays defence in depth for later (§3).
