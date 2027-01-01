# Vulkan on Hydra: the plan (wave 31, group 31-G)

A plan only: no Vulkan code is in this wave. Today Hydra has software Vulkan (lavapipe,
Steam stage S0, `docs/steam-plan.md` §3 and probe P3: Vulkan 1.4.354) and no hardware
Vulkan. 31-Q runs Proton's DXVK on lavapipe for stage S4; this document says what the
three hardware-or-VM routes need, what each reaches, and in which order to take them.

Sources read: Mesa 26.0.8's source (the pool's Ubuntu version, SHA-256 checked, read in
w31-g: `src/intel/vulkan_hasvk/anv_device.c`, `src/vulkan/runtime/vk_drm_syncobj.c`,
`src/virtio/vulkan/`), Hydra's i915 render node (`userland/drivers/display-server/src/i915.rs`,
`docs/intel-render-design.md` §7), and the public xnulinux repository
(github.com/AFK-surf/xnulinux, `gpu/`; licences below).

## 1. The three routes

| Route | Where | Vulkan reached | DXVK 3.x (Proton) | Work |
|---|---|---|---|---|
| **lavapipe** (software) | everywhere | 1.4 | yes, slow (seconds per frame in the VM; correctness only) | exists (S0); window presenting: 31-Q / S4 |
| **hasvk** (Mesa's Haswell Vulkan) | the NUC | 1.2 (1.3 with the drirc switch `hasvk_report_vk_1_3_version`) | **no**: DXVK 3.x needs 1.4 with maintenance5/6, robustness2, transform feedback (`docs/steam-plan.md` §1, §4) | 12–20 agent-days |
| **Venus** (Vulkan over virtio-gpu) | VMs (QEMU with a Venus-capable host) | the host GPU's, up to 1.4 | yes, at host-GPU speed | 15–25 agent-days |

So on the NUC, hardware Vulkan buys native Vulkan programs (vkcube, some Linux games;
GL through zink is not an aim, crocus already gives GL), not Proton's DXVK games;
those stay on WineD3D over crocus GL (S4's NUC path). Venus is the route to test real
DXVK speed without new hardware, and it exercises the same sync-file paths.

## 2. hasvk on Haswell: what it asks the i915 uAPI for

From `anv_physical_device_try_create` (Mesa 26.0.8), in order; hasvk refuses the device
when one is missing:

| Need | Hydra's render node today (after w31-g) |
|---|---|
| `I915_PARAM_CMD_PARSER_VERSION` (Gen 7 only; some commands need ≥ 2, ≥ 4 for more features, `verify_cmd_parser`) | missing: answer a version (≥ 4) once the checker allows what hasvk writes (MI_LOAD_REGISTER_IMM to the SO and 3DPRIM registers, as the Linux parser's allow list) |
| `HAS_WAIT_TIMEOUT`, `HAS_EXECBUF2`, `MMAP_VERSION` (LLC: not asked) | exist |
| relocations (Gen 7: no softpin, so Vulkan 1.2) | exist (crocus uses them) |
| `HAS_EXEC_FENCE_ARRAY` (binary syncobjs in the execbuffer) | **done in w31-g** |
| `HAS_EXEC_ASYNC` (EXEC_OBJECT_ASYNC: no implicit sync for a buffer) | missing: small (skip the implicit dependency for that object) |
| `HAS_EXEC_CAPTURE` (EXEC_OBJECT_CAPTURE: error state) | missing: answer 1 and ignore the flag (no error-state dump) |
| `HAS_EXEC_TIMELINE_FENCES` and timeline syncobjs: `SYNCOBJ_TIMELINE_WAIT`, `SYNCOBJ_QUERY`, `SYNCOBJ_TRANSFER`, `SYNCOBJ_TIMELINE_SIGNAL`, the execbuffer extension `DRM_I915_GEM_EXECBUFFER_EXT_TIMELINE_FENCES`; `vk_drm_syncobj_get_type` asserts CPU wait and timeline support | missing: the largest piece. A syncobj becomes a list of (point, fence) pairs; wait-for-submit (`WAIT_FOR_SUBMIT`, `WAIT_AVAILABLE`) needs a wait on "a fence was attached", which the display-server's sync-file looks (1 ms) can serve |
| DMA-BUF `EXPORT_SYNC_FILE` / `IMPORT_SYNC_FILE` (`i915_gem_supports_dma_buf_sync_file`) | **done in w31-g** |
| context priorities (`anv_gem_has_context_priority`) | **done in w31-g** |
| `GEM_USERPTR` (VK_EXT_external_memory_host, optional) | missing: optional; refuse (EOPNOTSUPP) and the extension is not offered |
| `GEM_CONTEXT_CREATE_EXT` with engines, `CONTEXT_PARAM_VM` | partial: render engine only (hasvk uses one queue on Haswell) |

Beyond the uAPI: hasvk's batches use commands crocus does not (compute walker
`GPGPU_WALKER`, `MEDIA_*` state, more MI_LOAD_REGISTER_* targets): the checker's allow
list grows with a new capture (`tools/crocus_capture` has the method), and the host tests
run every genxml command through it again. The WSI (presenting to KWin's Wayland) uses
DMA-BUF sync files and `zwp_linux_dmabuf`, both served now.

**Estimate: 12–20 agent-days**: timeline syncobjs 5–8, the parser version and the
checker's new commands 3–5, exec flags 1, a capture of vkcube and `vulkaninfo`, host
tests and a NUC run 3–6. Vulkan 1.2 (1.3 with the switch); useful for native Vulkan
programs only.

## 3. Venus over virtio-gpu (VMs)

Mesa's Venus driver (`src/virtio/vulkan`) serialises Vulkan calls to the host's
virglrenderer (`vkr`), which runs them on the host GPU. The guest needs:

- virtio-gpu **context types** (`VIRTIO_GPU_F_CONTEXT_INIT`, `CTX_CREATE` with the
  capset id 4 = Venus), **blob resources** (`RESOURCE_CREATE_BLOB`, `RESOURCE_MAP_BLOB`
  into the host-visible PCI region, `VIRTIO_GPU_F_RESOURCE_BLOB`, `HOST_VISIBLE` shared
  memory capability), and fences per context ring. Hydra's `virtio-gpu` driver today speaks
  virgl (capsets 1 and 2, `SUBMIT_3D`, 3D resources: `userland/drivers/virtio-gpu/src/cmd.rs`).
- The virtgpu DRM uAPI for Mesa in the render node: `VIRTGPU_GETPARAM` (3D, blob, context
  init, capset query), `VIRTGPU_CONTEXT_INIT`, `RESOURCE_CREATE_BLOB`, `MAP`,
  `EXECBUFFER` with fence in/out and ring index, `WAIT`, `GET_CAPS`; sync files as in
  w31-g (the same `LX_OBJ_KIND_SYNCFILE` objects).
- A host: QEMU 9.2 or later with `-device virtio-gpu-gl,blob=true,hostmem=...,venus=true`
  and virglrenderer ≥ 1.0 with Venus, on a Linux host with a Vulkan GPU. The lead's test
  host is WSL2 on Windows: WSL's QEMU has no Venus-capable host Vulkan (dzn is not
  enough for vkr); a Linux machine with an AMD or Intel GPU is needed for this route.

xnulinux does exactly this route for a hosted macOS (Venus in the guest, `xnudrmd` on the
Linux side, over virtio-gpu): its `gpu/venus/patches` (against Mesa 26.3.1) and
`gpu/venus/virglrenderer-patches` carry `Patch-License: MIT` and the protocol header
`gpu/xnu-drm/xnudrm_proto.h` is `SPDX-License-Identifier: MIT`: usable in Hydra with their
notice kept. Of interest: `0005-venus-private-fence-fds` (fence fds a driver-private
stand-in; Hydra has real sync files, so not needed), `0003-venus-sync-pipeline-create`
and `0001-vkr-tombstone-failed-pipelines` (robustness fixes that would apply to any
guest). `xnudrmd.c`/`xnudrmd_virgl.c` and the build scripts are `GPL-2.0-only`: not
copied, not read beyond their header comments (their idea, a render node served by a
user-space daemon that forwards DRM ioctls, is what Hydra's display-server already does).

**Estimate: 15–25 agent-days**: virtio-gpu context init, blobs and host-visible mapping
6–10, the virtgpu DRM uAPI in display-server 5–8, fences and sync files 2–3, a test host
and a DXVK demo run 2–4. Needs a Linux test host with a GPU (none in the lab today).

## 4. lavapipe (software)

Exists (S0): Vulkan 1.4 with DXVK 3.x's extensions. What it still needs for the desktop
is presenting (Wayland WSI: `zwp_linux_dmabuf` or `wl_shm`, with DMA-BUF sync files now
served), which 31-Q exercises with Proton. lavapipe stays the fallback everywhere: when
neither hasvk nor Venus loads, the Vulkan loader picks it.

## 5. Steam S4 and this plan

- S4 (31-Q) runs DXVK on lavapipe for correctness and WineD3D over crocus GL on the NUC.
  Both depend on w31-g's pieces: crocus GL on by default (the switch in
  `src/arch/igfx.rs`, §7 of `docs/intel-render-design.md`), sync files for the window
  system, and the scheduler so a game cannot starve the desktop.
- hasvk does not change S4's NUC answer (no DXVK 3.x on Haswell). Take it after S4 only if
  native Vulkan programs on the NUC are wanted.
- Venus is the route to measure Proton with DXVK at GPU speed before any AMD hardware
  (S5); it needs a Linux host with a GPU.

## 6. Recommended order

1. S4 on lavapipe and WineD3D (31-Q, this wave).
2. The NUC test of w31-g, then flip `INTELRENDER_DEFAULT`.
3. Venus (15–25 days) if a Linux GPU host is available; else hasvk (12–20 days) for
   native Vulkan on the NUC.
4. S5 (AMD, RADV) brings Vulkan 1.4 on real hardware; timeline syncobjs from step 3
   carry over (RADV needs them too).
