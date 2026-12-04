/* gpu3d: the virtio-gpu render node and its 3D (virgl) calls, as Mesa's virgl driver uses
 * them (wave 14, Group V), static, no libdrm, no Mesa: the host renders.
 * - /dev/dri/renderD128 opens, says "virtio_gpu", refuses mode setting;
 * - GETPARAM (3D features, capability sets), GET_CAPS (the virgl capability set);
 * - a buffer resource: written through its mapping, sent to the host, cleared, read back;
 * - a 64x64 render target: a virgl command stream (sub context, surface, framebuffer
 *   state, clear to a colour) submitted, the picture read back: the host's pixels;
 * - resources go with GEM_CLOSE and the file.
 * Marker: "GPU3D PASS" / "GPU3D FAIL n"; without a render node "GPU3D SKIP". */
#define _GNU_SOURCE
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

/* virtgpu_drm.h */
struct v_map { uint64_t offset; uint32_t handle, pad; };
struct v_exec { uint32_t flags, size; uint64_t command, bo_handles; uint32_t num_bo_handles; int32_t fence_fd; };
struct v_getparam { uint64_t param, value; };
struct v_create { uint32_t target, format, bind, width, height, depth, array_size, last_level, nr_samples, flags, bo_handle, res_handle, size, stride; };
struct v_info { uint32_t bo_handle, res_handle, size, blob_mem; };
struct v_box { uint32_t x, y, z, w, h, d; };
struct v_xfer { uint32_t bo_handle; struct v_box box; uint32_t level, offset, stride, layer_stride; };
struct v_wait { uint32_t handle, flags; };
struct v_caps { uint32_t cap_set_id, cap_set_ver; uint64_t addr; uint32_t size, pad; };

#define VB 0x40
#define V_MAP DRM_IOWR(VB + 0x01, struct v_map)
#define V_EXEC DRM_IOWR(VB + 0x02, struct v_exec)
#define V_GETPARAM DRM_IOWR(VB + 0x03, struct v_getparam)
#define V_CREATE DRM_IOWR(VB + 0x04, struct v_create)
#define V_INFO DRM_IOWR(VB + 0x05, struct v_info)
#define V_FROM DRM_IOWR(VB + 0x06, struct v_xfer)
#define V_TO DRM_IOWR(VB + 0x07, struct v_xfer)
#define V_WAIT DRM_IOWR(VB + 0x08, struct v_wait)
#define V_CAPS DRM_IOWR(VB + 0x09, struct v_caps)

/* virgl_protocol.h */
#define CMD0(cmd, obj, len) ((cmd) | ((obj) << 8) | ((len) << 16))
#define CCMD_CREATE_OBJECT 1
#define CCMD_SET_FRAMEBUFFER_STATE 5
#define CCMD_CLEAR 7
#define CCMD_SET_SUB_CTX 28
#define CCMD_CREATE_SUB_CTX 29
#define OBJ_SURFACE 8
#define FORMAT_B8G8R8A8 1
#define FORMAT_R8 64
#define TEXTURE_2D 2
#define BUFFER 0
#define BIND_RENDER_TARGET (1 << 1)
#define BIND_VERTEX_BUFFER (1 << 4)
#define CLEAR_COLOR0 (1 << 2)

static int failures;
#define CHECK(cond, what) do { int ok_ = (cond); printf("[gpu3d] %-56s %s\n", what, ok_ ? "PASS" : "FAIL"); if (!ok_) { failures++; printf("         errno=%d (%s)\n", errno, strerror(errno)); } } while (0)

static uint32_t f2u(float f) { uint32_t u; memcpy(&u, &f, 4); return u; }

static int create(int fd, uint32_t target, uint32_t format, uint32_t bind, uint32_t w, uint32_t h, uint32_t size, struct v_create *c) {
    memset(c, 0, sizeof *c);
    c->target = target; c->format = format; c->bind = bind; c->width = w; c->height = h; c->depth = 1; c->array_size = 1; c->size = size;
    return ioctl(fd, V_CREATE, c);
}

static void *map(int fd, uint32_t handle, size_t size) {
    struct v_map m = {.handle = handle};
    if (ioctl(fd, V_MAP, &m)) return MAP_FAILED;
    return mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, m.offset);
}

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

int main(void) {
    int fd = open("/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        printf("[gpu3d] no render node (errno %d): not a virgl GPU\nGPU3D SKIP\n", errno);
        return 0;
    }
    char name[64] = {0};
    struct drm_version v = {.name_len = sizeof name - 1, .name = name};
    CHECK(ioctl(fd, DRM_IOCTL_VERSION, &v) == 0 && strcmp(name, "virtio_gpu") == 0, "VERSION: virtio_gpu");
    struct drm_mode_card_res res = {0};
    CHECK(ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) != 0 && errno == EACCES, "render node: mode setting refused (EACCES)");

    int val = -1;
    struct v_getparam gp = {.param = 1, .value = (uintptr_t)&val};
    CHECK(ioctl(fd, V_GETPARAM, &gp) == 0 && val == 1, "GETPARAM 3D_FEATURES = 1");
    int ids = 0;
    gp.param = 7; gp.value = (uintptr_t)&ids;
    CHECK(ioctl(fd, V_GETPARAM, &gp) == 0 && (ids & 6), "GETPARAM SUPPORTED_CAPSET_IDs has virgl");
    printf("[gpu3d] capability sets mask %#x\n", ids);
    uint32_t caps[1024] = {0};
    struct v_caps gc = {.cap_set_id = (ids & 4) ? 2 : 1, .cap_set_ver = 1, .addr = (uintptr_t)caps, .size = sizeof caps};
    CHECK(ioctl(fd, V_CAPS, &gc) == 0 && caps[0] >= 1, "GET_CAPS: virgl capability set");
    printf("[gpu3d] capset %u: max_version %u\n", gc.cap_set_id, caps[0]);

    /* A buffer: up and back */
    struct v_create bc;
    CHECK(create(fd, BUFFER, FORMAT_R8, BIND_VERTEX_BUFFER, 4096, 1, 4096, &bc) == 0 && bc.bo_handle && bc.res_handle, "RESOURCE_CREATE buffer (4 KiB)");
    uint8_t *bp = map(fd, bc.bo_handle, 4096);
    CHECK(bp != MAP_FAILED, "MAP + mmap the buffer");
    if (bp != MAP_FAILED) {
        for (int i = 0; i < 4096; i++) bp[i] = (uint8_t)(i * 7 + 3);
        struct v_xfer x = {.bo_handle = bc.bo_handle, .box = {0, 0, 0, 4096, 1, 1}};
        CHECK(ioctl(fd, V_TO, &x) == 0, "TRANSFER_TO_HOST buffer");
        memset(bp, 0, 4096);
        CHECK(ioctl(fd, V_FROM, &x) == 0, "TRANSFER_FROM_HOST buffer");
        struct v_wait w = {.handle = bc.bo_handle};
        CHECK(ioctl(fd, V_WAIT, &w) == 0, "WAIT");
        int same = 1;
        for (int i = 0; i < 4096; i++) if (bp[i] != (uint8_t)(i * 7 + 3)) { same = 0; printf("[gpu3d] byte %d: %u\n", i, bp[i]); break; }
        CHECK(same, "the host gave the same 4 KiB back");
    }
    struct v_info inf = {.bo_handle = bc.bo_handle};
    CHECK(ioctl(fd, V_INFO, &inf) == 0 && inf.res_handle == bc.res_handle && inf.size >= 4096, "RESOURCE_INFO");

    /* A render target cleared by the host */
    struct v_create tc;
    CHECK(create(fd, TEXTURE_2D, FORMAT_B8G8R8A8, BIND_RENDER_TARGET, 64, 64, 64 * 64 * 4, &tc) == 0, "RESOURCE_CREATE 64x64 render target");
    uint32_t *tp = map(fd, tc.bo_handle, 64 * 64 * 4);
    CHECK(tp != MAP_FAILED, "MAP + mmap the render target");
    if (tp != MAP_FAILED) {
        /* The texture's pixels up and back first (the transfers alone) */
        for (int i = 0; i < 64 * 64; i++) tp[i] = 0x11223344;
        struct v_xfer ux = {.bo_handle = tc.bo_handle, .box = {0, 0, 0, 64, 64, 1}, .stride = 64 * 4};
        CHECK(ioctl(fd, V_TO, &ux) == 0, "TRANSFER_TO_HOST the texture");
        memset(tp, 0, 64 * 64 * 4);
        CHECK(ioctl(fd, V_FROM, &ux) == 0 && tp[0] == 0x11223344 && tp[4095] == 0x11223344, "TRANSFER_FROM_HOST gives the texture's pixels back");
        printf("[gpu3d] texture round trip: %#010x\n", tp[0]);
    }
    uint32_t cs[64];
    int n = 0;
    cs[n++] = CMD0(CCMD_CREATE_SUB_CTX, 0, 1); cs[n++] = 1;
    cs[n++] = CMD0(CCMD_SET_SUB_CTX, 0, 1); cs[n++] = 1;
    cs[n++] = CMD0(CCMD_CREATE_OBJECT, OBJ_SURFACE, 5); cs[n++] = 1; cs[n++] = tc.res_handle; cs[n++] = FORMAT_B8G8R8A8; cs[n++] = 0; cs[n++] = 0;
    cs[n++] = CMD0(CCMD_SET_FRAMEBUFFER_STATE, 0, 3); cs[n++] = 1; cs[n++] = 0; cs[n++] = 1;
    cs[n++] = CMD0(CCMD_CLEAR, 0, 8); cs[n++] = CLEAR_COLOR0;
    cs[n++] = f2u(0.25f); cs[n++] = f2u(0.5f); cs[n++] = f2u(0.75f); cs[n++] = f2u(1.0f);
    cs[n++] = 0; cs[n++] = 0; cs[n++] = 0;
    struct v_exec ex = {.size = n * 4, .command = (uintptr_t)cs, .fence_fd = -1};
    double t0 = now();
    CHECK(ioctl(fd, V_EXEC, &ex) == 0, "EXECBUFFER: sub context, surface, clear");
    struct v_xfer tx = {.bo_handle = tc.bo_handle, .box = {0, 0, 0, 64, 64, 1}, .stride = 64 * 4};
    if (tp != MAP_FAILED) memset(tp, 0, 64 * 64 * 4);
    CHECK(ioctl(fd, V_FROM, &tx) == 0, "TRANSFER_FROM_HOST the picture");
    printf("[gpu3d] submit + read back: %.2f ms\n", (now() - t0) * 1e3);
    if (tp != MAP_FAILED) {
        uint32_t p = tp[0], q = tp[63 * 64 + 63];
        printf("[gpu3d] pixel (0,0) = %#010x, (63,63) = %#010x (want about 0xff4080bf)\n", p, q);
        int r = (p >> 16) & 0xff, g = (p >> 8) & 0xff, b = p & 0xff, a = p >> 24;
        CHECK(abs(r - 64) <= 2 && abs(g - 128) <= 2 && abs(b - 191) <= 2 && a == 255 && p == q, "the host cleared the target to (0.25, 0.5, 0.75)");
    }
    /* A second context in another file does not see the first one's objects; the first
     * file's resources go with it */
    int fd2 = open("/dev/dri/renderD128", O_RDWR | O_CLOEXEC);
    struct v_create c2;
    CHECK(fd2 >= 0 && create(fd2, TEXTURE_2D, FORMAT_B8G8R8A8, BIND_RENDER_TARGET, 16, 16, 16 * 16 * 4, &c2) == 0 && c2.res_handle != tc.res_handle, "a second file, its own resource");
    struct drm_gem_close gcl = {.handle = c2.bo_handle};
    CHECK(ioctl(fd2, DRM_IOCTL_GEM_CLOSE, &gcl) == 0, "GEM_CLOSE");
    struct v_info i2 = {.bo_handle = c2.bo_handle};
    CHECK(ioctl(fd2, V_INFO, &i2) != 0, "closed handle is gone");
    close(fd2);
    /* Bad calls */
    struct v_exec bad = {.size = 6, .command = (uintptr_t)cs};
    CHECK(ioctl(fd, V_EXEC, &bad) != 0 && errno == EINVAL, "EXECBUFFER of 6 bytes refused");
    struct v_xfer bx = {.bo_handle = 9999};
    CHECK(ioctl(fd, V_TO, &bx) != 0, "transfer of an unknown handle refused");
    close(fd);
    if (failures) printf("GPU3D FAIL %d\n", failures);
    else printf("GPU3D PASS\n");
    return failures != 0;
}
