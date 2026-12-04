/* gpu2d: the 2D KMS path a compositor uses (wave 14, Group V), static, no libdrm.
 * Works on any display (std VGA through the firmware framebuffer, or virtio-gpu):
 * modes, dumb buffers + ADDFB2 + SETCRTC, page flips whose events follow the real
 * completion (paced, in order, never early), the cursor, a mode change through SETCRTC
 * with another listed mode (only when there is more than one mode) and back.
 * Marker: "GPU2D PASS" (or "GPU2D FAIL n"). Prints "gpu2d: N modes" so a run under
 * --gpu virtio can check it saw the device's list. */
#define _GNU_SOURCE
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static int failures;
#define CHECK(cond, what) do { int ok_ = (cond); printf("[gpu2d] %-52s %s\n", what, ok_ ? "PASS" : "FAIL"); if (!ok_) { failures++; printf("         errno=%d (%s)\n", errno, strerror(errno)); } } while (0)

struct buf { uint32_t handle, fb, w, h, pitch; uint64_t size; uint32_t *px; };

static int make_buf(int fd, uint32_t w, uint32_t h, struct buf *b) {
    struct drm_mode_create_dumb cd = {.width = w, .height = h, .bpp = 32};
    if (ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &cd)) return -1;
    struct drm_mode_map_dumb md = {.handle = cd.handle};
    if (ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &md)) return -1;
    b->px = mmap(NULL, cd.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, md.offset);
    if (b->px == MAP_FAILED) return -1;
    struct drm_mode_fb_cmd2 f = {.width = w, .height = h, .pixel_format = 0x34325258};
    f.handles[0] = cd.handle;
    f.pitches[0] = cd.pitch;
    if (ioctl(fd, DRM_IOCTL_MODE_ADDFB2, &f)) return -1;
    b->handle = cd.handle; b->fb = f.fb_id; b->w = w; b->h = h; b->pitch = cd.pitch; b->size = cd.size;
    return 0;
}

static void fill(struct buf *b, uint32_t color) {
    for (uint32_t y = 0; y < b->h; y++)
        for (uint32_t x = 0; x < b->w; x++)
            b->px[y * (b->pitch / 4) + x] = color ^ ((x / 32 + y / 32) & 1 ? 0x202020 : 0);
}

static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

/* One flip with an event and its wait: the event's user data, or 0 */
static uint64_t flip(int fd, uint32_t crtc, uint32_t fb, uint64_t tag) {
    struct drm_mode_crtc_page_flip pf = {.crtc_id = crtc, .fb_id = fb, .flags = DRM_MODE_PAGE_FLIP_EVENT, .user_data = tag};
    if (ioctl(fd, DRM_IOCTL_MODE_PAGE_FLIP, &pf)) return 0;
    struct pollfd p = {.fd = fd, .events = POLLIN};
    if (poll(&p, 1, 2000) != 1) return 0;
    char ev[64];
    ssize_t n = read(fd, ev, sizeof ev);
    struct drm_event_vblank *v = (void *)ev;
    return n >= 32 && v->base.type == DRM_EVENT_FLIP_COMPLETE ? v->user_data : 0;
}

int main(void) {
    int fd = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
    CHECK(fd >= 0, "open /dev/dri/card0");
    if (fd < 0) { printf("GPU2D FAIL 1\n"); return 1; }

    struct drm_mode_card_res res = {0};
    uint32_t crtc_id, conn_id, enc_id;
    ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res);
    res.crtc_id_ptr = (uintptr_t)&crtc_id; res.connector_id_ptr = (uintptr_t)&conn_id; res.encoder_id_ptr = (uintptr_t)&enc_id;
    res.count_fbs = 0;
    CHECK(ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res) == 0 && res.count_crtcs == 1, "GETRESOURCES");
    printf("[gpu2d] max %ux%u\n", res.max_width, res.max_height);

    struct drm_mode_get_connector conn = {.connector_id = conn_id};
    CHECK(ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) == 0 && conn.count_modes >= 1, "GETCONNECTOR: modes");
    uint32_t nm = conn.count_modes;
    struct drm_mode_modeinfo *modes = calloc(nm + 1, sizeof *modes);
    uint32_t props[16]; uint64_t vals[16]; uint32_t encs[2];
    conn.count_props = conn.count_props > 16 ? 16 : conn.count_props;
    conn.count_encoders = conn.count_encoders > 2 ? 2 : conn.count_encoders;
    conn.modes_ptr = (uintptr_t)modes; conn.props_ptr = (uintptr_t)props; conn.prop_values_ptr = (uintptr_t)vals; conn.encoders_ptr = (uintptr_t)encs;
    CHECK(ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn) == 0, "GETCONNECTOR: list");
    printf("gpu2d: %u modes\n", nm);
    int pref_first = (modes[0].type & DRM_MODE_TYPE_PREFERRED) != 0;
    CHECK(pref_first, "first mode is the preferred one");
    for (uint32_t i = 0; i < nm && i < 16; i++) printf("[gpu2d]   mode %u: %s %ux%u@%u\n", i, modes[i].name, modes[i].hdisplay, modes[i].vdisplay, modes[i].vrefresh);
    int sane = 1;
    for (uint32_t i = 0; i < nm; i++)
        if (!modes[i].hdisplay || !modes[i].vdisplay || modes[i].hdisplay > res.max_width || modes[i].vdisplay > res.max_height) sane = 0;
    CHECK(sane, "every mode within the maximum size");

    struct drm_mode_modeinfo m0 = modes[0];
    struct buf a, b;
    CHECK(make_buf(fd, m0.hdisplay, m0.vdisplay, &a) == 0 && make_buf(fd, m0.hdisplay, m0.vdisplay, &b) == 0, "two dumb framebuffers");
    fill(&a, 0xff2050a0); fill(&b, 0xffa05020);
    struct drm_mode_crtc crtc = {.crtc_id = crtc_id, .fb_id = a.fb, .set_connectors_ptr = (uintptr_t)&conn_id, .count_connectors = 1, .mode = m0, .mode_valid = 1};
    CHECK(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &crtc) == 0, "SETCRTC preferred mode");

    /* Flips: each event arrives, in order, and the rate is plausible (not instant-and-lost,
     * not stuck): 60 flips alternating the two buffers, redrawing a band each time. */
    int inorder = 1;
    double t0 = now(), worst = 0;
    for (int i = 1; i <= 60; i++) {
        struct buf *cur = (i & 1) ? &b : &a;
        uint32_t y0 = (i * 7) % (cur->h - 8);
        for (uint32_t y = y0; y < y0 + 8; y++)
            for (uint32_t x = 0; x < cur->w; x++) cur->px[y * (cur->pitch / 4) + x] = 0xff000000 | (i * 4);
        double s = now();
        if (flip(fd, crtc_id, cur->fb, 0x5000 + i) != (uint64_t)(0x5000 + i)) inorder = 0;
        double d = now() - s;
        if (d > worst) worst = d;
    }
    double avg = (now() - t0) / 60;
    printf("[gpu2d] 60 flips: avg %.2f ms, worst %.2f ms\n", avg * 1e3, worst * 1e3);
    CHECK(inorder, "60 flip events, each its own, in order");
    CHECK(worst < 1.0, "no flip waits longer than 1 s");

    /* Two flips without waiting: the second is refused (EBUSY) while the first is pending,
     * or both complete; never two events for one flip. */
    struct drm_mode_crtc_page_flip pf = {.crtc_id = crtc_id, .fb_id = a.fb, .flags = DRM_MODE_PAGE_FLIP_EVENT, .user_data = 0x7001};
    int r1 = ioctl(fd, DRM_IOCTL_MODE_PAGE_FLIP, &pf);
    pf.fb_id = b.fb; pf.user_data = 0x7002;
    int r2 = ioctl(fd, DRM_IOCTL_MODE_PAGE_FLIP, &pf);
    int e2 = errno;
    int events = 0;
    for (int k = 0; k < 4; k++) {
        struct pollfd p = {.fd = fd, .events = POLLIN};
        if (poll(&p, 1, 300) != 1) break;
        char ev[128];
        ssize_t n = read(fd, ev, sizeof ev);
        events += n / 32;
    }
    CHECK(r1 == 0 && events == (r2 == 0 ? 2 : 1) && (r2 == 0 || e2 == EBUSY), "back-to-back flips: one event per accepted flip");

    /* Cursor */
    struct buf c;
    struct drm_mode_create_dumb cd = {.width = 64, .height = 64, .bpp = 32};
    ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &cd);
    struct drm_mode_map_dumb md = {.handle = cd.handle};
    ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &md);
    c.px = mmap(NULL, cd.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, md.offset);
    for (int i = 0; i < 64 * 64; i++) c.px[i] = (i % 64 < 16 && i / 64 < 16) ? 0xffffffff : 0;
    struct drm_mode_cursor2 c2 = {.flags = DRM_MODE_CURSOR_BO | DRM_MODE_CURSOR_MOVE, .crtc_id = crtc_id, .x = 50, .y = 50, .width = 64, .height = 64, .handle = cd.handle, .hot_x = 1, .hot_y = 1};
    CHECK(ioctl(fd, DRM_IOCTL_MODE_CURSOR2, &c2) == 0, "CURSOR2 image + hot spot");
    int moved = 1;
    for (int i = 0; i < 20; i++) {
        c2.flags = DRM_MODE_CURSOR_MOVE; c2.x = 50 + i * 10; c2.y = 50 + i * 5;
        if (ioctl(fd, DRM_IOCTL_MODE_CURSOR2, &c2)) moved = 0;
    }
    CHECK(moved, "20 cursor moves");
    struct drm_mode_cursor hide = {.flags = DRM_MODE_CURSOR_BO, .crtc_id = crtc_id, .handle = 0};
    CHECK(ioctl(fd, DRM_IOCTL_MODE_CURSOR, &hide) == 0, "cursor hidden");

    /* Mode change: another listed mode with a framebuffer of its size, then back */
    if (nm > 1) {
        uint32_t k = 1;
        while (k < nm && modes[k].hdisplay == m0.hdisplay && modes[k].vdisplay == m0.vdisplay) k++;
        if (k < nm) {
            struct drm_mode_modeinfo m1 = modes[k];
            struct buf s;
            CHECK(make_buf(fd, m1.hdisplay, m1.vdisplay, &s) == 0, "framebuffer for the second mode");
            fill(&s, 0xff30a030);
            struct drm_mode_crtc c1 = crtc;
            c1.fb_id = s.fb; c1.mode = m1;
            CHECK(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &c1) == 0, "SETCRTC second mode");
            struct drm_mode_crtc got = {.crtc_id = crtc_id};
            CHECK(ioctl(fd, DRM_IOCTL_MODE_GETCRTC, &got) == 0 && got.mode.hdisplay == m1.hdisplay && got.mode.vdisplay == m1.vdisplay, "GETCRTC reports the second mode");
            printf("gpu2d: mode change %ux%u -> %ux%u\n", m0.hdisplay, m0.vdisplay, m1.hdisplay, m1.vdisplay);
            CHECK(flip(fd, crtc_id, s.fb, 0x9001) == 0x9001, "flip in the second mode");
            /* A framebuffer smaller than the mode is refused */
            struct buf tiny;
            int tok = make_buf(fd, 64, 64, &tiny) == 0;
            struct drm_mode_crtc ct = crtc; ct.fb_id = tiny.fb;
            CHECK(tok && ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &ct) != 0, "SETCRTC refuses a too-small framebuffer");
            usleep(500000);
            CHECK(ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &crtc) == 0, "SETCRTC back to the preferred mode");
        }
    } else {
        printf("[gpu2d] one mode: no mode change to try\n");
    }
    usleep(300000);
    if (failures) printf("GPU2D FAIL %d\n", failures);
    else printf("GPU2D PASS\n");
    return failures != 0;
}
