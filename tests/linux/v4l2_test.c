/* w30-u: a V4L2 capture check for /dev/videoN (docs/uvc.md), what v4l2-ctl does without
 * needing v4l-utils on the pool:
 *   v4l2 list [DEV]                 QUERYCAP, formats with sizes and intervals, controls
 *   v4l2 capture N FILE [DEV] [FMT] [WxH]
 *                                   N frames by MMAP streaming (4 buffers) into FILE;
 *                                   FMT is YUYV or MJPG (default: the current format)
 *   v4l2 absent [DEV]               open must fail with ENOENT or ENODEV (no camera)
 * Output lines start with "V4L2 " (the NUC plan greps them); exit status 0 = pass.
 * Build: gcc -O1 -w -o v4l2.elf v4l2_test.c
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/videodev2.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

static const char *fcc(unsigned f, char *b) {
    b[0] = f & 0xFF; b[1] = f >> 8 & 0xFF; b[2] = f >> 16 & 0xFF; b[3] = f >> 24 & 0xFF; b[4] = 0;
    return b;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static int list(int fd) {
    struct v4l2_capability cap = {0};
    if (ioctl(fd, VIDIOC_QUERYCAP, &cap) < 0) { printf("V4L2 FAIL querycap: %s\n", strerror(errno)); return 1; }
    printf("V4L2 card '%s' driver %s bus %s caps %#x device_caps %#x\n", cap.card, cap.driver, cap.bus_info, cap.capabilities, cap.device_caps);
    int nf = 0, ns = 0, ni = 0;
    for (int i = 0;; i++) {
        struct v4l2_fmtdesc f = {.index = i, .type = V4L2_BUF_TYPE_VIDEO_CAPTURE};
        if (ioctl(fd, VIDIOC_ENUM_FMT, &f) < 0) break;
        char b[5];
        printf("V4L2 format %d '%s' (%s)%s\n", i, fcc(f.pixelformat, b), f.description, f.flags & V4L2_FMT_FLAG_COMPRESSED ? " compressed" : "");
        nf++;
        for (int j = 0;; j++) {
            struct v4l2_frmsizeenum s = {.index = j, .pixel_format = f.pixelformat};
            if (ioctl(fd, VIDIOC_ENUM_FRAMESIZES, &s) < 0) break;
            ns++;
            char line[512];
            int n = snprintf(line, sizeof line, "V4L2   size %ux%u:", s.discrete.width, s.discrete.height);
            for (int k = 0;; k++) {
                struct v4l2_frmivalenum v = {.index = k, .pixel_format = f.pixelformat, .width = s.discrete.width, .height = s.discrete.height};
                if (ioctl(fd, VIDIOC_ENUM_FRAMEINTERVALS, &v) < 0) break;
                ni++;
                if (v.type == V4L2_FRMIVAL_TYPE_DISCRETE)
                    n += snprintf(line + n, sizeof line - n, " %.3f", v.discrete.denominator / (double)v.discrete.numerator);
                else
                    n += snprintf(line + n, sizeof line - n, " %.3f-%.3f fps (stepwise)", v.stepwise.max.denominator / (double)v.stepwise.max.numerator, v.stepwise.min.denominator / (double)v.stepwise.min.numerator);
                if (n > 400) break;
            }
            printf("%s fps\n", line);
        }
    }
    struct v4l2_format g = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE};
    if (ioctl(fd, VIDIOC_G_FMT, &g) == 0) {
        char b[5];
        printf("V4L2 current %ux%u %s bytesperline %u sizeimage %u\n", g.fmt.pix.width, g.fmt.pix.height, fcc(g.fmt.pix.pixelformat, b), g.fmt.pix.bytesperline, g.fmt.pix.sizeimage);
    }
    int nc = 0;
    for (unsigned id = V4L2_CTRL_FLAG_NEXT_CTRL;;) {
        struct v4l2_queryctrl q = {.id = id};
        if (ioctl(fd, VIDIOC_QUERYCTRL, &q) < 0) break;
        struct v4l2_control c = {.id = q.id};
        int r = ioctl(fd, VIDIOC_G_CTRL, &c);
        printf("V4L2 control %#x '%s' type %u min %d max %d step %d default %d value %s%d\n", q.id, q.name, q.type, q.minimum, q.maximum, q.step, q.default_value, r < 0 ? "?" : "", r < 0 ? errno : c.value);
        nc++;
        id = q.id | V4L2_CTRL_FLAG_NEXT_CTRL;
    }
    printf("V4L2 LIST %s: %d formats, %d sizes, %d intervals, %d controls\n", nf > 0 && ns > 0 ? "OK" : "FAIL", nf, ns, ni, nc);
    return nf > 0 && ns > 0 ? 0 : 1;
}

static int capture(int fd, int count, const char *file, const char *want, const char *size) {
    struct v4l2_format f = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE};
    if (ioctl(fd, VIDIOC_G_FMT, &f) < 0) { printf("V4L2 FAIL g_fmt: %s\n", strerror(errno)); return 1; }
    if (want) {
        f.fmt.pix.pixelformat = v4l2_fourcc(want[0], want[1], want[2], want[3]);
        if (size) sscanf(size, "%ux%u", &f.fmt.pix.width, &f.fmt.pix.height);
        if (ioctl(fd, VIDIOC_S_FMT, &f) < 0) { printf("V4L2 FAIL s_fmt: %s\n", strerror(errno)); return 1; }
    }
    struct v4l2_streamparm p = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE};
    ioctl(fd, VIDIOC_G_PARM, &p);
    char b[5];
    printf("V4L2 capture %ux%u %s sizeimage %u at %u/%u s\n", f.fmt.pix.width, f.fmt.pix.height, fcc(f.fmt.pix.pixelformat, b), f.fmt.pix.sizeimage, p.parm.capture.timeperframe.numerator, p.parm.capture.timeperframe.denominator);
    struct v4l2_requestbuffers rb = {.count = 4, .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP};
    if (ioctl(fd, VIDIOC_REQBUFS, &rb) < 0) { printf("V4L2 FAIL reqbufs: %s\n", strerror(errno)); return 1; }
    void *mem[16];
    size_t len[16];
    for (unsigned i = 0; i < rb.count && i < 16; i++) {
        struct v4l2_buffer q = {.index = i, .type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP};
        if (ioctl(fd, VIDIOC_QUERYBUF, &q) < 0) { printf("V4L2 FAIL querybuf: %s\n", strerror(errno)); return 1; }
        len[i] = q.length;
        mem[i] = mmap(NULL, q.length, PROT_READ | PROT_WRITE, MAP_SHARED, fd, q.m.offset);
        if (mem[i] == MAP_FAILED) { printf("V4L2 FAIL mmap %u: %s\n", i, strerror(errno)); return 1; }
        if (ioctl(fd, VIDIOC_QBUF, &q) < 0) { printf("V4L2 FAIL qbuf: %s\n", strerror(errno)); return 1; }
    }
    int type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
    if (ioctl(fd, VIDIOC_STREAMON, &type) < 0) { printf("V4L2 FAIL streamon: %s\n", strerror(errno)); return 1; }
    FILE *out = file && strcmp(file, "-") ? fopen(file, "wb") : NULL;
    double t0 = now(), first = 0;
    int got = 0, errs = 0, short_frames = 0, timeouts = 0;
    unsigned last_seq = 0;
    int skipped = 0;
    while (got < count) {
        struct pollfd pf = {.fd = fd, .events = POLLIN};
        int r = poll(&pf, 1, 3000);
        if (r == 0) { timeouts++; printf("V4L2 no frame for 3 s\n"); if (timeouts >= 3) break; continue; }
        if (r < 0 || (pf.revents & (POLLERR | POLLHUP))) { printf("V4L2 poll revents %#x: %s\n", pf.revents, r < 0 ? strerror(errno) : "error"); break; }
        struct v4l2_buffer q = {.type = V4L2_BUF_TYPE_VIDEO_CAPTURE, .memory = V4L2_MEMORY_MMAP};
        if (ioctl(fd, VIDIOC_DQBUF, &q) < 0) { if (errno == EAGAIN) continue; printf("V4L2 FAIL dqbuf: %s\n", strerror(errno)); break; }
        if (got == 0) first = now();
        if (q.flags & V4L2_BUF_FLAG_ERROR) errs++;
        if (!(f.fmt.pix.pixelformat == V4L2_PIX_FMT_MJPEG) && q.bytesused != f.fmt.pix.sizeimage) short_frames++;
        if (f.fmt.pix.pixelformat == V4L2_PIX_FMT_MJPEG && q.bytesused >= 2 && ((unsigned char *)mem[q.index])[0] != 0xFF) short_frames++;
        if (got > 0 && q.sequence != last_seq + 1) skipped += q.sequence - last_seq - 1;
        last_seq = q.sequence;
        if (out) fwrite(mem[q.index], 1, q.bytesused, out);
        got++;
        if (ioctl(fd, VIDIOC_QBUF, &q) < 0) { printf("V4L2 FAIL qbuf: %s\n", strerror(errno)); break; }
    }
    double t1 = now();
    ioctl(fd, VIDIOC_STREAMOFF, &type);
    if (out) fclose(out);
    for (unsigned i = 0; i < rb.count && i < 16; i++) munmap(mem[i], len[i]);
    double fps = got > 1 ? (got - 1) / (t1 - first) : 0;
    int ok = got == count && errs == 0 && short_frames == 0;
    printf("V4L2 CAPTURE %s: %d of %d frames, %.1f fps, first after %.2f s, %d error flags, %d bad sizes/markers, %d lost by sequence\n", ok ? "OK" : "FAIL", got, count, fps, got ? first - t0 : 0, errs, short_frames, skipped);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "list";
    const char *dev = "/dev/video0";
    if (!strcmp(mode, "capture") && argc > 4) dev = argv[4];
    else if (strcmp(mode, "capture") && argc > 2) dev = argv[2];
    int fd = open(dev, O_RDWR | O_NONBLOCK);
    if (!strcmp(mode, "absent")) {
        int ok = fd < 0 && (errno == ENOENT || errno == ENODEV);
        printf("V4L2 ABSENT %s: open %s: %s\n", ok ? "OK" : "FAIL", dev, fd < 0 ? strerror(errno) : "opened");
        return ok ? 0 : 1;
    }
    if (fd < 0) { printf("V4L2 FAIL open %s: %s\n", dev, strerror(errno)); return 1; }
    if (!strcmp(mode, "list")) return list(fd);
    if (!strcmp(mode, "capture")) return capture(fd, argc > 2 ? atoi(argv[2]) : 30, argc > 3 ? argv[3] : NULL, argc > 5 ? argv[5] : NULL, argc > 6 ? argv[6] : NULL);
    fprintf(stderr, "usage: v4l2 list|capture N FILE [DEV] [FMT] [WxH]|absent [DEV]\n");
    return 2;
}
