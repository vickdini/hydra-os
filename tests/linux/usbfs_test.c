/* w28-s: usbfs on /dev/bus/usb/BBB/DDD (docs/usbfs.md), with the raw ioctls libusb uses.
 *
 *   usbfs_test list            every node: descriptors, CONNECTINFO, GETDRIVER of interface 0
 *   usbfs_test mtp             QEMU's usb-mtp (46f4:0004): claim, MTP GetDeviceInfo /
 *                              OpenSession / GetStorageIDs / CloseSession over bulk URBs, an
 *                              interrupt URB discarded, a second file's claim refused, REAPURB
 *                              NDELAY with nothing finished, poll, synchronous BULK, release
 *   usbfs_test audio SECONDS   QEMU's usb-audio (46f4:0002): interface 1 alternate 1, 48 kHz,
 *                              a 1 kHz tone as isochronous URBs (8 packets of 192 bytes each,
 *                              8 URBs in flight) for SECONDS; every packet's status counted
 *   usbfs_test busy            a device usb-driver drives itself (QEMU's usb-kbd): claim
 *                              refused (EBUSY), descriptors readable
 *
 * Each step prints PASS or FAIL; the last line is "USBFS PASS" or "USBFS FAIL (n)".
 * Build: gcc -O1 -w -o usbfs.elf usbfs_test.c -lm
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/usbdevice_fs.h>
#include <math.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...)                                                                                                  \
    do {                                                                                                               \
        if (c) {                                                                                                       \
            printf("PASS ");                                                                                           \
        } else {                                                                                                       \
            printf("FAIL ");                                                                                           \
            fails++;                                                                                                   \
        }                                                                                                              \
        printf(__VA_ARGS__);                                                                                           \
        printf("\n");                                                                                                  \
        fflush(stdout);                                                                                                \
    } while (0)

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

/* Finds the node of vid:pid; its path into `path`. */
static int find_dev(unsigned vid, unsigned pid, char *path, size_t len) {
    DIR *b = opendir("/dev/bus/usb");
    if (!b)
        return -1;
    struct dirent *e;
    int found = -1;
    while (found < 0 && (e = readdir(b))) {
        if (e->d_name[0] == '.')
            continue;
        char dir[64];
        snprintf(dir, sizeof dir, "/dev/bus/usb/%s", e->d_name);
        DIR *d = opendir(dir);
        if (!d)
            continue;
        struct dirent *f;
        while ((f = readdir(d))) {
            if (f->d_name[0] == '.')
                continue;
            char p[96];
            snprintf(p, sizeof p, "%s/%s", dir, f->d_name);
            int fd = open(p, O_RDONLY);
            if (fd < 0)
                continue;
            unsigned char dd[18];
            if (read(fd, dd, 18) == 18 && (dd[8] | dd[9] << 8) == vid && (dd[10] | dd[11] << 8) == pid) {
                snprintf(path, len, "%s", p);
                found = 0;
            }
            close(fd);
            if (found == 0)
                break;
        }
        closedir(d);
    }
    closedir(b);
    return found;
}

static int list(void) {
    DIR *b = opendir("/dev/bus/usb");
    if (!b && access("/sys/bus/usb/devices", F_OK) != 0) {
        /* (the suite's VM has no USB controller) */
        printf("SKIP no USB controller\n");
        return 0;
    }
    CHECK(b != NULL, "/dev/bus/usb is there");
    if (!b)
        return 1;
    struct dirent *e;
    int n = 0, seen = 0;
    while ((e = readdir(b))) {
        if (e->d_name[0] == '.')
            continue;
        char dir[64];
        snprintf(dir, sizeof dir, "/dev/bus/usb/%s", e->d_name);
        DIR *d = opendir(dir);
        struct dirent *f;
        while (d && (f = readdir(d))) {
            if (f->d_name[0] == '.')
                continue;
            seen++;
            char p[96];
            snprintf(p, sizeof p, "%s/%s", dir, f->d_name);
            int fd = open(p, O_RDWR);
            int rw = fd >= 0;
            if (fd < 0)
                fd = open(p, O_RDONLY);
            if (fd < 0) {
                printf("  %s: open %s\n", p, strerror(errno));
                continue;
            }
            unsigned char buf[4096];
            int got = read(fd, buf, sizeof buf);
            struct usbdevfs_connectinfo ci = {0};
            int r = ioctl(fd, USBDEVFS_CONNECTINFO, &ci);
            struct usbdevfs_getdriver gd = {.interface = 0};
            int g = ioctl(fd, USBDEVFS_GETDRIVER, &gd);
            int speed = ioctl(fd, USBDEVFS_GET_SPEED);
            printf("  %s: %s %d bytes of descriptors, %04x:%04x, devnum %u%s, speed %d, interface 0 driver %s\n", p, rw ? "rw" : "ro", got, got >= 12 ? buf[8] | buf[9] << 8 : 0,
                   got >= 12 ? buf[10] | buf[11] << 8 : 0, r == 0 ? ci.devnum : 0, ci.slow ? " (low speed)" : "", speed, g == 0 ? gd.driver : strerror(errno));
            n += got >= 18;
            close(fd);
        }
        if (d)
            closedir(d);
    }
    closedir(b);
    if (seen == 0) {
        /* (an empty /dev/bus/usb: no controller, as the suite's VM) */
        printf("SKIP no USB devices\n");
        return 0;
    }
    CHECK(n > 0, "%d device(s) with descriptors", n);
    return 0;
}

/* ---- MTP ---- */

static int reap(int fd, struct usbdevfs_urb **u, double timeout) {
    double end = now() + timeout;
    for (;;) {
        if (ioctl(fd, USBDEVFS_REAPURBNDELAY, u) == 0)
            return 0;
        if (errno != EAGAIN)
            return -errno;
        if (now() > end)
            return -ETIMEDOUT;
        struct pollfd p = {.fd = fd, .events = POLLOUT};
        poll(&p, 1, 100);
    }
}

static unsigned char ep_in, ep_out, ep_int;

/* One MTP operation: command, optional data IN, response. Returns the response code (or
 * -errno); IN data into `data` (its length in *dlen). */
static int mtp_op(int fd, uint16_t code, uint32_t tid, const uint32_t *params, int np, unsigned char *data, int *dlen) {
    unsigned char cmd[32];
    int len = 12 + 4 * np;
    memset(cmd, 0, sizeof cmd);
    cmd[0] = len;
    cmd[4] = 1; /* command block */
    cmd[6] = code;
    cmd[7] = code >> 8;
    memcpy(cmd + 8, &tid, 4);
    memcpy(cmd + 12, params, 4 * np);
    struct usbdevfs_urb out = {.type = USBDEVFS_URB_TYPE_BULK, .endpoint = ep_out, .buffer = cmd, .buffer_length = len};
    if (ioctl(fd, USBDEVFS_SUBMITURB, &out) < 0)
        return -errno;
    struct usbdevfs_urb *u;
    int r = reap(fd, &u, 5);
    if (r < 0)
        return r;
    if (u != &out || out.status != 0 || out.actual_length != len)
        return -EIO;
    /* data and/or response: read containers until a response (type 3) */
    for (int k = 0; k < 8; k++) {
        static unsigned char in[16384];
        struct usbdevfs_urb ui = {.type = USBDEVFS_URB_TYPE_BULK, .endpoint = ep_in, .buffer = in, .buffer_length = sizeof in};
        if (ioctl(fd, USBDEVFS_SUBMITURB, &ui) < 0)
            return -errno;
        r = reap(fd, &u, 5);
        if (r < 0) {
            ioctl(fd, USBDEVFS_DISCARDURB, &ui);
            reap(fd, &u, 1);
            return r;
        }
        if (ui.status != 0 || ui.actual_length < 12)
            return -EIO;
        int type = in[4] | in[5] << 8, rcode = in[6] | in[7] << 8;
        if (type == 2 && data) {
            int n = ui.actual_length;
            memcpy(data, in, n);
            *dlen = n;
        }
        if (type == 3)
            return rcode;
    }
    return -EIO;
}

static int mtp(void) {
    char path[96];
    if (find_dev(0x46f4, 0x0004, path, sizeof path) < 0) {
        CHECK(0, "QEMU usb-mtp (46f4:0004) has a node");
        return 1;
    }
    CHECK(1, "QEMU usb-mtp at %s", path);
    int fd = open(path, O_RDWR);
    CHECK(fd >= 0, "open read-write (%s)", fd < 0 ? strerror(errno) : "ok");
    if (fd < 0)
        return 1;
    unsigned char desc[1024];
    int n = read(fd, desc, sizeof desc);
    CHECK(n >= 18 + 9 + 9, "descriptors read: %d bytes", n);
    /* the endpoints of interface 0 */
    for (int at = 18; at + 2 <= n && desc[at] >= 2; at += desc[at]) {
        if (desc[at + 1] == 5) {
            unsigned char a = desc[at + 2], t = desc[at + 3] & 3;
            if (t == 2 && (a & 0x80))
                ep_in = a;
            else if (t == 2)
                ep_out = a;
            else if (t == 3)
                ep_int = a;
        }
    }
    CHECK(ep_in && ep_out && ep_int, "endpoints: bulk in %#x, bulk out %#x, interrupt %#x", ep_in, ep_out, ep_int);
    unsigned caps = 0;
    CHECK(ioctl(fd, USBDEVFS_GET_CAPABILITIES, &caps) == 0 && (caps & USBDEVFS_CAP_ZERO_PACKET), "capabilities %#x", caps);
    struct usbdevfs_getdriver gd = {.interface = 0};
    int g = ioctl(fd, USBDEVFS_GETDRIVER, &gd);
    CHECK(g < 0 && errno == ENODATA, "interface 0 has no driver before the claim (%s)", g == 0 ? gd.driver : strerror(errno));
    /* a string through a control transfer (the product) */
    unsigned char sbuf[255];
    struct usbdevfs_ctrltransfer ct = {.bRequestType = 0x80, .bRequest = 6, .wValue = 0x0300 | desc[15], .wIndex = 0x0409, .wLength = sizeof sbuf, .timeout = 1000, .data = sbuf};
    int cr = ioctl(fd, USBDEVFS_CONTROL, &ct);
    CHECK(cr >= 2 && sbuf[1] == 3, "product string by USBDEVFS_CONTROL: %d bytes", cr);
    unsigned ifn = 0;
    CHECK(ioctl(fd, USBDEVFS_CLAIMINTERFACE, &ifn) == 0, "claim interface 0 (%s)", strerror(errno));
    g = ioctl(fd, USBDEVFS_GETDRIVER, &gd);
    CHECK(g == 0 && !strcmp(gd.driver, "usbfs"), "driver after the claim: %s", g == 0 ? gd.driver : strerror(errno));
    int fd2 = open(path, O_RDWR);
    int c2 = ioctl(fd2, USBDEVFS_CLAIMINTERFACE, &ifn);
    CHECK(c2 < 0 && errno == EBUSY, "a second file's claim is refused (%s)", c2 == 0 ? "claimed!" : strerror(errno));
    close(fd2);
    struct usbdevfs_urb *u;
    CHECK(ioctl(fd, USBDEVFS_REAPURBNDELAY, &u) < 0 && errno == EAGAIN, "REAPURBNDELAY with nothing finished: EAGAIN");
    /* an interrupt URB waits for an event: discarded */
    static unsigned char ibuf[64];
    struct usbdevfs_urb iu = {.type = USBDEVFS_URB_TYPE_INTERRUPT, .endpoint = ep_int, .buffer = ibuf, .buffer_length = sizeof ibuf};
    CHECK(ioctl(fd, USBDEVFS_SUBMITURB, &iu) == 0, "interrupt URB submitted");
    usleep(100000);
    CHECK(ioctl(fd, USBDEVFS_DISCARDURB, &iu) == 0, "interrupt URB discarded");
    int r = reap(fd, &u, 3);
    CHECK(r == 0 && u == &iu && (iu.status == -ECONNRESET || iu.status == -ENOENT), "discarded URB reaped: status %d", r == 0 ? iu.status : r);
    unsigned char data[16384];
    int dlen = 0;
    double t0 = now();
    int rc = mtp_op(fd, 0x1001, 0, NULL, 0, data, &dlen);
    CHECK(rc == 0x2001 && dlen > 12, "MTP GetDeviceInfo: response %#x, %d data bytes (%.1f ms)", rc, dlen, (now() - t0) * 1000);
    uint32_t sid = 1;
    rc = mtp_op(fd, 0x1002, 1, &sid, 1, NULL, NULL);
    CHECK(rc == 0x2001, "MTP OpenSession: %#x", rc);
    dlen = 0;
    rc = mtp_op(fd, 0x1004, 2, NULL, 0, data, &dlen);
    uint32_t nst = dlen >= 16 ? data[12] | data[13] << 8 : 0;
    CHECK(rc == 0x2001 && nst >= 1, "MTP GetStorageIDs: %#x, %u storage(s)", rc, nst);
    /* many round trips: the time one takes */
    t0 = now();
    int ok = 0;
    for (int i = 0; i < 50; i++) {
        dlen = 0;
        ok += mtp_op(fd, 0x1001, 3 + i, NULL, 0, data, &dlen) == 0x2001;
    }
    double dt = now() - t0;
    CHECK(ok == 50, "50 GetDeviceInfo round trips: %d ok, %.2f ms each", ok, dt * 1000 / 50);
    rc = mtp_op(fd, 0x1003, 60, NULL, 0, NULL, NULL);
    CHECK(rc == 0x2001, "MTP CloseSession: %#x", rc);
    /* synchronous bulk: GetDeviceInfo command, then its data and response */
    unsigned char cmd[12] = {12, 0, 0, 0, 1, 0, 0x01, 0x10, 70, 0, 0, 0};
    struct usbdevfs_bulktransfer bt = {.ep = ep_out, .len = 12, .timeout = 2000, .data = cmd};
    int b = ioctl(fd, USBDEVFS_BULK, &bt);
    CHECK(b == 12, "synchronous BULK out: %d", b);
    static unsigned char in[16384];
    struct usbdevfs_bulktransfer bi = {.ep = ep_in, .len = sizeof in, .timeout = 2000, .data = in};
    b = ioctl(fd, USBDEVFS_BULK, &bi);
    CHECK(b >= 12 && in[4] == 2, "synchronous BULK in: %d bytes, container type %d", b, b >= 12 ? in[4] : -1);
    b = ioctl(fd, USBDEVFS_BULK, &bi);
    CHECK(b == 12 && in[4] == 3, "synchronous BULK in (response): %d bytes", b);
    /* a read that times out */
    bi.timeout = 300;
    t0 = now();
    b = ioctl(fd, USBDEVFS_BULK, &bi);
    CHECK(b < 0 && errno == ETIMEDOUT, "synchronous BULK in with nothing to read: %s after %.0f ms", b < 0 ? strerror(errno) : "data", (now() - t0) * 1000);
    CHECK(ioctl(fd, USBDEVFS_RELEASEINTERFACE, &ifn) == 0, "release interface 0");
    close(fd);
    return 0;
}

/* ---- USB audio (isochronous OUT) ---- */

static int audio(int seconds) {
    char path[96];
    if (find_dev(0x46f4, 0x0002, path, sizeof path) < 0) {
        CHECK(0, "QEMU usb-audio (46f4:0002) has a node");
        return 1;
    }
    CHECK(1, "QEMU usb-audio at %s", path);
    int fd = open(path, O_RDWR);
    CHECK(fd >= 0, "open read-write (%s)", fd < 0 ? strerror(errno) : "ok");
    if (fd < 0)
        return 1;
    unsigned ifn = 1;
    int c = ioctl(fd, USBDEVFS_CLAIMINTERFACE, &ifn);
    if (c < 0 && errno == EBUSY) {
        struct usbdevfs_getdriver gd = {.interface = 1};
        ioctl(fd, USBDEVFS_GETDRIVER, &gd);
        printf("interface 1 is %s's (the native USB audio driver): stop it for this test\n", gd.driver);
    }
    CHECK(c == 0, "claim interface 1 (%s)", strerror(errno));
    struct usbdevfs_setinterface si = {.interface = 1, .altsetting = 1};
    CHECK(ioctl(fd, USBDEVFS_SETINTERFACE, &si) == 0, "alternate setting 1 (%s)", strerror(errno));
    /* sampling frequency 48 kHz: SET_CUR to the endpoint (UAC1) */
    unsigned char f[3] = {0x80, 0xBB, 0x00};
    struct usbdevfs_ctrltransfer ct = {.bRequestType = 0x22, .bRequest = 1, .wValue = 0x0100, .wIndex = 0x01, .wLength = 3, .timeout = 1000, .data = f};
    int r = ioctl(fd, USBDEVFS_CONTROL, &ct);
    printf("SET_CUR sampling frequency: %d (%s)\n", r, r < 0 ? strerror(errno) : "ok");
    {
        /* review round 1 (U1): a packet longer than the endpoint's 192 bytes an interval */
        static char big[3000];
        struct {
            struct usbdevfs_urb u;
            struct usbdevfs_iso_packet_desc d[1];
        } x = {0};
        x.u.type = USBDEVFS_URB_TYPE_ISO;
        x.u.endpoint = 0x01;
        x.u.flags = USBDEVFS_URB_ISO_ASAP;
        x.u.buffer = big;
        x.u.buffer_length = sizeof big;
        x.u.number_of_packets = 1;
        x.d[0].length = sizeof big;
        int e = ioctl(fd, USBDEVFS_SUBMITURB, &x.u);
        CHECK(e < 0 && errno == EMSGSIZE, "a 3000-byte packet refused with EMSGSIZE (%s)", e < 0 ? strerror(errno) : "taken");
        if (e == 0) {
            struct usbdevfs_urb *u;
            reap(fd, &u, 2);
        }
    }
    enum { NURB = 8, NPK = 8, PK = 192 };
    struct {
        struct usbdevfs_urb u;
        struct usbdevfs_iso_packet_desc d[NPK];
    } *urbs = calloc(NURB, sizeof *urbs);
    static short pcm[NURB][NPK * PK / 2];
    double phase = 0;
    long frames = 0, packets = 0, bad = 0, urbs_done = 0;
    int maxerr = 0;
    double t0 = now(), end = t0 + seconds;
    for (int i = 0; i < NURB; i++) {
        for (int k = 0; k < NPK * PK / 4; k++) {
            short s = (short)(12000 * sin(phase));
            phase += 2 * M_PI * 1000 / 48000;
            pcm[i][2 * k] = pcm[i][2 * k + 1] = s;
        }
        urbs[i].u.type = USBDEVFS_URB_TYPE_ISO;
        urbs[i].u.endpoint = 0x01;
        urbs[i].u.flags = USBDEVFS_URB_ISO_ASAP;
        urbs[i].u.buffer = pcm[i];
        urbs[i].u.buffer_length = NPK * PK;
        urbs[i].u.number_of_packets = NPK;
        for (int k = 0; k < NPK; k++)
            urbs[i].d[k].length = PK;
        if (ioctl(fd, USBDEVFS_SUBMITURB, &urbs[i].u) < 0) {
            CHECK(0, "iso URB %d submitted (%s)", i, strerror(errno));
            return 1;
        }
    }
    while (now() < end) {
        struct usbdevfs_urb *u;
        int rr = reap(fd, &u, 2);
        if (rr < 0) {
            CHECK(0, "isochronous URB reaped within 2 s (%s)", strerror(-rr));
            break;
        }
        int i = (int)(((char *)u - (char *)urbs) / sizeof *urbs);
        urbs_done++;
        if (u->error_count > maxerr)
            maxerr = u->error_count;
        for (int k = 0; k < NPK; k++) {
            packets++;
            if (urbs[i].d[k].status != 0 || urbs[i].d[k].actual_length != PK)
                bad++;
        }
        for (int k = 0; k < NPK * PK / 4; k++) {
            short s = (short)(12000 * sin(phase));
            phase += 2 * M_PI * 1000 / 48000;
            pcm[i][2 * k] = pcm[i][2 * k + 1] = s;
        }
        frames += NPK * PK / 4;
        for (int k = 0; k < NPK; k++) {
            urbs[i].d[k].length = PK;
            urbs[i].d[k].actual_length = 0;
            urbs[i].d[k].status = 0;
        }
        if (ioctl(fd, USBDEVFS_SUBMITURB, &urbs[i].u) < 0) {
            CHECK(0, "iso URB resubmitted (%s)", strerror(errno));
            break;
        }
    }
    double dt = now() - t0;
    /* the ones still in flight */
    for (int i = 0; i < NURB; i++)
        ioctl(fd, USBDEVFS_DISCARDURB, &urbs[i].u);
    for (int i = 0; i < NURB; i++) {
        struct usbdevfs_urb *u;
        if (reap(fd, &u, 2) < 0)
            break;
    }
    printf("streamed %ld frames in %.2f s (%.0f frames/s), %ld URBs, %ld packets, %ld not sent whole, largest error count %d\n", frames, dt, frames / dt, urbs_done, packets, bad, maxerr);
    CHECK(urbs_done > 0 && bad * 100 <= packets, "isochronous packets sent: %ld of %ld whole", packets - bad, packets);
    CHECK(frames / dt > 40000 && frames / dt < 56000, "the device took them at about 48 kHz (%.0f frames/s)", frames / dt);
    si.altsetting = 0;
    CHECK(ioctl(fd, USBDEVFS_SETINTERFACE, &si) == 0, "back to alternate 0");
    CHECK(ioctl(fd, USBDEVFS_RELEASEINTERFACE, &ifn) == 0, "release interface 1");
    close(fd);
    return 0;
}

static int busy(void) {
    char path[96];
    if (find_dev(0x0627, 0x0001, path, sizeof path) < 0) {
        CHECK(0, "QEMU usb-kbd (0627:0001) has a node");
        return 1;
    }
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0, "open %s read-only", path);
    unsigned char d[64];
    CHECK(read(fd, d, sizeof d) >= 18, "its descriptors");
    unsigned ifn = 0;
    int c = ioctl(fd, USBDEVFS_CLAIMINTERFACE, &ifn);
    CHECK(c < 0 && (errno == EPERM || errno == EBUSY), "claim on a read-only file refused (%s)", c == 0 ? "claimed!" : strerror(errno));
    close(fd);
    fd = open(path, O_RDWR);
    if (fd >= 0) {
        c = ioctl(fd, USBDEVFS_CLAIMINTERFACE, &ifn);
        CHECK(c < 0 && errno == EBUSY, "claim of usb-driver's keyboard refused (%s)", c == 0 ? "claimed!" : strerror(errno));
        struct usbdevfs_getdriver gd = {.interface = 0};
        int g = ioctl(fd, USBDEVFS_GETDRIVER, &gd);
        CHECK(g == 0 && !strcmp(gd.driver, "usbhid"), "its driver: %s", g == 0 ? gd.driver : strerror(errno));
        close(fd);
    } else {
        printf("(read-write open refused: %s)\n", strerror(errno));
    }
    return 0;
}

/* Review round 2 (N1): a blocking reap with nothing submitted, and a synchronous bulk IN
 * with no timeout that nothing answers, must sleep (a signal ends them with EINTR): the
 * kernel spun in them before, holding the kernel lock, and the machine hung. */
static void on_alarm(int s) {
    (void)s;
}

static int reapblock(void) {
    char path[96];
    if (find_dev(0x46f4, 0x0004, path, sizeof path) < 0) {
        CHECK(0, "QEMU usb-mtp (46f4:0004) has a node");
        return 1;
    }
    int fd = open(path, O_RDWR);
    CHECK(fd >= 0, "open %s read-write (%s)", path, fd < 0 ? strerror(errno) : "ok");
    if (fd < 0)
        return 1;
    struct sigaction sa = {0};
    sa.sa_handler = on_alarm; /* no SA_RESTART */
    sigaction(SIGALRM, &sa, 0);
    for (int round = 0; round < 3; round++) {
        struct usbdevfs_urb *u = 0;
        double t0 = now();
        alarm(1);
        int r = ioctl(fd, USBDEVFS_REAPURB, &u);
        int e = errno;
        alarm(0);
        double dt = now() - t0;
        CHECK(r < 0 && e == EINTR && dt > 0.5 && dt < 5, "REAPURB with nothing submitted sleeps until the signal (%s after %.2f s)", r < 0 ? strerror(e) : "returned", dt);
    }
    unsigned ifn = 0;
    CHECK(ioctl(fd, USBDEVFS_CLAIMINTERFACE, &ifn) == 0, "claim interface 0 (%s)", strerror(errno));
    unsigned char buf[512];
    struct usbdevfs_bulktransfer bt = {.ep = 0x81, .len = sizeof buf, .timeout = 0, .data = buf};
    double t0 = now();
    alarm(1);
    int r = ioctl(fd, USBDEVFS_BULK, &bt);
    int e = errno;
    alarm(0);
    double dt = now() - t0;
    CHECK(r < 0 && dt > 0.5 && dt < 5, "BULK IN without a timeout, nothing to read: ends at the signal (%s after %.2f s)", r < 0 ? strerror(e) : "returned", dt);
    ioctl(fd, USBDEVFS_RELEASEINTERFACE, &ifn);
    close(fd);
    return 0;
}

/* Review round 1 (A4): aplay on card 1 while the device is unplugged (the harness's
 * device_del): aplay must end with an error soon after the device's node goes. */
static int unplug(const char *wav) {
    char path[96];
    if (find_dev(0x46f4, 0x0002, path, sizeof path) < 0) {
        CHECK(0, "QEMU usb-audio (46f4:0002) has a node");
        return 1;
    }
    pid_t pid = fork();
    if (pid == 0) {
        execlp("aplay", "aplay", "-D", "hw:1,0", wav, (char *)0);
        _exit(127);
    }
    printf("UNPLUG-READY: aplay %d playing %s; unplug the device now\n", (int)pid, wav);
    fflush(stdout);
    double t0 = now(), gone = 0, ended = 0;
    int st = 0, done = 0;
    while (now() < t0 + 60) {
        if (!gone && find_dev(0x46f4, 0x0002, path, sizeof path) < 0) {
            gone = now();
            printf("the node went after %.2f s\n", gone - t0);
            fflush(stdout);
        }
        if (waitpid(pid, &st, WNOHANG) == pid) {
            ended = now();
            done = 1;
            break;
        }
        usleep(10000);
    }
    if (!done) {
        kill(pid, SIGKILL);
        waitpid(pid, &st, 0);
    }
    /* (aplay may end first: the sound service sees the device go before the node does) */
    while (done && !gone && now() < ended + 5) {
        if (find_dev(0x46f4, 0x0002, path, sizeof path) < 0) {
            gone = now();
            printf("the node went %.0f ms after aplay ended\n", (gone - ended) * 1000);
        }
        usleep(10000);
    }
    int rc = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    printf("aplay ended: %d, rc %d, %.0f ms after the node went\n", done, rc, gone && done ? (ended - gone) * 1000 : -1.0);
    CHECK(gone > 0, "the device's node went");
    CHECK(done && rc != 0, "aplay ended with an error (rc %d)", rc);
    CHECK(gone > 0 && done && ended - gone < 1.0 && gone - ended < 1.0, "aplay and the node ended within 1 s of each other (%.0f ms)", (ended - gone) * 1000);
    return 0;
}

int main(int argc, char **argv) {
    const char *m = argc > 1 ? argv[1] : "list";
    if (!strcmp(m, "list"))
        list();
    else if (!strcmp(m, "mtp"))
        mtp();
    else if (!strcmp(m, "wav") && argc > 2) {
        /* a 1 kHz tone, 48 kHz 16-bit stereo, for aplay/paplay (card 1's test) */
        int secs = argc > 3 ? atoi(argv[3]) : 3;
        uint32_t rate = argc > 4 ? (uint32_t)atoi(argv[4]) : 48000;
        FILE *f = fopen(argv[2], "wb");
        if (!f)
            return 1;
        uint32_t frames = rate * secs, bytes = frames * 4, bps = rate * 4;
        unsigned char h[44] = "RIFF....WAVEfmt \x10\0\0\0\x01\0\x02\0\x80\xbb\0\0\0\xee\x02\0\x04\0\x10\0data....";
        uint32_t riff = 36 + bytes;
        memcpy(h + 4, &riff, 4);
        memcpy(h + 24, &rate, 4);
        memcpy(h + 28, &bps, 4);
        memcpy(h + 40, &bytes, 4);
        fwrite(h, 1, 44, f);
        for (uint32_t i = 0; i < frames; i++) {
            short v = (short)(12000 * sin(2 * M_PI * 1000 * i / (double)rate));
            short fr[2] = {v, v};
            fwrite(fr, 2, 2, f);
        }
        fclose(f);
        printf("wrote %s: %u frames\n", argv[2], frames);
        return 0;
    } else if (!strcmp(m, "audio"))
        audio(argc > 2 ? atoi(argv[2]) : 3);
    else if (!strcmp(m, "busy"))
        busy();
    else if (!strcmp(m, "reapblock"))
        reapblock();
    else if (!strcmp(m, "unplug") && argc > 2)
        unplug(argv[2]);
    else {
        fprintf(stderr, "usage: usbfs_test list|mtp|audio [seconds]|busy|reapblock|wav FILE [secs [rate]]|unplug WAV\n");
        return 2;
    }
    if (fails)
        printf("USBFS FAIL (%d)\n", fails);
    else
        printf("USBFS PASS\n");
    return fails ? 1 : 0;
}
