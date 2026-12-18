/* usblat (wave 17, group 17-B): how steadily USB input arrives while a USB disk works.
 * The VM host moves QEMU's usb-tablet every PERIOD ms (tools/usbdrives/usbmove.py); this reads
 * the tablet's /dev/input/event* for SECONDS and reports the gaps between successive reports
 * (the kernel's time stamps: when the event reached the kernel's input layer). With nothing
 * else going on the gaps are the period; a USB disk command that holds up the USB driver, or
 * a driver call that stalls the kernel, shows as long gaps (a stalled report arrives late).
 * Usage: usblat SECONDS [NAME-SUBSTRING [idle|read|write|all DEVICE [OFFSET_MiB [DELAY]]]]  (as
 * root; default device name "abs": the first device with an absolute X axis). With read or write,
 * a child process reads or writes DEVICE (1 MiB at a time, from OFFSET_MiB on, the same 256 MiB
 * over and over) while the gaps are measured; "all" measures idle, read and write one after
 * the other (SECONDS each), after DELAY seconds (one mode: also after DELAY; idle takes a DEVICE
 * and OFFSET it does not use, e.g. "idle none 0 20"). Input reaches the event devices only while
 * the desktop owns the screen: run it in the background from the console, then switch back.
 * Prints: "USBLAT MODE reports N gaps_ms p50 X p90 X p99 X max X over100 N over1000 N", the
 * largest gaps with the second of the measurement they ended in, and, with a
 * load, "USBLOAD MODE N MiB in S s: X MiB/s".
 * Build: gcc -O1 -w -o usblat usblat.c */
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#define MAXS 200000
static double gap[MAXS];
/* wave18 GB: the largest gaps and when they ended (seconds into the measurement) */
#define TOPS 8
static double top_gap[TOPS], top_at[TOPS];

static void note_top(double g, double at) {
    int k = 0;
    for (int i = 1; i < TOPS; i++)
        if (top_gap[i] < top_gap[k]) k = i;
    if (g > top_gap[k]) {
        top_gap[k] = g;
        top_at[k] = at;
    }
}

static int cmp(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static volatile sig_atomic_t stop;
static void on_term(int s) { (void)s; stop = 1; }

/* The load: reads or writes `dev` until SIGTERM, then says how fast it went. */
static void load(const char *mode, const char *dev, long off_mib) {
    int wr = !strcmp(mode, "write");
    int fd = open(dev, wr ? O_WRONLY : O_RDONLY);
    if (fd < 0) {
        printf("USBLOAD FAIL: open %s: %s\n", dev, strerror(errno));
        _exit(1);
    }
    static char buf[1 << 20];
    memset(buf, 0x5A, sizeof buf);
    struct sigaction sa = {0};
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, 0);
    double t0 = now();
    long done = 0, errs = 0;
    while (!stop) {
        off_t at = ((off_t)off_mib + done % 256) << 20;
        ssize_t r = wr ? pwrite(fd, buf, sizeof buf, at) : pread(fd, buf, sizeof buf, at);
        if (r != (ssize_t)sizeof buf) {
            if (r < 0 && errno == EINTR) continue;
            if (++errs > 3) break;
            continue;
        }
        done++;
    }
    double t = now() - t0;
    if (wr) fsync(fd);
    printf("USBLOAD %s %ld MiB in %.1f s: %.2f MiB/s%s\n", mode, done, t, t > 0 ? done / t : 0, errs > 3 ? " (I/O errors)" : "");
    fflush(stdout);
    _exit(0);
}

static int measure(int fd, int secs, const char *mode, int argc, char **argv);

int main(int argc, char **argv) {
    int secs = argc > 1 ? atoi(argv[1]) : 30;
    const char *want = argc > 2 ? argv[2] : "abs";
    const char *mode = argc > 3 ? argv[3] : "idle";
    int fd = -1;
    char name[256];
    DIR *d = opendir("/dev/input");
    struct dirent *e;
    while (d && (e = readdir(d))) {
        if (strncmp(e->d_name, "event", 5)) continue;
        char p[300];
        snprintf(p, sizeof p, "/dev/input/%s", e->d_name);
        int f = open(p, O_RDONLY | O_NONBLOCK);
        if (f < 0) continue;
        name[0] = 0;
        ioctl(f, EVIOCGNAME(sizeof name), name);
        unsigned long absbits[1] = {0};
        ioctl(f, EVIOCGBIT(EV_ABS, sizeof absbits), absbits);
        printf("usblat: %s: %s%s\n", p, name, absbits[0] & 1 ? " (absolute)" : "");
        /* "abs": the first device with absolute X (Hydra's pointer device) */
        if (!strcmp(want, "abs") ? (absbits[0] & 1) != 0 : strstr(name, want) != 0) {
            fd = f;
            printf("usblat: %s (%s)\n", p, name);
            break;
        }
        close(f);
    }
    if (fd < 0) {
        printf("USBLAT FAIL: no input device named *%s*\n", want);
        return 1;
    }
    fflush(stdout);
    if (strcmp(mode, "all")) {
        if (argc > 6) sleep(atoi(argv[6])); /* wave18 GB: the DELAY for one mode too */
        return measure(fd, secs, mode, argc, argv);
    }
    if (argc > 6) sleep(atoi(argv[6]));
    int rc = 0;
    const char *modes[] = {"idle", "read", "write"};
    for (int i = 0; i < 3; i++) rc |= measure(fd, secs, modes[i], argc, argv);
    printf("USBLAT-DONE\n");
    return rc;
}

/* One measurement of SECONDS on `fd` with load `mode`. */
static int measure(int fd, int secs, const char *mode, int argc, char **argv) {
    pid_t child = 0;
    struct input_event ev[64];
    while (read(fd, ev, sizeof ev) > 0) {} /* what came before */
    if (strcmp(mode, "idle") && argc > 4) {
        fflush(stdout);
        child = fork();
        if (child == 0) load(mode, argv[4], argc > 5 ? atol(argv[5]) : 0);
        sleep(1); /* the load under way */
    }
    double t_start = now(), end = t_start + secs, last = -1;
    for (int i = 0; i < TOPS; i++) top_gap[i] = top_at[i] = 0;
    long n = 0, ng = 0;
    while (now() < end) {
        struct pollfd p = {fd, POLLIN, 0};
        if (poll(&p, 1, 200) <= 0) continue;
        int r = read(fd, ev, sizeof ev);
        if (r <= 0) continue;
        for (int i = 0; i < r / (int)sizeof ev[0]; i++) {
            if (ev[i].type != EV_SYN || ev[i].code != SYN_REPORT) continue;
            double t = ev[i].time.tv_sec + ev[i].time.tv_usec / 1e6;
            if (last >= 0 && ng < MAXS) {
                gap[ng++] = (t - last) * 1000.0;
                note_top((t - last) * 1000.0, now() - t_start);
            }
            last = t;
            n++;
        }
    }
    if (child > 0) {
        kill(child, SIGTERM);
        waitpid(child, 0, 0);
    }
    if (ng < 2) {
        printf("USBLAT FAIL: %s: %ld reports in %d s (is the host moving the tablet?)\n", mode, n, secs);
        fflush(stdout);
        return 1;
    }
    qsort(gap, ng, sizeof gap[0], cmp);
    long o100 = 0, o1000 = 0;
    for (long i = 0; i < ng; i++) {
        o100 += gap[i] > 100;
        o1000 += gap[i] > 1000;
    }
    printf("USBLAT %s reports %ld gaps_ms p50 %.1f p90 %.1f p99 %.1f max %.1f over100 %ld over1000 %ld\n", mode, n, gap[ng / 2], gap[ng * 9 / 10],
           gap[ng * 99 / 100], gap[ng - 1], o100, o1000);
    printf("USBLAT %s largest gaps (ms at s):", mode);
    for (int i = 0; i < TOPS; i++)
        if (top_gap[i] > 0) printf(" %.0f@%.1f", top_gap[i], top_at[i]);
    printf("\n");
    fflush(stdout);
    return 0;
}
