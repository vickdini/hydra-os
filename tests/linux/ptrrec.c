/* ptrrec (wave 17, group 17-D): records the absolute pointer's reports for the pointer
 * latency measurement (tools/ptrlat). Reads the first /dev/input/event* with an absolute X
 * axis (QEMU's vmmouse under KVM, or the usb-tablet) for SECONDS after DELAY seconds and
 * prints, when done, every report as "t,x,y,r;" (t: the event's time stamp, the kernel's
 * clock in microseconds, as the display service's [ptrlat] records; x, y: the absolute
 * values; r: microseconds from t until this read returned it), 40 to a line after
 * "PTRREC B n", then "PTRREC E". Input reaches the event devices only while the desktop owns
 * the screen: start it in the background from the console, then switch back.
 * Usage: ptrrec SECONDS [DELAY]   (as root)   Build: gcc -O1 -w -o ptrrec ptrrec.c */
#include <dirent.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

#define MAXR 400000
static long long rt[MAXR], rr[MAXR];
static int rx[MAXR], ry[MAXR];

static long long now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000LL + t.tv_nsec / 1000;
}

int main(int argc, char **argv) {
    int secs = argc > 1 ? atoi(argv[1]) : 60, delay = argc > 2 ? atoi(argv[2]) : 0;
    int fd = -1;
    char name[256] = "";
    DIR *d = opendir("/dev/input");
    struct dirent *e;
    while (d && (e = readdir(d))) {
        if (strncmp(e->d_name, "event", 5)) continue;
        char p[300];
        snprintf(p, sizeof p, "/dev/input/%s", e->d_name);
        int f = open(p, O_RDONLY | O_NONBLOCK);
        if (f < 0) continue;
        unsigned long abs[2] = {0};
        if (ioctl(f, EVIOCGBIT(EV_ABS, sizeof abs), abs) >= 0 && (abs[0] & 1)) {
            ioctl(f, EVIOCGNAME(sizeof name), name);
            printf("PTRREC device %s: %s\n", p, name);
            fd = f;
            break;
        }
        close(f);
    }
    if (fd < 0) {
        printf("PTRREC FAIL: no absolute pointer\n");
        return 1;
    }
    fflush(stdout);
    sleep(delay);
    struct input_event ev[64];
    while (read(fd, ev, sizeof ev) > 0) {
    }
    long long end = now_us() + secs * 1000000LL;
    int n = 0, x = -1, y = -1;
    while (now_us() < end && n < MAXR) {
        struct pollfd pf = {fd, POLLIN, 0};
        if (poll(&pf, 1, 200) <= 0) continue;
        ssize_t k = read(fd, ev, sizeof ev);
        long long r = now_us();
        for (int i = 0; i < k / (ssize_t)sizeof ev[0]; i++) {
            if (ev[i].type == EV_ABS && ev[i].code == ABS_X) x = ev[i].value;
            if (ev[i].type == EV_ABS && ev[i].code == ABS_Y) y = ev[i].value;
            if (ev[i].type == EV_SYN && ev[i].code == SYN_REPORT && n < MAXR) {
                long long t = ev[i].time.tv_sec * 1000000LL + ev[i].time.tv_usec;
                rt[n] = t, rr[n] = r - t, rx[n] = x, ry[n] = y, n++;
            }
        }
    }
    printf("PTRREC B %d\n", n);
    for (int i = 0; i < n; i++) {
        printf("%s%lld,%d,%d,%lld;", i % 40 ? "" : "PTRREC ", rt[i], rx[i], ry[i], rr[i]);
        if (i % 40 == 39 || i == n - 1) printf("\n");
    }
    printf("PTRREC E\n");
    return 0;
}
