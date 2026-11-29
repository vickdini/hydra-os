/* evled: the keyboard lights through the keyboard's event device (wave 12, Group CK).
 *
 *   evled [dev]          test: EV_LED writes (Num, Caps) change EVIOCGLED; a written
 *                        Scroll Lock is ignored (Hydra toggles it with its key); restores
 *                        what was lit; prints "EVLED PASS" or "EVLED FAIL ..."
 *   evled get [dev]      prints "LEDS=0x.."
 *   evled set N [dev]    writes Num (1), Caps (2), Scroll (4) of N as EV_LED events
 *
 * dev defaults to /dev/input/event0 (the keyboard). Needs write access (root). The real
 * lights are seen in the kernel log ("[kbd] LEDs ...", "[usb-driver] ... keyboard lights")
 * and on the keyboard itself. */
#include <fcntl.h>
#include <linux/input.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

static int fd;

static int get(void) {
    unsigned char b[8] = {0};
    if (ioctl(fd, EVIOCGLED(sizeof b), b) < 0) {
        perror("EVIOCGLED");
        exit(2);
    }
    return b[0] & 7;
}

static void set(int n) {
    struct input_event ev[4];
    memset(ev, 0, sizeof ev);
    for (int i = 0; i < 3; i++) {
        ev[i].type = EV_LED;
        ev[i].code = i;
        ev[i].value = (n >> i) & 1;
    }
    ev[3].type = EV_SYN;
    if (write(fd, ev, sizeof ev) != (ssize_t)sizeof ev) {
        perror("write");
        exit(2);
    }
}

int main(int argc, char **argv) {
    const char *dev = "/dev/input/event0";
    int mode = 0, n = 0, a = 1;
    if (argc > 1 && !strcmp(argv[1], "get")) mode = 1, a = 2;
    else if (argc > 2 && !strcmp(argv[1], "set")) mode = 2, n = strtol(argv[2], 0, 0), a = 3;
    if (argc > a) dev = argv[a];
    fd = open(dev, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        perror(dev);
        return 2;
    }
    if (mode == 1) {
        printf("LEDS=0x%x\n", get());
        return 0;
    }
    if (mode == 2) {
        set(n);
        printf("LEDS=0x%x\n", get());
        return 0;
    }
    int was = get(), scroll = was & 4, bad = 0;
    printf("before: 0x%x\n", was);
    int steps[] = {2, 1, 3, 0, 2 | 4, 4, 1 | 4, 0};
    for (unsigned i = 0; i < sizeof steps / sizeof *steps; i++) {
        set(steps[i]);
        usleep(30000);
        int want = (steps[i] & 3) | scroll, got = get();
        printf("wrote 0x%x: EVIOCGLED 0x%x (want 0x%x)\n", steps[i], got, want);
        if (got != want) bad++;
    }
    set(was);
    printf("restored: 0x%x\n", get());
    if (bad) printf("EVLED FAIL %d\n", bad);
    else printf("EVLED PASS\n");
    return bad != 0;
}
