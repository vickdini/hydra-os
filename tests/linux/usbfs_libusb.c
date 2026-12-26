/* w28-s: usbfs through libusb (what adb, libmtp, fwupd, SANE use).
 *
 *   usbfs_libusb          lists the devices; with QEMU's usb-mtp (46f4:0004): opens it,
 *                         claims interface 0, MTP GetDeviceInfo by synchronous bulk
 *                         transfers, then the same by asynchronous transfers (the event loop
 *                         polls the usbfs file), a bulk read that times out, release, close.
 *
 * Last line: "LIBUSB PASS" or "LIBUSB FAIL (n)".
 * Built in the 26.04 chroot (libusb-1.0-0-dev): gcc -O1 -w -o usbfs_libusb.elf
 * usbfs_libusb.c -lusb-1.0
 */
#include <libusb-1.0/libusb.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static int fails;
#define CHECK(c, ...)                         \
    do {                                      \
        if (c) {                              \
            printf("PASS ");                  \
        } else {                              \
            printf("FAIL ");                  \
            fails++;                          \
        }                                     \
        printf(__VA_ARGS__);                  \
        printf("\n");                         \
        fflush(stdout);                       \
    } while (0)

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void get_device_info_cmd(unsigned char *cmd, unsigned tid) {
    memset(cmd, 0, 12);
    cmd[0] = 12;
    cmd[4] = 1;    /* command block */
    cmd[6] = 0x01; /* GetDeviceInfo 0x1001 */
    cmd[7] = 0x10;
    cmd[8] = tid;
}

static int done_flag;
static void LIBUSB_CALL cb(struct libusb_transfer *t) { done_flag = 1; }

int main(void) {
    libusb_context *ctx;
    int r = libusb_init(&ctx);
    CHECK(r == 0, "libusb_init (%s)", libusb_error_name(r));
    if (r)
        return 1;
    libusb_device **list;
    ssize_t n = libusb_get_device_list(ctx, &list);
    CHECK(n > 0, "%zd device(s) listed", n);
    libusb_device *mtp = NULL;
    for (ssize_t i = 0; i < n; i++) {
        struct libusb_device_descriptor d;
        libusb_get_device_descriptor(list[i], &d);
        printf("  bus %03u device %03u: %04x:%04x class %02x, speed %d\n", libusb_get_bus_number(list[i]), libusb_get_device_address(list[i]), d.idVendor, d.idProduct, d.bDeviceClass, libusb_get_device_speed(list[i]));
        if (d.idVendor == 0x46f4 && d.idProduct == 0x0004)
            mtp = list[i];
    }
    CHECK(libusb_has_capability(LIBUSB_CAP_HAS_HOTPLUG), "hotplug capability");
    if (!mtp) {
        CHECK(0, "QEMU usb-mtp listed");
        goto out;
    }
    libusb_device_handle *h;
    r = libusb_open(mtp, &h);
    CHECK(r == 0, "libusb_open (%s)", libusb_error_name(r));
    if (r)
        goto out;
    unsigned char s[128];
    r = libusb_get_string_descriptor_ascii(h, 2, s, sizeof s);
    CHECK(r > 0, "product string: %s", r > 0 ? (char *)s : libusb_error_name(r));
    r = libusb_kernel_driver_active(h, 0);
    CHECK(r == 0, "no kernel driver on interface 0 (%d)", r);
    r = libusb_claim_interface(h, 0);
    CHECK(r == 0, "claim interface 0 (%s)", libusb_error_name(r));
    unsigned char cmd[12], buf[1024];
    int got = 0;
    double t0 = now();
    get_device_info_cmd(cmd, 1);
    r = libusb_bulk_transfer(h, 0x02, cmd, 12, &got, 1000);
    CHECK(r == 0 && got == 12, "bulk OUT command (%s, %d)", libusb_error_name(r), got);
    r = libusb_bulk_transfer(h, 0x81, buf, sizeof buf, &got, 1000);
    CHECK(r == 0 && got > 12 && buf[4] == 2, "bulk IN data: %d bytes (%s)", got, libusb_error_name(r));
    r = libusb_bulk_transfer(h, 0x81, buf, sizeof buf, &got, 1000);
    CHECK(r == 0 && got == 12 && buf[6] == 0x01 && buf[7] == 0x20, "bulk IN response 0x%02x%02x (%.1f ms)", buf[7], buf[6], (now() - t0) * 1000);
    /* asynchronous: the event loop waits on the usbfs file */
    get_device_info_cmd(cmd, 2);
    struct libusb_transfer *t = libusb_alloc_transfer(0);
    libusb_fill_bulk_transfer(t, h, 0x02, cmd, 12, cb, NULL, 1000);
    done_flag = 0;
    r = libusb_submit_transfer(t);
    while (r == 0 && !done_flag)
        if (libusb_handle_events_completed(ctx, &done_flag) < 0)
            break;
    CHECK(r == 0 && t->status == LIBUSB_TRANSFER_COMPLETED && t->actual_length == 12, "asynchronous bulk OUT (status %d)", t->status);
    libusb_fill_bulk_transfer(t, h, 0x81, buf, sizeof buf, cb, NULL, 1000);
    done_flag = 0;
    r = libusb_submit_transfer(t);
    while (r == 0 && !done_flag)
        if (libusb_handle_events_completed(ctx, &done_flag) < 0)
            break;
    CHECK(r == 0 && t->status == LIBUSB_TRANSFER_COMPLETED && t->actual_length > 12, "asynchronous bulk IN: %d bytes", t->actual_length);
    r = libusb_bulk_transfer(h, 0x81, buf, sizeof buf, &got, 1000);
    CHECK(r == 0 && got == 12, "response (%s)", libusb_error_name(r));
    /* nothing more to read: the timeout */
    t0 = now();
    r = libusb_bulk_transfer(h, 0x81, buf, sizeof buf, &got, 300);
    CHECK(r == LIBUSB_ERROR_TIMEOUT, "bulk IN with nothing to read: %s after %.0f ms", libusb_error_name(r), (now() - t0) * 1000);
    libusb_free_transfer(t);
    r = libusb_release_interface(h, 0);
    CHECK(r == 0, "release interface 0 (%s)", libusb_error_name(r));
    libusb_close(h);
out:
    libusb_free_device_list(list, 1);
    libusb_exit(ctx);
    if (fails)
        printf("LIBUSB FAIL (%d)\n", fails);
    else
        printf("LIBUSB PASS\n");
    return fails != 0;
}
