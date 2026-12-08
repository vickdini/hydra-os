/* wave15 GD: diagnostics stick D1 checks (run as root in the Ubuntu chroot).
 *
 *   d1diag /dev/sdX
 *
 * SG_IO (INQUIRY, READ CAPACITY, ATA PASS-THROUGH 16 and 12: IDENTIFY, SMART READ DATA,
 * SMART RETURN STATUS), HDIO_DRIVE_CMD, HDIO_DRIVE_TASK, HDIO_GET_IDENTITY; the allow list
 * (SMART ENABLE, SET FEATURES, a data-out command refused); the header checks (bad
 * interface id, CDB length, pointers); EPERM without CAP_SYS_RAWIO; /dev/bus/usb reads;
 * the DMI tables' modes; /proc/cpuinfo. Prints "D1DIAG PASS" when every check passed.
 *
 *   d1diag --tools DISK DISK2
 *
 * runs tests/linux/d1tools.sh (built in: the boot volume imports only programs), which
 * installs the tools and runs them. Build:
 *   xxd -i tests/linux/d1tools.sh > /tmp/d1tools.h && gcc -O1 -w -include /tmp/d1tools.h ...
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <scsi/sg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef HDIO_DRIVE_CMD
#define HDIO_DRIVE_CMD 0x031f
#define HDIO_DRIVE_TASK 0x031e
#define HDIO_GET_IDENTITY 0x030d
#endif

static int fails;
#define CHECK(cond, ...) do { if (cond) { printf("ok   "); } else { printf("FAIL "); fails++; } printf(__VA_ARGS__); printf("\n"); } while (0)

static int sgio(int fd, unsigned char *cdb, int cdb_len, int dir, void *buf, unsigned len, unsigned char *sense, sg_io_hdr_t *out)
{
    sg_io_hdr_t h;
    memset(&h, 0, sizeof h);
    h.interface_id = 'S';
    h.dxfer_direction = dir;
    h.cmd_len = cdb_len;
    h.mx_sb_len = 32;
    h.dxfer_len = len;
    h.dxferp = buf;
    h.cmdp = cdb;
    h.sbp = sense;
    h.timeout = 10000;
    int r = ioctl(fd, SG_IO, &h);
    if (out)
        *out = h;
    return r;
}

/* ATA PASS-THROUGH (16): protocol, data in (t_dir 1, byte_block 1, t_length 2), ck_cond */
static void ata16(unsigned char *c, int proto, int data_in, int ck, unsigned char cmd, unsigned char feat, unsigned char count, unsigned lba)
{
    memset(c, 0, 16);
    c[0] = 0x85;
    c[1] = proto << 1;
    c[2] = (ck ? 0x20 : 0) | (data_in ? 0x0e : 0);
    c[4] = feat;
    c[6] = count;
    c[8] = lba & 0xff;
    c[10] = (lba >> 8) & 0xff;
    c[12] = (lba >> 16) & 0xff;
    c[13] = 0x40;
    c[14] = cmd;
}

int main(int argc, char **argv)
{
#ifdef D1TOOLS
    if (argc > 1 && !strcmp(argv[1], "--tools")) {
        char *script = calloc(1, tests_linux_d1tools_sh_len + 1);
        memcpy(script, tests_linux_d1tools_sh, tests_linux_d1tools_sh_len);
        execl("/bin/bash", "bash", "-c", script, "d1tools", argc > 2 ? argv[2] : "/dev/sda", argc > 3 ? argv[3] : "/dev/sdb", (char *)NULL);
        perror("bash");
        return 127;
    }
#endif
    const char *dev = argc > 1 ? argv[1] : "/dev/sda";
    unsigned char cdb[16], sense[32], buf[4096];
    sg_io_hdr_t h;
    int fd = open(dev, O_RDONLY | O_NONBLOCK);
    CHECK(fd >= 0, "open %s (errno %d)", dev, fd < 0 ? errno : 0);
    if (fd < 0)
        return 1;

    int ver = 0;
    CHECK(ioctl(fd, SG_GET_VERSION_NUM, &ver) == 0 && ver >= 30000, "SG_GET_VERSION_NUM %d", ver);

    /* INQUIRY */
    memset(cdb, 0, 6);
    cdb[0] = 0x12;
    cdb[4] = 96;
    memset(buf, 0, sizeof buf);
    int r = sgio(fd, cdb, 6, SG_DXFER_FROM_DEV, buf, 96, sense, &h);
    CHECK(r == 0 && h.status == 0 && memcmp(buf + 8, "ATA     ", 8) == 0, "INQUIRY: vendor '%.8s' product '%.16s' rev '%.4s'", buf + 8, buf + 16, buf + 32);

    /* READ CAPACITY (10) */
    memset(cdb, 0, 10);
    cdb[0] = 0x25;
    r = sgio(fd, cdb, 10, SG_DXFER_FROM_DEV, buf, 8, sense, &h);
    unsigned last = (unsigned)buf[0] << 24 | buf[1] << 16 | buf[2] << 8 | buf[3];
    unsigned bl = (unsigned)buf[4] << 24 | buf[5] << 16 | buf[6] << 8 | buf[7];
    CHECK(r == 0 && h.status == 0 && bl == 512 && last > 0, "READ CAPACITY: last LBA %u, %u-byte blocks", last, bl);

    /* An unknown opcode: CHECK CONDITION, ILLEGAL REQUEST */
    memset(cdb, 0, 10);
    cdb[0] = 0x5a; /* MODE SENSE (10) */
    r = sgio(fd, cdb, 10, SG_DXFER_FROM_DEV, buf, 64, sense, &h);
    CHECK(r == 0 && h.status == 2 && h.sb_len_wr >= 14 && (sense[2] & 0xf) == 5, "unknown SCSI command: CHECK CONDITION, ILLEGAL REQUEST (sense key %d)", sense[2] & 0xf);

    /* IDENTIFY DEVICE through ATA_16 */
    ata16(cdb, 4, 1, 0, 0xec, 0, 1, 0);
    memset(buf, 0, 512);
    r = sgio(fd, cdb, 16, SG_DXFER_FROM_DEV, buf, 512, sense, &h);
    char model[41];
    for (int i = 0; i < 20; i++) {
        model[2 * i] = buf[54 + 2 * i + 1];
        model[2 * i + 1] = buf[54 + 2 * i];
    }
    model[40] = 0;
    CHECK(r == 0 && h.status == 0 && model[0] > ' ', "ATA_16 IDENTIFY: model '%s' (resid %d)", model, h.resid);
    int smart_supported = buf[82 * 2] & 1;
    printf("     SMART %s\n", smart_supported ? "supported" : "not supported");

    /* IDENTIFY through ATA_12 */
    memset(cdb, 0, 12);
    cdb[0] = 0xa1;
    cdb[1] = 4 << 1;
    cdb[2] = 0x0e;
    cdb[4] = 1;
    cdb[9] = 0xec;
    unsigned char id12[512];
    r = sgio(fd, cdb, 12, SG_DXFER_FROM_DEV, id12, 512, sense, &h);
    CHECK(r == 0 && h.status == 0 && memcmp(id12, buf, 512) == 0, "ATA_12 IDENTIFY gives the same data");

    /* SMART READ DATA: the checksum byte makes the 512 bytes sum to 0 */
    ata16(cdb, 4, 1, 0, 0xb0, 0xd0, 1, 0xc24f00);
    memset(buf, 0, 512);
    r = sgio(fd, cdb, 16, SG_DXFER_FROM_DEV, buf, 512, sense, &h);
    unsigned char sum = 0;
    for (int i = 0; i < 512; i++)
        sum += buf[i];
    CHECK(r == 0 && h.status == 0 && sum == 0, "SMART READ DATA: revision %d, checksum %s", buf[0] | buf[1] << 8, sum == 0 ? "good" : "bad");

    /* SMART RETURN STATUS with CK_COND: the registers in descriptor sense */
    ata16(cdb, 3, 0, 1, 0xb0, 0xda, 0, 0xc24f00);
    memset(sense, 0, sizeof sense);
    r = sgio(fd, cdb, 16, SG_DXFER_NONE, NULL, 0, sense, &h);
    CHECK(r == 0 && h.status == 2 && sense[0] == 0x72 && sense[8] == 0x09 && sense[17] == 0x4f && sense[19] == 0xc2,
          "SMART RETURN STATUS: sense %02x, descriptor %02x, LBA mid/high %02x/%02x (passed)", sense[0], sense[8], sense[17], sense[19]);

    /* Refused: SMART ENABLE OPERATIONS, SET FEATURES, a PIO data-out command */
    ata16(cdb, 3, 0, 0, 0xb0, 0xd8, 0, 0xc24f00);
    r = sgio(fd, cdb, 16, SG_DXFER_NONE, NULL, 0, sense, &h);
    CHECK(r < 0 && errno == EPERM, "SMART ENABLE refused with EPERM (r=%d errno=%d)", r, errno);
    ata16(cdb, 3, 0, 0, 0xef, 0x02, 0, 0);
    r = sgio(fd, cdb, 16, SG_DXFER_NONE, NULL, 0, sense, &h);
    CHECK(r < 0 && errno == EPERM, "SET FEATURES refused with EPERM (r=%d errno=%d)", r, errno);
    ata16(cdb, 5, 0, 0, 0x30, 0, 1, 0); /* WRITE SECTORS, PIO data-out */
    cdb[2] = 0x06;
    r = sgio(fd, cdb, 16, SG_DXFER_TO_DEV, buf, 512, sense, &h);
    CHECK((r == 0 && h.status == 2 && (sense[2] & 0xf) == 5) || (r < 0 && errno == EPERM), "PIO data-out refused (r=%d status=%d)", r, h.status);

    /* Header checks */
    sg_io_hdr_t bad;
    memset(&bad, 0, sizeof bad);
    bad.interface_id = 'Q';
    CHECK(ioctl(fd, SG_IO, &bad) < 0 && errno == EINVAL, "interface id 'Q': EINVAL");
    ata16(cdb, 4, 1, 0, 0xec, 0, 1, 0);
    memset(&bad, 0, sizeof bad);
    bad.interface_id = 'S';
    bad.cmd_len = 40;
    bad.cmdp = cdb;
    CHECK(ioctl(fd, SG_IO, &bad) < 0 && errno == EINVAL, "CDB length 40: EINVAL");
    bad.cmd_len = 16;
    bad.cmdp = (unsigned char *)8;
    CHECK(ioctl(fd, SG_IO, &bad) < 0 && errno == EFAULT, "CDB at a bad address: EFAULT");
    bad.cmdp = cdb;
    bad.dxfer_direction = SG_DXFER_FROM_DEV;
    bad.dxfer_len = 512;
    bad.dxferp = (void *)16;
    CHECK(ioctl(fd, SG_IO, &bad) < 0 && errno == EFAULT, "data buffer at a bad address: EFAULT");
    CHECK(ioctl(fd, SG_IO, (void *)24) < 0 && errno == EFAULT, "header at a bad address: EFAULT");

    /* HDIO_DRIVE_CMD IDENTIFY, HDIO_GET_IDENTITY, HDIO_DRIVE_TASK SMART RETURN STATUS */
    unsigned char a[4 + 512] = {0xec, 0, 0, 1};
    r = ioctl(fd, HDIO_DRIVE_CMD, a);
    CHECK(r == 0 && memcmp(a + 4, id12, 512) == 0, "HDIO_DRIVE_CMD IDENTIFY (status %#x)", a[0]);
    unsigned char ident[512];
    r = ioctl(fd, HDIO_GET_IDENTITY, ident);
    CHECK(r == 0 && memcmp(ident, id12, 512) == 0, "HDIO_GET_IDENTITY");
    unsigned char t[7] = {0xb0, 0xda, 0, 0, 0x4f, 0xc2, 0};
    r = ioctl(fd, HDIO_DRIVE_TASK, t);
    CHECK(r == 0 && t[4] == 0x4f && t[5] == 0xc2, "HDIO_DRIVE_TASK SMART RETURN STATUS: %02x/%02x", t[4], t[5]);
    unsigned char t2[7] = {0xef, 0x02, 0, 0, 0, 0, 0};
    r = ioctl(fd, HDIO_DRIVE_TASK, t2);
    CHECK(r < 0 && errno == EPERM, "HDIO_DRIVE_TASK SET FEATURES refused (errno %d)", errno);

    /* Without CAP_SYS_RAWIO: EPERM; a user cannot open the disk */
    pid_t p = fork();
    if (p == 0) {
        if (setgid(65534) || setuid(65534))
            _exit(9);
        ata16(cdb, 4, 1, 0, 0xec, 0, 1, 0);
        int rr = sgio(fd, cdb, 16, SG_DXFER_FROM_DEV, buf, 512, sense, NULL);
        int e1 = errno;
        unsigned char aa[4 + 512] = {0xec, 0, 0, 1};
        int r2 = ioctl(fd, HDIO_DRIVE_CMD, aa);
        int e2 = errno;
        int fd2 = open(dev, O_RDONLY);
        int e3 = errno;
        int fd3 = open("/sys/firmware/dmi/tables/DMI", O_RDONLY);
        int e4 = errno;
        _exit((rr < 0 && e1 == EPERM ? 0 : 1) | (r2 < 0 && e2 == EPERM ? 0 : 2) | (fd2 < 0 && e3 == EACCES ? 0 : 4) | (fd3 < 0 && e4 == EACCES ? 0 : 8));
    }
    int st = 0;
    waitpid(p, &st, 0);
    CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0, "as user nobody: SG_IO ATA and HDIO_DRIVE_CMD EPERM, the disk and the DMI table EACCES (code %d)", WEXITSTATUS(st));
    close(fd);

    /* DMI tables: root only */
    struct stat sb;
    CHECK(stat("/sys/firmware/dmi/tables/DMI", &sb) == 0 && (sb.st_mode & 0777) == 0400 && sb.st_size > 0, "DMI table mode %o, %ld bytes", sb.st_mode & 0777, (long)sb.st_size);
    int ep = open("/sys/firmware/dmi/tables/smbios_entry_point", O_RDONLY);
    char e[32] = {0};
    CHECK(ep >= 0 && read(ep, e, 32) >= 24 && (memcmp(e, "_SM3_", 5) == 0 || memcmp(e, "_SM_", 4) == 0), "SMBIOS entry point '%.5s'", e);
    CHECK(ep >= 0 && write(ep, "x", 1) < 0, "the entry point cannot be written");
    if (ep >= 0)
        close(ep);
    FILE *f = fopen("/sys/class/dmi/id/sys_vendor", "r");
    char line[256] = "";
    CHECK(f && fgets(line, sizeof line, f), "sys_vendor: %s", line);
    if (f)
        fclose(f);

    /* /dev/bus/usb (when there is an xHCI controller) */
    int u = open("/dev/bus/usb/001/001", O_RDONLY);
    if (u >= 0) {
        unsigned char d[64];
        int n = read(u, d, sizeof d);
        CHECK(n >= 18 && d[0] == 18 && d[1] == 1 && d[8] == 0x6b && d[9] == 0x1d, "/dev/bus/usb/001/001: %d bytes, device %02x%02x:%02x%02x", n, d[9], d[8], d[11], d[10]);
        CHECK(write(u, d, 1) < 0, "/dev/bus/usb/001/001 cannot be written");
        close(u);
    } else {
        printf("     /dev/bus/usb/001/001: none (errno %d)\n", errno);
    }

    /* /proc/cpuinfo */
    f = fopen("/proc/cpuinfo", "r");
    int procs = 0, flags = 0, name = 0;
    while (f && fgets(line, sizeof line, f)) {
        if (!strncmp(line, "processor", 9))
            procs++;
        if (!strncmp(line, "flags", 5) && strstr(line, " fpu ") && strstr(line, " sse2 "))
            flags++;
        if (!strncmp(line, "model name", 10) && !strstr(line, "Hydra Virtual"))
            name++;
    }
    if (f)
        fclose(f);
    CHECK(procs > 0 && flags == procs && name == procs, "/proc/cpuinfo: %d processors with flags and model names", procs);

    printf(fails ? "D1DIAG FAIL (%d)\n" : "D1DIAG PASS\n", fails);
    return fails ? 1 : 0;
}
