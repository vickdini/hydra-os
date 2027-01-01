// w20-k: the device mapper (/dev/mapper/control) and its crypt, linear, zero and error targets.
// Run as root (sudo). Checks (w31-s: also keyring keys, see disk_devs):
// - /proc/misc and /proc/devices name device-mapper; /dev/mapper/control is char 10:236;
// - DM_VERSION answers 4.x and refuses another major version; a non-root caller gets EACCES;
// - DM_LIST_VERSIONS lists crypt, linear, zero, error;
// - a zero device: created suspended, its table loaded, resumed; /dev/mapper/NAME, /dev/dm-N,
//   /sys/block/dm-N (dm/name, dm/uuid, size), /run/udev/data/b253:N, /proc/partitions;
//   reads zeros, BLKGETSIZE64; uevents add, change, remove; rename; removal
//   takes every file away;
// - an error device fails reads with EIO;
// - with a blank second disk (the suite attaches one): a linear device at an offset writes
//   where it should; crypt devices decrypt OpenSSL's ciphertext (aes-xts-plain64 and
//   aes-cbc-eboiv, the BitLocker IV) written to the disk, encrypt back to it, and a device with
//   another key reads something else; partial-sector and unaligned I/O; table and deps
//   queries; a read-only device refuses opens for writing; suspend
//   holds I/O until resume; a device in use is not removed (EBUSY); dmsetup and cryptsetup
//   (plain mode) work if installed.
//
// gcc -O1 -w dm_test.c -o dm.elf
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <linux/fs.h>
#include <linux/netlink.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("  FAIL: " __VA_ARGS__); printf("\n"); fails++; } } while (0)

// OpenSSL's ciphertext of one 512-byte sector whose byte i is i % 256 (tests/host-w20-k):
// aes-xts-plain64, key bytes 0..31, sector 5; aes-cbc-eboiv, key bytes 0..31, sector 9.
static const char *XTS_S5 =
    "2dbdc260709c00db30639a42ffb50a6780a3b540429e484f806e2198d6a90ecf0bfc60bc5d580d3efe60032b5eb1049682fe5c904ec23a87c59d52fe3ecd0ae6"
    "11cc925cb3a0dd4215c7ddd6009f8e7b816a2f7c5b2ee600655433beadc696a88f9fda8b7693612273248f6675be8ee321545d08afba9299a605d80d6e3bec22"
    "f0d9238ea8b8368fb85c058b8122f1919900bd04bb14b79669759f95fe76e93648f6021a5e44423783c95c9f1cc905099edf0f9890a389635eca8d599e514cd5"
    "2bfa9d49c626f648732030752759d478bf3a9a9e91ca8df73aca98c4281a409f898f6f43c6d7601c7b95c7613189683ec71ee6ba53b2549b3c2c99d14bef221f"
    "2b5e4d5d11eeede50d9d47ec0edb1f50768856d8dd0031e342384b819619f9adb531e6614156fc5ef0a92400897501aa504f3cc1734a41690094ffe5059f425b"
    "eb3f0539fe0ba8321639448704588769b48f5c46bd2ff3b244b3a1fa7f692910215de4339f41496e49022e6728aa95bc169e76d6a24e932fbe84d97eb0b3175d"
    "278bd25b9917c7eeb2f4af107e2ec34d22f890e7995998c96658e7ece330a1e45faa7af6c7404a3650d4c58c1bada159225e92b4d93941981c5a09f3a207b4f5"
    "c56a9d37a16963152bf89a3156af33088f033de920201feea237f3b9a2033dc6f12943d9705245d6e52ad793c0cd741a51b56f795760206f546193e2990ec74b";
static const char *EBOIV_S9 =
    "0957729e7b1fd20cacb398b979a70d18ce7825d8188c0204cd3fed91e48f2284810e4bc338d1bb6d89dbbe547792599409cd8e21c657496a489a767916bed532"
    "9192aa584ee2650d89014d4d21db1efacaceb481cc922ddc5c3c5f88da60714fcf2c4965b9ac319a2f952375c3896a1757e34e54b8c30775363094137e257d66"
    "4c49a330789ccba7fb10dbfdf56179ba4738da09054dcf040cc805d2a47aa1f5d55d0a88f599d584832463bd0b3cf2e26aa93d65b8daa7d3a4daeac46244876d"
    "f7fd404f07d064f4746245833b95715a0d9842fa65ef37d0a975ff199b2e22390303fbc7aa615c83a12e758bcf46ebae15fab6f746f176f695bf8e4c9fe77dc4"
    "2df4e3b4beb95a59b9487e12e2bbad36a79dc2d8bcb431f649a4d126bb8d34851936060cfe409f4fd5b005ff81e606c133a338390731f4fefb11889d23e509eb"
    "b300c1374a3f138f01ab2f0ea462c6db37c98090413b846f7432b8bb576639da6368ba6ffe578506a87d2aa970d9fc1ca49d94c8e7386329522428b36edd7f7b"
    "a30361ec2ada24795511e098c0a362ba6b33caeac1d257a1fbdf09641105555e47427d6c3201641dd8789e2ef51b75e4a54a516234d93f3d0c1f771b981c3b3c"
    "cc792807aa0d91f9c1f4fb71be72cba66c4bbc838d7c489e0781f5bf28666596b1261bdde6a184df82f0487686d020eeef3faae04d8ec5703ad5712d3db54553";
static const char *K256 = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

static void unhex(const char *h, uint8_t *out) {
    for (int i = 0; h[2 * i]; i++) sscanf(h + 2 * i, "%2hhx", &out[i]);
}

static int read_file(const char *path, char *buf, int len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    int n = read(fd, buf, len - 1);
    close(fd);
    if (n < 0) n = 0;
    buf[n] = 0;
    return n;
}

static char out[16384];
static int run(const char *cmd) {
    out[0] = 0;
    FILE *p = popen(cmd, "r");
    if (!p) return -1;
    int n = fread(out, 1, sizeof out - 1, p);
    out[n < 0 ? 0 : n] = 0;
    int st = pclose(p);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static int has_tool(const char *t) {
    char c[128];
    snprintf(c, sizeof c, "command -v %s >/dev/null 2>&1", t);
    return system(c) == 0;
}

static int ctl = -1;
static union { struct dm_ioctl h; char b[16384]; } io;

static void init(const char *name, const char *uuid) {
    memset(&io, 0, sizeof io);
    io.h.version[0] = 4;
    io.h.data_size = sizeof io;
    io.h.data_start = sizeof io.h;
    if (name) snprintf(io.h.name, sizeof io.h.name, "%s", name);
    if (uuid) snprintf(io.h.uuid, sizeof io.h.uuid, "%s", uuid);
}

static int dm(unsigned long cmd) {
    return ioctl(ctl, cmd, &io) == 0 ? 0 : -errno;
}

// Loads `n` targets (start, len, type, params) into NAME's inactive table
struct tgt { uint64_t start, len; const char *type, *params; };
static int load(const char *name, const struct tgt *t, int n, int ro) {
    init(name, NULL);
    if (ro) io.h.flags |= DM_READONLY_FLAG;
    char *p = io.b + sizeof io.h;
    for (int i = 0; i < n; i++) {
        struct dm_target_spec *s = (void *)p;
        s->sector_start = t[i].start;
        s->length = t[i].len;
        snprintf(s->target_type, sizeof s->target_type, "%s", t[i].type);
        strcpy(p + sizeof *s, t[i].params);
        size_t sz = (sizeof *s + strlen(t[i].params) + 1 + 7) & ~7;
        s->next = sz;
        p += sz;
    }
    io.h.target_count = n;
    io.h.data_size = p - io.b;
    return dm(DM_TABLE_LOAD);
}

static int create(const char *name, const char *uuid, const struct tgt *t, int n, int ro) {
    init(name, uuid);
    int r = dm(DM_DEV_CREATE);
    if (r) return r;
    r = load(name, t, n, ro);
    if (r) return r;
    init(name, NULL);
    return dm(DM_DEV_SUSPEND); // (without DM_SUSPEND_FLAG: resume)
}

static int remove_dev(const char *name) {
    init(name, NULL);
    return dm(DM_DEV_REMOVE);
}

static int minor_of(const char *name) {
    init(name, NULL);
    if (dm(DM_DEV_STATUS)) return -1;
    return minor(io.h.dev);
}

// The uevent socket (the kernel's messages: no DM_NAME there, udev's rules add it): collects
// messages; `seen` looks for ACTION@ and DEVNAME=dm-N
static int uev = -1;
static char evs[65536];
static int evlen;
static void drain(int ms) {
    struct pollfd p = {uev, POLLIN};
    while (poll(&p, 1, ms) > 0) {
        char b[8192];
        int n = recv(uev, b, sizeof b - 1, 0);
        if (n <= 0) break;
        for (int i = 0; i < n; i++) if (!b[i]) b[i] = '|';
        b[n] = '\n';
        if (evlen + n + 1 < (int)sizeof evs) { memcpy(evs + evlen, b, n + 1); evlen += n + 1; }
        ms = 300;
    }
    evs[evlen] = 0;
}
static int seen(const char *action, int minor) {
    char a[64], d[160];
    snprintf(a, sizeof a, "%s@", action);
    snprintf(d, sizeof d, "DEVNAME=dm-%d|", minor);
    for (char *l = evs; l && *l; ) {
        char *e = strchr(l, '\n');
        if (e) *e = 0;
        int ok = !strncmp(l, a, strlen(a)) && strstr(l, d) && strstr(l, "SUBSYSTEM=block");
        if (e) *e = '\n';
        if (ok) return 1;
        l = e ? e + 1 : NULL;
    }
    return 0;
}

static void basics(void) {
    char b[4096];
    read_file("/proc/misc", b, sizeof b);
    CHECK(strstr(b, "236 device-mapper"), "/proc/misc: %s", b);
    read_file("/proc/devices", b, sizeof b);
    CHECK(strstr(b, "253 device-mapper"), "/proc/devices has no device-mapper");
    struct stat st;
    CHECK(stat("/dev/mapper/control", &st) == 0 && S_ISCHR(st.st_mode) && major(st.st_rdev) == 10 && minor(st.st_rdev) == 236,
          "/dev/mapper/control is not char 10:236");
    init(NULL, NULL);
    CHECK(dm(DM_VERSION) == 0 && io.h.version[0] == 4 && io.h.version[1] >= 27, "DM_VERSION %u.%u", io.h.version[0], io.h.version[1]);
    printf("  device mapper %u.%u.%u\n", io.h.version[0], io.h.version[1], io.h.version[2]);
    init(NULL, NULL);
    io.h.version[0] = 5;
    CHECK(dm(DM_VERSION) == -EINVAL, "major version 5 accepted");
    init(NULL, NULL);
    CHECK(dm(DM_LIST_VERSIONS) == 0, "DM_LIST_VERSIONS");
    int found = 0;
    struct dm_target_versions *v = (void *)(io.b + io.h.data_start);
    for (;;) {
        if (!strcmp(v->name, "crypt") && v->version[0] == 1 && v->version[1] >= 20) found |= 1;
        if (!strcmp(v->name, "linear")) found |= 2;
        if (!strcmp(v->name, "zero")) found |= 4;
        if (!strcmp(v->name, "error")) found |= 8;
        if (!v->next) break;
        v = (void *)((char *)v + v->next);
    }
    CHECK(found == 15, "target list (found %x)", found);
    // Not for ordinary users
    pid_t p = fork();
    if (p == 0) {
        setgid(65534);
        setuid(65534);
        init(NULL, NULL);
        _exit(dm(DM_VERSION) == -EACCES ? 0 : 1);
    }
    int stv;
    waitpid(p, &stv, 0);
    CHECK(WIFEXITED(stv) && WEXITSTATUS(stv) == 0, "a non-root DM_VERSION was not EACCES");
}

static void zero_dev(void) {
    struct tgt z = {0, 2048, "zero", ""};
    evlen = 0;
    CHECK(create("hydra-dmt-z", "HYDRA-DMT-Z", &z, 1, 0) == 0, "create zero device: %s", strerror(errno));
    int m = minor_of("hydra-dmt-z");
    CHECK(m >= 0, "no minor");
    char p[256], b[4096];
    struct stat st;
    snprintf(p, sizeof p, "/dev/dm-%d", m);
    CHECK(stat(p, &st) == 0 && S_ISBLK(st.st_mode) && major(st.st_rdev) == 253 && minor(st.st_rdev) == (unsigned)m, "%s", p);
    CHECK(stat("/dev/mapper/hydra-dmt-z", &st) == 0 && S_ISBLK(st.st_mode), "/dev/mapper/hydra-dmt-z");
    snprintf(p, sizeof p, "/sys/block/dm-%d/dm/name", m);
    CHECK(read_file(p, b, sizeof b) > 0 && !strcmp(b, "hydra-dmt-z\n"), "%s: %s", p, b);
    snprintf(p, sizeof p, "/sys/block/dm-%d/dm/uuid", m);
    CHECK(read_file(p, b, sizeof b) > 0 && !strcmp(b, "HYDRA-DMT-Z\n"), "%s: %s", p, b);
    snprintf(p, sizeof p, "/sys/block/dm-%d/size", m);
    CHECK(read_file(p, b, sizeof b) > 0 && atoi(b) == 2048, "%s: %s", p, b);
    snprintf(p, sizeof p, "/sys/class/block/dm-%d/dev", m);
    CHECK(read_file(p, b, sizeof b) > 0 && atoi(b) == 253, "%s: %s", p, b);
    snprintf(p, sizeof p, "/run/udev/data/b253:%d", m);
    CHECK(read_file(p, b, sizeof b) > 0 && strstr(b, "E:DM_NAME=hydra-dmt-z"), "%s: %s", p, b);
    read_file("/proc/partitions", b, sizeof b);
    snprintf(p, sizeof p, "dm-%d\n", m);
    CHECK(strstr(b, p), "/proc/partitions has no dm-%d", m);
    int fd = open("/dev/mapper/hydra-dmt-z", O_RDWR);
    CHECK(fd >= 0, "open: %s", strerror(errno));
    uint64_t size = 0;
    CHECK(ioctl(fd, BLKGETSIZE64, &size) == 0 && size == 2048 * 512, "BLKGETSIZE64 %llu", (unsigned long long)size);
    memset(b, 7, sizeof b);
    CHECK(pread(fd, b, sizeof b, 4096) == sizeof b && b[0] == 0 && b[4095] == 0, "zero read");
    CHECK(pwrite(fd, b, 512, 0) == 512, "zero target write: %s", strerror(errno));
    CHECK(pread(fd, b, sizeof b, size - 100) == 100, "read at the end");
    // in use: no removal
    CHECK(remove_dev("hydra-dmt-z") == -EBUSY, "removing an open device was not EBUSY");
    close(fd);
    // Status: the live table
    init("hydra-dmt-z", NULL);
    io.h.flags = DM_STATUS_TABLE_FLAG;
    CHECK(dm(DM_TABLE_STATUS) == 0 && io.h.target_count == 1 && (io.h.flags & DM_ACTIVE_PRESENT_FLAG), "table status");
    // Review 1: name and UUID together name no device (Linux: "only supply one"); by UUID
    // alone it is found; a UUID with '/' is refused
    init("hydra-dmt-z", "HYDRA-DMT-Z");
    CHECK(dm(DM_DEV_STATUS) == -ENXIO, "name and uuid together were not ENXIO");
    init(NULL, "HYDRA-DMT-Z");
    CHECK(dm(DM_DEV_STATUS) == 0 && minor(io.h.dev) == (unsigned)m, "status by uuid");
    init("hydra-dmt-slash", "HYDRA/../X");
    CHECK(dm(DM_DEV_CREATE) == -EINVAL, "a uuid with '/' was accepted");
    // Rename
    init("hydra-dmt-z", NULL);
    strcpy(io.b + io.h.data_start, "hydra-dmt-z2");
    CHECK(dm(DM_DEV_RENAME) == 0, "rename: %s", strerror(errno));
    CHECK(stat("/dev/mapper/hydra-dmt-z2", &st) == 0 && stat("/dev/mapper/hydra-dmt-z", &st) != 0, "rename links");
    // Listed
    init(NULL, NULL);
    CHECK(dm(DM_LIST_DEVICES) == 0, "list");
    int listed = 0;
    struct dm_name_list *nl = (void *)(io.b + io.h.data_start);
    if (nl->dev) for (;;) {
        if (!strcmp(nl->name, "hydra-dmt-z2") && minor(nl->dev) == (unsigned)m) listed = 1;
        if (!nl->next) break;
        nl = (void *)((char *)nl + nl->next);
    }
    CHECK(listed, "DM_LIST_DEVICES has no hydra-dmt-z2");
    CHECK(remove_dev("hydra-dmt-z2") == 0, "remove: %s", strerror(errno));
    CHECK(stat("/dev/mapper/hydra-dmt-z2", &st) != 0, "/dev/mapper link left");
    snprintf(p, sizeof p, "/sys/block/dm-%d", m);
    CHECK(stat(p, &st) != 0, "%s left", p);
    snprintf(p, sizeof p, "/dev/dm-%d", m);
    CHECK(stat(p, &st) != 0, "%s left", p);
    drain(2000);
    CHECK(seen("add", m), "no add uevent");
    CHECK(seen("change", m), "no change uevent");
    CHECK(seen("remove", m), "no remove uevent");
}

static void error_dev(void) {
    struct tgt e[2] = {{0, 8, "zero", ""}, {8, 8, "error", ""}};
    CHECK(create("hydra-dmt-e", NULL, e, 2, 0) == 0, "create error device");
    int fd = open("/dev/mapper/hydra-dmt-e", O_RDONLY);
    char b[512];
    CHECK(fd >= 0 && pread(fd, b, 512, 0) == 512, "read of the zero part");
    errno = 0;
    CHECK(pread(fd, b, 512, 8 * 512) < 0 && errno == EIO, "error target read errno %d", errno);
    close(fd);
    CHECK(remove_dev("hydra-dmt-e") == 0, "remove error device");
    // Bad tables are refused and leave no device behind
    struct tgt bad[2] = {{0, 8, "zero", ""}, {9, 8, "zero", ""}};
    init("hydra-dmt-b", NULL);
    CHECK(dm(DM_DEV_CREATE) == 0, "create");
    CHECK(load("hydra-dmt-b", bad, 2, 0) == -EINVAL, "a table with a gap was accepted");
    struct tgt nk = {0, 8, "crypt", "aes-xts-plain64 :64:logon:cryptsetup:x 0 /dev/zero 0"};
    CHECK(load("hydra-dmt-b", &nk, 1, 0) != 0, "a missing keyring key was accepted"); // w31-s
    struct tgt st = {0, 8, "striped", "1 8 /dev/zero 0"};
    CHECK(load("hydra-dmt-b", &st, 1, 0) != 0, "an unknown target was accepted");
    CHECK(remove_dev("hydra-dmt-b") == 0, "remove");
}

static char disk[32];

struct susp { int fd; int done; };
static void *reader(void *a) {
    struct susp *s = a;
    char b[512];
    pread(s->fd, b, 512, 0);
    __atomic_store_n(&s->done, 1, __ATOMIC_SEQ_CST);
    return NULL;
}

static void disk_devs(void) {
    char p[512];
    int d = open(disk, O_RDWR);
    CHECK(d >= 0, "open %s", disk);
    if (d < 0) return;
    static uint8_t b[65536], c[65536];
    // linear at 1 MiB
    snprintf(p, sizeof p, "%s 2048", disk);
    struct tgt l = {0, 4096, "linear", p};
    CHECK(create("hydra-dmt-l", NULL, &l, 1, 0) == 0, "create linear: %s", strerror(errno));
    int fd = open("/dev/mapper/hydra-dmt-l", O_RDWR);
    for (int i = 0; i < (int)sizeof b; i++) b[i] = i * 13 + 1;
    CHECK(fd >= 0 && pwrite(fd, b, 3000, 777) == 3000 && fsync(fd) == 0, "linear write");
    CHECK(pread(d, c, 3000, 1048576 + 777) == 3000 && !memcmp(b, c, 3000), "linear data not at the offset");
    // deps
    init("hydra-dmt-l", NULL);
    struct stat dst;
    stat(disk, &dst);
    CHECK(dm(DM_TABLE_DEPS) == 0 && ((struct dm_target_deps *)(io.b + io.h.data_start))->count == 1
          && ((struct dm_target_deps *)(io.b + io.h.data_start))->dev[0] == dst.st_rdev, "deps");
    // suspend holds I/O until resume
    init("hydra-dmt-l", NULL);
    io.h.flags = DM_SUSPEND_FLAG;
    CHECK(dm(DM_DEV_SUSPEND) == 0, "suspend");
    struct susp s = {fd, 0};
    pthread_t th;
    pthread_create(&th, NULL, reader, &s);
    usleep(300000);
    CHECK(!__atomic_load_n(&s.done, __ATOMIC_SEQ_CST), "a read finished while suspended");
    init("hydra-dmt-l", NULL);
    CHECK(dm(DM_DEV_SUSPEND) == 0, "resume");
    pthread_join(th, NULL);
    CHECK(s.done, "read after resume");
    close(fd);
    CHECK(remove_dev("hydra-dmt-l") == 0, "remove linear");

    // crypt: OpenSSL's ciphertext at sectors 5 and 9 of the disk at 2 MiB
    uint8_t x[512], e[512];
    unhex(XTS_S5, x);
    unhex(EBOIV_S9, e);
    CHECK(pwrite(d, x, 512, 4096 * 512 + 5 * 512) == 512 && pwrite(d, e, 512, 4096 * 512 + 9 * 512) == 512 && fsync(d) == 0, "raw writes");
    snprintf(p, sizeof p, "aes-xts-plain64 %s 0 %s 4096", K256, disk);
    struct tgt cx = {0, 2048, "crypt", p};
    CHECK(create("hydra-dmt-x", NULL, &cx, 1, 0) == 0, "create xts: %s", strerror(errno));
    fd = open("/dev/mapper/hydra-dmt-x", O_RDWR);
    CHECK(fd >= 0 && pread(fd, b, 512, 5 * 512) == 512, "xts read");
    int ok = 1;
    for (int i = 0; i < 512; i++) if (b[i] != (uint8_t)i) ok = 0;
    CHECK(ok, "aes-xts-plain64 does not decrypt OpenSSL's sector");
    // the table hides the key unless asked (DM_SECURE_DATA is about wiping, --showkeys not)
    init("hydra-dmt-x", NULL);
    io.h.flags = DM_STATUS_TABLE_FLAG;
    CHECK(dm(DM_TABLE_STATUS) == 0, "table");
    char *tp = io.b + io.h.data_start + sizeof(struct dm_target_spec);
    CHECK(!strncmp(tp, "aes-xts-plain64 ", 16) && strstr(tp, " 0 8:") && strstr(tp, " 4096"), "crypt table: %s", tp);
    // writes: unaligned, partial sectors, across sectors; read back after re-creating
    for (int i = 0; i < (int)sizeof b; i++) b[i] = i * 7 + 3;
    CHECK(pwrite(fd, b, 20000, 100 * 512 + 123) == 20000 && fsync(fd) == 0, "xts write");
    CHECK(pread(d, c, 512, 4096 * 512 + 101 * 512) == 512 && memcmp(c, b + 512 - 123, 512), "plaintext reached the disk");
    close(fd);
    CHECK(remove_dev("hydra-dmt-x") == 0, "remove xts");
    CHECK(create("hydra-dmt-x", NULL, &cx, 1, 0) == 0, "create xts again");
    fd = open("/dev/mapper/hydra-dmt-x", O_RDONLY);
    memset(c, 0, sizeof c);
    CHECK(fd >= 0 && pread(fd, c, 20000, 100 * 512 + 123) == 20000 && !memcmp(b, c, 20000), "xts data not read back");
    close(fd);
    CHECK(remove_dev("hydra-dmt-x") == 0, "remove xts 2");
    // another key: other data
    char p2[512];
    snprintf(p2, sizeof p2, "aes-xts-plain64 %s 0 %s 4096", "ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", disk);
    struct tgt cy = {0, 2048, "crypt", p2};
    CHECK(create("hydra-dmt-y", NULL, &cy, 1, 1) == 0, "create xts (read-only)");
    fd = open("/dev/mapper/hydra-dmt-y", O_RDWR);
    CHECK(fd < 0 && errno == EACCES, "a read-only device opened for writing");
    fd = open("/dev/mapper/hydra-dmt-y", O_RDONLY);
    CHECK(fd >= 0 && pread(fd, c, 20000, 100 * 512 + 123) == 20000 && memcmp(b, c, 20000), "another key reads the same");
    close(fd);
    CHECK(remove_dev("hydra-dmt-y") == 0, "remove y");
    // w31-s: the key from the kernel keyring (what cryptsetup does for LUKS2): a logon key in
    // the thread keyring named in the table as :32:logon:DESC decrypts like the hex key; the
    // table shows the keyring name, not the key; a wrong size or a revoked key is refused
    {
        uint8_t kb[32];
        unhex(K256, kb);
        long kid = syscall(SYS_add_key, "logon", "cryptsetup:hydra-dmt-k", kb, 32, -1 /* KEY_SPEC_THREAD_KEYRING */);
        CHECK(kid > 0, "add_key logon: %s", strerror(errno));
        char rd[64];
        CHECK(syscall(SYS_keyctl, 11 /* KEYCTL_READ */, kid, rd, sizeof rd) < 0 && errno == EOPNOTSUPP, "a logon key was readable");
        snprintf(p, sizeof p, "aes-xts-plain64 :32:logon:cryptsetup:hydra-dmt-k 0 %s 4096", disk);
        struct tgt ck = {0, 2048, "crypt", p};
        CHECK(create("hydra-dmt-k", NULL, &ck, 1, 1) == 0, "create xts with a keyring key: %s", strerror(errno));
        fd = open("/dev/mapper/hydra-dmt-k", O_RDONLY);
        memset(c, 0, sizeof c);
        CHECK(fd >= 0 && pread(fd, c, 20000, 100 * 512 + 123) == 20000 && !memcmp(b, c, 20000), "the keyring key reads other data than the hex key");
        close(fd);
        init("hydra-dmt-k", NULL);
        io.h.flags = DM_STATUS_TABLE_FLAG;
        CHECK(dm(DM_TABLE_STATUS) == 0, "table k");
        tp = io.b + io.h.data_start + sizeof(struct dm_target_spec);
        CHECK(strstr(tp, " :32:logon:cryptsetup:hydra-dmt-k ") != NULL, "keyring crypt table: %s", tp);
        CHECK(remove_dev("hydra-dmt-k") == 0, "remove k");
        // (Hydra: removing the device invalidates the cryptsetup:... logon key it named,
        // which cryptsetup leaves in the activating thread's keyring)
        CHECK(syscall(SYS_keyctl, 6 /* KEYCTL_DESCRIBE */, kid, rd, sizeof rd) < 0, "the device's volume key outlived its remove");
        kid = syscall(SYS_add_key, "logon", "cryptsetup:hydra-dmt-k", kb, 32, -1);
        CHECK(kid > 0, "add_key again: %s", strerror(errno));
        init("hydra-dmt-k", NULL);
        CHECK(dm(DM_DEV_CREATE) == 0, "create k2");
        snprintf(p, sizeof p, "aes-xts-plain64 :64:logon:cryptsetup:hydra-dmt-k 0 %s 4096", disk);
        CHECK(load("hydra-dmt-k", &ck, 1, 1) != 0, "a keyring key of the wrong size was accepted");
        CHECK(syscall(SYS_keyctl, 3 /* KEYCTL_REVOKE */, kid) == 0, "revoke");
        snprintf(p, sizeof p, "aes-xts-plain64 :32:logon:cryptsetup:hydra-dmt-k 0 %s 4096", disk);
        CHECK(load("hydra-dmt-k", &ck, 1, 1) != 0, "a revoked keyring key was accepted");
        CHECK(remove_dev("hydra-dmt-k") == 0, "remove k2");
        // what cryptsetup's crypt_free does: unlink from the thread keyring; the key is gone
        long k2 = syscall(SYS_add_key, "logon", "cryptsetup:hydra-dmt-u", kb, 32, -1);
        CHECK(k2 > 0, "add_key 2: %s", strerror(errno));
        CHECK(syscall(SYS_keyctl, 9 /* KEYCTL_UNLINK */, k2, -1) == 0, "unlink from the thread keyring: %s", strerror(errno));
        CHECK(syscall(SYS_keyctl, 6 /* KEYCTL_DESCRIBE */, k2, rd, sizeof rd) < 0, "an unlinked key is still there");
    }
    // eboiv (BitLocker's IV), a target starting at sector 8 with iv_offset 1: sector 9 of the
    // disk area has IV sector 9 when the device's sector 8 maps there
    snprintf(p, sizeof p, "aes-cbc-eboiv %s 1 %s 4097", K256, disk);
    struct tgt ce[2] = {{0, 8, "zero", ""}, {8, 16, "crypt", p}};
    CHECK(create("hydra-dmt-v", NULL, ce, 2, 0) == 0, "create eboiv: %s", strerror(errno));
    fd = open("/dev/mapper/hydra-dmt-v", O_RDWR);
    CHECK(fd >= 0 && pread(fd, b, 512, 16 * 512) == 512, "eboiv read");
    ok = 1;
    for (int i = 0; i < 512; i++) if (b[i] != (uint8_t)i) ok = 0;
    CHECK(ok, "aes-cbc-eboiv does not decrypt OpenSSL's sector");
    CHECK(pwrite(fd, b, 512, 16 * 512) == 512 && fsync(fd) == 0, "eboiv write");
    CHECK(pread(d, c, 512, 4096 * 512 + 9 * 512) == 512 && !memcmp(c, e, 512), "eboiv encrypts differently from OpenSSL");
    close(fd);
    CHECK(remove_dev("hydra-dmt-v") == 0, "remove eboiv");

    // dmsetup and cryptsetup, if installed
    if (has_tool("dmsetup")) {
        snprintf(p, sizeof p, "dmsetup create hydra-dmt-s --table '0 64 linear %s 2048' 2>&1 && dmsetup info -c --noheadings -o name,attr hydra-dmt-s 2>&1 && dmsetup table hydra-dmt-s 2>&1 && dmsetup remove hydra-dmt-s 2>&1", disk);
        int rc = run(p);
        CHECK(rc == 0 && strstr(out, "hydra-dmt-s") && strstr(out, "linear"), "dmsetup (rc %d): %s", rc, out);
    } else {
        printf("  (no dmsetup: skipped)\n");
    }
    if (has_tool("cryptsetup")) {
        snprintf(p, sizeof p, "printf hydra | cryptsetup open --type plain --cipher aes-xts-plain64 --key-size 256 --hash sha256 --offset 8192 --size 2048 --key-file - %s hydra-dmt-c 2>&1 && cryptsetup status hydra-dmt-c 2>&1; r=$?; cryptsetup close hydra-dmt-c 2>&1; exit $r", disk);
        int rc = run(p);
        CHECK(rc == 0 && strstr(out, "aes-xts-plain64"), "cryptsetup plain (rc %d): %s", rc, out);
    } else {
        printf("  (no cryptsetup: skipped)\n");
    }
    close(d);
}

// w31-s review 1: a thread's keyring goes when the thread ends (as Linux), while its process
// lives: a key a thread added to its thread keyring is gone after the join (cryptsetup leaves
// LUKS2 volume keys there; udisksd's worker threads end while udisksd runs)
struct kt { long kid; int seen; };
static void *key_thread(void *arg) {
    struct kt *k = arg;
    char rd[128];
    k->kid = syscall(SYS_add_key, "logon", "cryptsetup:hydra-dmt-thread", "0123456789abcdef", 16, -1 /* KEY_SPEC_THREAD_KEYRING */);
    // (the positive control: the key is there while its thread lives)
    k->seen = k->kid > 0 && syscall(SYS_keyctl, 6 /* KEYCTL_DESCRIBE */, k->kid, rd, sizeof rd) > 0;
    return NULL;
}
static void thread_keyring(const char *when) {
    struct kt k = {-1, 0};
    pthread_t t;
    CHECK(pthread_create(&t, NULL, key_thread, &k) == 0 && pthread_join(t, NULL) == 0, "key thread (%s)", when);
    CHECK(k.kid > 0, "add_key in a thread (%s): %s", when, strerror(errno));
    CHECK(k.seen, "the thread did not see its own key (%s)", when);
    if (k.kid <= 0) return;
    char rd[128];
    int gone = 0, err = 0;
    for (int i = 0; i < 100 && !gone; i++) { // (lx-sec looks for ended threads about once a second)
        gone = syscall(SYS_keyctl, 6 /* KEYCTL_DESCRIBE */, k.kid, rd, sizeof rd) < 0;
        err = errno;
        if (!gone) usleep(50000);
    }
    CHECK(gone && err == ENOKEY, "the ended thread's key %ld is still there (%s; errno %d)", k.kid, when, err);
    FILE *f = fopen("/proc/keys", "r");
    CHECK(f != NULL, "/proc/keys: %s", strerror(errno));
    char line[512], id[32];
    snprintf(id, sizeof id, "%08lx ", k.kid);
    int listed = 0;
    while (f && fgets(line, sizeof line, f)) if (!strncmp(line, id, strlen(id))) listed = 1;
    if (f) fclose(f);
    CHECK(!listed, "the ended thread's key %ld is still in /proc/keys (%s)", k.kid, when);
}

// w31-s review 2: many threads in key calls when their process ends (exit_group while they
// run): nothing of theirs stays (review 3: the count of thread keyrings in /proc/keys comes
// back to its value before the storm), and a later thread's keyring still goes when it ends
static int tid_keyrings(void) {
    FILE *f = fopen("/proc/keys", "r");
    if (!f) return -1;
    char line[512];
    int n = 0;
    while (fgets(line, sizeof line, f)) if (strstr(line, " _tid")) n++;
    fclose(f);
    return n;
}
static void *key_spin(void *arg) {
    (void)arg;
    for (;;) syscall(SYS_keyctl, 0 /* KEYCTL_GET_KEYRING_ID */, -1 /* thread */, 1 /* create */);
    return NULL;
}
static void key_storm(void) {
    int before = tid_keyrings();
    CHECK(before >= 0, "/proc/keys before the storm: %s", strerror(errno));
    for (int round = 0; round < 3; round++) {
        pid_t p = fork();
        if (p == 0) {
            pthread_t t;
            for (int i = 0; i < 100; i++) pthread_create(&t, NULL, key_spin, NULL);
            usleep(300000);
            syscall(SYS_exit_group, 0);
        }
        // (review 3: no blocking wait: a child that does not end is killed and fails the test)
        int st = 0, done = 0;
        for (int i = 0; p > 0 && i < 200 && !done; i++) { // 10 s
            done = waitpid(p, &st, WNOHANG) == p;
            if (!done) usleep(50000);
        }
        if (p > 0 && !done) { kill(p, SIGKILL); waitpid(p, &st, 0); }
        CHECK(p > 0 && done, "key storm child (round %d) did not end", round);
    }
    int after = -1;
    for (int i = 0; i < 100; i++) { // 5 s (lx-sec prunes about once a second)
        after = tid_keyrings();
        if (after >= 0 && after <= before) break;
        usleep(50000);
    }
    CHECK(after >= 0 && after <= before, "thread keyrings of the storm stayed: %d before, %d after", before, after);
    thread_keyring("after 300 threads in key calls ended by exit_group");
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("dm: the device mapper\n");
    uev = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    struct sockaddr_nl a = {AF_NETLINK, 0, 0, 1};
    CHECK(uev >= 0 && bind(uev, (void *)&a, sizeof a) == 0, "uevent socket");
    ctl = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    CHECK(ctl >= 0, "open /dev/mapper/control: %s", strerror(errno));
    if (ctl < 0) { printf("dm: FAILED (%d)\n", fails); return 1; }
    // leftovers of an earlier run
    const char *old[] = {"hydra-dmt-z", "hydra-dmt-z2", "hydra-dmt-e", "hydra-dmt-b", "hydra-dmt-l", "hydra-dmt-x", "hydra-dmt-y", "hydra-dmt-v"};
    for (unsigned i = 0; i < sizeof old / sizeof *old; i++) remove_dev(old[i]);
    basics();
    thread_keyring("first"); // w31-s review 1
    key_storm(); // w31-s review 2
    zero_dev();
    error_dev();
    for (char c = 'a'; c <= 'h'; c++) {
        char p[64], rec[4096];
        snprintf(p, sizeof p, "/sys/block/sd%c/dev", c);
        if (read_file(p, rec, sizeof rec) <= 0) continue;
        int minor = atoi(strchr(rec, ':') + 1);
        snprintf(p, sizeof p, "/run/udev/data/b8:%d", minor);
        read_file(p, rec, sizeof rec);
        if (!strstr(rec, "UDISKS_SYSTEM=1")) { snprintf(disk, sizeof disk, "/dev/sd%c", c); break; }
    }
    if (disk[0]) {
        printf("  test disk %s\n", disk);
        disk_devs();
    } else {
        printf("  no second disk: skipping linear and crypt\n");
    }
    printf(fails ? "dm: FAILED (%d)\n" : "dm: PASSED\n", fails);
    return fails ? 1 : 0;
}
