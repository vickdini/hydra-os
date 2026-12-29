/* hydra-vpnctl (w28-v): Hydra's egress policy for the VPN modes (docs/vpn.md), set and read
 * through the private ioctls of /dev/net/tun (lx-net, net-server's MSG_NETS_EGRESS).
 *
 *   hydra-vpnctl show                       the policy as key=value lines
 *   hydra-vpnctl off                        mode off, kill switch off
 *   hydra-vpnctl set [options]              replace the policy
 *     --mode off|vpn|tor
 *     --killswitch / --no-killswitch       block what may not leave by a card
 *     --allow-lan / --no-allow-lan          the LAN (RFC 1918, link-local) stays reachable
 *     --mark N                              packets with firewall mark N may leave (wg-quick's
 *                                           fwmark; Tor mode adds Tor's own mark), up to 4
 *     --allow IP[/PFX][:udp|tcp[:PORT]]     a destination that may (the VPN server), up to 16
 *     --tor-uid UID --trans-port P --dns-port P   (Tor mode)
 *     --ifname NAME --country CC            shown by `show` (the status)
 *   hydra-vpnctl nsredir IP:PORT | off | show   (w29-p) a per-app Tor tunnel: every TCP
 *                                           connection of the calling network namespace (not
 *                                           the first) is made to IP:PORT (its Tor's
 *                                           TransPort) instead; run inside it (nsenter -n)
 *
 * Root only (CAP_NET_ADMIN, the first namespace). Exit 0 on success, 1 on a usage error,
 * 2 when the system is not Hydra (the ioctl is unknown), 3 when refused. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#define HYDRA_TUNSETEGRESS 0x410054f0UL
#define HYDRA_TUNGETEGRESS 0x810054f1UL
#define HYDRA_TUNSETNSREDIR 0x400854f2UL /* w29-p */
#define HYDRA_TUNGETNSREDIR 0x800854f3UL
#define RECORD 256
#define MAGIC 0x31474745u
#define TOR_MARK 0x48595452u

static uint32_t u32(const uint8_t *b, int i) { return b[i] | b[i + 1] << 8 | b[i + 2] << 16 | (uint32_t)b[i + 3] << 24; }
static uint16_t u16(const uint8_t *b, int i) { return b[i] | b[i + 1] << 8; }
static void put32(uint8_t *b, int i, uint32_t v) { b[i] = v; b[i + 1] = v >> 8; b[i + 2] = v >> 16; b[i + 3] = v >> 24; }
static void put16(uint8_t *b, int i, uint16_t v) { b[i] = v; b[i + 1] = v >> 8; }

static int dev(void) {
    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        fprintf(stderr, "hydra-vpnctl: /dev/net/tun: %s\n", strerror(errno));
        exit(2);
    }
    return fd;
}

static int get(uint8_t *rec) {
    int fd = dev();
    memset(rec, 0, RECORD);
    if (ioctl(fd, HYDRA_TUNGETEGRESS, rec) != 0) {
        int e = errno;
        close(fd);
        if (e == ENOTTY || e == EINVAL) {
            fprintf(stderr, "hydra-vpnctl: not Hydra (the egress ioctl is unknown)\n");
            exit(2);
        }
        fprintf(stderr, "hydra-vpnctl: read the policy: %s\n", strerror(e));
        exit(3);
    }
    close(fd);
    return 0;
}

static void show(void) {
    uint8_t r[RECORD];
    get(r);
    if (u32(r, 0) != MAGIC) {
        printf("mode=off\nkillswitch=0\n");
        return;
    }
    static const char *modes[] = {"off", "vpn", "tor"};
    uint32_t mode = u32(r, 4), flags = u32(r, 8);
    printf("mode=%s\n", mode < 3 ? modes[mode] : "?");
    printf("killswitch=%d\nallow_lan=%d\n", (flags & 1) && mode != 0, !!(flags & 2));
    printf("tor_uid=%u\ntrans_port=%u\ndns_port=%u\n", u32(r, 12), u16(r, 16), u16(r, 18));
    uint32_t nm = u32(r, 20), na = u32(r, 40);
    printf("marks=");
    for (uint32_t i = 0; i < nm && i < 4; i++) printf("%s0x%x", i ? "," : "", u32(r, 24 + i * 4));
    printf("\nallow=");
    for (uint32_t i = 0; i < na && i < 16; i++) {
        const uint8_t *a = r + 44 + i * 8;
        printf("%s%u.%u.%u.%u/%u", i ? "," : "", a[0], a[1], a[2], a[3], a[4]);
        if (a[5]) printf(":%s", a[5] == 6 ? "tcp" : a[5] == 17 ? "udp" : "?");
        if (u16(a, 6)) printf(":%u", u16(a, 6));
    }
    char ifn[17] = {0};
    memcpy(ifn, r + 176, 16);
    printf("\ngeneration=%u\nifname=%s\ncountry=%.2s\n", u32(r, 172), ifn, r[192] ? (char *)r + 192 : "");
}

static void set(uint8_t *r) {
    int fd = dev();
    if (ioctl(fd, HYDRA_TUNSETEGRESS, r) != 0) {
        int e = errno;
        fprintf(stderr, "hydra-vpnctl: set the policy: %s\n", strerror(e));
        exit(e == ENOTTY ? 2 : 3);
    }
    close(fd);
}

static int usage(void) {
    fprintf(stderr, "usage: hydra-vpnctl nsredir IP:PORT|off|show | show | off | set [--mode off|vpn|tor] [--killswitch] [--allow-lan] [--mark N]... [--allow IP[/PFX][:udp|tcp[:PORT]]]... [--tor-uid U --trans-port P --dns-port P] [--ifname NAME] [--country CC]\n");
    return 1;
}

/* w29-p begin: a per-app Tor tunnel's redirection (lx-net/src/appns.rs) */
static int nsredir(const char *v) {
    uint8_t b[8] = {0};
    int fd = dev();
    if (!strcmp(v, "show")) {
        if (ioctl(fd, HYDRA_TUNGETNSREDIR, b) != 0) {
            fprintf(stderr, "hydra-vpnctl: nsredir: %s\n", strerror(errno));
            return errno == ENOTTY || errno == EINVAL ? 2 : 3;
        }
        if (u16(b, 4)) printf("nsredir=%u.%u.%u.%u:%u\n", b[0], b[1], b[2], b[3], u16(b, 4));
        else printf("nsredir=off\n");
        return 0;
    }
    if (strcmp(v, "off")) {
        char buf[64];
        snprintf(buf, sizeof buf, "%s", v);
        char *port = strrchr(buf, ':');
        struct in_addr in;
        if (!port) return usage();
        *port++ = 0;
        long p = strtol(port, 0, 10);
        if (inet_pton(AF_INET, buf, &in) != 1 || p <= 0 || p > 65535) return usage();
        memcpy(b, &in, 4);
        put16(b, 4, (uint16_t)p);
    }
    if (ioctl(fd, HYDRA_TUNSETNSREDIR, b) != 0) {
        int e = errno;
        fprintf(stderr, "hydra-vpnctl: nsredir: %s\n", strerror(e));
        return e == ENOTTY ? 2 : 3;
    }
    return 0;
}
/* w29-p end */

int main(int argc, char **argv) {
    if (argc < 2) return usage();
    if (!strcmp(argv[1], "nsredir")) return argc == 3 ? nsredir(argv[2]) : usage(); /* w29-p */
    if (!strcmp(argv[1], "show")) {
        show();
        return 0;
    }
    uint8_t r[RECORD];
    memset(r, 0, RECORD);
    put32(r, 0, MAGIC);
    if (!strcmp(argv[1], "off")) {
        set(r);
        return 0;
    }
    if (strcmp(argv[1], "set")) return usage();
    uint32_t mode = 0, flags = 0, nm = 0, na = 0;
    for (int i = 2; i < argc; i++) {
        const char *a = argv[i], *v = i + 1 < argc ? argv[i + 1] : 0;
        if (!strcmp(a, "--killswitch")) flags |= 1;
        else if (!strcmp(a, "--no-killswitch")) flags &= ~1u;
        else if (!strcmp(a, "--allow-lan")) flags |= 2;
        else if (!strcmp(a, "--no-allow-lan")) flags &= ~2u;
        else if (!v) return usage();
        else if (!strcmp(a, "--mode")) {
            mode = !strcmp(v, "off") ? 0 : !strcmp(v, "vpn") ? 1 : !strcmp(v, "tor") ? 2 : 9;
            if (mode == 9) return usage();
            i++;
        } else if (!strcmp(a, "--mark")) {
            if (nm >= 4) return usage();
            put32(r, 24 + nm * 4, strtoul(v, 0, 0));
            nm++;
            i++;
        } else if (!strcmp(a, "--allow")) {
            if (na >= 16) return usage();
            char buf[96];
            snprintf(buf, sizeof buf, "%s", v);
            char *proto = strchr(buf, ':'), *port = 0;
            if (proto) {
                *proto++ = 0;
                port = strchr(proto, ':');
                if (port) *port++ = 0;
            }
            int pfx = 32;
            char *sl = strchr(buf, '/');
            if (sl) {
                *sl = 0;
                pfx = atoi(sl + 1);
            }
            struct in_addr in;
            if (inet_pton(AF_INET, buf, &in) != 1 || pfx < 0 || pfx > 32) return usage();
            uint8_t *e = r + 44 + na * 8;
            memcpy(e, &in, 4);
            e[4] = pfx;
            e[5] = !proto ? 0 : !strcmp(proto, "udp") ? 17 : !strcmp(proto, "tcp") ? 6 : 0;
            put16(e, 6, port ? atoi(port) : 0);
            na++;
            i++;
        } else if (!strcmp(a, "--tor-uid")) { put32(r, 12, strtoul(v, 0, 0)); i++; }
        else if (!strcmp(a, "--trans-port")) { put16(r, 16, atoi(v)); i++; }
        else if (!strcmp(a, "--dns-port")) { put16(r, 18, atoi(v)); i++; }
        else if (!strcmp(a, "--ifname")) { strncpy((char *)r + 176, v, 15); i++; }
        else if (!strcmp(a, "--country")) { if (strlen(v) == 2) memcpy(r + 192, v, 2); i++; }
        else return usage();
    }
    if (mode == 2 && nm < 4) {
        int have = 0;
        for (uint32_t k = 0; k < nm; k++) have |= u32(r, 24 + k * 4) == TOR_MARK;
        if (!have) put32(r, 24 + nm++ * 4, TOR_MARK);
    }
    put32(r, 4, mode);
    put32(r, 8, flags);
    put32(r, 20, nm);
    put32(r, 40, na);
    set(r);
    return 0;
}
