/*
 * hydra-nm: Hydra's NetworkManager stand-in (Wi-Fi step W5, group 23-N; docs/wifi-plan.md
 * section 13).
 *
 * Hydra's networking is its own: net-server runs the cards (e1000, USB tethering, Wi-Fi),
 * takes DHCP leases and chooses the default route; the Wi-Fi driver (wifi-rtw88) scans,
 * joins and runs the WPA2 handshake with its own supplicant. NetworkManager's daemon would
 * want to do all of that itself (netlink writes, its DHCP client, wpa_supplicant over
 * nl80211), so it does not run on Hydra. This program answers on the system bus as
 * org.freedesktop.NetworkManager instead, with the part of NetworkManager's D-Bus API that
 * KDE's network applet (plasma-nm, through NetworkManagerQt) and nmcli (libnm) use:
 *
 *   - the manager (/org/freedesktop/NetworkManager): devices, active connections, state,
 *     connectivity, Activate/AddAndActivate/DeactivateConnection, GetPermissions;
 *   - devices: Ethernet cards (eth0, usb0) from rtnetlink, the Wi-Fi card (wlan0) from the
 *     driver; Device.Wireless with access points (GetAllAccessPoints, RequestScan);
 *   - settings: saved connections in NetworkManager's keyfile format in
 *     /etc/NetworkManager/system-connections (root's, mode 600; a passphrase is kept there
 *     only when the connection says the system keeps it), GetSettings never carries it,
 *     GetSecrets only for root or a caller polkit allows;
 *   - secret agents (the KDE password dialog): AgentManager.Register; a network that needs
 *     a passphrase, or whose passphrase the access point refused, asks the user's agent;
 *   - polkit: org.freedesktop.NetworkManager.* actions as NetworkManager checks them;
 *   - org.freedesktop.DBus.ObjectManager at /org/freedesktop (libnm reads everything with
 *     GetManagedObjects), PropertiesChanged and NetworkManager's own signals.
 *
 * The Wi-Fi driver is reached through the kernel's control device 1:251 (made in
 * /run/hydra-nm with mknod; CAP_NET_ADMIN): one request per write, its answer read back
 * (src/compat/linux/wifictl.rs). A passphrase goes to the driver once per connect (it keeps
 * only its PMK) and is wiped here after use; it is never logged.
 *
 * Wave 24 (24-W, docs/wifi-plan.md 13.11): one AccessPoint object per BSSID while the
 * network is heard (an AP goes after two completed scans without it; a list read during a
 * scan only adds), AvailableConnections as NetworkManager's (a Wi-Fi connection only while
 * its network is heard), the SSID of AddAndActivateConnection from its access point, and
 * WPA3: the driver's caps= line decides whether SAE shows in the access points' RsnFlags
 * and whether key-mgmt sae is taken; the method the driver used (akm=, pmf=) is logged.
 *
 * Options: -v (log more), --fake-wifi FILE (a simulated Wi-Fi driver for tests, nmcore.h;
 * its wlan0 "gets" 10.0.9.2/24 once joined), --dir DIR (keyfiles somewhere else, tests),
 * --bus ADDRESS (a private bus, tests), --log FILE. With --fake-wifi, SIGUSR1 unplugs the
 * fake adapter or plugs it in, SIGHUP reads FILE again. Built with -DHYDRA_NM_TEST
 * (tests/hydra-nm only) it also takes
 * --no-polkit and --test-polkit (polkit's answers given by the test); the shipped
 * hydra-nm.elf has neither.
 *
 * Bluetooth (bluedevil) is not here: a later stand-in for org.bluez can follow the same
 * shape (docs/wifi-plan.md 13.6).
 *
 * Build: gcc -O2 -o hydra-nm hydra-nm.c -I/usr/include/dbus-1.0
 *            -I/usr/lib/x86_64-linux-gnu/dbus-1.0/include -ldbus-1
 */
#define _GNU_SOURCE
#include <dbus/dbus.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if_arp.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h> /* w29-p: hydra-vpn's exits */
#include <time.h>
#include <unistd.h>

#include "nmcore.h"

#define NM_NAME "org.freedesktop.NetworkManager"
#define NM_PATH "/org/freedesktop/NetworkManager"
#define NM_IFACE "org.freedesktop.NetworkManager"
#define SETTINGS_PATH NM_PATH "/Settings"
#define SETTINGS_IFACE NM_IFACE ".Settings"
#define CONN_IFACE NM_IFACE ".Settings.Connection"
#define DEVICE_IFACE NM_IFACE ".Device"
#define WIRED_IFACE NM_IFACE ".Device.Wired"
#define WIRELESS_IFACE NM_IFACE ".Device.Wireless"
#define STATS_IFACE NM_IFACE ".Device.Statistics"
#define AP_IFACE NM_IFACE ".AccessPoint"
#define ACTIVE_IFACE NM_IFACE ".Connection.Active"
#define IP4_IFACE NM_IFACE ".IP4Config"
#define AGENTMGR_PATH NM_PATH "/AgentManager"
#define AGENTMGR_IFACE NM_IFACE ".AgentManager"
#define AGENT_PATH NM_PATH "/SecretAgent"
#define AGENT_IFACE NM_IFACE ".SecretAgent"
#define DNS_PATH NM_PATH "/DnsManager"
#define DNS_IFACE NM_IFACE ".DnsManager"
#define PROPS_IFACE "org.freedesktop.DBus.Properties"
#define OM_IFACE "org.freedesktop.DBus.ObjectManager"
#define POLKIT_NAME "org.freedesktop.PolicyKit1"
/* w29-p begin: VPN connections (WireGuard, OpenVPN) through hydra-vpn; nmvpn.h */
#define VPN_IFACE NM_IFACE ".VPN.Connection"
/* what parse_settings saw of the VPN settings (struct sin's vh) */
enum { VH_WG = 0x1, VH_WGKEY = 0x2, VH_PEERS = 0x4, VH_VPN = 0x8, VH_STYPE = 0x10, VH_DATA = 0x20, VH_SECRETS = 0x40, VH_USER = 0x80 };
/* w29-p end */

/* The NetworkManager version this answers as (Ubuntu 26.04's libnm: nmcli warns when the
 * daemon's version differs from its own; the install script records the real one). */
#define NM_VERSION_DEFAULT "1.54.3"
#define VERSION_FILE "/usr/lib/hydra-nm/nm-version"

#define ERR_PERM NM_IFACE ".PermissionDenied"
#define ERR_UNKNOWN_CONN NM_IFACE ".UnknownConnection"
#define ERR_UNKNOWN_DEV NM_IFACE ".UnknownDevice"
#define ERR_NOT_AVAILABLE NM_IFACE ".ConnectionNotAvailable"
#define ERR_NOT_ACTIVE NM_IFACE ".ConnectionNotActive"
#define ERR_FAILED NM_IFACE ".Failed"
#define ERR_SETTINGS_PERM NM_IFACE ".Settings.PermissionDenied"
#define ERR_SETTINGS_INVALID NM_IFACE ".Settings.InvalidConnection"
#define ERR_SETTINGS_NOTSUP NM_IFACE ".Settings.NotSupported"
#define ERR_SETTINGS_FAILED NM_IFACE ".Settings.Failed"
#define ERR_NO_SECRETS NM_IFACE ".AgentManager.NoSecrets"
#define ERR_DEVICE_NOTSUP NM_IFACE ".Device.NotSoftware"
#define ERR_DEV_INVALID_CONN NM_IFACE ".Device.InvalidConnection"

#define MAX_DEV 8
#define MAX_AP 64
#define MAX_CONN 128 /* review 2, L-8: room for the users' quotas, see conn_new */
#define MAX_ACT 8
#define MAX_AGENT 8
#define MAX_OBJ 320

static int verbose;
static DBusConnection *bus;
static int fake_mode;
static struct fake_wifi fake;
static const char *conn_dir = "/etc/NetworkManager/system-connections";
static const char *wifi_node = "/run/hydra-nm/wifi";
static char nm_version[32] = NM_VERSION_DEFAULT;
static FILE *logf;
static const char *log_path;
static int wireless_enabled = 1;
#ifdef HYDRA_NM_TEST
/* Only in the test build (tests/hydra-nm; review 2, M-B: the shipped hydra-nm.elf has no
 * way around polkit). --no-polkit: every caller may do everything. --test-polkit: how
 * polkit answers non-root callers: TP_DENY no, TP_ALLOW yes, after test_pk_delay ms; the
 * actions in test_pk_except (a list of action name ends, "settings.modify.own,
 * network-control") the other way. */
static int no_polkit;
enum { TP_OFF, TP_DENY, TP_ALLOW };
static int test_pk, test_pk_delay;
static const char *test_pk_except = "";

static int test_pk_answer(const char *action) {
    int yes = test_pk == TP_ALLOW;
    char list[512];
    snprintf(list, sizeof list, "%s", test_pk_except);
    size_t al = strlen(action);
    for (char *sv = NULL, *e = strtok_r(list, ",", &sv); e; e = strtok_r(NULL, ",", &sv)) {
        size_t el = strlen(e);
        if (el && el <= al && !strcmp(action + al - el, e) && (el == al || action[al - el - 1] == '.'))
            return !yes;
    }
    return yes;
}
#else
enum { no_polkit = 0, test_pk = 0 };
#endif

/* the --log file is kept below LOG_MAX: the full one becomes FILE.old (tmpfs: review 1, L2) */
#define LOG_MAX (512 * 1024)

static FILE *log_open(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0)
        return NULL;
    fchmod(fd, 0600);
    FILE *f = fdopen(fd, "a");
    if (!f)
        close(fd);
    return f;
}

static void log_rotate(void) {
    if (!logf || !log_path || ftell(logf) < LOG_MAX)
        return;
    char old[600];
    snprintf(old, sizeof old, "%s.old", log_path);
    fclose(logf);
    rename(log_path, old);
    logf = log_open(log_path);
}

static void logmsg(const char *fmt, ...) {
    va_list ap;
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm;
    localtime_r(&ts.tv_sec, &tm);
    FILE *f = logf ? logf : stderr;
    fprintf(f, "%02d:%02d:%02d hydra-nm: ", tm.tm_hour, tm.tm_min, tm.tm_sec);
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fflush(f);
    if (f == logf)
        log_rotate();
}
#define vlog(...)                                                                                                                          \
    do {                                                                                                                                   \
        if (verbose)                                                                                                                       \
            logmsg(__VA_ARGS__);                                                                                                           \
    } while (0)

static long long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

static long long boottime_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

/* ---------------------------------------------------------------------------------------
 * the Wi-Fi driver (the kernel's control device, or the fake)
 * ------------------------------------------------------------------------------------- */

static int wifi_fd = -1;

/* One request; `out` gets the answer's text (after its first line). 0 or -errno. */
static int wifi_req(char op, const uint8_t *ssid, int sl, const char *pass, char *out, size_t cap) {
    if (out && cap)
        out[0] = 0;
    if (fake_mode) {
        long long t = now_ms();
        fake_tick(&fake, t);
        switch (op) {
        case 'I':
            fake_info(&fake, t, out, cap);
            return 0;
        case 'L':
            fake_list(&fake, out, cap);
            return 0;
        case 'C':
            if (!fake.adapter)
                return -ENODEV;
            if (fake.link)
                return -EBUSY;
            fake.scan_until = t + fake.scan_ms;
            return 0;
        case 'J':
            return fake_connect(&fake, ssid, sl, pass, t);
        case 'D':
            fake_disconnect(&fake);
            return 0;
        case 'K':
            return fake_country(&fake, ssid);
        }
        return -EINVAL;
    }
    if (wifi_fd < 0) {
        mkdir("/run/hydra-nm", 0700);
        unlink(wifi_node);
        if (mknod(wifi_node, S_IFCHR | 0600, makedev(1, 251)) != 0 && errno != EEXIST)
            return -errno;
        wifi_fd = open(wifi_node, O_RDWR | O_CLOEXEC);
        if (wifi_fd < 0)
            return -errno;
    }
    uint8_t req[3 + NM_SSID_MAX + NM_PSK_MAX];
    size_t n = 1;
    req[0] = (uint8_t)op;
    if (op == 'J') {
        size_t pl = pass ? strlen(pass) : 0;
        if (sl < 1 || sl > NM_SSID_MAX || pl > NM_PSK_MAX)
            return -EINVAL;
        req[1] = (uint8_t)sl;
        req[2] = (uint8_t)pl;
        memcpy(req + 3, ssid, (size_t)sl);
        if (pl)
            memcpy(req + 3 + sl, pass, pl);
        n = 3 + (size_t)sl + pl;
    }
    if (op == 'K') {
        /* wave 25: the country, two letters or "00" (in `ssid`) */
        req[1] = ssid[0];
        req[2] = ssid[1];
        n = 3;
    }
    ssize_t w = write(wifi_fd, req, n);
    int e = errno;
    nm_wipe(req, sizeof req);
    if (w < 0)
        return -e;
    char buf[65536 + 64];
    ssize_t got = 0, r;
    while ((r = read(wifi_fd, buf + got, sizeof buf - 1 - (size_t)got)) > 0)
        got += r;
    buf[got] = 0;
    char *nl = strchr(buf, '\n');
    if (out && cap)
        snprintf(out, cap, "%s", nl ? nl + 1 : "");
    return 0;
}

/* ---------------------------------------------------------------------------------------
 * the cards and addresses (rtnetlink)
 * ------------------------------------------------------------------------------------- */

struct nlink {
    int ifindex;
    char name[IFNAMSIZ];
    unsigned flags;
    int type;
    char mac[18];
    uint32_t addr; /* network order, 0: none */
    int prefix;
    uint64_t rx, tx; /* bytes (IFLA_STATS64) */
};
static struct nlink links[16];
static int nlinks;
static uint32_t gw_addr;
static int gw_ifindex;
static char dns_servers[4][16];
static int ndns;

static int nl_dump(int type, int family, void (*cb)(struct nlmsghdr *)) {
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (s < 0)
        return -1;
    struct {
        struct nlmsghdr h;
        struct rtgenmsg g;
    } req;
    memset(&req, 0, sizeof req);
    req.h.nlmsg_len = sizeof req;
    req.h.nlmsg_type = (unsigned short)type;
    req.h.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.h.nlmsg_seq = 1;
    req.g.rtgen_family = (unsigned char)family;
    if (send(s, &req, sizeof req, 0) < 0) {
        close(s);
        return -1;
    }
    char buf[32768];
    int done = 0, rc = 0;
    while (!done) {
        struct pollfd p = {s, POLLIN, 0};
        if (poll(&p, 1, 2000) <= 0) {
            rc = -1;
            break;
        }
        ssize_t n = recv(s, buf, sizeof buf, 0);
        if (n <= 0) {
            rc = -1;
            break;
        }
        for (struct nlmsghdr *h = (struct nlmsghdr *)buf; NLMSG_OK(h, (unsigned)n); h = NLMSG_NEXT(h, n)) {
            if (h->nlmsg_type == NLMSG_DONE) {
                done = 1;
                break;
            }
            if (h->nlmsg_type == NLMSG_ERROR) {
                done = 1;
                rc = -1;
                break;
            }
            cb(h);
        }
    }
    close(s);
    return rc;
}

static void on_link(struct nlmsghdr *h) {
    if (h->nlmsg_type != RTM_NEWLINK || nlinks >= 16)
        return;
    struct ifinfomsg *i = NLMSG_DATA(h);
    struct nlink *l = &links[nlinks];
    memset(l, 0, sizeof *l);
    l->ifindex = i->ifi_index;
    l->flags = i->ifi_flags;
    l->type = i->ifi_type;
    int len = (int)IFLA_PAYLOAD(h);
    for (struct rtattr *a = IFLA_RTA(i); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        if (a->rta_type == IFLA_IFNAME)
            snprintf(l->name, sizeof l->name, "%s", (char *)RTA_DATA(a));
        else if (a->rta_type == IFLA_ADDRESS && RTA_PAYLOAD(a) == 6) {
            unsigned char *m = RTA_DATA(a);
            snprintf(l->mac, sizeof l->mac, "%02X:%02X:%02X:%02X:%02X:%02X", m[0], m[1], m[2], m[3], m[4], m[5]);
        } else if (a->rta_type == 23 /* IFLA_STATS64 */ && RTA_PAYLOAD(a) >= 32) {
            /* struct rtnl_link_stats64: rx_packets, tx_packets, rx_bytes, tx_bytes, ... */
            memcpy(&l->rx, (char *)RTA_DATA(a) + 16, 8);
            memcpy(&l->tx, (char *)RTA_DATA(a) + 24, 8);
        }
    }
    if (l->name[0])
        nlinks++;
}

static void on_addr(struct nlmsghdr *h) {
    if (h->nlmsg_type != RTM_NEWADDR)
        return;
    struct ifaddrmsg *a = NLMSG_DATA(h);
    if (a->ifa_family != AF_INET)
        return;
    int len = (int)IFA_PAYLOAD(h);
    uint32_t addr = 0;
    for (struct rtattr *r = IFA_RTA(a); RTA_OK(r, len); r = RTA_NEXT(r, len))
        if ((r->rta_type == IFA_LOCAL || (r->rta_type == IFA_ADDRESS && !addr)) && RTA_PAYLOAD(r) == 4)
            memcpy(&addr, RTA_DATA(r), 4);
    for (int k = 0; k < nlinks; k++)
        if (links[k].ifindex == (int)a->ifa_index && !links[k].addr) {
            links[k].addr = addr;
            links[k].prefix = a->ifa_prefixlen;
        }
}

static void on_route(struct nlmsghdr *h) {
    if (h->nlmsg_type != RTM_NEWROUTE)
        return;
    struct rtmsg *r = NLMSG_DATA(h);
    if (r->rtm_family != AF_INET || r->rtm_dst_len != 0 || (r->rtm_table != RT_TABLE_MAIN && r->rtm_table != RT_TABLE_UNSPEC))
        return;
    int len = (int)RTM_PAYLOAD(h);
    uint32_t gw = 0;
    int oif = 0;
    for (struct rtattr *a = RTM_RTA(r); RTA_OK(a, len); a = RTA_NEXT(a, len)) {
        if (a->rta_type == RTA_GATEWAY && RTA_PAYLOAD(a) == 4)
            memcpy(&gw, RTA_DATA(a), 4);
        else if (a->rta_type == RTA_OIF && RTA_PAYLOAD(a) == 4)
            memcpy(&oif, RTA_DATA(a), 4);
    }
    if (!gw_ifindex) {
        gw_addr = gw;
        gw_ifindex = oif ? oif : -1;
    }
}

static void read_dns(void) {
    ndns = 0;
    FILE *f = fopen("/etc/resolv.conf", "re");
    if (!f)
        return;
    char line[256];
    while (fgets(line, sizeof line, f) && ndns < 4) {
        char ip[64];
        struct in_addr a;
        if (sscanf(line, "nameserver %63s", ip) == 1 && inet_pton(AF_INET, ip, &a) == 1)
            snprintf(dns_servers[ndns++], 16, "%s", ip);
    }
    fclose(f);
}

static void read_links(void) {
    nlinks = 0;
    gw_addr = 0;
    gw_ifindex = 0;
    nl_dump(RTM_GETLINK, AF_UNSPEC, on_link);
    nl_dump(RTM_GETADDR, AF_INET, on_addr);
    nl_dump(RTM_GETROUTE, AF_INET, on_route);
    read_dns();
}

static struct nlink *link_by_name(const char *n) {
    for (int i = 0; i < nlinks; i++)
        if (!strcmp(links[i].name, n))
            return &links[i];
    return NULL;
}

/* A socket in the link, address and route groups: news wakes the main loop. */
static int nl_listen(void) {
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (s < 0)
        return -1;
    struct sockaddr_nl sa;
    memset(&sa, 0, sizeof sa);
    sa.nl_family = AF_NETLINK;
    sa.nl_groups = RTMGRP_LINK | RTMGRP_IPV4_IFADDR | RTMGRP_IPV4_ROUTE;
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) < 0) {
        close(s);
        return -1;
    }
    return s;
}

/* ---------------------------------------------------------------------------------------
 * the model
 * ------------------------------------------------------------------------------------- */

struct device {
    int used, id, type;
    char iface[IFNAMSIZ];
    int ifindex;
    char hw[18];
    int carrier;
    int ifup;     /* the interface is up (IFF_UP; Wi-Fi: the adapter is there) */
    int lower_up; /* the link layer is up (IFF_LOWER_UP; Wi-Fi: authorized) */
    uint32_t addr;
    int prefix;
    uint32_t state, reason;
    int ac; /* the active connection's index, -1 */
    int gen_conn; /* Ethernet: its generated connection's index */
    int seen;
    /* Device.Statistics: the counters move only at the rate a client asked for (plasma-nm
     * asks while its popup is open), so they cause no signals otherwise */
    uint32_t stats_rate; /* ms, 0: off */
    long long stats_due;
    uint64_t rx, tx;
};

struct ap {
    int used, id, dev;
    char bssid[18];
    uint8_t ssid[NM_SSID_MAX];
    int ssid_len;
    int channel, signal;
    uint32_t flags, wpa, rsn;
    int joinable;
    long long last_seen; /* boottime ms */
    /* wave 24: one object (path) per BSSID while the network is heard; it goes only once it
     * was missing from two completed scans in a row (the driver clears its table when a
     * scan starts, so a list read during a scan is short) */
    int seen_gen; /* scan_gen when it was last in the driver's list */
};

enum { CF_UNSAVED = 0x1, CF_GENERATED = 0x2, CF_EXTERNAL = 0x8 };

struct conn {
    int used, id;
    struct nmconn c;
    uint32_t flags;
    char filename[512];
    long long blocked_until; /* autoconnect after a failure, ms */
    int user_blocked;        /* deactivated by the user: no autoconnect until activated */
};

struct active {
    int used, id;
    int conn, dev;
    int ap_id;              /* the access point (SpecificObject) by id, 0: none */
    uint32_t state, reason;
    long long started;
    int sent;               /* the connect request went to the driver */
    char psk[NM_PSK_MAX + 1]; /* the passphrase for this activation (wiped after) */
    int asking;             /* a secret agent was asked */
    int asked_new;          /* ... for a new one (the old was refused) */
    int asked_doubt;        /* wave 24 review 2: the driver's pw_doubt was acted on */
    int agent_tries;
    int external;           /* the driver joined by itself (console, wifi.conf) */
    int save_to_agent;      /* hand the passphrase to the owner's agent once connected */
    int failed_at_ms;
    int has_req;            /* activated by a caller (not autoconnect): its uid */
    uid_t req_uid;
    int asked_agent;        /* the agent (index) asked, and its uid */
    uid_t asked_uid;
    /* w29-p begin: a VPN (NMC_WIREGUARD, NMC_VPN; dev -1: no device) run by hydra-vpn */
    int vpn;
    uint32_t vpn_state; /* NM_VPN_STATE_* */
    uid_t vpn_uid;      /* who activated it (hydra-vpn's PKEXEC_UID) */
    /* w29-p end */
};

struct agent {
    int used;
    char sender[128];
    char ident[256];
    uid_t uid;
    uint32_t caps;
};

static struct device devs[MAX_DEV];
static struct ap aps[MAX_AP];
static struct conn conns[MAX_CONN];
static struct active acts[MAX_ACT];
static struct agent agents[MAX_AGENT];
static int next_dev_id = 1, next_ap_id = 1, next_conn_id = 1, next_act_id = 1;
static struct winfo wi;
static long long last_info, last_links;
/* when the last scan ended (CLOCK_BOOTTIME ms; -1 none): fixed once seen, so LastScan does
 * not move with each poll, and never before the RequestScan that asked for it (nmcli waits
 * for a LastScan after its request) */
static long long scan_stamp = -1;
static int scan_requested;
/* completed scans seen (each new scan_stamp), for the ageing of access points */
static int scan_gen;
/* the driver's caps last logged (-1: none yet) */
static long long caps_logged = -1;

static int dev_wifi(void) {
    for (int i = 0; i < MAX_DEV; i++)
        if (devs[i].used && devs[i].type == NM_DEVICE_TYPE_WIFI)
            return i;
    return -1;
}

static void dev_path(int i, char *o, size_t n) {
    snprintf(o, n, NM_PATH "/Devices/%d", devs[i].id);
}
static void ap_path(int i, char *o, size_t n) {
    snprintf(o, n, NM_PATH "/AccessPoint/%d", aps[i].id);
}
static void conn_path(int i, char *o, size_t n) {
    snprintf(o, n, SETTINGS_PATH "/%d", conns[i].id);
}
static void act_path(int i, char *o, size_t n) {
    snprintf(o, n, NM_PATH "/ActiveConnection/%d", acts[i].id);
}
static void ip4_path(int i, char *o, size_t n) {
    snprintf(o, n, NM_PATH "/IP4Config/%d", devs[i].id);
}

static int find_by_id(const char *path, const char *prefix, int *id) {
    size_t n = strlen(prefix);
    if (strncmp(path, prefix, n) != 0 || !path[n])
        return 0;
    char *end;
    long v = strtol(path + n, &end, 10);
    if (*end || v <= 0)
        return 0;
    *id = (int)v;
    return 1;
}

static int dev_of_path(const char *p) {
    int id;
    if (!find_by_id(p, NM_PATH "/Devices/", &id))
        return -1;
    for (int i = 0; i < MAX_DEV; i++)
        if (devs[i].used && devs[i].id == id)
            return i;
    return -1;
}
static int ap_of_path(const char *p) {
    int id;
    if (!find_by_id(p, NM_PATH "/AccessPoint/", &id))
        return -1;
    for (int i = 0; i < MAX_AP; i++)
        if (aps[i].used && aps[i].id == id)
            return i;
    return -1;
}
static int conn_of_path(const char *p) {
    int id;
    if (!find_by_id(p, SETTINGS_PATH "/", &id))
        return -1;
    for (int i = 0; i < MAX_CONN; i++)
        if (conns[i].used && conns[i].id == id)
            return i;
    return -1;
}
static int act_of_path(const char *p) {
    int id;
    if (!find_by_id(p, NM_PATH "/ActiveConnection/", &id))
        return -1;
    for (int i = 0; i < MAX_ACT; i++)
        if (acts[i].used && acts[i].id == id)
            return i;
    return -1;
}
static int ip4_of_path(const char *p) {
    int id;
    if (!find_by_id(p, NM_PATH "/IP4Config/", &id))
        return -1;
    for (int i = 0; i < MAX_DEV; i++)
        if (devs[i].used && devs[i].id == id && devs[i].addr)
            return i;
    return -1;
}

static void new_uuid(char *out) {
    FILE *f = fopen("/proc/sys/kernel/random/uuid", "re");
    if (f && fgets(out, 40, f)) {
        out[strcspn(out, "\n")] = 0;
        fclose(f);
        if (strlen(out) == 36)
            return;
    } else if (f)
        fclose(f);
    unsigned char b[16];
    int r = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (r < 0 || read(r, b, 16) != 16)
        for (int i = 0; i < 16; i++)
            b[i] = (unsigned char)(rand() ^ now_ms() >> i);
    if (r >= 0)
        close(r);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    snprintf(out, 40, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8],
             b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
}

/* A UUID that stays the same for the same name (the generated wired connections). */
static void name_uuid(const char *name, char *out) {
    uint64_t h1 = 1469598103934665603ULL, h2 = 0x9E3779B97F4A7C15ULL;
    for (const char *p = name; *p; p++) {
        h1 = (h1 ^ (unsigned char)*p) * 1099511628211ULL;
        h2 = (h2 ^ (unsigned char)*p) * 0xff51afd7ed558ccdULL;
    }
    snprintf(out, 40, "%08x-%04x-4%03x-%04x-%012llx", (unsigned)(h1 >> 32), (unsigned)(h1 >> 16) & 0xffff, (unsigned)h1 & 0xfff,
             (unsigned)((h2 >> 48) & 0x3fff) | 0x8000, (unsigned long long)(h2 & 0xffffffffffffULL));
}

static int conn_by_uuid(const char *u) {
    for (int i = 0; i < MAX_CONN; i++)
        if (conns[i].used && !strcmp(conns[i].c.uuid, u))
            return i;
    return -1;
}

/* The last CONN_RESERVED slots are kept for the wired cards' generated connections and the
 * driver's own joins (`reserved`): saved and added connections cannot take them, and a
 * user's own connections are at most MAX_USER_CONN (review 1, M3). Review 2, L-8: the
 * users' connections together are at most MAX_USERS_CONN, so SYSTEM_KEEP slots always stay
 * for connections of every user (made by root or an administrator): 6 users can fill their
 * quotas before others meet "too many connections", and none of them can keep the
 * administrator from adding the system's. */
#define CONN_RESERVED MAX_DEV
#define MAX_USER_CONN 16
#define SYSTEM_KEEP 24
#define MAX_USERS_CONN (MAX_CONN - CONN_RESERVED - SYSTEM_KEEP)

static int conn_new(int reserved) {
    int n = 0;
    for (int i = 0; i < MAX_CONN; i++)
        n += conns[i].used;
    if (!reserved && n >= MAX_CONN - CONN_RESERVED)
        return -1;
    for (int i = 0; i < MAX_CONN; i++)
        if (!conns[i].used) {
            memset(&conns[i], 0, sizeof conns[i]);
            conns[i].used = 1;
            conns[i].id = next_conn_id++;
            nmc_init(&conns[i].c);
            return i;
        }
    return -1;
}

static void conn_free(int i) {
    nmc_wipe(&conns[i].c);
    conns[i].used = 0;
}

static void act_free(int a) {
    nm_wipe(acts[a].psk, sizeof acts[a].psk);
    acts[a].used = 0;
}

/* ---------------------------------------------------------------------------------------
 * keyfiles
 * ------------------------------------------------------------------------------------- */

static int conn_save(int i) {
    struct conn *c = &conns[i];
    if (c->flags & (CF_GENERATED | CF_EXTERNAL))
        return 0;
    mkdir("/etc/NetworkManager", 0755);
    mkdir(conn_dir, 0700);
    char name[200], path[512], tmp[560];
    /* (file names only from checked values: the uuid is canonical, keyfile_name has no
     * '/' and no leading dot; review 1, H2) */
    char u[40];
    snprintf(u, sizeof u, "%s", c->c.uuid);
    if (!nm_uuid_ok(u) || strcmp(u, c->c.uuid) != 0) {
        logmsg("%s: not saved (its uuid is not a UUID)", c->c.id);
        return -1;
    }
    if (!c->filename[0]) {
        struct stat st;
        keyfile_name(&c->c, name, sizeof name);
        snprintf(path, sizeof path, "%s/%s", conn_dir, name);
        /* (another connection's file, or anything else, of that name: the uuid's) */
        if (lstat(path, &st) == 0)
            snprintf(path, sizeof path, "%s/%s.nmconnection", conn_dir, u);
        snprintf(c->filename, sizeof c->filename, "%s", path);
    }
    char *text = keyfile_write(&c->c);
    if (!text)
        return -1;
    snprintf(tmp, sizeof tmp, "%s.tmp", c->filename);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, 0600);
    int rc = -1;
    if (fd >= 0) {
        size_t n = strlen(text);
        if (write(fd, text, n) == (ssize_t)n && fsync(fd) == 0)
            rc = 0;
        fchmod(fd, 0600);
        close(fd);
        if (rc == 0 && rename(tmp, c->filename) != 0)
            rc = -1;
        if (rc != 0)
            unlink(tmp);
    }
    nm_wipe(text, strlen(text));
    free(text);
    if (rc == 0)
        c->flags &= ~(uint32_t)CF_UNSAVED;
    else
        logmsg("cannot write %s: %s", c->filename, strerror(errno));
    return rc;
}

static void load_keyfiles(void) {
    DIR *d = opendir(conn_dir);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d))) {
        size_t n = strlen(e->d_name);
        if (n < 14 || strcmp(e->d_name + n - 13, ".nmconnection") != 0)
            continue;
        char path[512];
        snprintf(path, sizeof path, "%s/%s", conn_dir, e->d_name);
        int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0)
            continue;
        struct stat st;
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size > 65536) {
            close(fd);
            continue;
        }
        /* (as NetworkManager: a keyfile others may read or write is not used) */
        if (st.st_uid != 0 || (st.st_mode & 077)) {
            logmsg("%s: ignored (it must belong to root and be readable by root only, chmod 600)", path);
            close(fd);
            continue;
        }
        char *text = calloc(1, (size_t)st.st_size + 1);
        ssize_t got = text ? read(fd, text, (size_t)st.st_size) : -1;
        close(fd);
        if (got < 0) {
            free(text);
            continue;
        }
        int i = conn_new(0);
        char why[160] = "";
        if (i < 0 || keyfile_parse(text, &conns[i].c, why, sizeof why) != 0 || conn_by_uuid(conns[i].c.uuid) != i) {
            if (i >= 0) {
                if (!why[0])
                    snprintf(why, sizeof why, "uuid already used");
                logmsg("%s: ignored (%s)", path, why);
                conn_free(i);
            }
        } else {
            snprintf(conns[i].filename, sizeof conns[i].filename, "%s", path);
            vlog("loaded %s (%s)", path, conns[i].c.id);
        }
        nm_wipe(text, (size_t)st.st_size);
        free(text);
    }
    closedir(d);
}

/* ---------------------------------------------------------------------------------------
 * D-Bus value writers
 * ------------------------------------------------------------------------------------- */

typedef DBusMessageIter It;

static void dict_entry_open(It *d, It *e, It *v, const char *k, const char *sig) {
    dbus_message_iter_open_container(d, DBUS_TYPE_DICT_ENTRY, NULL, e);
    dbus_message_iter_append_basic(e, DBUS_TYPE_STRING, &k);
    dbus_message_iter_open_container(e, DBUS_TYPE_VARIANT, sig, v);
}
static void dict_entry_close(It *d, It *e, It *v) {
    dbus_message_iter_close_container(e, v);
    dbus_message_iter_close_container(d, e);
}
static void put_basic(It *d, const char *k, int type, const char *sig, const void *val) {
    It e, v;
    dict_entry_open(d, &e, &v, k, sig);
    dbus_message_iter_append_basic(&v, type, val);
    dict_entry_close(d, &e, &v);
}
static void put_s(It *d, const char *k, const char *s) {
    if (!nm_utf8_ok((const uint8_t *)s, (int)strlen(s)))
        s = "";
    put_basic(d, k, DBUS_TYPE_STRING, "s", &s);
}
static void put_o(It *d, const char *k, const char *o) {
    put_basic(d, k, DBUS_TYPE_OBJECT_PATH, "o", &o);
}
static void put_u(It *d, const char *k, uint32_t u) {
    put_basic(d, k, DBUS_TYPE_UINT32, "u", &u);
}
static void put_i(It *d, const char *k, int32_t i) {
    put_basic(d, k, DBUS_TYPE_INT32, "i", &i);
}
static void put_x(It *d, const char *k, int64_t x) {
    put_basic(d, k, DBUS_TYPE_INT64, "x", &x);
}
static void put_t(It *d, const char *k, uint64_t t) {
    put_basic(d, k, DBUS_TYPE_UINT64, "t", &t);
}
static void put_y(It *d, const char *k, uint8_t y) {
    put_basic(d, k, DBUS_TYPE_BYTE, "y", &y);
}
static void put_b(It *d, const char *k, int b) {
    dbus_bool_t v = b ? TRUE : FALSE;
    put_basic(d, k, DBUS_TYPE_BOOLEAN, "b", &v);
}
static void put_ay(It *d, const char *k, const uint8_t *b, int n) {
    It e, v, a;
    dict_entry_open(d, &e, &v, k, "ay");
    dbus_message_iter_open_container(&v, DBUS_TYPE_ARRAY, "y", &a);
    dbus_message_iter_append_fixed_array(&a, DBUS_TYPE_BYTE, &b, n);
    dbus_message_iter_close_container(&v, &a);
    dict_entry_close(d, &e, &v);
}
static void put_ao(It *d, const char *k, char paths[][80], int n) {
    It e, v, a;
    dict_entry_open(d, &e, &v, k, "ao");
    dbus_message_iter_open_container(&v, DBUS_TYPE_ARRAY, "o", &a);
    for (int i = 0; i < n; i++) {
        const char *p = paths[i];
        dbus_message_iter_append_basic(&a, DBUS_TYPE_OBJECT_PATH, &p);
    }
    dbus_message_iter_close_container(&v, &a);
    dict_entry_close(d, &e, &v);
}
static void put_as(It *d, const char *k, const char **s, int n) {
    It e, v, a;
    dict_entry_open(d, &e, &v, k, "as");
    dbus_message_iter_open_container(&v, DBUS_TYPE_ARRAY, "s", &a);
    for (int i = 0; i < n; i++)
        dbus_message_iter_append_basic(&a, DBUS_TYPE_STRING, &s[i]);
    dbus_message_iter_close_container(&v, &a);
    dict_entry_close(d, &e, &v);
}
static void put_au(It *d, const char *k, const uint32_t *u, int n) {
    It e, v, a;
    dict_entry_open(d, &e, &v, k, "au");
    dbus_message_iter_open_container(&v, DBUS_TYPE_ARRAY, "u", &a);
    for (int i = 0; i < n; i++)
        dbus_message_iter_append_basic(&a, DBUS_TYPE_UINT32, &u[i]);
    dbus_message_iter_close_container(&v, &a);
    dict_entry_close(d, &e, &v);
}
static void put_empty(It *d, const char *k, const char *sig, const char *elem) {
    It e, v, a;
    dict_entry_open(d, &e, &v, k, sig);
    dbus_message_iter_open_container(&v, DBUS_TYPE_ARRAY, elem, &a);
    dbus_message_iter_close_container(&v, &a);
    dict_entry_close(d, &e, &v);
}
/* aa{sv} with one {key: string} dict per value (AddressData, NameserverData) */
static void put_aasv_s(It *d, const char *k, const char *key, const char **vals, int n, const char *key2, const uint32_t *u2) {
    It e, v, a, dd;
    dict_entry_open(d, &e, &v, k, "aa{sv}");
    dbus_message_iter_open_container(&v, DBUS_TYPE_ARRAY, "a{sv}", &a);
    for (int i = 0; i < n; i++) {
        dbus_message_iter_open_container(&a, DBUS_TYPE_ARRAY, "{sv}", &dd);
        put_s(&dd, key, vals[i]);
        if (key2)
            put_u(&dd, key2, u2[i]);
        dbus_message_iter_close_container(&a, &dd);
    }
    dbus_message_iter_close_container(&v, &a);
    dict_entry_close(d, &e, &v);
}

static void ipstr(uint32_t a, char *o) {
    inet_ntop(AF_INET, &a, o, 16);
}

/* ---------------------------------------------------------------------------------------
 * properties of each object
 * ------------------------------------------------------------------------------------- */

enum { O_NONE, O_MANAGER, O_SETTINGS, O_CONN, O_DEVICE, O_AP, O_ACTIVE, O_IP4, O_AGENTMGR, O_DNS };

struct oref {
    int type, idx;
};

static struct oref parse_path(const char *p) {
    struct oref o = {O_NONE, -1};
    if (!strcmp(p, NM_PATH))
        o.type = O_MANAGER;
    else if (!strcmp(p, SETTINGS_PATH))
        o.type = O_SETTINGS;
    else if (!strcmp(p, AGENTMGR_PATH))
        o.type = O_AGENTMGR;
    else if (!strcmp(p, DNS_PATH))
        o.type = O_DNS;
    else if ((o.idx = conn_of_path(p)) >= 0)
        o.type = O_CONN;
    else if ((o.idx = dev_of_path(p)) >= 0)
        o.type = O_DEVICE;
    else if ((o.idx = ap_of_path(p)) >= 0)
        o.type = O_AP;
    else if ((o.idx = act_of_path(p)) >= 0)
        o.type = O_ACTIVE;
    else if ((o.idx = ip4_of_path(p)) >= 0)
        o.type = O_IP4;
    return o;
}

/* The interfaces of an object (NULL-terminated). */
static const char **ifaces_of(struct oref o) {
    static const char *mgr[] = {NM_IFACE, NULL}, *set[] = {SETTINGS_IFACE, NULL}, *con[] = {CONN_IFACE, NULL},
                      *wired[] = {DEVICE_IFACE, WIRED_IFACE, STATS_IFACE, NULL}, *wless[] = {DEVICE_IFACE, WIRELESS_IFACE, STATS_IFACE, NULL}, *ap[] = {AP_IFACE, NULL},
                      *act[] = {ACTIVE_IFACE, NULL}, *ip4[] = {IP4_IFACE, NULL}, *agm[] = {AGENTMGR_IFACE, NULL}, *dns[] = {DNS_IFACE, NULL},
                      *none[] = {NULL};
    static const char *actvpn[] = {ACTIVE_IFACE, VPN_IFACE, NULL}; /* w29-p: an OpenVPN connection's */
    switch (o.type) {
    case O_MANAGER:
        return mgr;
    case O_SETTINGS:
        return set;
    case O_CONN:
        return con;
    case O_DEVICE:
        return devs[o.idx].type == NM_DEVICE_TYPE_WIFI ? wless : wired;
    case O_AP:
        return ap;
    case O_ACTIVE:
        return acts[o.idx].vpn == NMC_VPN ? actvpn : act; /* w29-p */
    case O_IP4:
        return ip4;
    case O_AGENTMGR:
        return agm;
    case O_DNS:
        return dns;
    }
    return none;
}

static int primary_act(void) {
    /* the active connection on the default route's card, else the first activated one */
    int best = -1;
    for (int a = 0; a < MAX_ACT; a++) {
        if (!acts[a].used || acts[a].state != NM_AC_STATE_ACTIVATED)
            continue;
        if (best < 0)
            best = a;
        if (gw_ifindex > 0 && acts[a].dev >= 0 && devs[acts[a].dev].ifindex == gw_ifindex) /* w29-p: dev -1, a VPN */
            return a;
    }
    return best;
}

static const char *conn_type_name(int t) {
    return t == NMC_WIFI ? "802-11-wireless" : t == NMC_WIREGUARD ? "wireguard" : t == NMC_VPN ? "vpn" : "802-3-ethernet"; /* w29-p */
}

static uint32_t mgr_state(void) {
    int on = 0, ing = 0;
    for (int a = 0; a < MAX_ACT; a++)
        if (acts[a].used) {
            if (acts[a].state == NM_AC_STATE_ACTIVATED)
                on = 1;
            else if (acts[a].state == NM_AC_STATE_ACTIVATING)
                ing = 1;
        }
    return nm_manager_state(on, gw_ifindex != 0 && gw_addr != 0, ing);
}

static uint32_t connectivity(void) {
    uint32_t s = mgr_state();
    return s == NM_STATE_CONNECTED_GLOBAL ? NM_CONNECTIVITY_FULL : s >= NM_STATE_CONNECTED_LOCAL ? NM_CONNECTIVITY_LIMITED : NM_CONNECTIVITY_NONE;
}

static void props_manager(It *d) {
    char p[MAX_DEV + MAX_ACT][80];
    int n = 0;
    for (int t = NM_DEVICE_TYPE_ETHERNET; t <= NM_DEVICE_TYPE_WIFI; t++)
        for (int i = 0; i < MAX_DEV; i++)
            if (devs[i].used && devs[i].type == t)
                dev_path(i, p[n++], 80);
    put_ao(d, "Devices", p, n);
    put_ao(d, "AllDevices", p, n);
    put_ao(d, "Checkpoints", p, 0);
    put_b(d, "NetworkingEnabled", 1);
    put_b(d, "WirelessEnabled", wireless_enabled);
    put_b(d, "WirelessHardwareEnabled", 1);
    put_b(d, "WwanEnabled", 0);
    put_b(d, "WwanHardwareEnabled", 0);
    put_b(d, "WimaxEnabled", 0);
    put_b(d, "WimaxHardwareEnabled", 0);
    put_u(d, "RadioFlags", dev_wifi() >= 0 ? 1 : 0);
    n = 0;
    int activating = -1;
    for (int a = 0; a < MAX_ACT; a++)
        if (acts[a].used) {
            act_path(a, p[n++], 80);
            if (acts[a].state == NM_AC_STATE_ACTIVATING && activating < 0)
                activating = a;
        }
    put_ao(d, "ActiveConnections", p, n);
    int pa = primary_act();
    char po[80] = "/", ao[80] = "/";
    if (pa >= 0)
        act_path(pa, po, sizeof po);
    if (activating >= 0)
        act_path(activating, ao, sizeof ao);
    put_o(d, "PrimaryConnection", po);
    put_s(d, "PrimaryConnectionType", pa >= 0 ? conn_type_name(conns[acts[pa].conn].c.type) : "");
    put_u(d, "Metered", 4); /* NM_METERED_GUESS_NO */
    put_o(d, "ActivatingConnection", ao);
    put_b(d, "Startup", 0);
    put_s(d, "Version", nm_version);
    unsigned a = 1, b = 54, c = 3;
    sscanf(nm_version, "%u.%u.%u", &a, &b, &c);
    uint32_t vi[1] = {a << 16 | b << 8 | c};
    put_au(d, "VersionInfo", vi, 1);
    put_au(d, "Capabilities", vi, 0);
    put_u(d, "State", mgr_state());
    put_u(d, "Connectivity", connectivity());
    put_b(d, "ConnectivityCheckAvailable", 0);
    put_b(d, "ConnectivityCheckEnabled", 0);
    put_s(d, "ConnectivityCheckUri", "");
    put_empty(d, "GlobalDnsConfiguration", "a{sv}", "{sv}");
}

static void props_settings(It *d) {
    char p[MAX_CONN][80];
    int n = 0;
    for (int i = 0; i < MAX_CONN; i++)
        if (conns[i].used)
            conn_path(i, p[n++], 80);
    put_ao(d, "Connections", p, n);
    char host[256] = "";
    gethostname(host, sizeof host - 1);
    put_s(d, "Hostname", host);
    put_b(d, "CanModify", 1);
    put_t(d, "VersionId", (uint64_t)next_conn_id);
}

static void props_conn(It *d, int i) {
    put_b(d, "Unsaved", (conns[i].flags & CF_UNSAVED) != 0);
    put_u(d, "Flags", conns[i].flags);
    put_s(d, "Filename", conns[i].filename);
}

static int conn_available_on(int c, int dv) {
    if (nm_is_vpn(conns[c].c.type)) /* w29-p: a VPN is on no device */
        return 0;
    if (conns[c].c.type == NMC_WIFI)
        return devs[dv].type == NM_DEVICE_TYPE_WIFI;
    if (devs[dv].type != NM_DEVICE_TYPE_ETHERNET)
        return 0;
    if (conns[c].c.ifname[0])
        return !strcmp(conns[c].c.ifname, devs[dv].iface);
    return 1;
}

/* the access point with id `id` (index), -1 */
static int ap_index(int id) {
    for (int i = 0; id > 0 && i < MAX_AP; i++)
        if (aps[i].used && aps[i].id == id)
            return i;
    return -1;
}

/* Whether connection c is in device dv's AvailableConnections (wave 24, as NetworkManager):
 * a Wi-Fi connection only while an access point with its SSID is heard, or when it is
 * hidden, or active on dv; so the list changes (PropertiesChanged) when the network comes
 * and goes, and plasma-nm ties the saved connection to the network's entry again then
 * (networkmodel.cpp addAvailableConnection). Activating one that is not listed still works
 * (a user's request, as NetworkManager's _IGNORE_AP: the driver scans for it first). */
static int conn_listed_on(int c, int dv) {
    if (!conn_available_on(c, dv))
        return 0;
    if (conns[c].c.type != NMC_WIFI || conns[c].c.hidden)
        return 1;
    if (devs[dv].ac >= 0 && acts[devs[dv].ac].used && acts[devs[dv].ac].conn == c)
        return 1;
    for (int a = 0; a < MAX_AP; a++)
        if (aps[a].used && aps[a].dev == dv && ssid_eq(aps[a].ssid, aps[a].ssid_len, conns[c].c.ssid, conns[c].c.ssid_len))
            return 1;
    return 0;
}

static void props_device(It *d, int i) {
    struct device *v = &devs[i];
    char udi[64];
    snprintf(udi, sizeof udi, "/sys/class/net/%s", v->iface);
    put_s(d, "Udi", udi);
    put_s(d, "Path", "");
    put_s(d, "Interface", v->iface);
    put_s(d, "IpInterface", v->state >= NM_DEVICE_STATE_IP_CONFIG && v->state <= NM_DEVICE_STATE_ACTIVATED ? v->iface : "");
    put_s(d, "Driver", v->type == NM_DEVICE_TYPE_WIFI ? "rtw88_8821cu" : !strncmp(v->iface, "usb", 3) ? "cdc_ether" : "e1000");
    put_s(d, "DriverVersion", "hydra");
    put_s(d, "FirmwareVersion", "");
    put_u(d, "Capabilities", v->type == NM_DEVICE_TYPE_ETHERNET ? 0x3 : 0x1);
    put_u(d, "Ip4Address", v->addr);
    put_u(d, "State", v->state);
    {
        It e, var, st;
        dict_entry_open(d, &e, &var, "StateReason", "(uu)");
        dbus_message_iter_open_container(&var, DBUS_TYPE_STRUCT, NULL, &st);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_UINT32, &v->state);
        dbus_message_iter_append_basic(&st, DBUS_TYPE_UINT32, &v->reason);
        dbus_message_iter_close_container(&var, &st);
        dict_entry_close(d, &e, &var);
    }
    char ac[80] = "/", ip[80] = "/";
    if (v->ac >= 0 && acts[v->ac].used)
        act_path(v->ac, ac, sizeof ac);
    if (v->addr)
        ip4_path(i, ip, sizeof ip);
    put_o(d, "ActiveConnection", ac);
    put_o(d, "Ip4Config", ip);
    put_o(d, "Dhcp4Config", "/");
    put_o(d, "Ip6Config", "/");
    put_o(d, "Dhcp6Config", "/");
    put_b(d, "Managed", 1);
    put_b(d, "Autoconnect", 1);
    put_b(d, "FirmwareMissing", 0);
    put_b(d, "NmPluginMissing", 0);
    put_u(d, "DeviceType", (uint32_t)v->type);
    char av[MAX_CONN][80];
    int n = 0;
    for (int c = 0; c < MAX_CONN; c++)
        if (conns[c].used && conn_listed_on(c, i))
            conn_path(c, av[n++], 80);
    put_ao(d, "AvailableConnections", av, n);
    put_s(d, "PhysicalPortId", "");
    put_u(d, "Mtu", 1500);
    put_u(d, "Metered", 0);
    put_empty(d, "LldpNeighbors", "aa{sv}", "a{sv}");
    put_b(d, "Real", 1);
    put_u(d, "Ip4Connectivity", v->addr ? (gw_ifindex == v->ifindex && v->ifindex ? NM_CONNECTIVITY_FULL : NM_CONNECTIVITY_LIMITED) : NM_CONNECTIVITY_NONE);
    put_u(d, "Ip6Connectivity", NM_CONNECTIVITY_NONE);
    /* NM_DEVICE_INTERFACE_FLAG_UP 0x1, _LOWER_UP 0x2, _CARRIER 0x10000: from the link's
     * flags (Wi-Fi: the adapter is there; lower up and carrier while authorized) */
    put_u(d, "InterfaceFlags", (v->ifup ? 0x1u : 0) | (v->lower_up ? 0x2u : 0) | (v->carrier ? 0x10000u : 0));
    put_s(d, "HwAddress", v->hw);
    put_ao(d, "Ports", av, 0);
}

static void props_wired(It *d, int i) {
    put_s(d, "HwAddress", devs[i].hw);
    put_s(d, "PermHwAddress", devs[i].hw);
    put_u(d, "Speed", devs[i].carrier ? 1000 : 0);
    put_as(d, "S390Subchannels", NULL, 0);
    put_b(d, "Carrier", devs[i].carrier);
}

static int active_ap(void) {
    if (!wi.valid || wi.ssid_len <= 0 || !wi.bssid[0])
        return -1;
    for (int a = 0; a < MAX_AP; a++)
        if (aps[a].used && !strcasecmp(aps[a].bssid, wi.bssid))
            return a;
    return -1;
}

static void props_wireless(It *d, int i) {
    put_s(d, "HwAddress", devs[i].hw);
    put_s(d, "PermHwAddress", devs[i].hw);
    put_u(d, "Mode", 2);
    put_u(d, "Bitrate", !strcmp(wi.link, "authorized") ? wi.tx_kbps : 0);
    char p[MAX_AP][80];
    int n = 0;
    for (int a = 0; a < MAX_AP; a++)
        if (aps[a].used && aps[a].dev == i)
            ap_path(a, p[n++], 80);
    put_ao(d, "AccessPoints", p, n);
    int aa = active_ap();
    char ao[80] = "/";
    if (aa >= 0 && strcmp(wi.link, "idle") != 0)
        ap_path(aa, ao, sizeof ao);
    put_o(d, "ActiveAccessPoint", ao);
    /* NM_WIFI_DEVICE_CAP_*: CIPHER_TKIP 0x4 (the chip takes TKIP group keys; networkmanager-
     * qt wants it for TKIP-group networks), CIPHER_CCMP 0x8, RSN 0x20, FREQ_VALID 0x100,
     * FREQ_2GHZ 0x200, FREQ_5GHZ 0x400. Not WPA 0x10: the driver does no WPA1. (SAE is not a
     * device capability in NetworkManager's API: it shows in the access points' RsnFlags.) */
    put_u(d, "WirelessCapabilities", 0x4 | 0x8 | 0x20 | 0x100 | 0x200 | 0x400);
    put_x(d, "LastScan", scan_stamp);
}

static void props_ap(It *d, int a) {
    struct ap *p = &aps[a];
    put_u(d, "Flags", p->flags);
    put_u(d, "WpaFlags", p->wpa);
    /* (SAE only when the driver can do it: nmcore.h nm_rsn_shown) */
    put_u(d, "RsnFlags", nm_rsn_shown(p->rsn, wi.caps));
    put_ay(d, "Ssid", p->ssid, p->ssid_len);
    put_u(d, "Frequency", nm_freq(p->channel));
    put_s(d, "HwAddress", p->bssid);
    put_u(d, "Mode", 2);
    put_u(d, "MaxBitrate", 65000);
    put_u(d, "Bandwidth", 20);
    put_y(d, "Strength", (uint8_t)nm_strength(p->signal));
    put_i(d, "LastSeen", (int32_t)(p->last_seen / 1000));
}

static void props_active(It *d, int a) {
    struct active *x = &acts[a];
    char cp[80], so[80] = "/", dp[1][80], ip[80] = "/";
    conn_path(x->conn, cp, sizeof cp);
    int xa = ap_index(x->ap_id);
    if (xa >= 0)
        ap_path(xa, so, sizeof so);
    int nd = x->dev >= 0; /* w29-p: a VPN has no device */
    if (nd)
        dev_path(x->dev, dp[0], 80);
    if (nd && devs[x->dev].addr && x->state == NM_AC_STATE_ACTIVATED)
        ip4_path(x->dev, ip, sizeof ip);
    put_o(d, "Connection", cp);
    put_o(d, "SpecificObject", so);
    put_s(d, "Id", conns[x->conn].c.id);
    put_s(d, "Uuid", conns[x->conn].c.uuid);
    put_s(d, "Type", conn_type_name(conns[x->conn].c.type));
    put_ao(d, "Devices", dp, nd);
    put_u(d, "State", x->state);
    put_u(d, "StateFlags", x->state == NM_AC_STATE_ACTIVATED ? 0x4 | 0x10 : 0); /* IS_ACTIVATED, LAYER2_READY */
    put_b(d, "Default", primary_act() == a);
    put_o(d, "Ip4Config", ip);
    put_o(d, "Dhcp4Config", "/");
    put_b(d, "Default6", 0);
    put_o(d, "Ip6Config", "/");
    put_o(d, "Dhcp6Config", "/");
    put_b(d, "Vpn", x->vpn == NMC_VPN); /* w29-p (WireGuard is not a "VPN" to NetworkManager) */
    put_o(d, "Controller", "/");
    put_o(d, "Master", "/");
}

static void props_ip4(It *d, int i) {
    char a[16], g[16] = "";
    ipstr(devs[i].addr, a);
    const char *addrs[1] = {a};
    uint32_t pfx[1] = {(uint32_t)devs[i].prefix};
    put_aasv_s(d, "AddressData", "address", addrs, 1, "prefix", pfx);
    {
        It e, v, arr, in;
        dict_entry_open(d, &e, &v, "Addresses", "aau");
        dbus_message_iter_open_container(&v, DBUS_TYPE_ARRAY, "au", &arr);
        dbus_message_iter_open_container(&arr, DBUS_TYPE_ARRAY, "u", &in);
        uint32_t trip[3] = {devs[i].addr, (uint32_t)devs[i].prefix, gw_ifindex == devs[i].ifindex ? gw_addr : 0};
        for (int k = 0; k < 3; k++)
            dbus_message_iter_append_basic(&in, DBUS_TYPE_UINT32, &trip[k]);
        dbus_message_iter_close_container(&arr, &in);
        dbus_message_iter_close_container(&v, &arr);
        dict_entry_close(d, &e, &v);
    }
    if (gw_addr && gw_ifindex == devs[i].ifindex)
        ipstr(gw_addr, g);
    put_s(d, "Gateway", g);
    put_empty(d, "Routes", "aau", "au");
    put_empty(d, "RouteData", "aa{sv}", "a{sv}");
    const char *ns[4];
    uint32_t nsu[4];
    for (int k = 0; k < ndns; k++) {
        ns[k] = dns_servers[k];
        inet_pton(AF_INET, dns_servers[k], &nsu[k]);
    }
    put_aasv_s(d, "NameserverData", "address", ns, ndns, NULL, NULL);
    put_au(d, "Nameservers", nsu, ndns);
    put_as(d, "Domains", NULL, 0);
    put_as(d, "Searches", NULL, 0);
    put_as(d, "DnsOptions", NULL, 0);
    put_i(d, "DnsPriority", 100);
    put_empty(d, "WinsServerData", "as", "s");
    put_au(d, "WinsServers", nsu, 0);
}

static void props_dns(It *d) {
    put_s(d, "Mode", "default");
    put_s(d, "RcManager", "file");
    put_empty(d, "Configuration", "aa{sv}", "a{sv}");
}

/* Appends the properties of (o, iface) to the a{sv} `d`; 0 if the interface is unknown. */
static int props_of(struct oref o, const char *iface, It *d) {
    if (o.type == O_MANAGER && !strcmp(iface, NM_IFACE))
        props_manager(d);
    else if (o.type == O_SETTINGS && !strcmp(iface, SETTINGS_IFACE))
        props_settings(d);
    else if (o.type == O_CONN && !strcmp(iface, CONN_IFACE))
        props_conn(d, o.idx);
    else if (o.type == O_DEVICE && !strcmp(iface, DEVICE_IFACE))
        props_device(d, o.idx);
    else if (o.type == O_DEVICE && !strcmp(iface, WIRED_IFACE) && devs[o.idx].type == NM_DEVICE_TYPE_ETHERNET)
        props_wired(d, o.idx);
    else if (o.type == O_DEVICE && !strcmp(iface, WIRELESS_IFACE) && devs[o.idx].type == NM_DEVICE_TYPE_WIFI)
        props_wireless(d, o.idx);
    else if (o.type == O_DEVICE && !strcmp(iface, STATS_IFACE)) {
        put_u(d, "RefreshRateMs", devs[o.idx].stats_rate);
        put_t(d, "TxBytes", devs[o.idx].tx);
        put_t(d, "RxBytes", devs[o.idx].rx);
    } else if (o.type == O_AP && !strcmp(iface, AP_IFACE))
        props_ap(d, o.idx);
    else if (o.type == O_ACTIVE && !strcmp(iface, ACTIVE_IFACE))
        props_active(d, o.idx);
    /* w29-p begin: org.freedesktop.NetworkManager.VPN.Connection (libnm's NMVpnConnection) */
    else if (o.type == O_ACTIVE && !strcmp(iface, VPN_IFACE) && acts[o.idx].vpn == NMC_VPN) {
        put_u(d, "VpnState", acts[o.idx].vpn_state);
        put_s(d, "Banner", "");
    }
    /* w29-p end */
    else if (o.type == O_IP4 && !strcmp(iface, IP4_IFACE))
        props_ip4(d, o.idx);
    else if (o.type == O_DNS && !strcmp(iface, DNS_IFACE))
        props_dns(d);
    else if (o.type == O_AGENTMGR && !strcmp(iface, AGENTMGR_IFACE))
        ;
    else
        return 0;
    return 1;
}

/* ---------------------------------------------------------------------------------------
 * the object list, and its signals (ObjectManager, PropertiesChanged, NetworkManager's own)
 * ------------------------------------------------------------------------------------- */

struct announced {
    int used, seen;
    char path[80];
    struct oref o;
    uint64_t hash[4];
    uint32_t state; /* devices and active connections: the state last told */
    int wifi;       /* a Wi-Fi device (for InterfacesRemoved) */
    int vpn;        /* w29-p: an OpenVPN active connection (VPN_IFACE, for InterfacesRemoved) */
};
static struct announced ann[MAX_OBJ];

static int list_objects(char paths[][80], struct oref *refs, int max) {
    int n = 0;
#define ADD(p, t, i)                                                                                                                       \
    do {                                                                                                                                   \
        if (n < max) {                                                                                                                     \
            snprintf(paths[n], 80, "%s", p);                                                                                               \
            refs[n].type = t;                                                                                                              \
            refs[n].idx = i;                                                                                                               \
            n++;                                                                                                                           \
        }                                                                                                                                  \
    } while (0)
    char p[80];
    ADD(NM_PATH, O_MANAGER, -1);
    ADD(SETTINGS_PATH, O_SETTINGS, -1);
    ADD(AGENTMGR_PATH, O_AGENTMGR, -1);
    ADD(DNS_PATH, O_DNS, -1);
    for (int i = 0; i < MAX_CONN; i++)
        if (conns[i].used) {
            conn_path(i, p, sizeof p);
            ADD(p, O_CONN, i);
        }
    for (int i = 0; i < MAX_AP; i++)
        if (aps[i].used) {
            ap_path(i, p, sizeof p);
            ADD(p, O_AP, i);
        }
    for (int i = 0; i < MAX_DEV; i++)
        if (devs[i].used && devs[i].addr) {
            ip4_path(i, p, sizeof p);
            ADD(p, O_IP4, i);
        }
    for (int i = 0; i < MAX_DEV; i++)
        if (devs[i].used) {
            dev_path(i, p, sizeof p);
            ADD(p, O_DEVICE, i);
        }
    for (int i = 0; i < MAX_ACT; i++)
        if (acts[i].used) {
            act_path(i, p, sizeof p);
            ADD(p, O_ACTIVE, i);
        }
#undef ADD
    return n;
}

static void emit(DBusMessage *m) {
    dbus_connection_send(bus, m, NULL);
    dbus_message_unref(m);
}

/* The interfaces and properties of one object as a{sa{sv}}. */
static void append_ifaces(It *it, struct oref o) {
    It d, e, pd;
    dbus_message_iter_open_container(it, DBUS_TYPE_ARRAY, "{sa{sv}}", &d);
    for (const char **i = ifaces_of(o); *i; i++) {
        dbus_message_iter_open_container(&d, DBUS_TYPE_DICT_ENTRY, NULL, &e);
        dbus_message_iter_append_basic(&e, DBUS_TYPE_STRING, i);
        dbus_message_iter_open_container(&e, DBUS_TYPE_ARRAY, "{sv}", &pd);
        props_of(o, *i, &pd);
        dbus_message_iter_close_container(&e, &pd);
        dbus_message_iter_close_container(&d, &e);
    }
    dbus_message_iter_close_container(it, &d);
}

static uint64_t props_hash(struct oref o, const char *iface) {
    DBusMessage *m = dbus_message_new_signal("/", "x.y", "z");
    It it, d;
    dbus_message_iter_init_append(m, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &d);
    props_of(o, iface, &d);
    dbus_message_iter_close_container(&it, &d);
    char *buf = NULL;
    int len = 0;
    uint64_t h = 1469598103934665603ULL;
    if (dbus_message_marshal(m, &buf, &len)) {
        for (int k = 0; k < len; k++)
            h = (h ^ (unsigned char)buf[k]) * 1099511628211ULL;
        dbus_free(buf);
    }
    dbus_message_unref(m);
    return h;
}

static void emit_props_changed(const char *path, struct oref o, const char *iface) {
    DBusMessage *s = dbus_message_new_signal(path, PROPS_IFACE, "PropertiesChanged");
    It it, d, inv;
    dbus_message_iter_init_append(s, &it);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &iface);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &d);
    props_of(o, iface, &d);
    dbus_message_iter_close_container(&it, &d);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "s", &inv);
    dbus_message_iter_close_container(&it, &inv);
    emit(s);
}

static void emit_simple(const char *path, const char *iface, const char *name, int type, const void *v) {
    DBusMessage *s = dbus_message_new_signal(path, iface, name);
    if (type != DBUS_TYPE_INVALID)
        dbus_message_append_args(s, type, v, DBUS_TYPE_INVALID);
    emit(s);
}

static uint32_t last_mgr_state = 0xffffffff;

/* Compares every object with what was last told and emits the differences. */
static void announce(void) {
    static char paths[MAX_OBJ][80];
    static struct oref refs[MAX_OBJ];
    int n = list_objects(paths, refs, MAX_OBJ);
    for (int k = 0; k < MAX_OBJ; k++)
        ann[k].seen = 0;
    for (int k = 0; k < n; k++) {
        int a = -1, fresh = 0;
        for (int j = 0; j < MAX_OBJ; j++)
            if (ann[j].used && !strcmp(ann[j].path, paths[k])) {
                a = j;
                break;
            }
        if (a < 0) {
            for (int j = 0; j < MAX_OBJ; j++)
                if (!ann[j].used) {
                    a = j;
                    break;
                }
            if (a < 0)
                continue;
            memset(&ann[a], 0, sizeof ann[a]);
            ann[a].used = 1;
            snprintf(ann[a].path, sizeof ann[a].path, "%s", paths[k]);
            fresh = 1;
        }
        ann[a].seen = 1;
        ann[a].o = refs[k];
        const char **ifs = ifaces_of(refs[k]);
        if (fresh) {
            for (int q = 0; ifs[q] && q < 4; q++)
                ann[a].hash[q] = props_hash(refs[k], ifs[q]);
            DBusMessage *s = dbus_message_new_signal("/org/freedesktop", OM_IFACE, "InterfacesAdded");
            It it;
            dbus_message_iter_init_append(s, &it);
            const char *p = paths[k];
            dbus_message_iter_append_basic(&it, DBUS_TYPE_OBJECT_PATH, &p);
            append_ifaces(&it, refs[k]);
            emit(s);
            if (refs[k].type == O_DEVICE) {
                ann[a].state = devs[refs[k].idx].state;
                ann[a].wifi = devs[refs[k].idx].type == NM_DEVICE_TYPE_WIFI;
                emit_simple(NM_PATH, NM_IFACE, "DeviceAdded", DBUS_TYPE_OBJECT_PATH, &p);
            } else if (refs[k].type == O_AP) {
                int dv = aps[refs[k].idx].dev;
                char dp[80];
                dev_path(dv, dp, sizeof dp);
                emit_simple(dp, WIRELESS_IFACE, "AccessPointAdded", DBUS_TYPE_OBJECT_PATH, &p);
            } else if (refs[k].type == O_CONN)
                emit_simple(SETTINGS_PATH, SETTINGS_IFACE, "NewConnection", DBUS_TYPE_OBJECT_PATH, &p);
            else if (refs[k].type == O_ACTIVE) {
                ann[a].state = acts[refs[k].idx].state;
                ann[a].vpn = acts[refs[k].idx].vpn == NMC_VPN; /* w29-p */
            }
            continue;
        }
        /* state signals first (as NetworkManager), then the properties */
        if (refs[k].type == O_DEVICE && devs[refs[k].idx].state != ann[a].state) {
            struct device *v = &devs[refs[k].idx];
            DBusMessage *s = dbus_message_new_signal(paths[k], DEVICE_IFACE, "StateChanged");
            dbus_message_append_args(s, DBUS_TYPE_UINT32, &v->state, DBUS_TYPE_UINT32, &ann[a].state, DBUS_TYPE_UINT32, &v->reason, DBUS_TYPE_INVALID);
            emit(s);
            vlog("%s: device state %u -> %u (reason %u)", v->iface, ann[a].state, v->state, v->reason);
            ann[a].state = v->state;
        }
        if (refs[k].type == O_ACTIVE && acts[refs[k].idx].state != ann[a].state) {
            struct active *x = &acts[refs[k].idx];
            DBusMessage *s = dbus_message_new_signal(paths[k], ACTIVE_IFACE, "StateChanged");
            dbus_message_append_args(s, DBUS_TYPE_UINT32, &x->state, DBUS_TYPE_UINT32, &x->reason, DBUS_TYPE_INVALID);
            emit(s);
            ann[a].state = x->state;
        }
        for (int q = 0; ifs[q] && q < 4; q++) {
            uint64_t h = props_hash(refs[k], ifs[q]);
            if (h != ann[a].hash[q]) {
                ann[a].hash[q] = h;
                emit_props_changed(paths[k], refs[k], ifs[q]);
            }
        }
    }
    for (int j = 0; j < MAX_OBJ; j++) {
        if (!ann[j].used || ann[j].seen)
            continue;
        const char *p = ann[j].path;
        int t = ann[j].o.type;
        if (t == O_DEVICE)
            emit_simple(NM_PATH, NM_IFACE, "DeviceRemoved", DBUS_TYPE_OBJECT_PATH, &p);
        else if (t == O_AP) {
            int w = dev_wifi();
            if (w >= 0) {
                char dp[80];
                dev_path(w, dp, sizeof dp);
                emit_simple(dp, WIRELESS_IFACE, "AccessPointRemoved", DBUS_TYPE_OBJECT_PATH, &p);
            }
        } else if (t == O_CONN) {
            emit_simple(p, CONN_IFACE, "Removed", DBUS_TYPE_INVALID, NULL);
            emit_simple(SETTINGS_PATH, SETTINGS_IFACE, "ConnectionRemoved", DBUS_TYPE_OBJECT_PATH, &p);
        }
        DBusMessage *s = dbus_message_new_signal("/org/freedesktop", OM_IFACE, "InterfacesRemoved");
        It it, arr;
        dbus_message_iter_init_append(s, &it);
        dbus_message_iter_append_basic(&it, DBUS_TYPE_OBJECT_PATH, &p);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "s", &arr);
        static const char *stats_iface = STATS_IFACE;
        static const char *all[] = {NM_IFACE ".Device", WIRED_IFACE, WIRELESS_IFACE, AP_IFACE, CONN_IFACE, ACTIVE_IFACE, IP4_IFACE};
        if (t == O_DEVICE) {
            dbus_message_iter_append_basic(&arr, DBUS_TYPE_STRING, &all[0]);
            dbus_message_iter_append_basic(&arr, DBUS_TYPE_STRING, &all[ann[j].wifi ? 2 : 1]);
            dbus_message_iter_append_basic(&arr, DBUS_TYPE_STRING, &stats_iface);
        } else {
            const char *x = t == O_AP ? all[3] : t == O_CONN ? all[4] : t == O_ACTIVE ? all[5] : all[6];
            dbus_message_iter_append_basic(&arr, DBUS_TYPE_STRING, &x);
            /* w29-p: an OpenVPN connection's second interface */
            static const char *vpn_iface = VPN_IFACE;
            if (t == O_ACTIVE && ann[j].vpn)
                dbus_message_iter_append_basic(&arr, DBUS_TYPE_STRING, &vpn_iface);
        }
        dbus_message_iter_close_container(&it, &arr);
        emit(s);
        ann[j].used = 0;
    }
    uint32_t ms = mgr_state();
    if (ms != last_mgr_state) {
        if (last_mgr_state != 0xffffffff) {
            emit_simple(NM_PATH, NM_IFACE, "StateChanged", DBUS_TYPE_UINT32, &ms);
            logmsg("state: %u (connectivity %u)", ms, connectivity());
        }
        last_mgr_state = ms;
    }
    dbus_connection_flush(bus);
}

/* ---------------------------------------------------------------------------------------
 * polkit (asynchronous: a check may wait for a password dialog)
 * ------------------------------------------------------------------------------------- */

typedef void (*pk_cb)(DBusMessage *call, int ok, void *data);
struct pk_req {
    DBusMessage *call;
    pk_cb cb;
    void *data;
};

/* Review 2, L-8: polkit questions waiting per caller (each may wait 2 minutes for a
 * password dialog): at most MAX_PK_WAIT at once, more are refused at once. */
#define MAX_PK_WAIT 16
#define MAX_PKQ 64
static struct {
    char sender[128];
    int n;
} pkq[MAX_PKQ];

static int pkq_take(const char *s) {
    int fr = -1;
    for (int i = 0; i < MAX_PKQ; i++) {
        if (pkq[i].n && !strcmp(pkq[i].sender, s)) {
            if (pkq[i].n >= MAX_PK_WAIT)
                return -1;
            pkq[i].n++;
            return 0;
        }
        if (!pkq[i].n && fr < 0)
            fr = i;
    }
    if (fr < 0 || strlen(s) >= sizeof pkq[fr].sender)
        return -1;
    snprintf(pkq[fr].sender, sizeof pkq[fr].sender, "%s", s);
    pkq[fr].n = 1;
    return 0;
}

static void pkq_put(DBusMessage *call) {
    const char *s = dbus_message_get_sender(call);
    for (int i = 0; s && i < MAX_PKQ; i++)
        if (pkq[i].n && !strcmp(pkq[i].sender, s)) {
            pkq[i].n--;
            return;
        }
}

/* The callers' uids by unique name (the bus never gives a unique name twice; an entry goes
 * when its name does, NameOwnerChanged): the bus is asked once per caller, not once per
 * call (review 1, L3: each question blocks the loop). */
#define MAX_UIDC 64
static struct {
    char name[128];
    uid_t uid;
    long long used;
} uidc[MAX_UIDC];

static void uid_forget(const char *name) {
    for (int i = 0; i < MAX_UIDC; i++)
        if (uidc[i].name[0] && !strcmp(uidc[i].name, name))
            uidc[i].name[0] = 0;
}

static int sender_uid(const char *sender, uid_t *uid) {
    if (!sender)
        return -1;
    int slot = -1; /* (a free entry, else the one used longest ago) */
    for (int i = 0; i < MAX_UIDC; i++) {
        if (uidc[i].name[0] && !strcmp(uidc[i].name, sender)) {
            *uid = uidc[i].uid;
            uidc[i].used = now_ms();
            return 0;
        }
        if (!uidc[i].name[0]) {
            if (slot < 0 || uidc[slot].name[0])
                slot = i;
        } else if (slot < 0 || (uidc[slot].name[0] && uidc[i].used < uidc[slot].used))
            slot = i;
    }
    DBusMessage *q = dbus_message_new_method_call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetConnectionUnixUser");
    if (!q)
        return -1;
    dbus_message_append_args(q, DBUS_TYPE_STRING, &sender, DBUS_TYPE_INVALID);
    DBusMessage *r = dbus_connection_send_with_reply_and_block(bus, q, 1000, NULL);
    dbus_message_unref(q);
    dbus_uint32_t u = 0;
    int ok = r && dbus_message_get_args(r, NULL, DBUS_TYPE_UINT32, &u, DBUS_TYPE_INVALID);
    if (r)
        dbus_message_unref(r);
    if (!ok)
        return -1;
    *uid = u;
    if (sender[0] == ':' && strlen(sender) < sizeof uidc[slot].name) {
        snprintf(uidc[slot].name, sizeof uidc[slot].name, "%s", sender);
        uidc[slot].uid = u;
        uidc[slot].used = now_ms();
    }
    return 0;
}


static int pk_result(DBusMessage *r) {
    It it, st;
    dbus_bool_t a = FALSE;
    if (!r || dbus_message_get_type(r) != DBUS_MESSAGE_TYPE_METHOD_RETURN || !dbus_message_iter_init(r, &it) ||
        dbus_message_iter_get_arg_type(&it) != DBUS_TYPE_STRUCT)
        return 0;
    dbus_message_iter_recurse(&it, &st);
    if (dbus_message_iter_get_arg_type(&st) == DBUS_TYPE_BOOLEAN)
        dbus_message_iter_get_basic(&st, &a);
    return a;
}

#ifdef HYDRA_NM_TEST
/* --test-polkit: decisions given after test_pk_delay ms (from the main loop) */
#define MAX_DEFER 32
static struct {
    DBusMessage *call;
    pk_cb cb;
    void *data;
    long long due;
    int ok;
} deferred[MAX_DEFER];

static void run_deferred(void) {
    long long t = now_ms();
    for (int i = 0; i < MAX_DEFER; i++)
        if (deferred[i].call && deferred[i].due <= t) {
            DBusMessage *c = deferred[i].call;
            deferred[i].call = NULL;
            pkq_put(c);
            deferred[i].cb(c, deferred[i].ok, deferred[i].data);
            dbus_message_unref(c);
        }
}

static int deferred_wait(int limit) {
    long long t = now_ms();
    for (int i = 0; i < MAX_DEFER; i++)
        if (deferred[i].call) {
            long long left = deferred[i].due - t;
            if (left < limit)
                limit = left < 0 ? 0 : (int)left;
        }
    return limit;
}
#else
static void run_deferred(void) {
}
static int deferred_wait(int limit) {
    return limit;
}
#endif

static void pk_done(DBusPendingCall *pc, void *data) {
    struct pk_req *q = data;
    DBusMessage *r = dbus_pending_call_steal_reply(pc);
    int ok = pk_result(r);
    if (r)
        dbus_message_unref(r);
    pkq_put(q->call);
    q->cb(q->call, ok, q->data);
    dbus_message_unref(q->call);
    free(q);
}

static DBusMessage *pk_message(const char *sender, const char *action, int interactive) {
    DBusMessage *q = dbus_message_new_method_call(POLKIT_NAME, "/org/freedesktop/PolicyKit1/Authority", "org.freedesktop.PolicyKit1.Authority",
                                                  "CheckAuthorization");
    It it, st, dict, entry, var, det;
    const char *kind = "system-bus-name", *key = "name", *cancel = "";
    dbus_uint32_t flags = interactive ? 1 : 0;
    dbus_message_iter_init_append(q, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_STRUCT, NULL, &st);
    dbus_message_iter_append_basic(&st, DBUS_TYPE_STRING, &kind);
    dbus_message_iter_open_container(&st, DBUS_TYPE_ARRAY, "{sv}", &dict);
    dbus_message_iter_open_container(&dict, DBUS_TYPE_DICT_ENTRY, NULL, &entry);
    dbus_message_iter_append_basic(&entry, DBUS_TYPE_STRING, &key);
    dbus_message_iter_open_container(&entry, DBUS_TYPE_VARIANT, "s", &var);
    dbus_message_iter_append_basic(&var, DBUS_TYPE_STRING, &sender);
    dbus_message_iter_close_container(&entry, &var);
    dbus_message_iter_close_container(&dict, &entry);
    dbus_message_iter_close_container(&st, &dict);
    dbus_message_iter_close_container(&it, &st);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &action);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{ss}", &det);
    dbus_message_iter_close_container(&it, &det);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_UINT32, &flags);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &cancel);
    return q;
}

/* Calls cb(call, ok, data) once polkit decided whether the sender of `call` may `action`
 * (root always may, as with NetworkManager). */
static void pk_check(DBusMessage *call, const char *action, pk_cb cb, void *data) {
    uid_t uid = 1;
    const char *sender = dbus_message_get_sender(call);
    if (no_polkit || (sender && sender_uid(sender, &uid) == 0 && uid == 0) || !sender) {
        cb(call, 1, data);
        return;
    }
    /* (-1: too many of this caller's questions wait already) */
#ifdef HYDRA_NM_TEST
    int queued = !test_pk || test_pk_delay;
#else
    int queued = 1;
#endif
    if (queued && pkq_take(sender) != 0) {
        logmsg("uid %u: too many requests wait for polkit; %s refused", (unsigned)uid, action);
        cb(call, -1, data);
        return;
    }
#ifdef HYDRA_NM_TEST
    if (test_pk) {
        int yes = test_pk_answer(action);
        logmsg("test polkit: %s for uid %u: %s in %d ms", action, (unsigned)uid, yes ? "yes" : "no", test_pk_delay);
        for (int i = 0; test_pk_delay && i < MAX_DEFER; i++)
            if (!deferred[i].call) {
                deferred[i].call = dbus_message_ref(call);
                deferred[i].cb = cb;
                deferred[i].data = data;
                deferred[i].ok = yes;
                deferred[i].due = now_ms() + test_pk_delay;
                return;
            }
        if (queued)
            pkq_put(call);
        cb(call, yes, data);
        return;
    }
#endif
    /* (with user interaction, as NetworkManager: plasma-nm does not set D-Bus's flag) */
    struct pk_req *r = calloc(1, sizeof *r);
    DBusMessage *q = r ? pk_message(sender, action, 1) : NULL;
    DBusPendingCall *pc = NULL;
    if (!q || !dbus_connection_send_with_reply(bus, q, &pc, 120000) || !pc) {
        if (q)
            dbus_message_unref(q);
        free(r);
        pkq_put(call);
        cb(call, 0, data);
        return;
    }
    dbus_message_unref(q);
    r->call = dbus_message_ref(call);
    r->cb = cb;
    r->data = data;
    dbus_pending_call_set_notify(pc, pk_done, r, NULL);
    dbus_pending_call_unref(pc);
}

static void reply_error(DBusMessage *call, const char *name, const char *text) {
    DBusMessage *r = dbus_message_new_error(call, name, text);
    dbus_connection_send(bus, r, NULL);
    dbus_message_unref(r);
}

/* ---------------------------------------------------------------------------------------
 * connection settings over D-Bus (a{sa{sv}})
 * ------------------------------------------------------------------------------------- */

static int user_name(uid_t uid, char *out, size_t n) {
    struct passwd *pw = getpwuid(uid);
    if (!pw)
        return -1;
    snprintf(out, n, "%s", pw->pw_name);
    return 0;
}

/* w29-p begin: the VPN settings over D-Bus (wireguard, vpn, ipv4 addresses and DNS) */
static void vpn_setting_open(It *top, It *e, It *d, const char *name) {
    dbus_message_iter_open_container(top, DBUS_TYPE_DICT_ENTRY, NULL, e);
    dbus_message_iter_append_basic(e, DBUS_TYPE_STRING, &name);
    dbus_message_iter_open_container(e, DBUS_TYPE_ARRAY, "{sv}", d);
}
static void vpn_setting_close(It *top, It *e, It *d) {
    dbus_message_iter_close_container(e, d);
    dbus_message_iter_close_container(top, e);
}

/* a{ss} (vpn.data, vpn.secrets); with `secrets`, only those the system keeps */
static void put_ass(It *d, const char *k, const char (*keys)[40], const char (*vals)[NMV_VAL], int n) {
    It e, v, a, de;
    dict_entry_open(d, &e, &v, k, "a{ss}");
    dbus_message_iter_open_container(&v, DBUS_TYPE_ARRAY, "{ss}", &a);
    for (int i = 0; i < n; i++) {
        const char *kk = keys[i], *vv = vals[i];
        if (!vv[0] || !nm_utf8_ok((const uint8_t *)vv, (int)strlen(vv)))
            continue;
        dbus_message_iter_open_container(&a, DBUS_TYPE_DICT_ENTRY, NULL, &de);
        dbus_message_iter_append_basic(&de, DBUS_TYPE_STRING, &kk);
        dbus_message_iter_append_basic(&de, DBUS_TYPE_STRING, &vv);
        dbus_message_iter_close_container(&a, &de);
    }
    dbus_message_iter_close_container(&v, &a);
    dict_entry_close(d, &e, &v);
}

/* the items of a list "a,b,c" (as: allowed-ips; aa{sv}: address-data, route-data) */
static int vpn_split(const char *list, char items[][80], int max) {
    int n = 0;
    for (const char *p = list; *p && n < max;) {
        size_t k = strcspn(p, ",");
        snprintf(items[n], 80, "%.*s", (int)k, p);
        if (items[n][0])
            n++;
        p += k + (p[k] == ',');
    }
    return n;
}

/* ipv4's address-data, route-data ({address|dest, prefix}) and dns of a VPN connection */
static void vpn_append_ipv4(It *d, const struct nmconn *c) {
    char items[16][80];
    const char *ptr[16];
    uint32_t pfx[16];
    for (int w = 0; w < 2; w++) {
        int n = vpn_split(w ? c->vpn.routes : c->vpn.addresses, items, 16);
        for (int i = 0; i < n; i++) {
            char *sl = strchr(items[i], '/');
            pfx[i] = sl ? (uint32_t)atoi(sl + 1) : 32;
            if (sl)
                *sl = 0;
            ptr[i] = items[i];
        }
        if (n)
            put_aasv_s(d, w ? "route-data" : "address-data", w ? "dest" : "address", ptr, n, "prefix", pfx);
    }
    int n = vpn_split(c->vpn.dns, items, 16);
    uint32_t dns[16];
    int k = 0;
    for (int i = 0; i < n; i++)
        if (inet_pton(AF_INET, items[i], &dns[k]) == 1)
            k++;
    if (k)
        put_au(d, "dns", dns, k);
}

/* The wireguard or vpn setting of a VPN connection (`secrets`: only its secrets, GetSecrets). */
static void vpn_append(It *top, const struct nmconn *c, int secrets) {
    const struct nmvpn *v = &c->vpn;
    It e, d;
    if (c->type == NMC_WIREGUARD) {
        vpn_setting_open(top, &e, &d, "wireguard");
        if (secrets) {
            if (v->private_key[0])
                put_s(&d, "private-key", v->private_key);
        } else {
            put_u(&d, "private-key-flags", v->private_key_flags);
            if (v->listen_port)
                put_u(&d, "listen-port", v->listen_port);
            if (v->fwmark)
                put_u(&d, "fwmark", v->fwmark);
            if (v->mtu)
                put_u(&d, "mtu", v->mtu);
        }
        It pe, pv, pa, pd;
        dict_entry_open(&d, &pe, &pv, "peers", "aa{sv}");
        dbus_message_iter_open_container(&pv, DBUS_TYPE_ARRAY, "a{sv}", &pa);
        for (int i = 0; i < v->npeers; i++) {
            const struct nmwg_peer *q = &v->peers[i];
            dbus_message_iter_open_container(&pa, DBUS_TYPE_ARRAY, "{sv}", &pd);
            put_s(&pd, "public-key", q->public_key);
            if (secrets) {
                if (q->preshared_key[0])
                    put_s(&pd, "preshared-key", q->preshared_key);
            } else {
                if (q->endpoint[0])
                    put_s(&pd, "endpoint", q->endpoint);
                char items[32][80];
                const char *ptr[32];
                int n = vpn_split(q->allowed_ips, items, 32);
                for (int k = 0; k < n; k++)
                    ptr[k] = items[k];
                put_as(&pd, "allowed-ips", ptr, n);
                if (q->keepalive)
                    put_u(&pd, "persistent-keepalive", q->keepalive);
                put_u(&pd, "preshared-key-flags", q->preshared_key_flags);
            }
            dbus_message_iter_close_container(&pa, &pd);
        }
        dbus_message_iter_close_container(&pv, &pa);
        dict_entry_close(&d, &pe, &pv);
        vpn_setting_close(top, &e, &d);
    } else if (c->type == NMC_VPN) {
        vpn_setting_open(top, &e, &d, "vpn");
        if (secrets)
            put_ass(&d, "secrets", v->skey, v->sval, v->nsec);
        else {
            put_s(&d, "service-type", v->service_type);
            if (v->user_name[0])
                put_s(&d, "user-name", v->user_name);
            put_ass(&d, "data", v->dkey, v->dval, v->ndata);
        }
        vpn_setting_close(top, &e, &d);
    }
}
/* w29-p end */

/* Appends a connection's settings; with `secrets` its psk too (GetSecrets, agents). */
static void append_settings(It *it, int ci, int secrets, const char *psk) {
    const struct nmconn *c = &conns[ci].c;
    It top, e, d;
#define SETTING(name)                                                                                                                      \
    do {                                                                                                                                   \
        const char *nm__ = name;                                                                                                           \
        dbus_message_iter_open_container(&top, DBUS_TYPE_DICT_ENTRY, NULL, &e);                                                           \
        dbus_message_iter_append_basic(&e, DBUS_TYPE_STRING, &nm__);                                                                       \
        dbus_message_iter_open_container(&e, DBUS_TYPE_ARRAY, "{sv}", &d);                                                                 \
    } while (0)
#define END_SETTING()                                                                                                                      \
    do {                                                                                                                                   \
        dbus_message_iter_close_container(&e, &d);                                                                                         \
        dbus_message_iter_close_container(&top, &e);                                                                                       \
    } while (0)
    dbus_message_iter_open_container(it, DBUS_TYPE_ARRAY, "{sa{sv}}", &top);
    if (!secrets) {
        SETTING("connection");
        put_s(&d, "id", c->id);
        put_s(&d, "uuid", c->uuid);
        put_s(&d, "type", conn_type_name(c->type));
        put_b(&d, "autoconnect", c->autoconnect);
        if (c->prio)
            put_i(&d, "autoconnect-priority", c->prio);
        if (c->timestamp)
            put_t(&d, "timestamp", c->timestamp);
        if (c->ifname[0])
            put_s(&d, "interface-name", c->ifname);
        if (c->perm_user[0]) {
            char perm[96];
            snprintf(perm, sizeof perm, "user:%s:", c->perm_user);
            const char *pp[1] = {perm};
            put_as(&d, "permissions", pp, 1);
        }
        END_SETTING();
    }
    if (c->type == NMC_WIFI) {
        if (!secrets) {
            SETTING("802-11-wireless");
            put_ay(&d, "ssid", c->ssid, c->ssid_len);
            put_s(&d, "mode", "infrastructure");
            if (c->hidden)
                put_b(&d, "hidden", 1);
            if (c->key_mgmt[0])
                put_s(&d, "security", "802-11-wireless-security");
            END_SETTING();
        }
        if (c->key_mgmt[0]) {
            SETTING("802-11-wireless-security");
            if (!secrets) {
                put_s(&d, "key-mgmt", c->key_mgmt);
                put_s(&d, "auth-alg", "open");
                put_u(&d, "psk-flags", c->psk_flags);
            } else if (psk && psk[0])
                put_s(&d, "psk", psk);
            END_SETTING();
        }
    } else if (!secrets && c->type == NMC_ETHERNET) { /* w29-p: not for VPNs */
        SETTING("802-3-ethernet");
        END_SETTING();
    }
    if (nm_is_vpn(c->type)) /* w29-p */
        vpn_append(&top, c, secrets);
    if (!secrets) {
        SETTING("ipv4");
        put_s(&d, "method", c->ipv4_method);
        if (nm_is_vpn(c->type)) /* w29-p */
            vpn_append_ipv4(&d, c);
        END_SETTING();
        SETTING("ipv6");
        put_s(&d, "method", c->ipv6_method);
        END_SETTING();
        SETTING("proxy");
        END_SETTING();
    }
    dbus_message_iter_close_container(it, &top);
#undef SETTING
#undef END_SETTING
}

/* What a{sa{sv}} said (only what Hydra uses; `has_*` say what was given). */
struct sin {
    char id[128], uuid[40], type[40], ifname[16], perm_user[64];
    int has_id, has_uuid, has_type, has_autoconnect, autoconnect, has_prio, prio, has_perm, has_ifname;
    uint8_t ssid[NM_SSID_MAX];
    int ssid_len, has_ssid, hidden, has_mode;
    char mode[24];
    char key_mgmt[16], psk[NM_PSK_MAX + 2];
    int has_key_mgmt, has_psk, has_psk_flags, has_sec;
    uint32_t psk_flags;
    char ipv4_method[16], ipv6_method[16];
    int has_v4, has_v6;
    struct nmvpn vpn; /* w29-p: wireguard, vpn, ipv4 addresses and DNS (vh: VH_* given) */
    uint32_t vh;
    char err[200];
};

static void sin_wipe(struct sin *s) {
    nm_wipe(s->psk, sizeof s->psk);
    /* w29-p begin: the VPN secrets */
    nm_wipe(s->vpn.private_key, sizeof s->vpn.private_key);
    for (int i = 0; i < NMV_PEERS; i++)
        nm_wipe(s->vpn.peers[i].preshared_key, sizeof s->vpn.peers[i].preshared_key);
    nm_wipe(s->vpn.sval, sizeof s->vpn.sval);
    /* w29-p end */
}

static int var_string(It *v, char *out, size_t n) {
    if (dbus_message_iter_get_arg_type(v) != DBUS_TYPE_STRING)
        return -1;
    const char *s;
    dbus_message_iter_get_basic(v, &s);
    if (strlen(s) >= n)
        return -1;
    snprintf(out, n, "%s", s);
    return 0;
}

/* w29-p begin: reading the VPN settings (wireguard, vpn, ipv4 addresses and DNS) */
static int vpn_sig(It *v, const char *sig) {
    char *s = dbus_message_iter_get_signature(v);
    int ok = s && !strcmp(s, sig);
    dbus_free(s);
    return ok;
}

static int vpn_list_has(const char *list, const char *item) {
    size_t n = strlen(item);
    for (const char *p = list; *p;) {
        size_t k = strcspn(p, ",");
        if (k == n && !strncmp(p, item, n))
            return 1;
        p += k + (p[k] == ',');
    }
    return 0;
}

/* a{ss} (signature checked) into vpn.data or vpn.secrets; -1 when too many or too long */
static int vpn_read_ass(It *v, struct nmvpn *x, int secrets) {
    It a, e;
    if (secrets)
        x->nsec = 0;
    else
        x->ndata = 0;
    dbus_message_iter_recurse(v, &a);
    while (dbus_message_iter_get_arg_type(&a) == DBUS_TYPE_DICT_ENTRY) {
        const char *k, *val;
        dbus_message_iter_recurse(&a, &e);
        dbus_message_iter_get_basic(&e, &k);
        dbus_message_iter_next(&e);
        dbus_message_iter_get_basic(&e, &val);
        if ((secrets ? nmv_secret_set(x, k, val) : nmv_set(x, k, val)) != 0)
            return -1;
        dbus_message_iter_next(&a);
    }
    return 0;
}

/* aa{sv} (signature checked) of {ak: s, prefix: u} into the list "a/p,..." */
static int vpn_read_addrs(It *v, const char *ak, char *list, size_t cap) {
    It a;
    list[0] = 0;
    dbus_message_iter_recurse(v, &a);
    while (dbus_message_iter_get_arg_type(&a) == DBUS_TYPE_ARRAY) {
        It d;
        char addr[64] = "", item[80];
        uint32_t pfx = 32;
        dbus_message_iter_recurse(&a, &d);
        while (dbus_message_iter_get_arg_type(&d) == DBUS_TYPE_DICT_ENTRY) {
            It pe, pv;
            const char *k;
            dbus_message_iter_recurse(&d, &pe);
            dbus_message_iter_get_basic(&pe, &k);
            dbus_message_iter_next(&pe);
            dbus_message_iter_recurse(&pe, &pv);
            if (!strcmp(k, ak) && var_string(&pv, addr, sizeof addr) != 0)
                return -1;
            if (!strcmp(k, "prefix") && dbus_message_iter_get_arg_type(&pv) == DBUS_TYPE_UINT32)
                dbus_message_iter_get_basic(&pv, &pfx);
            dbus_message_iter_next(&d);
        }
        snprintf(item, sizeof item, "%s/%u", addr, (unsigned)pfx);
        if (addr[0] && nmv_append(list, cap, item) != 0)
            return -1;
        dbus_message_iter_next(&a);
    }
    return 0;
}

/* wireguard.peers (aa{sv}, signature checked) */
static int vpn_read_peers(It *v, struct nmvpn *x) {
    It a;
    memset(x->peers, 0, sizeof x->peers);
    x->npeers = 0;
    dbus_message_iter_recurse(v, &a);
    while (dbus_message_iter_get_arg_type(&a) == DBUS_TYPE_ARRAY) {
        if (x->npeers >= NMV_PEERS)
            return -1;
        struct nmwg_peer *q = &x->peers[x->npeers++];
        It d;
        dbus_message_iter_recurse(&a, &d);
        while (dbus_message_iter_get_arg_type(&d) == DBUS_TYPE_DICT_ENTRY) {
            It pe, pv;
            const char *k;
            dbus_message_iter_recurse(&d, &pe);
            dbus_message_iter_get_basic(&pe, &k);
            dbus_message_iter_next(&pe);
            dbus_message_iter_recurse(&pe, &pv);
            int t = dbus_message_iter_get_arg_type(&pv);
            if ((!strcmp(k, "public-key") && var_string(&pv, q->public_key, sizeof q->public_key) != 0) ||
                (!strcmp(k, "preshared-key") && var_string(&pv, q->preshared_key, sizeof q->preshared_key) != 0) ||
                (!strcmp(k, "endpoint") && var_string(&pv, q->endpoint, sizeof q->endpoint) != 0))
                return -1;
            if (!strcmp(k, "preshared-key-flags") && t == DBUS_TYPE_UINT32)
                dbus_message_iter_get_basic(&pv, &q->preshared_key_flags);
            else if (!strcmp(k, "persistent-keepalive") && t == DBUS_TYPE_UINT32)
                dbus_message_iter_get_basic(&pv, &q->keepalive);
            else if (!strcmp(k, "allowed-ips")) {
                if (!vpn_sig(&pv, "as"))
                    return -1;
                It s;
                dbus_message_iter_recurse(&pv, &s);
                while (dbus_message_iter_get_arg_type(&s) == DBUS_TYPE_STRING) {
                    const char *ip;
                    dbus_message_iter_get_basic(&s, &ip);
                    if (strchr(ip, ',') || nmv_append(q->allowed_ips, sizeof q->allowed_ips, ip) != 0)
                        return -1;
                    dbus_message_iter_next(&s);
                }
            }
            dbus_message_iter_next(&d);
        }
        dbus_message_iter_next(&a);
    }
    return 0;
}

/* One property of setting `setting` for the VPN types; 0 (also when it is not one of
 * theirs), or -1 with s->err. Types are checked before anything is read (review 1, H1). */
static int vpn_parse_prop(struct sin *s, const char *setting, const char *k, It *v) {
    struct nmvpn *x = &s->vpn;
    int t = dbus_message_iter_get_arg_type(v);
#define VPN_ERR(...)                                                                                                                       \
    do {                                                                                                                                   \
        snprintf(s->err, sizeof s->err, __VA_ARGS__);                                                                                     \
        return -1;                                                                                                                         \
    } while (0)
    if (!strcmp(setting, "wireguard")) {
        s->vh |= VH_WG;
        if (!strcmp(k, "private-key")) {
            if (var_string(v, x->private_key, sizeof x->private_key) != 0)
                VPN_ERR("wireguard.private-key: a WireGuard key");
            s->vh |= VH_WGKEY;
        } else if (!strcmp(k, "private-key-flags") && t == DBUS_TYPE_UINT32)
            dbus_message_iter_get_basic(v, &x->private_key_flags);
        else if (!strcmp(k, "listen-port") && t == DBUS_TYPE_UINT32)
            dbus_message_iter_get_basic(v, &x->listen_port);
        else if (!strcmp(k, "fwmark") && t == DBUS_TYPE_UINT32)
            dbus_message_iter_get_basic(v, &x->fwmark);
        else if (!strcmp(k, "mtu") && t == DBUS_TYPE_UINT32)
            dbus_message_iter_get_basic(v, &x->mtu);
        else if (!strcmp(k, "peers")) {
            if (!vpn_sig(v, "aa{sv}") || vpn_read_peers(v, x) != 0)
                VPN_ERR("wireguard.peers: aa{sv}, at most %d peers with WireGuard keys", NMV_PEERS);
            s->vh |= VH_PEERS;
        }
    } else if (!strcmp(setting, "vpn")) {
        s->vh |= VH_VPN;
        if (!strcmp(k, "service-type")) {
            if (var_string(v, x->service_type, sizeof x->service_type) != 0)
                VPN_ERR("vpn.service-type: a string");
            s->vh |= VH_STYPE;
        } else if (!strcmp(k, "user-name")) {
            if (var_string(v, x->user_name, sizeof x->user_name) != 0)
                VPN_ERR("vpn.user-name: a string of up to %d bytes", (int)sizeof x->user_name - 1);
            s->vh |= VH_USER;
        } else if (!strcmp(k, "data") || !strcmp(k, "secrets")) {
            int sec = k[0] == 's';
            if (!vpn_sig(v, "a{ss}") || vpn_read_ass(v, x, sec) != 0)
                VPN_ERR("vpn.%s: a{ss}, at most %d items of up to %d bytes", k, sec ? NMV_SECRETS : NMV_DATA, NMV_VAL - 1);
            s->vh |= sec ? VH_SECRETS : VH_DATA;
        }
    } else if (!strcmp(setting, "ipv4")) {
        if (!strcmp(k, "address-data") || !strcmp(k, "route-data")) {
            int r = k[0] == 'r';
            if (!vpn_sig(v, "aa{sv}") || vpn_read_addrs(v, r ? "dest" : "address", r ? x->routes : x->addresses,
                                                        r ? sizeof x->routes : sizeof x->addresses) != 0)
                VPN_ERR("ipv4.%s: aa{sv} of addresses with prefixes", k);
        } else if (!strcmp(k, "dns") || !strcmp(k, "dns-data")) {
            int au = !strcmp(k, "dns");
            if (!vpn_sig(v, au ? "au" : "as"))
                VPN_ERR("ipv4.%s: %s", k, au ? "au" : "as");
            It a;
            dbus_message_iter_recurse(v, &a);
            while (dbus_message_iter_get_arg_type(&a) != DBUS_TYPE_INVALID) {
                char ip[64] = "";
                if (au) {
                    uint32_t n;
                    dbus_message_iter_get_basic(&a, &n);
                    inet_ntop(AF_INET, &n, ip, sizeof ip);
                } else {
                    const char *d;
                    dbus_message_iter_get_basic(&a, &d);
                    snprintf(ip, sizeof ip, "%s", d);
                }
                if (ip[0] && !vpn_list_has(x->dns, ip) && (strchr(ip, ',') || nmv_append(x->dns, sizeof x->dns, ip) != 0))
                    VPN_ERR("ipv4.%s: too many servers", k);
                dbus_message_iter_next(&a);
            }
        }
    }
#undef VPN_ERR
    return 0;
}

/* Fills/updates VPN connection c from s (after apply_settings' part): an update without
 * secrets keeps the old ones (as NetworkManager); secrets the system does not keep (flags
 * agent-owned or not saved) are dropped. 0, or -1 with err. */
static int vpn_apply(struct nmconn *c, const struct sin *s, int creating, char *err, size_t el) {
    struct nmvpn *v = &c->vpn;
    const struct nmvpn *n = &s->vpn;
    /* (Update replaces the whole connection: nmcli leaves out a cleared interface-name, and
     *  the VPN's name is then its id) */
    if (!creating && s->has_id && !s->has_ifname)
        c->ifname[0] = 0;
    if (c->type == NMC_WIREGUARD && (s->vh & VH_WG)) {
        if (s->vh & VH_WGKEY)
            snprintf(v->private_key, sizeof v->private_key, "%s", n->private_key);
        v->private_key_flags = n->private_key_flags;
        v->listen_port = n->listen_port;
        v->fwmark = n->fwmark;
        v->mtu = n->mtu;
        if (s->vh & VH_PEERS) {
            static struct nmwg_peer old[NMV_PEERS];
            int no = v->npeers;
            memcpy(old, v->peers, sizeof old);
            memcpy(v->peers, n->peers, sizeof v->peers);
            v->npeers = n->npeers;
            for (int i = 0; i < v->npeers; i++)
                for (int j = 0; j < no && !v->peers[i].preshared_key[0] && !v->peers[i].preshared_key_flags; j++)
                    if (!strcmp(old[j].public_key, v->peers[i].public_key))
                        snprintf(v->peers[i].preshared_key, sizeof v->peers[i].preshared_key, "%s", old[j].preshared_key);
            nm_wipe(old, sizeof old);
        }
    } else if (c->type == NMC_VPN && (s->vh & VH_VPN)) {
        if (s->vh & VH_STYPE)
            snprintf(v->service_type, sizeof v->service_type, "%s", n->service_type);
        if (s->vh & VH_USER)
            snprintf(v->user_name, sizeof v->user_name, "%s", n->user_name);
        if (s->vh & VH_DATA) {
            v->ndata = n->ndata;
            memcpy(v->dkey, n->dkey, sizeof v->dkey);
            memcpy(v->dval, n->dval, sizeof v->dval);
        }
        if (s->vh & VH_SECRETS) {
            nm_wipe(v->sval, sizeof v->sval);
            v->nsec = n->nsec;
            memcpy(v->skey, n->skey, sizeof v->skey);
            memcpy(v->sval, n->sval, sizeof v->sval);
        }
    }
    if ((v->private_key_flags & (NM_SECRET_AGENT_OWNED | NM_SECRET_NOT_SAVED)))
        nm_wipe(v->private_key, sizeof v->private_key);
    for (int i = 0; i < v->npeers; i++)
        if (v->peers[i].preshared_key_flags & (NM_SECRET_AGENT_OWNED | NM_SECRET_NOT_SAVED))
            nm_wipe(v->peers[i].preshared_key, sizeof v->peers[i].preshared_key);
    for (int i = 0; i < v->nsec; i++)
        if (nmv_secret_flags(v, v->skey[i]) & (NM_SECRET_AGENT_OWNED | NM_SECRET_NOT_SAVED))
            nm_wipe(v->sval[i], sizeof v->sval[i]);
    if (s->has_v4 || creating) {
        snprintf(v->addresses, sizeof v->addresses, "%s", n->addresses);
        snprintf(v->dns, sizeof v->dns, "%s", n->dns);
        snprintf(v->routes, sizeof v->routes, "%s", n->routes);
    }
    /* (IPv6 addresses are not kept: Hydra drops IPv6 on tunnels, docs/vpn.md) */
    if (!strcmp(c->ipv6_method, "manual"))
        snprintf(c->ipv6_method, sizeof c->ipv6_method, "ignore");
    if (c->type == NMC_WIREGUARD) {
        if (strcmp(c->ipv4_method, "manual") && strcmp(c->ipv4_method, "auto") && strcmp(c->ipv4_method, "disabled")) {
            snprintf(err, el, "ipv4.method '%s' is not supported for WireGuard (manual, disabled)", c->ipv4_method);
            return -1;
        }
        if (!strcmp(c->ipv4_method, "manual") && !v->addresses[0]) {
            snprintf(err, el, "ipv4.method manual needs an address (ipv4.address-data)");
            return -1;
        }
    } else if (strcmp(c->ipv4_method, "auto") && strcmp(c->ipv4_method, "disabled")) {
        snprintf(err, el, "ipv4.method '%s': an OpenVPN connection takes its addresses from the server (auto)", c->ipv4_method);
        return -1;
    }
    if (creating && !(s->has_id && s->id[0]))
        snprintf(c->id, sizeof c->id, "%s", c->ifname[0] ? c->ifname : "VPN connection");
    return nm_vpn_check(c, err, el);
}
/* w29-p end */

/* Parses a{sa{sv}} at `it`; 0, or -1 with s->err. */
static int parse_settings(It *it, struct sin *s) {
    memset(s, 0, sizeof *s);
    if (dbus_message_iter_get_arg_type(it) != DBUS_TYPE_ARRAY) {
        snprintf(s->err, sizeof s->err, "settings must be a{sa{sv}}");
        return -1;
    }
    /* (every type checked before it is read: a wrong one is an error, never a crash;
     * review 1, H1) */
    if (dbus_message_iter_get_element_type(it) != DBUS_TYPE_DICT_ENTRY) {
        snprintf(s->err, sizeof s->err, "settings must be a{sa{sv}}");
        return -1;
    }
    It top;
    dbus_message_iter_recurse(it, &top);
    while (dbus_message_iter_get_arg_type(&top) == DBUS_TYPE_DICT_ENTRY) {
        It e, d;
        const char *setting;
        dbus_message_iter_recurse(&top, &e);
        if (dbus_message_iter_get_arg_type(&e) != DBUS_TYPE_STRING) {
            snprintf(s->err, sizeof s->err, "settings must be a{sa{sv}}");
            return -1;
        }
        dbus_message_iter_get_basic(&e, &setting);
        dbus_message_iter_next(&e);
        if (dbus_message_iter_get_arg_type(&e) != DBUS_TYPE_ARRAY || dbus_message_iter_get_element_type(&e) != DBUS_TYPE_DICT_ENTRY) {
            snprintf(s->err, sizeof s->err, "settings must be a{sa{sv}}");
            return -1;
        }
        dbus_message_iter_recurse(&e, &d);
        while (dbus_message_iter_get_arg_type(&d) == DBUS_TYPE_DICT_ENTRY) {
            It pe, v;
            const char *k;
            dbus_message_iter_recurse(&d, &pe);
            if (dbus_message_iter_get_arg_type(&pe) != DBUS_TYPE_STRING) {
                snprintf(s->err, sizeof s->err, "settings must be a{sa{sv}}");
                return -1;
            }
            dbus_message_iter_get_basic(&pe, &k);
            dbus_message_iter_next(&pe);
            if (dbus_message_iter_get_arg_type(&pe) != DBUS_TYPE_VARIANT) {
                snprintf(s->err, sizeof s->err, "settings must be a{sa{sv}}");
                return -1;
            }
            dbus_message_iter_recurse(&pe, &v);
            int t = dbus_message_iter_get_arg_type(&v);
            /* w29-p begin: VPN settings (wireguard, vpn, ipv4 addresses and DNS) */
            if (vpn_parse_prop(s, setting, k, &v) != 0)
                return -1;
            /* w29-p end */
            if (!strcmp(setting, "connection")) {
                if (!strcmp(k, "id") && var_string(&v, s->id, sizeof s->id) == 0)
                    s->has_id = 1;
                else if (!strcmp(k, "uuid") && var_string(&v, s->uuid, sizeof s->uuid) == 0)
                    s->has_uuid = 1;
                else if (!strcmp(k, "type") && var_string(&v, s->type, sizeof s->type) == 0)
                    s->has_type = 1;
                else if (!strcmp(k, "interface-name") && var_string(&v, s->ifname, sizeof s->ifname) == 0)
                    s->has_ifname = 1;
                else if (!strcmp(k, "autoconnect") && t == DBUS_TYPE_BOOLEAN) {
                    dbus_bool_t b;
                    dbus_message_iter_get_basic(&v, &b);
                    s->autoconnect = b;
                    s->has_autoconnect = 1;
                } else if (!strcmp(k, "autoconnect-priority") && t == DBUS_TYPE_INT32) {
                    dbus_int32_t p;
                    dbus_message_iter_get_basic(&v, &p);
                    s->prio = p;
                    s->has_prio = 1;
                } else if (!strcmp(k, "permissions") && t == DBUS_TYPE_ARRAY) {
                    It a;
                    if (dbus_message_iter_get_element_type(&v) != DBUS_TYPE_STRING) {
                        snprintf(s->err, sizeof s->err, "connection.permissions must be as");
                        return -1;
                    }
                    dbus_message_iter_recurse(&v, &a);
                    s->has_perm = 1;
                    if (dbus_message_iter_get_arg_type(&a) == DBUS_TYPE_STRING) {
                        const char *p;
                        dbus_message_iter_get_basic(&a, &p);
                        if (!strncmp(p, "user:", 5)) {
                            size_t n = strcspn(p + 5, ":");
                            if (n >= sizeof s->perm_user) {
                                snprintf(s->err, sizeof s->err, "connection.permissions: user name too long");
                                return -1;
                            }
                            memcpy(s->perm_user, p + 5, n);
                            s->perm_user[n] = 0;
                        } else {
                            snprintf(s->err, sizeof s->err, "connection.permissions: only \"user:NAME:\" is supported");
                            return -1;
                        }
                        dbus_message_iter_next(&a);
                        if (dbus_message_iter_get_arg_type(&a) != DBUS_TYPE_INVALID) {
                            snprintf(s->err, sizeof s->err, "connection.permissions: Hydra's connections have one user");
                            return -1;
                        }
                    }
                }
            } else if (!strcmp(setting, "802-11-wireless")) {
                if (!strcmp(k, "ssid") && t == DBUS_TYPE_ARRAY) {
                    It a;
                    const uint8_t *b;
                    int n = 0;
                    dbus_message_iter_recurse(&v, &a);
                    if (dbus_message_iter_get_element_type(&v) != DBUS_TYPE_BYTE) {
                        snprintf(s->err, sizeof s->err, "802-11-wireless.ssid must be ay");
                        return -1;
                    }
                    {
                        dbus_message_iter_get_fixed_array(&a, &b, &n);
                        if (n >= 1 && n <= NM_SSID_MAX) {
                            memcpy(s->ssid, b, (size_t)n);
                            s->ssid_len = n;
                            s->has_ssid = 1;
                        } else {
                            snprintf(s->err, sizeof s->err, "802-11-wireless.ssid: 1 to 32 bytes");
                            return -1;
                        }
                    }
                } else if (!strcmp(k, "mode") && var_string(&v, s->mode, sizeof s->mode) == 0)
                    s->has_mode = 1;
                else if (!strcmp(k, "hidden") && t == DBUS_TYPE_BOOLEAN) {
                    dbus_bool_t b;
                    dbus_message_iter_get_basic(&v, &b);
                    s->hidden = b;
                }
            } else if (!strcmp(setting, "802-11-wireless-security")) {
                s->has_sec = 1;
                if (!strcmp(k, "key-mgmt") && var_string(&v, s->key_mgmt, sizeof s->key_mgmt) == 0)
                    s->has_key_mgmt = 1;
                else if (!strcmp(k, "psk") && t == DBUS_TYPE_STRING) {
                    if (var_string(&v, s->psk, sizeof s->psk) == 0)
                        s->has_psk = 1;
                    else {
                        snprintf(s->err, sizeof s->err, "802-11-wireless-security.psk: 8 to 63 characters, or 64 hex digits");
                        return -1;
                    }
                } else if (!strcmp(k, "psk-flags") && t == DBUS_TYPE_UINT32) {
                    dbus_message_iter_get_basic(&v, &s->psk_flags);
                    s->has_psk_flags = 1;
                }
            } else if (!strcmp(setting, "ipv4")) {
                if (!strcmp(k, "method") && var_string(&v, s->ipv4_method, sizeof s->ipv4_method) == 0)
                    s->has_v4 = 1;
            } else if (!strcmp(setting, "ipv6")) {
                if (!strcmp(k, "method") && var_string(&v, s->ipv6_method, sizeof s->ipv6_method) == 0)
                    s->has_v6 = 1;
            }
            dbus_message_iter_next(&d);
        }
        dbus_message_iter_next(&top);
    }
    /* (values that name files or go into keyfiles as they are: review 1, H2) */
    if (s->has_uuid && !nm_uuid_ok(s->uuid)) {
        snprintf(s->err, sizeof s->err, "connection.uuid is not a UUID");
        return -1;
    }
    if ((s->has_ifname && s->ifname[0] && !nm_word_ok(s->ifname)) || (s->perm_user[0] && !nm_word_ok(s->perm_user)) ||
        (s->has_v4 && !nm_word_ok(s->ipv4_method)) || (s->has_v6 && !nm_word_ok(s->ipv6_method)) ||
        (s->has_key_mgmt && s->key_mgmt[0] && !nm_word_ok(s->key_mgmt))) {
        snprintf(s->err, sizeof s->err, "interface-name, permissions, key-mgmt and method take only A-Z a-z 0-9 . _ -");
        return -1;
    }
    if (s->has_mode && strcmp(s->mode, "infrastructure") != 0) {
        snprintf(s->err, sizeof s->err, "Wi-Fi mode '%s' is not supported on Hydra (only infrastructure)", s->mode);
        return -1;
    }
    if (s->has_psk && s->psk[0] && !nm_psk_ok(s->psk)) {
        snprintf(s->err, sizeof s->err, "802-11-wireless-security.psk: 8 to 63 characters, or 64 hex digits");
        return -1;
    }
    if (s->has_v4 && strcmp(s->ipv4_method, "auto") != 0 && strcmp(s->ipv4_method, "disabled") != 0 &&
        !nm_vpn_type(s->type)) { /* w29-p: a VPN's are checked in vpn_apply */
        snprintf(s->err, sizeof s->err, "ipv4.method '%s' is not supported on Hydra (only auto: net-server's DHCP)", s->ipv4_method);
        return -1;
    }
    return 0;
}

/* Fills/updates connection `c` from `s` (missing fields from `apx`, an access point index,
 * or kept as they are); 0, or -1 with `err`. */
static int apply_settings(struct nmconn *c, const struct sin *s, int apx, int creating, char *err, size_t errlen) {
    if (s->has_type) {
        if (!strcmp(s->type, "802-11-wireless") || !strcmp(s->type, "wifi"))
            c->type = NMC_WIFI;
        else if (!strcmp(s->type, "802-3-ethernet") || !strcmp(s->type, "ethernet"))
            c->type = NMC_ETHERNET;
        else if (nm_vpn_type(s->type)) /* w29-p: wireguard, vpn */
            c->type = nm_vpn_type(s->type);
        else {
            snprintf(err, errlen, "connection type '%s' is not supported on Hydra", s->type);
            return -1;
        }
    } else if (creating && (s->has_ssid || apx >= 0))
        c->type = NMC_WIFI;
    if (!c->type) {
        snprintf(err, errlen, "connection.type is missing");
        return -1;
    }
    if (s->has_ssid) {
        /* (as NetworkManager's complete_connection: the access point named must be this
         * network) */
        if (creating && apx >= 0 && !ssid_eq(s->ssid, s->ssid_len, aps[apx].ssid, aps[apx].ssid_len)) {
            snprintf(err, errlen, "802-11-wireless.ssid is not the SSID of the access point given (specific_object)");
            return -1;
        }
        memcpy(c->ssid, s->ssid, (size_t)s->ssid_len);
        c->ssid_len = s->ssid_len;
    } else if (creating && apx >= 0 && aps[apx].ssid_len > 0) {
        /* (AddAndActivateConnection with an access point and no SSID: the AP's, as NM) */
        memcpy(c->ssid, aps[apx].ssid, (size_t)aps[apx].ssid_len);
        c->ssid_len = aps[apx].ssid_len;
    }
    if (c->type == NMC_WIFI && c->ssid_len <= 0) {
        snprintf(err, errlen, "802-11-wireless.ssid is missing");
        return -1;
    }
    c->hidden = s->hidden ? 1 : c->hidden;
    if (s->has_id && s->id[0])
        snprintf(c->id, sizeof c->id, "%s", s->id);
    else if (creating) {
        if (c->type == NMC_WIFI)
            nm_ssid_name(c->ssid, c->ssid_len, c->id, sizeof c->id);
        else
            snprintf(c->id, sizeof c->id, "Wired connection");
    }
    if (s->has_uuid && creating) {
        char u[40];
        snprintf(u, sizeof u, "%s", s->uuid);
        if (!nm_uuid_ok(u)) {
            snprintf(err, errlen, "connection.uuid is not a UUID");
            return -1;
        }
        snprintf(c->uuid, sizeof c->uuid, "%s", u);
    } else if (creating)
        new_uuid(c->uuid);
    if (s->has_autoconnect)
        c->autoconnect = s->autoconnect;
    if (s->has_prio)
        c->prio = s->prio;
    if (s->has_ifname)
        snprintf(c->ifname, sizeof c->ifname, "%s", s->ifname);
    if (s->has_perm)
        snprintf(c->perm_user, sizeof c->perm_user, "%s", s->perm_user);
    if (c->type == NMC_WIFI) {
        if (s->has_key_mgmt) {
            /* wpa-psk, and sae once the driver's caps have it (wave 24) */
            const char *why = s->key_mgmt[0] ? nm_key_mgmt_check(s->key_mgmt, wi.caps) : "802-11-wireless-security.key-mgmt is empty";
            if (why) {
                snprintf(err, errlen, "key-mgmt '%s': %s", s->key_mgmt, why);
                return -1;
            }
            snprintf(c->key_mgmt, sizeof c->key_mgmt, "%s", s->key_mgmt);
        } else if (creating && apx >= 0) {
            const char *why;
            const char *km = nm_key_mgmt_for(aps[apx].flags, aps[apx].wpa, aps[apx].rsn, wi.caps, &why);
            if (!km) {
                snprintf(err, errlen, "%s", why);
                return -1;
            }
            snprintf(c->key_mgmt, sizeof c->key_mgmt, "%s", km);
        } else if (!s->has_sec && !creating) {
            /* (an update without the security setting: an open network) */
            c->key_mgmt[0] = 0;
        }
        if (s->has_psk_flags)
            c->psk_flags = s->psk_flags;
        if (s->has_psk) {
            snprintf(c->psk, sizeof c->psk, "%s", s->psk);
        }
    }
    if (s->has_v4)
        snprintf(c->ipv4_method, sizeof c->ipv4_method, "%s", s->ipv4_method);
    if (s->has_v6)
        snprintf(c->ipv6_method, sizeof c->ipv6_method, "%s", s->ipv6_method);
    if (nm_is_vpn(c->type) && vpn_apply(c, s, creating, err, errlen) != 0) /* w29-p */
        return -1;
    if (!nm_utf8_ok((const uint8_t *)c->id, (int)strlen(c->id)))
        snprintf(c->id, sizeof c->id, "%s", c->uuid);
    if (!nmc_words_ok(c)) {
        snprintf(err, errlen, "interface-name, permissions, key-mgmt and method take only A-Z a-z 0-9 . _ -");
        return -1;
    }
    return 0;
}

/* ---------------------------------------------------------------------------------------
 * secret agents
 * ------------------------------------------------------------------------------------- */

/* Whether agent g may get (and give) the passphrase of activation a's connection: a user's
 * connection only its user's agents; one for every user root's agents and the agents of the
 * user who activated it (who passed polkit's network-control), never someone else's
 * (review 1, M1). */
static int agent_may(int g, int ci, int has_req, uid_t req_uid) {
    if (!agents[g].used)
        return 0;
    if (conns[ci].c.perm_user[0]) {
        char n[64];
        return user_name(agents[g].uid, n, sizeof n) == 0 && !strcmp(n, conns[ci].c.perm_user);
    }
    return agents[g].uid == 0 || (has_req && agents[g].uid == req_uid);
}

/* the first agent from `start` for activation a */
static int agent_for(int a, int start) {
    for (int i = start; i < MAX_AGENT; i++)
        if (agent_may(i, acts[a].conn, acts[a].has_req, acts[a].req_uid))
            return i;
    return -1;
}

/* whether an autoconnect of connection ci (nobody asked for it) has an agent to ask */
static int conn_has_agent(int ci) {
    for (int i = 0; i < MAX_AGENT; i++)
        if (agent_may(i, ci, 0, 0))
            return 1;
    return 0;
}

static void activation_failed(int a, uint32_t dev_reason, uint32_t ac_reason, const char *why);
static void start_connect(int a);

struct sec_req {
    int act_id;
    int agent;
};

static int act_by_id(int id) {
    for (int a = 0; a < MAX_ACT; a++)
        if (acts[a].used && acts[a].id == id)
            return a;
    return -1;
}

static void ask_agent(int a, int from);

static void secrets_reply(DBusPendingCall *pc, void *data) {
    struct sec_req *q = data;
    DBusMessage *r = dbus_pending_call_steal_reply(pc);
    int a = act_by_id(q->act_id);
    char psk[NM_PSK_MAX + 2] = "";
    int got = 0;
    if (r && dbus_message_get_type(r) == DBUS_MESSAGE_TYPE_METHOD_RETURN) {
        It it;
        struct sin s;
        if (dbus_message_has_signature(r, "a{sa{sv}}") && dbus_message_iter_init(r, &it) && parse_settings(&it, &s) == 0 && s.has_psk &&
            nm_psk_ok(s.psk)) {
            snprintf(psk, sizeof psk, "%s", s.psk);
            got = 1;
        }
        sin_wipe(&s);
    }
    const char *ename = r && dbus_message_get_type(r) == DBUS_MESSAGE_TYPE_ERROR ? dbus_message_get_error_name(r) : NULL;
    if (r)
        dbus_message_unref(r);
    if (a >= 0 && acts[a].asking && acts[a].asked_agent == q->agent) {
        acts[a].asking = 0;
        if (got) {
            int ci = acts[a].conn;
            logmsg("%s: a passphrase came from the secret agent", conns[ci].c.id);
            snprintf(acts[a].psk, sizeof acts[a].psk, "%s", psk);
            /* the new passphrase for a connection whose secret the system keeps: kept for
             * a user's connection (its owner's agent) or from root's agent; a user's answer
             * for every user's connection is used for this activation only (review 1, M1) */
            if (conns[ci].c.psk_flags == 0 && !(conns[ci].flags & (CF_EXTERNAL | CF_GENERATED)) &&
                (conns[ci].c.perm_user[0] || acts[a].asked_uid == 0)) {
                snprintf(conns[ci].c.psk, sizeof conns[ci].c.psk, "%s", psk);
                acts[a].save_to_agent = 0;
            }
            start_connect(a);
        } else if (ename && strstr(ename, "UserCanceled")) {
            activation_failed(a, NM_REASON_NO_SECRETS, NM_AC_REASON_NO_SECRETS, "the password dialog was cancelled");
        } else {
            vlog("agent %d gave no passphrase (%s)", q->agent, ename ? ename : "none in its answer");
            ask_agent(a, q->agent + 1);
        }
    }
    nm_wipe(psk, sizeof psk);
    free(q);
}

/* Asks the next agent (from index `from`) for the activation's passphrase. */
static void ask_agent(int a, int from) {
    int ci = acts[a].conn;
    int g = agent_for(a, from);
    if (g < 0) {
        activation_failed(a, NM_REASON_NO_SECRETS, NM_AC_REASON_NO_SECRETS,
                          from ? "no secret agent gave a passphrase" : "a passphrase is needed and no secret agent (password dialog) is registered");
        return;
    }
    DBusMessage *m = dbus_message_new_method_call(agents[g].sender, AGENT_PATH, AGENT_IFACE, "GetSecrets");
    It it, hints;
    dbus_message_iter_init_append(m, &it);
    append_settings(&it, ci, 0, NULL);
    char cp[80];
    conn_path(ci, cp, sizeof cp);
    const char *cpp = cp, *setting = "802-11-wireless-security";
    dbus_message_iter_append_basic(&it, DBUS_TYPE_OBJECT_PATH, &cpp);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &setting);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "s", &hints);
    dbus_message_iter_close_container(&it, &hints);
    dbus_uint32_t flags = NM_GETSECRETS_ALLOW_INTERACTION | (acts[a].asked_new ? NM_GETSECRETS_REQUEST_NEW : 0);
    dbus_message_iter_append_basic(&it, DBUS_TYPE_UINT32, &flags);
    DBusPendingCall *pc = NULL;
    if (!dbus_connection_send_with_reply(bus, m, &pc, 180000) || !pc) {
        dbus_message_unref(m);
        ask_agent(a, g + 1);
        return;
    }
    dbus_message_unref(m);
    struct sec_req *q = calloc(1, sizeof *q);
    if (!q) {
        dbus_pending_call_cancel(pc);
        dbus_pending_call_unref(pc);
        activation_failed(a, NM_REASON_NO_SECRETS, NM_AC_REASON_NO_SECRETS, "out of memory");
        return;
    }
    q->act_id = acts[a].id;
    q->agent = g;
    acts[a].asking = 1;
    acts[a].asked_agent = g;
    acts[a].asked_uid = agents[g].uid;
    devs[acts[a].dev].state = NM_DEVICE_STATE_NEED_AUTH;
    devs[acts[a].dev].reason = NM_REASON_NONE;
    logmsg("%s: asking the secret agent %s of uid %u for the passphrase%s", conns[ci].c.id, agents[g].ident, (unsigned)agents[g].uid,
           acts[a].asked_new ? " (the access point refused the last one)" : "");
    dbus_pending_call_set_notify(pc, secrets_reply, q, NULL);
    dbus_pending_call_unref(pc);
}

/* The owner's agent keeps an agent-owned passphrase (KWallet), after a working connect. */
static void save_to_agent(int a) {
    int ci = acts[a].conn;
    int g = agent_for(a, 0);
    if (g < 0 || !acts[a].psk[0])
        return;
    DBusMessage *m = dbus_message_new_method_call(agents[g].sender, AGENT_PATH, AGENT_IFACE, "SaveSecrets");
    It it, top;
    dbus_message_iter_init_append(m, &it);
    /* (the settings and the secret in one dict: write both into one a{sa{sv}}) */
    DBusMessage *tmp = dbus_message_new_signal("/", "x.y", "z");
    It ti;
    dbus_message_iter_init_append(tmp, &ti);
    append_settings(&ti, ci, 0, NULL);
    dbus_message_unref(tmp);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sa{sv}}", &top);
    {
        It e, d;
        const char *n1 = "connection", *n2 = "802-11-wireless", *n3 = "802-11-wireless-security";
        const struct nmconn *c = &conns[ci].c;
        dbus_message_iter_open_container(&top, DBUS_TYPE_DICT_ENTRY, NULL, &e);
        dbus_message_iter_append_basic(&e, DBUS_TYPE_STRING, &n1);
        dbus_message_iter_open_container(&e, DBUS_TYPE_ARRAY, "{sv}", &d);
        put_s(&d, "id", c->id);
        put_s(&d, "uuid", c->uuid);
        put_s(&d, "type", "802-11-wireless");
        dbus_message_iter_close_container(&e, &d);
        dbus_message_iter_close_container(&top, &e);
        dbus_message_iter_open_container(&top, DBUS_TYPE_DICT_ENTRY, NULL, &e);
        dbus_message_iter_append_basic(&e, DBUS_TYPE_STRING, &n2);
        dbus_message_iter_open_container(&e, DBUS_TYPE_ARRAY, "{sv}", &d);
        put_ay(&d, "ssid", c->ssid, c->ssid_len);
        dbus_message_iter_close_container(&e, &d);
        dbus_message_iter_close_container(&top, &e);
        dbus_message_iter_open_container(&top, DBUS_TYPE_DICT_ENTRY, NULL, &e);
        dbus_message_iter_append_basic(&e, DBUS_TYPE_STRING, &n3);
        dbus_message_iter_open_container(&e, DBUS_TYPE_ARRAY, "{sv}", &d);
        put_s(&d, "key-mgmt", c->key_mgmt);
        put_u(&d, "psk-flags", c->psk_flags);
        put_s(&d, "psk", acts[a].psk);
        dbus_message_iter_close_container(&e, &d);
        dbus_message_iter_close_container(&top, &e);
    }
    dbus_message_iter_close_container(&it, &top);
    char cp[80];
    conn_path(ci, cp, sizeof cp);
    const char *cpp = cp;
    dbus_message_iter_append_basic(&it, DBUS_TYPE_OBJECT_PATH, &cpp);
    dbus_message_set_no_reply(m, TRUE);
    dbus_connection_send(bus, m, NULL);
    dbus_message_unref(m);
    vlog("%s: passphrase handed to the owner's agent to keep", conns[ci].c.id);
}

/* ---------------------------------------------------------------------------------------
 * activations
 * ------------------------------------------------------------------------------------- */

static int act_new(int ci, int dv, int apx) {
    for (int a = 0; a < MAX_ACT; a++)
        if (!acts[a].used) {
            memset(&acts[a], 0, sizeof acts[a]);
            acts[a].used = 1;
            acts[a].id = next_act_id++;
            acts[a].conn = ci;
            acts[a].dev = dv;
            acts[a].ap_id = apx >= 0 && aps[apx].used ? aps[apx].id : 0;
            acts[a].state = NM_AC_STATE_ACTIVATING;
            acts[a].started = now_ms();
            return a;
        }
    return -1;
}

static void act_end(int a, uint32_t reason) {
    int dv = acts[a].dev;
    acts[a].state = NM_AC_STATE_DEACTIVATED;
    acts[a].reason = reason;
    if (dv >= 0 && devs[dv].ac == a) /* w29-p: dev -1, a VPN */
        devs[dv].ac = -1;
    int ci = acts[a].conn;
    /* (told first: the object goes at the next announce) */
    announce();
    act_free(a);
    if (conns[ci].used && (conns[ci].flags & CF_EXTERNAL)) {
        int still = 0;
        for (int k = 0; k < MAX_ACT; k++)
            if (acts[k].used && acts[k].conn == ci)
                still = 1;
        if (!still)
            conn_free(ci);
    }
}

static void activation_failed(int a, uint32_t dev_reason, uint32_t ac_reason, const char *why) {
    int dv = acts[a].dev, ci = acts[a].conn;
    logmsg("%s: activation failed: %s", conns[ci].c.id, why);
    devs[dv].state = NM_DEVICE_STATE_FAILED;
    devs[dv].reason = dev_reason;
    announce();
    if (devs[dv].type == NM_DEVICE_TYPE_WIFI && acts[a].sent)
        wifi_req('D', NULL, 0, NULL, NULL, 0);
    conns[ci].blocked_until = now_ms() + 300000;
    act_end(a, ac_reason);
    devs[dv].state = NM_DEVICE_STATE_DISCONNECTED;
}

/* Sends the connect request (the passphrase if one is known). */
static void start_connect(int a) {
    struct conn *c = &conns[acts[a].conn];
    const char *pass = acts[a].psk[0] ? acts[a].psk : c->c.psk[0] ? c->c.psk : NULL;
    if (c->c.key_mgmt[0] && !pass) {
        ask_agent(a, 0);
        return;
    }
    char name[140];
    nm_ssid_name(c->c.ssid, c->c.ssid_len, name, sizeof name);
    int r = wifi_req('J', c->c.ssid, c->c.ssid_len, pass, NULL, 0);
    if (r < 0) {
        char why[160];
        snprintf(why, sizeof why, "the Wi-Fi driver refused to join %s: %s", name, strerror(-r));
        activation_failed(a, r == -ENODEV ? NM_REASON_REMOVED : NM_REASON_SUPPLICANT_FAILED, NM_AC_REASON_DEVICE_DISCONNECTED, why);
        return;
    }
    /* (the driver chooses the method itself from the network: SAE first on a transition
     * network when it can, PSK otherwise; "connected" logs what it used, akm=) */
    logmsg("joining %s (key-mgmt %s%s)", name, c->c.key_mgmt[0] ? c->c.key_mgmt : "none: open", pass ? ", with a password" : "");
    acts[a].sent = 1;
    acts[a].started = now_ms();
    devs[acts[a].dev].state = NM_DEVICE_STATE_PREPARE;
    devs[acts[a].dev].reason = NM_REASON_NONE;
    last_info = 0;
}

/* Starts connection ci on device dv (an access point apx, or -1). The active connection's
 * index, or -1 with `err`. */
/* `req`: the uid of the caller who asked for it (NULL: autoconnect), whose agent may be asked */
static int activate(int ci, int dv, int apx, const char *psk, const uid_t *req, char *err, size_t errlen) {
    struct conn *c = &conns[ci];
    if (devs[dv].type == NM_DEVICE_TYPE_ETHERNET) {
        if (devs[dv].ac >= 0 && acts[devs[dv].ac].conn == ci)
            return devs[dv].ac;
        snprintf(err, errlen, "%s: wired cards are run by Hydra's net-server (DHCP, always on); another wired connection cannot be chosen",
                 devs[dv].iface);
        return -1;
    }
    if (!wireless_enabled) {
        snprintf(err, errlen, "Wi-Fi is switched off");
        return -1;
    }
    const char *why = nm_key_mgmt_check(c->c.key_mgmt, wi.caps);
    if (why) {
        snprintf(err, errlen, "%s: %s", c->c.id, why);
        return -1;
    }
    /* the access point (SpecificObject): the one asked for if it is this network, else the
     * strongest heard with the connection's SSID */
    if (apx >= 0 && (!aps[apx].used || aps[apx].dev != dv || !ssid_eq(aps[apx].ssid, aps[apx].ssid_len, c->c.ssid, c->c.ssid_len)))
        apx = -1;
    if (apx < 0)
        for (int k = 0; k < MAX_AP; k++)
            if (aps[k].used && aps[k].dev == dv && ssid_eq(aps[k].ssid, aps[k].ssid_len, c->c.ssid, c->c.ssid_len) &&
                (apx < 0 || aps[k].signal > aps[apx].signal))
                apx = k;
    if (devs[dv].ac >= 0) {
        int old = devs[dv].ac;
        if (acts[old].conn == ci && acts[old].state == NM_AC_STATE_ACTIVATED && !psk)
            return old;
        act_end(old, NM_AC_REASON_USER_DISCONNECTED);
    }
    int a = act_new(ci, dv, apx);
    if (a < 0) {
        snprintf(err, errlen, "too many active connections");
        return -1;
    }
    devs[dv].ac = a;
    acts[a].has_req = req != NULL;
    acts[a].req_uid = req ? *req : 0;
    c->user_blocked = 0;
    c->blocked_until = 0;
    if (psk)
        snprintf(acts[a].psk, sizeof acts[a].psk, "%s", psk);
    acts[a].save_to_agent = psk && psk[0] && (c->c.psk_flags & NM_SECRET_AGENT_OWNED);
    devs[dv].state = NM_DEVICE_STATE_PREPARE;
    devs[dv].reason = NM_REASON_NONE;
    start_connect(a);
    return acts[a].used ? a : -1;
}

/* ---------------------------------------------------------------------------------------
 * w29-p begin: VPN activations (WireGuard, OpenVPN) through hydra-vpn (docs/vpn.md)
 *
 * A VPN's active connection has no device (dev -1). hydra-nm (root) writes the tunnel's
 * configuration (nmvpn.h: nm_wg_conf, nm_ovpn_conf) into a file of a fresh directory under
 * VPN_RUN and runs hydra-vpn's steps one after the other as child processes, watched from
 * the main loop (vpn_poll; hydra-vpn may take a minute):
 *   WireGuard: hydra-vpn wg import DIR/nm-NAME.conf; hydra-vpn wg up nm-NAME
 *   OpenVPN:   hydra-vpn openvpn import DIR/nm-NAME.ovpn; [printf 'USER\nPASS\n' |
 *              hydra-vpn openvpn credentials nm-NAME]; hydra-vpn openvpn up nm-NAME
 * Review 1 (29-P, bug 1): hydra-vpn keeps hydra-nm's copies as "nm-NAME" (never an
 * administrator's kept configuration), the first line "# written by hydra-nm for connection
 * UUID"; hydra-vpn refuses to replace a file that does not carry that same line. Activating
 * a VPN changes every user's path: polkit's settings.modify.system (Hydra's defaults: an
 * administrator's password, none for group sudo at the computer: 60-hydra-nm.rules), not
 * network-control.
 * with a clean environment and PKEXEC_UID: hydra-vpn's import reads the file, and the files
 * an OpenVPN configuration names (ca, cert, key, tls-auth, tls-crypt), with that user's
 * rights (hydra-vpn invoker()), so a user cannot make root put /etc/shadow inline. For
 * OpenVPN it is the uid of the caller who activated it, and the .ovpn (no secrets in it: the
 * password goes on hydra-vpn's stdin) is that user's, mode 600. A wg-quick file names no
 * other file (hydra-vpn-import's inline step prints it as it is) but holds the private
 * key: it stays root's (mode 600) and PKEXEC_UID is 0, so the activating user never gets
 * the key of a connection for every user. Deactivating runs `hydra-vpn down` (a kill
 * switch, if on, keeps blocking: `hydra-vpn off` is the VPN switch's). One hydra-vpn change
 * at a time (hydra-vpn holds its lock anyway). `hydra-vpn status` (at start and every
 * VPN_PROBE_MS) shows a tunnel hydra-vpn runs by itself (boot, hydra-vpn-switch) as active,
 * and ends an active one that hydra-vpn no longer runs.
 * ------------------------------------------------------------------------------------- */

#define VPN_TOOL "/usr/local/bin/hydra-vpn"
#define VPN_SETTINGS "/etc/hydra/vpn.conf"
#define VPN_RUN "/run/hydra-nm-vpn"
#define VPN_WGDIR "/etc/wireguard"      /* hydra-vpn's copies (review 3: their header read) */
#define VPN_OVDIR "/etc/openvpn/client"
#define VPN_PROBE_MS 30000
#ifdef HYDRA_NM_TEST
/* (tests only: --vpn-tool, --vpn-settings, --vpn-run, --vpn-copies; the shipped build has none) */
static const char *vpn_tool = VPN_TOOL, *vpn_settings = VPN_SETTINGS, *vpn_run = VPN_RUN;
static const char *vpn_wgdir = VPN_WGDIR, *vpn_ovdir = VPN_OVDIR;
#else
static const char *const vpn_tool = VPN_TOOL, *const vpn_settings = VPN_SETTINGS, *const vpn_run = VPN_RUN;
static const char *const vpn_wgdir = VPN_WGDIR, *const vpn_ovdir = VPN_OVDIR;
#endif

enum { VJ_NONE, VJ_UP, VJ_DOWN };
/* review 2 (29-P bug 1): hydra-nm's copies of deleted or renamed connections, removed by
 * `hydra-vpn wg|openvpn forget nm-NAME UUID` (hydra-vpn checks the header). Review 3 (1): in
 * a slot of their own (vfj), so a forget waiting for hydra-vpn's lock never holds up a
 * VPN's up or down; one starts only while no up/down job runs (a deleted VPN's down comes
 * first), and one refused because its VPN still runs (exit 3) waits for the next job. */
#define MAX_FORGET 8
static struct {
    int wg, waiting, wait_gen;
    char name[16], uuid[40];
} vforget[MAX_FORGET];
static int nforget;
static struct {
    pid_t pid;
    int wg, wait_gen;
    char name[16], uuid[40];
    char dir[128], out[160];
} vfj;
static int vpn_forget_cancel(const struct nmconn *c);
#define VJ_STEPS 3
static struct {
    int kind, act_id, step, nsteps, input_step, cancel;
    pid_t pid;
    uid_t uid;                 /* PKEXEC_UID */
    char args[VJ_STEPS][4][96]; /* each step's arguments ("" ends) */
    char input[NMV_VAL * 2 + 8]; /* the credentials for input_step (wiped once written) */
    char dir[128], out[160];
} vj;
static struct {
    pid_t pid;
    int gen;
    long long due;
    char dir[128], out[160];
} vprobe;
static int vj_gen; /* counts hydra-vpn changes: a status read before one is not used */

static int vpn_busy(void) {
    return vj.pid > 0 || vprobe.pid > 0 || vfj.pid > 0;
}

/* a fresh directory under vpn_run (root's, 0711: the activating user reaches its own file
 * there, nobody lists or changes it) */
static int vpn_dir_new(char *dir, size_t n) {
    struct stat st;
    if (mkdir(vpn_run, 0711) != 0 && errno != EEXIST)
        return -1;
    if (lstat(vpn_run, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0 || (st.st_mode & 022))
        return -1;
    if ((st.st_mode & 0777) != 0711 && chmod(vpn_run, 0711) != 0) /* (past the umask) */
        return -1;
    snprintf(dir, n, "%s/job.XXXXXX", vpn_run);
    if (!mkdtemp(dir))
        return -1;
    chmod(dir, 0711);
    return 0;
}

static void vpn_dir_remove(const char *dir) {
    if (!dir[0])
        return;
    DIR *d = opendir(dir);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)))
            if (strcmp(e->d_name, ".") && strcmp(e->d_name, ".."))
                unlinkat(dirfd(d), e->d_name, 0);
        closedir(d);
    }
    rmdir(dir);
}

/* the last `lines` lines of file `path` joined with " | " */
static void vpn_tail(const char *path, char *out, size_t n, int lines) {
    out[0] = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return;
    char buf[2048];
    off_t sz = lseek(fd, 0, SEEK_END);
    off_t from = sz > (off_t)sizeof buf - 1 ? sz - (off_t)sizeof buf + 1 : 0;
    ssize_t got = pread(fd, buf, sizeof buf - 1, from);
    close(fd);
    if (got <= 0)
        return;
    buf[got] = 0;
    while (got > 0 && buf[got - 1] == '\n')
        buf[--got] = 0;
    char *start = buf + got;
    for (int k = 0; k < lines && start > buf;) {
        start--;
        if (*start == '\n' && ++k == lines) {
            start++;
            break;
        }
    }
    size_t o = 0;
    for (char *p = start; *p && o + 4 < n; p++) {
        if (*p == '\n') {
            o += (size_t)snprintf(out + o, n - o, " | ");
            continue;
        }
        out[o++] = (unsigned char)*p < 0x20 ? ' ' : *p;
    }
    out[o < n ? o : n - 1] = 0;
}

/* Runs `vpn_tool args...` (args: up to 3, "" ends) as a child with a clean environment and
 * PKEXEC_UID=uid; `input` on its stdin (else /dev/null), stdout and stderr appended to
 * `out`. The pid, or -1. */
static pid_t vpn_spawn(char args[4][96], uid_t uid, const char *input, const char *out) {
    int pfd[2] = {-1, -1};
    if (input && pipe2(pfd, O_CLOEXEC) != 0)
        return -1;
    int ofd = open(out, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (ofd < 0) {
        if (input) {
            close(pfd[0]);
            close(pfd[1]);
        }
        return -1;
    }
    char envu[40];
    snprintf(envu, sizeof envu, "PKEXEC_UID=%u", (unsigned)uid);
    char *envp[] = {"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", envu, NULL};
    char *argv[6] = {(char *)vpn_tool, NULL, NULL, NULL, NULL, NULL};
    for (int i = 0; i < 4 && args[i][0]; i++)
        argv[i + 1] = args[i];
    pid_t pid = fork();
    if (pid == 0) {
        setsid();
        signal(SIGPIPE, SIG_DFL);
        sigset_t none;
        sigemptyset(&none);
        sigprocmask(SIG_SETMASK, &none, NULL);
        int in = input ? pfd[0] : open("/dev/null", O_RDONLY);
        if (in < 0 || dup2(in, 0) < 0 || dup2(ofd, 1) < 0 || dup2(ofd, 2) < 0)
            _exit(126);
        for (int fd = 3; fd < 1024; fd++)
            close(fd);
        execve(vpn_tool, argv, envp);
        dprintf(2, "hydra-nm: cannot run %s: %s\n", vpn_tool, strerror(errno));
        _exit(127);
    }
    close(ofd);
    if (input) {
        close(pfd[0]);
        /* (a few hundred bytes into an empty pipe: never blocks) */
        if (pid > 0) {
            size_t len = strlen(input);
            if (write(pfd[1], input, len) != (ssize_t)len)
                logmsg("hydra-vpn: the credentials could not be passed on");
        }
        close(pfd[1]);
    }
    return pid;
}

/* A VPN's state (and its active connection's): VpnStateChanged for OpenVPN (libnm's
 * NMVpnConnection watches it; nmcli waits for VPN_STATE_ACTIVATED). */
static void vpn_set_state(int a, uint32_t vs, uint32_t reason) {
    struct active *x = &acts[a];
    if (x->state != NM_AC_STATE_DEACTIVATING || vs >= NM_VPN_STATE_ACTIVATED)
        x->state = vs == NM_VPN_STATE_ACTIVATED ? NM_AC_STATE_ACTIVATED : vs >= NM_VPN_STATE_FAILED ? NM_AC_STATE_DEACTIVATED : NM_AC_STATE_ACTIVATING;
    x->reason = reason;
    if (x->vpn_state == vs)
        return;
    x->vpn_state = vs;
    if (x->vpn == NMC_VPN) {
        char p[80];
        act_path(a, p, sizeof p);
        DBusMessage *s = dbus_message_new_signal(p, VPN_IFACE, "VpnStateChanged");
        dbus_message_append_args(s, DBUS_TYPE_UINT32, &vs, DBUS_TYPE_UINT32, &reason, DBUS_TYPE_INVALID);
        emit(s);
    }
}

static void vpn_end(int a, uint32_t reason, uint32_t vs) {
    vpn_set_state(a, vs, reason);
    act_end(a, reason);
}

static void vpn_fail(int a, uint32_t reason, const char *why) {
    logmsg("%s: VPN activation failed: %s", conns[acts[a].conn].c.id, why);
    vpn_end(a, reason, NM_VPN_STATE_FAILED);
}

static void vpn_job_clear(void) {
    nm_wipe(vj.input, sizeof vj.input);
    vpn_dir_remove(vj.dir);
    memset(&vj, 0, sizeof vj);
    vj_gen++;
}

static int vpn_step_run(void) {
    int in = vj.step == vj.input_step;
    pid_t pid = vpn_spawn(vj.args[vj.step], vj.uid, in ? vj.input : NULL, vj.out);
    if (in)
        nm_wipe(vj.input, sizeof vj.input);
    if (pid < 0)
        return -1;
    vj.pid = pid;
    logmsg("running %s %s %s %s %s(PKEXEC_UID=%u)", vpn_tool, vj.args[vj.step][0], vj.args[vj.step][1], vj.args[vj.step][2], vj.args[vj.step][3][0] ? vj.args[vj.step][3] : "", (unsigned)vj.uid);
    return 0;
}

/* `hydra-vpn down` for activation act_id (0: none left), as uid */
static void vpn_job_down(int act_id, uid_t uid) {
    memset(&vj, 0, sizeof vj);
    vj_gen++;
    vj.kind = VJ_DOWN;
    vj.act_id = act_id;
    vj.uid = uid;
    vj.nsteps = 1;
    vj.input_step = -1;
    snprintf(vj.args[0][0], sizeof vj.args[0][0], "down");
    if (vpn_dir_new(vj.dir, sizeof vj.dir) == 0) {
        snprintf(vj.out, sizeof vj.out, "%s/out", vj.dir);
        if (vpn_step_run() == 0)
            return;
    } else
        vj.dir[0] = 0;
    logmsg("hydra-vpn down could not be started: %s", strerror(errno));
    int a = act_by_id(act_id);
    vpn_job_clear();
    if (a >= 0)
        vpn_end(a, NM_AC_REASON_USER_DISCONNECTED, NM_VPN_STATE_DISCONNECTED);
}

static void vpn_step_done(int status) {
    int a = act_by_id(vj.act_id);
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    char tail[700], why[1000];
    vpn_tail(vj.out, tail, sizeof tail, 4);
    if (vj.kind == VJ_UP) {
        if (vj.cancel) {
            int id = vj.act_id;
            uid_t u = vj.uid;
            logmsg("VPN activation stopped (hydra-vpn %s: exit %d); hydra-vpn down", vj.args[vj.step][1], code);
            vpn_job_clear();
            vpn_job_down(id, u);
            return;
        }
        if (code != 0) {
            snprintf(why, sizeof why, "hydra-vpn %s %s failed (exit %d): %s", vj.args[vj.step][0], vj.args[vj.step][1], code,
                     tail[0] ? tail : "no output");
            vpn_job_clear();
            if (a >= 0)
                vpn_fail(a, code == 4 ? NM_AC_REASON_LOGIN_FAILED : NM_AC_REASON_SERVICE_START_FAILED, why);
            else
                logmsg("%s", why);
            return;
        }
        vlog("hydra-vpn %s %s: %s", vj.args[vj.step][0], vj.args[vj.step][1], tail);
        if (++vj.step < vj.nsteps) {
            if (vpn_step_run() != 0) {
                vpn_job_clear();
                if (a >= 0)
                    vpn_fail(a, NM_AC_REASON_SERVICE_START_FAILED, "hydra-vpn could not be started");
            }
            return;
        }
        vpn_job_clear();
        if (a >= 0) {
            vpn_set_state(a, NM_VPN_STATE_ACTIVATED, NM_AC_REASON_NONE);
            logmsg("%s: VPN %s is up (hydra-vpn: %s)", conns[acts[a].conn].c.id, nm_vpn_name(&conns[acts[a].conn].c), tail);
        }
    } else {
        if (code != 0)
            logmsg("hydra-vpn down failed (exit %d): %s", code, tail);
        else
            logmsg("VPN down (hydra-vpn: %s)", tail);
        vpn_job_clear();
        if (a >= 0)
            vpn_end(a, NM_AC_REASON_USER_DISCONNECTED, NM_VPN_STATE_DISCONNECTED);
    }
}

static void vpn_ask_agent(int a);

/* Starts activation a: its configuration, then hydra-vpn (`sec`: secrets a secret agent
 * gave, NULL). 0 (started, or waiting for an agent), or -1 with err: the activation failed
 * (and is gone). */
static int vpn_start(int a, const struct nmvpn *sec, char *err, size_t el) {
    int ci = acts[a].conn;
    struct nmconn *t = malloc(sizeof *t);
    char *conf = malloc(16384);
    char why[400] = "", name[16];
    int r = -1, wg = conns[ci].c.type == NMC_WIREGUARD;
    uint32_t reason = NM_AC_REASON_SERVICE_START_FAILED;
    if (!t || !conf) {
        snprintf(why, sizeof why, "out of memory");
        goto failed;
    }
    *t = conns[ci].c;
    /* (review 1, 5: checked again here, an Update may have come in meanwhile; the kept
     * name is "nm-NAME", never an administrator's configuration: bug 1) */
    char head[80];
    if (nm_vpn_kept_name(t, name, sizeof name) != 0 || nm_vpn_header(t, head, sizeof head) != 0) {
        snprintf(why, sizeof why, "'%s' cannot name a VPN on Hydra (1-12 letters, digits or _=+.-)", nm_vpn_name(t));
        goto failed;
    }
    if (sec) {
        /* (the agent's secrets for this activation only) */
        if (sec->private_key[0])
            snprintf(t->vpn.private_key, sizeof t->vpn.private_key, "%s", sec->private_key);
        for (int i = 0; i < sec->npeers; i++)
            for (int j = 0; j < t->vpn.npeers; j++)
                if (sec->peers[i].preshared_key[0] && !strcmp(sec->peers[i].public_key, t->vpn.peers[j].public_key))
                    snprintf(t->vpn.peers[j].preshared_key, sizeof t->vpn.peers[j].preshared_key, "%s", sec->peers[i].preshared_key);
        for (int i = 0; i < sec->nsec; i++)
            if (sec->sval[i][0] && nmv_secret_set(&t->vpn, sec->skey[i], sec->sval[i]) != 0) {
                snprintf(why, sizeof why, "the secret agent's vpn.secrets do not fit");
                goto failed;
            }
    }
    const char *user = NULL, *pass = NULL;
    if (wg)
        r = nm_wg_conf(t, conf, 16384, why, sizeof why);
    else {
        r = nm_ovpn_conf(t, conf, 16384, why, sizeof why);
        if (r == 0 && nm_ovpn_needs_password(t)) {
            user = nm_ovpn_user(t);
            pass = nmv_secret(&t->vpn, "password");
            if (!user[0]) {
                snprintf(why, sizeof why, "the OpenVPN connection asks for a user name and has none (vpn.data username or vpn.user-name)");
                r = -1;
            } else if (!pass || !pass[0]) {
                snprintf(why, sizeof why, "the OpenVPN connection needs its password (vpn.secrets password)");
                r = -2;
            }
        }
    }
    if (r == -2) {
        if (!sec && agent_for(a, 0) >= 0) {
            nmc_wipe(t);
            free(t);
            free(conf);
            vpn_ask_agent(a);
            return 0;
        }
        reason = NM_AC_REASON_NO_SECRETS;
        snprintf(why + strlen(why), sizeof why - strlen(why), "%s", sec ? "; the secret agent did not give it" : "; no secret agent is registered");
        goto failed;
    }
    if (r != 0)
        goto failed;
    /* the job */
    memset(&vj, 0, sizeof vj);
    vj_gen++;
    vj.kind = VJ_UP;
    vj.act_id = acts[a].id;
    vj.uid = wg ? 0 : acts[a].vpn_uid;
    vj.input_step = -1;
    char cfg[200];
    if (vpn_dir_new(vj.dir, sizeof vj.dir) != 0) {
        snprintf(why, sizeof why, "cannot make a directory in %s: %s", vpn_run, strerror(errno));
        vj.dir[0] = 0;
        vpn_job_clear();
        goto failed;
    }
    snprintf(vj.out, sizeof vj.out, "%s/out", vj.dir);
    snprintf(cfg, sizeof cfg, "%s/%s.%s", vj.dir, name, wg ? "conf" : "ovpn");
    int fd = open(cfg, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    size_t len = strlen(conf), hl = strlen(head);
    int ok = fd >= 0 && write(fd, head, hl) == (ssize_t)hl && write(fd, conf, len) == (ssize_t)len;
    if (ok && vj.uid) {
        struct passwd *pw = getpwuid(vj.uid);
        ok = fchown(fd, vj.uid, pw ? pw->pw_gid : (gid_t)vj.uid) == 0;
    }
    if (fd >= 0)
        close(fd);
    if (!ok) {
        snprintf(why, sizeof why, "cannot write %s: %s", cfg, strerror(errno));
        vpn_job_clear();
        goto failed;
    }
    const char *kind = wg ? "wg" : "openvpn";
    int k = 0;
    snprintf(vj.args[k][0], 96, "%s", kind);
    snprintf(vj.args[k][1], 96, "import");
    snprintf(vj.args[k++][2], 96, "%s", cfg);
    if (user) {
        snprintf(vj.args[k][0], 96, "%s", kind);
        snprintf(vj.args[k][1], 96, "credentials");
        snprintf(vj.args[k][2], 96, "%s", name);
        snprintf(vj.input, sizeof vj.input, "%s\n%s\n", user, pass);
        vj.input_step = k++;
    }
    snprintf(vj.args[k][0], 96, "%s", kind);
    snprintf(vj.args[k][1], 96, "up");
    snprintf(vj.args[k++][2], 96, "%s", name);
    vj.nsteps = k;
    nmc_wipe(t);
    free(t);
    nm_wipe(conf, 16384);
    free(conf);
    vpn_set_state(a, NM_VPN_STATE_CONNECT, NM_AC_REASON_NONE);
    if (vpn_step_run() != 0) {
        snprintf(why, sizeof why, "cannot run %s: %s", vpn_tool, strerror(errno));
        vpn_job_clear();
        snprintf(err, el, "%s", why);
        vpn_fail(a, NM_AC_REASON_SERVICE_START_FAILED, why);
        return -1;
    }
    return 0;
failed:
    if (t) {
        nmc_wipe(t);
        free(t);
    }
    if (conf) {
        nm_wipe(conf, 16384);
        free(conf);
    }
    snprintf(err, el, "%s", why);
    vpn_fail(a, reason, why);
    return -1;
}

static void vpn_secrets_reply(DBusPendingCall *pc, void *data) {
    struct sec_req *q = data;
    DBusMessage *r = dbus_pending_call_steal_reply(pc);
    int a = act_by_id(q->act_id);
    struct sin *s = calloc(1, sizeof *s);
    It it;
    int got = s && r && dbus_message_get_type(r) == DBUS_MESSAGE_TYPE_METHOD_RETURN && dbus_message_has_signature(r, "a{sa{sv}}") &&
              dbus_message_iter_init(r, &it) && parse_settings(&it, s) == 0;
    const char *ename = r && dbus_message_get_type(r) == DBUS_MESSAGE_TYPE_ERROR ? dbus_message_get_error_name(r) : NULL;
    if (a >= 0 && acts[a].vpn && acts[a].asking && acts[a].asked_agent == q->agent && acts[a].state == NM_AC_STATE_ACTIVATING) {
        acts[a].asking = 0;
        char err[400];
        if (got)
            vpn_start(a, &s->vpn, err, sizeof err);
        else
            vpn_fail(a, NM_AC_REASON_NO_SECRETS, ename && strstr(ename, "UserCanceled") ? "the password dialog was cancelled" : "the secret agent gave no secrets");
        announce();
    }
    if (s) {
        sin_wipe(s);
        free(s);
    }
    if (r)
        dbus_message_unref(r);
    free(q);
}

/* Asks the activating user's secret agent (plasma-nm's password dialog) for the VPN's secrets. */
static void vpn_ask_agent(int a) {
    int ci = acts[a].conn, g = agent_for(a, 0);
    struct sec_req *q = calloc(1, sizeof *q);
    DBusMessage *m = g >= 0 && q ? dbus_message_new_method_call(agents[g].sender, AGENT_PATH, AGENT_IFACE, "GetSecrets") : NULL;
    DBusPendingCall *pc = NULL;
    if (m) {
        It it, hints;
        dbus_message_iter_init_append(m, &it);
        append_settings(&it, ci, 0, NULL);
        char cp[80];
        conn_path(ci, cp, sizeof cp);
        const char *cpp = cp, *setting = conns[ci].c.type == NMC_WIREGUARD ? "wireguard" : "vpn";
        dbus_message_iter_append_basic(&it, DBUS_TYPE_OBJECT_PATH, &cpp);
        dbus_message_iter_append_basic(&it, DBUS_TYPE_STRING, &setting);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "s", &hints);
        dbus_message_iter_close_container(&it, &hints);
        dbus_uint32_t flags = NM_GETSECRETS_ALLOW_INTERACTION;
        dbus_message_iter_append_basic(&it, DBUS_TYPE_UINT32, &flags);
        if (!dbus_connection_send_with_reply(bus, m, &pc, 180000))
            pc = NULL;
        dbus_message_unref(m);
    }
    if (!pc) {
        free(q);
        vpn_fail(a, NM_AC_REASON_NO_SECRETS, "the VPN's secrets are needed and no secret agent could be asked");
        return;
    }
    q->act_id = acts[a].id;
    q->agent = g;
    acts[a].asking = 1;
    acts[a].asked_agent = g;
    acts[a].asked_uid = agents[g].uid;
    vpn_set_state(a, NM_VPN_STATE_NEED_AUTH, NM_AC_REASON_NONE);
    logmsg("%s: asking the secret agent %s of uid %u for the VPN's secrets", conns[ci].c.id, agents[g].ident, (unsigned)agents[g].uid);
    dbus_pending_call_set_notify(pc, vpn_secrets_reply, q, NULL);
    dbus_pending_call_unref(pc);
}

/* The connection whose UUID the first line of hydra-vpn's copy of kept name `kept` (type)
 * carries, or -1 (no copy, not hydra-nm's, no such connection) */
static int vpn_copy_owner(int type, const char *kept) {
    char path[256], line[160] = "";
    snprintf(path, sizeof path, "%s/%s.conf", type == NMC_WIREGUARD ? vpn_wgdir : vpn_ovdir, kept);
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    ssize_t n = read(fd, line, sizeof line - 1);
    close(fd);
    line[n > 0 ? n : 0] = 0;
    static const char head[] = "# written by hydra-nm for connection ";
    if (strncmp(line, head, sizeof head - 1))
        return -1;
    char u[40];
    size_t k = 0;
    for (const char *q = line + sizeof head - 1; *q && *q != '\n' && k + 1 < sizeof u; q++)
        u[k++] = *q;
    u[k] = 0;
    return conn_by_uuid(u);
}

/* Whether uid may see connection i (one for every user, root, or the user's own) */
static int vpn_conn_visible_to(int i, uid_t uid) {
    char n[64];
    return !conns[i].c.perm_user[0] || uid == 0 || (user_name(uid, n, sizeof n) == 0 && !strcmp(n, conns[i].c.perm_user));
}

/* Another connection of ci's type and kept name that ci must give way to, or -1 */
static int vpn_name_blocker(int ci, const char *kept) {
    const struct nmconn *c = &conns[ci].c;
    int other = -1, other_sys = -1;
    for (int i = 0; i < MAX_CONN; i++) {
        char ko[16];
        if (i != ci && conns[i].used && conns[i].c.type == c->type && nm_vpn_kept_name(&conns[i].c, ko, sizeof ko) == 0 && !strcmp(ko, kept)) {
            if (other < 0)
                other = i;
            if (other_sys < 0 && !conns[i].c.perm_user[0])
                other_sys = i;
        }
    }
    if (other < 0)
        return -1;
    int owner = vpn_copy_owner(c->type, kept);
    if (owner == ci)
        return -1;
    /* (review 4: the owner only while it still has this type and kept name) */
    char kw[16];
    if (owner >= 0 && conns[owner].c.type == c->type && nm_vpn_kept_name(&conns[owner].c, kw, sizeof kw) == 0 && !strcmp(kw, kept))
        return owner;
    /* (no owner yet: every user's connection first; among equals the first to start takes it) */
    return c->perm_user[0] && other_sys >= 0 ? other_sys : -1;
}

/* ActivateConnection of VPN connection ci by uid (polkit allowed it): the active
 * connection, or -1 with err. */
static int vpn_activate(int ci, uid_t uid, char *err, size_t el) {
    struct nmconn *c = &conns[ci].c;
    const char *name = nm_vpn_name(c);
    char kept[16];
    if (nm_vpn_kept_name(c, kept, sizeof kept) != 0) {
        snprintf(err, el,
                 "'%s' cannot name a VPN on Hydra: its interface name (connection.interface-name), or without one the connection's name, "
                 "must be 1-12 letters, digits or _=+.- (not starting with . or -); rename it",
                 name);
        return -1;
    }
    /* (review 2: two connections of one name would share hydra-vpn's copy; review 3, 5: the
     * one whose UUID the copy carries wins, else a connection for every user wins over a
     * private one; a connection the caller may not see is never named) */
    int blocker = vpn_name_blocker(ci, kept);
    if (blocker >= 0) {
        if (vpn_conn_visible_to(blocker, uid))
            snprintf(err, el, "'%s' and the connection '%s' both name the VPN %s; rename one (connection.interface-name)", c->id, conns[blocker].c.id, kept);
        else
            snprintf(err, el, "another connection already names the VPN %s; rename '%s' (connection.interface-name)", kept, c->id);
        return -1;
    }
    for (int a = 0; a < MAX_ACT; a++)
        if (acts[a].used && acts[a].vpn && acts[a].conn == ci && acts[a].state <= NM_AC_STATE_ACTIVATED)
            return a;
    /* (review 4: an old removal of this copy is dropped; one running now is waited for) */
    if (vpn_forget_cancel(c)) {
        snprintf(err, el, "hydra-vpn is still removing an old copy of %s; try again in a moment", kept);
        return -1;
    }
    if (vj.kind != VJ_NONE) {
        snprintf(err, el, "hydra-vpn is still busy with the last VPN change; try again in a moment");
        return -1;
    }
    /* (the configuration's mistakes are told to the caller before anything starts) */
    char *conf = malloc(16384), why[400] = "";
    int r = !conf ? -1 : c->type == NMC_WIREGUARD ? nm_wg_conf(c, conf, 16384, why, sizeof why) : nm_ovpn_conf(c, conf, 16384, why, sizeof why);
    if (conf) {
        nm_wipe(conf, 16384);
        free(conf);
    }
    if (r == -1) {
        snprintf(err, el, "%s: %s", c->id, why[0] ? why : "out of memory");
        return -1;
    }
    /* (one VPN at a time: hydra-vpn's "up" replaces the other tunnel itself) */
    for (int a = 0; a < MAX_ACT; a++)
        if (acts[a].used && acts[a].vpn)
            vpn_end(a, NM_AC_REASON_USER_DISCONNECTED, NM_VPN_STATE_DISCONNECTED);
    int a = act_new(ci, -1, -1);
    if (a < 0) {
        snprintf(err, el, "too many active connections");
        return -1;
    }
    acts[a].vpn = c->type;
    acts[a].vpn_uid = uid;
    acts[a].has_req = 1;
    acts[a].req_uid = uid;
    acts[a].vpn_state = NM_VPN_STATE_PREPARE;
    conns[ci].user_blocked = 0;
    logmsg("%s: activating the VPN %s for uid %u", c->id, name, (unsigned)uid);
    if (vpn_start(a, NULL, err, el) != 0)
        return -1;
    return acts[a].used ? a : -1;
}

/* DeactivateConnection of VPN activation a: hydra-vpn down (after the running step, if one
 * still runs; the activation ends once it is done). */
static void vpn_deactivate(int a) {
    if (acts[a].state == NM_AC_STATE_DEACTIVATING)
        return;
    logmsg("%s: VPN disconnected by the user", conns[acts[a].conn].c.id);
    acts[a].state = NM_AC_STATE_DEACTIVATING;
    acts[a].reason = NM_AC_REASON_USER_DISCONNECTED;
    if (vj.kind == VJ_UP && vj.act_id == acts[a].id && vj.pid > 0) {
        vj.cancel = 1;
        kill(-vj.pid, SIGTERM);
        return;
    }
    if (vj.kind == VJ_NONE)
        vpn_job_down(acts[a].id, acts[a].vpn_uid);
    else
        vpn_end(a, NM_AC_REASON_USER_DISCONNECTED, NM_VPN_STATE_DISCONNECTED);
}

/* Connection ci is being deleted: its VPN goes down and its activation ends now. */
/* Review 4 (3): connection c gives its kept name again (renamed back, activated): a queued
 * removal of that copy (same name and UUID) is dropped. 1 while one of them runs now. */
static int vpn_forget_cancel(const struct nmconn *c) {
    char kept[16];
    if (!nm_is_vpn(c->type) || nm_vpn_kept_name(c, kept, sizeof kept) != 0)
        return 0;
    int wg = c->type == NMC_WIREGUARD;
    for (int i = 0; i < nforget;)
        if (vforget[i].wg == wg && !strcmp(vforget[i].name, kept) && !strcmp(vforget[i].uuid, c->uuid)) {
            logmsg("%s: the queued removal of %s dropped (the connection names it again)", c->id, kept);
            memmove(&vforget[i], &vforget[i + 1], sizeof vforget[0] * (size_t)(nforget - i - 1));
            nforget--;
        } else
            i++;
    return vfj.pid > 0 && vfj.wg == wg && !strcmp(vfj.name, kept) && !strcmp(vfj.uuid, c->uuid);
}

/* Queues the removal of hydra-nm's copy of connection c (as it is named now) */
static void vpn_forget_add(const struct nmconn *c) {
    char kept[16];
    if (!nm_is_vpn(c->type) || nm_vpn_kept_name(c, kept, sizeof kept) != 0 || strlen(c->uuid) != 36)
        return;
    int wg = c->type == NMC_WIREGUARD;
    for (int i = 0; i < nforget; i++)
        if (vforget[i].wg == wg && !strcmp(vforget[i].name, kept) && !strcmp(vforget[i].uuid, c->uuid))
            return;
    if (nforget == MAX_FORGET) {
        logmsg("too many VPN copies to remove; %s stays until hydra-vpn %s forget %s %s", kept, wg ? "wg" : "openvpn", kept, c->uuid);
        return;
    }
    vforget[nforget].wg = wg;
    vforget[nforget].waiting = 0;
    snprintf(vforget[nforget].name, sizeof vforget[nforget].name, "%s", kept);
    snprintf(vforget[nforget].uuid, sizeof vforget[nforget].uuid, "%s", c->uuid);
    nforget++;
}

/* from vpn_poll: the next queued removal (its own slot), while no up/down job runs */
static void vpn_forget_next(void) {
    if (!nforget || vfj.pid > 0 || vj.kind != VJ_NONE)
        return;
    int k = -1;
    for (int i = 0; i < nforget && k < 0; i++)
        if (!vforget[i].waiting || vforget[i].wait_gen != vj_gen)
            k = i;
    if (k < 0)
        return;
    memset(&vfj, 0, sizeof vfj);
    vfj.wg = vforget[k].wg;
    snprintf(vfj.name, sizeof vfj.name, "%s", vforget[k].name);
    snprintf(vfj.uuid, sizeof vfj.uuid, "%s", vforget[k].uuid);
    memmove(&vforget[k], &vforget[k + 1], sizeof vforget[0] * (size_t)(nforget - k - 1));
    nforget--;
    vfj.wait_gen = vj_gen; /* review 4 (2): a VPN change from now on counts for a retry */
    char args[4][96];
    snprintf(args[0], 96, "%s", vfj.wg ? "wg" : "openvpn");
    snprintf(args[1], 96, "forget");
    snprintf(args[2], 96, "%s", vfj.name);
    snprintf(args[3], 96, "%s", vfj.uuid);
    if (vpn_dir_new(vfj.dir, sizeof vfj.dir) == 0) {
        snprintf(vfj.out, sizeof vfj.out, "%s/out", vfj.dir);
        vfj.pid = vpn_spawn(args, 0, NULL, vfj.out);
        if (vfj.pid > 0) {
            logmsg("running %s %s forget %s %s (PKEXEC_UID=0)", vpn_tool, args[0], vfj.name, vfj.uuid);
            return;
        }
        vfj.pid = 0;
        vpn_dir_remove(vfj.dir);
    }
    logmsg("hydra-vpn forget could not be started: %s", strerror(errno));
    memset(&vfj, 0, sizeof vfj);
}

/* Whether the connection with uuid (wg or OpenVPN) gives the kept name `name` now */
static int vpn_forget_live(int wg, const char *name, const char *uuid) {
    int ci = conn_by_uuid(uuid);
    char k[16];
    return ci >= 0 && conns[ci].c.type == (wg ? NMC_WIREGUARD : NMC_VPN) && nm_vpn_kept_name(&conns[ci].c, k, sizeof k) == 0 && !strcmp(k, name);
}

static void vpn_forget_done(int status) {
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : 128 + (WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    char tail[700];
    vpn_tail(vfj.out, tail, sizeof tail, 4);
    vpn_dir_remove(vfj.dir);
    if (code == 0)
        logmsg("hydra-vpn: %s", tail);
    else if (code == 3 && nforget == MAX_FORGET)
        logmsg("hydra-vpn %s forget %s: its VPN still runs and the queue is full; %s stays until hydra-vpn %s forget %s %s",
               vfj.wg ? "wg" : "openvpn", vfj.name, vfj.name, vfj.wg ? "wg" : "openvpn", vfj.name, vfj.uuid);
    else if (code == 3 && vpn_forget_live(vfj.wg, vfj.name, vfj.uuid))
        /* (review 5: renamed back meanwhile: that copy is the connection's again) */
        logmsg("hydra-vpn %s forget %s dropped: the connection names it again", vfj.wg ? "wg" : "openvpn", vfj.name);
    else if (code == 3) {
        /* (its VPN still runs: again after the next up/down job) */
        logmsg("hydra-vpn %s forget %s: its VPN still runs; again after the next VPN change", vfj.wg ? "wg" : "openvpn", vfj.name);
        vforget[nforget].wg = vfj.wg;
        vforget[nforget].waiting = 1;
        vforget[nforget].wait_gen = vfj.wait_gen;
        snprintf(vforget[nforget].name, sizeof vforget[nforget].name, "%s", vfj.name);
        snprintf(vforget[nforget].uuid, sizeof vforget[nforget].uuid, "%s", vfj.uuid);
        nforget++;
    } else
        logmsg("hydra-vpn %s forget %s failed (exit %d): %s", vfj.wg ? "wg" : "openvpn", vfj.name, code, tail);
    memset(&vfj, 0, sizeof vfj);
}

static void vpn_conn_removed(int ci) {
    for (int a = 0; a < MAX_ACT; a++) {
        if (!acts[a].used || !acts[a].vpn || acts[a].conn != ci)
            continue;
        if (vj.kind == VJ_UP && vj.act_id == acts[a].id && vj.pid > 0) {
            vj.cancel = 1;
            vj.act_id = 0;
            kill(-vj.pid, SIGTERM);
        } else if (vj.kind == VJ_NONE && acts[a].state != NM_AC_STATE_ACTIVATING)
            vpn_job_down(0, acts[a].vpn_uid);
        else if (vj.act_id == acts[a].id)
            vj.act_id = 0;
        vpn_end(a, NM_AC_REASON_CONNECTION_REMOVED, NM_VPN_STATE_DISCONNECTED);
    }
    vpn_forget_add(&conns[ci].c); /* review 2: hydra-vpn's copy goes too */
}

static int vpn_any_conn(void) {
    for (int i = 0; i < MAX_CONN; i++)
        if (conns[i].used && nm_is_vpn(conns[i].c.type))
            return 1;
    return 0;
}

static void vpn_probe_start(void) {
    vprobe.due = now_ms() + VPN_PROBE_MS;
    if (vpn_dir_new(vprobe.dir, sizeof vprobe.dir) != 0) {
        vprobe.dir[0] = 0;
        return;
    }
    snprintf(vprobe.out, sizeof vprobe.out, "%s/out", vprobe.dir);
    char args[4][96] = {"status", "", "", ""};
    vprobe.gen = vj_gen;
    vprobe.pid = vpn_spawn(args, 0, NULL, vprobe.out);
    if (vprobe.pid < 0) {
        vprobe.pid = 0;
        vpn_dir_remove(vprobe.dir);
    }
}

/* hydra-vpn status: a tunnel it runs for one of the connections is shown as active; an
 * active one it no longer runs ends. */
static void vpn_probe_done(int status) {
    char text[4096] = "", mode[32], iface[32], kind[16], name[16] = "";
    int fd = open(vprobe.out, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd >= 0) {
        ssize_t n = read(fd, text, sizeof text - 1);
        text[n > 0 ? n : 0] = 0;
        close(fd);
    }
    vpn_dir_remove(vprobe.dir);
    if (vprobe.gen != vj_gen || vj.kind != VJ_NONE || !WIFEXITED(status) || WEXITSTATUS(status) != 0 ||
        nm_vpn_status_parse(text, mode, sizeof mode, iface, sizeof iface) != 0)
        return;
    int type = !strcmp(mode, "wg") ? NMC_WIREGUARD : !strcmp(mode, "openvpn") ? NMC_VPN : 0;
    if (type == NMC_WIREGUARD)
        snprintf(name, sizeof name, "%s", iface);
    else if (type == NMC_VPN) {
        /* (openvpn's interface is its tun device: the configuration's name is hydra-vpn's LAST) */
        char st[2048] = "";
        int sf = open(vpn_settings, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (sf >= 0) {
            ssize_t n = read(sf, st, sizeof st - 1);
            st[n > 0 ? n : 0] = 0;
            close(sf);
        }
        if (nm_vpn_last_parse(st, kind, sizeof kind, name, sizeof name) != 0 || strcmp(kind, "openvpn"))
            name[0] = 0;
    }
    int ci = -1;
    char kept[16];
    for (int i = 0; name[0] && i < MAX_CONN && ci < 0; i++)
        if (conns[i].used && conns[i].c.type == type && nm_vpn_kept_name(&conns[i].c, kept, sizeof kept) == 0 && !strcmp(kept, name))
            ci = i;
    /* (review 3: of two connections of that name, the one whose UUID the copy carries) */
    if (ci >= 0) {
        int ow = vpn_copy_owner(type, name);
        if (ow >= 0 && conns[ow].c.type == type && nm_vpn_kept_name(&conns[ow].c, kept, sizeof kept) == 0 && !strcmp(kept, name))
            ci = ow;
    }
    for (int a = 0; a < MAX_ACT; a++) {
        if (!acts[a].used || !acts[a].vpn)
            continue;
        if (acts[a].state != NM_AC_STATE_ACTIVATED || acts[a].conn == ci)
            return;
        logmsg("%s: hydra-vpn no longer runs it (mode: %s)", conns[acts[a].conn].c.id, mode);
        vpn_end(a, NM_AC_REASON_SERVICE_STOPPED, NM_VPN_STATE_DISCONNECTED);
    }
    if (ci < 0)
        return;
    int a = act_new(ci, -1, -1);
    if (a < 0)
        return;
    acts[a].vpn = conns[ci].c.type;
    acts[a].vpn_state = NM_VPN_STATE_ACTIVATED;
    acts[a].state = NM_AC_STATE_ACTIVATED;
    logmsg("%s: hydra-vpn runs %s (%s): shown as active", conns[ci].c.id, name, mode);
}

/* from refresh(): hydra-vpn's exits, and its status now and then */
static void vpn_poll(void) {
    int st = 0;
    pid_t r;
    if (vj.pid > 0 && ((r = waitpid(vj.pid, &st, WNOHANG)) == vj.pid || (r < 0 && errno == ECHILD))) {
        vj.pid = 0;
        vpn_step_done(r < 0 ? 127 << 8 : st);
    }
    if (vprobe.pid > 0 && ((r = waitpid(vprobe.pid, &st, WNOHANG)) == vprobe.pid || (r < 0 && errno == ECHILD))) {
        vprobe.pid = 0;
        vpn_probe_done(r < 0 ? 127 << 8 : st);
    }
    if (vfj.pid > 0 && ((r = waitpid(vfj.pid, &st, WNOHANG)) == vfj.pid || (r < 0 && errno == ECHILD))) {
        vfj.pid = 0;
        vpn_forget_done(r < 0 ? 127 << 8 : st);
    }
    vpn_forget_next(); /* review 2, 3 */
    if (!vprobe.pid && vj.kind == VJ_NONE && now_ms() >= vprobe.due && vpn_any_conn())
        vpn_probe_start();
}
/* w29-p end */

/* ---------------------------------------------------------------------------------------
 * refreshing the model from the driver and rtnetlink
 * ------------------------------------------------------------------------------------- */

static int dev_find_iface(const char *n) {
    for (int i = 0; i < MAX_DEV; i++)
        if (devs[i].used && !strcmp(devs[i].iface, n))
            return i;
    return -1;
}

static int dev_add(const char *name, int type) {
    for (int i = 0; i < MAX_DEV; i++)
        if (!devs[i].used) {
            memset(&devs[i], 0, sizeof devs[i]);
            devs[i].used = 1;
            devs[i].id = next_dev_id++;
            devs[i].type = type;
            devs[i].ac = -1;
            devs[i].gen_conn = -1;
            devs[i].state = NM_DEVICE_STATE_UNAVAILABLE;
            snprintf(devs[i].iface, sizeof devs[i].iface, "%s", name);
            logmsg("device %s (%s)", name, type == NM_DEVICE_TYPE_WIFI ? "Wi-Fi" : "Ethernet");
            return i;
        }
    return -1;
}

static void dev_remove(int i) {
    logmsg("device %s gone", devs[i].iface);
    if (devs[i].ac >= 0 && acts[devs[i].ac].used)
        act_end(devs[i].ac, NM_AC_REASON_DEVICE_REMOVED);
    for (int a = 0; a < MAX_AP; a++)
        if (aps[a].used && aps[a].dev == i)
            aps[a].used = 0;
    if (devs[i].gen_conn >= 0 && conns[devs[i].gen_conn].used)
        conn_free(devs[i].gen_conn);
    devs[i].used = 0;
}

static int wired_name_ok(const char *n) {
    return !strncmp(n, "eth", 3) || !strncmp(n, "usb", 3) || !strncmp(n, "en", 2);
}

/* The generated "Wired connection N" of an Ethernet card (unsaved, as NetworkManager's). */
static void wired_conn(int dv) {
    if (devs[dv].gen_conn >= 0 && conns[devs[dv].gen_conn].used)
        return;
    int ci = conn_new(1);
    if (ci < 0)
        return;
    int k = 1;
    for (int i = 0; i < MAX_DEV; i++)
        if (devs[i].used && devs[i].type == NM_DEVICE_TYPE_ETHERNET && i < dv)
            k++;
    struct nmconn *c = &conns[ci].c;
    c->type = NMC_ETHERNET;
    snprintf(c->id, sizeof c->id, "Wired connection %d", k);
    char seed[64];
    snprintf(seed, sizeof seed, "hydra-wired-%s", devs[dv].iface);
    name_uuid(seed, c->uuid);
    /* (a uuid some connection has already: a random one; review 2, L-7) */
    for (int i = 0; i < MAX_CONN; i++)
        if (i != ci && conns[i].used && !strcmp(conns[i].c.uuid, c->uuid)) {
            logmsg("%s: the wired uuid is taken by %s: a new one", devs[dv].iface, conns[i].c.id);
            new_uuid(c->uuid);
            break;
        }
    snprintf(c->ifname, sizeof c->ifname, "%s", devs[dv].iface);
    conns[ci].flags = CF_UNSAVED | CF_GENERATED;
    devs[dv].gen_conn = ci;
}

static void refresh_wired(void) {
    for (int i = 0; i < MAX_DEV; i++)
        if (devs[i].used && devs[i].type == NM_DEVICE_TYPE_ETHERNET)
            devs[i].seen = 0;
    for (int k = 0; k < nlinks; k++) {
        struct nlink *l = &links[k];
        if (l->type != ARPHRD_ETHER || !wired_name_ok(l->name))
            continue;
        int i = dev_find_iface(l->name);
        if (i < 0)
            i = dev_add(l->name, NM_DEVICE_TYPE_ETHERNET);
        if (i < 0)
            continue;
        struct device *v = &devs[i];
        v->seen = 1;
        v->ifindex = l->ifindex;
        snprintf(v->hw, sizeof v->hw, "%s", l->mac);
        v->carrier = (l->flags & IFF_RUNNING) != 0 || (l->flags & 0x10000 /* IFF_LOWER_UP */) != 0;
        v->ifup = (l->flags & IFF_UP) != 0;
        v->lower_up = (l->flags & 0x10000) != 0 || v->carrier;
        v->addr = l->addr;
        v->prefix = l->prefix;
        wired_conn(i);
        int ci = v->gen_conn;
        uint32_t st = !v->carrier ? NM_DEVICE_STATE_UNAVAILABLE : v->addr ? NM_DEVICE_STATE_ACTIVATED : NM_DEVICE_STATE_IP_CONFIG;
        if (st >= NM_DEVICE_STATE_PREPARE && ci >= 0) {
            if (v->ac < 0) {
                int a = act_new(ci, i, -1);
                if (a >= 0)
                    v->ac = a;
            }
            if (v->ac >= 0)
                acts[v->ac].state = st == NM_DEVICE_STATE_ACTIVATED ? NM_AC_STATE_ACTIVATED : NM_AC_STATE_ACTIVATING;
        } else if (v->ac >= 0)
            act_end(v->ac, NM_AC_REASON_DEVICE_DISCONNECTED);
        v->reason = st == NM_DEVICE_STATE_UNAVAILABLE && v->state > st ? NM_REASON_CARRIER : NM_REASON_NONE;
        v->state = st;
    }
    for (int i = 0; i < MAX_DEV; i++)
        if (devs[i].used && devs[i].type == NM_DEVICE_TYPE_ETHERNET && !devs[i].seen)
            dev_remove(i);
}

static void refresh_aps(int dv) {
    static char text[65536];
    if (wifi_req('L', NULL, 0, NULL, text, sizeof text) != 0)
        return;
    static struct wbss b[MAX_AP];
    int n = wlist_parse(text, b, MAX_AP);
    if (n < 0)
        return;
    long long seen = scan_stamp >= 0 ? scan_stamp : boottime_ms();
    int added = 0, removed = 0;
    for (int k = 0; k < n; k++) {
        if (b[k].hidden)
            continue;
        int a = -1;
        for (int j = 0; j < MAX_AP; j++)
            if (aps[j].used && aps[j].dev == dv && !strcasecmp(aps[j].bssid, b[k].bssid)) {
                a = j;
                break;
            }
        if (a < 0) {
            for (int j = 0; j < MAX_AP; j++)
                if (!aps[j].used) {
                    a = j;
                    memset(&aps[a], 0, sizeof aps[a]);
                    aps[a].id = next_ap_id++;
                    aps[a].dev = dv;
                    added++;
                    break;
                }
            if (a < 0)
                continue;
        }
        aps[a].used = 1;
        aps[a].seen_gen = scan_gen;
        snprintf(aps[a].bssid, sizeof aps[a].bssid, "%s", b[k].bssid);
        for (char *p = aps[a].bssid; *p; p++)
            *p = (char)toupper((unsigned char)*p);
        memcpy(aps[a].ssid, b[k].ssid, (size_t)b[k].ssid_len);
        aps[a].ssid_len = b[k].ssid_len;
        aps[a].channel = b[k].channel;
        aps[a].signal = b[k].signal;
        aps[a].flags = b[k].flags;
        aps[a].wpa = b[k].wpa;
        aps[a].rsn = b[k].rsn;
        aps[a].joinable = b[k].joinable;
        aps[a].last_seen = seen;
    }
    /* Ageing (wave 24): the driver clears its table when a scan starts, so while it scans
     * the list only grows; an access point goes once it was missing from two completed scans
     * in a row; the joined network stays (the table is the last scan's; scans wait while
     * joined). */
    for (int j = 0; j < MAX_AP; j++) {
        if (!aps[j].used || aps[j].dev != dv || aps[j].seen_gen == scan_gen)
            continue;
        if (wi.bssid[0] && !strcasecmp(aps[j].bssid, wi.bssid) && strcmp(wi.link, "idle") != 0) {
            aps[j].seen_gen = scan_gen;
            continue;
        }
        if (!wi.scanning && scan_gen - aps[j].seen_gen >= 2) {
            vlog("access point %d (%s) gone: not heard in two scans", aps[j].id, aps[j].bssid);
            aps[j].used = 0;
            removed++;
        }
    }
    if (added || removed) {
        int total = 0;
        for (int j = 0; j < MAX_AP; j++)
            total += aps[j].used && aps[j].dev == dv;
        vlog("access points: %d new, %d gone, %d listed (driver list %d%s, scan %d)", added, removed, total, n, wi.scanning ? ", scanning" : "",
             scan_gen);
    }
    int aa = active_ap();
    if (aa >= 0 && wi.has_signal)
        aps[aa].signal = wi.signal;
}

/* An active connection for a link the driver made by itself (the console's wifi connect,
 * /etc/hydra/wifi.conf): a saved connection with that SSID, or an external one. */
static void external_link(int dv) {
    int ci = -1;
    for (int i = 0; i < MAX_CONN; i++)
        if (conns[i].used && conns[i].c.type == NMC_WIFI && ssid_eq(conns[i].c.ssid, conns[i].c.ssid_len, wi.ssid, wi.ssid_len)) {
            ci = i;
            break;
        }
    if (ci < 0) {
        ci = conn_new(1);
        if (ci < 0)
            return;
        struct nmconn *c = &conns[ci].c;
        c->type = NMC_WIFI;
        memcpy(c->ssid, wi.ssid, (size_t)wi.ssid_len);
        c->ssid_len = wi.ssid_len;
        nm_ssid_name(c->ssid, c->ssid_len, c->id, sizeof c->id);
        new_uuid(c->uuid);
        /* (the method the driver used, else what the network asks for) */
        if (!strcmp(wi.akm, "sae") || (!wi.akm[0] && (wi.rsn & NM_SEC_KEY_MGMT_SAE) && !(wi.rsn & NM_SEC_KEY_MGMT_PSK)))
            snprintf(c->key_mgmt, sizeof c->key_mgmt, "sae");
        else if (!strcmp(wi.akm, "psk") || (wi.rsn & NM_SEC_KEY_MGMT_PSK))
            snprintf(c->key_mgmt, sizeof c->key_mgmt, "wpa-psk");
        c->psk_flags = NM_SECRET_NOT_SAVED;
        c->autoconnect = 0;
        conns[ci].flags = CF_UNSAVED | CF_EXTERNAL;
    }
    int a = act_new(ci, dv, active_ap());
    if (a < 0)
        return;
    acts[a].external = 1;
    acts[a].sent = 1;
    devs[dv].ac = a;
    char n[140];
    nm_ssid_name(wi.ssid, wi.ssid_len, n, sizeof n);
    logmsg("wlan0 joined %s by itself (console or wifi.conf): shown as connection %s", n, conns[ci].c.id);
}

static void autoconnect(int dv);

/* wave 25 (25-W): recovery after a driver restart. The connection that was active (or being
 * activated) when wlan0 went, or when the driver's instance changed, is activated again when
 * the device is back within RESUME_MS: the same profile, the same requester (its agent may be
 * asked for the password), the driver joins it afresh. */
#define RESUME_MS 120000
static struct {
    int used;
    char uuid[40];
    long long until;
    int has_req;
    uid_t req_uid;
} resume;

static void resume_note(int dv, const char *why) {
    if (dv < 0 || devs[dv].ac < 0 || !acts[devs[dv].ac].used)
        return;
    struct active *x = &acts[devs[dv].ac];
    if (x->external || !x->sent || !conns[x->conn].used || (conns[x->conn].flags & (CF_EXTERNAL | CF_GENERATED)))
        return;
    resume.used = 1;
    snprintf(resume.uuid, sizeof resume.uuid, "%s", conns[x->conn].c.uuid);
    resume.until = now_ms() + RESUME_MS;
    resume.has_req = x->has_req;
    resume.req_uid = x->req_uid;
    logmsg("%s: %s; it is joined again when the Wi-Fi driver is back (within %d s)", conns[x->conn].c.id, why, RESUME_MS / 1000);
}

static void resume_try(int dv, const struct winfo *w) {
    if (!resume.used)
        return;
    if (now_ms() > resume.until) {
        resume.used = 0;
        return;
    }
    /* (something else was activated meanwhile, or the driver follows a network of its own:
     *  wifi.conf or the console: nothing to resume) */
    if (devs[dv].ac >= 0 || w->target_len >= 0) {
        resume.used = 0;
        return;
    }
    if (!wireless_enabled)
        return;
    resume.used = 0;
    int ci = conn_by_uuid(resume.uuid);
    if (ci < 0)
        return;
    char err[200];
    logmsg("Wi-Fi driver back: joining %s again (it was active before the driver went)", conns[ci].c.id);
    uid_t u = resume.req_uid;
    if (activate(ci, dv, -1, NULL, resume.has_req ? &u : NULL, err, sizeof err) < 0)
        logmsg("joining %s again: %s", conns[ci].c.id, err);
}

/* wave 25: the system's Wi-Fi country (REGDOMAIN= of /etc/default/crda, read every minute)
 * for the driver's regulatory rules; wifi.conf's country= comes first (the driver answers
 * EBUSY then). */
static const char *crda_path = "/etc/default/crda";
static char sys_country[3];
static long long crda_read_at = -1;
static char country_told[24];
static char country_failed[24];
static long long country_backoff, country_retry_at;

static void country_work(const struct winfo *w) {
    long long t = now_ms();
    if (crda_read_at < 0 || t - crda_read_at >= 60000) {
        crda_read_at = t;
        char text[2048] = "";
        FILE *f = fopen(crda_path, "re");
        if (f) {
            size_t n = fread(text, 1, sizeof text - 1, f);
            text[n] = 0;
            fclose(f);
        }
        char c[3];
        nm_crda_parse(text, c);
        if (!strcmp(c, "00"))
            c[0] = 0;
        if (strcmp(c, sys_country) != 0)
            logmsg("Wi-Fi country: %s (%s)", c[0] ? c : "none, the world domain", crda_path);
        snprintf(sys_country, sizeof sys_country, "%s", c);
    }
    char want[3];
    if (!nm_country_wanted(w, sys_country, want))
        return;
    /* (once per driver instance and code once it is told or wifi.conf has its own; review
     *  1: any other answer is tried again, 5 s, then doubling up to 5 minutes, and logged
     *  once per instance and code) */
    char key[24];
    snprintf(key, sizeof key, "%s/%s", w->instance, want);
    if (!strcmp(key, country_told))
        return;
    if (strcmp(key, country_failed) != 0) {
        country_backoff = 0;
        country_retry_at = 0;
    }
    if (t < country_retry_at)
        return;
    int r = wifi_req('K', (const uint8_t *)want, 2, NULL, NULL, 0);
    if (r == 0 || r == -EBUSY) {
        snprintf(country_told, sizeof country_told, "%s", key);
        country_failed[0] = 0;
        if (r == 0)
            logmsg("Wi-Fi country %s told to the driver", want);
        else
            logmsg("Wi-Fi country %s not told: /etc/hydra/wifi.conf sets its own (country=)", want);
        return;
    }
    country_backoff = nm_country_backoff(country_backoff);
    country_retry_at = t + country_backoff;
    if (strcmp(key, country_failed) != 0) {
        snprintf(country_failed, sizeof country_failed, "%s", key);
        logmsg("Wi-Fi country %s not taken by the driver: %s (tried again, every %lld s at first)", want, strerror(-r),
               country_backoff / 1000);
    }
}

static int wi_roams;

static void refresh_wifi(void) {
    static char text[8192];
    int r = wifi_req('I', NULL, 0, NULL, text, sizeof text);
    struct winfo w;
    if (r != 0 || winfo_parse(text, &w) != 0)
        memset(&w, 0, sizeof w);
    int dv = dev_wifi();
    int present = w.valid && w.adapter;
    /* wave 25: a restarted driver (another instance, wlan0 never gone): as gone and back */
    if (present && dv >= 0 && nm_instance_changed(&wi, &w)) {
        logmsg("Wi-Fi driver restarted (instance %s -> %s)", wi.instance, w.instance);
        resume_note(dv, "the Wi-Fi driver restarted");
        dev_remove(dv);
        dv = -1;
        memset(&wi, 0, sizeof wi);
    }
    if (!present) {
        wi = w;
        if (dv >= 0) {
            resume_note(dv, r == -ENODEV ? "the Wi-Fi driver went (restart?)" : "the Wi-Fi adapter went");
            dev_remove(dv);
        }
        if (r != 0 && r != -ENODEV && r != -EAGAIN)
            vlog("Wi-Fi driver: %s", strerror(-r));
        if ((r == -EPERM || r == -EACCES || r == -ENXIO) && wifi_fd >= 0) {
            close(wifi_fd);
            wifi_fd = -1;
        }
        return;
    }
    int list_due = w.last_scan != wi.last_scan || !wi.valid || (wi.scanning && !w.scanning);
    long long old_stamp = scan_stamp;
    if (w.last_scan >= 0) {
        long long t = boottime_ms(), cand = t - w.last_scan * 1000;
        if (scan_stamp < 0)
            scan_stamp = cand;
        else if ((wi.valid && wi.scanning && !w.scanning) || cand > scan_stamp + 1500)
            scan_stamp = t;
    } else
        scan_stamp = -1;
    if (scan_stamp >= 0 && scan_stamp != old_stamp)
        scan_gen++; /* a completed scan (the access points' ageing) */
    if ((long long)w.caps != caps_logged) {
        logmsg("Wi-Fi driver caps:%s%s%s%s", w.caps & WCAP_SAE ? " sae" : "", w.caps & WCAP_PMF ? " pmf" : "", w.caps & WCAP_H2E ? " h2e" : "",
               w.caps ? "" : " none (WPA2-PSK only; WPA3 transition networks are shown and joined as WPA2)");
        caps_logged = w.caps;
    }
    if (strcmp(w.akm, wi.akm) != 0 || w.pmf != wi.pmf || w.sae_fallback != wi.sae_fallback) {
        if (w.akm[0])
            logmsg("Wi-Fi link: method %s, management frame protection %s%s", !strcmp(w.akm, "sae") ? "SAE (WPA3)" : !strcmp(w.akm, "psk") ? "PSK (WPA2)" : "open",
                   w.pmf == 1 ? "on" : w.pmf == 0 ? "off" : "not told", w.sae_fallback ? "; SAE failed on this transition network, PSK used" : "");
    }
    wi = w;
    if (dv < 0) {
        dv = dev_add("wlan0", NM_DEVICE_TYPE_WIFI);
        if (dv < 0)
            return;
        list_due = 1;
    }
    country_work(&w); /* wave 25 */
    struct device *v = &devs[dv];
    struct nlink *l = link_by_name("wlan0");
    v->ifindex = l ? l->ifindex : 0;
    snprintf(v->hw, sizeof v->hw, "%s", w.mac);
    for (char *p = v->hw; *p; p++)
        *p = (char)toupper((unsigned char)*p);
    v->carrier = !strcmp(w.link, "authorized");
    v->lower_up = v->carrier;
    v->ifup = !l || (l->flags & IFF_UP) || v->carrier; /* (the adapter is there) */
    if (fake_mode) {
        inet_pton(AF_INET, "10.0.9.2", &v->addr);
        v->prefix = 24;
        if (!v->carrier)
            v->addr = 0;
    } else {
        v->addr = l && v->carrier ? l->addr : 0;
        v->prefix = l ? l->prefix : 0;
    }
    if (list_due || scan_requested) {
        refresh_aps(dv);
        scan_requested = 0;
    }
    int aa = active_ap();
    if (aa >= 0 && w.has_signal)
        aps[aa].signal = w.signal;
    /* wave 25: the connection that was active before the driver went */
    resume_try(dv, &w);
    if (w.roams != wi_roams) {
        if (w.roams > wi_roams && w.bssid[0])
            logmsg("Wi-Fi roamed to %s (same network; %d roams)", w.bssid, w.roams);
        wi_roams = w.roams;
    }
    /* our activation, or the driver's own link */
    int a = v->ac;
    if (a >= 0 && acts[a].used && !acts[a].external) {
        struct active *x = &acts[a];
        if (x->asking)
            return;
        if (!x->sent) {
            v->state = NM_DEVICE_STATE_PREPARE;
            return;
        }
        struct act_view av;
        struct conn *c = &conns[x->conn];
        act_eval(&w, c->c.ssid, c->c.ssid_len, v->addr != 0, (long)(now_ms() - x->started), &av);
        if (av.failed) {
            int ac_reason = av.reason == NM_REASON_NO_SECRETS ? NM_AC_REASON_NO_SECRETS
                            : av.reason == NM_REASON_REMOVED ? NM_AC_REASON_DEVICE_REMOVED
                                                             : NM_AC_REASON_DEVICE_DISCONNECTED;
            if (x->state == NM_AC_STATE_ACTIVATED) {
                logmsg("%s: connection lost (%s)", c->c.id, av.why ? av.why : "?");
                v->state = NM_DEVICE_STATE_DISCONNECTED;
                v->reason = av.reason;
                act_end(a, ac_reason);
            } else {
                /* (the driver keeps trying a network it was told to join: told to stop) */
                activation_failed(a, av.reason, (uint32_t)ac_reason, av.why ? av.why : "?");
            }
            return;
        }
        if (av.need_secrets) {
            nm_wipe(x->psk, sizeof x->psk);
            if (!(c->flags & (CF_EXTERNAL | CF_GENERATED)) && c->c.psk_flags == 0 && c->c.psk[0]) {
                /* the system's saved passphrase was refused: it is not used again */
                nm_wipe(c->c.psk, sizeof c->c.psk);
            }
            x->asked_new = 1;
            ask_agent(a, 0);
            return;
        }
        /* wave 24 review 2: SAE confirms keep failing; the driver keeps the password (a
         * forged confirm must not wipe it) and tries again: a password dialog may give a
         * new one (the saved one stays until then) */
        if (av.pw_doubt && !x->asked_doubt) {
            x->asked_doubt = 1;
            if (agent_for(a, 0) >= 0) {
                logmsg("%s: SAE confirm failed - the password may be wrong; asking the secret agent for a new one (the driver keeps trying the current one)", c->c.id);
                x->asked_new = 1;
                ask_agent(a, 0);
                return;
            }
            logmsg("%s: SAE confirm failed - the password may be wrong; no secret agent to ask, the driver keeps trying the current one", c->c.id);
        }
        if (av.done && x->state != NM_AC_STATE_ACTIVATED) {
            x->state = NM_AC_STATE_ACTIVATED;
            c->c.timestamp = (unsigned long long)time(NULL);
            /* wave 24 review 2: Transition Disable: the profile becomes sae (kept on disk) */
            const char *nk = nm_td_key_mgmt(&w, c->c.key_mgmt);
            if (nk && !(c->flags & (CF_EXTERNAL | CF_GENERATED))) {
                logmsg("%s: the access point disabled WPA2/WPA3 transition (Transition Disable): key-mgmt %s -> %s", c->c.id, c->c.key_mgmt, nk);
                snprintf(c->c.key_mgmt, sizeof c->c.key_mgmt, "%s", nk);
            }
            if (!(c->flags & (CF_UNSAVED | CF_EXTERNAL | CF_GENERATED)))
                conn_save(x->conn);
            logmsg("%s: connected (key-mgmt %s; the driver used %s, pmf %s%s)", c->c.id, c->c.key_mgmt[0] ? c->c.key_mgmt : "none",
                   w.akm[0] ? w.akm : "a method it did not tell", w.pmf == 1 ? "on" : w.pmf == 0 ? "off" : "?", w.sae_fallback ? ", SAE fell back to PSK" : "");
            if (x->save_to_agent)
                save_to_agent(a);
            nm_wipe(x->psk, sizeof x->psk);
        } else if (!av.done && x->state == NM_AC_STATE_ACTIVATED) {
            /* (associated again after a drop: the driver rejoins by itself) */
            x->state = NM_AC_STATE_ACTIVATING;
        }
        v->state = av.dev_state;
        v->reason = NM_REASON_NONE;
        return;
    }
    /* no activation of ours */
    uint32_t st = wireless_enabled ? wifi_idle_state(&w, v->addr != 0) : NM_DEVICE_STATE_UNAVAILABLE;
    int linked = strcmp(w.link, "idle") != 0 && w.ssid_len > 0;
    if (a >= 0 && acts[a].used && acts[a].external) {
        struct conn *c = &conns[acts[a].conn];
        if (!linked || !ssid_eq(c->c.ssid, c->c.ssid_len, w.ssid, w.ssid_len)) {
            act_end(a, NM_AC_REASON_DEVICE_DISCONNECTED);
            a = -1;
        } else
            acts[a].state = st == NM_DEVICE_STATE_ACTIVATED ? NM_AC_STATE_ACTIVATED : NM_AC_STATE_ACTIVATING;
    }
    if ((a < 0 || !acts[a].used) && linked) {
        external_link(dv);
        if (v->ac >= 0)
            acts[v->ac].state = st == NM_DEVICE_STATE_ACTIVATED ? NM_AC_STATE_ACTIVATED : NM_AC_STATE_ACTIVATING;
    }
    if (v->state != st)
        v->reason = NM_REASON_NONE;
    v->state = st;
    if (st == NM_DEVICE_STATE_DISCONNECTED)
        autoconnect(dv);
}

/* A saved Wi-Fi connection with autoconnect whose network was heard: the best is joined
 * (priority, then the last used), unless the driver is told to follow something itself
 * (wifi.conf, the console). */
static void autoconnect(int dv) {
    if (!wireless_enabled || devs[dv].ac >= 0 || wi.target_len >= 0 || wi.scanning)
        return;
    long long t = now_ms();
    int best = -1, best_ap = -1;
    for (int i = 0; i < MAX_CONN; i++) {
        struct conn *c = &conns[i];
        if (!c->used || c->c.type != NMC_WIFI || !c->c.autoconnect || c->user_blocked || t < c->blocked_until ||
            (c->flags & (CF_EXTERNAL | CF_GENERATED)))
            continue;
        /* a passphrase: the system's, or an agent to ask (the user's session) */
        if (c->c.key_mgmt[0] && !c->c.psk[0] && !conn_has_agent(i))
            continue;
        /* (a key-mgmt the driver cannot do, sae without SAE: not tried, activate says why) */
        if (nm_key_mgmt_check(c->c.key_mgmt, wi.caps))
            continue;
        int ap = -1;
        for (int a = 0; a < MAX_AP; a++)
            if (aps[a].used && aps[a].dev == dv && aps[a].joinable && ssid_eq(aps[a].ssid, aps[a].ssid_len, c->c.ssid, c->c.ssid_len) &&
                (ap < 0 || aps[a].signal > aps[ap].signal))
                ap = a;
        if (ap < 0)
            continue;
        if (best < 0 || c->c.prio > conns[best].c.prio || (c->c.prio == conns[best].c.prio && c->c.timestamp > conns[best].c.timestamp)) {
            best = i;
            best_ap = ap;
        }
    }
    if (best < 0)
        return;
    char err[200];
    logmsg("autoconnect: %s", conns[best].c.id);
    if (activate(best, dv, best_ap, NULL, NULL, err, sizeof err) < 0)
        logmsg("autoconnect of %s: %s", conns[best].c.id, err);
}

/* Device.Statistics: copied from the links when due */
static void refresh_stats(int force) {
    long long t = now_ms();
    for (int i = 0; i < MAX_DEV; i++) {
        struct device *v = &devs[i];
        if (!v->used || (!force && (!v->stats_rate || t < v->stats_due)))
            continue;
        struct nlink *l = link_by_name(v->iface);
        v->rx = l ? l->rx : 0;
        v->tx = l ? l->tx : 0;
        v->stats_due = t + v->stats_rate;
    }
}

/* the shortest statistics rate asked for, 0: none */
static int stats_period(void) {
    int p = 0;
    for (int i = 0; i < MAX_DEV; i++)
        if (devs[i].used && devs[i].stats_rate && (!p || (int)devs[i].stats_rate < p))
            p = (int)devs[i].stats_rate;
    return p;
}

static void refresh(void) {
    long long t = now_ms();
    read_links();
    last_links = t;
    refresh_wired();
    refresh_wifi();
    refresh_stats(0);
    vpn_poll(); /* w29-p */
    last_info = t;
    announce();
}

/* ---------------------------------------------------------------------------------------
 * method calls
 * ------------------------------------------------------------------------------------- */

static void send_reply(DBusMessage *r) {
    /* objects a call made (an ActiveConnection, a Settings.Connection) are announced
     * before the reply that names them: libnm looks them up when the reply comes */
    announce();
    dbus_connection_send(bus, r, NULL);
    dbus_message_unref(r);
}

static DBusMessage *reply_paths(DBusMessage *m, char paths[][80], int n) {
    DBusMessage *r = dbus_message_new_method_return(m);
    It it, a;
    dbus_message_iter_init_append(r, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "o", &a);
    for (int i = 0; i < n; i++) {
        const char *p = paths[i];
        dbus_message_iter_append_basic(&a, DBUS_TYPE_OBJECT_PATH, &p);
    }
    dbus_message_iter_close_container(&it, &a);
    return r;
}

/* the deferred part of a call that polkit must allow first. The objects are kept by id and
 * looked up again when polkit answers: a slot may hold another object by then (the wait can
 * last two minutes; review 1, M4). */
enum {
    P_ADD_ACTIVATE = 1,
    P_ACTIVATE,
    P_DEACTIVATE,
    P_ADD,
    P_UPDATE,
    P_DELETE,
    P_SECRETS,
    P_WIRELESS,
    P_DISCONNECT,
    P_CLEAR,
    P_SAVE,
    P_SCAN,
    P_RATE
};
struct pending_op {
    int kind;
    int conn_id, dev_id, ap_id, act_id; /* 0: none */
    int save;
    int v2;
    struct sin s;
    int has_s;
    dbus_bool_t flag;
    uint32_t rate;
};

static struct pending_op *op_new(int kind) {
    struct pending_op *o = calloc(1, sizeof *o);
    if (o)
        o->kind = kind;
    return o;
}

static DBusMessage *no_memory(DBusMessage *m) {
    return dbus_message_new_error(m, DBUS_ERROR_NO_MEMORY, "out of memory");
}

static void op_free(struct pending_op *o) {
    if (o->has_s)
        sin_wipe(&o->s);
    free(o);
}

static int conn_by_id(int id) {
    for (int i = 0; id > 0 && i < MAX_CONN; i++)
        if (conns[i].used && conns[i].id == id)
            return i;
    return -1;
}
static int dev_by_id(int id) {
    for (int i = 0; id > 0 && i < MAX_DEV; i++)
        if (devs[i].used && devs[i].id == id)
            return i;
    return -1;
}
static int ap_by_id(int id) {
    for (int i = 0; id > 0 && i < MAX_AP; i++)
        if (aps[i].used && aps[i].id == id)
            return i;
    return -1;
}

/* the caller's user name (0), or -1 */
static int caller_name(DBusMessage *m, uid_t *uid, char *n, size_t len) {
    return sender_uid(dbus_message_get_sender(m), uid) == 0 && user_name(*uid, n, len) == 0 ? 0 : -1;
}

static int conn_owned_by_caller(int ci, DBusMessage *m) {
    if (!conns[ci].c.perm_user[0])
        return 0;
    uid_t uid;
    char n[64];
    return caller_name(m, &uid, n, sizeof n) == 0 && !strcmp(n, conns[ci].c.perm_user);
}

/* Whether connection ci is the caller's to see: one for every user, or the caller's own
 * (root sees all), as with NetworkManager (review 1, L7). */
static int conn_visible(int ci, DBusMessage *m) {
    if (!conns[ci].c.perm_user[0])
        return 1;
    uid_t uid;
    if (sender_uid(dbus_message_get_sender(m), &uid) != 0)
        return 0;
    return uid == 0 || conn_owned_by_caller(ci, m);
}

/* Whether the caller may make `user` a connection's user: only itself, root anyone
 * ("" is every user's: polkit's modify.system decides; review 1, M2). */
static int perm_user_ok(DBusMessage *m, const char *user) {
    if (!user[0])
        return 1;
    uid_t uid;
    char n[64];
    if (sender_uid(dbus_message_get_sender(m), &uid) != 0)
        return 0;
    return uid == 0 || (user_name(uid, n, sizeof n) == 0 && !strcmp(n, user));
}

/* the connections of `user` (NULL: of any user) */
static int user_conn_count(const char *user) {
    int n = 0;
    for (int i = 0; i < MAX_CONN; i++)
        if (conns[i].used && conns[i].c.perm_user[0] && (!user || !strcmp(conns[i].c.perm_user, user)))
            n++;
    return n;
}

/* Whether uuid u may be given to a new connection: not one in use (by anyone: the answer is
 * the same whether the caller may see that connection or not, and a uuid is 122 random
 * bits) and not one of the generated wired connections', of the cards there are and of the
 * usual names (review 2, L-7; wired_conn also steps aside for a uuid in use). */
static int uuid_free(const char *u, int self) {
    for (int i = 0; i < MAX_CONN; i++)
        if (i != self && conns[i].used && !strcmp(conns[i].c.uuid, u))
            return 0;
    char g[40], seed[64];
    for (int i = 0; i < MAX_DEV; i++)
        if (devs[i].used && devs[i].type == NM_DEVICE_TYPE_ETHERNET) {
            snprintf(seed, sizeof seed, "hydra-wired-%s", devs[i].iface);
            name_uuid(seed, g);
            if (!strcmp(g, u))
                return 0;
        }
    static const char *const pre[] = {"eth", "usb", "enp0s", "eno", "ens", "enx"};
    for (size_t k = 0; k < sizeof pre / sizeof pre[0]; k++)
        for (int n = 0; n < 32; n++) {
            snprintf(seed, sizeof seed, "hydra-wired-%s%d", pre[k], n);
            name_uuid(seed, g);
            if (!strcmp(g, u))
                return 0;
        }
    return 1;
}

static const char *modify_action(int user_conn) {
    return user_conn ? "org.freedesktop.NetworkManager.settings.modify.own" : "org.freedesktop.NetworkManager.settings.modify.system";
}

static void reply_activation(DBusMessage *m, int ci, int a, int v2) {
    DBusMessage *r = dbus_message_new_method_return(m);
    char cp[80], ap[80];
    conn_path(ci, cp, sizeof cp);
    act_path(a, ap, sizeof ap);
    const char *c1 = cp, *a1 = ap;
    if (v2 >= 0) {
        dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &c1, DBUS_TYPE_OBJECT_PATH, &a1, DBUS_TYPE_INVALID);
        if (v2 == 1) {
            It it, d;
            dbus_message_iter_init_append(r, &it);
            dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &d);
            dbus_message_iter_close_container(&it, &d);
        }
    } else
        dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &a1, DBUS_TYPE_INVALID);
    send_reply(r);
}

static void op_decided(DBusMessage *m, int ok, void *data) {
    struct pending_op *o = data;
    char err[220] = "";
    if (ok <= 0) {
        int settings = o->kind == P_ADD || o->kind == P_UPDATE || o->kind == P_DELETE || o->kind == P_SECRETS || o->kind == P_CLEAR ||
                       o->kind == P_SAVE;
        reply_error(m, settings ? ERR_SETTINGS_PERM : ERR_PERM,
                    ok < 0 ? "Too many requests of this caller wait for polkit; try again later" : "Not authorized (polkit)");
        op_free(o);
        return;
    }
    /* (the objects as they are now) */
    int oci = conn_by_id(o->conn_id), odv = dev_by_id(o->dev_id), oapx = ap_by_id(o->ap_id), oai = act_by_id(o->act_id);
    uid_t req;
    int has_req = sender_uid(dbus_message_get_sender(m), &req) == 0;
    switch (o->kind) {
    case P_ADD_ACTIVATE: {
        if (odv < 0) {
            reply_error(m, ERR_UNKNOWN_DEV, "the device went away");
            break;
        }
        if (o->ap_id && oapx < 0) {
            /* (the access point left the scan list while polkit was asked) */
            reply_error(m, ERR_DEV_INVALID_CONN, "The access point given (specific_object) is no longer in the scan list; scan again and choose the network once more.");
            break;
        }
        if (o->s.perm_user[0] && (user_conn_count(o->s.perm_user) >= MAX_USER_CONN || user_conn_count(NULL) >= MAX_USERS_CONN)) {
            reply_error(m, ERR_SETTINGS_FAILED, "too many connections of this user");
            break;
        }
        int ci = conn_new(0);
        if (ci < 0) {
            reply_error(m, ERR_SETTINGS_FAILED, "too many connections");
            break;
        }
        if (apply_settings(&conns[ci].c, &o->s, oapx, 1, err, sizeof err) != 0 || !uuid_free(conns[ci].c.uuid, ci)) {
            if (!err[0])
                snprintf(err, sizeof err, "connection.uuid is in use or reserved");
            conn_free(ci);
            reply_error(m, ERR_SETTINGS_INVALID, err);
            break;
        }
        if (!conn_available_on(ci, odv)) {
            conn_free(ci);
            reply_error(m, ERR_NOT_AVAILABLE, "the connection does not fit the device");
            break;
        }
        /* the passphrase: kept by the system only when its flags say so */
        char psk[NM_PSK_MAX + 1];
        snprintf(psk, sizeof psk, "%s", conns[ci].c.psk);
        if (conns[ci].c.psk_flags)
            nm_wipe(conns[ci].c.psk, sizeof conns[ci].c.psk);
        conns[ci].flags = 0;
        if (conn_save(ci) != 0)
            conns[ci].flags = CF_UNSAVED;
        int a = activate(ci, odv, oapx, psk[0] ? psk : NULL, has_req ? &req : NULL, err, sizeof err);
        nm_wipe(psk, sizeof psk);
        if (a < 0) {
            reply_error(m, ERR_FAILED, err);
            break;
        }
        logmsg("new connection %s (%s) added and activated", conns[ci].c.id, conns[ci].c.perm_user[0] ? "the user's" : "every user's");
        reply_activation(m, ci, a, o->v2);
        break;
    }
    case P_ACTIVATE: {
        /* w29-p begin: a VPN, as the caller (hydra-vpn's PKEXEC_UID) */
        if (oci >= 0 && nm_is_vpn(conns[oci].c.type)) {
            int a = has_req ? vpn_activate(oci, req, err, sizeof err) : -1;
            if (a < 0)
                reply_error(m, ERR_FAILED, err[0] ? err : "the caller's uid is not known");
            else
                reply_activation(m, oci, a, -1);
            break;
        }
        /* w29-p end */
        if (oci < 0 || odv < 0) {
            reply_error(m, ERR_UNKNOWN_CONN, "the connection or device went away");
            break;
        }
        int a = activate(oci, odv, oapx, NULL, has_req ? &req : NULL, err, sizeof err);
        if (a < 0) {
            reply_error(m, ERR_FAILED, err);
            break;
        }
        reply_activation(m, oci, a, -1);
        break;
    }
    case P_DEACTIVATE:
    case P_DISCONNECT: {
        int a = oai;
        if (a < 0) {
            reply_error(m, ERR_NOT_ACTIVE, "The connection is not active");
            break;
        }
        if (acts[a].vpn) { /* w29-p: hydra-vpn down */
            vpn_deactivate(a);
            send_reply(dbus_message_new_method_return(m));
            break;
        }
        int dv = acts[a].dev;
        if (devs[dv].type == NM_DEVICE_TYPE_ETHERNET) {
            reply_error(m, ERR_FAILED, "wired cards are run by Hydra's net-server and cannot be disconnected here");
            break;
        }
        wifi_req('D', NULL, 0, NULL, NULL, 0);
        conns[acts[a].conn].user_blocked = 1;
        logmsg("%s: disconnected by the user", conns[acts[a].conn].c.id);
        devs[dv].state = NM_DEVICE_STATE_DEACTIVATING;
        devs[dv].reason = NM_REASON_USER_REQUESTED;
        acts[a].state = NM_AC_STATE_DEACTIVATING;
        announce();
        devs[dv].state = NM_DEVICE_STATE_DISCONNECTED;
        act_end(a, NM_AC_REASON_USER_DISCONNECTED);
        send_reply(dbus_message_new_method_return(m));
        break;
    }
    case P_ADD: {
        if (o->s.perm_user[0] && (user_conn_count(o->s.perm_user) >= MAX_USER_CONN || user_conn_count(NULL) >= MAX_USERS_CONN)) {
            reply_error(m, ERR_SETTINGS_FAILED, "too many connections of this user");
            break;
        }
        int ci = conn_new(0);
        if (ci < 0) {
            reply_error(m, ERR_SETTINGS_FAILED, "too many connections");
            break;
        }
        if (apply_settings(&conns[ci].c, &o->s, -1, 1, err, sizeof err) != 0 || !uuid_free(conns[ci].c.uuid, ci)) {
            conn_free(ci);
            reply_error(m, ERR_SETTINGS_INVALID, err[0] ? err : "connection.uuid is in use or reserved");
            break;
        }
        if (conns[ci].c.psk_flags)
            nm_wipe(conns[ci].c.psk, sizeof conns[ci].c.psk);
        conns[ci].flags = o->save ? 0 : CF_UNSAVED;
        if (o->save && conn_save(ci) != 0) {
            conn_free(ci);
            reply_error(m, ERR_SETTINGS_FAILED, "the keyfile could not be written");
            break;
        }
        logmsg("connection %s added", conns[ci].c.id);
        DBusMessage *r = dbus_message_new_method_return(m);
        char cp[80];
        conn_path(ci, cp, sizeof cp);
        const char *c1 = cp;
        dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &c1, DBUS_TYPE_INVALID);
        if (o->v2) {
            It it, d;
            dbus_message_iter_init_append(r, &it);
            dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &d);
            dbus_message_iter_close_container(&it, &d);
        }
        send_reply(r);
        break;
    }
    case P_UPDATE: {
        if (oci < 0) {
            reply_error(m, ERR_UNKNOWN_CONN, "the connection went away");
            break;
        }
        struct nmconn tmp = conns[oci].c;
        if (apply_settings(&tmp, &o->s, -1, 0, err, sizeof err) != 0) {
            nmc_wipe(&tmp);
            reply_error(m, ERR_SETTINGS_INVALID, err);
            break;
        }
        if (tmp.psk_flags)
            nm_wipe(tmp.psk, sizeof tmp.psk);
        /* w29-p begin (review 2, 1): a VPN renamed: hydra-vpn's copy under the old name goes;
         * review 3 (4): not while it is connected (its copy is in use, and the running
         * tunnel would no longer be known as this connection's) */
        {
            char ko[16], kn[16];
            if (nm_is_vpn(tmp.type) && nm_vpn_kept_name(&conns[oci].c, ko, sizeof ko) == 0 &&
                (nm_vpn_kept_name(&tmp, kn, sizeof kn) != 0 || strcmp(ko, kn))) {
                int on = 0;
                for (int a = 0; a < MAX_ACT; a++)
                    if (acts[a].used && acts[a].vpn && acts[a].conn == oci && acts[a].state <= NM_AC_STATE_ACTIVATED)
                        on = 1;
                if (on) {
                    nmc_wipe(&tmp);
                    reply_error(m, ERR_SETTINGS_FAILED, "the VPN is connected: disconnect it first, then change its name (connection.interface-name)");
                    break;
                }
                vpn_forget_add(&conns[oci].c);
                vpn_forget_cancel(&tmp); /* review 4: renamed back to a name queued for removal */
            }
        }
        /* w29-p end */
        conns[oci].c = tmp;
        nmc_wipe(&tmp);
        conns[oci].flags &= ~(uint32_t)(CF_GENERATED | CF_EXTERNAL);
        if (o->save)
            conn_save(oci);
        else
            conns[oci].flags |= CF_UNSAVED;
        char cp[80];
        conn_path(oci, cp, sizeof cp);
        emit_simple(cp, CONN_IFACE, "Updated", DBUS_TYPE_INVALID, NULL);
        DBusMessage *r = dbus_message_new_method_return(m);
        if (o->v2) {
            It it, d;
            dbus_message_iter_init_append(r, &it);
            dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &d);
            dbus_message_iter_close_container(&it, &d);
        }
        send_reply(r);
        break;
    }
    case P_DELETE: {
        int ci = oci;
        if (ci < 0) {
            reply_error(m, ERR_UNKNOWN_CONN, "the connection went away");
            break;
        }
        if (conns[ci].flags & CF_GENERATED) {
            reply_error(m, ERR_SETTINGS_NOTSUP, "the wired card's connection is Hydra's own and cannot be deleted");
            break;
        }
        vpn_conn_removed(ci); /* w29-p: its VPN down, its activation ended */
        for (int a = 0; a < MAX_ACT; a++)
            if (acts[a].used && acts[a].conn == ci) {
                if (devs[acts[a].dev].type == NM_DEVICE_TYPE_WIFI)
                    wifi_req('D', NULL, 0, NULL, NULL, 0);
                devs[acts[a].dev].state = NM_DEVICE_STATE_DISCONNECTED;
                act_end(a, NM_AC_REASON_CONNECTION_REMOVED);
            }
        if (conns[ci].filename[0] && unlink(conns[ci].filename) != 0 && errno != ENOENT)
            logmsg("cannot remove %s: %s", conns[ci].filename, strerror(errno));
        logmsg("connection %s deleted", conns[ci].c.id);
        conn_free(ci);
        send_reply(dbus_message_new_method_return(m));
        break;
    }
    case P_SECRETS: {
        if (oci < 0) {
            reply_error(m, ERR_UNKNOWN_CONN, "the connection went away");
            break;
        }
        DBusMessage *r = dbus_message_new_method_return(m);
        It it;
        dbus_message_iter_init_append(r, &it);
        append_settings(&it, oci, 1, conns[oci].c.psk);
        send_reply(r);
        break;
    }
    case P_CLEAR:
    case P_SAVE: {
        if (oci < 0) {
            reply_error(m, ERR_UNKNOWN_CONN, "the connection went away");
            break;
        }
        if (o->kind == P_CLEAR) {
            nm_wipe(conns[oci].c.psk, sizeof conns[oci].c.psk);
            nmc_wipe(&conns[oci].c); /* w29-p: the VPN secrets too */
            logmsg("%s: secrets cleared", conns[oci].c.id);
        }
        if (o->kind == P_SAVE || !(conns[oci].flags & CF_UNSAVED))
            conn_save(oci);
        send_reply(dbus_message_new_method_return(m));
        break;
    }
    case P_SCAN: {
        int r = wifi_req('C', NULL, 0, NULL, NULL, 0);
        if (r == 0) {
            vlog("scan requested");
            scan_requested = 1;
        } else
            vlog("scan request: %s (the table of the last scan is kept)", strerror(-r));
        send_reply(dbus_message_new_method_return(m));
        break;
    }
    case P_RATE: {
        if (odv < 0) {
            reply_error(m, ERR_UNKNOWN_DEV, "the device went away");
            break;
        }
        devs[odv].stats_rate = o->rate == 0 ? 0 : o->rate < 500 ? 500 : o->rate;
        read_links();
        refresh_stats(1);
        send_reply(dbus_message_new_method_return(m));
        break;
    }
    case P_WIRELESS: {
        wireless_enabled = o->flag;
        logmsg("Wi-Fi switched %s", wireless_enabled ? "on" : "off");
        if (!wireless_enabled) {
            int dv = dev_wifi();
            if (dv >= 0 && devs[dv].ac >= 0) {
                wifi_req('D', NULL, 0, NULL, NULL, 0);
                act_end(devs[dv].ac, NM_AC_REASON_USER_DISCONNECTED);
            }
        }
        send_reply(dbus_message_new_method_return(m));
        break;
    }
    }
    op_free(o);
    refresh();
}

static int act_by_path_arg(DBusMessage *m) {
    const char *p;
    if (!dbus_message_get_args(m, NULL, DBUS_TYPE_OBJECT_PATH, &p, DBUS_TYPE_INVALID))
        return -2;
    return act_of_path(p);
}

/* GetPermissions: every action at once (polkit asked without a dialog). */
static const char *perm_actions[] = {
    "org.freedesktop.NetworkManager.enable-disable-network",
    "org.freedesktop.NetworkManager.enable-disable-wifi",
    "org.freedesktop.NetworkManager.enable-disable-wwan",
    "org.freedesktop.NetworkManager.enable-disable-wimax",
    "org.freedesktop.NetworkManager.sleep-wake",
    "org.freedesktop.NetworkManager.network-control",
    "org.freedesktop.NetworkManager.wifi.share.protected",
    "org.freedesktop.NetworkManager.wifi.share.open",
    "org.freedesktop.NetworkManager.settings.modify.system",
    "org.freedesktop.NetworkManager.settings.modify.own",
    "org.freedesktop.NetworkManager.settings.modify.hostname",
    "org.freedesktop.NetworkManager.settings.modify.global-dns",
    "org.freedesktop.NetworkManager.reload",
    "org.freedesktop.NetworkManager.checkpoint-rollback",
    "org.freedesktop.NetworkManager.enable-disable-statistics",
    "org.freedesktop.NetworkManager.enable-disable-connectivity-check",
    "org.freedesktop.NetworkManager.wifi.scan",
};
#define NPERM (int)(sizeof perm_actions / sizeof perm_actions[0])
struct perm_batch {
    DBusMessage *call;
    int queued; /* counted in pkq */
    int left;
    char result[NPERM][8];
};
struct perm_one {
    struct perm_batch *b;
    int k;
};

static void perm_finish(struct perm_batch *b) {
    DBusMessage *r = dbus_message_new_method_return(b->call);
    It it, d, e;
    dbus_message_iter_init_append(r, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{ss}", &d);
    for (int k = 0; k < NPERM; k++) {
        const char *a = perm_actions[k], *v = b->result[k];
        dbus_message_iter_open_container(&d, DBUS_TYPE_DICT_ENTRY, NULL, &e);
        dbus_message_iter_append_basic(&e, DBUS_TYPE_STRING, &a);
        dbus_message_iter_append_basic(&e, DBUS_TYPE_STRING, &v);
        dbus_message_iter_close_container(&d, &e);
    }
    dbus_message_iter_close_container(&it, &d);
    send_reply(r);
    if (b->queued)
        pkq_put(b->call);
    dbus_message_unref(b->call);
    free(b);
}

static void perm_done(DBusPendingCall *pc, void *data) {
    struct perm_one *o = data;
    DBusMessage *r = dbus_pending_call_steal_reply(pc);
    It it, st;
    dbus_bool_t a = FALSE, ch = FALSE;
    if (r && dbus_message_get_type(r) == DBUS_MESSAGE_TYPE_METHOD_RETURN && dbus_message_iter_init(r, &it) &&
        dbus_message_iter_get_arg_type(&it) == DBUS_TYPE_STRUCT) {
        dbus_message_iter_recurse(&it, &st);
        if (dbus_message_iter_get_arg_type(&st) == DBUS_TYPE_BOOLEAN)
            dbus_message_iter_get_basic(&st, &a);
        dbus_message_iter_next(&st);
        if (dbus_message_iter_get_arg_type(&st) == DBUS_TYPE_BOOLEAN)
            dbus_message_iter_get_basic(&st, &ch);
    }
    if (r)
        dbus_message_unref(r);
    snprintf(o->b->result[o->k], 8, "%s", a ? "yes" : ch ? "auth" : "no");
    if (--o->b->left == 0)
        perm_finish(o->b);
    free(o);
}

static void get_permissions(DBusMessage *m) {
    struct perm_batch *b = calloc(1, sizeof *b);
    if (!b) {
        send_reply(no_memory(m));
        return;
    }
    b->call = dbus_message_ref(m);
    uid_t uid = 1;
    const char *sender = dbus_message_get_sender(m);
    int all = no_polkit || (sender && sender_uid(sender, &uid) == 0 && uid == 0);
    for (int k = 0; k < NPERM; k++)
#ifdef HYDRA_NM_TEST
        snprintf(b->result[k], 8, "%s", all || (test_pk && test_pk_answer(perm_actions[k])) ? "yes" : "no");
#else
        snprintf(b->result[k], 8, "%s", all ? "yes" : "no");
#endif
    if (all || test_pk) {
        perm_finish(b);
        return;
    }
    /* (one batch counts as one waiting question of its caller: review 2, L-8) */
    if (!sender || pkq_take(sender) != 0) {
        perm_finish(b);
        return;
    }
    b->queued = 1;
    b->left = NPERM;
    for (int k = 0; k < NPERM; k++) {
        DBusMessage *q = pk_message(sender, perm_actions[k], 0);
        DBusPendingCall *pc = NULL;
        struct perm_one *o = calloc(1, sizeof *o);
        if (!o || !q || !dbus_connection_send_with_reply(bus, q, &pc, 25000) || !pc) {
            if (q)
                dbus_message_unref(q);
            free(o);
            if (--b->left == 0)
                perm_finish(b);
            continue;
        }
        dbus_message_unref(q);
        o->b = b;
        o->k = k;
        dbus_pending_call_set_notify(pc, perm_done, o, NULL);
        dbus_pending_call_unref(pc);
    }
}

static DBusMessage *handle_manager(DBusMessage *m, const char *member) {
    if (!strcmp(member, "GetDevices") || !strcmp(member, "GetAllDevices")) {
        char p[MAX_DEV][80];
        int n = 0;
        for (int t = NM_DEVICE_TYPE_ETHERNET; t <= NM_DEVICE_TYPE_WIFI; t++)
            for (int i = 0; i < MAX_DEV; i++)
                if (devs[i].used && devs[i].type == t)
                    dev_path(i, p[n++], 80);
        return reply_paths(m, p, n);
    }
    if (!strcmp(member, "GetDeviceByIpIface")) {
        const char *n;
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &n, DBUS_TYPE_INVALID))
            return dbus_message_new_error(m, DBUS_ERROR_INVALID_ARGS, "s expected");
        int i = dev_find_iface(n);
        if (i < 0)
            return dbus_message_new_error(m, ERR_UNKNOWN_DEV, "No device found for the requested iface");
        char p[1][80];
        dev_path(i, p[0], 80);
        DBusMessage *r = dbus_message_new_method_return(m);
        const char *pp = p[0];
        dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &pp, DBUS_TYPE_INVALID);
        return r;
    }
    if (!strcmp(member, "ActivateConnection")) {
        const char *cp, *dp, *sp;
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_OBJECT_PATH, &cp, DBUS_TYPE_OBJECT_PATH, &dp, DBUS_TYPE_OBJECT_PATH, &sp, DBUS_TYPE_INVALID))
            return dbus_message_new_error(m, DBUS_ERROR_INVALID_ARGS, "ooo expected");
        int ci = conn_of_path(cp);
        if (ci < 0)
            return dbus_message_new_error(m, ERR_UNKNOWN_CONN, "Connection not found");
        /* w29-p begin: a VPN needs no device (hydra-vpn runs it) */
        if (nm_is_vpn(conns[ci].c.type)) {
            if (!conn_visible(ci, m))
                return dbus_message_new_error(m, ERR_PERM, "The connection is not visible to this user.");
            struct pending_op *o = op_new(P_ACTIVATE);
            if (!o)
                return no_memory(m);
            o->conn_id = conns[ci].id;
            /* (review 1, bug 1: hydra-vpn's VPN reroutes every user's traffic: the
             * administrator's settings.modify.system, not network-control) */
            pk_check(m, "org.freedesktop.NetworkManager.settings.modify.system", op_decided, o);
            return NULL;
        }
        /* w29-p end */
        int dv = dev_of_path(dp);
        if (dv < 0)
            for (int i = 0; i < MAX_DEV; i++)
                if (devs[i].used && conn_available_on(ci, i)) {
                    dv = i;
                    break;
                }
        if (dv < 0 || !conn_available_on(ci, dv))
            return dbus_message_new_error(m, ERR_UNKNOWN_DEV, "No suitable device found for this connection");
        /* (a user's connection only by its user, or root: review 1, L7) */
        if (!conn_visible(ci, m))
            return dbus_message_new_error(m, ERR_PERM, "The connection is not visible to this user.");
        struct pending_op *o = op_new(P_ACTIVATE);
        if (!o)
            return no_memory(m);
        o->conn_id = conns[ci].id;
        o->dev_id = devs[dv].id;
        int apx = ap_of_path(sp);
        o->ap_id = apx >= 0 ? aps[apx].id : 0;
        pk_check(m, "org.freedesktop.NetworkManager.network-control", op_decided, o);
        return NULL;
    }
    if (!strcmp(member, "AddAndActivateConnection") || !strcmp(member, "AddAndActivateConnection2")) {
        It it;
        struct pending_op *o = op_new(P_ADD_ACTIVATE);
        if (!o)
            return no_memory(m);
        o->v2 = !strcmp(member, "AddAndActivateConnection2");
        o->has_s = 1;
        const char *dp = "/", *sp = "/";
        if (!dbus_message_iter_init(m, &it) || parse_settings(&it, &o->s) != 0) {
            DBusMessage *r = dbus_message_new_error(m, ERR_SETTINGS_INVALID, o->s.err[0] ? o->s.err : "invalid settings");
            op_free(o);
            return r;
        }
        if (dbus_message_iter_next(&it) && dbus_message_iter_get_arg_type(&it) == DBUS_TYPE_OBJECT_PATH)
            dbus_message_iter_get_basic(&it, &dp);
        if (dbus_message_iter_next(&it) && dbus_message_iter_get_arg_type(&it) == DBUS_TYPE_OBJECT_PATH)
            dbus_message_iter_get_basic(&it, &sp);
        int dv = dev_of_path(dp), apx = ap_of_path(sp);
        if (dv < 0 && (o->s.has_ssid || apx >= 0))
            dv = dev_wifi();
        if (dv < 0) {
            op_free(o);
            return dbus_message_new_error(m, ERR_UNKNOWN_DEV, "No suitable device found");
        }
        /* (an access point that is not, or no longer, in the scan list: said so, rather than
         * a connection without its SSID; NetworkManager: "not in the scan list") */
        if (strcmp(sp, "/") != 0 && (apx < 0 || aps[apx].dev != dv)) {
            op_free(o);
            vlog("AddAndActivateConnection: unknown access point %s", sp);
            return dbus_message_new_error(m, ERR_DEV_INVALID_CONN,
                                          "The access point given (specific_object) is not in the scan list; scan again and choose the network once more.");
        }
        o->dev_id = devs[dv].id;
        o->ap_id = apx >= 0 ? aps[apx].id : 0;
        /* a user's own connection needs modify.own, one for every user modify.system */
        int own = o->s.has_perm && o->s.perm_user[0];
        if (own && !perm_user_ok(m, o->s.perm_user)) {
            op_free(o);
            return dbus_message_new_error(m, ERR_SETTINGS_PERM, "a connection may name only its caller as its user");
        }
        pk_check(m, modify_action(own), op_decided, o);
        return NULL;
    }
    if (!strcmp(member, "DeactivateConnection")) {
        int a = act_by_path_arg(m);
        if (a < 0)
            return dbus_message_new_error(m, ERR_NOT_ACTIVE, "The connection was not active.");
        struct pending_op *o = op_new(P_DEACTIVATE);
        if (!o)
            return no_memory(m);
        o->act_id = acts[a].id;
        /* w29-p (review 2, 2): a VPN's end changes every user's path, as its start does */
        pk_check(m, acts[a].vpn ? "org.freedesktop.NetworkManager.settings.modify.system" : "org.freedesktop.NetworkManager.network-control", op_decided, o);
        return NULL;
    }
    if (!strcmp(member, "GetPermissions")) {
        get_permissions(m);
        return NULL;
    }
    if (!strcmp(member, "state")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        uint32_t s = mgr_state();
        dbus_message_append_args(r, DBUS_TYPE_UINT32, &s, DBUS_TYPE_INVALID);
        return r;
    }
    if (!strcmp(member, "CheckConnectivity")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        uint32_t s = connectivity();
        dbus_message_append_args(r, DBUS_TYPE_UINT32, &s, DBUS_TYPE_INVALID);
        return r;
    }
    if (!strcmp(member, "GetLogging")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        const char *l = verbose ? "DEBUG" : "INFO", *d = "PLATFORM,WIFI,DEVICE";
        dbus_message_append_args(r, DBUS_TYPE_STRING, &l, DBUS_TYPE_STRING, &d, DBUS_TYPE_INVALID);
        return r;
    }
    if (!strcmp(member, "SetLogging") || !strcmp(member, "Reload"))
        return dbus_message_new_method_return(m);
    if (!strcmp(member, "Enable") || !strcmp(member, "Sleep")) {
        dbus_bool_t b = TRUE;
        dbus_message_get_args(m, NULL, DBUS_TYPE_BOOLEAN, &b, DBUS_TYPE_INVALID);
        if ((!strcmp(member, "Enable") && b) || (!strcmp(member, "Sleep") && !b))
            return dbus_message_new_method_return(m);
        return dbus_message_new_error(m, ERR_FAILED, "networking cannot be switched off on Hydra (Wi-Fi can)");
    }
    return dbus_message_new_error(m, DBUS_ERROR_UNKNOWN_METHOD, "not supported by Hydra's NetworkManager stand-in");
}

static DBusMessage *handle_settings(DBusMessage *m, const char *member) {
    if (!strcmp(member, "ListConnections")) {
        char p[MAX_CONN][80];
        int n = 0;
        for (int i = 0; i < MAX_CONN; i++)
            if (conns[i].used && conn_visible(i, m))
                conn_path(i, p[n++], 80);
        return reply_paths(m, p, n);
    }
    if (!strcmp(member, "GetConnectionByUuid")) {
        const char *u;
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &u, DBUS_TYPE_INVALID))
            return dbus_message_new_error(m, DBUS_ERROR_INVALID_ARGS, "s expected");
        int ci = conn_by_uuid(u);
        if (ci < 0 || !conn_visible(ci, m))
            return dbus_message_new_error(m, ERR_UNKNOWN_CONN, "No connection with the UUID was found.");
        char p[1][80];
        conn_path(ci, p[0], 80);
        DBusMessage *r = dbus_message_new_method_return(m);
        const char *pp = p[0];
        dbus_message_append_args(r, DBUS_TYPE_OBJECT_PATH, &pp, DBUS_TYPE_INVALID);
        return r;
    }
    if (!strcmp(member, "AddConnection") || !strcmp(member, "AddConnectionUnsaved") || !strcmp(member, "AddConnection2")) {
        It it;
        struct pending_op *o = op_new(P_ADD);
        if (!o)
            return no_memory(m);
        o->has_s = 1;
        o->save = strcmp(member, "AddConnectionUnsaved") != 0;
        o->v2 = !strcmp(member, "AddConnection2");
        if (!dbus_message_iter_init(m, &it) || parse_settings(&it, &o->s) != 0) {
            DBusMessage *r = dbus_message_new_error(m, ERR_SETTINGS_INVALID, o->s.err[0] ? o->s.err : "invalid settings");
            op_free(o);
            return r;
        }
        if (o->v2 && dbus_message_iter_next(&it) && dbus_message_iter_get_arg_type(&it) == DBUS_TYPE_UINT32) {
            uint32_t f;
            dbus_message_iter_get_basic(&it, &f);
            o->save = (f & 0x1) != 0; /* TO_DISK */
        }
        int own = o->s.has_perm && o->s.perm_user[0];
        if (own && !perm_user_ok(m, o->s.perm_user)) {
            op_free(o);
            return dbus_message_new_error(m, ERR_SETTINGS_PERM, "a connection may name only its caller as its user");
        }
        pk_check(m, modify_action(own), op_decided, o);
        return NULL;
    }
    if (!strcmp(member, "ReloadConnections")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        dbus_bool_t t = TRUE;
        dbus_message_append_args(r, DBUS_TYPE_BOOLEAN, &t, DBUS_TYPE_INVALID);
        return r;
    }
    if (!strcmp(member, "LoadConnections")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        dbus_bool_t t = TRUE;
        It it, a;
        dbus_message_iter_init_append(r, &it);
        dbus_message_iter_append_basic(&it, DBUS_TYPE_BOOLEAN, &t);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "s", &a);
        dbus_message_iter_close_container(&it, &a);
        return r;
    }
    return dbus_message_new_error(m, ERR_SETTINGS_NOTSUP, "not supported by Hydra's NetworkManager stand-in");
}

static DBusMessage *handle_conn(DBusMessage *m, int ci, const char *member) {
    /* (a user's connection is its user's and root's only, as with NetworkManager: review 1, L7) */
    if (!conn_visible(ci, m))
        return dbus_message_new_error(m, ERR_SETTINGS_PERM, "The connection is not visible to this user.");
    if (!strcmp(member, "GetSettings")) {
        DBusMessage *r = dbus_message_new_method_return(m);
        It it;
        dbus_message_iter_init_append(r, &it);
        append_settings(&it, ci, 0, NULL);
        return r;
    }
    int kind = !strcmp(member, "GetSecrets")     ? P_SECRETS
               : !strcmp(member, "Delete")       ? P_DELETE
               : !strcmp(member, "ClearSecrets") ? P_CLEAR
               : !strcmp(member, "Save")         ? P_SAVE
                                                 : 0;
    if (kind) {
        /* (ClearSecrets and Save too: they write the keyfile; review 1, H3) */
        struct pending_op *o = op_new(kind);
        if (!o)
            return no_memory(m);
        o->conn_id = conns[ci].id;
        /* w29-p (review 2, 2): deleting a VPN that runs ends it for every user */
        int vpn_on = 0;
        for (int a = 0; kind == P_DELETE && a < MAX_ACT; a++)
            vpn_on |= acts[a].used && acts[a].vpn && acts[a].conn == ci;
        pk_check(m, vpn_on ? "org.freedesktop.NetworkManager.settings.modify.system" : modify_action(conn_owned_by_caller(ci, m)), op_decided, o);
        return NULL;
    }
    if (!strcmp(member, "Update") || !strcmp(member, "UpdateUnsaved") || !strcmp(member, "Update2")) {
        It it;
        struct pending_op *o = op_new(P_UPDATE);
        if (!o)
            return no_memory(m);
        o->conn_id = conns[ci].id;
        o->has_s = 1;
        o->save = strcmp(member, "UpdateUnsaved") != 0;
        o->v2 = !strcmp(member, "Update2");
        if (!dbus_message_iter_init(m, &it) || parse_settings(&it, &o->s) != 0) {
            DBusMessage *r = dbus_message_new_error(m, ERR_SETTINGS_INVALID, o->s.err[0] ? o->s.err : "invalid settings");
            op_free(o);
            return r;
        }
        if (o->v2 && dbus_message_iter_next(&it) && dbus_message_iter_get_arg_type(&it) == DBUS_TYPE_UINT32) {
            uint32_t f;
            dbus_message_iter_get_basic(&it, &f);
            o->save = (f & 0x1) != 0;
        }
        /* a new user (or none) for a connection: only the caller itself, and with
         * modify.system (review 1, M2) */
        int changes_perm = o->s.has_perm && strcmp(o->s.perm_user, conns[ci].c.perm_user) != 0;
        if (changes_perm && !perm_user_ok(m, o->s.perm_user)) {
            op_free(o);
            return dbus_message_new_error(m, ERR_SETTINGS_PERM, "a connection may name only its caller as its user");
        }
        pk_check(m, changes_perm ? modify_action(0) : modify_action(conn_owned_by_caller(ci, m)), op_decided, o);
        return NULL;
    }
    return dbus_message_new_error(m, DBUS_ERROR_UNKNOWN_METHOD, "not supported by Hydra's NetworkManager stand-in");
}

static DBusMessage *handle_device(DBusMessage *m, int dv, const char *iface, const char *member) {
    if (!strcmp(iface, WIRELESS_IFACE) && (!strcmp(member, "GetAccessPoints") || !strcmp(member, "GetAllAccessPoints"))) {
        char p[MAX_AP][80];
        int n = 0;
        for (int a = 0; a < MAX_AP; a++)
            if (aps[a].used && aps[a].dev == dv)
                ap_path(a, p[n++], 80);
        return reply_paths(m, p, n);
    }
    if (!strcmp(iface, WIRELESS_IFACE) && !strcmp(member, "RequestScan")) {
        /* (polkit's wifi.scan: review 1, H3) */
        struct pending_op *o = op_new(P_SCAN);
        if (!o)
            return no_memory(m);
        o->dev_id = devs[dv].id;
        pk_check(m, "org.freedesktop.NetworkManager.wifi.scan", op_decided, o);
        return NULL;
    }
    if (!strcmp(member, "Disconnect")) {
        if (devs[dv].ac < 0)
            return dbus_message_new_error(m, NM_IFACE ".Device.NotActive", "This device is not active");
        struct pending_op *o = op_new(P_DISCONNECT);
        if (!o)
            return no_memory(m);
        o->act_id = acts[devs[dv].ac].id;
        pk_check(m, "org.freedesktop.NetworkManager.network-control", op_decided, o);
        return NULL;
    }
    if (!strcmp(member, "GetAppliedConnection")) {
        if (devs[dv].ac < 0)
            return dbus_message_new_error(m, NM_IFACE ".Device.NotActive", "Device is not activated");
        DBusMessage *r = dbus_message_new_method_return(m);
        It it;
        dbus_message_iter_init_append(r, &it);
        append_settings(&it, acts[devs[dv].ac].conn, 0, NULL);
        uint64_t v = 1;
        dbus_message_iter_append_basic(&it, DBUS_TYPE_UINT64, &v);
        return r;
    }
    if (!strcmp(member, "Reapply"))
        return dbus_message_new_method_return(m);
    return dbus_message_new_error(m, DBUS_ERROR_UNKNOWN_METHOD, "not supported by Hydra's NetworkManager stand-in");
}

static DBusMessage *handle_agentmgr(DBusMessage *m, const char *member) {
    const char *sender = dbus_message_get_sender(m);
    if (!strcmp(member, "Register") || !strcmp(member, "RegisterWithCapabilities")) {
        const char *ident = "";
        dbus_uint32_t caps = 0;
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &ident, DBUS_TYPE_INVALID) &&
            !dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &ident, DBUS_TYPE_UINT32, &caps, DBUS_TYPE_INVALID))
            return dbus_message_new_error(m, DBUS_ERROR_INVALID_ARGS, "s expected");
        uid_t uid = 0;
        if (!sender || (sender_uid(sender, &uid) != 0 && !no_polkit))
            return dbus_message_new_error(m, NM_IFACE ".AgentManager.PermissionDenied", "the caller's identity is unknown");
        int slot = -1;
        for (int i = 0; i < MAX_AGENT; i++)
            if (agents[i].used && !strcmp(agents[i].sender, sender))
                slot = i;
        for (int i = 0; slot < 0 && i < MAX_AGENT; i++)
            if (!agents[i].used)
                slot = i;
        if (slot < 0)
            return dbus_message_new_error(m, NM_IFACE ".AgentManager.Failed", "too many agents");
        agents[slot].used = 1;
        snprintf(agents[slot].sender, sizeof agents[slot].sender, "%s", sender);
        snprintf(agents[slot].ident, sizeof agents[slot].ident, "%s", ident);
        agents[slot].uid = uid;
        agents[slot].caps = caps;
        logmsg("secret agent %s registered (uid %u)", ident, (unsigned)uid);
        last_info = 0; /* (autoconnect may now find a passphrase) */
        return dbus_message_new_method_return(m);
    }
    if (!strcmp(member, "Unregister")) {
        for (int i = 0; i < MAX_AGENT; i++)
            if (agents[i].used && !strcmp(agents[i].sender, sender))
                agents[i].used = 0;
        return dbus_message_new_method_return(m);
    }
    return dbus_message_new_error(m, DBUS_ERROR_UNKNOWN_METHOD, "unknown");
}

/* Copies the values from `from` (to its end) to `to`. */
static void iter_copy(It *from, It *to) {
    int t;
    while ((t = dbus_message_iter_get_arg_type(from)) != DBUS_TYPE_INVALID) {
        if (dbus_type_is_basic(t)) {
            DBusBasicValue v;
            dbus_message_iter_get_basic(from, &v);
            dbus_message_iter_append_basic(to, t, &v);
        } else {
            It sf, st;
            char *sig = NULL;
            const char *csig = NULL;
            if (t == DBUS_TYPE_ARRAY) {
                sig = dbus_message_iter_get_signature(from);
                csig = sig + 1;
            }
            dbus_message_iter_recurse(from, &sf);
            if (t == DBUS_TYPE_VARIANT) {
                sig = dbus_message_iter_get_signature(&sf);
                csig = sig;
            }
            dbus_message_iter_open_container(to, t, csig, &st);
            iter_copy(&sf, &st);
            dbus_message_iter_close_container(to, &st);
            if (sig)
                dbus_free(sig);
        }
        dbus_message_iter_next(from);
    }
}

/* org.freedesktop.DBus.Properties */
static DBusMessage *handle_props(DBusMessage *m, struct oref o, const char *member) {
    if (o.type == O_CONN && !conn_visible(o.idx, m))
        return dbus_message_new_error(m, DBUS_ERROR_ACCESS_DENIED, "The connection is not visible to this user.");
    if (!strcmp(member, "GetAll")) {
        const char *iface;
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &iface, DBUS_TYPE_INVALID))
            return dbus_message_new_error(m, DBUS_ERROR_INVALID_ARGS, "s expected");
        DBusMessage *r = dbus_message_new_method_return(m);
        It it, d;
        dbus_message_iter_init_append(r, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &d);
        props_of(o, iface, &d);
        dbus_message_iter_close_container(&it, &d);
        return r;
    }
    if (!strcmp(member, "Get")) {
        const char *iface, *name;
        if (!dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &iface, DBUS_TYPE_STRING, &name, DBUS_TYPE_INVALID))
            return dbus_message_new_error(m, DBUS_ERROR_INVALID_ARGS, "ss expected");
        /* (built as GetAll, then the one asked for copied out) */
        DBusMessage *tmp = dbus_message_new_signal("/", "x.y", "z");
        It it, d;
        dbus_message_iter_init_append(tmp, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &d);
        int known = props_of(o, iface, &d);
        dbus_message_iter_close_container(&it, &d);
        DBusMessage *r = NULL;
        It rd, e;
        if (known && dbus_message_iter_init(tmp, &rd)) {
            dbus_message_iter_recurse(&rd, &e);
            while (!r && dbus_message_iter_get_arg_type(&e) == DBUS_TYPE_DICT_ENTRY) {
                It kv;
                const char *k;
                dbus_message_iter_recurse(&e, &kv);
                dbus_message_iter_get_basic(&kv, &k);
                if (!strcmp(k, name)) {
                    dbus_message_iter_next(&kv);
                    r = dbus_message_new_method_return(m);
                    It out;
                    dbus_message_iter_init_append(r, &out);
                    iter_copy(&kv, &out); /* (the variant itself) */
                }
                dbus_message_iter_next(&e);
            }
        }
        dbus_message_unref(tmp);
        return r ? r : dbus_message_new_error(m, DBUS_ERROR_UNKNOWN_PROPERTY, "no such property");
    }
    if (!strcmp(member, "Set")) {
        const char *iface, *name;
        It it, v;
        if (!dbus_message_has_signature(m, "ssv") || !dbus_message_iter_init(m, &it))
            return dbus_message_new_error(m, DBUS_ERROR_INVALID_ARGS, "ssv expected");
        dbus_message_iter_get_basic(&it, &iface);
        dbus_message_iter_next(&it);
        dbus_message_iter_get_basic(&it, &name);
        dbus_message_iter_next(&it);
        dbus_message_iter_recurse(&it, &v);
        if (o.type == O_MANAGER && !strcmp(name, "WirelessEnabled") && dbus_message_iter_get_arg_type(&v) == DBUS_TYPE_BOOLEAN) {
            struct pending_op *op = op_new(P_WIRELESS);
            if (!op)
                return no_memory(m);
            dbus_message_iter_get_basic(&v, &op->flag);
            pk_check(m, "org.freedesktop.NetworkManager.enable-disable-wifi", op_decided, op);
            return NULL;
        }
        if (o.type == O_DEVICE && !strcmp(iface, STATS_IFACE) && !strcmp(name, "RefreshRateMs") &&
            dbus_message_iter_get_arg_type(&v) == DBUS_TYPE_UINT32) {
            /* (polkit's enable-disable-statistics: review 1, H3) */
            struct pending_op *op = op_new(P_RATE);
            if (!op)
                return no_memory(m);
            dbus_message_iter_get_basic(&v, &op->rate);
            op->dev_id = devs[o.idx].id;
            pk_check(m, "org.freedesktop.NetworkManager.enable-disable-statistics", op_decided, op);
            return NULL;
        }
        /* (Autoconnect, Managed: accepted, nothing changes) */
        return dbus_message_new_method_return(m);
    }
    return dbus_message_new_error(m, DBUS_ERROR_UNKNOWN_METHOD, "unknown");
}

/* The methods of each interface, for Introspect (busctl, qdbus, d-feet): "name(in)out" */
static const struct {
    const char *iface;
    const char *methods;
} intro_methods[] = {
    {NM_IFACE, "Reload(u);GetDevices()ao;GetAllDevices()ao;GetDeviceByIpIface(s)o;ActivateConnection(ooo)o;"
               "AddAndActivateConnection(a{sa{sv}}oo)oo;AddAndActivateConnection2(a{sa{sv}}ooa{sv})ooa{sv};"
               "DeactivateConnection(o);Sleep(b);Enable(b);GetPermissions()a{ss};GetLogging()ss;CheckConnectivity()u;state()u"},
    {SETTINGS_IFACE, "ListConnections()ao;GetConnectionByUuid(s)o;AddConnection(a{sa{sv}})o;AddConnectionUnsaved(a{sa{sv}})o;"
                     "AddConnection2(a{sa{sv}}ua{sv})oa{sv};LoadConnections(as)bas;ReloadConnections()b;SaveHostname(s)"},
    {CONN_IFACE, "Update(a{sa{sv}});UpdateUnsaved(a{sa{sv}});Delete();GetSettings()a{sa{sv}};GetSecrets(s)a{sa{sv}};"
                 "ClearSecrets();Save();Update2(a{sa{sv}}ua{sv})a{sv}"},
    {DEVICE_IFACE, "Disconnect();Delete();GetAppliedConnection(u)a{sa{sv}}t;Reapply(a{sa{sv}}tu)"},
    {WIRELESS_IFACE, "GetAccessPoints()ao;GetAllAccessPoints()ao;RequestScan(a{sv})"},
    {AGENTMGR_IFACE, "Register(s);RegisterWithCapabilities(su);Unregister()"},
};

/* <arg>s of one direction from a signature list ("a{sv}oo" -> three args) */
static size_t intro_args(char *x, size_t cap, const char *sig, const char *dir) {
    size_t n = 0;
    DBusSignatureIter si;
    if (!sig[0] || !dbus_signature_validate(sig, NULL))
        return 0;
    dbus_signature_iter_init(&si, sig);
    do {
        char *one = dbus_signature_iter_get_signature(&si);
        n += (size_t)snprintf(x + n, cap > n ? cap - n : 0, "   <arg type=\"%s\" direction=\"%s\"/>\n", one, dir);
        dbus_free(one);
    } while (dbus_signature_iter_next(&si));
    return n;
}

static DBusMessage *introspect(DBusMessage *m, const char *path, struct oref o) {
    static char xml[65536];
    size_t n = 0, cap = sizeof xml;
#define X(...) (n += (size_t)snprintf(xml + n, cap > n ? cap - n : 0, __VA_ARGS__))
    X("<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\" "
      "\"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n<node>\n"
      " <interface name=\"org.freedesktop.DBus.Introspectable\">\n  <method name=\"Introspect\">\n"
      "   <arg type=\"s\" direction=\"out\"/>\n  </method>\n </interface>\n"
      " <interface name=\"org.freedesktop.DBus.Properties\">\n"
      "  <method name=\"Get\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"v\" direction=\"out\"/></method>\n"
      "  <method name=\"GetAll\"><arg type=\"s\" direction=\"in\"/><arg type=\"a{sv}\" direction=\"out\"/></method>\n"
      "  <method name=\"Set\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"v\" direction=\"in\"/></method>\n"
      "  <signal name=\"PropertiesChanged\"><arg type=\"s\"/><arg type=\"a{sv}\"/><arg type=\"as\"/></signal>\n"
      " </interface>\n");
    for (const char **i = ifaces_of(o); *i; i++) {
        X(" <interface name=\"%s\">\n", *i);
        for (size_t k = 0; k < sizeof intro_methods / sizeof intro_methods[0]; k++) {
            if (strcmp(intro_methods[k].iface, *i) != 0)
                continue;
            char list[1024];
            snprintf(list, sizeof list, "%s", intro_methods[k].methods);
            for (char *save = NULL, *e = strtok_r(list, ";", &save); e; e = strtok_r(NULL, ";", &save)) {
                char *lp = strchr(e, '('), *rp = lp ? strchr(lp, ')') : NULL;
                if (!lp || !rp)
                    continue;
                *lp = 0;
                *rp = 0;
                X("  <method name=\"%s\">\n", e);
                n += intro_args(xml + n, cap > n ? cap - n : 0, lp + 1, "in");
                n += intro_args(xml + n, cap > n ? cap - n : 0, rp + 1, "out");
                X("  </method>\n");
            }
        }
        /* the properties: their types from the values themselves */
        DBusMessage *tmp = dbus_message_new_signal("/", "x.y", "z");
        It it, d, rd, e;
        dbus_message_iter_init_append(tmp, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &d);
        int known = props_of(o, *i, &d);
        dbus_message_iter_close_container(&it, &d);
        if (known && dbus_message_iter_init(tmp, &rd)) {
            dbus_message_iter_recurse(&rd, &e);
            while (dbus_message_iter_get_arg_type(&e) == DBUS_TYPE_DICT_ENTRY) {
                It kv, var;
                const char *k;
                dbus_message_iter_recurse(&e, &kv);
                dbus_message_iter_get_basic(&kv, &k);
                dbus_message_iter_next(&kv);
                dbus_message_iter_recurse(&kv, &var);
                char *sig = dbus_message_iter_get_signature(&var);
                int writable = (!strcmp(*i, NM_IFACE) && (!strcmp(k, "WirelessEnabled") || !strcmp(k, "ConnectivityCheckEnabled"))) ||
                               (!strcmp(*i, STATS_IFACE) && !strcmp(k, "RefreshRateMs"));
                X("  <property name=\"%s\" type=\"%s\" access=\"%s\"/>\n", k, sig, writable ? "readwrite" : "read");
                dbus_free(sig);
                dbus_message_iter_next(&e);
            }
        }
        dbus_message_unref(tmp);
        X(" </interface>\n");
    }
    if (!strcmp(path, "/org/freedesktop"))
        X(" <interface name=\"" OM_IFACE "\">\n  <method name=\"GetManagedObjects\">\n"
          "   <arg type=\"a{oa{sa{sv}}}\" direction=\"out\"/>\n  </method>\n </interface>\n <node name=\"NetworkManager\"/>\n");
    else if (!strcmp(path, NM_PATH))
        X(" <node name=\"Settings\"/>\n <node name=\"AgentManager\"/>\n <node name=\"DnsManager\"/>\n");
    X("</node>\n");
#undef X
    if (n >= cap)
        return dbus_message_new_error(m, DBUS_ERROR_FAILED, "introspection data too large");
    DBusMessage *r = dbus_message_new_method_return(m);
    const char *x = xml;
    dbus_message_append_args(r, DBUS_TYPE_STRING, &x, DBUS_TYPE_INVALID);
    return r;
}

static DBusMessage *managed_objects(DBusMessage *m) {
    static char paths[MAX_OBJ][80];
    static struct oref refs[MAX_OBJ];
    int n = list_objects(paths, refs, MAX_OBJ);
    DBusMessage *r = dbus_message_new_method_return(m);
    It it, d, e;
    dbus_message_iter_init_append(r, &it);
    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{oa{sa{sv}}}", &d);
    for (int k = 0; k < n; k++) {
        const char *p = paths[k];
        dbus_message_iter_open_container(&d, DBUS_TYPE_DICT_ENTRY, NULL, &e);
        dbus_message_iter_append_basic(&e, DBUS_TYPE_OBJECT_PATH, &p);
        append_ifaces(&e, refs[k]);
        dbus_message_iter_close_container(&d, &e);
    }
    dbus_message_iter_close_container(&it, &d);
    return r;
}

/* The argument types of every method that takes some: a call with others is refused before
 * anything reads it (review 1, H1: a wrong type must never reach libdbus's checks, which
 * abort). The names are the same across Hydra's interfaces. */
static const struct {
    const char *member, *sig;
} method_sigs[] = {
    {"Get", "ss"},
    {"GetAll", "s"},
    {"Set", "ssv"},
    {"Reload", "u"},
    {"GetDeviceByIpIface", "s"},
    {"ActivateConnection", "ooo"},
    {"AddAndActivateConnection", "a{sa{sv}}oo"},
    {"AddAndActivateConnection2", "a{sa{sv}}ooa{sv}"},
    {"DeactivateConnection", "o"},
    {"Sleep", "b"},
    {"Enable", "b"},
    {"SetLogging", "ss"},
    {"GetConnectionByUuid", "s"},
    {"AddConnection", "a{sa{sv}}"},
    {"AddConnectionUnsaved", "a{sa{sv}}"},
    {"AddConnection2", "a{sa{sv}}ua{sv}"},
    {"LoadConnections", "as"},
    {"SaveHostname", "s"},
    {"Update", "a{sa{sv}}"},
    {"UpdateUnsaved", "a{sa{sv}}"},
    {"Update2", "a{sa{sv}}ua{sv}"},
    {"GetSecrets", "s"},
    {"GetAppliedConnection", "u"},
    {"Reapply", "a{sa{sv}}tu"},
    {"RequestScan", "a{sv}"},
    {"Register", "s"},
    {"RegisterWithCapabilities", "su"},
};
/* (and these take none) */
static const char *no_arg_methods[] = {"Introspect",    "GetManagedObjects",  "GetDevices",      "GetAllDevices", "GetPermissions",
                                       "GetLogging",    "CheckConnectivity",  "state",           "ListConnections",
                                       "ReloadConnections", "Delete",         "GetSettings",     "ClearSecrets",  "Save",
                                       "Disconnect",    "GetAccessPoints",    "GetAllAccessPoints", "Unregister"};

/* NULL if the call's arguments have the types its method takes, else what it takes */
static const char *bad_signature(DBusMessage *m, const char *member) {
    for (size_t i = 0; i < sizeof method_sigs / sizeof method_sigs[0]; i++)
        if (!strcmp(method_sigs[i].member, member))
            return dbus_message_has_signature(m, method_sigs[i].sig) ? NULL : method_sigs[i].sig;
    for (size_t i = 0; i < sizeof no_arg_methods / sizeof no_arg_methods[0]; i++)
        if (!strcmp(no_arg_methods[i], member))
            return dbus_message_has_signature(m, "") ? NULL : "";
    return NULL;
}

static DBusHandlerResult on_message(DBusConnection *c, DBusMessage *m, void *data) {
    (void)c;
    (void)data;
    int type = dbus_message_get_type(m);
    if (type == DBUS_MESSAGE_TYPE_SIGNAL) {
        /* an agent's owner gone: its registration too */
        /* (only the bus's own: anyone may send a signal to hydra-nm, and a forged one must
         * not unregister someone's agent; review 2, M-A) */
        const char *from = dbus_message_get_sender(m), *self = dbus_bus_get_unique_name(bus);
        if (dbus_message_is_signal(m, "org.freedesktop.DBus", "NameOwnerChanged") && from && !strcmp(from, "org.freedesktop.DBus")) {
            const char *name, *old, *new;
            if (dbus_message_get_args(m, NULL, DBUS_TYPE_STRING, &name, DBUS_TYPE_STRING, &old, DBUS_TYPE_STRING, &new, DBUS_TYPE_INVALID) &&
                name[0] == ':' && !new[0] && !(self && !strcmp(name, self))) {
                uid_forget(name);
                for (int i = 0; i < MAX_AGENT; i++)
                    if (agents[i].used && !strcmp(agents[i].sender, name)) {
                        logmsg("secret agent %s went away", agents[i].ident);
                        agents[i].used = 0;
                    }
            }
        }
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    }
    if (type != DBUS_MESSAGE_TYPE_METHOD_CALL)
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    const char *path = dbus_message_get_path(m), *iface = dbus_message_get_interface(m), *member = dbus_message_get_member(m);
    if (!path || !member)
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    if (!iface)
        iface = "";
    vlog("call %s %s.%s from %s", path, iface, member, dbus_message_get_sender(m));
    struct oref o = parse_path(path);
    DBusMessage *r = NULL;
    int handled = 1;
    const char *want = bad_signature(m, member);
    if (want) {
        char why[160];
        snprintf(why, sizeof why, "%s takes (%s), not (%s)", member, want, dbus_message_get_signature(m));
        send_reply(dbus_message_new_error(m, DBUS_ERROR_INVALID_ARGS, why));
        return DBUS_HANDLER_RESULT_HANDLED;
    }
    if (!strcmp(iface, "org.freedesktop.DBus.Introspectable"))
        r = introspect(m, path, o);
    else if (!strcmp(path, "/org/freedesktop") && !strcmp(member, "GetManagedObjects"))
        r = managed_objects(m);
    else if (o.type == O_NONE)
        r = dbus_message_new_error(m, DBUS_ERROR_UNKNOWN_OBJECT, "no such object");
    else if (!strcmp(iface, PROPS_IFACE))
        r = handle_props(m, o, member);
    else if (o.type == O_MANAGER)
        r = handle_manager(m, member);
    else if (o.type == O_SETTINGS)
        r = handle_settings(m, member);
    else if (o.type == O_CONN)
        r = handle_conn(m, o.idx, member);
    else if (o.type == O_DEVICE)
        r = handle_device(m, o.idx, iface, member);
    else if (o.type == O_AGENTMGR)
        r = handle_agentmgr(m, member);
    else
        r = dbus_message_new_error(m, DBUS_ERROR_UNKNOWN_METHOD, "unknown method");
    if (r)
        send_reply(r);
    (void)handled;
    /* (a call may have changed something: told at once) */
    announce();
    return DBUS_HANDLER_RESULT_HANDLED;
}

/* ---------------------------------------------------------------------------------------
 * libdbus's timeouts (pending calls' reply timeouts) for the poll loop (as hydra-logind)
 * ------------------------------------------------------------------------------------- */

#define MAX_TIMEOUTS 64
static struct {
    DBusTimeout *t;
    long long due;
} timeouts[MAX_TIMEOUTS];

static dbus_bool_t add_timeout(DBusTimeout *t, void *d) {
    (void)d;
    for (int i = 0; i < MAX_TIMEOUTS; i++)
        if (!timeouts[i].t) {
            timeouts[i].t = t;
            timeouts[i].due = now_ms() + dbus_timeout_get_interval(t);
            return TRUE;
        }
    return FALSE;
}
static void remove_timeout(DBusTimeout *t, void *d) {
    (void)d;
    for (int i = 0; i < MAX_TIMEOUTS; i++)
        if (timeouts[i].t == t)
            timeouts[i].t = NULL;
}
static void toggle_timeout(DBusTimeout *t, void *d) {
    (void)d;
    for (int i = 0; i < MAX_TIMEOUTS; i++)
        if (timeouts[i].t == t)
            timeouts[i].due = now_ms() + dbus_timeout_get_interval(t);
}
static int next_timeout(int limit) {
    long long n = now_ms();
    for (int i = 0; i < MAX_TIMEOUTS; i++)
        if (timeouts[i].t && dbus_timeout_get_enabled(timeouts[i].t)) {
            long long left = timeouts[i].due - n;
            if (left < limit)
                limit = left < 0 ? 0 : (int)left;
        }
    return limit;
}
static void run_timeouts(void) {
    long long n = now_ms();
    for (int i = 0; i < MAX_TIMEOUTS; i++) {
        DBusTimeout *t = timeouts[i].t;
        if (t && dbus_timeout_get_enabled(t) && timeouts[i].due <= n) {
            timeouts[i].due = n + dbus_timeout_get_interval(t);
            dbus_timeout_handle(t);
        }
    }
}

static volatile sig_atomic_t stop, fake_toggle, fake_reread, fake_restart_req;
static void on_signal(int s) {
    (void)s;
    stop = 1;
}
/* --fake-wifi only: SIGUSR1 unplugs the fake adapter or plugs it back in (tests) */
static void on_usr1(int s) {
    (void)s;
    fake_toggle = 1;
}
/* --fake-wifi only: SIGHUP reads the fake's file again (networks, caps; tests) */
/* --fake-wifi only (wave 25): SIGUSR2 restarts the fake driver (a new instance) */
static void on_usr2(int s) {
    (void)s;
    fake_restart_req = 1;
}

static void on_hup(int s) {
    (void)s;
    fake_reread = 1;
}

/* the fake's file (4 KiB at most); 0, or -1 */
static int fake_read(const char *path, char *text, size_t cap) {
    FILE *f = fopen(path, "re");
    if (!f)
        return -1;
    size_t n = fread(text, 1, cap - 1, f);
    text[n] = 0;
    fclose(f);
    return 0;
}

static void read_version(void) {
    FILE *f = fopen(VERSION_FILE, "re");
    if (!f)
        return;
    char v[32];
    if (fgets(v, sizeof v, f)) {
        v[strcspn(v, "\n \t")] = 0;
        unsigned a, b, c;
        if (sscanf(v, "%u.%u.%u", &a, &b, &c) == 3)
            snprintf(nm_version, sizeof nm_version, "%u.%u.%u", a, b, c);
    }
    fclose(f);
}

int main(int argc, char **argv) {
    const char *bus_addr = NULL, *fake_file = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "-v"))
            verbose = 1;
        else if (!strcmp(argv[i], "--fake-wifi") && i + 1 < argc)
            fake_file = argv[++i];
#ifdef HYDRA_NM_TEST
        else if (!strcmp(argv[i], "--no-polkit"))
            no_polkit = 1;
#endif
        else if (!strcmp(argv[i], "--dir") && i + 1 < argc)
            conn_dir = argv[++i];
        else if (!strcmp(argv[i], "--bus") && i + 1 < argc)
            bus_addr = argv[++i];
        else if (!strcmp(argv[i], "--log") && i + 1 < argc)
            log_path = argv[++i];
        else if (!strcmp(argv[i], "--crda") && i + 1 < argc) /* wave 25 */
            crda_path = argv[++i];
#ifdef HYDRA_NM_TEST
        /* w29-p begin: a stub hydra-vpn, its settings file and run directory (tests only) */
        else if (!strcmp(argv[i], "--vpn-tool") && i + 1 < argc)
            vpn_tool = argv[++i];
        else if (!strcmp(argv[i], "--vpn-settings") && i + 1 < argc)
            vpn_settings = argv[++i];
        else if (!strcmp(argv[i], "--vpn-run") && i + 1 < argc)
            vpn_run = argv[++i];
        else if (!strcmp(argv[i], "--vpn-copies") && i + 2 < argc) { /* review 3: WGDIR OVDIR */
            vpn_wgdir = argv[++i];
            vpn_ovdir = argv[++i];
        }
        /* w29-p end */
#endif
#ifdef HYDRA_NM_TEST
        else if (!strcmp(argv[i], "--test-polkit") && i + 1 < argc) {
            /* allow|deny[:MS[:ACTION,ACTION...]] (the actions answered the other way) */
            const char *v = argv[++i];
            test_pk = !strncmp(v, "allow", 5) ? TP_ALLOW : !strncmp(v, "deny", 4) ? TP_DENY : TP_OFF;
            const char *c = strchr(v, ':');
            test_pk_delay = c ? atoi(c + 1) : 0;
            const char *c2 = c ? strchr(c + 1, ':') : NULL;
            if (c2)
                test_pk_except = c2 + 1;
            if (!test_pk || test_pk_delay < 0 || test_pk_delay > 60000) {
                fprintf(stderr, "hydra-nm: --test-polkit allow|deny[:MS[:ACTION,...]]\n");
                return 2;
            }
        }
#endif
        else {
            fprintf(stderr, "usage: hydra-nm [-v] [--fake-wifi FILE] [--dir DIR] [--bus ADDRESS] [--log FILE] [--crda FILE]\n");
            return 2;
        }
    }
    umask(077);
    if (log_path && !(logf = log_open(log_path)))
        fprintf(stderr, "hydra-nm: %s: %s\n", log_path, strerror(errno));
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_signal);
    signal(SIGINT, on_signal);
    read_version();
    if (fake_file) {
        signal(SIGUSR1, on_usr1);
        signal(SIGUSR2, on_usr2);
        signal(SIGHUP, on_hup);
        char text[4096] = "";
        if (fake_read(fake_file, text, sizeof text) != 0) {
            fprintf(stderr, "hydra-nm: %s: %s\n", fake_file, strerror(errno));
            return 1;
        }
        fake_load(&fake, text);
        fake_mode = 1;
    }
    DBusError err;
    dbus_error_init(&err);
    if (bus_addr) {
        bus = dbus_connection_open_private(bus_addr, &err);
        if (bus && !dbus_bus_register(bus, &err)) {
            dbus_connection_close(bus);
            dbus_connection_unref(bus);
            bus = NULL;
        }
    } else
        bus = dbus_bus_get_private(DBUS_BUS_SYSTEM, &err);
    if (!bus) {
        logmsg("cannot reach the system bus: %s", err.message ? err.message : "?");
        return 1;
    }
    dbus_connection_set_exit_on_disconnect(bus, FALSE);
    /* (a hydra-nm that was just stopped may hold the name a moment longer) */
    int rq = -1;
    for (int i = 0; i < 50; i++) {
        if (dbus_error_is_set(&err))
            dbus_error_free(&err);
        rq = dbus_bus_request_name(bus, NM_NAME, DBUS_NAME_FLAG_DO_NOT_QUEUE, &err);
        if (rq != DBUS_REQUEST_NAME_REPLY_EXISTS)
            break;
        usleep(100000);
    }
    if (rq != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER) {
        logmsg("cannot own %s: %s (is NetworkManager or another hydra-nm running?)", NM_NAME, err.message ? err.message : "taken");
        /* (3: the supervisor in hydra-session does not start it again) */
        return rq == DBUS_REQUEST_NAME_REPLY_EXISTS ? 3 : 1;
    }
    dbus_bus_add_match(bus, "type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged'", NULL);
    dbus_connection_add_filter(bus, on_message, NULL, NULL);
    dbus_connection_set_timeout_functions(bus, add_timeout, remove_timeout, toggle_timeout, NULL, NULL);
    load_keyfiles();
    logmsg("serving %s (NetworkManager %s's D-Bus API for plasma-nm and nmcli; Wi-Fi: %s)", NM_NAME, nm_version,
           fake_mode ? "the fake driver" : "/dev/hydra-wifi");
    int nlfd = nl_listen();
    /* (exit 0 only when stopped by a signal; the supervisor in hydra-session starts it again
     * after any other end, a lost bus too: review 2, L-3) */
    int bus_lost = 0;
    int busfd = -1;
    dbus_connection_get_unix_fd(bus, &busfd);
    refresh();
    while (!stop) {
        while (dbus_connection_dispatch(bus) == DBUS_DISPATCH_DATA_REMAINS)
            ;
        dbus_connection_flush(bus);
        /* the driver is asked often while something happens, rarely when idle */
        int busy = wi.scanning || scan_requested;
        for (int a = 0; a < MAX_ACT; a++)
            if (acts[a].used && acts[a].state == NM_AC_STATE_ACTIVATING)
                busy = 1;
        busy |= vpn_busy(); /* w29-p: hydra-vpn's exit is seen at the next refresh */
        int period = busy ? 300 : wi.valid ? 2000 : 5000;
        int sp = stats_period();
        if (sp && sp < period)
            period = sp;
        long long t = now_ms();
        int wait = (int)(last_info + period - t);
        if (wait < 0)
            wait = 0;
        struct pollfd p[2] = {{busfd, POLLIN, 0}, {nlfd, POLLIN, 0}};
        int np = nlfd >= 0 ? 2 : 1;
        if (poll(p, (nfds_t)np, deferred_wait(next_timeout(wait))) < 0 && errno != EINTR) {
            logmsg("poll: %s", strerror(errno));
            bus_lost = 1;
            break;
        }
        run_timeouts();
        run_deferred();
        if (fake_reread) {
            fake_reread = 0;
            char text[4096];
            if (fake_read(fake_file, text, sizeof text) == 0) {
                fake_reload(&fake, text);
                logmsg("fake Wi-Fi driver: %s read again (%d networks)", fake_file, fake.n);
            }
            last_info = 0;
        }
        if (fake_restart_req) {
            fake_restart_req = 0;
            fake_restart(&fake);
            logmsg("fake Wi-Fi driver restarted (instance %u)", fake.instance);
            last_info = 0;
        }
        if (fake_toggle) {
            fake_toggle = 0;
            if (fake.adapter) {
                fake_disconnect(&fake);
                fake.adapter = 0;
            } else
                fake.adapter = 1;
            logmsg("fake Wi-Fi adapter %s", fake.adapter ? "plugged in" : "unplugged");
            last_info = 0;
        }
        if (np == 2 && (p[1].revents & POLLIN)) {
            char buf[8192];
            while (recv(nlfd, buf, sizeof buf, 0) > 0)
                ;
            last_info = 0;
        }
        if (p[0].revents & (POLLHUP | POLLERR)) {
            logmsg("the system bus went away");
            bus_lost = 1;
            break;
        }
        if (p[0].revents)
            dbus_connection_read_write(bus, 0);
        if (now_ms() - last_info >= period) {
            refresh();
            last_info = now_ms();
        }
    }
    logmsg("stopping");
    for (int i = 0; i < MAX_CONN; i++)
        if (conns[i].used)
            nmc_wipe(&conns[i].c);
    for (int a = 0; a < MAX_ACT; a++)
        if (acts[a].used)
            nm_wipe(acts[a].psk, sizeof acts[a].psk);
    return bus_lost ? 4 : 0;
}
