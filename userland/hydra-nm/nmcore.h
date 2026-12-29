/*
 * nmcore.h: the parts of hydra-nm (Hydra's NetworkManager stand-in, Wi-Fi step W5, group
 * 23-N) that need no D-Bus and no kernel, so the host tests compile them alone
 * (tests/hydra-nm/nmcore_test.c):
 *
 *   - the Wi-Fi driver's answers through /dev/hydra-wifi (MSG_WIFI_INFO: key=value lines,
 *     MSG_WIFI_LIST: "bss ..." lines; wifi-rtw88/src/ctl.rs writes them);
 *   - NetworkManager's keyfiles (/etc/NetworkManager/system-connections/NAME.nmconnection),
 *     read and written in NetworkManager's own format;
 *   - what the driver's state means for an activation (NetworkManager's device states and
 *     reasons): act_eval();
 *   - a fake driver for tests (hydra-nm --fake-wifi FILE): the same answers as the real
 *     driver, from a list of networks with their passphrases.
 *
 * Secrets: a connection's psk lives in struct nmconn only while it is needed; nmc_wipe()
 * clears it. Nothing here logs.
 */
#ifndef HYDRA_NMCORE_H
#define HYDRA_NMCORE_H

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* NetworkManager's numbers (libnm's nm-dbus-interface.h) */
enum {
    NM_STATE_UNKNOWN = 0,
    NM_STATE_ASLEEP = 10,
    NM_STATE_DISCONNECTED = 20,
    NM_STATE_DISCONNECTING = 30,
    NM_STATE_CONNECTING = 40,
    NM_STATE_CONNECTED_LOCAL = 50,
    NM_STATE_CONNECTED_SITE = 60,
    NM_STATE_CONNECTED_GLOBAL = 70,
};
enum { NM_CONNECTIVITY_UNKNOWN = 0, NM_CONNECTIVITY_NONE = 1, NM_CONNECTIVITY_PORTAL = 2, NM_CONNECTIVITY_LIMITED = 3, NM_CONNECTIVITY_FULL = 4 };
enum { NM_DEVICE_TYPE_ETHERNET = 1, NM_DEVICE_TYPE_WIFI = 2 };
enum {
    NM_DEVICE_STATE_UNKNOWN = 0,
    NM_DEVICE_STATE_UNMANAGED = 10,
    NM_DEVICE_STATE_UNAVAILABLE = 20,
    NM_DEVICE_STATE_DISCONNECTED = 30,
    NM_DEVICE_STATE_PREPARE = 40,
    NM_DEVICE_STATE_CONFIG = 50,
    NM_DEVICE_STATE_NEED_AUTH = 60,
    NM_DEVICE_STATE_IP_CONFIG = 70,
    NM_DEVICE_STATE_IP_CHECK = 80,
    NM_DEVICE_STATE_SECONDARIES = 90,
    NM_DEVICE_STATE_ACTIVATED = 100,
    NM_DEVICE_STATE_DEACTIVATING = 110,
    NM_DEVICE_STATE_FAILED = 120,
};
enum {
    NM_REASON_NONE = 0,
    NM_REASON_UNKNOWN = 1,
    NM_REASON_NOW_MANAGED = 2,
    NM_REASON_IP_CONFIG_UNAVAILABLE = 5,
    NM_REASON_NO_SECRETS = 7,
    NM_REASON_SUPPLICANT_DISCONNECT = 8,
    NM_REASON_SUPPLICANT_FAILED = 10,
    NM_REASON_SUPPLICANT_TIMEOUT = 11,
    NM_REASON_REMOVED = 36,
    NM_REASON_USER_REQUESTED = 39,
    NM_REASON_CARRIER = 40,
    NM_REASON_CONNECTION_ASSUMED = 41,
    NM_REASON_SSID_NOT_FOUND = 53,
    NM_REASON_NEW_ACTIVATION = 60,
};
enum { NM_AC_STATE_UNKNOWN = 0, NM_AC_STATE_ACTIVATING = 1, NM_AC_STATE_ACTIVATED = 2, NM_AC_STATE_DEACTIVATING = 3, NM_AC_STATE_DEACTIVATED = 4 };
enum {
    NM_AC_REASON_UNKNOWN = 0,
    NM_AC_REASON_NONE = 1,
    NM_AC_REASON_USER_DISCONNECTED = 2,
    NM_AC_REASON_DEVICE_DISCONNECTED = 3,
    NM_AC_REASON_CONNECT_TIMEOUT = 6,
    NM_AC_REASON_NO_SECRETS = 9,
    NM_AC_REASON_LOGIN_FAILED = 10,
    NM_AC_REASON_CONNECTION_REMOVED = 11,
    NM_AC_REASON_DEVICE_REMOVED = 14,
};
/* access point flags (also in wifi-rtw88/src/ctl.rs) */
#define NM_AP_PRIVACY 0x1u
#define NM_SEC_KEY_MGMT_PSK 0x100u
#define NM_SEC_KEY_MGMT_802_1X 0x200u
#define NM_SEC_KEY_MGMT_SAE 0x400u
#define NM_SEC_KEY_MGMT_OWE 0x800u
/* secret flags */
#define NM_SECRET_AGENT_OWNED 0x1u
#define NM_SECRET_NOT_SAVED 0x2u
#define NM_SECRET_NOT_REQUIRED 0x4u
/* the secret agent's GetSecrets flags */
#define NM_GETSECRETS_ALLOW_INTERACTION 0x1u
#define NM_GETSECRETS_REQUEST_NEW 0x2u
#define NM_GETSECRETS_USER_REQUESTED 0x4u

/* The driver's states (src/ipc/protocol.rs WIFI_STATE_*) */
enum { WS_NONE = 0, WS_SETUP = 1, WS_READY = 2, WS_FAILED = 3, WS_CONNECTING = 4, WS_CONNECTED = 5, WS_NEED_KEY = 6 };

#define NM_SSID_MAX 32
#define NM_PSK_MAX 64

/* ---------------------------------------------------------------------------------------
 * small helpers
 * ------------------------------------------------------------------------------------- */

static inline int nm_hexval(int c) {
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Hex text -> bytes (at most max); -1 if it is not hex of an even length. */
static inline int nm_unhex(const char *s, uint8_t *out, int max) {
    int n = 0;
    while (s[0] && s[0] != '\n' && s[0] != ' ') {
        int h = nm_hexval((unsigned char)s[0]), l = s[1] ? nm_hexval((unsigned char)s[1]) : -1;
        if (h < 0 || l < 0 || n >= max)
            return -1;
        out[n++] = (uint8_t)(h << 4 | l);
        s += 2;
    }
    return n;
}

/* Whether b[0..n) is valid UTF-8 without NUL (what D-Bus strings must be). */
static inline int nm_utf8_ok(const uint8_t *b, int n) {
    int i = 0;
    while (i < n) {
        uint8_t c = b[i];
        int k;
        uint32_t cp;
        if (c == 0)
            return 0;
        if (c < 0x80) {
            i++;
            continue;
        } else if ((c & 0xe0) == 0xc0) {
            k = 1;
            cp = c & 0x1f;
        } else if ((c & 0xf0) == 0xe0) {
            k = 2;
            cp = c & 0x0f;
        } else if ((c & 0xf8) == 0xf0) {
            k = 3;
            cp = c & 0x07;
        } else
            return 0;
        for (int j = 1; j <= k; j++) {
            if (i + j >= n || (b[i + j] & 0xc0) != 0x80)
                return 0;
            cp = cp << 6 | (b[i + j] & 0x3f);
        }
        if ((k == 1 && cp < 0x80) || (k == 2 && cp < 0x800) || (k == 3 && (cp < 0x10000 || cp > 0x10ffff)) || (cp >= 0xd800 && cp <= 0xdfff))
            return 0;
        i += k + 1;
    }
    return 1;
}

/* An SSID as a name for people (a connection's id, a log line): the UTF-8 text itself, or
 * with every byte that is not printable ASCII as \xNN. Always valid UTF-8. */
static inline void nm_ssid_name(const uint8_t *ssid, int n, char *out, size_t len) {
    size_t o = 0;
    int utf8 = nm_utf8_ok(ssid, n);
    for (int i = 0; i < n;) {
        uint8_t c = ssid[i];
        if (utf8 && c >= 0x80) {
            int k = (c & 0xe0) == 0xc0 ? 2 : (c & 0xf0) == 0xe0 ? 3 : 4;
            if (o + (size_t)k + 1 > len)
                break;
            memcpy(out + o, ssid + i, (size_t)k);
            o += (size_t)k;
            i += k;
        } else if (c >= 0x20 && c < 0x7f && c != '\\') {
            if (o + 2 > len)
                break;
            out[o++] = (char)c;
            i++;
        } else {
            if (o + 5 > len)
                break;
            o += (size_t)snprintf(out + o, len - o, "\\x%02x", c);
            i++;
        }
    }
    out[o] = 0;
}

/* NetworkManager's signal strength in percent from dBm (its wext rule: 2 * (dBm + 100)). */
static inline int nm_strength(int dbm) {
    int s = 2 * (dbm + 100);
    return s < 0 ? 0 : s > 100 ? 100 : s;
}

/* A channel's centre frequency in MHz. */
static inline unsigned nm_freq(int ch) {
    if (ch == 14)
        return 2484;
    if (ch >= 1 && ch <= 13)
        return 2407 + 5 * (unsigned)ch;
    if (ch >= 32 && ch <= 177)
        return 5000 + 5 * (unsigned)ch;
    return 0;
}

/* A passphrase NetworkManager would take for WPA-PSK: 8..63 printable ASCII, or 64 hex. */
static inline int nm_psk_ok(const char *p) {
    size_t n = strlen(p);
    if (n == 64) {
        for (size_t i = 0; i < n; i++)
            if (nm_hexval((unsigned char)p[i]) < 0)
                return 0;
        return 1;
    }
    if (n < 8 || n > 63)
        return 0;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)p[i] < 32 || (unsigned char)p[i] > 126)
            return 0;
    return 1;
}

static inline void nm_wipe(void *p, size_t n) {
    volatile uint8_t *b = (volatile uint8_t *)p;
    while (n--)
        *b++ = 0;
}

/* ---------------------------------------------------------------------------------------
 * the driver's answers
 * ------------------------------------------------------------------------------------- */

struct winfo {
    int valid;
    int state;
    int adapter;
    char mac[18];
    int scanning;
    long last_scan; /* seconds ago, -1: none */
    char link[16];  /* idle, joining, associated, authorized */
    uint8_t ssid[NM_SSID_MAX];
    int ssid_len;
    char bssid[18];
    int channel;
    int signal, has_signal;
    char security[16];
    uint32_t flags, wpa, rsn;
    long connected_s;
    uint32_t gen;
    uint8_t target[NM_SSID_MAX];
    int target_len; /* -1: no target */
    int from_conf;
    int need_key;
    uint8_t psk_for[NM_SSID_MAX];
    int psk_for_len; /* -1: none */
    uint32_t tx_kbps;
    char error[256];
    /* wave 24 (24-W): what the driver can do, `caps=WORDS` (absent on an older driver: none) */
    uint32_t caps; /* WCAP_* */
    /* while linked: the method the driver used (akm=open|psk|sae, "" not told), whether
     * management frames are protected (pmf=1; -1 not told), a transition-mode network that
     * fell back from SAE to PSK (sae_fallback=1) */
    char akm[8];
    int pmf;
    int sae_fallback;
    /* wave 24 review 2: the link's message 3 had Transition Disable (td=1: the network is
     * WPA3-only from now on); SAE confirms keep failing (pw_doubt=1: the password may be
     * wrong; the driver keeps it and tries again) */
    int td;
    int pw_doubt;
    /* wave 25 (25-W): the driver's instance (random per driver start: a restarted driver
     * has another), the country of its regulatory rules ("00" none) and who set it
     * ("conf": wifi.conf, "nm": hydra-nm, "" none), a link from a cached PMKSA, roams,
     * LPS on, the antenna shared with Bluetooth */
    char instance[17];
    char country[3];
    char country_from[8];
    int pmksa, roams, lps, coex_shared;
};

/* the driver's capability words (MSG_WIFI_INFO caps=) */
#define WCAP_SAE 0x1u /* WPA3-Personal (SAE) */
#define WCAP_PMF 0x2u /* 802.11w protected management frames */
#define WCAP_H2E 0x4u /* SAE hash-to-element */

/* "sae pmf h2e" -> WCAP_* (unknown words are ignored) */
static inline uint32_t nm_caps_parse(const char *v) {
    uint32_t c = 0;
    while (*v) {
        while (*v == ' ')
            v++;
        size_t n = strcspn(v, " ");
        if (n == 3 && !strncmp(v, "sae", 3))
            c |= WCAP_SAE;
        else if (n == 3 && !strncmp(v, "pmf", 3))
            c |= WCAP_PMF;
        else if (n == 3 && !strncmp(v, "h2e", 3))
            c |= WCAP_H2E;
        v += n;
    }
    return c;
}

/* Parses MSG_WIFI_INFO's text; 0 if it is one (v=1 first), -1 if not. */
static inline int winfo_parse(const char *text, struct winfo *w) {
    memset(w, 0, sizeof *w);
    w->last_scan = -1;
    w->target_len = -1;
    w->psk_for_len = -1;
    w->pmf = -1;
    strcpy(w->link, "idle");
    if (strncmp(text, "v=1\n", 4) != 0)
        return -1;
    const char *p = text;
    while (*p) {
        const char *e = strchr(p, '\n');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        char line[320];
        if (len >= sizeof line)
            len = sizeof line - 1;
        memcpy(line, p, len);
        line[len] = 0;
        p = e ? e + 1 : p + strlen(p);
        char *eq = strchr(line, '=');
        if (!eq)
            continue;
        *eq = 0;
        const char *k = line, *v = eq + 1;
        if (!strcmp(k, "state"))
            w->state = atoi(v);
        else if (!strcmp(k, "adapter"))
            w->adapter = atoi(v);
        else if (!strcmp(k, "mac"))
            snprintf(w->mac, sizeof w->mac, "%s", v);
        else if (!strcmp(k, "scanning"))
            w->scanning = atoi(v);
        else if (!strcmp(k, "last_scan"))
            w->last_scan = atol(v);
        else if (!strcmp(k, "link"))
            snprintf(w->link, sizeof w->link, "%s", v);
        else if (!strcmp(k, "ssid")) {
            int n = nm_unhex(v, w->ssid, NM_SSID_MAX);
            w->ssid_len = n < 0 ? 0 : n;
        } else if (!strcmp(k, "bssid"))
            snprintf(w->bssid, sizeof w->bssid, "%s", v);
        else if (!strcmp(k, "channel"))
            w->channel = atoi(v);
        else if (!strcmp(k, "signal")) {
            w->signal = atoi(v);
            w->has_signal = 1;
        } else if (!strcmp(k, "security"))
            snprintf(w->security, sizeof w->security, "%s", v);
        else if (!strcmp(k, "flags")) {
            unsigned a = 0, b = 0, c = 0;
            if (sscanf(v, "%x %x %x", &a, &b, &c) == 3) {
                w->flags = a;
                w->wpa = b;
                w->rsn = c;
            }
        } else if (!strcmp(k, "connected_s"))
            w->connected_s = atol(v);
        else if (!strcmp(k, "gen"))
            w->gen = (uint32_t)strtoul(v, NULL, 10);
        else if (!strcmp(k, "target"))
            w->target_len = nm_unhex(v, w->target, NM_SSID_MAX);
        else if (!strcmp(k, "from_conf"))
            w->from_conf = atoi(v);
        else if (!strcmp(k, "need_key"))
            w->need_key = atoi(v);
        else if (!strcmp(k, "psk_for"))
            w->psk_for_len = nm_unhex(v, w->psk_for, NM_SSID_MAX);
        else if (!strcmp(k, "tx_kbps"))
            w->tx_kbps = (uint32_t)strtoul(v, NULL, 10);
        else if (!strcmp(k, "error"))
            snprintf(w->error, sizeof w->error, "%s", v);
        else if (!strcmp(k, "caps"))
            w->caps = nm_caps_parse(v);
        else if (!strcmp(k, "akm")) {
            if (!strcmp(v, "open") || !strcmp(v, "psk") || !strcmp(v, "sae"))
                snprintf(w->akm, sizeof w->akm, "%s", v);
        } else if (!strcmp(k, "pmf"))
            w->pmf = atoi(v) ? 1 : 0;
        else if (!strcmp(k, "sae_fallback"))
            w->sae_fallback = atoi(v) ? 1 : 0;
        else if (!strcmp(k, "td"))
            w->td = atoi(v) ? 1 : 0;
        else if (!strcmp(k, "pw_doubt"))
            w->pw_doubt = atoi(v) ? 1 : 0;
        /* wave 25 */
        else if (!strcmp(k, "instance")) {
            if (strlen(v) <= 16 && strspn(v, "0123456789abcdef") == strlen(v))
                snprintf(w->instance, sizeof w->instance, "%s", v);
        } else if (!strcmp(k, "country")) {
            if (strlen(v) == 2 && isalnum((unsigned char)v[0]) && isalnum((unsigned char)v[1]))
                snprintf(w->country, sizeof w->country, "%s", v);
        } else if (!strcmp(k, "country_from")) {
            if (!strcmp(v, "conf") || !strcmp(v, "nm"))
                snprintf(w->country_from, sizeof w->country_from, "%s", v);
        } else if (!strcmp(k, "pmksa"))
            w->pmksa = atoi(v) ? 1 : 0;
        else if (!strcmp(k, "roams"))
            w->roams = atoi(v);
        else if (!strcmp(k, "lps"))
            w->lps = atoi(v) ? 1 : 0;
        else if (!strcmp(k, "coex"))
            w->coex_shared = !strcmp(v, "shared");
    }
    w->valid = 1;
    return 0;
}

/* wave 25 (25-W): REGDOMAIN=XX of /etc/default/crda (Debian's file for the Wi-Fi country):
 * 1 and the two letters (upper case) in `out`, 0 if there is none or it is not two letters
 * or digits ("00": the world domain). */
static inline int nm_crda_parse(const char *text, char out[3]) {
    out[0] = 0;
    const char *p = text;
    while (p && *p) {
        while (*p == ' ' || *p == '\t')
            p++;
        if (!strncmp(p, "REGDOMAIN=", 10)) {
            const char *v = p + 10;
            if (*v == '"' || *v == '\'')
                v++;
            if (isalnum((unsigned char)v[0]) && isalnum((unsigned char)v[1]) && !isalnum((unsigned char)v[2])) {
                out[0] = (char)toupper((unsigned char)v[0]);
                out[1] = (char)toupper((unsigned char)v[1]);
                out[2] = 0;
                return 1;
            }
            return 0;
        }
        p = strchr(p, '\n');
        if (p)
            p++;
    }
    return 0;
}

/* wave 25: the country to tell the driver (`MSG_WIFI_COUNTRY`), given the system's `sys`
 * ("" none): 1 and the code in `out` if the driver's differs and wifi.conf does not set its
 * own; "00" when the system has none any more but the driver still has the one we gave. */
static inline int nm_country_wanted(const struct winfo *w, const char *sys, char out[3]) {
    out[0] = 0;
    if (!w->valid || !w->adapter || !strcmp(w->country_from, "conf"))
        return 0;
    const char *have = w->country[0] ? w->country : "00";
    if (sys[0] && strcmp(have, sys) != 0) {
        snprintf(out, 3, "%s", sys);
        return 1;
    }
    if (!sys[0] && !strcmp(w->country_from, "nm")) {
        snprintf(out, 3, "00");
        return 1;
    }
    return 0;
}

/* wave 25 review 1: the next wait (ms) before telling the driver the country again after
 * a failed request: 5 s, then doubling, at most 5 minutes */
static inline long long nm_country_backoff(long long last) {
    if (last <= 0)
        return 5000;
    return last >= 150000 ? 300000 : last * 2;
}

/* wave 25: the driver was restarted: its instance changed (both told) */
static inline int nm_instance_changed(const struct winfo *old, const struct winfo *w) {
    return old->valid && old->adapter && w->valid && old->instance[0] && w->instance[0] && strcmp(old->instance, w->instance) != 0;
}

struct wbss {
    char bssid[18];
    int channel, signal;
    uint32_t flags, wpa, rsn;
    int joinable;
    uint8_t ssid[NM_SSID_MAX];
    int ssid_len; /* 0 and hidden: a hidden network */
    int hidden;
};

/* Parses MSG_WIFI_LIST's text into out[0..max): the number of networks, -1 if it is not one. */
static inline int wlist_parse(const char *text, struct wbss *out, int max) {
    if (strncmp(text, "v=1\n", 4) != 0)
        return -1;
    int n = 0;
    const char *p = text + 4;
    while (*p && n < max) {
        const char *e = strchr(p, '\n');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        char line[256];
        if (len >= sizeof line)
            len = sizeof line - 1;
        memcpy(line, p, len);
        line[len] = 0;
        p = e ? e + 1 : p + strlen(p);
        if (strncmp(line, "bss ", 4) != 0)
            continue;
        struct wbss b;
        memset(&b, 0, sizeof b);
        char ssid[80];
        unsigned f, w, r;
        int age;
        if (sscanf(line, "bss %17s %d %d %x %x %x %d %d %79s", b.bssid, &b.channel, &b.signal, &f, &w, &r, &b.joinable, &age, ssid) != 9)
            continue;
        b.flags = f;
        b.wpa = w;
        b.rsn = r;
        if (!strcmp(ssid, "-"))
            b.hidden = 1;
        else {
            int k = nm_unhex(ssid, b.ssid, NM_SSID_MAX);
            if (k <= 0)
                continue;
            b.ssid_len = k;
        }
        out[n++] = b;
    }
    return n;
}

/* ---------------------------------------------------------------------------------------
 * connections and their keyfiles
 * ------------------------------------------------------------------------------------- */

enum { NMC_WIFI = 1, NMC_ETHERNET = 2 };

/* w29-p begin: VPN connection types (WireGuard, OpenVPN through hydra-vpn; nmvpn.h) */
enum { NMC_WIREGUARD = 3, NMC_VPN = 4 };
#define NMV_PEERS 4
#define NMV_DATA 32
#define NMV_SECRETS 4
#define NMV_KEYLEN 48
#define NMV_VAL 200
struct nmwg_peer {
    char public_key[NMV_KEYLEN];
    char preshared_key[NMV_KEYLEN]; /* secret */
    uint32_t preshared_key_flags;
    char endpoint[128];
    char allowed_ips[256]; /* "10.0.0.0/8,192.168.1.0/24" */
    uint32_t keepalive;
};
struct nmvpn {
    /* wireguard */
    char private_key[NMV_KEYLEN]; /* secret */
    uint32_t private_key_flags;
    uint32_t listen_port, fwmark, mtu;
    int npeers;
    struct nmwg_peer peers[NMV_PEERS];
    /* ipv4 (both types): "a.b.c.d/p,..." */
    char addresses[256];
    char dns[160];
    char routes[256];
    /* vpn (OpenVPN): vpn.service-type, vpn.user-name, vpn.data, vpn.secrets (secret) */
    char service_type[96];
    char user_name[64];
    int ndata, nsec;
    char dkey[NMV_DATA][40], dval[NMV_DATA][NMV_VAL];
    char skey[NMV_SECRETS][40], sval[NMV_SECRETS][NMV_VAL];
};
/* w29-p end */

struct nmconn {
    char id[128];
    char uuid[40];
    int type;
    uint8_t ssid[NM_SSID_MAX];
    int ssid_len;
    int hidden;
    char key_mgmt[16]; /* "" open, "wpa-psk", "sae", ... */
    char psk[NM_PSK_MAX + 1];
    uint32_t psk_flags;
    int autoconnect;
    int prio;
    char perm_user[64]; /* "" for every user */
    unsigned long long timestamp;
    char ifname[16];
    char ipv4_method[16];
    char ipv6_method[16];
    struct nmvpn vpn; /* w29-p: NMC_WIREGUARD and NMC_VPN only */
};

static inline void nmc_init(struct nmconn *c) {
    memset(c, 0, sizeof *c);
    c->autoconnect = 1;
    strcpy(c->ipv4_method, "auto");
    strcpy(c->ipv6_method, "ignore");
}

static inline void nmc_wipe(struct nmconn *c) {
    nm_wipe(c->psk, sizeof c->psk);
    /* w29-p begin: the VPN secrets */
    nm_wipe(c->vpn.private_key, sizeof c->vpn.private_key);
    for (int i = 0; i < NMV_PEERS; i++)
        nm_wipe(c->vpn.peers[i].preshared_key, sizeof c->vpn.peers[i].preshared_key);
    nm_wipe(c->vpn.sval, sizeof c->vpn.sval);
    /* w29-p end */
}

/* w29-p begin: the VPN keyfiles (nmvpn.h, included at the end) */
static inline int nm_vpn_keyfile_type(const char *text);
static inline int nm_vpn_keyfile_parse(const char *text, struct nmconn *c, char *why, size_t whylen);
static inline char *nm_vpn_keyfile_write(const struct nmconn *c);
/* w29-p end */

/* A UUID in canonical form: 36 characters, hex digits with dashes at 8, 13, 18 and 23.
 * Upper-case digits are accepted and turned into lower case in place (NetworkManager's
 * form); everything else (dots, slashes, newlines) is refused (review 1, H2: the uuid
 * names keyfiles). */
static inline int nm_uuid_ok(char *u) {
    if (!u || strlen(u) != 36)
        return 0;
    for (int i = 0; i < 36; i++) {
        char ch = u[i];
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (ch != '-')
                return 0;
        } else if (!isxdigit((unsigned char)ch))
            return 0;
    }
    for (int i = 0; i < 36; i++)
        u[i] = (char)tolower((unsigned char)u[i]);
    return 1;
}

/* A value that goes into a keyfile as it is (interface name, user name, ip methods,
 * key-mgmt): only [A-Za-z0-9._-], not empty (review 1, H2: no newline injection). */
static inline int nm_word_ok(const char *s) {
    if (!s || !*s)
        return 0;
    for (const char *p = s; *p; p++)
        if (!isalnum((unsigned char)*p) && *p != '.' && *p != '_' && *p != '-')
            return 0;
    return 1;
}

/* Whether all of a connection's unescaped keyfile values are safe to write. */
static inline int nmc_words_ok(const struct nmconn *c) {
    char u[40];
    snprintf(u, sizeof u, "%s", c->uuid);
    return nm_uuid_ok(u) && !strcmp(u, c->uuid) && (!c->ifname[0] || nm_word_ok(c->ifname)) && (!c->perm_user[0] || nm_word_ok(c->perm_user)) &&
           (!c->key_mgmt[0] || nm_word_ok(c->key_mgmt)) && nm_word_ok(c->ipv4_method) && nm_word_ok(c->ipv6_method);
}

/* NetworkManager's keyfile value escapes (\s \t \n \r \\ at the start: a space). */
static inline void kf_unescape(const char *v, char *out, size_t len) {
    size_t o = 0;
    for (size_t i = 0; v[i] && o + 1 < len; i++) {
        if (v[i] == '\\' && v[i + 1]) {
            char c = v[++i];
            out[o++] = c == 's' ? ' ' : c == 't' ? '\t' : c == 'n' ? '\n' : c == 'r' ? '\r' : c;
        } else
            out[o++] = v[i];
    }
    out[o] = 0;
}

static inline void kf_escape(const char *v, char *out, size_t len) {
    size_t o = 0;
    for (size_t i = 0; v[i] && o + 3 < len; i++) {
        char c = v[i];
        if (c == '\\' || c == '\n' || c == '\t' || c == '\r' || (c == ' ' && (i == 0 || !v[i + 1]))) {
            out[o++] = '\\';
            out[o++] = c == '\n' ? 'n' : c == '\t' ? 't' : c == '\r' ? 'r' : c == ' ' ? 's' : '\\';
        } else
            out[o++] = c;
    }
    out[o] = 0;
}

/* The ssid= of a keyfile: text, or a list of byte values "72;105;" (keyfile's form for
 * SSIDs that are not plain text). */
static inline int kf_ssid_parse(const char *v, uint8_t *out) {
    size_t n = strlen(v);
    int list = n > 0 && v[n - 1] == ';';
    for (size_t i = 0; list && i < n; i++)
        if (!isdigit((unsigned char)v[i]) && v[i] != ';')
            list = 0;
    if (list) {
        int k = 0;
        const char *p = v;
        while (*p && k < NM_SSID_MAX) {
            long b = strtol(p, (char **)&p, 10);
            if (b < 0 || b > 255 || *p != ';')
                return -1;
            out[k++] = (uint8_t)b;
            p++;
        }
        return *p ? -1 : k;
    }
    char tmp[NM_SSID_MAX * 2 + 1];
    kf_unescape(v, tmp, sizeof tmp);
    size_t k = strlen(tmp);
    if (k == 0 || k > NM_SSID_MAX)
        return -1;
    memcpy(out, tmp, k);
    return (int)k;
}

static inline void kf_ssid_write(const uint8_t *s, int n, char *out, size_t len) {
    int plain = nm_utf8_ok(s, n);
    for (int i = 0; i < n && plain; i++)
        if (s[i] < 0x20 || s[i] == ';' || s[i] == '\\' || s[i] == 0x7f)
            plain = 0;
    /* (an all-digit text would read back as a list only with a ';' at its end: fine) */
    if (plain) {
        char tmp[NM_SSID_MAX + 1];
        memcpy(tmp, s, (size_t)n);
        tmp[n] = 0;
        kf_escape(tmp, out, len);
        return;
    }
    size_t o = 0;
    out[0] = 0;
    for (int i = 0; i < n && o + 5 < len; i++)
        o += (size_t)snprintf(out + o, len - o, "%u;", s[i]);
}

/* Reads a keyfile; 0 if it is a Wi-Fi or Ethernet connection Hydra can use, -1 with why. */
static inline int keyfile_parse(const char *text, struct nmconn *c, char *why, size_t whylen) {
    /* w29-p begin: WireGuard and OpenVPN keyfiles */
    if (nm_vpn_keyfile_type(text))
        return nm_vpn_keyfile_parse(text, c, why, whylen);
    /* w29-p end */
    nmc_init(c);
    char section[48] = "";
    int has_type = 0;
    const char *p = text;
    while (*p) {
        const char *e = strchr(p, '\n');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        char line[512];
        if (len >= sizeof line)
            len = sizeof line - 1;
        memcpy(line, p, len);
        line[len] = 0;
        p = e ? e + 1 : p + strlen(p);
        char *l = line;
        while (*l == ' ' || *l == '\t')
            l++;
        size_t ll = strlen(l);
        while (ll && (l[ll - 1] == '\r' || l[ll - 1] == ' ' || l[ll - 1] == '\t'))
            l[--ll] = 0;
        if (!*l || *l == '#' || *l == ';')
            continue;
        if (*l == '[') {
            char *r = strchr(l, ']');
            if (r)
                *r = 0;
            snprintf(section, sizeof section, "%s", l + 1);
            if (!strcmp(section, "802-11-wireless"))
                strcpy(section, "wifi");
            else if (!strcmp(section, "802-11-wireless-security"))
                strcpy(section, "wifi-security");
            else if (!strcmp(section, "802-3-ethernet"))
                strcpy(section, "ethernet");
            continue;
        }
        char *eq = strchr(l, '=');
        if (!eq)
            continue;
        *eq = 0;
        char *k = l, *v = eq + 1;
        size_t kl = strlen(k);
        while (kl && (k[kl - 1] == ' ' || k[kl - 1] == '\t'))
            k[--kl] = 0;
        while (*v == ' ' || *v == '\t')
            v++;
        if (!strcmp(section, "connection")) {
            if (!strcmp(k, "id"))
                kf_unescape(v, c->id, sizeof c->id);
            else if (!strcmp(k, "uuid"))
                snprintf(c->uuid, sizeof c->uuid, "%s", v);
            else if (!strcmp(k, "type")) {
                has_type = 1;
                if (!strcmp(v, "wifi") || !strcmp(v, "802-11-wireless"))
                    c->type = NMC_WIFI;
                else if (!strcmp(v, "ethernet") || !strcmp(v, "802-3-ethernet"))
                    c->type = NMC_ETHERNET;
            } else if (!strcmp(k, "autoconnect"))
                c->autoconnect = !(strcmp(v, "false") == 0 || strcmp(v, "0") == 0 || strcmp(v, "no") == 0);
            else if (!strcmp(k, "autoconnect-priority"))
                c->prio = atoi(v);
            else if (!strcmp(k, "timestamp"))
                c->timestamp = strtoull(v, NULL, 10);
            else if (!strcmp(k, "interface-name"))
                snprintf(c->ifname, sizeof c->ifname, "%s", v);
            else if (!strcmp(k, "permissions")) {
                /* "user:NAME:;" (the first user only: Hydra's connections have one owner) */
                if (!strncmp(v, "user:", 5)) {
                    const char *u = v + 5;
                    size_t n = strcspn(u, ":;");
                    if (n < sizeof c->perm_user) {
                        memcpy(c->perm_user, u, n);
                        c->perm_user[n] = 0;
                    }
                }
            }
        } else if (!strcmp(section, "wifi")) {
            if (!strcmp(k, "ssid")) {
                int n = kf_ssid_parse(v, c->ssid);
                c->ssid_len = n < 0 ? 0 : n;
            } else if (!strcmp(k, "hidden"))
                c->hidden = !strcmp(v, "true");
            else if (!strcmp(k, "mode") && strcmp(v, "infrastructure") != 0) {
                snprintf(why, whylen, "Wi-Fi mode %s is not supported (only infrastructure)", v);
                return -1;
            }
        } else if (!strcmp(section, "wifi-security")) {
            if (!strcmp(k, "key-mgmt"))
                snprintf(c->key_mgmt, sizeof c->key_mgmt, "%s", v);
            else if (!strcmp(k, "psk")) {
                kf_unescape(v, c->psk, sizeof c->psk);
            } else if (!strcmp(k, "psk-flags"))
                c->psk_flags = (uint32_t)strtoul(v, NULL, 10);
        } else if (!strcmp(section, "ipv4")) {
            if (!strcmp(k, "method"))
                snprintf(c->ipv4_method, sizeof c->ipv4_method, "%s", v);
        } else if (!strcmp(section, "ipv6")) {
            if (!strcmp(k, "method"))
                snprintf(c->ipv6_method, sizeof c->ipv6_method, "%s", v);
        }
    }
    if (!has_type || !c->type) {
        snprintf(why, whylen, "not a Wi-Fi or Ethernet connection");
        return -1;
    }
    if (!c->uuid[0]) {
        snprintf(why, whylen, "no uuid");
        return -1;
    }
    if (!nm_uuid_ok(c->uuid)) {
        snprintf(why, whylen, "connection.uuid is not a UUID");
        return -1;
    }
    if (!nmc_words_ok(c)) {
        snprintf(why, whylen, "interface-name, permissions, key-mgmt or method has characters other than A-Z a-z 0-9 . _ -");
        return -1;
    }
    if (c->type == NMC_WIFI && c->ssid_len <= 0) {
        snprintf(why, whylen, "no ssid");
        return -1;
    }
    if (!c->id[0]) {
        if (c->type == NMC_WIFI)
            nm_ssid_name(c->ssid, c->ssid_len, c->id, sizeof c->id);
        else
            snprintf(c->id, sizeof c->id, "%s", c->uuid);
    }
    if (!nm_utf8_ok((const uint8_t *)c->id, (int)strlen(c->id)))
        snprintf(c->id, sizeof c->id, "%s", c->uuid);
    if (c->psk[0] && !nm_psk_ok(c->psk))
        nm_wipe(c->psk, sizeof c->psk);
    return 0;
}

/* The keyfile of a connection (malloc'd text). The psk is written only when the system
 * keeps it (psk-flags 0); the file must be root's, mode 600 (the caller writes it so). */
static inline char *keyfile_write(const struct nmconn *c) {
    size_t cap = 4096;
    /* w29-p begin: WireGuard and OpenVPN keyfiles */
    if (c->type == NMC_WIREGUARD || c->type == NMC_VPN)
        return nm_vpn_keyfile_write(c);
    /* w29-p end */
    /* (the values written as they are must be plain words: never a line of their own) */
    if (!nmc_words_ok(c))
        return NULL;
    char *t = (char *)malloc(cap);
    if (!t)
        return NULL;
    char id[300], ssid[200], psk[140];
    kf_escape(c->id, id, sizeof id);
    size_t o = 0;
    o += (size_t)snprintf(t + o, cap - o, "[connection]\nid=%s\nuuid=%s\ntype=%s\n", id, c->uuid, c->type == NMC_WIFI ? "wifi" : "ethernet");
    if (!c->autoconnect)
        o += (size_t)snprintf(t + o, cap - o, "autoconnect=false\n");
    if (c->prio)
        o += (size_t)snprintf(t + o, cap - o, "autoconnect-priority=%d\n", c->prio);
    if (c->ifname[0])
        o += (size_t)snprintf(t + o, cap - o, "interface-name=%s\n", c->ifname);
    if (c->perm_user[0])
        o += (size_t)snprintf(t + o, cap - o, "permissions=user:%s:;\n", c->perm_user);
    if (c->timestamp)
        o += (size_t)snprintf(t + o, cap - o, "timestamp=%llu\n", c->timestamp);
    if (c->type == NMC_WIFI) {
        kf_ssid_write(c->ssid, c->ssid_len, ssid, sizeof ssid);
        o += (size_t)snprintf(t + o, cap - o, "\n[wifi]\nmode=infrastructure\nssid=%s\n", ssid);
        if (c->hidden)
            o += (size_t)snprintf(t + o, cap - o, "hidden=true\n");
        if (c->key_mgmt[0]) {
            o += (size_t)snprintf(t + o, cap - o, "\n[wifi-security]\nkey-mgmt=%s\n", c->key_mgmt);
            if (c->psk_flags)
                o += (size_t)snprintf(t + o, cap - o, "psk-flags=%u\n", c->psk_flags);
            else if (c->psk[0]) {
                kf_escape(c->psk, psk, sizeof psk);
                o += (size_t)snprintf(t + o, cap - o, "psk=%s\n", psk);
                nm_wipe(psk, sizeof psk);
            }
        }
    } else
        o += (size_t)snprintf(t + o, cap - o, "\n[ethernet]\n");
    o += (size_t)snprintf(t + o, cap - o, "\n[ipv4]\nmethod=%s\n\n[ipv6]\nmethod=%s\n\n[proxy]\n", c->ipv4_method, c->ipv6_method);
    (void)o;
    return t;
}

/* A file name for a connection's keyfile: its id with '/' and leading dots replaced. */
static inline void keyfile_name(const struct nmconn *c, char *out, size_t len) {
    char base[140];
    size_t o = 0;
    for (size_t i = 0; c->id[i] && o + 1 < sizeof base && o < 100; i++) {
        char ch = c->id[i];
        int bad = ch == '/' || ch == '\\' || (unsigned char)ch < 0x20 || (ch == '.' && o == 0);
        base[o++] = bad ? '_' : ch;
    }
    base[o] = 0;
    if (!o)
        snprintf(base, sizeof base, "%s", c->uuid);
    snprintf(out, len, "%s.nmconnection", base);
}

/* The RsnFlags shown for an access point (wave 24): a WPA2/WPA3 transition network (PSK and
 * SAE) without the SAE bit while the driver cannot do SAE, so plasma-nm and nmcli choose
 * wpa-psk for it; with SAE in the driver's caps, as the access point says. A WPA3-only
 * network keeps its SAE bit either way (nmcli shows it as WPA3; joining it is refused with a
 * reason until the driver has SAE). */
static inline uint32_t nm_rsn_shown(uint32_t rsn, uint32_t caps) {
    if (!(caps & WCAP_SAE) && (rsn & NM_SEC_KEY_MGMT_SAE) && (rsn & NM_SEC_KEY_MGMT_PSK))
        return rsn & ~NM_SEC_KEY_MGMT_SAE;
    return rsn;
}

/* Wave 24 review 2: the key-mgmt a saved connection gets after the driver reported
 * Transition Disable on its link (as NetworkManager does: wpa-psk becomes sae, so the
 * network is never joined with WPA2-PSK again, also after a reboot), or NULL. */
static inline const char *nm_td_key_mgmt(const struct winfo *w, const char *key_mgmt) {
    return w->td && !strcmp(w->akm, "sae") && !strcmp(key_mgmt, "wpa-psk") ? "sae" : NULL;
}

/* Whether a connection's key-mgmt can be used with the driver's caps: NULL, or why not. */
static inline const char *nm_key_mgmt_check(const char *km, uint32_t caps) {
    if (!km[0] || !strcmp(km, "wpa-psk"))
        return NULL;
    if (!strcmp(km, "sae"))
        return caps & WCAP_SAE ? NULL : "key-mgmt 'sae' (WPA3-Personal) needs SAE in the Wi-Fi driver, which this one does not have; use wpa-psk for a WPA2/WPA3 network";
    if (!strcmp(km, "none"))
        return "WEP networks are not supported";
    if (!strcmp(km, "owe"))
        return "Enhanced Open (OWE) networks are not supported on Hydra";
    if (!strcmp(km, "wpa-eap") || !strcmp(km, "wpa-eap-suite-b-192") || !strcmp(km, "ieee8021x"))
        return "WPA Enterprise (802.1X) networks are not supported on Hydra";
    return "this key-mgmt is not supported on Hydra (only open, wpa-psk and sae)";
}

/* The key-mgmt a network needs, from its access point flags (as the driver reports them,
 * not masked) and the driver's caps: "" (open), "wpa-psk", "sae", or NULL when Hydra cannot
 * join it (*why says why). As NetworkManager and plasma-nm: a transition network (PSK and
 * SAE) is "sae" when SAE can be done, else "wpa-psk"; a WPA3-only one "sae" (with SAE). */
static inline const char *nm_key_mgmt_for(uint32_t flags, uint32_t wpa, uint32_t rsn, uint32_t caps, const char **why) {
    *why = NULL;
    if (!(flags & NM_AP_PRIVACY) && !wpa && !rsn)
        return "";
    if ((rsn & NM_SEC_KEY_MGMT_SAE) && (caps & WCAP_SAE))
        return "sae";
    if (rsn & NM_SEC_KEY_MGMT_PSK)
        return "wpa-psk";
    if (rsn & NM_SEC_KEY_MGMT_SAE)
        *why = "WPA3-only (SAE) networks need SAE in the Wi-Fi driver, which this one does not have yet";
    else if ((rsn | wpa) & NM_SEC_KEY_MGMT_802_1X)
        *why = "WPA Enterprise (802.1X) networks are not supported on Hydra";
    else if (rsn & NM_SEC_KEY_MGMT_OWE)
        *why = "Enhanced Open (OWE) networks are not supported on Hydra";
    else if (wpa)
        *why = "WPA (version 1) networks are not supported: set the router to WPA2 (AES)";
    else
        *why = "WEP networks are not supported";
    return NULL;
}

/* ---------------------------------------------------------------------------------------
 * an activation, from the driver's state
 * ------------------------------------------------------------------------------------- */

/* How long an activation may take (a scan, the joins the driver retries, DHCP). */
#define NM_ACT_TIMEOUT_MS 60000
/* An activation that sent its passphrase is not judged by a stale driver state for this
 * long (the driver answers MSG_WIFI_CONNECT at once and joins in its main loop). */
#define NM_ACT_SETTLE_MS 1500

struct act_view {
    uint32_t dev_state; /* NM_DEVICE_STATE_* */
    int done;           /* activated */
    int failed;
    uint32_t reason;    /* NM_REASON_* when failed */
    int need_secrets;   /* the driver has no (good) passphrase: ask an agent */
    int pw_doubt;       /* the driver doubts the (kept) SAE password: an agent may be asked */
    const char *why;    /* for the log */
};

static inline int ssid_eq(const uint8_t *a, int an, const uint8_t *b, int bn) {
    return an == bn && an >= 0 && memcmp(a, b, (size_t)an) == 0;
}

/* What the driver's state `w` means for an activation of `ssid` started `elapsed` ms ago;
 * `has_ip`: wlan0 has an IPv4 address. */
static inline void act_eval(const struct winfo *w, const uint8_t *ssid, int ssid_len, int has_ip, long elapsed, struct act_view *v) {
    memset(v, 0, sizeof *v);
    v->dev_state = NM_DEVICE_STATE_PREPARE;
    if (!w->valid || !w->adapter) {
        v->failed = 1;
        v->reason = NM_REASON_REMOVED;
        v->why = "the Wi-Fi adapter went away";
        v->dev_state = NM_DEVICE_STATE_FAILED;
        return;
    }
    int ours_target = w->target_len >= 0 && ssid_eq(w->target, w->target_len, ssid, ssid_len);
    int ours_link = ssid_eq(w->ssid, w->ssid_len, ssid, ssid_len);
    if (elapsed >= NM_ACT_SETTLE_MS && !ours_target) {
        v->failed = 1;
        v->reason = w->target_len >= 0 ? NM_REASON_NEW_ACTIVATION : NM_REASON_USER_REQUESTED;
        v->why = w->target_len >= 0 ? "the driver was told to join another network" : "the driver was told to disconnect";
        v->dev_state = NM_DEVICE_STATE_FAILED;
        return;
    }
    if (ours_link && !strcmp(w->link, "authorized")) {
        if (has_ip) {
            v->done = 1;
            v->dev_state = NM_DEVICE_STATE_ACTIVATED;
            return;
        }
        v->dev_state = NM_DEVICE_STATE_IP_CONFIG;
        if (elapsed > NM_ACT_TIMEOUT_MS) {
            v->failed = 1;
            v->reason = NM_REASON_IP_CONFIG_UNAVAILABLE;
            v->why = "no address from DHCP";
            v->dev_state = NM_DEVICE_STATE_FAILED;
        }
        return;
    }
    if (ours_target && w->pw_doubt)
        v->pw_doubt = 1;
    if (ours_target && w->need_key && w->state == WS_NEED_KEY) {
        v->need_secrets = 1;
        v->dev_state = NM_DEVICE_STATE_NEED_AUTH;
        v->why = w->error[0] ? w->error : "a passphrase is needed";
        return;
    }
    if (ours_link && (!strcmp(w->link, "associated") || !strcmp(w->link, "joining")))
        v->dev_state = NM_DEVICE_STATE_CONFIG;
    /* the driver gave up on this attempt (it would try again in 30 s): not found, a
     * network Hydra cannot join; "trying" errors are its own quick retries */
    if (elapsed >= NM_ACT_SETTLE_MS && w->state == WS_READY && !strcmp(w->link, "idle") && !w->scanning && w->error[0] &&
        !strstr(w->error, "trying")) {
        v->failed = 1;
        v->reason = strstr(w->error, "not found") ? NM_REASON_SSID_NOT_FOUND : NM_REASON_SUPPLICANT_FAILED;
        v->why = w->error;
        v->dev_state = NM_DEVICE_STATE_FAILED;
        return;
    }
    if (elapsed > NM_ACT_TIMEOUT_MS) {
        v->failed = 1;
        v->reason = strstr(w->error, "not found") ? NM_REASON_SSID_NOT_FOUND : NM_REASON_SUPPLICANT_TIMEOUT;
        v->why = w->error[0] ? w->error : "timed out";
        v->dev_state = NM_DEVICE_STATE_FAILED;
    }
}

/* The Wi-Fi device's state with no activation of ours (the console's `wifi connect`,
 * /etc/hydra/wifi.conf, or idle). */
static inline uint32_t wifi_idle_state(const struct winfo *w, int has_ip) {
    if (!w->valid || !w->adapter)
        return NM_DEVICE_STATE_UNAVAILABLE;
    if (!strcmp(w->link, "authorized"))
        return has_ip ? NM_DEVICE_STATE_ACTIVATED : NM_DEVICE_STATE_IP_CONFIG;
    if (!strcmp(w->link, "associated") || !strcmp(w->link, "joining"))
        return NM_DEVICE_STATE_CONFIG;
    return NM_DEVICE_STATE_DISCONNECTED;
}

/* The manager's state from the devices: any activated with a default route: global; any
 * activated: site; any activating: connecting; else disconnected. */
static inline uint32_t nm_manager_state(int any_activated, int default_route, int any_activating) {
    if (any_activated)
        return default_route ? NM_STATE_CONNECTED_GLOBAL : NM_STATE_CONNECTED_SITE;
    if (any_activating)
        return NM_STATE_CONNECTING;
    return NM_STATE_DISCONNECTED;
}

/* ---------------------------------------------------------------------------------------
 * a fake driver for tests (hydra-nm --fake-wifi FILE): lines "SSID|PASSPHRASE|DBM|CHANNEL"
 * or "SSID|PASSPHRASE|DBM|CHANNEL|MODE" (PASSPHRASE "-" for an open network, "*" for
 * WPA3-only with no passphrase that works; MODE psk (the default), sae (WPA3-only) or trans
 * (WPA2/WPA3 transition)), "#" comments, and the settings "caps=WORDS" (the driver's caps
 * line, e.g. "caps=sae pmf h2e"; without it no caps line, as an older driver) and
 * "scan_ms=N" (how long a scan takes, 400 by default) and (wave 25 review 1)
 * "country_fail=N" (the first N country requests fail with EIO). As the real driver (its scan table
 * is cleared when a scan starts), the list during a scan has only the first network.
 * Time is passed in.
 * ------------------------------------------------------------------------------------- */

#define FAKE_MAX 16
enum { FAKE_PSK = 0, FAKE_OPEN = 1, FAKE_SAE = 2, FAKE_TRANS = 3 };
struct fake_net {
    char ssid[NM_SSID_MAX + 1];
    char pass[NM_PSK_MAX + 1];
    int dbm, channel;
    int mode; /* FAKE_* */
    int td;   /* its message 3 has Transition Disable ("trans-td") */
};
struct fake_wifi {
    struct fake_net net[FAKE_MAX];
    int n;
    int has_caps;
    uint32_t caps; /* WCAP_* */
    int scan_ms;
    int akm;       /* of the link: 0 open, 1 psk, 2 sae */
    int adapter;
    long long scan_until, scanned_at; /* ms */
    int scanned;
    int target;           /* index into net, -1 none */
    char psk[NM_PSK_MAX + 1];
    int has_psk;
    long long join_at;    /* when the join decides */
    int link;             /* 0 idle 1 joining 2 associated 3 authorized */
    int need_key;
    int wrong;            /* refused handshakes in a row */
    uint32_t gen;
    char error[200];
    char unknown_target[NM_SSID_MAX + 1];
    int has_unknown;
    /* wave 25: the driver's start (instance=), its country and who set it */
    unsigned instance;
    char country[3];
    char country_from[8];
    int country_fail; /* review 1: country requests that fail (EIO) first */
};

static inline void fake_load(struct fake_wifi *f, const char *text) {
    memset(f, 0, sizeof *f);
    f->adapter = 1;
    f->target = -1;
    f->instance = 1;
    f->scan_ms = 400;
    const char *p = text;
    while (*p && f->n < FAKE_MAX) {
        const char *e = strchr(p, '\n');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        char line[200];
        if (len >= sizeof line)
            len = sizeof line - 1;
        memcpy(line, p, len);
        line[len] = 0;
        p = e ? e + 1 : p + strlen(p);
        if (!line[0] || line[0] == '#')
            continue;
        if (!strchr(line, '|')) {
            if (!strncmp(line, "caps=", 5)) {
                f->has_caps = 1;
                f->caps = nm_caps_parse(line + 5);
            } else if (!strncmp(line, "scan_ms=", 8) && atoi(line + 8) > 0)
                f->scan_ms = atoi(line + 8);
            else if (!strncmp(line, "country_fail=", 13))
                f->country_fail = atoi(line + 13);
            continue;
        }
        struct fake_net *n = &f->net[f->n];
        char *a = strtok(line, "|"), *b = strtok(NULL, "|"), *c = strtok(NULL, "|"), *d = strtok(NULL, "|"), *m = strtok(NULL, "|");
        if (!a || !b || !c || !d)
            continue;
        snprintf(n->ssid, sizeof n->ssid, "%s", a);
        snprintf(n->pass, sizeof n->pass, "%s", b);
        n->dbm = atoi(c);
        n->channel = atoi(d);
        n->mode = !strcmp(n->pass, "-") ? FAKE_OPEN : !strcmp(n->pass, "*") ? FAKE_SAE : FAKE_PSK;
        if (m && !strcmp(m, "sae"))
            n->mode = FAKE_SAE;
        else if (m && !strcmp(m, "trans"))
            n->mode = FAKE_TRANS;
        else if (m && !strcmp(m, "trans-td")) {
            n->mode = FAKE_TRANS;
            n->td = 1;
        }
        f->n++;
    }
}

/* Reads the fake's file again (hydra-nm --fake-wifi: SIGHUP): networks may come and go and
 * the caps change; the link, the scans and the passphrase are kept (a joined network that is
 * gone from the file drops the link). */
static inline void fake_reload(struct fake_wifi *f, const char *text) {
    static struct fake_wifi old;
    old = *f;
    fake_load(f, text);
    struct fake_wifi *n = f;
    char target[NM_SSID_MAX + 1] = "";
    if (old.target >= 0)
        snprintf(target, sizeof target, "%s", old.net[old.target].ssid);
    struct fake_net nets[FAKE_MAX];
    int nn = n->n, has_caps = n->has_caps, scan_ms = n->scan_ms;
    uint32_t caps = n->caps;
    memcpy(nets, n->net, sizeof nets);
    *f = old;
    memcpy(f->net, nets, sizeof nets);
    f->n = nn;
    f->has_caps = has_caps;
    f->caps = caps;
    f->scan_ms = scan_ms;
    if (old.target >= 0) {
        f->target = -1;
        for (int i = 0; i < f->n; i++)
            if (!strcmp(f->net[i].ssid, target))
                f->target = i;
        if (f->target < 0) {
            f->link = 0;
            f->join_at = 0;
        }
    }
    nm_wipe(&old, sizeof old);
}

static inline int fake_find(const struct fake_wifi *f, const uint8_t *ssid, int n) {
    for (int i = 0; i < f->n; i++)
        if ((int)strlen(f->net[i].ssid) == n && !memcmp(f->net[i].ssid, ssid, (size_t)n))
            return i;
    return -1;
}

/* Advances the fake to time `now` (ms). */
static inline void fake_tick(struct fake_wifi *f, long long now) {
    if (f->scan_until && now >= f->scan_until) {
        f->scan_until = 0;
        f->scanned = 1;
        f->scanned_at = now;
    }
    if (!f->adapter || f->scan_until || f->target < 0 || f->link == 3 || !f->join_at || now < f->join_at)
        return;
    struct fake_net *n = &f->net[f->target];
    int open = n->mode == FAKE_OPEN;
    if (n->mode == FAKE_SAE && !(f->caps & WCAP_SAE)) {
        snprintf(f->error, sizeof f->error, "WPA3-only network: this driver has no SAE");
        f->link = 0;
        f->join_at = now + 30000;
        return;
    }
    if (!open && !f->has_psk) {
        f->need_key = 1;
        snprintf(f->error, sizeof f->error, "the network is secured (WPA2-PSK): a passphrase is needed");
        f->link = 0;
        f->join_at = 0;
        return;
    }
    if (f->link < 2) {
        f->link++;
        f->join_at = now + 300;
        return;
    }
    if (open || !strcmp(f->psk, n->pass)) {
        f->link = 3;
        /* (the method as the driver chooses it: SAE first when the network and the driver
         * can, PSK otherwise) */
        f->akm = open ? 0 : n->mode == FAKE_SAE || (n->mode == FAKE_TRANS && (f->caps & WCAP_SAE)) ? 2 : 1;
        f->gen++;
        f->wrong = 0;
        f->error[0] = 0;
        return;
    }
    /* a wrong passphrase: once more, then the driver gives it up (as link.rs) */
    f->wrong++;
    f->link = 0;
    if (f->wrong >= 2) {
        f->need_key = 1;
        f->has_psk = 0;
        nm_wipe(f->psk, sizeof f->psk);
        f->join_at = 0;
        snprintf(f->error, sizeof f->error, "4-way handshake failed (wrong passphrase? the access point refused our handshake twice in a row; wifi connect asks for it again)");
    } else {
        f->join_at = now + 500;
        snprintf(f->error, sizeof f->error, "4-way handshake failed (wrong passphrase? trying once more)");
    }
}

static inline int fake_state(const struct fake_wifi *f) {
    if (!f->adapter)
        return WS_NONE;
    if (f->link == 3)
        return WS_CONNECTED;
    if (f->link || (f->target >= 0 && f->join_at) || (f->target >= 0 && f->scan_until))
        return WS_CONNECTING;
    if (f->need_key)
        return WS_NEED_KEY;
    return WS_READY;
}

/* MSG_WIFI_CONNECT: 0, or a negative errno. */
static inline int fake_connect(struct fake_wifi *f, const uint8_t *ssid, int n, const char *pass, long long now) {
    if (!f->adapter)
        return -19;
    if (pass && pass[0] && !nm_psk_ok(pass))
        return -129;
    int i = fake_find(f, ssid, n);
    f->error[0] = 0;
    f->wrong = 0;
    f->link = 0;
    f->need_key = 0;
    if (pass && pass[0]) {
        snprintf(f->psk, sizeof f->psk, "%s", pass);
        f->has_psk = 1;
    }
    f->scan_until = now + f->scan_ms;
    if (i < 0) {
        f->target = -1;
        f->has_unknown = 1;
        memcpy(f->unknown_target, ssid, (size_t)n);
        f->unknown_target[n] = 0;
        snprintf(f->error, sizeof f->error, "network not found (not heard in the scan)");
        return 0;
    }
    f->has_unknown = 0;
    f->target = i;
    f->join_at = now + f->scan_ms;
    return 0;
}

static inline void fake_disconnect(struct fake_wifi *f) {
    f->target = -1;
    f->has_unknown = 0;
    f->link = 0;
    f->join_at = 0;
    f->need_key = 0;
    f->has_psk = 0;
    nm_wipe(f->psk, sizeof f->psk);
}

/* wave 25: the driver restarted (the supervisor): a new instance that knows nothing of
 * the old one's network, passphrase, scans or the country hydra-nm told it (the networks
 * and caps stay: they are the air's and the chip's) */
static inline void fake_restart(struct fake_wifi *f) {
    fake_disconnect(f);
    f->scanned = 0;
    f->scan_until = 0;
    f->error[0] = 0;
    f->wrong = 0;
    f->gen = 0;
    f->country[0] = 0;
    f->country_from[0] = 0;
    f->instance++;
}

/* wave 25: MSG_WIFI_COUNTRY ("00": none) */
static inline int fake_country(struct fake_wifi *f, const uint8_t *cc) {
    if (!f->adapter)
        return -19;
    if (!isalnum(cc[0]) || !isalnum(cc[1]))
        return -22;
    if (f->country_fail > 0) {
        f->country_fail--;
        return -5;
    }
    if (!strcmp(f->country_from, "conf"))
        return -16;
    if (cc[0] == '0' && cc[1] == '0') {
        f->country[0] = 0;
        f->country_from[0] = 0;
    } else {
        f->country[0] = (char)toupper(cc[0]);
        f->country[1] = (char)toupper(cc[1]);
        f->country[2] = 0;
        snprintf(f->country_from, sizeof f->country_from, "nm");
    }
    return 0;
}

static inline void fake_hex(char *o, size_t len, const char *s) {
    size_t k = 0;
    for (size_t i = 0; s[i] && k + 3 < len; i++)
        k += (size_t)snprintf(o + k, len - k, "%02x", (unsigned char)s[i]);
}

/* a fake network's BSSID, from its SSID (so it stays when other networks come and go) */
static inline const char *fake_bssid(const struct fake_net *n, char out[18]) {
    uint32_t h = 2166136261u;
    for (const char *p = n->ssid; *p; p++)
        h = (h ^ (uint8_t)*p) * 16777619u;
    snprintf(out, 18, "02:00:00:%02x:%02x:%02x", (h >> 16) & 0xff, (h >> 8) & 0xff, h & 0xff);
    return out;
}

/* the RSN flags a fake network advertises: CCMP and its key management */
static inline uint32_t fake_rsn(const struct fake_net *n) {
    static const uint32_t r[] = {0x188, 0, 0x488, 0x588};
    return r[n->mode];
}

/* MSG_WIFI_INFO's text of the fake. */
static inline void fake_info(const struct fake_wifi *f, long long now, char *out, size_t len) {
    size_t o = 0;
    o += (size_t)snprintf(out + o, len - o, "v=1\nstate=%d\nadapter=%d\n", fake_state(f), f->adapter);
    if (!f->adapter) {
        snprintf(out + o, len - o, "scanning=0\nlink=idle\ngen=0\nfrom_conf=0\nneed_key=0\n");
        return;
    }
    o += (size_t)snprintf(out + o, len - o, "mac=02:00:00:00:77:01\nscanning=%d\n", f->scan_until ? 1 : 0);
    o += (size_t)snprintf(out + o, len - o, "instance=%016x\ncountry=%s\n", f->instance, f->country[0] ? f->country : "00");
    if (f->country_from[0])
        o += (size_t)snprintf(out + o, len - o, "country_from=%s\n", f->country_from);
    if (f->has_caps)
        o += (size_t)snprintf(out + o, len - o, "caps=%s%s%s\n", f->caps & WCAP_SAE ? "sae " : "", f->caps & WCAP_PMF ? "pmf " : "",
                              f->caps & WCAP_H2E ? "h2e" : "");
    if (f->scanned)
        o += (size_t)snprintf(out + o, len - o, "last_scan=%lld\n", (now - f->scanned_at) / 1000);
    static const char *links[] = {"idle", "joining", "associated", "authorized"};
    o += (size_t)snprintf(out + o, len - o, "link=%s\n", links[f->link]);
    char h[80], bs[18];
    if (f->link && f->target >= 0) {
        const struct fake_net *n = &f->net[f->target];
        fake_hex(h, sizeof h, n->ssid);
        int open = n->mode == FAKE_OPEN;
        static const char *sec[] = {"wpa2-psk", "open", "wpa3-sae", "wpa2-wpa3"};
        o += (size_t)snprintf(out + o, len - o, "ssid=%s\nbssid=%s\nchannel=%d\nsignal=%d\nsecurity=%s\nflags=%x 0 %x\nconnected_s=1\n", h,
                              fake_bssid(n, bs), n->channel, n->dbm, sec[n->mode], open ? 0 : 1, fake_rsn(n));
        if (f->link == 3) {
            static const char *akm[] = {"open", "psk", "sae"};
            int pmf = f->akm == 2 || (n->mode == FAKE_TRANS && (f->caps & WCAP_PMF));
            o += (size_t)snprintf(out + o, len - o, "akm=%s\npmf=%d\n", akm[f->akm], pmf);
            if (n->td && f->akm == 2)
                o += (size_t)snprintf(out + o, len - o, "td=1\n");
        }
    }
    o += (size_t)snprintf(out + o, len - o, "gen=%u\n", f->gen);
    if (f->target >= 0 || f->has_unknown) {
        fake_hex(h, sizeof h, f->target >= 0 ? f->net[f->target].ssid : f->unknown_target);
        o += (size_t)snprintf(out + o, len - o, "target=%s\n", h);
    }
    o += (size_t)snprintf(out + o, len - o, "from_conf=0\nneed_key=%d\n", f->need_key);
    if (f->has_psk && f->target >= 0) {
        fake_hex(h, sizeof h, f->net[f->target].ssid);
        o += (size_t)snprintf(out + o, len - o, "psk_for=%s\n", h);
    }
    if (f->link == 3)
        o += (size_t)snprintf(out + o, len - o, "tx_kbps=65000\n");
    if (f->error[0])
        o += (size_t)snprintf(out + o, len - o, "error=%s\n", f->error);
    (void)o;
}

/* MSG_WIFI_LIST's text of the fake (the networks once a scan ran). */
static inline void fake_list(const struct fake_wifi *f, char *out, size_t len) {
    size_t o = 0;
    o += (size_t)snprintf(out + o, len - o, "v=1\n");
    int k = 0;
    /* (during a scan only what was heard so far: the first network) */
    int upto = f->scan_until ? (f->n < 1 ? f->n : 1) : f->scanned ? f->n : 0;
    for (int i = 0; i < upto; i++) {
        const struct fake_net *n = &f->net[i];
        char h[80], bs[18];
        fake_hex(h, sizeof h, n->ssid);
        int open = n->mode == FAKE_OPEN, joinable = n->mode != FAKE_SAE || (f->caps & WCAP_SAE);
        o += (size_t)snprintf(out + o, len - o, "bss %s %d %d %x 0 %x %d 0 %s\n", fake_bssid(n, bs), n->channel, n->dbm, open ? 0 : 1,
                              fake_rsn(n), joinable, h);
        k++;
    }
    snprintf(out + o, len - o, "end %d\n", k);
}

/* w29-p begin: WireGuard and OpenVPN connections */
#include "nmvpn.h"
/* w29-p end */

#endif
