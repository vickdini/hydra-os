/* SPDX-License-Identifier: GPL-3.0-only */
/*
 * nmvpn.h (wave 29, group 29-P; docs/vpn.md "KDE's network settings"): hydra-nm's VPN
 * connection types without D-Bus, so tests/hydra-nm/nmcore_test.c tests them alone:
 *
 *   - WireGuard: connection.type "wireguard" (NetworkManager's own type; what libnm's
 *     WireGuard import makes: plasma-nm's "Import VPN connection" of a .conf file, and
 *     `nmcli connection import type wireguard file X.conf`);
 *   - OpenVPN: connection.type "vpn" with vpn.service-type org.freedesktop.NetworkManager.openvpn
 *     (vpn.data and vpn.secrets as NetworkManager-openvpn keeps them). Other VPN services
 *     are refused.
 *
 * Here: their keyfiles in NetworkManager's format (nm_vpn_keyfile_parse/write), the checks of
 * their values (nm_vpn_check: they go into configuration files root's hydra-vpn reads, so
 * nothing may start a line of its own or name a program), and the configuration hydra-nm
 * hands to hydra-vpn (tools/vpn/hydra-vpn) to run them: a wg-quick .conf (nm_wg_conf) or an
 * OpenVPN client .ovpn (nm_ovpn_conf). Included by nmcore.h; nothing here logs.
 */
#ifndef HYDRA_NMVPN_H
#define HYDRA_NMVPN_H

#include <arpa/inet.h>
#include <stdarg.h>

#define NM_OVPN_SERVICE "org.freedesktop.NetworkManager.openvpn"

/* NMVpnConnectionState, and the active connection reasons VPNs use */
enum {
    NM_VPN_STATE_UNKNOWN = 0,
    NM_VPN_STATE_PREPARE = 1,
    NM_VPN_STATE_NEED_AUTH = 2,
    NM_VPN_STATE_CONNECT = 3,
    NM_VPN_STATE_IP_CONFIG_GET = 4,
    NM_VPN_STATE_ACTIVATED = 5,
    NM_VPN_STATE_FAILED = 6,
    NM_VPN_STATE_DISCONNECTED = 7,
};
enum { NM_AC_REASON_SERVICE_STOPPED = 4, NM_AC_REASON_SERVICE_START_FAILED = 8 };

static inline int nm_vpn_type(const char *t) {
    if (!t)
        return 0;
    if (!strcmp(t, "wireguard"))
        return NMC_WIREGUARD;
    if (!strcmp(t, "vpn"))
        return NMC_VPN;
    return 0;
}

static inline int nm_is_vpn(int type) {
    return type == NMC_WIREGUARD || type == NMC_VPN;
}

/* ---- values ---- */

/* A WireGuard key: 32 bytes in base64 (hydra-vpn-import's B64KEY). */
static inline int nm_wg_key_ok(const char *k) {
    if (strlen(k) != 44 || k[43] != '=')
        return 0;
    for (int i = 0; i < 42; i++)
        if (!isalnum((unsigned char)k[i]) && k[i] != '+' && k[i] != '/')
            return 0;
    return strchr("AEIMQUYcgkosw480", k[42]) != NULL;
}

/* The name hydra-vpn keeps a configuration under (WireGuard: the interface's name):
 * [A-Za-z0-9_=+.-]{1,15} as hydra-vpn's valid_name, and not starting with '.' or '-'. */
static inline int nm_vpn_name_ok(const char *n) {
    size_t l = strlen(n);
    if (l < 1 || l > 15 || n[0] == '.' || n[0] == '-')
        return 0;
    for (size_t i = 0; i < l; i++)
        if (!isalnum((unsigned char)n[i]) && !strchr("_=+.-", n[i]))
            return 0;
    return 1;
}

/* The connection's name for hydra-vpn: connection.interface-name, else connection.id. */
static inline const char *nm_vpn_name(const struct nmconn *c) {
    return c->ifname[0] ? c->ifname : c->id;
}

/* Review 1 (29-P, bug 1): the name hydra-vpn keeps hydra-nm's copy under is "nm-" and the
 * connection's name (so 1-12 characters of it): never one of the administrator's kept
 * configurations (hydra-vpn refuses to replace a file that hydra-nm did not write for the
 * same connection: NM_VPN_HEADER). 0 and `out`, or -1 (the name cannot be used). */
#define NM_VPN_PREFIX "nm-"
#define NM_VPN_HEADER "# written by hydra-nm for connection "
static inline int nm_vpn_kept_name(const struct nmconn *c, char *out, size_t n) {
    const char *b = nm_vpn_name(c);
    if (!nm_vpn_name_ok(b) || strlen(b) > 15 - strlen(NM_VPN_PREFIX) || n < 16)
        return -1;
    snprintf(out, n, "%s%s", NM_VPN_PREFIX, b);
    return 0;
}

/* The first line of hydra-nm's copy: NM_VPN_HEADER and the connection's uuid (hydra-vpn
 * compares it with the kept file's). -1 if the uuid is not a plain one. */
static inline int nm_vpn_header(const struct nmconn *c, char *out, size_t n) {
    size_t l = strlen(c->uuid);
    if (l != 36)
        return -1;
    for (size_t i = 0; i < l; i++)
        if (!isxdigit((unsigned char)c->uuid[i]) && c->uuid[i] != '-')
            return -1;
    if ((size_t)snprintf(out, n, "%s%s\n", NM_VPN_HEADER, c->uuid) >= n)
        return -1;
    return 0;
}

/* Text that may go into a keyfile value or a configuration line: UTF-8, no control
 * characters (so never a line of its own). */
static inline int nm_vpn_text_ok(const char *s) {
    for (const char *p = s; *p; p++)
        if ((unsigned char)*p < 0x20 || *p == 0x7f)
            return 0;
    return nm_utf8_ok((const uint8_t *)s, (int)strlen(s));
}

static inline int nm_ip_ok(const char *s, int v6ok) {
    unsigned char b[16];
    if (inet_pton(AF_INET, s, b) == 1)
        return 1;
    return v6ok && inet_pton(AF_INET6, s, b) == 1;
}

/* "ADDR/PREFIX" (the prefix only when `need`; IPv6 only when `v6ok`) */
static inline int nm_cidr_ok(const char *s, int v6ok, int need) {
    char a[64];
    const char *sl = strchr(s, '/');
    size_t n = sl ? (size_t)(sl - s) : strlen(s);
    if (n == 0 || n >= sizeof a)
        return 0;
    memcpy(a, s, n);
    a[n] = 0;
    if (!nm_ip_ok(a, v6ok))
        return 0;
    if (!sl)
        return !need;
    const char *q = sl + 1;
    size_t ql = strlen(q);
    if (ql < 1 || ql > 3)
        return 0;
    for (size_t i = 0; i < ql; i++)
        if (!isdigit((unsigned char)q[i]))
            return 0;
    return atoi(q) <= (strchr(a, ':') ? 128 : 32);
}

/* A host name or IPv4 address (an OpenVPN server, a WireGuard endpoint's host). */
static inline int nm_host_ok(const char *s, size_t n) {
    if (n == 0 || n > 100 || s[0] == '-' || s[0] == '.')
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)s[i]) && s[i] != '.' && s[i] != '-')
            return 0;
    return 1;
}

static inline int nm_port_ok(const char *s) {
    size_t n = strlen(s);
    if (n < 1 || n > 5)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!isdigit((unsigned char)s[i]))
            return 0;
    long v = atol(s);
    return v >= 1 && v <= 65535;
}

/* A WireGuard endpoint: HOST:PORT or [IPv6]:PORT. */
static inline int nm_endpoint_ok(const char *e) {
    const char *c = strrchr(e, ':');
    if (!c || c == e || !nm_port_ok(c + 1))
        return 0;
    if (e[0] == '[') {
        char a[64];
        size_t n = (size_t)(c - e);
        if (n < 3 || e[n - 1] != ']' || n - 2 >= sizeof a)
            return 0;
        memcpy(a, e + 1, n - 2);
        a[n - 2] = 0;
        unsigned char b[16];
        return inet_pton(AF_INET6, a, b) == 1;
    }
    return nm_host_ok(e, (size_t)(c - e));
}

/* Each item of a list "x,y,z" (spaces around items allowed) passes ok(item, a, b); an
 * empty list passes. */
static inline int nm_list_ok(const char *list, int (*ok)(const char *, int, int), int a, int b) {
    char item[80];
    const char *p = list;
    while (*p) {
        while (*p == ' ' || *p == ',')
            p++;
        if (!*p)
            break;
        size_t n = strcspn(p, ", ");
        if (n >= sizeof item)
            return 0;
        memcpy(item, p, n);
        item[n] = 0;
        if (!ok(item, a, b))
            return 0;
        p += n;
    }
    return 1;
}

static inline int nm_ip_item_ok(const char *s, int v6ok, int unused) {
    (void)unused;
    return nm_ip_ok(s, v6ok);
}

/* A word of an OpenVPN line (cipher names, digests, versions): [A-Za-z0-9._:@+=-]. */
static inline int nm_ovpn_word_ok(const char *s) {
    if (!*s || s[0] == '-' || strlen(s) > 120)
        return 0;
    for (const char *p = s; *p; p++)
        if (!isalnum((unsigned char)*p) && !strchr("._:@+=-", *p))
            return 0;
    return 1;
}

/* Text written in double quotes on an OpenVPN line (a file's path, an X.509 name): no
 * control characters, quotes or backslashes (hydra-vpn-import refuses those). */
static inline int nm_ovpn_quoted_ok(const char *s) {
    if (!*s || strlen(s) > 180 || !nm_vpn_text_ok(s))
        return 0;
    return !strpbrk(s, "\"'\\");
}

/* A key of vpn.data or vpn.secrets: [A-Za-z0-9_-]{1,39}, and none of vpn's own property
 * names (they share the keyfile's [vpn] section). */
static inline int nm_vpn_key_ok(const char *k) {
    size_t n = strlen(k);
    if (n < 1 || n > 39)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!isalnum((unsigned char)k[i]) && k[i] != '_' && k[i] != '-')
            return 0;
    return strcmp(k, "service-type") && strcmp(k, "user-name") && strcmp(k, "persistent") && strcmp(k, "timeout");
}

/* ---- vpn.data and vpn.secrets ---- */

static inline const char *nmv_get(const struct nmvpn *v, const char *k) {
    for (int i = 0; i < v->ndata; i++)
        if (!strcmp(v->dkey[i], k))
            return v->dval[i];
    return NULL;
}

static inline int nmv_yes(const struct nmvpn *v, const char *k) {
    const char *x = nmv_get(v, k);
    return x && !strcmp(x, "yes");
}

/* 0, or -1 (too many, too long) */
static inline int nmv_set(struct nmvpn *v, const char *k, const char *val) {
    if (strlen(k) >= sizeof v->dkey[0] || strlen(val) >= sizeof v->dval[0])
        return -1;
    int i = 0;
    while (i < v->ndata && strcmp(v->dkey[i], k))
        i++;
    if (i == v->ndata) {
        if (v->ndata >= NMV_DATA)
            return -1;
        v->ndata++;
    }
    snprintf(v->dkey[i], sizeof v->dkey[i], "%s", k);
    snprintf(v->dval[i], sizeof v->dval[i], "%s", val);
    return 0;
}

static inline const char *nmv_secret(const struct nmvpn *v, const char *k) {
    for (int i = 0; i < v->nsec; i++)
        if (!strcmp(v->skey[i], k))
            return v->sval[i];
    return NULL;
}

static inline int nmv_secret_set(struct nmvpn *v, const char *k, const char *val) {
    if (strlen(k) >= sizeof v->skey[0] || strlen(val) >= sizeof v->sval[0])
        return -1;
    int i = 0;
    while (i < v->nsec && strcmp(v->skey[i], k))
        i++;
    if (i == v->nsec) {
        if (v->nsec >= NMV_SECRETS)
            return -1;
        v->nsec++;
    }
    snprintf(v->skey[i], sizeof v->skey[i], "%s", k);
    snprintf(v->sval[i], sizeof v->sval[i], "%s", val);
    return 0;
}

/* a secret's flags (vpn.data "KEY-flags"; NM_SECRET_*), 0 when not given */
static inline uint32_t nmv_secret_flags(const struct nmvpn *v, const char *k) {
    char fk[48];
    snprintf(fk, sizeof fk, "%s-flags", k);
    const char *f = nmv_get(v, fk);
    return f ? (uint32_t)strtoul(f, NULL, 10) : 0;
}

/* appends ",item" (or "item") to list; 0, or -1 when it does not fit */
static inline int nmv_append(char *list, size_t cap, const char *item) {
    size_t n = strlen(list), k = strlen(item);
    if (n + k + 2 > cap)
        return -1;
    if (n)
        list[n++] = ',';
    memcpy(list + n, item, k + 1);
    return 0;
}

/* ---- checks ---- */

#define NMV_WHY(...)                                                                               \
    do {                                                                                           \
        snprintf(why, wl, __VA_ARGS__);                                                            \
        return -1;                                                                                 \
    } while (0)

/* Whether connection c's VPN values may be kept and used: 0, or -1 with why. */
static inline int nm_vpn_check(const struct nmconn *c, char *why, size_t wl) {
    const struct nmvpn *v = &c->vpn;
    if (c->type == NMC_WIREGUARD) {
        if (v->private_key[0] && !nm_wg_key_ok(v->private_key))
            NMV_WHY("wireguard.private-key is not a WireGuard key (44 characters of base64)");
        if (v->listen_port > 65535 || v->mtu > 65535)
            NMV_WHY("wireguard.listen-port and wireguard.mtu are at most 65535");
        if (v->npeers < 0 || v->npeers > NMV_PEERS)
            NMV_WHY("at most %d WireGuard peers", NMV_PEERS);
        for (int i = 0; i < v->npeers; i++) {
            const struct nmwg_peer *p = &v->peers[i];
            if (!nm_wg_key_ok(p->public_key))
                NMV_WHY("wireguard.peers: public-key is not a WireGuard key");
            if (p->preshared_key[0] && !nm_wg_key_ok(p->preshared_key))
                NMV_WHY("wireguard.peers: preshared-key is not a WireGuard key");
            if (p->endpoint[0] && !nm_endpoint_ok(p->endpoint))
                NMV_WHY("wireguard.peers: endpoint '%s' is not HOST:PORT", p->endpoint);
            if (!nm_list_ok(p->allowed_ips, nm_cidr_ok, 1, 0))
                NMV_WHY("wireguard.peers: allowed-ips must be addresses with prefixes");
            if (p->keepalive > 65535)
                NMV_WHY("wireguard.peers: persistent-keepalive is at most 65535");
        }
    } else if (c->type == NMC_VPN) {
        if (strcmp(v->service_type, NM_OVPN_SERVICE) != 0)
            NMV_WHY("vpn.service-type '%s' is not supported on Hydra (only OpenVPN, " NM_OVPN_SERVICE ", and WireGuard)",
                    v->service_type);
        if (!nm_vpn_text_ok(v->user_name))
            NMV_WHY("vpn.user-name has control characters");
        for (int i = 0; i < v->ndata; i++)
            if (!nm_vpn_key_ok(v->dkey[i]) || !nm_vpn_text_ok(v->dval[i]))
                NMV_WHY("vpn.data: '%s' is not a key and value Hydra takes", v->dkey[i]);
        for (int i = 0; i < v->nsec; i++)
            if (!nm_vpn_key_ok(v->skey[i]) || !nm_vpn_text_ok(v->sval[i]))
                NMV_WHY("vpn.secrets: '%s' is not a key and value Hydra takes", v->skey[i]);
    } else
        NMV_WHY("not a VPN connection");
    if (!nm_list_ok(v->addresses, nm_cidr_ok, 0, 1))
        NMV_WHY("ipv4.address-data: IPv4 addresses with prefixes");
    if (!nm_list_ok(v->dns, nm_ip_item_ok, 0, 0))
        NMV_WHY("ipv4.dns: IPv4 addresses");
    if (!nm_list_ok(v->routes, nm_cidr_ok, 0, 1))
        NMV_WHY("ipv4.route-data: IPv4 destinations with prefixes");
    return 0;
}

/* ---- text output ---- */

struct nmv_buf {
    char *t;
    size_t cap, o;
    int over;
};

#if defined(__GNUC__)
__attribute__((format(printf, 2, 3)))
#endif
static inline void
nmv_put(struct nmv_buf *b, const char *fmt, ...) {
    if (b->over)
        return;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(b->t + b->o, b->cap - b->o, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= b->cap - b->o) {
        b->over = 1;
        b->t[b->o] = 0;
    } else
        b->o += (size_t)n;
}

/* "key=a;b;c;" from the list "a,b,c" (keyfile lists) */
static inline void nmv_put_list(struct nmv_buf *b, const char *key, const char *list) {
    if (!list[0])
        return;
    nmv_put(b, "%s=", key);
    char item[80];
    const char *p = list;
    while (*p) {
        while (*p == ' ' || *p == ',')
            p++;
        if (!*p)
            break;
        size_t n = strcspn(p, ", ");
        if (n >= sizeof item)
            n = sizeof item - 1;
        memcpy(item, p, n);
        item[n] = 0;
        nmv_put(b, "%s;", item);
        p += strcspn(p, ", ");
    }
    nmv_put(b, "\n");
}

/* ---- keyfiles ---- */

/* The next line of `*p` into `line`, blanks at both ends removed; 0 at the end. */
static inline int nmv_line(const char **p, char *line, size_t cap) {
    if (!**p)
        return 0;
    const char *e = strchr(*p, '\n');
    size_t len = e ? (size_t)(e - *p) : strlen(*p);
    const char *s = *p;
    *p = e ? e + 1 : *p + len;
    while (len && (*s == ' ' || *s == '\t'))
        s++, len--;
    while (len && (s[len - 1] == '\r' || s[len - 1] == ' ' || s[len - 1] == '\t'))
        len--;
    if (len >= cap)
        len = cap - 1;
    memcpy(line, s, len);
    line[len] = 0;
    return 1;
}

/* splits "key = value" in place; 0 if the line has no '=' */
static inline int nmv_kv(char *line, char **k, char **v) {
    char *eq = strchr(line, '=');
    if (!eq)
        return 0;
    *eq = 0;
    size_t kl = strlen(line);
    while (kl && (line[kl - 1] == ' ' || line[kl - 1] == '\t'))
        line[--kl] = 0;
    char *val = eq + 1;
    while (*val == ' ' || *val == '\t')
        val++;
    *k = line;
    *v = val;
    return 1;
}

/* a keyfile list "a;b;c;" as "a,b,c" */
static inline void nmv_from_kf_list(const char *v, char *out, size_t cap) {
    snprintf(out, cap, "%s", v);
    for (char *q = out; *q; q++)
        if (*q == ';')
            *q = ',';
    size_t n = strlen(out);
    while (n && out[n - 1] == ',')
        out[--n] = 0;
}

/* The VPN type (NMC_WIREGUARD, NMC_VPN) of a keyfile's [connection] type=, else 0. */
static inline int nm_vpn_keyfile_type(const char *text) {
    char line[512], sec[96] = "";
    const char *p = text;
    while (nmv_line(&p, line, sizeof line)) {
        char *k, *v;
        if (line[0] == '[') {
            char *r = strchr(line, ']');
            if (r)
                *r = 0;
            snprintf(sec, sizeof sec, "%s", line + 1);
        } else if (!strcmp(sec, "connection") && nmv_kv(line, &k, &v) && !strcmp(k, "type"))
            return nm_vpn_type(v);
    }
    return 0;
}

/* Reads a WireGuard or OpenVPN keyfile; 0, or -1 with why. */
static inline int nm_vpn_keyfile_parse(const char *text, struct nmconn *c, char *why, size_t wl) {
    nmc_init(c);
    struct nmvpn *v = &c->vpn;
    char line[1024], sec[96] = "", u[NMV_VAL * 2];
    int peer = -1;
    const char *p = text;
    while (nmv_line(&p, line, sizeof line)) {
        if (!line[0] || line[0] == '#' || line[0] == ';')
            continue;
        if (line[0] == '[') {
            char *r = strchr(line, ']');
            if (r)
                *r = 0;
            snprintf(sec, sizeof sec, "%s", line + 1);
            peer = -1;
            if (!strncmp(sec, "wireguard-peer.", 15)) {
                if (v->npeers >= NMV_PEERS)
                    NMV_WHY("more than %d WireGuard peers", NMV_PEERS);
                peer = v->npeers++;
                snprintf(v->peers[peer].public_key, sizeof v->peers[peer].public_key, "%s", sec + 15);
            }
            continue;
        }
        char *k, *val;
        if (!nmv_kv(line, &k, &val))
            continue;
        kf_unescape(val, u, sizeof u);
        if (!strcmp(sec, "connection")) {
            if (!strcmp(k, "id"))
                snprintf(c->id, sizeof c->id, "%s", u);
            else if (!strcmp(k, "uuid"))
                snprintf(c->uuid, sizeof c->uuid, "%s", val);
            else if (!strcmp(k, "type"))
                c->type = nm_vpn_type(val);
            else if (!strcmp(k, "autoconnect"))
                c->autoconnect = !(strcmp(val, "false") == 0 || strcmp(val, "0") == 0 || strcmp(val, "no") == 0);
            else if (!strcmp(k, "autoconnect-priority"))
                c->prio = atoi(val);
            else if (!strcmp(k, "timestamp"))
                c->timestamp = strtoull(val, NULL, 10);
            else if (!strcmp(k, "interface-name"))
                snprintf(c->ifname, sizeof c->ifname, "%s", val);
            else if (!strcmp(k, "permissions") && !strncmp(val, "user:", 5)) {
                size_t n = strcspn(val + 5, ":;");
                if (n < sizeof c->perm_user) {
                    memcpy(c->perm_user, val + 5, n);
                    c->perm_user[n] = 0;
                }
            }
        } else if (!strcmp(sec, "wireguard")) {
            if (!strcmp(k, "private-key"))
                snprintf(v->private_key, sizeof v->private_key, "%s", val);
            else if (!strcmp(k, "private-key-flags"))
                v->private_key_flags = (uint32_t)strtoul(val, NULL, 10);
            else if (!strcmp(k, "listen-port"))
                v->listen_port = (uint32_t)strtoul(val, NULL, 10);
            else if (!strcmp(k, "fwmark"))
                v->fwmark = (uint32_t)strtoul(val, NULL, 0);
            else if (!strcmp(k, "mtu"))
                v->mtu = (uint32_t)strtoul(val, NULL, 10);
        } else if (peer >= 0) {
            struct nmwg_peer *q = &v->peers[peer];
            if (!strcmp(k, "endpoint"))
                snprintf(q->endpoint, sizeof q->endpoint, "%s", val);
            else if (!strcmp(k, "allowed-ips"))
                nmv_from_kf_list(val, q->allowed_ips, sizeof q->allowed_ips);
            else if (!strcmp(k, "preshared-key"))
                snprintf(q->preshared_key, sizeof q->preshared_key, "%s", val);
            else if (!strcmp(k, "preshared-key-flags"))
                q->preshared_key_flags = (uint32_t)strtoul(val, NULL, 10);
            else if (!strcmp(k, "persistent-keepalive"))
                q->keepalive = (uint32_t)strtoul(val, NULL, 10);
        } else if (!strcmp(sec, "vpn")) {
            if (!strcmp(k, "service-type"))
                snprintf(v->service_type, sizeof v->service_type, "%s", val);
            else if (!strcmp(k, "user-name"))
                snprintf(v->user_name, sizeof v->user_name, "%s", u);
            else if (strcmp(k, "persistent") && strcmp(k, "timeout") && nmv_set(v, k, u) != 0)
                NMV_WHY("vpn.data: too many items, or one too long");
        } else if (!strcmp(sec, "vpn-secrets")) {
            if (nmv_secret_set(v, k, u) != 0)
                NMV_WHY("vpn.secrets: too many items, or one too long");
        } else if (!strcmp(sec, "ipv4")) {
            if (!strcmp(k, "method"))
                snprintf(c->ipv4_method, sizeof c->ipv4_method, "%s", val);
            else if (!strcmp(k, "dns"))
                nmv_from_kf_list(val, v->dns, sizeof v->dns);
            else if ((!strncmp(k, "address", 7) && isdigit((unsigned char)k[7])) || (!strncmp(k, "route", 5) && isdigit((unsigned char)k[5]))) {
                char item[80];
                snprintf(item, sizeof item, "%.*s", (int)strcspn(val, ",;"), val);
                char *list = k[0] == 'a' ? v->addresses : v->routes;
                if (nmv_append(list, k[0] == 'a' ? sizeof v->addresses : sizeof v->routes, item) != 0)
                    NMV_WHY("ipv4: too many addresses or routes");
            }
        } else if (!strcmp(sec, "ipv6")) {
            if (!strcmp(k, "method"))
                snprintf(c->ipv6_method, sizeof c->ipv6_method, "%s", val);
        }
    }
    nm_wipe(u, sizeof u);
    nm_wipe(line, sizeof line);
    if (!nm_is_vpn(c->type))
        NMV_WHY("not a WireGuard or OpenVPN connection");
    if (!c->uuid[0] || !nm_uuid_ok(c->uuid))
        NMV_WHY("connection.uuid is not a UUID");
    if (!nmc_words_ok(c))
        NMV_WHY("interface-name, permissions or method has characters other than A-Z a-z 0-9 . _ -");
    if (nm_vpn_check(c, why, wl) != 0)
        return -1;
    if (!c->id[0])
        snprintf(c->id, sizeof c->id, "%s", c->ifname[0] ? c->ifname : c->uuid);
    if (!nm_utf8_ok((const uint8_t *)c->id, (int)strlen(c->id)))
        snprintf(c->id, sizeof c->id, "%s", c->uuid);
    return 0;
}

/* The keyfile of a WireGuard or OpenVPN connection (malloc'd text, NULL if a value is not
 * one to keep). Secrets (private-key, preshared-key, [vpn-secrets]) are written only when
 * the system keeps them (their flags 0); the caller writes the file root's, mode 600, and
 * wipes the text. */
static inline char *nm_vpn_keyfile_write(const struct nmconn *c) {
    char why[200];
    if (!nmc_words_ok(c) || nm_vpn_check(c, why, sizeof why) != 0)
        return NULL;
    const struct nmvpn *v = &c->vpn;
    struct nmv_buf b = {(char *)malloc(32768), 32768, 0, 0};
    if (!b.t)
        return NULL;
    char e[NMV_VAL * 2 + 8];
    kf_escape(c->id, e, sizeof e);
    nmv_put(&b, "[connection]\nid=%s\nuuid=%s\ntype=%s\n", e, c->uuid, c->type == NMC_WIREGUARD ? "wireguard" : "vpn");
    if (!c->autoconnect)
        nmv_put(&b, "autoconnect=false\n");
    if (c->prio)
        nmv_put(&b, "autoconnect-priority=%d\n", c->prio);
    if (c->ifname[0])
        nmv_put(&b, "interface-name=%s\n", c->ifname);
    if (c->perm_user[0])
        nmv_put(&b, "permissions=user:%s:;\n", c->perm_user);
    if (c->timestamp)
        nmv_put(&b, "timestamp=%llu\n", c->timestamp);
    if (c->type == NMC_WIREGUARD) {
        nmv_put(&b, "\n[wireguard]\n");
        if (v->private_key_flags)
            nmv_put(&b, "private-key-flags=%u\n", v->private_key_flags);
        else if (v->private_key[0])
            nmv_put(&b, "private-key=%s\n", v->private_key);
        if (v->listen_port)
            nmv_put(&b, "listen-port=%u\n", v->listen_port);
        if (v->fwmark)
            nmv_put(&b, "fwmark=%u\n", v->fwmark);
        if (v->mtu)
            nmv_put(&b, "mtu=%u\n", v->mtu);
        for (int i = 0; i < v->npeers; i++) {
            const struct nmwg_peer *q = &v->peers[i];
            nmv_put(&b, "\n[wireguard-peer.%s]\n", q->public_key);
            if (q->endpoint[0])
                nmv_put(&b, "endpoint=%s\n", q->endpoint);
            if (q->keepalive)
                nmv_put(&b, "persistent-keepalive=%u\n", q->keepalive);
            if (q->preshared_key_flags)
                nmv_put(&b, "preshared-key-flags=%u\n", q->preshared_key_flags);
            else if (q->preshared_key[0])
                nmv_put(&b, "preshared-key=%s\n", q->preshared_key);
            nmv_put_list(&b, "allowed-ips", q->allowed_ips);
        }
    } else {
        nmv_put(&b, "\n[vpn]\n");
        for (int i = 0; i < v->ndata; i++) {
            kf_escape(v->dval[i], e, sizeof e);
            nmv_put(&b, "%s=%s\n", v->dkey[i], e);
        }
        nmv_put(&b, "service-type=%s\n", v->service_type);
        if (v->user_name[0]) {
            kf_escape(v->user_name, e, sizeof e);
            nmv_put(&b, "user-name=%s\n", e);
        }
        int any = 0;
        for (int i = 0; i < v->nsec; i++) {
            if (nmv_secret_flags(v, v->skey[i]) || !v->sval[i][0])
                continue;
            if (!any++)
                nmv_put(&b, "\n[vpn-secrets]\n");
            kf_escape(v->sval[i], e, sizeof e);
            nmv_put(&b, "%s=%s\n", v->skey[i], e);
        }
    }
    nm_wipe(e, sizeof e);
    nmv_put(&b, "\n[ipv4]\n");
    int n = 0;
    char item[80];
    for (const char *p = v->addresses; *p;) {
        size_t k = strcspn(p, ",");
        snprintf(item, sizeof item, "%.*s", (int)k, p);
        if (item[0])
            nmv_put(&b, "address%d=%s\n", ++n, item);
        p += k + (p[k] == ',');
    }
    nmv_put_list(&b, "dns", v->dns);
    n = 0;
    for (const char *p = v->routes; *p;) {
        size_t k = strcspn(p, ",");
        snprintf(item, sizeof item, "%.*s", (int)k, p);
        if (item[0])
            nmv_put(&b, "route%d=%s\n", ++n, item);
        p += k + (p[k] == ',');
    }
    nmv_put(&b, "method=%s\n\n[ipv6]\nmethod=%s\n\n[proxy]\n", c->ipv4_method, c->ipv6_method);
    if (b.over) {
        nm_wipe(b.t, b.cap);
        free(b.t);
        return NULL;
    }
    return b.t;
}

/* ---- what hydra-vpn runs ---- */

/* The wg-quick configuration of WireGuard connection c (hydra-vpn wg import): 0; -2 when
 * the private key is missing (a secret agent may have it); -1 with why. */
static inline int nm_wg_conf(const struct nmconn *c, char *out, size_t len, char *why, size_t wl) {
    const struct nmvpn *v = &c->vpn;
    if (c->type != NMC_WIREGUARD)
        NMV_WHY("not a WireGuard connection");
    if (nm_vpn_check(c, why, wl) != 0)
        return -1;
    if (v->npeers == 0)
        NMV_WHY("the WireGuard connection has no peer (wireguard.peers)");
    if (!v->private_key[0]) {
        snprintf(why, wl, "the WireGuard connection has no private key (wireguard.private-key)");
        return -2;
    }
    struct nmv_buf b = {out, len, 0, 0};
    nmv_put(&b, "# written by hydra-nm for the connection %s\n[Interface]\nPrivateKey = %s\n", c->uuid, v->private_key);
    if (v->addresses[0])
        nmv_put(&b, "Address = %s\n", v->addresses);
    if (v->dns[0])
        nmv_put(&b, "DNS = %s\n", v->dns);
    if (v->listen_port)
        nmv_put(&b, "ListenPort = %u\n", v->listen_port);
    if (v->fwmark)
        nmv_put(&b, "FwMark = 0x%x\n", v->fwmark);
    if (v->mtu)
        nmv_put(&b, "MTU = %u\n", v->mtu);
    for (int i = 0; i < v->npeers; i++) {
        const struct nmwg_peer *q = &v->peers[i];
        nmv_put(&b, "\n[Peer]\nPublicKey = %s\n", q->public_key);
        if (q->preshared_key[0])
            nmv_put(&b, "PresharedKey = %s\n", q->preshared_key);
        if (q->allowed_ips[0])
            nmv_put(&b, "AllowedIPs = %s\n", q->allowed_ips);
        if (q->endpoint[0])
            nmv_put(&b, "Endpoint = %s\n", q->endpoint);
        if (q->keepalive)
            nmv_put(&b, "PersistentKeepalive = %u\n", q->keepalive);
    }
    if (b.over)
        NMV_WHY("the WireGuard configuration is too long");
    return 0;
}

/* whether OpenVPN connection c asks for a user name and password (connection-type
 * password or password-tls) */
static inline int nm_ovpn_needs_password(const struct nmconn *c) {
    const char *ct = nmv_get(&c->vpn, "connection-type");
    return ct && (!strcmp(ct, "password") || !strcmp(ct, "password-tls"));
}

/* the user name of OpenVPN connection c: vpn.data username, else vpn.user-name */
static inline const char *nm_ovpn_user(const struct nmconn *c) {
    const char *u = nmv_get(&c->vpn, "username");
    return u && u[0] ? u : c->vpn.user_name;
}

/* vpn.data `key` as a number at most max: 1 (in *out), 0 not given, -1 not a number */
static inline int nmv_num(const struct nmvpn *v, const char *key, unsigned long max, unsigned long *out) {
    const char *x = nmv_get(v, key);
    if (!x || !x[0])
        return 0;
    size_t n = strlen(x);
    if (n > 10)
        return -1;
    for (size_t i = 0; i < n; i++)
        if (!isdigit((unsigned char)x[i]))
            return -1;
    *out = strtoul(x, NULL, 10);
    return *out <= max ? 1 : -1;
}

/* The OpenVPN client configuration of connection c (hydra-vpn openvpn import, which reads
 * the files it names with the asking user's rights and puts them inline): 0, or -1 with
 * why. Files are named by their paths (ca, cert, key, tls-auth, tls-crypt); "auth-user-pass"
 * when the connection type asks for a password (the credentials go to hydra-vpn on its
 * stdin). Options Hydra does not run (proxies, static keys, encrypted private keys) are
 * refused with the reason; other unknown vpn.data items are left out. */
static inline int nm_ovpn_conf(const struct nmconn *c, char *out, size_t len, char *why, size_t wl) {
    const struct nmvpn *v = &c->vpn;
    if (c->type != NMC_VPN)
        NMV_WHY("not an OpenVPN connection");
    if (nm_vpn_check(c, why, wl) != 0)
        return -1;
    const char *ct = nmv_get(v, "connection-type");
    if (!ct || !ct[0])
        ct = "tls";
    if (!strcmp(ct, "static-key"))
        NMV_WHY("OpenVPN static keys (connection-type static-key) are not supported by hydra-vpn; use certificates (TLS)");
    if (strcmp(ct, "tls") && strcmp(ct, "password") && strcmp(ct, "password-tls"))
        NMV_WHY("OpenVPN connection-type '%s' is not supported (tls, password, password-tls)", ct);
    const char *pt = nmv_get(v, "proxy-type");
    if ((pt && pt[0] && strcmp(pt, "none")) || nmv_get(v, "http-proxy") || nmv_get(v, "socks-proxy"))
        NMV_WHY("OpenVPN through a proxy is not supported on Hydra");
    const char *cp = nmv_secret(v, "cert-pass");
    if (cp && cp[0])
        NMV_WHY("a password-protected private key (cert-pass) is not supported by hydra-vpn; use a key file without a password");
    struct nmv_buf b = {out, len, 0, 0};
    nmv_put(&b, "# written by hydra-nm for the connection %s\nclient\n", c->uuid);
    const char *dt = nmv_get(v, "dev-type");
    nmv_put(&b, "dev %s\n", dt && !strcmp(dt, "tap") ? "tap" : "tun");
    int tcp = nmv_yes(v, "proto-tcp");
    nmv_put(&b, "proto %s\n", tcp ? "tcp-client" : "udp");
    unsigned long num;
    char dport[8] = "1194";
    int r = nmv_num(v, "port", 65535, &num);
    if (r < 0 || (r > 0 && num == 0))
        NMV_WHY("vpn.data port: a port number");
    if (r > 0)
        snprintf(dport, sizeof dport, "%lu", num);
    /* remote: "host[:port[:proto]]" items, separated by commas or spaces */
    const char *rem = nmv_get(v, "remote");
    if (!rem || !rem[0])
        NMV_WHY("vpn.data has no remote (the OpenVPN server)");
    int nrem = 0;
    for (const char *p = rem; *p;) {
        while (*p == ' ' || *p == ',' || *p == '\t')
            p++;
        if (!*p)
            break;
        size_t n = strcspn(p, ", \t");
        char item[160], *host = item, *port = NULL, *proto = NULL;
        if (n >= sizeof item)
            NMV_WHY("vpn.data remote: an item is too long");
        memcpy(item, p, n);
        item[n] = 0;
        p += n;
        char *c1 = strchr(item, ':');
        if (c1) {
            *c1 = 0;
            port = c1 + 1;
            char *c2 = strchr(port, ':');
            if (c2) {
                *c2 = 0;
                proto = c2 + 1;
                if (strchr(proto, ':'))
                    NMV_WHY("vpn.data remote: IPv6 server addresses are not supported on Hydra");
            }
        }
        if (!nm_host_ok(host, strlen(host)))
            NMV_WHY("vpn.data remote: '%s' is not a host name or address", host);
        if (port && port[0] && !nm_port_ok(port))
            NMV_WHY("vpn.data remote: '%s' is not a port", port);
        if (proto && proto[0] && strcmp(proto, "udp") && strcmp(proto, "tcp") && strcmp(proto, "udp4") && strcmp(proto, "tcp4") &&
            strcmp(proto, "tcp-client"))
            NMV_WHY("vpn.data remote: protocol '%s' (udp or tcp)", proto);
        if (++nrem > 16)
            NMV_WHY("vpn.data remote: at most 16 servers");
        nmv_put(&b, "remote %s %s%s%s\n", host, port && port[0] ? port : dport, proto && proto[0] ? " " : "",
                proto && proto[0] ? (!strcmp(proto, "tcp") || !strcmp(proto, "tcp4") ? "tcp-client" : proto) : "");
    }
    if (nmv_yes(v, "remote-random"))
        nmv_put(&b, "remote-random\n");
    nmv_put(&b, "nobind\npersist-key\npersist-tun\n");
    /* the files, by path (read as the user and put inline by hydra-vpn's import) */
    static const char *const files[][2] = {{"ca", "ca"}, {"cert", "cert"}, {"key", "key"}, {"tls-crypt", "tls-crypt"},
                                           {"tls-crypt-v2", "tls-crypt-v2"}, {"extra-certs", "extra-certs"}};
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
        const char *f = nmv_get(v, files[i][0]);
        if (!f || !f[0])
            continue;
        if (f[0] != '/' || !nm_ovpn_quoted_ok(f))
            NMV_WHY("vpn.data %s: a file's full path, without quotes or backslashes", files[i][0]);
        nmv_put(&b, "%s \"%s\"\n", files[i][1], f);
    }
    const char *ta = nmv_get(v, "ta");
    if (ta && ta[0]) {
        if (ta[0] != '/' || !nm_ovpn_quoted_ok(ta))
            NMV_WHY("vpn.data ta: a file's full path, without quotes or backslashes");
        const char *td = nmv_get(v, "ta-dir");
        if (td && td[0] && strcmp(td, "0") && strcmp(td, "1"))
            NMV_WHY("vpn.data ta-dir: 0 or 1");
        nmv_put(&b, "tls-auth \"%s\"%s%s\n", ta, td && td[0] ? " " : "", td && td[0] ? td : "");
    }
    const char *crt = nmv_get(v, "cert"), *key = nmv_get(v, "key");
    if ((!strcmp(ct, "tls") || !strcmp(ct, "password-tls")) && (!crt || !crt[0] || !key || !key[0]))
        NMV_WHY("OpenVPN connection-type %s needs a certificate and a key (vpn.data cert, key)", ct);
    /* plain words */
    static const char *const words[][2] = {{"cipher", "cipher"},
                                           {"data-ciphers", "data-ciphers"},
                                           {"data-ciphers-fallback", "data-ciphers-fallback"},
                                           {"auth", "auth"},
                                           {"tls-cipher", "tls-cipher"},
                                           {"tls-version-min", "tls-version-min"},
                                           {"tls-version-max", "tls-version-max"},
                                           {"mtu-disc", "mtu-disc"}};
    for (size_t i = 0; i < sizeof words / sizeof words[0]; i++) {
        const char *w = nmv_get(v, words[i][0]);
        if (!w || !w[0])
            continue;
        if (!nm_ovpn_word_ok(w))
            NMV_WHY("vpn.data %s: '%s' is not a word OpenVPN takes", words[i][0], w);
        nmv_put(&b, "%s %s\n", words[i][1], w);
    }
    const char *rct = nmv_get(v, "remote-cert-tls");
    if (rct && rct[0]) {
        if (strcmp(rct, "server") && strcmp(rct, "client"))
            NMV_WHY("vpn.data remote-cert-tls: server or client");
        nmv_put(&b, "remote-cert-tls %s\n", rct);
    }
    const char *vx = nmv_get(v, "verify-x509-name");
    if (vx && vx[0]) {
        const char *col = strchr(vx, ':');
        char ty[16];
        size_t tl = col ? (size_t)(col - vx) : 0;
        if (!col || tl >= sizeof ty)
            NMV_WHY("vpn.data verify-x509-name: TYPE:NAME");
        memcpy(ty, vx, tl);
        ty[tl] = 0;
        if ((strcmp(ty, "subject") && strcmp(ty, "name") && strcmp(ty, "name-prefix")) || !nm_ovpn_quoted_ok(col + 1))
            NMV_WHY("vpn.data verify-x509-name: subject, name or name-prefix, and a name without quotes or backslashes");
        nmv_put(&b, "verify-x509-name \"%s\" %s\n", col + 1, ty);
    }
    const char *lzo = nmv_get(v, "comp-lzo");
    if (lzo && !strcmp(lzo, "yes"))
        nmv_put(&b, "comp-lzo yes\n");
    else if (lzo && !strcmp(lzo, "adaptive"))
        nmv_put(&b, "comp-lzo adaptive\n");
    else if (lzo && !strcmp(lzo, "no-by-default"))
        nmv_put(&b, "comp-lzo no\n");
    const char *cmp = nmv_get(v, "compress");
    if (cmp && cmp[0]) {
        if (!strcmp(cmp, "yes"))
            nmv_put(&b, "compress\n");
        else if (!strcmp(cmp, "lz4") || !strcmp(cmp, "lz4-v2") || !strcmp(cmp, "lzo") || !strcmp(cmp, "stub") || !strcmp(cmp, "stub-v2"))
            nmv_put(&b, "compress %s\n", cmp);
        else if (strcmp(cmp, "no"))
            NMV_WHY("vpn.data compress: '%s'", cmp);
    }
    if (nmv_yes(v, "float"))
        nmv_put(&b, "float\n");
    /* numbers */
    static const char *const nums[][2] = {{"tunnel-mtu", "tun-mtu"},   {"fragment-size", "fragment"}, {"reneg-seconds", "reneg-sec"},
                                          {"ping", "ping"},            {"ping-exit", "ping-exit"},    {"ping-restart", "ping-restart"},
                                          {"connect-timeout", "connect-timeout"}};
    for (size_t i = 0; i < sizeof nums / sizeof nums[0]; i++) {
        r = nmv_num(v, nums[i][0], 1000000, &num);
        if (r < 0)
            NMV_WHY("vpn.data %s: a number", nums[i][0]);
        if (r > 0)
            nmv_put(&b, "%s %lu\n", nums[i][1], num);
    }
    const char *mss = nmv_get(v, "mssfix");
    if (mss && !strcmp(mss, "yes"))
        nmv_put(&b, "mssfix\n");
    else if ((r = nmv_num(v, "mssfix", 65535, &num)) > 0)
        nmv_put(&b, "mssfix %lu\n", num);
    if (nm_ovpn_needs_password(c))
        nmv_put(&b, "auth-user-pass\n");
    if (b.over)
        NMV_WHY("the OpenVPN configuration is too long");
    return 0;
}

/* ---- hydra-vpn's state ---- */

/* `hydra-vpn status`: its "mode: M" (off, wg, openvpn, tor, blocked) and "interface: N"
 * lines into mode and iface ("" when missing); 0, or -1 without a mode line. */
static inline int nm_vpn_status_parse(const char *text, char *mode, size_t ml, char *iface, size_t il) {
    char line[256];
    const char *p = text;
    int got = 0;
    mode[0] = iface[0] = 0;
    while (nmv_line(&p, line, sizeof line)) {
        if (!strncmp(line, "mode: ", 6)) {
            snprintf(mode, ml, "%s", line + 6);
            got = 1;
        } else if (!strncmp(line, "interface: ", 11))
            snprintf(iface, il, "%s", line + 11);
    }
    return got ? 0 : -1;
}

/* /etc/hydra/vpn.conf's LAST= ("wg NAME", "openvpn NAME", tor, blocked; written by
 * hydra-vpn's save_settings with printf %q): the kind and the name, 0; -1 when it names no
 * VPN configuration. */
static inline int nm_vpn_last_parse(const char *text, char *kind, size_t kl, char *name, size_t nl) {
    char line[256];
    const char *p = text;
    while (nmv_line(&p, line, sizeof line)) {
        if (strncmp(line, "LAST=", 5) != 0)
            continue;
        char v[128];
        size_t o = 0;
        const char *s = line + 5;
        int q = *s == '\'';
        if (q)
            s++;
        for (; *s && o + 1 < sizeof v; s++) {
            if (q && *s == '\'')
                break;
            if (!q && *s == '\\' && s[1])
                s++;
            v[o++] = *s;
        }
        v[o] = 0;
        char *sp = strchr(v, ' ');
        if (!sp)
            return -1;
        *sp = 0;
        if (strcmp(v, "wg") && strcmp(v, "openvpn"))
            return -1;
        if (!nm_vpn_name_ok(sp + 1))
            return -1;
        snprintf(kind, kl, "%s", v);
        snprintf(name, nl, "%s", sp + 1);
        return 0;
    }
    return -1;
}

#undef NMV_WHY
#endif
