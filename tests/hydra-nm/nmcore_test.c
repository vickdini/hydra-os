/* Unit tests of userland/hydra-nm/nmcore.h (wave 23, 23-N): the driver's texts, keyfiles,
 * the activation state machine (scan -> AP list, connect -> states, wrong password ->
 * NEED_AUTH, unplug -> removed) on the fake driver. Run by tests/hydra-nm/run.sh. */
#include "../../userland/hydra-nm/nmcore.h"
#include <stdio.h>

static int fails, checks;
#define CHECK(c)                                                                                   \
    do {                                                                                           \
        checks++;                                                                                  \
        if (!(c)) {                                                                                \
            fails++;                                                                               \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c);                           \
        }                                                                                          \
    } while (0)

static void t_basics(void) {
    CHECK(nm_strength(-50) == 100);
    CHECK(nm_strength(-70) == 60);
    CHECK(nm_strength(-100) == 0);
    CHECK(nm_strength(-120) == 0);
    CHECK(nm_freq(1) == 2412 && nm_freq(6) == 2437 && nm_freq(13) == 2472 && nm_freq(14) == 2484);
    CHECK(nm_freq(36) == 5180 && nm_freq(149) == 5745 && nm_freq(0) == 0);
    CHECK(nm_psk_ok("12345678") && !nm_psk_ok("1234567") && !nm_psk_ok(""));
    char h64[65];
    memset(h64, 'a', 64);
    h64[64] = 0;
    CHECK(nm_psk_ok(h64));
    h64[3] = 'g';
    CHECK(!nm_psk_ok(h64));
    uint8_t b[32];
    CHECK(nm_unhex("48690a", b, 32) == 3 && b[0] == 'H' && b[2] == '\n');
    CHECK(nm_unhex("486", b, 32) < 0);
    char n[160];
    nm_ssid_name((const uint8_t *)"Caf\xc3\xa9", 5, n, sizeof n);
    CHECK(!strcmp(n, "Caf\xc3\xa9"));
    nm_ssid_name((const uint8_t *)"a\x01\xff", 3, n, sizeof n);
    CHECK(!strcmp(n, "a\\x01\\xff"));
    CHECK(nm_utf8_ok((const uint8_t *)"ok", 2) && !nm_utf8_ok((const uint8_t *)"\xc3", 1));
}

/* The text the driver's ctl.rs writes (tests/host-w23-n checks the Rust side). */
static void t_driver_text(void) {
    const char *info = "v=1\nstate=5\nadapter=1\nmac=00:e0:4c:00:00:01\nscanning=0\nlast_scan=12\nlink=authorized\n"
                       "ssid=486f6d65\nbssid=aa:bb:cc:dd:ee:ff\nchannel=6\nsignal=-48\nsecurity=wpa2-psk\nflags=1 0 188\n"
                       "connected_s=30\ngen=3\ntarget=486f6d65\nfrom_conf=1\nneed_key=0\npsk_for=486f6d65\ntx_kbps=72200\n";
    struct winfo w;
    CHECK(winfo_parse(info, &w) == 0);
    CHECK(w.valid && w.state == WS_CONNECTED && w.adapter == 1 && !strcmp(w.mac, "00:e0:4c:00:00:01"));
    CHECK(w.ssid_len == 4 && !memcmp(w.ssid, "Home", 4) && w.channel == 6 && w.has_signal && w.signal == -48);
    CHECK(w.flags == 1 && w.wpa == 0 && w.rsn == 0x188 && w.from_conf == 1 && w.tx_kbps == 72200 && w.gen == 3);
    CHECK(w.target_len == 4 && w.psk_for_len == 4 && !strcmp(w.link, "authorized") && w.last_scan == 12);
    CHECK(winfo_parse("garbage", &w) < 0 && !w.valid);
    CHECK(winfo_parse("v=1\nstate=0\nadapter=0\n", &w) == 0 && w.target_len == -1 && !w.adapter);

    const char *list = "v=1\nbss aa:bb:cc:dd:ee:01 6 -48 1 0 188 1 2 486f6d65\n"
                       "bss aa:bb:cc:dd:ee:02 36 -70 0 0 0 1 5 4f70656e\n"
                       "bss aa:bb:cc:dd:ee:03 11 -80 1 0 488 0 9 -\n"
                       "bss bad line\n"
                       "end 3\n";
    struct wbss l[8];
    int k = wlist_parse(list, l, 8);
    CHECK(k == 3);
    CHECK(l[0].channel == 6 && l[0].signal == -48 && l[0].rsn == 0x188 && l[0].joinable && l[0].ssid_len == 4);
    CHECK(l[1].flags == 0 && l[1].channel == 36 && !memcmp(l[1].ssid, "Open", 4));
    CHECK(l[2].hidden && l[2].ssid_len == 0 && !l[2].joinable && l[2].rsn == 0x488);
    CHECK(wlist_parse("x", l, 8) < 0);
}

static void t_key_mgmt(void) {
    const char *why = NULL;
    const char *k = nm_key_mgmt_for(0, 0, 0, 0, &why);
    CHECK(k && !strcmp(k, ""));
    k = nm_key_mgmt_for(1, 0, 0x188, 0, &why);
    CHECK(k && !strcmp(k, "wpa-psk"));
    k = nm_key_mgmt_for(1, 0, 0x588, 0, &why); /* WPA2/WPA3 transition: PSK works */
    CHECK(k && !strcmp(k, "wpa-psk"));
    k = nm_key_mgmt_for(1, 0, 0x488, 0, &why); /* WPA3 only */
    CHECK(!k && why && strstr(why, "WPA3"));
    k = nm_key_mgmt_for(1, 0, 0x288, 0, &why);
    CHECK(!k && why);
    k = nm_key_mgmt_for(1, 0, 0, 0, &why);
    CHECK(!k && why && strstr(why, "WEP"));
    /* wave 24: with SAE in the driver's caps, as NetworkManager/plasma-nm choose */
    k = nm_key_mgmt_for(1, 0, 0x588, WCAP_SAE | WCAP_PMF, &why); /* transition: SAE */
    CHECK(k && !strcmp(k, "sae"));
    k = nm_key_mgmt_for(1, 0, 0x488, WCAP_SAE, &why); /* WPA3 only: SAE */
    CHECK(k && !strcmp(k, "sae"));
    k = nm_key_mgmt_for(1, 0, 0x188, WCAP_SAE, &why); /* WPA2 only: PSK still */
    CHECK(k && !strcmp(k, "wpa-psk"));
    k = nm_key_mgmt_for(0, 0, 0, WCAP_SAE, &why);
    CHECK(k && !strcmp(k, ""));
    k = nm_key_mgmt_for(1, 0, 0x288, WCAP_SAE, &why); /* enterprise: still refused */
    CHECK(!k && why && strstr(why, "802.1X"));
    k = nm_key_mgmt_for(1, 0x108, 0, WCAP_SAE, &why); /* WPA1 only */
    CHECK(!k && why && strstr(why, "WPA (version 1)"));
    /* the key-mgmt a connection asks for */
    CHECK(nm_key_mgmt_check("", 0) == NULL && nm_key_mgmt_check("wpa-psk", 0) == NULL);
    CHECK(nm_key_mgmt_check("sae", 0) != NULL && strstr(nm_key_mgmt_check("sae", 0), "SAE"));
    CHECK(nm_key_mgmt_check("sae", WCAP_PMF) != NULL);
    CHECK(nm_key_mgmt_check("sae", WCAP_SAE) == NULL);
    CHECK(nm_key_mgmt_check("none", WCAP_SAE) && strstr(nm_key_mgmt_check("none", WCAP_SAE), "WEP"));
    CHECK(nm_key_mgmt_check("wpa-eap", WCAP_SAE) && strstr(nm_key_mgmt_check("wpa-eap", WCAP_SAE), "802.1X"));
    CHECK(nm_key_mgmt_check("owe", WCAP_SAE) != NULL && nm_key_mgmt_check("x", WCAP_SAE) != NULL);
    /* the RsnFlags shown: SAE masked only from a transition network without SAE caps */
    CHECK(nm_rsn_shown(0x588, 0) == 0x188);
    CHECK(nm_rsn_shown(0x588, WCAP_PMF | WCAP_H2E) == 0x188);
    CHECK(nm_rsn_shown(0x588, WCAP_SAE) == 0x588);
    CHECK(nm_rsn_shown(0x488, 0) == 0x488); /* WPA3 only: shown as WPA3 (not joinable) */
    CHECK(nm_rsn_shown(0x188, 0) == 0x188 && nm_rsn_shown(0, 0) == 0);
    /* a masked transition network chooses wpa-psk, an unmasked one sae */
    k = nm_key_mgmt_for(1, 0, nm_rsn_shown(0x588, 0), 0, &why);
    CHECK(k && !strcmp(k, "wpa-psk"));
}

/* wave 24: the driver's caps and link method lines */
static void t_driver_caps(void) {
    CHECK(nm_caps_parse("") == 0);
    CHECK(nm_caps_parse("sae") == WCAP_SAE);
    CHECK(nm_caps_parse("sae pmf h2e") == (WCAP_SAE | WCAP_PMF | WCAP_H2E));
    CHECK(nm_caps_parse("  pmf   future-thing sae2 saex h2e ") == (WCAP_PMF | WCAP_H2E));
    struct winfo w;
    /* an older driver: no caps line, no akm/pmf */
    CHECK(winfo_parse("v=1\nstate=5\nadapter=1\nlink=authorized\nssid=486f6d65\n", &w) == 0);
    CHECK(w.caps == 0 && w.akm[0] == 0 && w.pmf == -1 && w.sae_fallback == 0);
    const char *t = "v=1\nstate=5\nadapter=1\nscanning=0\ncaps=sae pmf h2e\nlink=authorized\nssid=486f6d65\nbssid=aa:bb:cc:dd:ee:ff\n"
                    "security=wpa2-wpa3\nflags=1 0 588\nakm=sae\npmf=1\ngen=1\nnew_key=whatever\n";
    CHECK(winfo_parse(t, &w) == 0);
    CHECK(w.caps == (WCAP_SAE | WCAP_PMF | WCAP_H2E) && !strcmp(w.akm, "sae") && w.pmf == 1 && w.rsn == 0x588 && !w.sae_fallback);
    CHECK(!strcmp(w.security, "wpa2-wpa3"));
    t = "v=1\nstate=5\nadapter=1\ncaps=sae pmf\nlink=authorized\nakm=psk\npmf=0\nsae_fallback=1\n";
    CHECK(winfo_parse(t, &w) == 0 && !strcmp(w.akm, "psk") && w.pmf == 0 && w.sae_fallback == 1);
    /* (an unknown method word is not taken) */
    CHECK(winfo_parse("v=1\nakm=wep104\npmf=7\n", &w) == 0 && w.akm[0] == 0 && w.pmf == 1);
    CHECK(winfo_parse("v=1\nakm=saesaesae\n", &w) == 0 && w.akm[0] == 0);
}

static void t_keyfile(void) {
    struct nmconn c, d;
    char why[128] = "";
    nmc_init(&c);
    snprintf(c.id, sizeof c.id, "Home net");
    snprintf(c.uuid, sizeof c.uuid, "0b6f1c2e-6a59-4b3c-9d0e-123456789abc");
    c.type = NMC_WIFI;
    memcpy(c.ssid, "Home", 4);
    c.ssid_len = 4;
    strcpy(c.key_mgmt, "wpa-psk");
    strcpy(c.psk, "correct horse");
    c.prio = 5;
    c.timestamp = 1766300000;
    char *t = keyfile_write(&c);
    CHECK(t && strstr(t, "[wifi-security]") && strstr(t, "psk=correct horse"));
    CHECK(keyfile_parse(t, &d, why, sizeof why) == 0);
    CHECK(!strcmp(d.id, "Home net") && !strcmp(d.uuid, c.uuid) && d.type == NMC_WIFI && d.ssid_len == 4);
    CHECK(!strcmp(d.key_mgmt, "wpa-psk") && !strcmp(d.psk, "correct horse") && d.prio == 5 && d.timestamp == 1766300000);
    CHECK(d.autoconnect && !strcmp(d.ipv4_method, "auto"));
    free(t);

    /* agent-owned: the psk never reaches the file */
    c.psk_flags = NM_SECRET_AGENT_OWNED;
    t = keyfile_write(&c);
    CHECK(t && !strstr(t, "correct horse") && strstr(t, "psk-flags=1"));
    CHECK(keyfile_parse(t, &d, why, sizeof why) == 0 && d.psk[0] == 0 && d.psk_flags == 1);
    free(t);

    /* a binary SSID round trip (byte list) */
    nmc_init(&c);
    strcpy(c.uuid, "11111111-2222-3333-4444-555555555555");
    c.type = NMC_WIFI;
    const uint8_t bin[] = {0x41, 0x00, 0xff, ';'};
    memcpy(c.ssid, bin, 4);
    c.ssid_len = 4;
    t = keyfile_write(&c);
    CHECK(t && strstr(t, "ssid=65;0;255;59;"));
    CHECK(keyfile_parse(t, &d, why, sizeof why) == 0 && d.ssid_len == 4 && !memcmp(d.ssid, bin, 4));
    CHECK(strlen(d.id) > 0); /* named from the ssid */
    free(t);

    /* NetworkManager's own file (old section names, plain ssid, permissions) */
    const char *nm = "[connection]\nid=Cafe\nuuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\ntype=802-11-wireless\n"
                     "permissions=user:alice;\nautoconnect=false\n\n[802-11-wireless]\nmode=infrastructure\nssid=Caf\xc3\xa9\n\n"
                     "[802-11-wireless-security]\nkey-mgmt=wpa-psk\npsk=short\n\n[ipv4]\nmethod=auto\n";
    CHECK(keyfile_parse(nm, &d, why, sizeof why) == 0);
    CHECK(d.ssid_len == 5 && !strcmp(d.perm_user, "alice") && !d.autoconnect);
    CHECK(d.psk[0] == 0); /* "short" is no WPA passphrase: dropped */
    CHECK(keyfile_parse("[connection]\nid=x\nuuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\ntype=vpn\n", &d, why, sizeof why) < 0);
    CHECK(keyfile_parse("[connection]\nid=x\nuuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\ntype=wifi\n[wifi]\nmode=ap\nssid=x\n", &d, why, sizeof why) < 0);
    CHECK(keyfile_parse("[connection]\nid=x\ntype=wifi\n[wifi]\nssid=x\n", &d, why, sizeof why) < 0); /* no uuid */

    /* file names */
    nmc_init(&c);
    strcpy(c.id, "../etc/passwd");
    strcpy(c.uuid, "11111111-2222-3333-4444-555555555555");
    char fn[200];
    keyfile_name(&c, fn, sizeof fn);
    CHECK(!strchr(fn, '/') && fn[0] != '.' && strstr(fn, ".nmconnection"));
    c.id[0] = 0;
    keyfile_name(&c, fn, sizeof fn);
    CHECK(!strcmp(fn, "11111111-2222-3333-4444-555555555555.nmconnection"));
}

static const char NETS[] = "# test networks\nHome|correct horse|-48|6\nOpen|-|-70|36\nNew3|*|-60|1\n";

static void step(struct fake_wifi *f, struct winfo *w, long long now) {
    char buf[2048];
    fake_tick(f, now);
    fake_info(f, now, buf, sizeof buf);
    CHECK(winfo_parse(buf, w) == 0);
}

/* scan -> the list */
static void t_scan(void) {
    struct fake_wifi f;
    struct winfo w;
    struct wbss l[16];
    char buf[2048];
    fake_load(&f, NETS);
    CHECK(f.n == 3);
    fake_list(&f, buf, sizeof buf);
    CHECK(wlist_parse(buf, l, 16) == 0); /* nothing heard before a scan */
    f.scan_until = 400;                    /* (what RequestScan sends: MSG_WIFI_SCAN) */
    step(&f, &w, 100);
    CHECK(w.scanning == 1);
    step(&f, &w, 500);
    CHECK(w.scanning == 0 && w.last_scan == 0);
    fake_list(&f, buf, sizeof buf);
    CHECK(wlist_parse(buf, l, 16) == 3);
    CHECK(l[0].rsn == 0x188 && l[0].flags == 1 && l[1].flags == 0 && l[2].rsn == 0x488 && !l[2].joinable);
    CHECK(nm_strength(l[0].signal) == 100 && nm_strength(l[1].signal) == 60);
}

/* connect -> CONFIG -> IP_CONFIG -> ACTIVATED */
static void t_connect(void) {
    struct fake_wifi f;
    struct winfo w;
    struct act_view v;
    fake_load(&f, NETS);
    const uint8_t *s = (const uint8_t *)"Home";
    CHECK(fake_connect(&f, s, 4, "correct horse", 0) == 0);
    step(&f, &w, 10);
    act_eval(&w, s, 4, 0, 10, &v);
    CHECK(!v.failed && !v.done && w.state == WS_CONNECTING);
    int saw_config = 0, saw_ip = 0, done = 0;
    for (long long t = 100; t < 5000 && !done; t += 100) {
        step(&f, &w, t);
        act_eval(&w, s, 4, 0, (long)t, &v);
        CHECK(!v.failed);
        saw_config |= v.dev_state == NM_DEVICE_STATE_CONFIG;
        if (v.dev_state == NM_DEVICE_STATE_IP_CONFIG) {
            saw_ip = 1;
            act_eval(&w, s, 4, 1, (long)t, &v); /* DHCP done */
            done = v.done;
        }
    }
    CHECK(saw_config && saw_ip && done && v.dev_state == NM_DEVICE_STATE_ACTIVATED);
    CHECK(wifi_idle_state(&w, 1) == NM_DEVICE_STATE_ACTIVATED);
    CHECK(w.tx_kbps == 65000 && w.psk_for_len == 4);
    /* no address for a minute: IP_CONFIG_UNAVAILABLE */
    act_eval(&w, s, 4, 0, NM_ACT_TIMEOUT_MS + 1, &v);
    CHECK(v.failed && v.reason == NM_REASON_IP_CONFIG_UNAVAILABLE);
    /* the console connects elsewhere: this activation is over */
    CHECK(fake_connect(&f, (const uint8_t *)"Open", 4, NULL, 6000) == 0);
    step(&f, &w, 6100);
    act_eval(&w, s, 4, 1, 7000, &v);
    CHECK(v.failed && v.reason == NM_REASON_NEW_ACTIVATION);
    fake_disconnect(&f);
    step(&f, &w, 6200);
    act_eval(&w, s, 4, 1, 7000, &v);
    CHECK(v.failed && v.reason == NM_REASON_USER_REQUESTED);
    CHECK(wifi_idle_state(&w, 0) == NM_DEVICE_STATE_DISCONNECTED);
}

/* no passphrase / a wrong one -> NEED_AUTH (the agent is asked), then the right one works */
static void t_secrets(void) {
    struct fake_wifi f;
    struct winfo w;
    struct act_view v;
    fake_load(&f, NETS);
    const uint8_t *s = (const uint8_t *)"Home";
    CHECK(fake_connect(&f, s, 4, NULL, 0) == 0);
    int need = 0;
    for (long long t = 100; t < 3000 && !need; t += 100) {
        step(&f, &w, t);
        act_eval(&w, s, 4, 0, (long)t, &v);
        CHECK(!v.failed);
        need = v.need_secrets;
    }
    CHECK(need && v.dev_state == NM_DEVICE_STATE_NEED_AUTH);

    /* a wrong passphrase: the driver tries once more, then needs a key again */
    CHECK(fake_connect(&f, s, 4, "wrong passphrase", 3000) == 0);
    need = 0;
    int t0 = 3000;
    for (long long t = 3100; t < 8000 && !need; t += 100) {
        step(&f, &w, t);
        act_eval(&w, s, 4, 0, (long)(t - t0), &v);
        CHECK(!v.failed);
        need = v.need_secrets;
    }
    CHECK(need && w.need_key && strstr(w.error, "wrong passphrase") && w.psk_for_len == -1);
    /* (the passphrase is never in the driver's answers) */
    char buf[2048];
    fake_info(&f, 8000, buf, sizeof buf);
    CHECK(!strstr(buf, "wrong passphrase\n") && !strstr(buf, "correct horse"));

    /* the agent's answer */
    CHECK(fake_connect(&f, s, 4, "correct horse", 9000) == 0);
    int done = 0;
    for (long long t = 9100; t < 12000 && !done; t += 100) {
        step(&f, &w, t);
        act_eval(&w, s, 4, 1, (long)(t - 9000), &v);
        done = v.done;
    }
    CHECK(done);
    /* a bad passphrase never reaches the driver */
    CHECK(fake_connect(&f, s, 4, "short", 12000) == -129);
}

/* a network that is not there / WPA3 only -> failed with a reason */
static void t_failures(void) {
    struct fake_wifi f;
    struct winfo w;
    struct act_view v;
    fake_load(&f, NETS);
    const uint8_t *s = (const uint8_t *)"Nowhere";
    CHECK(fake_connect(&f, s, 7, NULL, 0) == 0);
    int failed = 0;
    for (long long t = 100; t < 5000 && !failed; t += 100) {
        step(&f, &w, t);
        act_eval(&w, s, 7, 0, (long)t, &v);
        failed = v.failed;
    }
    CHECK(failed && v.reason == NM_REASON_SSID_NOT_FOUND);
    s = (const uint8_t *)"New3";
    CHECK(fake_connect(&f, s, 4, "whatever123", 0) == 0);
    failed = 0;
    long long t;
    for (t = 100; t < NM_ACT_TIMEOUT_MS + 2000 && !failed; t += 500) {
        step(&f, &w, t);
        act_eval(&w, s, 4, 0, (long)t, &v);
        failed = v.failed;
    }
    CHECK(failed && (v.reason == NM_REASON_SUPPLICANT_FAILED || v.reason == NM_REASON_SUPPLICANT_TIMEOUT));
}

/* joins `ssid` with `pass` on the fake from time t; the time it was authorized, -1 */
static long long fake_join(struct fake_wifi *f, struct winfo *w, const char *ssid, const char *pass, long long t) {
    CHECK(fake_connect(f, (const uint8_t *)ssid, (int)strlen(ssid), pass, t) == 0);
    for (long long u = t + 100; u < t + 5000; u += 100) {
        step(f, w, u);
        if (!strcmp(w->link, "authorized"))
            return u;
    }
    return -1;
}

/* wave 24: the fake's caps, transition and WPA3-only networks, the short list of a scan,
 * reading its file again */
static void t_wpa3_fake(void) {
    static const char N1[] = "caps=pmf\nscan_ms=1000\nHome|correct horse|-48|6\nHot|hotspot pass|-50|11|trans\nW3|wpa3 secret|-60|1|sae\n";
    static const char N2[] = "caps=sae pmf h2e\nscan_ms=1000\nHome|correct horse|-48|6\nHot|hotspot pass|-50|11|trans\nW3|wpa3 secret|-60|1|sae\n";
    static const char N3[] = "caps=sae pmf h2e\nHome|correct horse|-48|6\nW3|wpa3 secret|-60|1|sae\n";
    struct fake_wifi f;
    struct winfo w;
    struct wbss l[16];
    char buf[2048];
    fake_load(&f, N1);
    CHECK(f.n == 3 && f.has_caps && f.caps == WCAP_PMF && f.scan_ms == 1000);
    CHECK(f.net[0].mode == FAKE_PSK && f.net[1].mode == FAKE_TRANS && f.net[2].mode == FAKE_SAE);
    fake_list(&f, buf, sizeof buf);
    CHECK(wlist_parse(buf, l, 16) == 0);
    f.scan_until = 1000;
    step(&f, &w, 100);
    CHECK(w.scanning && w.caps == WCAP_PMF);
    fake_list(&f, buf, sizeof buf);
    CHECK(wlist_parse(buf, l, 16) == 1); /* (the driver's table is cleared when a scan starts) */
    step(&f, &w, 1100);
    CHECK(!w.scanning);
    fake_list(&f, buf, sizeof buf);
    CHECK(wlist_parse(buf, l, 16) == 3);
    CHECK(l[1].rsn == 0x588 && l[1].joinable && l[2].rsn == 0x488 && !l[2].joinable && l[0].rsn == 0x188);
    /* a transition network without SAE: PSK, PMF (capable) */
    long long t = fake_join(&f, &w, "Hot", "hotspot pass", 2000);
    CHECK(t > 0 && !strcmp(w.akm, "psk") && w.pmf == 1 && !strcmp(w.security, "wpa2-wpa3") && w.rsn == 0x588);
    /* WPA3 only without SAE: refused by the driver */
    CHECK(fake_connect(&f, (const uint8_t *)"W3", 2, "wpa3 secret", 10000) == 0);
    for (long long u = 10100; u < 13000; u += 100)
        step(&f, &w, u);
    CHECK(strcmp(w.link, "authorized") != 0 && strstr(w.error, "SAE"));
    fake_disconnect(&f);
    /* the old Home network: PSK, no PMF */
    t = fake_join(&f, &w, "Home", "correct horse", 14000);
    CHECK(t > 0 && !strcmp(w.akm, "psk") && w.pmf == 0);
    /* the file again with SAE in the caps: the link stays, W3 becomes joinable */
    fake_reload(&f, N2);
    CHECK(f.caps == (WCAP_SAE | WCAP_PMF | WCAP_H2E) && f.n == 3 && f.target == 0 && f.link == 3);
    step(&f, &w, 20000);
    CHECK(!strcmp(w.link, "authorized") && w.caps == (WCAP_SAE | WCAP_PMF | WCAP_H2E));
    fake_list(&f, buf, sizeof buf);
    CHECK(wlist_parse(buf, l, 16) == 3 && l[2].joinable && l[1].rsn == 0x588);
    t = fake_join(&f, &w, "Hot", "hotspot pass", 21000);
    CHECK(t > 0 && !strcmp(w.akm, "sae") && w.pmf == 1);
    t = fake_join(&f, &w, "W3", "wpa3 secret", 30000);
    CHECK(t > 0 && !strcmp(w.akm, "sae") && w.pmf == 1 && !strcmp(w.security, "wpa3-sae"));
    /* a wrong SAE password: as a wrong PSK */
    CHECK(fake_connect(&f, (const uint8_t *)"W3", 2, "not the secret", 40000) == 0);
    for (long long u = 40100; u < 45000 && !w.need_key; u += 100)
        step(&f, &w, u);
    CHECK(w.need_key && strcmp(w.link, "authorized") != 0);
    /* the joined network leaves the file: the link drops; the target is found by its SSID */
    t = fake_join(&f, &w, "Hot", "hotspot pass", 50000);
    CHECK(t > 0);
    char b1[18], b2[18];
    fake_bssid(&f.net[2], b1);
    fake_reload(&f, N3);
    CHECK(f.n == 2 && f.target == -1 && f.link == 0 && f.scan_ms == 400);
    /* (a network keeps its BSSID when another leaves the list) */
    CHECK(!strcmp(fake_bssid(&f.net[1], b2), b1) && strcmp(b1, fake_bssid(&f.net[0], b2)) != 0);
    t = fake_join(&f, &w, "W3", "wpa3 secret", 60000);
    CHECK(t > 0 && f.target == 1);
    fake_reload(&f, N2);
    CHECK(f.target == 2 && f.link == 3);
    /* no caps line: an older driver */
    fake_load(&f, NETS);
    fake_info(&f, 0, buf, sizeof buf);
    CHECK(!strstr(buf, "caps=") && winfo_parse(buf, &w) == 0 && w.caps == 0);
    t = fake_join(&f, &w, "Home", "correct horse", 1000);
    CHECK(t > 0 && !strcmp(w.akm, "psk"));
}

/* the adapter unplugged mid-activation */
static void t_unplug(void) {
    struct fake_wifi f;
    struct winfo w;
    struct act_view v;
    fake_load(&f, NETS);
    const uint8_t *s = (const uint8_t *)"Open";
    CHECK(fake_connect(&f, s, 4, NULL, 0) == 0);
    step(&f, &w, 300);
    f.adapter = 0;
    step(&f, &w, 400);
    act_eval(&w, s, 4, 0, 400, &v);
    CHECK(v.failed && v.reason == NM_REASON_REMOVED && !w.adapter);
    CHECK(wifi_idle_state(&w, 0) == NM_DEVICE_STATE_UNAVAILABLE);
    CHECK(fake_connect(&f, s, 4, NULL, 500) == -19);
}

static void t_manager(void) {
    CHECK(nm_manager_state(1, 1, 0) == NM_STATE_CONNECTED_GLOBAL);
    CHECK(nm_manager_state(1, 0, 1) == NM_STATE_CONNECTED_SITE);
    CHECK(nm_manager_state(0, 0, 1) == NM_STATE_CONNECTING);
    CHECK(nm_manager_state(0, 1, 0) == NM_STATE_DISCONNECTED);
}

/* review 1, H2: uuids name keyfiles, and some values go into them as they are */
static void t_review1_words(void) {
    char u[48];
    strcpy(u, "0b6f1c2e-6a59-4b3c-9d0e-123456789abc");
    CHECK(nm_uuid_ok(u));
    strcpy(u, "0B6F1C2E-6A59-4B3C-9D0E-123456789ABC");
    CHECK(nm_uuid_ok(u) && !strcmp(u, "0b6f1c2e-6a59-4b3c-9d0e-123456789abc")); /* lower case */
    strcpy(u, "../../../../../../../../../../tmp/zz");
    CHECK(strlen(u) == 36 && !nm_uuid_ok(u));
    strcpy(u, "0b6f1c2e-6a59-4b3c-9d0e-123456789ab\n");
    CHECK(!nm_uuid_ok(u));
    strcpy(u, "0b6f1c2e-6a59-4b3c-9d0e-123456789ab\n");
    u[35] = '\n';
    u[36] = 0;
    CHECK(strlen(u) == 36 && !nm_uuid_ok(u));
    strcpy(u, "0b6f1c2e06a59-4b3c-9d0e-123456789abc");
    CHECK(!nm_uuid_ok(u)); /* a dash missing */
    strcpy(u, "0b6f1c2e-6a59-4b3c-9d0e-123456789abcd");
    CHECK(!nm_uuid_ok(u)); /* 37 */
    CHECK(!nm_uuid_ok(NULL));
    CHECK(nm_word_ok("wlan0") && nm_word_ok("enp0s3.100") && nm_word_ok("alice_b-2") && nm_word_ok("link-local"));
    CHECK(!nm_word_ok("") && !nm_word_ok("wlan0\n[x]") && !nm_word_ok("a b") && !nm_word_ok("a/b") && !nm_word_ok("a;b") &&
          !nm_word_ok("a=b") && !nm_word_ok("caf\xc3\xa9"));

    struct nmconn c, d;
    char why[160] = "";
    nmc_init(&c);
    strcpy(c.id, "x");
    strcpy(c.uuid, "11111111-2222-3333-4444-555555555555");
    c.type = NMC_ETHERNET;
    char *t = keyfile_write(&c);
    CHECK(t != NULL);
    free(t);
    strcpy(c.ifname, "eth0\nuuid=x");
    CHECK(keyfile_write(&c) == NULL); /* never a line of its own */
    c.ifname[0] = 0;
    strcpy(c.perm_user, "bob:;\n[ipv4]");
    CHECK(keyfile_write(&c) == NULL);
    c.perm_user[0] = 0;
    strcpy(c.ipv4_method, "auto\nx");
    CHECK(keyfile_write(&c) == NULL);
    strcpy(c.ipv4_method, "auto");
    strcpy(c.uuid, "../../etc/passwd-aaaa-bbbb-ccccccccc");
    CHECK(keyfile_write(&c) == NULL);

    /* a keyfile with such values is not used */
    const char *head = "[connection]\nid=x\ntype=ethernet\n";
    char buf[512];
    snprintf(buf, sizeof buf, "%suuid=../../../../../../../../../../tmp/zz\n", head);
    CHECK(keyfile_parse(buf, &d, why, sizeof why) < 0 && strstr(why, "UUID"));
    snprintf(buf, sizeof buf, "%suuid=AAAAAAAA-bbbb-cccc-dddd-eeeeeeeeeeee\n", head);
    CHECK(keyfile_parse(buf, &d, why, sizeof why) == 0 && !strcmp(d.uuid, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"));
    snprintf(buf, sizeof buf, "%suuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\ninterface-name=eth0 x\n", head);
    CHECK(keyfile_parse(buf, &d, why, sizeof why) < 0);
    snprintf(buf, sizeof buf, "%suuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\npermissions=user:a b:;\n", head);
    CHECK(keyfile_parse(buf, &d, why, sizeof why) < 0);
    snprintf(buf, sizeof buf, "%suuid=aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee\n[ipv6]\nmethod=a=b\n", head);
    CHECK(keyfile_parse(buf, &d, why, sizeof why) < 0);
}

/* wave 24 review 2: td= and pw_doubt= from the driver; Transition Disable makes a wpa-psk
 * profile sae; a doubted password asks (it is not a need for secrets) */
static void t_review2_td_doubt(void) {
    struct winfo w;
    struct act_view v;
    const char *t = "v=1\nstate=4\nadapter=1\ncaps=sae pmf h2e\nlink=authorized\nssid=486f74\nbssid=02:00:00:00:00:01\n"
                    "channel=6\nsecurity=wpa2-wpa3\nflags=1 0 588\nconnected_s=1\nakm=sae\npmf=1\ntd=1\ngen=1\ntarget=486f74\n"
                    "from_conf=0\nneed_key=0\npw_doubt=1\n";
    CHECK(winfo_parse(t, &w) == 0);
    CHECK(w.td == 1 && w.pw_doubt == 1 && !strcmp(w.akm, "sae"));
    CHECK(nm_td_key_mgmt(&w, "wpa-psk") && !strcmp(nm_td_key_mgmt(&w, "wpa-psk"), "sae"));
    CHECK(nm_td_key_mgmt(&w, "sae") == NULL && nm_td_key_mgmt(&w, "none") == NULL);
    w.td = 0;
    CHECK(nm_td_key_mgmt(&w, "wpa-psk") == NULL);
    snprintf(w.link, sizeof w.link, "joining");
    w.state = WS_CONNECTING;
    act_eval(&w, (const uint8_t *)"Hot", 3, 0, 10, &v);
    CHECK(v.pw_doubt == 1 && !v.need_secrets && !v.failed);
    act_eval(&w, (const uint8_t *)"Other", 5, 0, 10, &v);
    CHECK(v.pw_doubt == 0);
    /* an older driver: neither word */
    CHECK(winfo_parse("v=1\nstate=4\nadapter=1\nlink=idle\ngen=0\n", &w) == 0 && !w.td && !w.pw_doubt);
    /* the fake's trans-td network reports td=1 once joined with SAE */
    struct fake_wifi f;
    fake_load(&f, "caps=sae pmf h2e\nHot|hotspot pass|-50|6|trans-td\n");
    CHECK(f.n == 1 && f.net[0].td == 1 && f.net[0].mode == FAKE_TRANS);
}

/* wave 25 (25-W): the driver's new words, the system's country and a driver restart */
static void t_w25(void) {
    struct winfo w;
    CHECK(winfo_parse("v=1\nstate=4\nadapter=1\ninstance=00ab12cd34ef5678\ncountry=DE\ncountry_from=nm\n"
                      "link=joined\nbss=1\npmksa=1\nlps=0\nroams=3\ncoex=shared\ngen=1\n",
                      &w) == 0);
    CHECK(!strcmp(w.instance, "00ab12cd34ef5678") && !strcmp(w.country, "DE") && !strcmp(w.country_from, "nm"));
    CHECK(w.pmksa == 1 && w.lps == 0 && w.roams == 3 && w.coex_shared == 1);
    /* bad values are dropped */
    CHECK(winfo_parse("v=1\nadapter=1\ninstance=XYZ\ncountry=D\ncountry_from=evil\ncoex=wifi-only\n", &w) == 0);
    CHECK(!w.instance[0] && !w.country[0] && !w.country_from[0] && !w.coex_shared);

    char cc[3];
    CHECK(nm_crda_parse("# comment\nREGDOMAIN=de\n", cc) == 1 && !strcmp(cc, "DE"));
    CHECK(nm_crda_parse("  REGDOMAIN=\"US\"\n", cc) == 1 && !strcmp(cc, "US"));
    CHECK(nm_crda_parse("REGDOMAIN=\n", cc) == 0 && !cc[0]);
    CHECK(nm_crda_parse("REGDOMAIN=DEU\n", cc) == 0);
    CHECK(nm_crda_parse("XREGDOMAIN=DE\n", cc) == 0);
    CHECK(nm_crda_parse("", cc) == 0);

    /* which country to tell */
    CHECK(winfo_parse("v=1\nadapter=1\ncountry=00\n", &w) == 0);
    w.country[0] = 0;
    CHECK(nm_country_wanted(&w, "DE", cc) == 1 && !strcmp(cc, "DE"));
    CHECK(nm_country_wanted(&w, "", cc) == 0);
    CHECK(winfo_parse("v=1\nadapter=1\ncountry=DE\ncountry_from=nm\n", &w) == 0);
    CHECK(nm_country_wanted(&w, "DE", cc) == 0);
    CHECK(nm_country_wanted(&w, "FR", cc) == 1 && !strcmp(cc, "FR"));
    CHECK(nm_country_wanted(&w, "", cc) == 1 && !strcmp(cc, "00"));
    CHECK(winfo_parse("v=1\nadapter=1\ncountry=JP\ncountry_from=conf\n", &w) == 0);
    CHECK(nm_country_wanted(&w, "DE", cc) == 0 && nm_country_wanted(&w, "", cc) == 0);
    CHECK(winfo_parse("v=1\nadapter=0\n", &w) == 0);
    CHECK(nm_country_wanted(&w, "DE", cc) == 0);

    /* the fake: country and restart */
    struct fake_wifi f;
    struct winfo a, b;
    fake_load(&f, NETS);
    step(&f, &a, 100);
    CHECK(a.instance[0]);
    CHECK(fake_country(&f, (const uint8_t *)"de") == 0);
    step(&f, &a, 200);
    CHECK(!strcmp(a.country, "DE") && !strcmp(a.country_from, "nm"));
    CHECK(fake_country(&f, (const uint8_t *)"0") == -22);
    CHECK(fake_country(&f, (const uint8_t *)"00") == 0);
    step(&f, &a, 250);
    CHECK(!strcmp(a.country, "00") && !a.country_from[0]);
    snprintf(f.country_from, sizeof f.country_from, "conf");
    CHECK(fake_country(&f, (const uint8_t *)"FR") == -16);
    f.country_from[0] = 0;
    const uint8_t *s = (const uint8_t *)"Open";
    CHECK(fake_connect(&f, s, 4, NULL, 300) == 0);
    step(&f, &a, 600);
    CHECK(!nm_instance_changed(&a, &a));
    fake_restart(&f);
    step(&f, &b, 700);
    CHECK(nm_instance_changed(&a, &b));
    CHECK(b.adapter && strcmp(b.link, "authorized") != 0);
    CHECK(fake_connect(&f, s, 4, NULL, 800) == 0);
    /* review 1: the country retry back-off, and the fake's failing requests */
    CHECK(nm_country_backoff(0) == 5000 && nm_country_backoff(5000) == 10000 && nm_country_backoff(160000) == 300000 &&
          nm_country_backoff(300000) == 300000);
    struct fake_wifi g;
    fake_load(&g, "country_fail=2\nOpen|-|-70|36\n");
    CHECK(g.country_fail == 2);
    CHECK(fake_country(&g, (const uint8_t *)"DE") == -5 && fake_country(&g, (const uint8_t *)"DE") == -5);
    CHECK(fake_country(&g, (const uint8_t *)"DE") == 0 && !strcmp(g.country, "DE"));
    /* a driver without instance words never counts as restarted */
    struct winfo o;
    CHECK(winfo_parse("v=1\nadapter=1\n", &o) == 0);
    CHECK(!nm_instance_changed(&o, &b) && !nm_instance_changed(&b, &o));
}

int main(void) {
    t_w25();
    t_review2_td_doubt();
    t_basics();
    t_driver_text();
    t_key_mgmt();
    t_driver_caps();
    t_keyfile();
    t_scan();
    t_connect();
    t_secrets();
    t_failures();
    t_wpa3_fake();
    t_unplug();
    t_manager();
    t_review1_words();
    printf("nmcore: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
