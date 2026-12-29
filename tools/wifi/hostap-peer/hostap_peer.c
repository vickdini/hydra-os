/*
 * hostap-peer: a WPA3/WPA2 access point made of hostapd 2.11's own SAE (src/common/sae.c)
 * and authenticator (src/ap/wpa_auth.c) code, driven line by line over stdin/stdout, for
 * the interoperability tests of Hydra's Wi-Fi driver (wave 29, group 29-W; tests/host-w29-w).
 *
 * This file is Hydra's (GPL-3.0-only). It is built against an unpacked hostapd 2.11
 * release (BSD-3-Clause, Jouni Malinen and contributors) that tools/wifi/hostap-interop.sh
 * downloads into the WSL disk; no hostapd source is kept in Hydra's tree. The radio, the
 * MLME (authentication and association frames) and the event loop are this file's: only
 * the SAE exchange, the 4-way and group key handshakes and the crypto are hostapd's.
 *
 * Two modes:
 *   hostap-peer vectors N SEED   N test vectors made by hostapd for both ends of SAE
 *                                (hunting and pecking, H2E) and for AKM 8's PTK and MIC.
 *   hostap-peer ap OPTIONS       the access point; commands on stdin, one per line, each
 *                                answered by output lines and then "END".
 *
 * AP options: ssid=HEX pass=HEX ap=MAC sta=MAC akm=sae|psk|sae+psk|sae+saeext+psk pmf=0|1|2
 *             pwe=hnp|h2e|both token=N (anti-clogging requests before a commit is taken)
 *             td=N (Transition Disable bitmap in message 3) bprot=1 (beacon protection:
 *             a BIGTK in message 3) log=FILE (hostapd's debug log)
 * Commands:
 *   IES                     -> "IES hex" (the RSN element and RSNXE of the beacon)
 *   AUTH hex                station's authentication frame body (algorithm, sequence,
 *                           status, fields) -> "AUTH hex" answers, "SAEOK pmkid" when done
 *   ASSOC hex               the association request's elements -> "ASSOCOK akm= mfp=
 *                           pmksa=" or "ASSOCFAIL n", then EAPOL lines (message 1)
 *   EAPOL hex               an EAPOL frame from the station -> "EAPOL enc hex" lines
 *   DEAUTH                  the station left (its deauthentication or disassociation)
 *   TICK ms                 virtual time passes (retransmissions)
 *   REKEY                   an hour passes: hostapd's group rekey (new GTK and IGTK)
 *   BIPDEAUTH reason        -> "MGMT hex": a broadcast deauthentication with BIP's MMIE
 *   STATE                   -> "STATE authorized=0|1 ptk=0|1 mfp=0|1 akm=N"
 *   KEYS                    -> "KEYS tk=hex igtk=hex igtk_id=n ipn=n" (made-up test networks)
 *   QUIT
 */

#include "utils/includes.h"
#include "utils/common.h"
#include "utils/eloop.h"
#include "utils/wpabuf.h"
#include "common/defs.h"
#include "common/ieee802_11_defs.h"
#include "common/wpa_common.h"
#include "common/sae.h"
#include "crypto/crypto.h"
#include "crypto/aes_wrap.h"
#include "crypto/sha1.h"
#include "crypto/random.h"
#include "ap/wpa_auth.h"

/* ---------------------------------------------------------------- helpers */

static int hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

static size_t unhex(const char *s, u8 *out, size_t max)
{
	size_t n = 0;

	while (s[0] && s[1] && n < max) {
		int a = hexval(s[0]), b = hexval(s[1]);

		if (a < 0 || b < 0)
			break;
		out[n++] = (u8) (a << 4 | b);
		s += 2;
	}
	return n;
}

static void puthex(const u8 *b, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		printf("%02x", b[i]);
}

static int parse_mac(const char *s, u8 *mac)
{
	return hwaddr_aton(s, mac);
}

/* ---------------------------------------------------- the event loop: virtual time */

struct vt_timeout {
	struct vt_timeout *next;
	u64 at_us;
	eloop_timeout_handler h;
	void *d1, *d2;
};

static struct vt_timeout *timeouts;
static u64 vt_now_us;

int eloop_register_timeout(unsigned int secs, unsigned int usecs,
			   eloop_timeout_handler handler,
			   void *eloop_data, void *user_data)
{
	struct vt_timeout *t = os_zalloc(sizeof(*t));

	if (!t)
		return -1;
	t->at_us = vt_now_us + (u64) secs * 1000000 + usecs;
	t->h = handler;
	t->d1 = eloop_data;
	t->d2 = user_data;
	t->next = timeouts;
	timeouts = t;
	return 0;
}

static int vt_match(struct vt_timeout *t, eloop_timeout_handler h, void *d1,
		    void *d2)
{
	return t->h == h && (t->d1 == d1 || d1 == ELOOP_ALL_CTX) &&
		(t->d2 == d2 || d2 == ELOOP_ALL_CTX);
}

int eloop_cancel_timeout(eloop_timeout_handler handler,
			 void *eloop_data, void *user_data)
{
	struct vt_timeout **p = &timeouts;
	int n = 0;

	while (*p) {
		if (vt_match(*p, handler, eloop_data, user_data)) {
			struct vt_timeout *t = *p;

			*p = t->next;
			os_free(t);
			n++;
		} else {
			p = &(*p)->next;
		}
	}
	return n;
}

int eloop_cancel_timeout_one(eloop_timeout_handler handler,
			     void *eloop_data, void *user_data,
			     struct os_reltime *remaining)
{
	remaining->sec = remaining->usec = 0;
	return eloop_cancel_timeout(handler, eloop_data, user_data) ? 1 : 0;
}

int eloop_is_timeout_registered(eloop_timeout_handler handler,
				void *eloop_data, void *user_data)
{
	struct vt_timeout *t;

	for (t = timeouts; t; t = t->next)
		if (t->h == handler && t->d1 == eloop_data &&
		    t->d2 == user_data)
			return 1;
	return 0;
}

int eloop_deplete_timeout(unsigned int req_secs, unsigned int req_usecs,
			  eloop_timeout_handler handler, void *eloop_data,
			  void *user_data)
{
	struct vt_timeout *t;
	u64 at = vt_now_us + (u64) req_secs * 1000000 + req_usecs;

	for (t = timeouts; t; t = t->next)
		if (t->h == handler && t->d1 == eloop_data &&
		    t->d2 == user_data) {
			if (at < t->at_us) {
				t->at_us = at;
				return 1;
			}
			return 0;
		}
	return -1;
}

int eloop_replenish_timeout(unsigned int req_secs, unsigned int req_usecs,
			    eloop_timeout_handler handler, void *eloop_data,
			    void *user_data)
{
	struct vt_timeout *t;
	u64 at = vt_now_us + (u64) req_secs * 1000000 + req_usecs;

	for (t = timeouts; t; t = t->next)
		if (t->h == handler && t->d1 == eloop_data &&
		    t->d2 == user_data) {
			if (at > t->at_us) {
				t->at_us = at;
				return 1;
			}
			return 0;
		}
	return -1;
}

/* Runs every timeout due by now (earliest first; handlers may add more). */
static void vt_run(void)
{
	for (;;) {
		struct vt_timeout **p, **best = NULL, *t;

		for (p = &timeouts; *p; p = &(*p)->next)
			if ((*p)->at_us <= vt_now_us &&
			    (!best || (*p)->at_us < (*best)->at_us))
				best = p;
		if (!best)
			return;
		t = *best;
		*best = t->next;
		t->h(t->d1, t->d2);
		os_free(t);
	}
}

/* ------------------------------------------------------------------ vectors */

static int groups19[] = { 19, 0 };

static void rand_bytes(u8 *b, size_t n)
{
	if (os_get_random(b, n) < 0)
		exit(2);
}

static void put_bn(const char *name, const struct crypto_bignum *bn)
{
	u8 b[32];

	crypto_bignum_to_bin(bn, b, sizeof(b), sizeof(b));
	printf(" %s=", name);
	puthex(b, sizeof(b));
}

/* mask = (scalar + r - rand) mod r (BN_mod keeps a negative dividend's sign) */
static void put_mask(struct sae_data *s)
{
	struct crypto_bignum *m = crypto_bignum_init();

	crypto_bignum_add(s->tmp->own_commit_scalar, s->tmp->order, m);
	crypto_bignum_sub(m, s->tmp->sae_rand, m);
	crypto_bignum_mod(m, s->tmp->order, m);
	put_bn("mask", m);
	crypto_bignum_deinit(m, 1);
}

static int sae_prep(struct sae_data *s, int h2e, struct sae_pt *pt,
		    const u8 *own, const u8 *peer, const u8 *pw, size_t pwl)
{
	/* (sae_set_group clears the data: only for a fresh exchange) */
	if (!s->tmp && sae_set_group(s, 19) < 0)
		return -1;
	if (h2e)
		return sae_prepare_commit_pt(s, pt, own, peer, NULL, NULL);
	return sae_prepare_commit(own, peer, pw, pwl, s);
}

static int one_vector(int idx)
{
	u8 ssid[32], pw[64], sta[6], ap[6];
	size_t ssid_len, pw_len, i;
	int h2e = idx & 1;
	struct sae_data s, a;
	struct sae_pt *pt = NULL;
	struct wpabuf *sc = wpabuf_alloc(512), *ac = wpabuf_alloc(512);
	struct wpabuf *sf = wpabuf_alloc(128), *af = wpabuf_alloc(128);
	const u8 *tok;
	size_t tokl;
	u16 st;
	u8 r;

	os_memset(&s, 0, sizeof(s));
	os_memset(&a, 0, sizeof(a));
	/* made-up networks: printable SSIDs of 1..32 and passwords of 8..63 characters */
	rand_bytes(&r, 1);
	ssid_len = 1 + r % 32;
	rand_bytes(&r, 1);
	pw_len = 8 + r % 56;
	rand_bytes(ssid, ssid_len);
	rand_bytes(pw, pw_len);
	for (i = 0; i < ssid_len; i++)
		ssid[i] = 'a' + ssid[i] % 26;
	for (i = 0; i < pw_len; i++)
		pw[i] = '!' + pw[i] % 94;
	rand_bytes(sta, 6);
	rand_bytes(ap, 6);
	sta[0] = (sta[0] & 0xfc) | 0x02;
	ap[0] = (ap[0] & 0xfc) | 0x02;

	if (h2e) {
		pt = sae_derive_pt(groups19, ssid, ssid_len, pw, pw_len, NULL);
		if (!pt)
			return -1;
	}
	/* the station's commit */
	if (sae_prep(&s, h2e, pt, sta, ap, pw, pw_len) < 0 ||
	    sae_write_commit(&s, sc, NULL, NULL) < 0)
		return -1;
	/* the AP takes it, commits and confirms */
	if (sae_set_group(&a, 19) < 0)
		return -1;
	st = sae_parse_commit(&a, wpabuf_head(sc), wpabuf_len(sc), &tok, &tokl,
			      groups19, h2e, NULL);
	if (st != WLAN_STATUS_SUCCESS)
		return -1;
	if (sae_prep(&a, h2e, pt, ap, sta, pw, pw_len) < 0 ||
	    sae_write_commit(&a, ac, NULL, NULL) < 0 ||
	    sae_process_commit(&a) < 0 || sae_write_confirm(&a, af) < 0)
		return -1;
	/* the station takes the AP's commit, confirms, checks the AP's confirm */
	st = sae_parse_commit(&s, wpabuf_head(ac), wpabuf_len(ac), &tok, &tokl,
			      groups19, h2e, NULL);
	if (st != WLAN_STATUS_SUCCESS || sae_process_commit(&s) < 0 ||
	    sae_write_confirm(&s, sf) < 0 ||
	    sae_check_confirm(&s, wpabuf_head(af), wpabuf_len(af), NULL) < 0 ||
	    sae_check_confirm(&a, wpabuf_head(sf), wpabuf_len(sf), NULL) < 0)
		return -1;
	if (os_memcmp(s.pmk, a.pmk, SAE_PMK_LEN) != 0)
		return -1;

	printf("sae method=%s ssid=", h2e ? "h2e" : "hnp");
	puthex(ssid, ssid_len);
	printf(" pass=");
	puthex(pw, pw_len);
	printf(" sta=");
	puthex(sta, 6);
	printf(" ap=");
	puthex(ap, 6);
	put_bn("sta_rand", s.tmp->sae_rand);
	put_mask(&s);
	printf(" sta_commit=");
	puthex(wpabuf_head(sc), wpabuf_len(sc));
	printf(" ap_commit=");
	puthex(wpabuf_head(ac), wpabuf_len(ac));
	printf(" sta_confirm=");
	puthex(wpabuf_head(sf), wpabuf_len(sf));
	printf(" ap_confirm=");
	puthex(wpabuf_head(af), wpabuf_len(af));
	printf(" kck=");
	puthex(s.tmp->kck, s.tmp->kck_len);
	printf(" pmk=");
	puthex(s.pmk, s.pmk_len);
	printf(" pmkid=");
	puthex(s.pmkid, SAE_PMKID_LEN);
	printf("\n");

	/* AKM 8's PTK (KDF-SHA256) and the MIC of an EAPOL-Key frame (AES-128-CMAC) */
	{
		u8 an[32], sn[32], frame[121], mic[16];
		struct wpa_ptk ptk;

		rand_bytes(an, 32);
		rand_bytes(sn, 32);
		if (wpa_pmk_to_ptk(s.pmk, s.pmk_len, "Pairwise key expansion",
				   ap, sta, an, sn, &ptk, WPA_KEY_MGMT_SAE,
				   WPA_CIPHER_CCMP, NULL, 0, 0) < 0)
			return -1;
		rand_bytes(frame, sizeof(frame));
		/* an EAPOL-Key frame of 121 bytes: version 2, type 3, its MIC field zero */
		frame[0] = 2;
		frame[1] = 3;
		WPA_PUT_BE16(frame + 2, sizeof(frame) - 4);
		frame[4] = 2;
		os_memset(frame + 4 + 77, 0, 16);
		WPA_PUT_BE16(frame + 4 + 93, sizeof(frame) - 4 - 95);
		if (wpa_eapol_key_mic(ptk.kck, ptk.kck_len, WPA_KEY_MGMT_SAE, 0,
				      frame, sizeof(frame), mic) < 0)
			return -1;
		printf("ptk pmk=");
		puthex(s.pmk, s.pmk_len);
		printf(" aa=");
		puthex(ap, 6);
		printf(" spa=");
		puthex(sta, 6);
		printf(" anonce=");
		puthex(an, 32);
		printf(" snonce=");
		puthex(sn, 32);
		printf(" kck=");
		puthex(ptk.kck, ptk.kck_len);
		printf(" kek=");
		puthex(ptk.kek, ptk.kek_len);
		printf(" tk=");
		puthex(ptk.tk, ptk.tk_len);
		printf(" frame=");
		puthex(frame, sizeof(frame));
		printf(" mic=");
		puthex(mic, 16);
		printf("\n");
	}
	sae_clear_data(&s);
	sae_clear_data(&a);
	sae_deinit_pt(pt);
	wpabuf_free(sc);
	wpabuf_free(ac);
	wpabuf_free(sf);
	wpabuf_free(af);
	return 0;
}

/* ---------------------------------------------------------------- the AP */

#define GROUP_REKEY_S 3600

static u8 ap_addr[6], sta_addr[6], ssid[32], pass[64];
static size_t ssid_len, pass_len;
static u8 psk[32];
static int akm = WPA_KEY_MGMT_SAE, pmf = 2, pwe = SAE_PWE_HUNT_AND_PECK;
static int token_rounds, td, bprot;
static struct wpa_authenticator *wpa;
static struct wpa_state_machine *sm;
static struct sae_data sae;
static struct sae_pt *pt;
static int sae_ok, sae_fresh, authorized;
static u8 tk[16], igtk[16];
static int have_tk, igtk_id;
static u8 igtk_seq[6];
static u64 bip_ipn;
static u8 token[32];
static int tokens_sent;

static void cb_logger(void *ctx, const u8 *addr, logger_level level,
		      const char *txt)
{
	fprintf(stderr, "hostapd: %s\n", txt);
}

static void cb_disconnect(void *ctx, const u8 *addr, u16 reason)
{
	printf("DISCONNECT %u\n", reason);
}

static void cb_set_eapol(void *ctx, const u8 *addr, wpa_eapol_variable var,
			 int value)
{
	if (var == WPA_EAPOL_authorized)
		authorized = value;
}

static int cb_get_eapol(void *ctx, const u8 *addr, wpa_eapol_variable var)
{
	return -1;
}

static const u8 * cb_get_psk(void *ctx, const u8 *addr, const u8 *p2p,
			     const u8 *prev_psk, size_t *psk_len, int *vlan_id)
{
	if (vlan_id)
		*vlan_id = 0;
	if (psk_len)
		*psk_len = 32;
	if (prev_psk)
		return NULL;
	if (sae.state == SAE_ACCEPTED && sm &&
	    wpa_auth_sta_key_mgmt(sm) == WPA_KEY_MGMT_SAE)
		return sae.pmk;
	if (akm & WPA_KEY_MGMT_PSK)
		return psk;
	return NULL;
}

static int cb_set_key(void *ctx, int vlan_id, enum wpa_alg alg,
		      const u8 *addr, int idx, u8 *key, size_t key_len,
		      enum key_flag key_flag)
{
	if (alg == WPA_ALG_CCMP && addr && !is_broadcast_ether_addr(addr) &&
	    key_len == 16) {
		os_memcpy(tk, key, 16);
		have_tk = 1;
	} else if (alg == WPA_ALG_BIP_CMAC_128 && key_len == 16 &&
		   (idx == 4 || idx == 5)) {
		/* (the IGTK; a BIGTK has key ID 6 or 7) */
		os_memcpy(igtk, key, 16);
		igtk_id = idx;
		bip_ipn = 0;
	} else if (alg == WPA_ALG_NONE && addr && !is_broadcast_ether_addr(addr)) {
		have_tk = 0;
	}
	return 0;
}

static int cb_get_seqnum(void *ctx, const u8 *addr, int idx, u8 *seq)
{
	os_memset(seq, 0, WPA_KEY_RSC_LEN);
	if (idx >= 4 && idx <= 5) {
		u64 n = bip_ipn;
		int i;

		for (i = 0; i < 6; i++)
			seq[i] = (u8) (n >> (8 * i));
	}
	return 0;
}

static int cb_send_eapol(void *ctx, const u8 *addr, const u8 *data,
			 size_t len, int encrypt)
{
	printf("EAPOL %d ", encrypt);
	puthex(data, len);
	printf("\n");
	return 0;
}

static int cb_for_each_sta(void *ctx,
			   int (*cb)(struct wpa_state_machine *sm, void *ctx),
			   void *cb_ctx)
{
	if (sm && cb(sm, cb_ctx))
		return 1;
	return 0;
}

static int cb_get_sta_count(void *ctx)
{
	return sm ? 1 : 0;
}

static int cb_get_drv_flags(void *ctx, u64 *f1, u64 *f2)
{
	if (f1)
		*f1 = 0;
	if (f2)
		*f2 = 0;
	return 0;
}

static const struct wpa_auth_callbacks cbs = {
	.logger = cb_logger,
	.disconnect = cb_disconnect,
	.set_eapol = cb_set_eapol,
	.get_eapol = cb_get_eapol,
	.get_psk = cb_get_psk,
	.set_key = cb_set_key,
	.get_seqnum = cb_get_seqnum,
	.send_eapol = cb_send_eapol,
	.get_sta_count = cb_get_sta_count,
	.for_each_sta = cb_for_each_sta,
	.get_drv_flags = cb_get_drv_flags,
};

static void auth_reply(u16 alg, u16 seq, u16 status, const struct wpabuf *rest)
{
	printf("AUTH ");
	printf("%02x%02x%02x%02x%02x%02x", alg & 0xff, alg >> 8, seq & 0xff,
	       seq >> 8, status & 0xff, status >> 8);
	if (rest)
		puthex(wpabuf_head(rest), wpabuf_len(rest));
	printf("\n");
}

static int sae_prepare_ap(void)
{
	if (pwe == SAE_PWE_HASH_TO_ELEMENT || (pwe == SAE_PWE_BOTH && sae.h2e))
		return sae_prepare_commit_pt(&sae, pt, ap_addr, sta_addr, NULL,
					     NULL);
	return sae_prepare_commit(ap_addr, sta_addr, pass, pass_len, &sae);
}

static void on_auth(const u8 *b, size_t n)
{
	u16 alg, seq, status;

	if (n < 6) {
		printf("ERR short\n");
		return;
	}
	alg = WPA_GET_LE16(b);
	seq = WPA_GET_LE16(b + 2);
	status = WPA_GET_LE16(b + 4);
	if (alg == WLAN_AUTH_OPEN) {
		/* (hostapd's default auth_algs takes open system: WPA2, and SAE's
		 * PMKSA caching, whose association must then name a cached PMKID) */
		sae_fresh = 0;
		auth_reply(alg, 2, 0, NULL);
		return;
	}
	if (alg != WLAN_AUTH_SAE || !(akm & WPA_KEY_MGMT_SAE)) {
		auth_reply(alg, seq, WLAN_STATUS_NOT_SUPPORTED_AUTH_ALG, NULL);
		return;
	}
	if (seq == 1) {
		int h2e = status == WLAN_STATUS_SAE_HASH_TO_ELEMENT;
		const u8 *tok = NULL;
		size_t tokl = 0;
		u16 res;
		struct wpabuf *c, *f;

		if (status != 0 && !h2e) {
			printf("ERR commit status %u\n", status);
			return;
		}
		if ((h2e && pwe == SAE_PWE_HUNT_AND_PECK) ||
		    (!h2e && pwe == SAE_PWE_HASH_TO_ELEMENT)) {
			auth_reply(alg, 1, WLAN_STATUS_UNSPECIFIED_FAILURE, NULL);
			return;
		}
		if (sae.state != SAE_NOTHING) {
			/* a repeated commit after our confirm: as hostapd's
			 * sae_sm_step (Confirmed, commit): resend ours */
			printf("ERR commit in state %s\n",
			       sae_state_txt(sae.state));
			return;
		}
		if (!sae.tmp && sae_set_group(&sae, 19) < 0) {
			printf("ERR group\n");
			return;
		}
		sae.h2e = h2e;
		res = sae_parse_commit(&sae, b + 6, n - 6, &tok, &tokl,
				       groups19, h2e, NULL);
		if (res == SAE_SILENTLY_DISCARD) {
			printf("ERR commit discarded\n");
			return;
		}
		if (res != WLAN_STATUS_SUCCESS) {
			auth_reply(alg, 1, res, NULL);
			return;
		}
		if (tokens_sent < token_rounds) {
			/* anti-clogging: a token (hostapd's auth_build_token_req form) */
			struct wpabuf *t = wpabuf_alloc(64);

			if (tokens_sent > 0 &&
			    (!tok || tokl != sizeof(token) ||
			     os_memcmp(tok, token, sizeof(token)) != 0)) {
				printf("ERR token: expected the last one back\n");
				wpabuf_free(t);
				return;
			}
			rand_bytes(token, sizeof(token));
			tokens_sent++;
			wpabuf_put_le16(t, 19);
			if (h2e) {
				wpabuf_put_u8(t, WLAN_EID_EXTENSION);
				wpabuf_put_u8(t, 1 + sizeof(token));
				wpabuf_put_u8(t, WLAN_EID_EXT_ANTI_CLOGGING_TOKEN);
			}
			wpabuf_put_data(t, token, sizeof(token));
			auth_reply(alg, 1, WLAN_STATUS_ANTI_CLOGGING_TOKEN_REQ, t);
			wpabuf_free(t);
			sae_clear_data(&sae);
			return;
		}
		if (token_rounds &&
		    (!tok || tokl != sizeof(token) ||
		     os_memcmp(tok, token, sizeof(token)) != 0)) {
			printf("ERR token missing or wrong\n");
			return;
		}
		if (tok)
			printf("TOKENOK\n");
		if (sae_prepare_ap() < 0) {
			printf("ERR prepare\n");
			return;
		}
		c = wpabuf_alloc(512);
		f = wpabuf_alloc(128);
		if (sae_write_commit(&sae, c, NULL, NULL) < 0 ||
		    sae_process_commit(&sae) < 0 ||
		    sae_write_confirm(&sae, f) < 0) {
			printf("ERR process\n");
			wpabuf_free(c);
			wpabuf_free(f);
			return;
		}
		auth_reply(alg, 1, sae.h2e ? WLAN_STATUS_SAE_HASH_TO_ELEMENT : 0,
			   c);
		auth_reply(alg, 2, 0, f);
		sae.state = SAE_CONFIRMED;
		wpabuf_free(c);
		wpabuf_free(f);
		return;
	}
	if (seq == 2) {
		if (sae.state != SAE_CONFIRMED) {
			printf("ERR confirm in state %s\n",
			       sae_state_txt(sae.state));
			return;
		}
		if (sae_check_confirm(&sae, b + 6, n - 6, NULL) < 0) {
			printf("CONFIRMBAD\n");
			return;
		}
		sae.state = SAE_ACCEPTED;
		sae_ok = 1;
		sae_fresh = 1;
		wpa_auth_pmksa_add_sae(wpa, sta_addr, sae.pmk, sae.pmk_len,
				       sae.pmkid, WPA_KEY_MGMT_SAE);
		printf("SAEOK ");
		puthex(sae.pmkid, SAE_PMKID_LEN);
		printf("\n");
	}
}

static const u8 * find_ie(const u8 *ies, size_t n, u8 id)
{
	while (n >= 2 && n >= 2 + (size_t) ies[1]) {
		if (ies[0] == id)
			return ies;
		n -= 2 + ies[1];
		ies += 2 + ies[1];
	}
	return NULL;
}

static void on_assoc(const u8 *ies, size_t n)
{
	const u8 *rsn = find_ie(ies, n, WLAN_EID_RSN);
	const u8 *x = find_ie(ies, n, WLAN_EID_RSNX);
	enum wpa_validate_result r;

	if (!rsn) {
		printf("ASSOCFAIL no-rsn\n");
		return;
	}
	if (sm)
		wpa_auth_sta_deinit(sm);
	sm = wpa_auth_sta_init(wpa, sta_addr, NULL);
	if (!sm) {
		printf("ASSOCFAIL sta-init\n");
		return;
	}
	r = wpa_validate_wpa_ie(wpa, sm, 2437, rsn, 2 + rsn[1],
				x, x ? 2 + x[1] : 0, NULL, 0, NULL, 0, NULL);
	if (r != WPA_IE_OK) {
		/* the status hostapd answers (its wpa_res_to_status_code) */
		static const u16 st[] = {
			[WPA_INVALID_IE] = WLAN_STATUS_INVALID_IE,
			[WPA_INVALID_GROUP] = WLAN_STATUS_GROUP_CIPHER_NOT_VALID,
			[WPA_INVALID_PAIRWISE] =
			WLAN_STATUS_PAIRWISE_CIPHER_NOT_VALID,
			[WPA_INVALID_AKMP] = WLAN_STATUS_AKMP_NOT_VALID,
			[WPA_MGMT_FRAME_PROTECTION_VIOLATION] =
			WLAN_STATUS_ROBUST_MGMT_FRAME_POLICY_VIOLATION,
			[WPA_INVALID_MGMT_GROUP_CIPHER] =
			WLAN_STATUS_CIPHER_REJECTED_PER_POLICY,
			[WPA_INVALID_PMKID] = WLAN_STATUS_INVALID_PMKID,
		};
		u16 code = (unsigned) r < ARRAY_SIZE(st) && st[r] ? st[r] :
			WLAN_STATUS_UNSPECIFIED_FAILURE;

		printf("ASSOCFAIL %u\n", code);
		return;
	}
	if (wpa_auth_sta_key_mgmt(sm) == WPA_KEY_MGMT_SAE) {
		if (sae_fresh) {
			wpa_auth_add_sae_pmkid(sm, sae.pmkid);
		} else if (!wpa_auth_sta_get_pmksa(sm)) {
			/* as hostapd's check_assoc_ies: SAE AKM after open
			 * authentication needs a cached PMKSA */
			printf("ASSOCFAIL %d\n", WLAN_STATUS_INVALID_PMKID);
			return;
		}
	}
	printf("ASSOCOK akm=%d mfp=%d pmksa=%d\n", wpa_auth_sta_key_mgmt(sm),
	       wpa_auth_uses_mfp(sm), !sae_fresh && wpa_auth_sta_get_pmksa(sm));
	sae_fresh = 0;
	wpa_auth_sm_event(sm, WPA_ASSOC);
	wpa_auth_sta_associated(wpa, sm);
	vt_run();
}

/* A broadcast deauthentication from the AP, protected with BIP-CMAC-128 (11.13.2) */
static void bip_deauth(u16 reason)
{
	u8 f[24 + 2 + 18], aad[20 + 2 + 18], mic[16];
	int i;

	os_memset(f, 0, sizeof(f));
	f[0] = 0xc0;
	os_memset(f + 4, 0xff, 6);
	os_memcpy(f + 10, ap_addr, 6);
	os_memcpy(f + 16, ap_addr, 6);
	WPA_PUT_LE16(f + 24, reason);
	f[26] = WLAN_EID_MMIE;
	f[27] = 16;
	WPA_PUT_LE16(f + 28, igtk_id);
	bip_ipn++;
	for (i = 0; i < 6; i++)
		f[30 + i] = (u8) (bip_ipn >> (8 * i));
	/* AAD: FC without Retry, PwrMgt, MoreData; A1..A3; then the body, MIC zero */
	aad[0] = f[0];
	aad[1] = f[1] & ~(BIT(3) | BIT(4) | BIT(5));
	os_memcpy(aad + 2, f + 4, 18);
	os_memcpy(aad + 20, f + 24, sizeof(f) - 24);
	if (omac1_aes_128(igtk, aad, sizeof(aad), mic) < 0) {
		printf("ERR omac1\n");
		return;
	}
	os_memcpy(f + 36, mic, 8);
	printf("MGMT ");
	puthex(f, sizeof(f));
	printf("\n");
}

static int ap_init(void)
{
	struct wpa_auth_config c;

	os_memset(&c, 0, sizeof(c));
	c.wpa = WPA_PROTO_RSN;
	c.wpa_key_mgmt = akm;
	c.wpa_pairwise = WPA_CIPHER_CCMP;
	c.rsn_pairwise = WPA_CIPHER_CCMP;
	c.wpa_group = WPA_CIPHER_CCMP;
	c.eapol_version = 2;
	c.wpa_group_rekey = GROUP_REKEY_S;
	c.wpa_group_update_count = 4;
	c.wpa_pairwise_update_count = 4;
	c.wmm_enabled = 1;
	c.ieee80211w = pmf;
	c.group_mgmt_cipher = WPA_CIPHER_AES_128_CMAC;
	c.sae_require_mfp = 1;
	c.beacon_prot = bprot;
	c.sae_pwe = pwe;
	c.transition_disable = td;
	c.disable_pmksa_caching = 0;
	os_memcpy(c.ssid, ssid, ssid_len);
	c.ssid_len = ssid_len;
	wpa = wpa_init(ap_addr, &c, &cbs, NULL);
	if (!wpa || wpa_init_keys(wpa) < 0)
		return -1;
	if (akm & WPA_KEY_MGMT_PSK &&
	    pbkdf2_sha1((const char *) pass, ssid, ssid_len, 4096, psk, 32) < 0)
		return -1;
	if (akm & WPA_KEY_MGMT_SAE && pwe != SAE_PWE_HUNT_AND_PECK) {
		pt = sae_derive_pt(groups19, ssid, ssid_len, pass, pass_len, NULL);
		if (!pt)
			return -1;
	}
	return 0;
}

static int ap_main(int argc, char **argv)
{
	char line[8192];
	static u8 buf[4096];
	int i;

	for (i = 2; i < argc; i++) {
		const char *a = argv[i];

		if (os_strncmp(a, "ssid=", 5) == 0)
			ssid_len = unhex(a + 5, ssid, sizeof(ssid));
		else if (os_strncmp(a, "pass=", 5) == 0)
			pass_len = unhex(a + 5, pass, sizeof(pass) - 1);
		else if (os_strncmp(a, "ap=", 3) == 0)
			parse_mac(a + 3, ap_addr);
		else if (os_strncmp(a, "sta=", 4) == 0)
			parse_mac(a + 4, sta_addr);
		else if (os_strcmp(a, "akm=sae") == 0)
			akm = WPA_KEY_MGMT_SAE;
		else if (os_strcmp(a, "akm=psk") == 0)
			akm = WPA_KEY_MGMT_PSK;
		else if (os_strcmp(a, "akm=sae+psk") == 0)
			akm = WPA_KEY_MGMT_SAE | WPA_KEY_MGMT_PSK;
		else if (os_strcmp(a, "akm=sae+saeext+psk") == 0)
			akm = WPA_KEY_MGMT_SAE | WPA_KEY_MGMT_SAE_EXT_KEY |
				WPA_KEY_MGMT_PSK;
		else if (os_strcmp(a, "bprot=1") == 0)
			bprot = 1;
		else if (os_strncmp(a, "pmf=", 4) == 0)
			pmf = atoi(a + 4);
		else if (os_strcmp(a, "pwe=hnp") == 0)
			pwe = SAE_PWE_HUNT_AND_PECK;
		else if (os_strcmp(a, "pwe=h2e") == 0)
			pwe = SAE_PWE_HASH_TO_ELEMENT;
		else if (os_strcmp(a, "pwe=both") == 0)
			pwe = SAE_PWE_BOTH;
		else if (os_strncmp(a, "token=", 6) == 0)
			token_rounds = atoi(a + 6);
		else if (os_strncmp(a, "td=", 3) == 0)
			td = atoi(a + 3);
		else if (os_strncmp(a, "log=", 4) == 0) {
			/* hostapd's debug output into a file (never stdout) */
			wpa_debug_open_file(a + 4);
			wpa_debug_level = MSG_DEBUG;
		}
		else {
			fprintf(stderr, "unknown option %s\n", a);
			return 2;
		}
	}
	pass[pass_len] = 0;
	if (ap_init() < 0) {
		fprintf(stderr, "AP init failed\n");
		return 1;
	}
	setvbuf(stdout, NULL, _IOLBF, 0);
	while (fgets(line, sizeof(line), stdin)) {
		char *arg;
		size_t n;

		line[strcspn(line, "\r\n")] = 0;
		arg = os_strchr(line, ' ');
		if (arg)
			*arg++ = 0;
		else
			arg = line + os_strlen(line);
		if (os_strcmp(line, "QUIT") == 0)
			break;
		if (os_strcmp(line, "IES") == 0) {
			size_t l;
			const u8 *ie = wpa_auth_get_wpa_ie(wpa, &l);

			printf("IES ");
			puthex(ie, l);
			printf("\n");
		} else if (os_strcmp(line, "AUTH") == 0) {
			n = unhex(arg, buf, sizeof(buf));
			on_auth(buf, n);
		} else if (os_strcmp(line, "ASSOC") == 0) {
			n = unhex(arg, buf, sizeof(buf));
			on_assoc(buf, n);
		} else if (os_strcmp(line, "EAPOL") == 0) {
			n = unhex(arg, buf, sizeof(buf));
			if (!sm)
				printf("ERR no station\n");
			else
				wpa_receive(wpa, sm, buf, n);
			vt_run();
		} else if (os_strcmp(line, "DEAUTH") == 0) {
			/* the station left: its state machine goes, a new SAE
			 * exchange may follow; the PMKSA cache stays */
			if (sm) {
				wpa_auth_sm_event(sm, WPA_DEAUTH);
				wpa_auth_sta_deinit(sm);
				sm = NULL;
			}
			sae_clear_data(&sae);
			os_memset(&sae, 0, sizeof(sae));
			sae_fresh = authorized = have_tk = 0;
			vt_run();
		} else if (os_strcmp(line, "TICK") == 0) {
			vt_now_us += (u64) atoi(arg) * 1000;
			vt_run();
		} else if (os_strcmp(line, "REKEY") == 0) {
			/* hostapd's own group rekey timer (wpa_group_rekey) fires */
			vt_now_us += (u64) GROUP_REKEY_S * 1000000;
			vt_run();
		} else if (os_strcmp(line, "BIPDEAUTH") == 0) {
			bip_deauth((u16) atoi(arg));
		} else if (os_strcmp(line, "STATE") == 0) {
			printf("STATE authorized=%d ptk=%d mfp=%d akm=%d\n",
			       authorized, have_tk,
			       sm ? wpa_auth_uses_mfp(sm) : 0,
			       sm ? wpa_auth_sta_key_mgmt(sm) : 0);
		} else if (os_strcmp(line, "KEYS") == 0) {
			printf("KEYS tk=");
			puthex(tk, 16);
			printf(" igtk=");
			puthex(igtk, 16);
			printf(" igtk_id=%d ipn=%llu\n", igtk_id,
			       (unsigned long long) bip_ipn);
		} else {
			printf("ERR unknown command %s\n", line);
		}
		printf("END\n");
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (os_program_init())
		return 1;
	wpa_debug_level = MSG_ERROR;
	if (argc >= 3 && os_strcmp(argv[1], "vectors") == 0) {
		int n = atoi(argv[2]), i, bad = 0;

		for (i = 0; i < n; i++)
			if (one_vector(i) < 0) {
				fprintf(stderr, "vector %d failed\n", i);
				bad++;
			}
		return bad ? 1 : 0;
	}
	if (argc >= 2 && os_strcmp(argv[1], "ap") == 0)
		return ap_main(argc, argv);
	fprintf(stderr, "usage: hostap-peer vectors N | ap OPTIONS\n");
	return 2;
}
