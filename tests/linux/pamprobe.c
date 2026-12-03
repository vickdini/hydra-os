/* pamprobe SERVICE USER: opens and closes a PAM session as sddm-helper does (pam_start,
 * pam_setcred, pam_open_session, pam_close_session, pam_setcred(DELETE)) and prints each
 * step's result. Used by 13-C to find the module behind sddm-helper's
 * "[PAM] closeSession: Error in service module".
 * Build: gcc -O1 -w tests/linux/pamprobe.c -l:libpam.so.0 -o esp/bin/pamprobe.elf */
#include <stdio.h>
#include <stdlib.h>

typedef struct pam_handle pam_handle_t;
struct pam_message { int msg_style; const char *msg; };
struct pam_response { char *resp; int resp_retcode; };
struct pam_conv { int (*conv)(int, const struct pam_message **, struct pam_response **, void *); void *appdata_ptr; };
int pam_start(const char *, const char *, const struct pam_conv *, pam_handle_t **);
int pam_open_session(pam_handle_t *, int);
int pam_close_session(pam_handle_t *, int);
int pam_setcred(pam_handle_t *, int);
int pam_end(pam_handle_t *, int);
int pam_set_item(pam_handle_t *, int, const void *);
const char *pam_strerror(pam_handle_t *, int);

static int conv(int n, const struct pam_message **m, struct pam_response **r, void *a)
{
    *r = calloc(n, sizeof **r);
    for (int i = 0; i < n; i++) printf("  [conv] %s\n", m[i]->msg ? m[i]->msg : "");
    return 0;
}

int main(int argc, char **argv)
{
    const char *svc = argc > 1 ? argv[1] : "sddm", *user = argc > 2 ? argv[2] : "hydra";
    struct pam_conv c = { conv, NULL };
    pam_handle_t *h;
    int r = pam_start(svc, user, &c, &h);
    printf("pam_start(%s, %s) = %d\n", svc, user, r);
    if (r) return 2;
    pam_set_item(h, 3 /* PAM_TTY */, ":0");
    r = pam_setcred(h, 0x2 /* PAM_ESTABLISH_CRED */);
    printf("setcred(establish) = %d %s\n", r, pam_strerror(h, r));
    r = pam_open_session(h, 0);
    printf("open_session = %d %s\n", r, pam_strerror(h, r));
    int rc = pam_close_session(h, 0);
    printf("close_session = %d %s\n", rc, pam_strerror(h, rc));
    r = pam_setcred(h, 0x4 /* PAM_DELETE_CRED */);
    printf("setcred(delete) = %d %s\n", r, pam_strerror(h, r));
    pam_end(h, 0);
    return rc ? 1 : 0;
}
