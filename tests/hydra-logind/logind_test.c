/* Host tests of hydra-logind's sleep logic (wave 26, 26-P review 1; docs/sleep-power.md):
 * the inhibitor limits (per user, the slots kept for root and the active session) and the
 * guard against a second sleep (in progress, or within 2 s of a wake). The daemon's source
 * is compiled in with its main() renamed. Run: bash tests/hydra-logind/run.sh */
#define main logind_main
#include "../../userland/hydra-logind/hydra-logind.c"
#undef main

static int fails, passes;
#define CHECK(c, what)                                                                                                                    \
    do {                                                                                                                                  \
        if (c)                                                                                                                            \
            passes++;                                                                                                                     \
        else {                                                                                                                            \
            fails++;                                                                                                                      \
            fprintf(stderr, "FAIL: %s (line %d)\n", what, __LINE__);                                                                      \
        }                                                                                                                                 \
    } while (0)

static void take(unsigned uid, const char *what, const char *mode) {
    for (int i = 0; i < MAX_INHIBITORS; i++)
        if (!inhibitors[i].used) {
            inhibitors[i].used = 1;
            inhibitors[i].fd = -1;
            inhibitors[i].uid = uid;
            snprintf(inhibitors[i].what, sizeof inhibitors[i].what, "%s", what);
            snprintf(inhibitors[i].mode, sizeof inhibitors[i].mode, "%s", mode);
            return;
        }
}

/* Review 2: a lock with its taker's name and process. */
static void take_who(unsigned uid, const char *who, pid_t pid) {
    take(uid, "sleep", "delay");
    for (int i = MAX_INHIBITORS - 1; i >= 0; i--)
        if (inhibitors[i].used && !inhibitors[i].who[0]) {
            snprintf(inhibitors[i].who, sizeof inhibitors[i].who, "%s", who);
            inhibitors[i].pid = pid;
            return;
        }
}

static void clear(void) {
    memset(inhibitors, 0, sizeof inhibitors);
}

int main(void) {
    /* A user that is not the active session's: 8 locks, the 9th refused */
    clear();
    for (int i = 0; i < INHIBIT_PER_UID; i++) {
        CHECK(inhibit_refused(2000, 1000) == NULL, "another user's locks up to the cap");
        take(2000, "sleep", "block");
    }
    CHECK(inhibit_refused(2000, 1000) != NULL, "another user's 9th lock refused");
    /* The active session's user and root: their own, larger cap */
    CHECK(inhibit_refused(1000, 1000) == NULL, "the active user still may");
    CHECK(inhibit_refused(0, 1000) == NULL, "root still may");
    for (int i = 0; i < INHIBIT_PER_PRIV; i++)
        take(1000, "sleep", "delay");
    CHECK(inhibit_refused(1000, 1000) != NULL, "the active user's cap");
    /* Many users together cannot take the reserved slots */
    clear();
    for (unsigned u = 3000; u < 3000 + (MAX_INHIBITORS - INHIBIT_RESERVED) / INHIBIT_PER_UID; u++)
        for (int i = 0; i < INHIBIT_PER_UID; i++)
            take(u, "sleep", "block");
    CHECK(inhibit_refused(4000, 1000) != NULL, "a new user finds only reserved slots");
    CHECK(inhibit_refused(1000, 1000) == NULL, "the screen locker (active user) still gets a slot");
    CHECK(inhibit_refused(0, 1000) == NULL, "root still gets a slot");
    /* No active session: the reserve is root's */
    CHECK(inhibit_refused(1000, -1) != NULL, "without an active session, an ordinary user gets no reserved slot");
    /* inhibited_by: the active session's delay lock (the "unlocked" word) */
    clear();
    take(1000, "sleep", "delay");
    take(0, "sleep:shutdown", "delay");
    CHECK(inhibited_by("sleep", "delay", 1000), "the active user's delay lock is seen");
    CHECK(!inhibited_by("sleep", "block", 1000), "no block lock of the active user");
    CHECK(!inhibited_by("sleep", "delay", 1001), "no delay lock of another user");
    CHECK(inhibited_by("shutdown", "delay", 0), "a colon list");
    /* Review 2: "unlocked" only for the screen locker's own lock */
    clear();
    take_who(1000, "PowerDevil", getpid());
    CHECK(!locker_lock_held(1000), "powerdevil's delay lock is not the locker's");
    take_who(1000, "Screen Locker", 0);
    CHECK(locker_lock_held(1000), "the screen locker's delay lock");
    CHECK(!locker_lock_held(1001), "not another user's");
    /* A second sleep: refused while one is prepared, and for 2 s after a wake */
    preparing_sleep = 0;
    sleep_quiet_until = 0;
    CHECK(!sleep_busy(), "no sleep in progress");
    preparing_sleep = 1;
    CHECK(sleep_busy(), "a sleep being prepared");
    preparing_sleep = 0;
    sleep_quiet_until = now_ms() + 2000;
    CHECK(sleep_busy(), "just woken");
    sleep_quiet_until = now_ms() - 1;
    CHECK(!sleep_busy(), "2 s after the wake");
    printf("hydra-logind sleep logic: %d passed, %d failed\n", passes, fails);
    return fails != 0;
}
