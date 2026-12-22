/* Tests of userland/hydra-logind/sdunit.h (wave 22, 22-S): unit files, specifiers, time
 * spans, command lines, environment files, Restart= and the ordering of units.
 * Built and run by tests/hydra-systemd-user/run.sh (gcc, any Linux). */
#define _GNU_SOURCE
#include "../../userland/hydra-logind/sdunit.h"

static int pass, fail;
#define CHECK(name, cond)                                                   \
    do {                                                                    \
        if (cond)                                                           \
            pass++;                                                         \
        else {                                                              \
            fail++;                                                         \
            printf("FAIL %s (%s:%d): %s\n", name, __FILE__, __LINE__, #cond); \
        }                                                                   \
    } while (0)

static struct sd_spec spec(const char *name) {
    struct sd_spec s = {0};
    s.name = name;
    s.home = "/home/ann";
    s.user = "ann";
    s.uid = "1000";
    s.gid = "1000";
    s.group = "ann";
    s.shell = "/bin/bash";
    s.runtime = "/run/user/1000";
    s.config = "/home/ann/.config";
    s.state = "/home/ann/.local/state";
    s.cache = "/home/ann/.cache";
    s.host = "nuc.lan";
    s.machine_id = "0123";
    s.boot_id = "abcd";
    s.kernel = "6.8.0-hydra";
    s.fragment = "/usr/lib/systemd/user/x.service";
    return s;
}

static void test_onedrive(void) {
    /* Ubuntu's onedrive 2.5 user unit (as packaged) */
    const char *text = "[Unit]\n"
                       "Description=OneDrive Client for Linux\n"
                       "Documentation=https://github.com/abraunegg/onedrive\n"
                       "After=network-online.target\n"
                       "Wants=network-online.target\n"
                       "\n"
                       "[Service]\n"
                       "ExecStart=/usr/bin/onedrive --monitor\n"
                       "Restart=on-failure\n"
                       "RestartSec=3\n"
                       "RestartPreventExitStatus=126\n"
                       "TimeoutStopSec=90\n"
                       "\n"
                       "[Install]\n"
                       "WantedBy=default.target\n";
    struct unitcfg c;
    sd_cfg_init(&c);
    struct sd_spec sp = spec("onedrive.service");
    char err[300];
    CHECK("onedrive parses", sd_parse_text(&c, text, &sp, err, sizeof err) == 0);
    CHECK("onedrive desc", c.description && !strcmp(c.description, "OneDrive Client for Linux"));
    CHECK("onedrive exec", c.exec_start.n == 1 && !strcmp(c.exec_start.v[0], "/usr/bin/onedrive --monitor"));
    CHECK("onedrive restart", c.restart == SD_R_ON_FAILURE && c.restart_us == 3000000ULL);
    CHECK("onedrive timeout", c.timeout_stop_us == 90000000ULL && c.timeout_start_us == 90000000ULL && !c.timeout_start_set);
    CHECK("onedrive deps", sv_has(&c.after, "network-online.target") && sv_has(&c.wants, "network-online.target"));
    CHECK("onedrive install", c.has_install && sv_has(&c.wantedby, "default.target"));
    /* exit 126: no restart; exit 1: restart; SIGTERM: clean, no restart */
    CHECK("onedrive 126 prevented", !sd_should_restart(&c, sd_exit_result(&c, CLD_EXITED, 126), CLD_EXITED, 126));
    CHECK("onedrive 1 restarts", sd_should_restart(&c, sd_exit_result(&c, CLD_EXITED, 1), CLD_EXITED, 1));
    CHECK("onedrive term clean", !sd_should_restart(&c, sd_exit_result(&c, CLD_KILLED, SIGTERM), CLD_KILLED, SIGTERM));
    CHECK("onedrive segv restarts", sd_should_restart(&c, sd_exit_result(&c, CLD_DUMPED, SIGSEGV), CLD_DUMPED, SIGSEGV));
    sd_cfg_free(&c);
}

static void test_parser(void) {
    const char *text = "# comment\n"
                       "; another\n"
                       "[Unit]\n"
                       "Description = A test %n for %u\n"
                       "Requires=a.service b.service\n"
                       "Requires=c.service\n"
                       "After=a.service\n"
                       "After=\n"
                       "After=b.service\n"
                       "StartLimitBurst=3\n"
                       "StartLimitIntervalSec=1min\n"
                       "ConditionPathExists=!/nonexistent\n"
                       "RefuseManualStart=yes\n"
                       "[Service]\n"
                       "Type=forking\n"
                       "ExecStartPre=-/bin/true\n"
                       "ExecStart=/bin/echo one \\\n"
                       "  two\n"
                       "ExecStop=/bin/kill $MAINPID\n"
                       "Environment=\"A=1 2\" B=3\n"
                       "Environment=B=4\n"
                       "EnvironmentFile=-%h/.env\n"
                       "WorkingDirectory=~\n"
                       "PIDFile=%t/x.pid\n"
                       "KillMode=mixed\n"
                       "KillSignal=SIGINT\n"
                       "TimeoutStartSec=0\n"
                       "ProtectSystem=strict\n"
                       "Type=bogus\n"
                       "[X-Custom]\n"
                       "Foo=bar\n"
                       "[Install]\n"
                       "WantedBy=default.target graphical-session.target\n"
                       "Alias=t.service\n";
    struct unitcfg c;
    sd_cfg_init(&c);
    struct sd_spec sp = spec("x.service");
    char err[300];
    int bad = sd_parse_text(&c, text, &sp, err, sizeof err);
    CHECK("one bad line", bad == 1 && strstr(err, "Type=bogus"));
    CHECK("desc specifiers", c.description && !strcmp(c.description, "A test x.service for ann"));
    CHECK("requires accumulate", c.requires.n == 3 && sv_has(&c.requires, "c.service"));
    CHECK("empty resets", c.after.n == 1 && sv_has(&c.after, "b.service"));
    CHECK("start limit", c.start_limit_burst == 3 && c.start_limit_interval_us == 60000000ULL);
    CHECK("condition kept", c.conditions.n == 1 && !strcmp(c.conditions.v[0], "ConditionPathExists=!/nonexistent"));
    CHECK("refuse", c.refuse_manual_start && !c.refuse_manual_stop);
    CHECK("type kept", c.type == SD_FORKING);
    CHECK("pre", c.exec_start_pre.n == 1 && !strcmp(c.exec_start_pre.v[0], "-/bin/true"));
    CHECK("continuation", c.exec_start.n == 1 && strstr(c.exec_start.v[0], "/bin/echo one") && strstr(c.exec_start.v[0], "two"));
    CHECK("env", c.environment.n == 2 && sv_has(&c.environment, "A=1 2") && sv_has(&c.environment, "B=4"));
    CHECK("envfile", c.environment_files.n == 1 && !strcmp(c.environment_files.v[0], "-/home/ann/.env"));
    CHECK("wd", c.working_directory && !strcmp(c.working_directory, "~"));
    CHECK("pidfile", c.pid_file && !strcmp(c.pid_file, "/run/user/1000/x.pid"));
    CHECK("kill", c.kill_mode == SD_K_MIXED && c.kill_signal == SIGINT);
    CHECK("timeout 0 = infinity", c.timeout_start_us == SD_INFINITY && c.timeout_stop_us == 90000000ULL);
    /* (wave 25: ProtectSystem= is parsed for the system manager; the user manager logs it as
     * ignored at start: user_unsupported) */
    CHECK("ignored", c.protect_system == SD_PS_STRICT && !sv_has(&c.ignored, "ProtectSystem") && !sv_has(&c.ignored, "Foo"));
    CHECK("install", c.wantedby.n == 2 && sv_has(&c.alias, "t.service"));
    /* a drop-in on top: lists add, an empty value resets */
    const char *dropin = "[Service]\nExecStart=\nExecStart=/bin/sleep 5\nEnvironment=C=5\nRestart=always\n";
    CHECK("dropin parses", sd_parse_text(&c, dropin, &sp, err, sizeof err) == 0);
    CHECK("dropin exec replaced", c.exec_start.n == 1 && !strcmp(c.exec_start.v[0], "/bin/sleep 5"));
    CHECK("dropin env added", c.environment.n == 3);
    CHECK("dropin restart", c.restart == SD_R_ALWAYS);
    sd_cfg_free(&c);
}

static void test_specifiers(void) {
    char out[512];
    struct sd_spec sp = spec("foo@bar-baz.service");
    CHECK("instance", sd_specifiers("%n %N %p %i %I", &sp, out, sizeof out) == 0 &&
                          !strcmp(out, "foo@bar-baz.service foo@bar-baz foo bar-baz bar/baz"));
    CHECK("dirs", sd_specifiers("%h %t %E %S %C %T %V %%", &sp, out, sizeof out) == 0 &&
                      !strcmp(out, "/home/ann /run/user/1000 /home/ann/.config /home/ann/.local/state /home/ann/.cache /tmp /var/tmp %"));
    CHECK("ids", sd_specifiers("%u %U %g %G %H %l %v", &sp, out, sizeof out) == 0 && !strcmp(out, "ann 1000 ann 1000 nuc.lan nuc 6.8.0-hydra"));
    CHECK("f", sd_specifiers("%f", &sp, out, sizeof out) == 0 && !strcmp(out, "/bar/baz"));
    CHECK("unknown", sd_specifiers("%Q", &sp, out, sizeof out) < 0);
    sp = spec("plain.service");
    CHECK("plain prefix", sd_specifiers("%p|%i", &sp, out, sizeof out) == 0 && !strcmp(out, "plain|"));
    char t[64], i[64];
    CHECK("instance_of", sd_instance_of("a@b.service", t, sizeof t, i, sizeof i) && !strcmp(t, "a@.service") && !strcmp(i, "b"));
    CHECK("template not instance", !sd_instance_of("a@.service", t, sizeof t, i, sizeof i));
    CHECK("names", sd_name_valid("onedrive.service") && sd_name_valid("default.target") && !sd_name_valid("x.foo") && !sd_name_valid("-a.service") &&
                       !sd_name_valid("a b.service"));
}

static void test_timespan(void) {
    unsigned long long us;
    CHECK("bare", sd_timespan("3", 1000000, &us) == 0 && us == 3000000ULL);
    CHECK("ms", sd_timespan("100ms", 1000000, &us) == 0 && us == 100000ULL);
    CHECK("compound", sd_timespan("1min 30s", 1000000, &us) == 0 && us == 90000000ULL);
    CHECK("compound2", sd_timespan("2h5m", 1000000, &us) == 0 && us == 7500000000ULL);
    CHECK("frac", sd_timespan("1.5s", 1000000, &us) == 0 && us == 1500000ULL);
    CHECK("inf", sd_timespan("infinity", 1000000, &us) == 0 && us == SD_INFINITY);
    CHECK("bad", sd_timespan("soon", 1000000, &us) < 0 && sd_timespan("", 1000000, &us) < 0 && sd_timespan("5 parsecs", 1000000, &us) < 0);
    /* review 1 (L5): huge values clamp to infinity, no undefined conversion */
    CHECK("huge", sd_timespan("1e30y", 1000000, &us) == 0 && us == SD_INFINITY);
    CHECK("huge sum", sd_timespan("584000y 584000y", 1000000, &us) == 0 && us == SD_INFINITY);
}

/* review 1 (L8): text that is not UTF-8 never reaches a D-Bus string */
static void test_utf8(void) {
    CHECK("utf8 ascii", sd_utf8_valid("plain"));
    CHECK("utf8 multibyte", sd_utf8_valid("Gr\xc3\xbc\xc3\x9f" "e \xe2\x82\xac \xf0\x9f\x98\x80"));
    CHECK("utf8 bad", !sd_utf8_valid("a\xffb") && !sd_utf8_valid("\xc3") && !sd_utf8_valid("\xc0\xaf") &&
                          !sd_utf8_valid("\xed\xa0\x80") && !sd_utf8_valid("\xf4\x90\x80\x80"));
    char b[8];
    snprintf(b, 6, "abc\xe2\x82\xac");
    sd_utf8_cut(b);
    CHECK("utf8 cut", !strcmp(b, "abc"));
    snprintf(b, sizeof b, "ab\xe2\x82\xac");
    sd_utf8_cut(b);
    CHECK("utf8 cut keeps whole", !strcmp(b, "ab\xe2\x82\xac"));
    struct unitcfg c;
    sd_cfg_init(&c);
    struct sd_spec sp = spec("x.service");
    char err[300];
    int bad = sd_parse_text(&c, "[Unit]\nDescription=bad \xff here\nAfter=a.service\n", &sp, err, sizeof err);
    CHECK("utf8 line skipped", bad == 1 && !c.description && c.after.n == 1 && sd_utf8_valid(err));
    sd_cfg_free(&c);
}

static void test_cmd(void) {
    char *env[] = {"HOME=/home/ann", "ARGS=-a  -b", "EMPTY=", "NAME=x y", NULL};
    struct sd_cmd c;
    char err[300];
    CHECK("simple", sd_parse_cmd("/bin/echo hello world", env, NULL, &c, err, sizeof err) == 0 && !strcmp(c.path, "/bin/echo") && c.argc == 3 &&
                        !strcmp(c.argv[0], "/bin/echo") && !strcmp(c.argv[2], "world") && c.flags == 0);
    sd_cmd_free(&c);
    CHECK("quotes", sd_parse_cmd("/bin/sh -c 'echo \"a b\"; exit 3'", env, NULL, &c, err, sizeof err) == 0 && c.argc == 3 &&
                        !strcmp(c.argv[2], "echo \"a b\"; exit 3"));
    sd_cmd_free(&c);
    CHECK("dq escapes", sd_parse_cmd("/bin/echo \"x\\ty\" \\x41", env, NULL, &c, err, sizeof err) == 0 && !strcmp(c.argv[1], "x\ty") &&
                            !strcmp(c.argv[2], "A"));
    sd_cmd_free(&c);
    CHECK("$VAR splits", sd_parse_cmd("/bin/prog $ARGS $EMPTY end", env, NULL, &c, err, sizeof err) == 0 && c.argc == 4 &&
                             !strcmp(c.argv[1], "-a") && !strcmp(c.argv[2], "-b") && !strcmp(c.argv[3], "end"));
    sd_cmd_free(&c);
    CHECK("${VAR} in place", sd_parse_cmd("/bin/prog --name=${NAME} $$HOME", env, NULL, &c, err, sizeof err) == 0 && c.argc == 3 &&
                                 !strcmp(c.argv[1], "--name=x y") && !strcmp(c.argv[2], "$HOME"));
    sd_cmd_free(&c);
    CHECK("prefixes", sd_parse_cmd("-@/bin/sh myname -c true", env, NULL, &c, err, sizeof err) == 0 && c.flags == (SD_EXEC_IGNORE | SD_EXEC_ARGV0) &&
                          !strcmp(c.path, "/bin/sh") && !strcmp(c.argv[0], "myname") && c.argc == 3);
    sd_cmd_free(&c);
    CHECK("noenv", sd_parse_cmd(":/bin/echo $HOME", env, NULL, &c, err, sizeof err) == 0 && !strcmp(c.argv[1], "$HOME"));
    sd_cmd_free(&c);
    CHECK("search path", sd_parse_cmd("sh -c true", env, "/nonexistent:/bin:/usr/bin", &c, err, sizeof err) == 0 && c.path &&
                             (!strcmp(c.path, "/bin/sh") || !strcmp(c.path, "/usr/bin/sh")));
    sd_cmd_free(&c);
    CHECK("not found", sd_parse_cmd("no-such-program-w22s", env, "/bin", &c, err, sizeof err) < 0 && strstr(err, "not found"));
    CHECK("relative refused", sd_parse_cmd("bin/sh", env, NULL, &c, err, sizeof err) < 0);
    CHECK("empty refused", sd_parse_cmd("  ", env, NULL, &c, err, sizeof err) < 0);
    CHECK("unbalanced", sd_parse_cmd("/bin/echo 'oops", env, NULL, &c, err, sizeof err) < 0);
}

static void test_envfile(void) {
    struct strv e = {0};
    sd_env_file_text("# c\n; c\nA=1\nexport B = two words  \nC=\"quoted \\\" value\"\nD='single $x'\nE=a\\\nb\nnoequals\nA=again\n", &e);
    CHECK("count", e.n == 5);
    CHECK("A replaced", sv_has(&e, "A=again"));
    CHECK("export, trimmed", sv_has(&e, "B=two words"));
    CHECK("double quotes", sv_has(&e, "C=quoted \" value"));
    CHECK("single quotes", sv_has(&e, "D=single $x"));
    CHECK("continuation", sv_has(&e, "E=ab"));
    sv_free(&e);
}

static void test_restart(void) {
    struct unitcfg c;
    sd_cfg_init(&c);
    CHECK("no", !sd_should_restart(&c, "exit-code", CLD_EXITED, 1));
    c.restart = SD_R_ALWAYS;
    CHECK("always clean", sd_should_restart(&c, "success", CLD_EXITED, 0));
    c.restart = SD_R_ON_SUCCESS;
    CHECK("on-success", sd_should_restart(&c, "success", CLD_EXITED, 0) && !sd_should_restart(&c, "exit-code", CLD_EXITED, 2));
    c.restart = SD_R_ON_ABNORMAL;
    CHECK("on-abnormal", sd_should_restart(&c, "signal", CLD_KILLED, SIGKILL) && sd_should_restart(&c, "timeout", 0, 0) &&
                             !sd_should_restart(&c, "exit-code", CLD_EXITED, 2));
    c.restart = SD_R_ON_ABORT;
    CHECK("on-abort", sd_should_restart(&c, "core-dump", CLD_DUMPED, SIGABRT) && !sd_should_restart(&c, "timeout", 0, 0));
    c.restart = SD_R_ON_FAILURE;
    CHECK("on-failure timeout", sd_should_restart(&c, "timeout", 0, 0));
    sv_add(&c.success_exit_status, "2 SIGUSR1");
    CHECK("success status", !strcmp(sd_exit_result(&c, CLD_EXITED, 2), "success") && !strcmp(sd_exit_result(&c, CLD_KILLED, SIGUSR1), "success") &&
                                !strcmp(sd_exit_result(&c, CLD_EXITED, 3), "exit-code") && !strcmp(sd_exit_result(&c, CLD_DUMPED, SIGSEGV), "core-dump"));
    sv_add(&c.restart_force_exit_status, "7");
    c.restart = SD_R_NO;
    CHECK("force", sd_should_restart(&c, "exit-code", CLD_EXITED, 7));
    CHECK("signals", sd_signal("SIGTERM") == SIGTERM && sd_signal("HUP") == SIGHUP && sd_signal("9") == 9 && sd_signal("NOPE") == 0);
    sd_cfg_free(&c);
}

static void test_order(void) {
    /* d After c, c After b (b Before c), a free; e and f in a cycle */
    struct unitcfg a, b, c, d, e, f;
    struct unitcfg *cfgs[] = {&d, &c, &b, &a};
    sd_cfg_init(&a);
    sd_cfg_init(&b);
    sd_cfg_init(&c);
    sd_cfg_init(&d);
    sd_cfg_init(&e);
    sd_cfg_init(&f);
    sv_add(&d.after, "c.service");
    sv_add(&b.before, "c.service");
    sv_add(&d.after, "missing.target");
    const char *names[] = {"d.service", "c.service", "b.service", "a.service"};
    int order[4];
    CHECK("no cycles", sd_order(4, names, cfgs, order) == 0);
    int pos[4];
    for (int i = 0; i < 4; i++)
        pos[order[i]] = i;
    CHECK("b before c", pos[2] < pos[1]);
    CHECK("c before d", pos[1] < pos[0]);
    CHECK("after/before", sd_after(&d, "d.service", &c, "c.service") && sd_after(&c, "c.service", &b, "b.service") &&
                              !sd_after(&b, "b.service", &c, "c.service") && !sd_after(&a, "a.service", &d, "d.service"));
    sv_add(&e.after, "f.service");
    sv_add(&f.after, "e.service");
    struct unitcfg *cyc[] = {&e, &f, NULL};
    const char *cn[] = {"e.service", "f.service", "g.service"};
    int o2[3];
    CHECK("cycle broken", sd_order(3, cn, cyc, o2) == 1);
    CHECK("all placed", o2[0] + o2[1] + o2[2] == 3 && o2[0] != o2[1]);
    for (struct unitcfg *x = &a; x <= &f; x++)
        ;
    sd_cfg_free(&a);
    sd_cfg_free(&b);
    sd_cfg_free(&c);
    sd_cfg_free(&d);
    sd_cfg_free(&e);
    sd_cfg_free(&f);
}

static void test_skip(void) {
    CHECK("sockets", sd_login_skipped("dbus.socket", NULL) && sd_login_skipped("pipewire.socket", NULL));
    CHECK("session's own", sd_login_skipped("pipewire.service", NULL) && sd_login_skipped("wireplumber.service", NULL) &&
                               sd_login_skipped("plasma-kwin_wayland.service", NULL) && sd_login_skipped("xdg-desktop-portal-kde.service", NULL) &&
                               sd_login_skipped("dbus.service", NULL));
    CHECK("not onedrive", !sd_login_skipped("onedrive.service", NULL) && !sd_login_skipped("syncthing.service", NULL) &&
                              !sd_login_skipped("default.target", NULL));
    struct strv x = {0};
    sv_add(&x, "syncthing*");
    CHECK("extra", sd_login_skipped("syncthing.service", &x));
    sv_free(&x);
}

int main(void) {
    test_onedrive();
    test_parser();
    test_specifiers();
    test_timespan();
    test_utf8();
    test_cmd();
    test_envfile();
    test_restart();
    test_order();
    test_skip();
    printf("sdunit: %d passed, %d failed\n", pass, fail);
    return fail ? 1 : 0;
}
