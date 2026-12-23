/* Host tests of Hydra's system manager (wave 25, 25-S): the system unit settings of
 * sdunit.h (User=, the sandbox directives, unit directories, limits, capabilities,
 * [Socket]), the classes of sdsystem.h (provided by Hydra, not run, the boot's baseline),
 * conditions, the install calls' change list, and the dependency logic of the job engine
 * (start and stop transactions, ordering with the implicit socket -> service order).
 * The manager's source is included with its main() renamed; no bus is connected.
 * Built and run by tests/hydra-systemd-system/run.sh (gcc with libdbus, any Linux). */
#define main hsu_main
#include "../../userland/hydra-logind/hydra-systemd-user.c"
#undef main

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

static struct sd_spec sysspec(const char *name) {
    struct sd_spec s = {0};
    s.name = name;
    s.home = "/root";
    s.user = "root";
    s.uid = "0";
    s.gid = "0";
    s.group = "root";
    s.shell = "/bin/sh";
    s.runtime = "/run";
    s.config = "/etc";
    s.state = "/var/lib";
    s.cache = "/var/cache";
    s.host = "h";
    s.machine_id = "m";
    s.boot_id = "b";
    s.kernel = "k";
    s.fragment = "/x";
    return s;
}

/* A daemon unit with the settings Debian's packages use (written for this test). */
static void test_service_settings(void) {
    const char *text = "[Unit]\nDescription=Time daemon\nConditionVirtualization=|!container\nConditionCapability=CAP_SYS_TIME\n"
                       "[Service]\nType=notify\nUser=_tm\nGroup=_tm\nSupplementaryGroups=adm daemon\n"
                       "ExecStart=!/usr/sbin/tmd -n\nExecStartPre=+/bin/true\nPIDFile=/run/tm/tmd.pid\n"
                       "PrivateTmp=yes\nProtectSystem=strict\nProtectHome=read-only\nNoNewPrivileges=yes\n"
                       "ReadWritePaths=-/var/spool/tm /var/lib/tm\nReadOnlyPaths=/etc/tm\nInaccessiblePaths=-/secret\n"
                       "CapabilityBoundingSet=CAP_SYS_TIME CAP_NET_BIND_SERVICE CAP_SETUID\nAmbientCapabilities=CAP_SYS_TIME\n"
                       "RuntimeDirectory=tm tm/sub\nRuntimeDirectoryMode=0750\nRuntimeDirectoryPreserve=restart\n"
                       "StateDirectory=tm\nStateDirectoryMode=0700\nLogsDirectory=tm\nCacheDirectory=tm\nConfigurationDirectory=tm\n"
                       "LimitNOFILE=1024:65536\nLimitMEMLOCK=64K\nLimitCORE=infinity\nUMask=0077\nNice=5\nOOMScoreAdjust=-100\n"
                       "ProtectKernelTunables=yes\nProtectKernelModules=no\nProtectControlGroups=private\nSystemCallFilter=@system-service\n"
                       "SystemCallErrorNumber=EPERM\nMemoryDenyWriteExecute=true\nRestrictAddressFamilies=AF_INET AF_UNIX\n"
                       "PrivateDevices=yes\nPrivateDevices=no\nTasksMax=infinity\nMemoryMax=1G\nWatchdogSec=0\nDelegate=yes\n"
                       "DeviceAllow=/dev/rtc\nDevicePolicy=auto\nSlice=system-tm.slice\nStandardOutput=null\nStandardError=journal\n"
                       "PassEnvironment=LANG TZ\nUnsetEnvironment=FOO\nTTYReset=yes\nFrobnicate=1\nStartLimitBurst=3\nStartLimitInterval=60s\n"
                       "[Install]\nWantedBy=multi-user.target\nAlias=tmd.service\n";
    struct unitcfg c;
    sd_cfg_init(&c);
    struct sd_spec sp = sysspec("tm.service");
    char err[300];
    CHECK("service parses", sd_parse_text(&c, text, &sp, err, sizeof err) == 0);
    CHECK("user group", c.user && !strcmp(c.user, "_tm") && c.group && !strcmp(c.group, "_tm"));
    CHECK("supplementary", c.supplementary_groups.n == 2 && sv_has(&c.supplementary_groups, "daemon"));
    CHECK("private tmp", c.private_tmp == 1);
    CHECK("protect system", c.protect_system == SD_PS_STRICT);
    CHECK("protect home", c.protect_home == SD_PH_READ_ONLY);
    CHECK("nnp", c.no_new_privileges == 1);
    CHECK("rw paths", c.read_write_paths.n == 2 && sv_has(&c.read_write_paths, "-/var/spool/tm"));
    CHECK("ro paths", c.read_only_paths.n == 1 && c.inaccessible_paths.n == 1);
    CHECK("bounding", c.cap_bounding_set && c.cap_bounding == ((1ULL << 25) | (1ULL << 10) | (1ULL << 7)));
    CHECK("ambient", c.cap_ambient == (1ULL << 25));
    CHECK("runtime dirs", c.dirs[0].n == 2 && c.dir_mode[0] == 0750 && c.runtime_preserve == 2);
    CHECK("state dir", c.dirs[1].n == 1 && c.dir_mode[1] == 0700);
    CHECK("logs cache config", c.dirs[3].n == 1 && c.dirs[2].n == 1 && c.dirs[4].n == 1 && c.dir_mode[3] == 0755);
    CHECK("nofile", c.limits[RLIMIT_NOFILE].set && c.limits[RLIMIT_NOFILE].soft == 1024 && c.limits[RLIMIT_NOFILE].hard == 65536);
    CHECK("memlock", c.limits[RLIMIT_MEMLOCK].soft == 65536 && c.limits[RLIMIT_MEMLOCK].hard == 65536);
    CHECK("core", c.limits[RLIMIT_CORE].soft == SD_INFINITY);
    CHECK("umask nice oom", c.umask == 077 && c.nice_set && c.nice == 5 && c.oom_set && c.oom_score_adjust == -100);
    CHECK("slice", c.slice && !strcmp(c.slice, "system-tm.slice"));
    CHECK("stdout", c.std_output && !strcmp(c.std_output, "null") && c.std_error && !strcmp(c.std_error, "journal"));
    CHECK("pass/unset env", c.pass_environment.n == 2 && c.unset_environment.n == 1);
    /* the sandbox not enforced: recorded when on, not when off */
    struct strv *u = &c.unenforced;
    CHECK("unenforced on", sv_has(u, "ProtectKernelTunables") && sv_has(u, "ProtectControlGroups") && sv_has(u, "SystemCallFilter") &&
                               sv_has(u, "MemoryDenyWriteExecute") && sv_has(u, "RestrictAddressFamilies") && sv_has(u, "MemoryMax") &&
                               sv_has(u, "Delegate") && sv_has(u, "DeviceAllow"));
    CHECK("unenforced off", !sv_has(u, "ProtectKernelModules") && !sv_has(u, "PrivateDevices") && !sv_has(u, "TasksMax") &&
                                !sv_has(u, "WatchdogSec") && !sv_has(u, "DevicePolicy") && !sv_has(u, "SystemCallErrorNumber"));
    CHECK("not a sandbox: ignored", sv_has(&c.ignored, "Frobnicate") && !sv_has(&c.ignored, "TTYReset") && !sv_has(&c.ignored, "User"));
    CHECK("conditions kept", c.conditions.n == 2);
    /* the start limit in [Service] (docker.service's place for it) */
    CHECK("start limit in [Service]", c.start_limit_burst == 3 && c.start_limit_interval_us == 60000000ULL &&
                                          !sv_has(&c.ignored, "StartLimitBurst") && !sv_has(&c.ignored, "StartLimitInterval"));
    /* the exec prefixes */
    struct sd_cmd cmd;
    char *envp[] = {"PATH=/usr/bin", NULL};
    CHECK("! parses", sd_parse_cmd(c.exec_start.v[0], envp, "/usr/bin", &cmd, err, sizeof err) == 0 && (cmd.flags & SD_EXEC_NOSETUID) &&
                          !(cmd.flags & SD_EXEC_FULLPRIV));
    sd_cmd_free(&cmd);
    CHECK("+ parses", sd_parse_cmd(c.exec_start_pre.v[0], envp, "/usr/bin", &cmd, err, sizeof err) == 0 && (cmd.flags & SD_EXEC_FULLPRIV));
    sd_cmd_free(&cmd);
    /* bad values */
    struct unitcfg d;
    sd_cfg_init(&d);
    int bad = sd_parse_text(&d, "[Service]\nExecStart=/bin/true\nProtectSystem=sometimes\nCapabilityBoundingSet=CAP_FLY\nUMask=999\nLimitNOFILE=lots\n", &sp, err, sizeof err);
    CHECK("bad values", bad == 4 && d.protect_system == SD_PS_NO && !d.cap_bounding_set && d.umask == -1 && !d.limits[RLIMIT_NOFILE].set);
    /* inverted and joined capability sets */
    sd_cfg_free(&d);
    sd_parse_text(&d, "[Service]\nCapabilityBoundingSet=~CAP_SYS_ADMIN\nCapabilityBoundingSet=~CAP_SYS_MODULE\n", &sp, err, sizeof err);
    CHECK("inverted caps", d.cap_bounding_set && !(d.cap_bounding & (1ULL << 21)) && !(d.cap_bounding & (1ULL << 16)) && (d.cap_bounding & 1));
    sd_cfg_free(&d);
    sd_parse_text(&d, "[Service]\nDynamicUser=yes\nProtectSystem=full\nProtectHome=tmpfs\nPrivateTmp=disconnected\n", &sp, err, sizeof err);
    CHECK("dynamic user", d.dynamic_user && d.protect_system == SD_PS_FULL && d.protect_home == SD_PH_TMPFS && d.private_tmp);
    sd_cfg_free(&d);
    sd_cfg_free(&c);
}

static void test_socket_settings(void) {
    const char *text = "[Unit]\nDescription=Print socket\n[Socket]\nListenStream=/run/p/p.sock\nListenStream=[::1]:631\n"
                       "ListenDatagram=@abstract\nListenSequentialPacket=/run/p/seq\nSocketMode=0660\nSocketUser=root\n"
                       "SocketGroup=lp\nDirectoryMode=0750\nRemoveOnStop=yes\nService=p-daemon.service\nFileDescriptorName=pf\n"
                       "PassCredentials=yes\nBacklog=16\nAccept=no\nSymlinks=/run/x\nExecStartPre=/bin/true\n"
                       "[Install]\nWantedBy=sockets.target\n";
    struct unitcfg c;
    sd_cfg_init(&c);
    struct sd_spec sp = sysspec("p.socket");
    char err[300];
    CHECK("socket parses", sd_parse_text(&c, text, &sp, err, sizeof err) == 0);
    CHECK("listen", c.has_socket && c.listen.n == 4 && !strcmp(c.listen.v[0], "Stream /run/p/p.sock") &&
                        !strcmp(c.listen.v[1], "Stream [::1]:631") && !strcmp(c.listen.v[2], "Datagram @abstract") &&
                        !strcmp(c.listen.v[3], "SequentialPacket /run/p/seq"));
    CHECK("modes", c.socket_mode == 0660 && c.directory_mode == 0750 && c.remove_on_stop && c.pass_credentials && c.backlog == 16);
    CHECK("owner", c.socket_user && !strcmp(c.socket_group, "lp"));
    CHECK("service", c.service && !strcmp(c.service, "p-daemon.service") && !strcmp(c.fd_name, "pf") && !c.accept);
    CHECK("socket exec ignored", sv_has(&c.ignored, "ExecStartPre"));
    sd_cfg_free(&c);
    struct unitcfg d;
    sd_cfg_init(&d);
    sd_parse_text(&d, "[Socket]\nListenStream=/a\nListenStream=\nListenStream=/b\n", &sp, err, sizeof err);
    CHECK("listen reset", d.listen.n == 1 && !strcmp(d.listen.v[0], "Stream /b"));
    sd_cfg_free(&d);
}

static void test_classes(void) {
    const char *by;
    CHECK("logind provided", sys_class("systemd-logind.service", &by) == HC_PROVIDED && strstr(by, "hydra-logind"));
    CHECK("nm provided", sys_class("NetworkManager.service", &by) == HC_PROVIDED && strstr(by, "hydra-nm"));
    CHECK("bluetooth provided", sys_class("bluetooth.service", &by) == HC_PROVIDED);
    CHECK("getty provided", sys_class("getty@tty1.service", &by) == HC_PROVIDED);
    CHECK("dbus socket provided", sys_class("dbus.socket", &by) == HC_PROVIDED);
    CHECK("networkd not run", sys_class("systemd-networkd.service", &by) == HC_NOTRUN);
    CHECK("resolved not run", sys_class("systemd-resolved.service", &by) == HC_NOTRUN);
    CHECK("timesyncd runs", sys_class("systemd-timesyncd.service", &by) == HC_NORMAL);
    CHECK("timers not run", sys_class("apt-daily.timer", &by) == HC_NOTRUN && sys_class("cups.path", &by) == HC_NOTRUN);
    CHECK("mounts not run", sys_class("tmp.mount", &by) == HC_NOTRUN);
    CHECK("cups runs", sys_class("cups.service", &by) == HC_NORMAL && sys_class("cups.socket", &by) == HC_NORMAL);
    CHECK("avahi runs", sys_class("avahi-daemon.service", &by) == HC_NORMAL);
    CHECK("chrony runs", sys_class("chrony.service", &by) == HC_NORMAL);
    CHECK("docker runs", sys_class("docker.service", &by) == HC_NORMAL && sys_class("containerd.service", &by) == HC_NORMAL);
    CHECK("targets normal", sys_class("multi-user.target", &by) == HC_NORMAL);
    /* the administrator's files */
    sv_add(&sys_run, "systemd-networkd.service");
    sv_add(&sys_skip, "cups*");
    CHECK("run file wins", sys_class("systemd-networkd.service", &by) == HC_NORMAL);
    CHECK("skip file", sys_class("cups.service", &by) == HC_NOTRUN && strstr(by, "systemd-system.skip"));
    sv_free(&sys_run);
    sv_free(&sys_skip);
    /* the boot's baseline */
    sv_add(&baseline, "cron.service");
    CHECK("baseline skipped at boot", sys_boot_skipped("cron.service"));
    CHECK("new unit started at boot", !sys_boot_skipped("cups.service"));
    CHECK("notrun skipped at boot", sys_boot_skipped("systemd-networkd.service"));
    CHECK("provided not skipped (shown running)", !sys_boot_skipped("dbus.service"));
    sv_add(&sys_run, "cron.service");
    CHECK("run file beats baseline", !sys_boot_skipped("cron.service"));
    sv_free(&sys_run);
    sv_free(&baseline);
}

static void test_conditions(void) {
    CHECK("not a container", sys_condition("Virtualization", "container") == 0);
    CHECK("wsl no", sys_condition("Virtualization", "wsl") == 0);
    CHECK("vm unknown", sys_condition("Virtualization", "vm") == -1);
    CHECK("first boot", sys_condition("FirstBoot", "yes") == 0 && sys_condition("FirstBoot", "no") == 1);
    CHECK("needs update", sys_condition("NeedsUpdate", "/etc") == 0);
    CHECK("security", sys_condition("Security", "apparmor") == 0);
    CHECK("arch", sys_condition("Architecture", "x86-64") == 1 && sys_condition("Architecture", "arm64") == 0);
    CHECK("glob", sys_condition("PathExistsGlob", "/etc/pass*") == 1 && sys_condition("PathExistsGlob", "/etc/nonexist*") == 0);
    CHECK("other unknown", sys_condition("Capability", "CAP_SYS_TIME") == -1);
}

/* systemctl's messages turned into the change list of the install calls */
static void test_changes(void) {
    const char *out = "Created symlink '/etc/systemd/system/multi-user.target.wants/cups.service' \xe2\x86\x92 '/usr/lib/systemd/system/cups.service'.\n"
                      "Created symlink /etc/systemd/system/sockets.target.wants/cups.socket -> /usr/lib/systemd/system/cups.socket.\n"
                      "Removed '/etc/systemd/system/printer.target.wants/cups.service'.\n"
                      "Removed symlink /etc/systemd/system/old.service.\n"
                      "Synchronizing state of cups.service with SysV service script.\n";
    DBusMessage *m = dbus_message_new_method_call("a.b", "/a", "a.b", "X");
    DBusMessageIter it, arr, st;
    dbus_message_iter_init_append(m, &it);
    int n = append_changes(&it, out);
    CHECK("changes counted", n == 4);
    dbus_message_iter_init(m, &it);
    dbus_message_iter_recurse(&it, &arr);
    const char *t, *a, *b;
    dbus_message_iter_recurse(&arr, &st);
    dbus_message_iter_get_basic(&st, &t);
    dbus_message_iter_next(&st);
    dbus_message_iter_get_basic(&st, &a);
    dbus_message_iter_next(&st);
    dbus_message_iter_get_basic(&st, &b);
    CHECK("first change", !strcmp(t, "symlink") && !strcmp(a, "/etc/systemd/system/multi-user.target.wants/cups.service") &&
                              !strcmp(b, "/usr/lib/systemd/system/cups.service"));
    dbus_message_iter_next(&arr);
    dbus_message_iter_recurse(&arr, &st);
    dbus_message_iter_next(&st);
    dbus_message_iter_get_basic(&st, &a);
    dbus_message_iter_next(&st);
    dbus_message_iter_get_basic(&st, &b);
    CHECK("old arrow", !strcmp(a, "/etc/systemd/system/sockets.target.wants/cups.socket") && !strcmp(b, "/usr/lib/systemd/system/cups.socket"));
    dbus_message_iter_next(&arr);
    dbus_message_iter_recurse(&arr, &st);
    dbus_message_iter_get_basic(&st, &t);
    dbus_message_iter_next(&st);
    dbus_message_iter_get_basic(&st, &a);
    CHECK("removed", !strcmp(t, "unlink") && !strcmp(a, "/etc/systemd/system/printer.target.wants/cups.service"));
    dbus_message_iter_next(&arr);
    dbus_message_iter_recurse(&arr, &st);
    dbus_message_iter_next(&st);
    dbus_message_iter_get_basic(&st, &a);
    CHECK("removed symlink", !strcmp(a, "/etc/systemd/system/old.service"));
    dbus_message_unref(m);
    CHECK("polkit actions", !strcmp(pk_action("StartUnit"), "org.freedesktop.systemd1.manage-units") &&
                                !strcmp(pk_action("EnableUnitFilesWithFlags"), "org.freedesktop.systemd1.manage-unit-files") &&
                                !strcmp(pk_action("Reload"), "org.freedesktop.systemd1.reload-daemon") && pk_action("GetUnit") == NULL &&
                                pk_action("ListUnits") == NULL);
}

/* A unit in the table made from text (no files), as load_unit would. */
static int fake_unit(const char *name, const char *text) {
    int s = add_unit(name, name, "", "", "", 0);
    struct unit *u = &units[s];
    sd_cfg_init(&u->cfg);
    u->has_cfg = 1;
    u->load = L_LOADED;
    struct sd_spec sp = sysspec(name);
    char err[300];
    sd_parse_text(&u->cfg, text, &sp, err, sizeof err);
    unit_rel(u);
    classify(u);
    return s;
}

static void reset_units(void) {
    for (int i = 0; i < MAX_UNITS; i++)
        if (units[i].used) {
            if (units[i].has_cfg)
                sd_cfg_free(&units[i].cfg);
            sv_free(&units[i].dir_wants);
            sv_free(&units[i].dir_requires);
            sv_free(&units[i].dropins);
            units[i].used = 0;
        }
}

static void test_dependencies(void) {
    reset_units();
    int tgt = fake_unit("multi-user.target", "[Unit]\nDescription=MU\nWants=cups.service avahi-daemon.service old.service networkd-x.service\n");
    int cups = fake_unit("cups.service", "[Unit]\nRequires=cups.socket\nAfter=network.target\n[Service]\nExecStart=/bin/true\n");
    int sock = fake_unit("cups.socket", "[Socket]\nListenStream=/run/cups/cups.sock\n");
    int av = fake_unit("avahi-daemon.service", "[Unit]\nRequires=avahi-daemon.socket dbus.socket\n[Service]\nType=dbus\nBusName=org.freedesktop.Avahi\nExecStart=/bin/true\n");
    int avs = fake_unit("avahi-daemon.socket", "[Socket]\nListenStream=/run/avahi-daemon/socket\n");
    int dbs = fake_unit("dbus.socket", "[Socket]\nListenStream=/run/dbus/system_bus_socket\n");
    int old = fake_unit("old.service", "[Service]\nExecStart=/bin/true\n");
    int net = fake_unit("network.target", "[Unit]\nDescription=net\n");
    sv_add(&baseline, "old.service");
    CHECK("provided shown active", units[dbs].state == S_ACTIVE && units[dbs].hclass == HC_PROVIDED && !strcmp(sub_state(&units[dbs]), "listening"));
    CHECK("cgroup rel", !strcmp(units[cups].rel, "system.slice/cups.service"));
    /* the boot's transaction (login = 1: the boot's filters) */
    char err[300];
    unsigned txn = next_txn++;
    CHECK("boot txn", add_start_jobs(tgt, txn, 1, 0, 0, err, sizeof err) == 0);
    CHECK("target job", units[tgt].job == J_START);
    CHECK("wanted service job", units[cups].job == J_START && units[av].job == J_START);
    CHECK("required socket job", units[sock].job == J_START && units[avs].job == J_START);
    CHECK("provided: no job", units[dbs].job == J_NONE);
    CHECK("baseline: no job", units[old].job == J_NONE);
    /* ordering: the socket before its service (implicit), After= */
    CHECK("service after socket", !job_ready(&units[cups]) && job_ready(&units[sock]));
    CHECK("service after socket (avahi)", !job_ready(&units[av]));
    CHECK("explicit after", ordered_after(&units[cups], &units[net]));
    CHECK("no reverse", !ordered_after(&units[sock], &units[cups]));
    /* a socket naming its service by Service= */
    int ps = fake_unit("p.socket", "[Socket]\nListenStream=/run/p\nService=pd.service\n");
    int pd = fake_unit("pd.service", "[Service]\nExecStart=/bin/true\n");
    int pp = fake_unit("p.service", "[Service]\nExecStart=/bin/true\n");
    CHECK("Service= order", ordered_after(&units[pd], &units[ps]) && !ordered_after(&units[pp], &units[ps]));
    char sv[300];
    socket_service(&units[sock], sv, sizeof sv);
    CHECK("socket's service", !strcmp(sv, "cups.service"));
    socket_service(&units[ps], sv, sizeof sv);
    CHECK("socket's Service=", !strcmp(sv, "pd.service"));
    /* a missing Requires= fails the transaction; a missing Wants= does not */
    int miss = fake_unit("needs.service", "[Unit]\nRequires=gone.service\nWants=gone2.service\n[Service]\nExecStart=/bin/true\n");
    int gone = add_unit("gone.service", "gone.service", "", "", "", 0);
    units[gone].load = L_NOT_FOUND;
    CHECK("missing requires", add_start_jobs(miss, next_txn++, 0, 0, 1, err, sizeof err) < 0 && strstr(err, "gone.service"));
    /* stop: what requires it stops too; a provided unit's stop goes no further */
    for (int i = 0; i < MAX_UNITS; i++)
        if (units[i].used) {
            units[i].job = J_NONE;
            if (units[i].hclass != HC_PROVIDED)
                units[i].state = S_ACTIVE;
        }
    unsigned st = next_txn++;
    add_stop_jobs(sock, st, 0, 1);
    CHECK("stop socket stops service", units[sock].job == J_STOP && units[cups].job == J_STOP && units[av].job == J_NONE);
    for (int i = 0; i < MAX_UNITS; i++)
        units[i].job = J_NONE;
    add_stop_jobs(dbs, next_txn++, 0, 1);
    CHECK("provided stop does not spread", units[dbs].job == J_STOP && units[av].job == J_NONE);
    sv_free(&baseline);
    reset_units();
}

/* PrivateTmp='s directories (review 1): made in a directory of the owner's only, refused
 * when the name is a link, someone else's or writable by others; rm_tree never follows a
 * link. (The tests' owner stands in for root.) */
static void test_private_tmp(const char *base) {
    char r0[300], r1[300], v[300], f[400], p[400];
    sys_priv_owner = getuid();
    snprintf(r0, sizeof r0, "%s/run-hs/private-tmp", base);
    snprintf(r1, sizeof r1, "%s/varlib-hs/private-var-tmp", base);
    snprintf(v, sizeof v, "%s/victim", base);
    sys_priv_roots[0] = r0;
    sys_priv_roots[1] = r1;
    snprintf(p, sizeof p, "%s/run-hs", base);
    mkdir(p, 0755);
    snprintf(p, sizeof p, "%s/varlib-hs", base);
    mkdir(p, 0755);
    mkdir(v, 0755);
    snprintf(f, sizeof f, "%s/file", v);
    FILE *fp = fopen(f, "w");
    if (fp)
        fputs("keep\n", fp), fclose(fp);
    reset_units();
    int a = fake_unit("pt.service", "[Service]\nPrivateTmp=yes\nExecStart=/bin/true\n");
    struct sys_exec x;
    memset(&x, 0, sizeof x);
    CHECK("private tmp made", sys_make_dirs(&units[a], &x) == 0);
    struct stat st;
    snprintf(p, sizeof p, "%s/pt.service/tmp", r0);
    CHECK("private tmp 1777", lstat(p, &st) == 0 && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == 01777);
    snprintf(p, sizeof p, "%s/pt.service", r1);
    CHECK("private dir 0700", lstat(p, &st) == 0 && (st.st_mode & 07777) == 0700);
    CHECK("private root 0700", lstat(r0, &st) == 0 && (st.st_mode & 07777) == 0700);
    CHECK("made again", sys_make_dirs(&units[a], &x) == 0);
    /* a link planted in the private tmp: removed itself, its target kept */
    snprintf(p, sizeof p, "%s/pt.service/tmp/link", r0);
    CHECK("plant link", symlink(v, p) == 0);
    sys_remove_dirs(&units[a], 0);
    snprintf(p, sizeof p, "%s/pt.service", r0);
    CHECK("private tmp removed", lstat(p, &st) < 0);
    CHECK("link target kept", access(f, F_OK) == 0);
    /* the unit's name is a link (to a directory of the owner's): refused, the target untouched */
    int b = fake_unit("pl.service", "[Service]\nPrivateTmp=yes\nExecStart=/bin/true\n");
    snprintf(p, sizeof p, "%s/pl.service", r0);
    CHECK("plant name link", symlink(v, p) == 0);
    errno = 0;
    CHECK("name link refused", sys_make_dirs(&units[b], &x) < 0 && errno == ELOOP);
    snprintf(p, sizeof p, "%s/tmp", v);
    CHECK("no tmp in the target", access(p, F_OK) < 0);
    CHECK("target mode kept", lstat(v, &st) == 0 && (st.st_mode & 07777) == 0755);
    sys_remove_dirs(&units[b], 0);
    snprintf(p, sizeof p, "%s/pl.service", r0);
    CHECK("name link removed, not followed", lstat(p, &st) < 0 && access(f, F_OK) == 0);
    /* someone else's directory (the owner looked for is not the tests'): refused */
    snprintf(p, sizeof p, "%s/pf.service", r1);
    int c = fake_unit("pf.service", "[Service]\nPrivateTmp=yes\nExecStart=/bin/true\n");
    mkdir(p, 0700);
    sys_priv_owner = getuid() + 1;
    CHECK("foreign owner refused", priv_dir_ok(p, 0) < 0 && errno == EPERM);
    sys_priv_owner = getuid();
    /* (a directory others may write into, not sticky-allowed: refused) */
    chmod(p, 0777);
    errno = 0;
    CHECK("writable by others refused", sys_make_dirs(&units[c], &x) < 0 && errno == EPERM);
    CHECK("sticky tmp taken", priv_dir_ok(r0, 0) == 0);
    /* rm_tree on a tree with a link to a directory: the directory's content stays */
    char t[400];
    snprintf(t, sizeof t, "%s/tree", base);
    mkdir(t, 0755);
    snprintf(p, sizeof p, "%s/tree/sub", base);
    mkdir(p, 0755);
    snprintf(p, sizeof p, "%s/tree/sub/l", base);
    if (symlink(v, p)) {
    }
    rm_tree(t, 0);
    CHECK("rm_tree removed", lstat(t, &st) < 0);
    CHECK("rm_tree did not follow", access(f, F_OK) == 0);
    sys_priv_roots[0] = "/run/hydra-systemd/private-tmp";
    sys_priv_roots[1] = "/var/lib/hydra-systemd/private-var-tmp";
    sys_priv_owner = 0;
    reset_units();
}

int main(void) {
    sysmode = 1;
    test_no_reread = 1;
    char tmpl[] = "/tmp/w25s-sdsys.XXXXXX";
    char *d = mkdtemp(tmpl);
    snprintf(log_dir, sizeof log_dir, "%s", d ? d : "/tmp");
    snprintf(state_dir, sizeof state_dir, "%s", d ? d : "/tmp");
    snprintf(base_abs, sizeof base_abs, "%s/cg", d ? d : "/tmp");
    test_service_settings();
    test_socket_settings();
    test_classes();
    test_conditions();
    test_changes();
    test_dependencies();
    if (d)
        test_private_tmp(d);
    if (d) {
        char cmd[300];
        snprintf(cmd, sizeof cmd, "rm -rf %s", d);
        if (system(cmd)) {
        }
    }
    printf("sdsystem: %d passed, %d failed\n", pass, fail);
    return fail != 0;
}
