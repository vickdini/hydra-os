/* A secret agent for tests/hydra-nm/security.sh (wave 23, 23-N, review 1): registers with
 * hydra-nm as IDENT, answers GetSecrets with PSK (or with a wrongly typed answer when PSK is
 * "BADTYPE") and writes one line per call to LOG: "GET <connection path>", "SAVE <psk>",
 * "CANCEL", "DELETE". It prints "registered" once hydra-nm took it, then "name" and its
 * unique bus name. Runs until killed.
 *   agent IDENT PSK LOG */
#include <dbus/dbus.h>
#include <stdio.h>
#include <string.h>

static FILE *lg;

static void note(const char *a, const char *b) {
    fprintf(lg, "%s%s%s\n", a, b ? " " : "", b ? b : "");
    fflush(lg);
}

/* the psk of a SaveSecrets call's a{sa{sv}} (or "?") */
static const char *saved_psk(DBusMessage *m) {
    DBusMessageIter it, top, e, d, pe, v;
    if (!dbus_message_has_signature(m, "a{sa{sv}}o") || !dbus_message_iter_init(m, &it))
        return "?";
    dbus_message_iter_recurse(&it, &top);
    while (dbus_message_iter_get_arg_type(&top) == DBUS_TYPE_DICT_ENTRY) {
        dbus_message_iter_recurse(&top, &e);
        dbus_message_iter_next(&e);
        dbus_message_iter_recurse(&e, &d);
        while (dbus_message_iter_get_arg_type(&d) == DBUS_TYPE_DICT_ENTRY) {
            const char *k, *s;
            dbus_message_iter_recurse(&d, &pe);
            dbus_message_iter_get_basic(&pe, &k);
            dbus_message_iter_next(&pe);
            dbus_message_iter_recurse(&pe, &v);
            if (!strcmp(k, "psk") && dbus_message_iter_get_arg_type(&v) == DBUS_TYPE_STRING) {
                dbus_message_iter_get_basic(&v, &s);
                return s;
            }
            dbus_message_iter_next(&d);
        }
        dbus_message_iter_next(&top);
    }
    return "?";
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "usage: agent IDENT PSK LOG\n");
        return 2;
    }
    const char *ident = argv[1], *psk = argv[2];
    lg = fopen(argv[3], "a");
    if (!lg)
        return 1;
    DBusError err;
    dbus_error_init(&err);
    DBusConnection *c = dbus_bus_get(DBUS_BUS_SYSTEM, &err);
    if (!c) {
        fprintf(stderr, "agent: %s\n", err.message);
        return 1;
    }
    DBusMessage *q = dbus_message_new_method_call("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager/AgentManager",
                                                  "org.freedesktop.NetworkManager.AgentManager", "RegisterWithCapabilities");
    dbus_uint32_t caps = 0;
    dbus_message_append_args(q, DBUS_TYPE_STRING, &ident, DBUS_TYPE_UINT32, &caps, DBUS_TYPE_INVALID);
    DBusMessage *r = dbus_connection_send_with_reply_and_block(c, q, 5000, &err);
    dbus_message_unref(q);
    if (!r) {
        fprintf(stderr, "agent: register: %s\n", err.message);
        return 1;
    }
    dbus_message_unref(r);
    printf("registered\nname %s\n", dbus_bus_get_unique_name(c));
    fflush(stdout);
    for (;;) {
        if (!dbus_connection_read_write(c, -1))
            return 0;
        DBusMessage *m;
        while ((m = dbus_connection_pop_message(c))) {
            if (dbus_message_get_type(m) != DBUS_MESSAGE_TYPE_METHOD_CALL) {
                dbus_message_unref(m);
                continue;
            }
            const char *mem = dbus_message_get_member(m);
            DBusMessage *a = NULL;
            if (!strcmp(mem, "GetSecrets")) {
                DBusMessageIter it, x;
                const char *path = "?";
                if (dbus_message_iter_init(m, &it) && dbus_message_iter_next(&it) && dbus_message_iter_get_arg_type(&it) == DBUS_TYPE_OBJECT_PATH)
                    dbus_message_iter_get_basic(&it, &path);
                note("GET", path);
                a = dbus_message_new_method_return(m);
                dbus_message_iter_init_append(a, &it);
                if (!strcmp(psk, "BADTYPE")) {
                    /* a{ss} where a{sa{sv}} belongs */
                    DBusMessageIter e;
                    const char *k = "802-11-wireless-security", *val = "x";
                    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{ss}", &x);
                    dbus_message_iter_open_container(&x, DBUS_TYPE_DICT_ENTRY, NULL, &e);
                    dbus_message_iter_append_basic(&e, DBUS_TYPE_STRING, &k);
                    dbus_message_iter_append_basic(&e, DBUS_TYPE_STRING, &val);
                    dbus_message_iter_close_container(&x, &e);
                    dbus_message_iter_close_container(&it, &x);
                } else {
                    DBusMessageIter e, d, pe, v;
                    const char *k = "802-11-wireless-security", *pk = "psk";
                    dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sa{sv}}", &x);
                    dbus_message_iter_open_container(&x, DBUS_TYPE_DICT_ENTRY, NULL, &e);
                    dbus_message_iter_append_basic(&e, DBUS_TYPE_STRING, &k);
                    dbus_message_iter_open_container(&e, DBUS_TYPE_ARRAY, "{sv}", &d);
                    dbus_message_iter_open_container(&d, DBUS_TYPE_DICT_ENTRY, NULL, &pe);
                    dbus_message_iter_append_basic(&pe, DBUS_TYPE_STRING, &pk);
                    dbus_message_iter_open_container(&pe, DBUS_TYPE_VARIANT, "s", &v);
                    dbus_message_iter_append_basic(&v, DBUS_TYPE_STRING, &psk);
                    dbus_message_iter_close_container(&pe, &v);
                    dbus_message_iter_close_container(&d, &pe);
                    dbus_message_iter_close_container(&e, &d);
                    dbus_message_iter_close_container(&x, &e);
                    dbus_message_iter_close_container(&it, &x);
                }
            } else if (!strcmp(mem, "SaveSecrets")) {
                note("SAVE", saved_psk(m));
                a = dbus_message_new_method_return(m);
            } else if (!strcmp(mem, "CancelGetSecrets") || !strcmp(mem, "DeleteSecrets")) {
                note(!strcmp(mem, "CancelGetSecrets") ? "CANCEL" : "DELETE", NULL);
                a = dbus_message_new_method_return(m);
            } else
                a = dbus_message_new_error(m, DBUS_ERROR_UNKNOWN_METHOD, "no");
            if (a && !dbus_message_get_no_reply(m))
                dbus_connection_send(c, a, NULL);
            if (a)
                dbus_message_unref(a);
            dbus_message_unref(m);
        }
    }
}
