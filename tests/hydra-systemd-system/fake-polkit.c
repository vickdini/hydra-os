/* A fake org.freedesktop.PolicyKit1 for tests/hydra-systemd-system/inner.sh (wave 25,
 * 25-S review 1): answers CheckAuthorization with (bba{ss}): is_authorized from the first
 * word of the file ANSWER ("allow" or anything else: no), is_challenge false, no details.
 * Each call is logged to LOG as "ACTION unit=UNIT subject=UID -> allow|deny": UID is the
 * owner of the subject's system-bus-name (review 2: the caller's own name, not the
 * manager's; "bad" when the subject is no system-bus-name or its name has no owner).
 *   fake-polkit ANSWER LOG    (on the system bus; needs a bus policy that lets it own the name) */
#include <dbus/dbus.h>
#include <stdio.h>
#include <string.h>

static const char *answer_file, *log_file;

static DBusHandlerResult on_msg(DBusConnection *c, DBusMessage *m, void *data) {
    if (!dbus_message_is_method_call(m, "org.freedesktop.PolicyKit1.Authority", "CheckAuthorization"))
        return DBUS_HANDLER_RESULT_NOT_YET_HANDLED;
    const char *action = "?", *unit = "-", *kind = "", *name = NULL;
    DBusMessageIter it, det, de, sub, dict, ent, var;
    /* the subject: (s a{sv}), "system-bus-name" with {"name": <s>} */
    if (dbus_message_iter_init(m, &it) && dbus_message_iter_get_arg_type(&it) == DBUS_TYPE_STRUCT) {
        dbus_message_iter_recurse(&it, &sub);
        if (dbus_message_iter_get_arg_type(&sub) == DBUS_TYPE_STRING)
            dbus_message_iter_get_basic(&sub, &kind);
        if (dbus_message_iter_next(&sub) && dbus_message_iter_get_arg_type(&sub) == DBUS_TYPE_ARRAY) {
            dbus_message_iter_recurse(&sub, &dict);
            while (dbus_message_iter_get_arg_type(&dict) == DBUS_TYPE_DICT_ENTRY) {
                const char *k = NULL;
                dbus_message_iter_recurse(&dict, &ent);
                dbus_message_iter_get_basic(&ent, &k);
                if (k && !strcmp(k, "name") && dbus_message_iter_next(&ent)) {
                    dbus_message_iter_recurse(&ent, &var);
                    if (dbus_message_iter_get_arg_type(&var) == DBUS_TYPE_STRING)
                        dbus_message_iter_get_basic(&var, &name);
                }
                dbus_message_iter_next(&dict);
            }
        }
    }
    char subject[32] = "bad";
    if (!strcmp(kind, "system-bus-name") && name) {
        DBusError e;
        dbus_error_init(&e);
        unsigned long uid = dbus_bus_get_unix_user(c, name, &e);
        if (dbus_error_is_set(&e))
            dbus_error_free(&e);
        else
            snprintf(subject, sizeof subject, "%lu", uid);
    }
    if (dbus_message_iter_init(m, &it) && dbus_message_iter_next(&it) && dbus_message_iter_get_arg_type(&it) == DBUS_TYPE_STRING) {
        dbus_message_iter_get_basic(&it, &action);
        if (dbus_message_iter_next(&it) && dbus_message_iter_get_arg_type(&it) == DBUS_TYPE_ARRAY) {
            dbus_message_iter_recurse(&it, &det);
            while (dbus_message_iter_get_arg_type(&det) == DBUS_TYPE_DICT_ENTRY) {
                const char *k = NULL, *v = NULL;
                dbus_message_iter_recurse(&det, &de);
                dbus_message_iter_get_basic(&de, &k);
                if (dbus_message_iter_next(&de))
                    dbus_message_iter_get_basic(&de, &v);
                if (k && v && !strcmp(k, "unit"))
                    unit = v;
                dbus_message_iter_next(&det);
            }
        }
    }
    char word[32] = "";
    FILE *f = fopen(answer_file, "r");
    if (f) {
        if (fscanf(f, "%31s", word) != 1)
            word[0] = 0;
        fclose(f);
    }
    dbus_bool_t yes = !strcmp(word, "allow") && strcmp(subject, "bad"), no = FALSE;
    f = fopen(log_file, "a");
    if (f) {
        fprintf(f, "%s unit=%s subject=%s -> %s\n", action, unit, subject, yes ? "allow" : "deny");
        fclose(f);
    }
    DBusMessage *r = dbus_message_new_method_return(m);
    DBusMessageIter ri, st, d;
    dbus_message_iter_init_append(r, &ri);
    dbus_message_iter_open_container(&ri, DBUS_TYPE_STRUCT, NULL, &st);
    dbus_message_iter_append_basic(&st, DBUS_TYPE_BOOLEAN, &yes);
    dbus_message_iter_append_basic(&st, DBUS_TYPE_BOOLEAN, &no);
    dbus_message_iter_open_container(&st, DBUS_TYPE_ARRAY, "{ss}", &d);
    dbus_message_iter_close_container(&st, &d);
    dbus_message_iter_close_container(&ri, &st);
    dbus_connection_send(c, r, NULL);
    dbus_message_unref(r);
    return DBUS_HANDLER_RESULT_HANDLED;
}

int main(int argc, char **argv) {
    if (argc != 3)
        return 2;
    answer_file = argv[1];
    log_file = argv[2];
    DBusError e;
    dbus_error_init(&e);
    DBusConnection *c = dbus_bus_get(DBUS_BUS_SYSTEM, &e);
    if (!c) {
        fprintf(stderr, "fake-polkit: %s\n", e.message);
        return 1;
    }
    if (dbus_bus_request_name(c, "org.freedesktop.PolicyKit1", DBUS_NAME_FLAG_DO_NOT_QUEUE, &e) != DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER) {
        fprintf(stderr, "fake-polkit: name not taken: %s\n", dbus_error_is_set(&e) ? e.message : "in use");
        return 1;
    }
    dbus_connection_add_filter(c, on_msg, NULL, NULL);
    while (dbus_connection_read_write_dispatch(c, -1))
        ;
    return 0;
}
