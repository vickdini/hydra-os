/* For tests/hydra-nm/security.sh (wave 23, 23-N, review 2, L-8): N calls of
 * Device.Wireless.RequestScan on DEVICE-PATH sent at once from one bus connection (one
 * sender), then all answers awaited. Prints "ok A toomany B other C".
 *   flood DEVICE-PATH N */
#include <dbus/dbus.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 3)
        return 2;
    int n = atoi(argv[2]);
    if (n < 1 || n > 256)
        return 2;
    DBusError err;
    dbus_error_init(&err);
    DBusConnection *c = dbus_bus_get(DBUS_BUS_SYSTEM, &err);
    if (!c) {
        fprintf(stderr, "flood: %s\n", err.message);
        return 1;
    }
    DBusPendingCall *pc[256];
    for (int i = 0; i < n; i++) {
        DBusMessage *q = dbus_message_new_method_call("org.freedesktop.NetworkManager", argv[1],
                                                      "org.freedesktop.NetworkManager.Device.Wireless", "RequestScan");
        DBusMessageIter it, a;
        dbus_message_iter_init_append(q, &it);
        dbus_message_iter_open_container(&it, DBUS_TYPE_ARRAY, "{sv}", &a);
        dbus_message_iter_close_container(&it, &a);
        if (!dbus_connection_send_with_reply(c, q, &pc[i], 25000) || !pc[i])
            return 1;
        dbus_message_unref(q);
    }
    dbus_connection_flush(c);
    int ok = 0, many = 0, other = 0;
    for (int i = 0; i < n; i++) {
        dbus_pending_call_block(pc[i]);
        DBusMessage *r = dbus_pending_call_steal_reply(pc[i]);
        if (r && dbus_message_get_type(r) == DBUS_MESSAGE_TYPE_METHOD_RETURN)
            ok++;
        else {
            const char *text = NULL;
            if (r)
                dbus_message_get_args(r, NULL, DBUS_TYPE_STRING, &text, DBUS_TYPE_INVALID);
            if (text && strstr(text, "Too many"))
                many++;
            else {
                other++;
                fprintf(stderr, "flood: %s\n", text ? text : "no answer");
            }
        }
        if (r)
            dbus_message_unref(r);
        dbus_pending_call_unref(pc[i]);
    }
    printf("ok %d toomany %d other %d\n", ok, many, other);
    return 0;
}
