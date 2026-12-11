#!/usr/bin/env python3
"""Applies Hydra's libei input backport to a KRdp 6.6.4 source tree (Ubuntu's krdp_6.6.4).

    python3 apply.py KRDP_SOURCE_DIR

Copies EiConnection.{h,cpp} next to it into src/ and edits CMakeLists.txt, src/CMakeLists.txt,
src/PortalSession.cpp, debian/control and debian/changelog. Fails loudly when the tree is not
what it expects (another KRdp version).
"""
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VERSION = "6.6.4-0ubuntu1hydra4"


def edit(path, pairs):
    with open(path, encoding="utf-8") as f:
        s = f.read()
    for old, new in pairs:
        if s.count(old) != 1:
            sys.exit(f"apply.py: {path}: expected exactly one {old[:60]!r}")
        s = s.replace(old, new)
    with open(path, "w", encoding="utf-8") as f:
        f.write(s)


def main():
    src = sys.argv[1]
    if os.path.exists(os.path.join(src, "src", "EiConnection.cpp")):
        sys.exit("apply.py: already applied")
    for name in ("EiConnection.h", "EiConnection.cpp"):
        shutil.copy(os.path.join(HERE, name), os.path.join(src, "src", name))

    edit(os.path.join(src, "CMakeLists.txt"), [
        ("find_package(PAM REQUIRED)\n",
         "find_package(PAM REQUIRED)\n\n"
         "# Hydra: input through libei (backport of KRdp 6.8's \"Port to libei for input\")\n"
         "find_package(PkgConfig REQUIRED)\n"
         "pkg_check_modules(Libei REQUIRED IMPORTED_TARGET libei-1.0>=1.5)\n"),
    ])
    edit(os.path.join(src, "src", "CMakeLists.txt"), [
        ("    Clipboard.h\n", "    Clipboard.h\n    EiConnection.cpp\n    EiConnection.h\n"),
        ("    K::KPipeWireRecord\n", "    K::KPipeWireRecord\n    PkgConfig::Libei\n"),
    ])
    edit(os.path.join(src, "src", "PortalSession.cpp"), [
        ('#include "PortalSession_p.h"\n', '#include "EiConnection.h"\n#include "PortalSession_p.h"\n'),
        ("    QDBusObjectPath sessionPath;\n};",
         "    QDBusObjectPath sessionPath;\n"
         "    // Hydra: input through libei when the portal offers it (events stay in order)\n"
         "    QString mappingId;\n"
         "    std::unique_ptr<EiConnection> eiConnection;\n"
         "    // (while ConnectToEIS is pending, input is dropped: a key pressed through the portal\n"
         "    // and released through libei would stay down)\n"
         "    bool eisPending = false;\n"
         "    // (the session has ended: a late ConnectToEIS reply is not used)\n"
         "    bool closed = false;\n"
         "};"),
        # Keys still down are released through libei; the portal calls only without it
        ("    // Make sure to clear any modifier keys that were pressed when the session closed, otherwise\n",
         "    const bool usedEi = d->eiConnection != nullptr;\n"
         "    d->eiConnection.reset();\n\n"
         "    // Make sure to clear any modifier keys that were pressed when the session closed, otherwise\n"),
        ("    for (auto keycode : {KEY_LEFTCTRL, KEY_RIGHTCTRL, KEY_LEFTSHIFT, KEY_RIGHTSHIFT, KEY_LEFTALT, KEY_RIGHTALT, KEY_LEFTMETA, KEY_RIGHTMETA}) {\n",
         "    for (auto keycode : {KEY_LEFTCTRL, KEY_RIGHTCTRL, KEY_LEFTSHIFT, KEY_RIGHTSHIFT, KEY_LEFTALT, KEY_RIGHTALT, KEY_LEFTMETA, KEY_RIGHTMETA}) {\n"
         "        if (usedEi) {\n"
         "            break;\n"
         "        }\n"),
        ("        return;\n    }\n\n    switch (event->type()) {\n",
         "        return;\n    }\n\n"
         "    if (d->eisPending) {\n"
         "        return;\n"
         "    }\n"
         "    if (d->eiConnection && d->eiConnection->sendEvent(event, size(), QSizeF(logicalSize()), d->mappingId)) {\n"
         "        return;\n"
         "    }\n\n"
         "    switch (event->type()) {\n"),
        ("            setLogicalSize(qdbus_cast<QSize>(stream.map.value(u\"size\"_s)));\n",
         "            setLogicalSize(qdbus_cast<QSize>(stream.map.value(u\"size\"_s)));\n"
         "            d->mappingId = stream.map.value(u\"mapping_id\"_s).toString();\n"),
        ("            setStarted(true);\n        } else {\n            qCWarning(KRDP) << \"Could not open pipewire remote\";\n",
         "            setStarted(true);\n\n"
         "            // Hydra: input through libei; without it, the portal's Notify calls as before\n"
         "            d->eisPending = true;\n"
         "            connect(this, &PortalSession::error, this, [this] {\n"
         "                d->closed = true;\n"
         "                d->eisPending = false;\n"
         "            });\n"
         "            auto eisWatcher = new QDBusPendingCallWatcher(d->remoteInterface->ConnectToEIS(d->sessionPath, QVariantMap{}), this);\n"
         "            connect(eisWatcher, &QDBusPendingCallWatcher::finished, this, [this](QDBusPendingCallWatcher *eisWatcher) {\n"
         "                eisWatcher->deleteLater();\n"
         "                d->eisPending = false;\n"
         "                if (d->closed) {\n"
         "                    return;\n"
         "                }\n"
         "                const QDBusPendingReply<QDBusUnixFileDescriptor> eisReply = *eisWatcher;\n"
         "                if (eisReply.isError()) {\n"
         "                    qCWarning(KRDP) << \"No libei input, using the portal's calls:\" << eisReply.error().message();\n"
         "                    return;\n"
         "                }\n"
         "                auto connection = std::make_unique<EiConnection>(eisReply.value().takeFileDescriptor(), this);\n"
         "                if (!connection->isValid()) {\n"
         "                    qCWarning(KRDP) << \"No libei input, using the portal's calls\";\n"
         "                    return;\n"
         "                }\n"
         "                // (queued: whoever handles the error may delete this session)\n"
         "                connect(connection.get(), &EiConnection::error, this, &PortalSession::error, Qt::QueuedConnection);\n"
         "                d->eiConnection = std::move(connection);\n"
         "            });\n"
         "        } else {\n            qCWarning(KRDP) << \"Could not open pipewire remote\";\n"),
    ])
    # Windows' client may send the user name as DOMAIN\\user or .\\user (KRdp 6.8, d6b12bf5)
    edit(os.path.join(src, "src", "RdpConnection.cpp"), [
        ("    const QString username = QString::fromLatin1(freerdp_settings_get_string(settings, FreeRDP_Username));\n",
         "    const QString username = QString::fromLatin1(freerdp_settings_get_string(settings, FreeRDP_Username)).section(QLatin1Char('\\\\'), -1);\n"),
    ])
    # Only the owner of the desktop may log in with a password (KRdp's own check, which must be
    # there), PAM is told the user name at the start and must still name the same user at the
    # end, and its handle is freed (KRdp 6.6 never calls pam_end)
    edit(os.path.join(src, "src", "PortalSession.cpp"), [
        ("void PortalSession::onSessionClosed()\n{\n",
         "void PortalSession::onSessionClosed()\n{\n"
         "    d->closed = true;\n"
         "    d->eisPending = false;\n"),
    ])
    edit(os.path.join(src, "src", "RdpConnection.cpp"), [
        ("#include <security/pam_appl.h>\n", "#include <security/pam_appl.h>\n\n#include <QScopeGuard>\n"),
        ("    pam_status = pam_start(\"login\", 0, &info.pamc, &info.handle);\n",
         "    pam_status = pam_start(\"login\", info.appdata.user.constData(), &info.pamc, &info.handle);\n"),
        ("        qWarning() << \"pam_start failure:\" << pam_strerror(info.handle, pam_status);\n        return -1;\n    }\n",
         "        qWarning() << \"pam_start failure:\" << pam_strerror(info.handle, pam_status);\n        return -1;\n    }\n"
         "    auto pamEnd = qScopeGuard([&info, &pam_status] {\n"
         "        pam_end(info.handle, pam_status);\n"
         "    });\n"),
        ("    return 1;\n}\n\n/**\n * FreeRDP callback for the capabilities event.",
         "    const void *pamUser = nullptr;\n"
         "    if (pam_get_item(info.handle, PAM_USER, &pamUser) != PAM_SUCCESS || !pamUser\n"
         "        || QByteArray(static_cast<const char *>(pamUser)) != info.appdata.user) {\n"
         "        qWarning() << \"PAM authenticated another user than\" << user;\n"
         "        pam_status = PAM_AUTH_ERR;\n"
         "        return -1;\n"
         "    }\n\n"
         "    return 1;\n}\n\n/**\n * FreeRDP callback for the capabilities event."),
        ("        if (username == KUser().loginName() && pamAuthenticate(username, password) >= 0) {\n",
         "        // (Hydra: the owner of this desktop only; another account's password does not do)\n"
         "        if (!username.isEmpty() && username == KUser().loginName() && pamAuthenticate(username, password) >= 0) {\n"),
    ])
    edit(os.path.join(src, "debian", "control"), [
        ("Build-Depends: ", "Build-Depends: libei-dev (>= 1.5),\n               "),
    ])
    with open(os.path.join(src, "debian", "changelog"), encoding="utf-8") as f:
        old = f.read()
    entry = (f"krdp ({VERSION}) resolute; urgency=medium\n\n"
             "  * Hydra OS: input through libei (backport of upstream 28d5ddb3 \"Port to libei\n"
             "    for input\" to 6.6 and libei 1.5): xdg-desktop-portal reorders the\n"
             "    NotifyKeyboardKeycode calls under load (keys typed out of order).\n"
             "  * Strip a DOMAIN\\ or .\\ prefix from the user name (upstream d6b12bf5).\n"
             "  * PAM: the user name given to pam_start and checked again after\n"
             "    authentication; pam_end.\n"
             "  * A ConnectToEIS reply after the session ended is not used.\n\n"
             " -- Hydra OS <hydra@localhost>  Fri, 11 Dec 2026 20:00:00 +0100\n\n")
    with open(os.path.join(src, "debian", "changelog"), "w", encoding="utf-8") as f:
        f.write(entry + old)
    print("applied:", VERSION)


if __name__ == "__main__":
    main()
