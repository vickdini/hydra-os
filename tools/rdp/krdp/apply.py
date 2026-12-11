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
VERSION = "6.6.4-0ubuntu1hydra2"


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
         "            auto eisWatcher = new QDBusPendingCallWatcher(d->remoteInterface->ConnectToEIS(d->sessionPath, QVariantMap{}), this);\n"
         "            connect(eisWatcher, &QDBusPendingCallWatcher::finished, this, [this](QDBusPendingCallWatcher *eisWatcher) {\n"
         "                eisWatcher->deleteLater();\n"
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
         "                connect(connection.get(), &EiConnection::error, this, &PortalSession::error);\n"
         "                d->eiConnection = std::move(connection);\n"
         "            });\n"
         "        } else {\n            qCWarning(KRDP) << \"Could not open pipewire remote\";\n"),
    ])
    # Windows' client may send the user name as DOMAIN\\user or .\\user (KRdp 6.8, d6b12bf5)
    edit(os.path.join(src, "src", "RdpConnection.cpp"), [
        ("    const QString username = QString::fromLatin1(freerdp_settings_get_string(settings, FreeRDP_Username));\n",
         "    const QString username = QString::fromLatin1(freerdp_settings_get_string(settings, FreeRDP_Username)).section(QLatin1Char('\\\\'), -1);\n"),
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
             "  * Strip a DOMAIN\\ or .\\ prefix from the user name (upstream d6b12bf5).\n\n"
             " -- Hydra OS <hydra@localhost>  Fri, 11 Dec 2026 20:00:00 +0100\n\n")
    with open(os.path.join(src, "debian", "changelog"), "w", encoding="utf-8") as f:
        f.write(entry + old)
    print("applied:", VERSION)


if __name__ == "__main__":
    main()
