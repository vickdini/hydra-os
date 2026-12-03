#!/bin/bash
# Installs the FreeBSD 15.1 root (made by make-freebsd-root.sh) as /freebsd inside the pool's
# Ubuntu root (wave 12, Group FK; decision 42). Run INSIDE the Ubuntu root, as root:
#
#   install-freebsd-root.sh [TARBALL-OR-URL [SHA256-FILE-OR-URL]]
#
# - TARBALL-OR-URL: a local path or an http(s) URL of freebsd-root-15.1.tar.xz
#   (default /var/tmp/freebsd-root-15.1.tar.xz). The checksum file defaults to the same name
#   plus .sha256; it is checked before anything is unpacked.
# - The root lands in /freebsd of the Ubuntu root (the pool's /ubuntu/freebsd). Ubuntu
#   programs reach it as /freebsd; hydra-shell's `freebsd` command runs programs there
#   (`linux chroot /ubuntu/freebsd ...`, or `/freebsd` of the pool if that exists).
#   Why there: the Ubuntu root cannot see the pool's own root, so a root "next to /ubuntu"
#   could not be installed or entered from the Ubuntu side.
# - Idempotent: a second run with the same tarball only checks it and refreshes the wrapper.
#   A different tarball replaces the old root (unpacked beside it first, then swapped).
# - Also installs /usr/local/bin/freebsd: `freebsd PROGRAM [ARGS]` runs a FreeBSD program in
#   that root (root: chroot; other users: bubblewrap as themselves, with the desktop session's
#   sockets, home and variables; wave 13, Group FG). It also clears every set-uid/set-gid bit in
#   the root (on every run) and removes the first wave 13 try's sudoers rule.
# - The last line is FREEBSD-ROOT-OK on success, FREEBSD-ROOT-FAILED: <why> otherwise.
set -u
SRC=${1:-/var/tmp/freebsd-root-15.1.tar.xz}
SUM=${2:-$SRC.sha256}
TARGET=${FREEBSD_TARGET-/freebsd}   # (set but empty: refused below)
WORK=/var/tmp/hydra-freebsd
fail() { echo "FREEBSD-ROOT-FAILED: $*"; exit 1; }
[ "$(id -u)" = 0 ] || fail "run as root"
# The target gets replaced and removed: an absolute path below / with a name of its own
case "$TARGET" in
/*/*|/??*) ;;
*) fail "FREEBSD_TARGET '$TARGET' is not a safe absolute path" ;;
esac
TARGET=${TARGET%/}
[ "$TARGET" != / ] && [ ${#TARGET} -ge 4 ] || fail "FREEBSD_TARGET '$TARGET' is too short"
mkdir -p "$WORK" || fail "cannot create $WORK"

fetch() { # SRC DEST
    case "$1" in
    http://*|https://*)
        if command -v curl >/dev/null; then curl -fsS -o "$2" "$1"; else wget -q -O "$2" "$1"; fi ;;
    *) [ "$1" = "$2" ] || cp "$1" "$2" ;;
    esac
}

TAR=$WORK/freebsd-root.tar.xz
case "$SRC" in
http://*|https://*) echo "fetching $SRC"; fetch "$SRC" "$TAR" || fail "cannot fetch $SRC" ;;
*) [ -f "$SRC" ] || fail "no tarball at $SRC"; TAR=$SRC ;;
esac
fetch "$SUM" "$WORK/sum" || fail "cannot fetch $SUM"
WANT=$(awk '{print tolower($1); exit}' "$WORK/sum")
[ ${#WANT} = 64 ] || fail "no SHA-256 in $SUM"
echo "checking SHA-256"
HAVE=$(sha256sum "$TAR" | awk '{print tolower($1)}')
[ "$HAVE" = "$WANT" ] || fail "checksum mismatch ($HAVE, want $WANT)"

STAMP=$TARGET/.hydra-installed
if [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$WANT" ] && [ -x "$TARGET/libexec/ld-elf.so.1" ]; then
    echo "already installed: $TARGET ($WANT)"
else
    NEW=$TARGET.new
    rm -rf "$NEW"
    mkdir -p "$NEW" || fail "cannot create $NEW"
    echo "unpacking into $NEW"
    xz -dc "$TAR" | tar --numeric-owner -xpf - -C "$NEW" || fail "unpacking failed"
    [ -x "$NEW/libexec/ld-elf.so.1" ] && [ -x "$NEW/bin/sh" ] || fail "the tarball has no FreeBSD root"
    # wave13 GFG: no set-id programs, before the root is visible as $TARGET (see below)
    find "$NEW" -xdev -type f -perm /6000 -exec chmod ug-s {} + 2>/dev/null
    echo "$WANT" > "$NEW/.hydra-installed"
    if [ -e "$TARGET" ]; then
        rm -rf "$TARGET.old"
        mv "$TARGET" "$TARGET.old" || fail "cannot move the old root away"
    fi
    mv "$NEW" "$TARGET" || fail "cannot put the new root in place"
    rm -rf "$TARGET.old"
fi
# What FreeBSD programs expect to find (devfs, a writable /tmp; the kernel fills /dev when a
# program starts there through hydra-shell)
mkdir -p "$TARGET/dev" "$TARGET/tmp" "$TARGET/var/tmp" "$TARGET/proc"
# wave13 GFG: while this runs, nobody else may create anything in the root's world-writable
# directories (no symbolic link swapped in under a path root then changes); 1777 again at the end
for d in "$TARGET/tmp" "$TARGET/var/tmp"; do
    [ -L "$d" ] && fail "$d is a symbolic link"
    chown -h root:0 "$d"; chmod 0700 "$d"
done
trap 'chmod 1777 "$TARGET/tmp" "$TARGET/var/tmp" 2>/dev/null' EXIT
for f in resolv.conf hosts; do
    [ -f "/etc/$f" ] && { rm -f "$TARGET/etc/$f"; cp -L "/etc/$f" "$TARGET/etc/$f"; }
done
# The basic device nodes (Linux numbers, as Hydra's kernel routes them; FreeBSD's devfs
# would make its own)
mkdir -p "$TARGET/dev/pts"
for d in null zero full random urandom tty console ptmx; do
    [ -e "/dev/$d" ] && { rm -f "$TARGET/dev/$d"; cp -a "/dev/$d" "$TARGET/dev/$d"; }
done
# wave13 GFG: the DRM device (FreeBSD's Mesa and libdrm open /dev/dri/card0; display-server
# answers FreeBSD's ioctl encoding)
if [ -d /dev/dri ]; then
    mkdir -p "$TARGET/dev/dri"
    for d in /dev/dri/card* /dev/dri/renderD*; do
        [ -c "$d" ] && { rm -f "$TARGET$d"; cp -a "$d" "$TARGET$d"; }
    done
fi
[ -e "$TARGET/dev/stdin" ] || [ -L "$TARGET/dev/stdin" ] || ln -s /proc/self/fd/0 "$TARGET/dev/stdin"
[ -e "$TARGET/dev/stdout" ] || [ -L "$TARGET/dev/stdout" ] || ln -s /proc/self/fd/1 "$TARGET/dev/stdout"
[ -e "$TARGET/dev/stderr" ] || [ -L "$TARGET/dev/stderr" ] || ln -s /proc/self/fd/2 "$TARGET/dev/stderr"
[ -e "$TARGET/dev/fd" ] || [ -L "$TARGET/dev/fd" ] || ln -s /proc/self/fd "$TARGET/dev/fd"

mkdir -p /usr/local/bin
# wave13 GFG: no set-user-id or set-group-id programs in the FreeBSD root. The root is
# unpacked as root with the modes kept (su, login, passwd, ... are set-uid root, and FreeBSD's
# root account has no password): a program run there as a user must not be able to become
# root. Done on every run, so rerunning the installer cleans an installed root too (and
# what `pkg install` added since).
find "$TARGET" -xdev -type f -perm /6000 -exec chmod ug-s {} + 2>/dev/null
echo "set-id bits left in $TARGET: $(find "$TARGET" -xdev -type f -perm /6000 2>/dev/null | wc -l)"
# (pkg run later as root: the wrapper's root path clears set-id bits after every pkg run;
# a nosuid bind of the root itself is not possible: Hydra refuses binds in the initial
# mount namespace)
# The mount points the wrapper binds onto, made here by root (never by the wrapper): a
# directory a user made or replaced (or a symbolic link) is put right
for d in "$TARGET/run" "$TARGET/home"; do
    [ -L "$d" ] && rm -f "$d"
    [ -d "$d" ] || mkdir "$d"
    chown -h root:0 "$d"; chmod 755 "$d"
done
# (/tmp is 0700 now: nothing can be swapped in between these steps)
X="$TARGET/tmp/.X11-unix"
if [ -L "$X" ] || { [ -e "$X" ] && [ "$(stat -c %u:%a "$X")" != 0:1777 ]; }; then rm -rf "$X"; fi
[ -d "$X" ] || mkdir -m 1777 "$X"
chmod 1777 "$TARGET/tmp" "$TARGET/var/tmp"
# The wave 13 (first try) password-less sudo rule is gone: nothing runs as root any more
rm -f /etc/sudoers.d/hydra-freebsd /etc/sudoers.d/hydra-freebsd.new
# wave13 GFG: the wrapper. Root (hydra-shell, the tests) gets a plain chroot. Any other user
# never gets root: bubblewrap (as Flatpak uses it on Hydra) makes a user and mount namespace
# as the caller, binds the FreeBSD root as / (nosuid; bubblewrap also sets no_new_privs, so
# no set-id program could raise privileges either), and binds the caller's own session
# directory /run/user/UID (Wayland's wayland-0, the D-Bus session bus, PipeWire),
# /tmp/.X11-unix and the caller's home into it. lx-ipc finds a Unix socket by its node, which
# a bind shows unchanged, so a FreeBSD client reaches KWin's own socket.
cat > /usr/local/bin/freebsd <<'EOF'
#!/bin/sh
# Runs a FreeBSD program in the FreeBSD root (@TARGET@): freebsd PROGRAM [ARGS]
# (installed by Hydra's install-freebsd-root.sh). A name without a slash is looked up in the
# root's /bin, /usr/bin, /sbin, /usr/sbin, /usr/local/bin and /usr/local/sbin; no program
# starts the root's /bin/sh.
# As root: chroot. As any other user: bubblewrap, as that user, with the desktop session
# (/run/user/UID, /tmp/.X11-unix, the home directory, and the session's variables:
# WAYLAND_DISPLAY, DISPLAY, DBUS_SESSION_BUS_ADDRESS, XDG_*, QT_*, the locale), so FreeBSD
# Wayland/X11 programs show on the desktop. Nothing here runs with more rights than the
# caller has.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
R=@TARGET@
[ $# -gt 0 ] || set -- /bin/sh
case "$1" in
*/*) ;;
*) for d in /bin /usr/bin /sbin /usr/sbin /usr/local/bin /usr/local/sbin /rescue; do
       if [ -x "$R$d/$1" ]; then p="$d/$1"; shift; set -- "$p" "$@"; break; fi
   done ;;
esac
U=$(id -u)
if [ "$U" = 0 ]; then
    case "${1##*/}" in
    pkg|pkg-static)
        # (packages may bring set-id programs: cleared after every pkg run; /tmp and
        # /var/tmp, where users write, are not walked)
        chroot "$R" "$@"; rc=$?
        find "$R" -xdev \( -path "$R/tmp" -o -path "$R/var/tmp" \) -prune -o -type f -perm /6000 -exec chmod ug-s {} + 2>/dev/null
        exit $rc ;;
    esac
    # wave13 GFW: FreeBSD's Wine keeps a prefix of its own (never the Linux Wine's ~/.wine);
    # set for Wine's own programs only
    case "${1##*/}" in
    wine*) [ -n "${WINEPREFIX-}" ] || { WINEPREFIX=${HOME:-/root}/.wine-freebsd; export WINEPREFIX; } ;;
    esac
    exec chroot "$R" "$@"
fi
if [ ! -x /usr/bin/bwrap ]; then
    echo "freebsd: needs bubblewrap (/usr/bin/bwrap) to run as a user" >&2
    exit 126
fi
G=$(id -g)
KEEP="WAYLAND_DISPLAY DISPLAY XAUTHORITY DBUS_SESSION_BUS_ADDRESS XDG_SESSION_TYPE XDG_CURRENT_DESKTOP XDG_SESSION_DESKTOP QT_QPA_PLATFORM QT_SCALE_FACTOR QT_DEBUG_PLUGINS QT_LOGGING_RULES LIBGL_ALWAYS_SOFTWARE GALLIUM_DRIVER MESA_LOADER_DRIVER_OVERRIDE EGL_PLATFORM EGL_LOG_LEVEL LIBGL_DEBUG WAYLAND_DEBUG LANG LC_ALL TERM COLORTERM"
# wave13 GFW: Wine's own variables (WINEPREFIX is handled below)
KEEP="$KEEP WINEDEBUG WINEDLLOVERRIDES WINEARCH WINEESYNC WINEFSYNC WINE_LARGE_ADDRESS_AWARE"
# The program's environment (in front of the program, as env(1) arguments)
for v in $KEEP; do
    eval "x=\${$v-}"
    [ -n "$x" ] && set -- "$v=$x" "$@"
done
N=$(id -un 2>/dev/null || echo "$U")
H=${HOME:-/tmp}
RUN=/run/user/$U
BRUN=""
if [ -d "$RUN" ] && [ ! -L "$RUN" ] && [ "$(stat -c %u "$RUN")" = "$U" ]; then
    set -- "XDG_RUNTIME_DIR=$RUN" "$@"
    BRUN=1
fi
# /tmp/.X11-unix only as the system makes it: root's, sticky, world-writable
BX=""
[ -d /tmp/.X11-unix ] && [ ! -L /tmp/.X11-unix ] && [ "$(stat -c %u:%a /tmp/.X11-unix)" = 0:1777 ] && [ ! -L "$R/tmp/.X11-unix" ] && BX=1
# The home directory: the caller's own, at its own path (under a fresh /home); else /tmp
# (also for a path with a space: bubblewrap cannot find such a mount in Hydra's mount table)
BH=""
case "$H" in
*" "*) H=/tmp ;;
/home/*) if [ -d "$H" ] && [ ! -L "$H" ] && [ ! -L "$R/home" ] && [ "$(stat -c %u "$H")" = "$U" ]; then BH=1; else H=/tmp; fi ;;
*) H=/tmp ;;
esac
case "$H" in *[!A-Za-z0-9/._\ -]*) echo "freebsd: unexpected characters in the home directory's path" >&2; exit 126 ;; esac
# wave13 GFW: FreeBSD's Wine keeps a prefix of its own, $HOME/.wine-freebsd, so it never
# shares the Linux Wine's ~/.wine (the home is the same one); a WINEPREFIX the caller set is
# kept. Without the caller's own home (H=/tmp: the FreeBSD root's shared /tmp) the prefix is
# in the caller's session directory, or not set at all (Wine then refuses or uses ~/.wine of
# the /tmp home, which it checks belongs to the caller)
if [ -n "${WINEPREFIX-}" ]; then
    set -- "WINEPREFIX=$WINEPREFIX" "$@"
elif [ -n "$BH" ]; then
    set -- "WINEPREFIX=${H%/}/.wine-freebsd" "$@"
elif [ -n "$BRUN" ]; then
    set -- "WINEPREFIX=$RUN/wine-freebsd" "$@"
fi
# bubblewrap's arguments, as a list (built back to front in front of the program)
set -- /usr/bin/env -i "HOME=$H" "USER=$N" "LOGNAME=$N" "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin" "$@"
set -- --chdir / --die-with-parent -- "$@"
[ -n "$BH" ] && set -- --tmpfs /home --bind "$H" "$H" "$@"
[ -n "$BX" ] && set -- --bind /tmp/.X11-unix /tmp/.X11-unix "$@"
[ -n "$BRUN" ] && set -- --tmpfs /run --bind "$RUN" "$RUN" "$@"
exec /usr/bin/bwrap --unshare-user --uid "$U" --gid "$G" --dev-bind "$R" / "$@"
EOF
sed -i "s#@TARGET@#$TARGET#g" /usr/local/bin/freebsd
chmod 755 /usr/local/bin/freebsd
# wave13 GFW begin: FreeBSD's Wine next to the Linux Wine. The Linux Wine stays the default
# for .exe files; "Wine (FreeBSD)" is a second "Open with" entry, shown only once FreeBSD's
# Wine is installed (TryExec: NUC run 2026-12-03, the entry failed silently without it). Menu entries and file
# associations FreeBSD's Wine writes into the (shared) home say
# `env "WINEPREFIX=$HOME/.wine-freebsd" wine ...`: a `wine` on the Ubuntu side sends a
# FreeBSD prefix to FreeBSD's Wine (through the launcher) and everything else to the Linux Wine
# unchanged, so neither Wine ever opens the other's prefix.
# The Linux Wine the dispatcher hands everything else to: what /usr/local/bin/wine pointed to
# (Hydra's Wine is /opt/wine/bin/wine with a link there), the one recorded by an earlier run,
# or /usr/bin/wine
# (the path is written single-quoted: any character but a NUL is kept as it is)
shquote() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
LW=""
if [ -e /usr/local/bin/wine ] && grep -q "wave13 GFW" /usr/local/bin/wine 2>/dev/null; then
    LW=$(sed -n "s/^LINUX_WINE='\(.*\)'\$/\1/p" /usr/local/bin/wine | head -1 | sed "s/'\\\\''/'/g")
elif [ -L /usr/local/bin/wine ]; then
    LW=$(readlink -f /usr/local/bin/wine)
elif [ ! -e /usr/local/bin/wine ] && [ -x /usr/bin/wine ]; then
    LW=/usr/bin/wine
fi
case "$LW" in /*) ;; *) LW="" ;; esac
if [ -n "$LW" ] && [ -x "$LW" ]; then
    rm -f /usr/local/bin/wine.new
    {
    cat <<'WINE_EOF'
#!/bin/sh
# wave13 GFW (installed by Hydra's install-freebsd-root.sh): `wine` on the Ubuntu side. A
# prefix of FreeBSD's Wine (WINEPREFIX ending in /.wine-freebsd: the menu entries FreeBSD's
# Wine writes name it) goes to FreeBSD's Wine through the freebsd launcher; everything else
# goes to the Linux Wine (LINUX_WINE) as before.
WINE_EOF
    printf 'LINUX_WINE=%s\n' "$(shquote "$LW")"
    cat <<'WINE_EOF'
case "${WINEPREFIX%/}" in
*/.wine-freebsd) exec /usr/local/bin/freebsd wine "$@" ;;
esac
exec "$LINUX_WINE" "$@"
WINE_EOF
    } > /usr/local/bin/wine.new
    chmod 755 /usr/local/bin/wine.new
    mv -f /usr/local/bin/wine.new /usr/local/bin/wine
    echo "wine dispatcher: /usr/local/bin/wine (Linux Wine '$LW')"
else
    echo "wine dispatcher: not installed (no Linux Wine found next to /usr/local/bin/wine)"
fi
if [ -d /usr/share/applications ]; then
    cat > /usr/share/applications/wine-freebsd.desktop <<'DESKTOP_EOF'
[Desktop Entry]
Type=Application
Name=Wine (FreeBSD)
Comment=Run a Windows program with FreeBSD's Wine (prefix ~/.wine-freebsd)
Exec=freebsd wine start /unix %f
TryExec=/freebsd/usr/local/bin/wine
MimeType=application/x-ms-dos-executable;application/x-msdownload;application/vnd.microsoft.portable-executable;application/x-msi;application/x-ms-shortcut;
NoDisplay=true
Terminal=false
StartupNotify=true
Icon=wine
InitialPreference=0
DESKTOP_EOF
    command -v update-desktop-database >/dev/null && update-desktop-database -q /usr/share/applications 2>/dev/null
    # The Linux Wine stays the default for these files: mimeinfo.cache lists the entries by
    # name and wine-freebsd.desktop sorts before wine.desktop, so xdg-open would pick it.
    # A system default (only where none is set yet) keeps Hydra's wine.desktop first.
    if [ -f /usr/share/applications/wine.desktop ]; then
        M=/etc/xdg/mimeapps.list
        mkdir -p /etc/xdg
        for t in application/x-ms-dos-executable application/x-msdownload application/vnd.microsoft.portable-executable application/x-msi application/x-ms-shortcut; do
            # (set already in the [Default Applications] section: left as it is)
            [ -f "$M" ] && awk -v t="$t=" '/^\[/ { s = ($0 == "[Default Applications]") } s && index($0, t) == 1 { f = 1 } END { exit !f }' "$M" && continue
            # (a last line without its newline gets one first)
            [ -s "$M" ] && [ -n "$(tail -c 1 "$M")" ] && printf '\n' >> "$M"
            grep -q '^\[Default Applications\]' "$M" 2>/dev/null || printf '[Default Applications]\n' >> "$M"
            sed -i "/^\[Default Applications\]\$/a $t=wine.desktop" "$M"
        done
    fi
fi
# wave13 GFW end
echo "FreeBSD root: $TARGET; wrapper /usr/local/bin/freebsd"
echo FREEBSD-ROOT-OK
