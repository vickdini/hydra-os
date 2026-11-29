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
#   that root (as root; other users go through sudo, without a password: sudoers.d/hydra-freebsd),
#   with the desktop session's sockets and variables (wave 13, Group FG).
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
chmod 1777 "$TARGET/tmp" "$TARGET/var/tmp"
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
[ -e "$TARGET/dev/stdin" ] || ln -s /proc/self/fd/0 "$TARGET/dev/stdin"
[ -e "$TARGET/dev/stdout" ] || ln -s /proc/self/fd/1 "$TARGET/dev/stdout"
[ -e "$TARGET/dev/stderr" ] || ln -s /proc/self/fd/2 "$TARGET/dev/stderr"
[ -e "$TARGET/dev/fd" ] || ln -s /proc/self/fd "$TARGET/dev/fd"

mkdir -p /usr/local/bin
# wave13 GFG: the wrapper also reaches the desktop session: the session's runtime directory
# (/run/user/UID: wayland-0, the D-Bus session bus, PipeWire) and /tmp/.X11-unix are bound
# into the FreeBSD root, in a private mount namespace per program (lx-ipc finds a Unix socket by its node, which a bind mount shows
# unchanged, so KWin's socket is the same socket), and the session's variables are passed
# to the program (sudo drops the environment). The sudoers rule below lets the desktop menu
# start FreeBSD programs without a password; the root part trusts only sudo's SUDO_UID and
# SUDO_GID (never a value from the caller) and binds only /run/user/SUDO_UID.
cat > /usr/local/bin/freebsd <<'EOF'
#!/bin/sh
# Runs a FreeBSD program in the FreeBSD root (@TARGET@): freebsd PROGRAM [ARGS]
# (installed by Hydra's install-freebsd-root.sh). A name without a slash is looked up in the
# root's /bin, /usr/bin, /sbin, /usr/sbin, /usr/local/bin and /usr/local/sbin; no program
# starts the root's /bin/sh.
# chroot needs root: other users go through sudo (a sudoers rule allows this script without
# a password), and the program then runs as the caller again (chroot --userspec with the
# caller's user and group ids from sudo), never as root.
# The desktop session: /run/user/UID and /tmp/.X11-unix are bind-mounted into the root (in a
# mount namespace of the program's own: nothing stays mounted), and WAYLAND_DISPLAY, DISPLAY, DBUS_SESSION_BUS_ADDRESS, XDG_* and the
# locale reach the program, so FreeBSD Wayland/X11 programs show on the desktop.
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH
R=@TARGET@
KEEP="WAYLAND_DISPLAY DISPLAY XAUTHORITY DBUS_SESSION_BUS_ADDRESS XDG_SESSION_TYPE XDG_CURRENT_DESKTOP XDG_SESSION_DESKTOP XDG_RUNTIME_DIR QT_QPA_PLATFORM QT_SCALE_FACTOR QT_DEBUG_PLUGINS QT_LOGGING_RULES LIBGL_ALWAYS_SOFTWARE GALLIUM_DRIVER MESA_LOADER_DRIVER_OVERRIDE EGL_PLATFORM EGL_LOG_LEVEL LIBGL_DEBUG WAYLAND_DEBUG LANG LC_ALL TERM COLORTERM"
if [ "$(id -u)" != 0 ]; then
    for v in $KEEP; do
        eval "x=\${$v-}"
        [ -n "$x" ] && set -- "--env=$v=$x" "$@"
    done
    exec sudo /usr/local/bin/freebsd "$@"
fi
# --- as root from here ---
U=0; G=0
case "${SUDO_UID-}" in ''|0|*[!0-9]*) ;; *) U=$SUDO_UID; G=${SUDO_GID:-$SUDO_UID} ;; esac
case "$G" in *[!0-9]*) G=$U ;; esac
ENVS=""
n=0
for a in "$@"; do
    case "$a" in
    --env=*=*)
        kv=${a#--env=}; k=${kv%%=*}
        case " $KEEP " in *" $k "*) n=$((n + 1)); eval "E_$n=\$kv"; ENVS="$ENVS $n" ;; esac
        shift ;;
    *) break ;;
    esac
done
[ $# -gt 0 ] || set -- /bin/sh
case "$1" in
*/*) ;;
*) for d in /bin /usr/bin /sbin /usr/sbin /usr/local/bin /usr/local/sbin /rescue; do
       if [ -x "$R$d/$1" ]; then p="$d/$1"; shift; set -- "$p" "$@"; break; fi
   done ;;
esac
# The session's runtime directory: the caller's /run/user/UID (root: XDG_RUNTIME_DIR if it
# is a /run/user/N directory)
RUN=""
if [ "$U" != 0 ]; then
    RUN=/run/user/$U
elif [ -n "${XDG_RUNTIME_DIR-}" ]; then
    case "$XDG_RUNTIME_DIR" in /run/user/[0-9]*) case "${XDG_RUNTIME_DIR#/run/user/}" in *[!0-9]*) ;; *) RUN=$XDG_RUNTIME_DIR ;; esac ;; esac
fi
BR=""; BX=""
if [ -n "$RUN" ] && [ -d "$RUN" ] && [ ! -L "$RUN" ]; then
    o=$(stat -c %u "$RUN")
    if [ "$U" = 0 ] || [ "$o" = "$U" ]; then
        [ -d "$R/run/user" ] || { mkdir -p "$R/run/user"; chmod 755 "$R/run" "$R/run/user"; }
        [ -d "$R$RUN" ] || { mkdir "$R$RUN"; chown "$o" "$R$RUN"; chmod 700 "$R$RUN"; }
        BR=$RUN
    else
        RUN=""
    fi
else
    RUN=""
fi
if [ -d /tmp/.X11-unix ] && [ ! -L /tmp/.X11-unix ]; then
    [ -d "$R/tmp/.X11-unix" ] || { mkdir "$R/tmp/.X11-unix"; chmod 1777 "$R/tmp/.X11-unix"; }
    BX=1
fi
SPEC=0
if [ "$U" != 0 ] || [ -n "$ENVS" ]; then
    # The program's environment: the kept session variables, a home inside the FreeBSD root
    H=$(getent passwd "$U" | cut -d: -f6)
    N=$(getent passwd "$U" | cut -d: -f1)
    [ -n "$H" ] || H=/tmp
    case "$H" in /*) ;; *) H=/tmp ;; esac
    if [ "$U" != 0 ] && [ ! -d "$R$H" ]; then
        mkdir -p "$R$H" && chown "$U:$G" "$R$H" && chmod 700 "$R$H"
    fi
    for i in $ENVS; do eval "set -- \"\$E_$i\" \"\$@\""; done
    set -- /usr/bin/env -i "HOME=$H" "USER=${N:-$U}" "LOGNAME=${N:-$U}" "PATH=/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin" ${RUN:+"XDG_RUNTIME_DIR=$RUN"} "$@"
    [ "$U" = 0 ] || SPEC="$U:$G"
fi
# The binds live in a mount namespace of this program's own (the system's mount table is
# fixed: Hydra refuses binds in the initial namespace), so nothing stays mounted afterwards
if [ -n "$BR$BX" ] && command -v unshare >/dev/null 2>&1; then
    exec unshare --mount --propagation private -- /bin/sh -c '
        R=$1; B=$2; X=$3; S=$4; shift 4
        if [ -n "$B" ]; then mount --bind "$B" "$R$B" || echo "freebsd: cannot bind $B" >&2; fi
        if [ -n "$X" ]; then mount --bind /tmp/.X11-unix "$R/tmp/.X11-unix" || echo "freebsd: cannot bind /tmp/.X11-unix" >&2; fi
        [ "$S" = 0 ] && exec chroot "$R" "$@"
        exec chroot --userspec="$S" "$R" "$@"' freebsd "$R" "$BR" "$BX" "$SPEC" "$@"
fi
[ "$SPEC" = 0 ] && exec chroot "$R" "$@"
exec chroot --userspec="$SPEC" "$R" "$@"
EOF
sed -i "s#@TARGET@#$TARGET#g" /usr/local/bin/freebsd
chmod 755 /usr/local/bin/freebsd
# The desktop menu has no terminal for sudo's password: the wrapper itself may run as root
# without one (it only ever runs the program as the caller)
if [ -d /etc/sudoers.d ]; then
    echo "ALL ALL=(root) NOPASSWD: /usr/local/bin/freebsd" > /etc/sudoers.d/hydra-freebsd.new
    chmod 440 /etc/sudoers.d/hydra-freebsd.new
    if command -v visudo >/dev/null 2>&1 && ! visudo -cf /etc/sudoers.d/hydra-freebsd.new >/dev/null 2>&1; then
        rm -f /etc/sudoers.d/hydra-freebsd.new; echo "sudoers rule refused by visudo (not installed)"
    else
        mv /etc/sudoers.d/hydra-freebsd.new /etc/sudoers.d/hydra-freebsd
    fi
fi
echo "FreeBSD root: $TARGET; wrapper /usr/local/bin/freebsd"
echo FREEBSD-ROOT-OK
