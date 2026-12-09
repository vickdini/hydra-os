#!/bin/bash
# Installs the macOS root (made by make-macos-root.sh: Darling's dyld and libSystem built for
# Hydra, -DHYDRA=ON) as /macos inside the pool's Ubuntu root (wave 15, Group N; wave15 GN).
# Run INSIDE the Ubuntu root, as root:
#
#   install-macos-root.sh [TARBALL-OR-URL [SHA256-FILE-OR-URL]]
#
# - TARBALL-OR-URL: a local path or an http(s) URL of macos-root.tar.gz (default
#   /var/tmp/macos-root.tar.gz); the checksum file defaults to the same name plus .sha256 and
#   is checked before anything is unpacked.
# - The root lands in /macos of the Ubuntu root (the pool's /ubuntu/macos), as the FreeBSD
#   root does (/freebsd). hydra-shell's `macos` command runs programs there; Ubuntu programs
#   use /usr/local/bin/macos (installed here).
# - Idempotent; a different tarball replaces the old root (unpacked beside it, then swapped).
# - No set-uid/set-gid file stays in the root.
# - The last line is MACOS-ROOT-OK on success, MACOS-ROOT-FAILED: <why> otherwise.
set -u
SRC=${1:-/var/tmp/macos-root.tar.gz}
SUM=${2:-$SRC.sha256}
TARGET=${MACOS_TARGET-/macos}
WORK=/var/tmp/hydra-macos
fail() { echo "MACOS-ROOT-FAILED: $*"; exit 1; }
[ "$(id -u)" = 0 ] || fail "run as root"
case "$TARGET" in
/*/*|/??*) ;;
*) fail "MACOS_TARGET '$TARGET' is not a safe absolute path" ;;
esac
TARGET=${TARGET%/}
[ "$TARGET" != / ] && [ ${#TARGET} -ge 4 ] || fail "MACOS_TARGET '$TARGET' is too short"
mkdir -p "$WORK" || fail "cannot create $WORK"

fetch() { # SRC DEST
    case "$1" in
    http://*|https://*)
        if command -v curl >/dev/null; then curl -fsS -o "$2" "$1"; else wget -q -O "$2" "$1"; fi ;;
    *) [ "$1" = "$2" ] || cp "$1" "$2" ;;
    esac
}

TAR=$WORK/macos-root.tar.gz
case "$SRC" in
http://*|https://*) echo "fetching $SRC"; fetch "$SRC" "$TAR" || fail "cannot fetch $SRC" ;;
*) [ -f "$SRC" ] || fail "no tarball at $SRC"; TAR=$SRC ;;
esac
fetch "$SUM" "$WORK/sum" || fail "cannot fetch $SUM"
WANT=$(awk '{print tolower($1); exit}' "$WORK/sum")
[ ${#WANT} = 64 ] || fail "no SHA-256 in $SUM"
HAVE=$(sha256sum "$TAR" | awk '{print tolower($1)}')
[ "$HAVE" = "$WANT" ] || fail "checksum mismatch ($HAVE, want $WANT)"

STAMP=$TARGET/.hydra-installed
if [ -f "$STAMP" ] && [ "$(cat "$STAMP")" = "$WANT" ] && [ -f "$TARGET/usr/lib/dyld" ]; then
    echo "already installed: $TARGET ($WANT)"
else
    NEW=$TARGET.new
    rm -rf "$NEW"
    mkdir -p "$NEW" || fail "cannot create $NEW"
    echo "unpacking into $NEW"
    tar --numeric-owner --no-same-owner -xzf "$TAR" -C "$NEW" || fail "unpacking failed"
    [ -f "$NEW/usr/lib/dyld" ] && [ -f "$NEW/usr/lib/libSystem.B.dylib" ] || fail "the tarball has no macOS root"
    find "$NEW" -xdev -type f -perm /6000 -exec chmod ug-s {} + 2>/dev/null
    chown -R root:0 "$NEW"
    echo "$WANT" > "$NEW/.hydra-installed"
    if [ -e "$TARGET" ]; then
        rm -rf "$TARGET.old"
        mv "$TARGET" "$TARGET.old" || fail "cannot move the old root away"
    fi
    mv "$NEW" "$TARGET" || fail "cannot put the new root in place"
    rm -rf "$TARGET.old"
fi
# wave15 GO: files are written into etc below: never through a link from the tarball
for d in "$TARGET/etc" "$TARGET/dev" "$TARGET/var" "$TARGET/var/tmp" "$TARGET/tmp" "$TARGET/bin"; do
    [ -L "$d" ] && fail "$d is a symbolic link"
done
mkdir -p "$TARGET/dev" "$TARGET/tmp" "$TARGET/var/tmp" "$TARGET/etc" "$TARGET/bin"
# The mount points the wrapper binds onto, made here by root (bubblewrap as a user cannot)
for d in "$TARGET/home" "$TARGET/run"; do
    [ -L "$d" ] && rm -f "$d"
    [ -d "$d" ] || mkdir "$d"
    chown -h root:0 "$d"; chmod 755 "$d"
done
for d in "$TARGET/tmp" "$TARGET/var/tmp"; do
    [ -L "$d" ] && fail "$d is a symbolic link"
    chown -h root:0 "$d"; chmod 1777 "$d"
done
for d in null zero full random urandom tty console; do
    [ -e "/dev/$d" ] && { rm -f "$TARGET/dev/$d"; cp -a "/dev/$d" "$TARGET/dev/$d"; }
done
for f in resolv.conf hosts; do
    [ -f "/etc/$f" ] && { rm -f "$TARGET/etc/$f"; cp -L "/etc/$f" "$TARGET/etc/$f"; }
done
# wave15 GO begin: user and group names for ls -l, id... (libinfo's file module: root reads
# master.passwd, the others passwd); never a password field, only "*"
rm -f "$TARGET/etc/passwd" "$TARGET/etc/master.passwd" "$TARGET/etc/group"
if [ -f /etc/passwd ]; then
    awk -F: 'NF>=7 {printf "%s:*:%s:%s:%s:%s:%s\n", $1, $3, $4, $5, $6, $7}' /etc/passwd > "$TARGET/etc/passwd"
    awk -F: 'NF>=7 {printf "%s:*:%s:%s::0:0:%s:%s:%s\n", $1, $3, $4, $5, $6, $7}' /etc/passwd > "$TARGET/etc/master.passwd"
    chown root:0 "$TARGET/etc/passwd" "$TARGET/etc/master.passwd"
    chmod 644 "$TARGET/etc/passwd"; chmod 600 "$TARGET/etc/master.passwd"
fi
if [ -f /etc/group ]; then
    awk -F: 'NF>=3 {printf "%s:*:%s:%s\n", $1, $3, $4}' /etc/group > "$TARGET/etc/group"
    chown root:0 "$TARGET/etc/group"; chmod 644 "$TARGET/etc/group"
fi
# wave15 GO end
echo "set-id bits left in $TARGET: $(find "$TARGET" -xdev -type f -perm /6000 2>/dev/null | wc -l)"

# The wrapper: root gets a plain chroot; any other user bubblewrap as themselves (the root
# bound as / without set-id, the home and /tmp), never more rights than the caller has
mkdir -p /usr/local/bin
cat > /usr/local/bin/macos <<'EOF'
#!/bin/sh
# Runs a macOS program in the macOS root (@TARGET@): macos PROGRAM [ARGS]
# (installed by Hydra's install-macos-root.sh). A name without a slash is looked up in the
# root's /bin, /usr/bin and /usr/local/bin.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
R=@TARGET@
[ $# -gt 0 ] || { echo "usage: macos PROGRAM [ARGS]" >&2; exit 2; }
case "$1" in
*/*) ;;
*) for d in /bin /usr/bin /usr/local/bin; do
       if [ -f "$R$d/$1" ]; then p="$d/$1"; shift; set -- "$p" "$@"; break; fi
   done ;;
esac
if [ "$(id -u)" = 0 ]; then
    exec chroot "$R" "$@"
fi
if [ ! -x /usr/bin/bwrap ]; then
    echo "macos: needs bubblewrap (/usr/bin/bwrap) to run as a user" >&2
    exit 126
fi
U=$(id -u); G=$(id -g)
N=$(id -un 2>/dev/null || echo "$U")
# The home directory: the caller's own, at its own path (under a fresh /home); else /tmp of
# the root (as the FreeBSD wrapper does)
H=${HOME:-/tmp}
BH=""
case "$H" in
*" "*) H=/tmp ;;
/home/*) if [ -d "$H" ] && [ ! -L "$H" ] && [ ! -L "$R/home" ] && [ "$(stat -c %u "$H")" = "$U" ]; then BH=1; else H=/tmp; fi ;;
*) H=/tmp ;;
esac
case "$H" in *[!A-Za-z0-9/._\ -]*) echo "macos: unexpected characters in the home directory's path" >&2; exit 126 ;; esac
# (no env(1) in the macOS root: bubblewrap sets the environment)
set -- --clearenv --setenv HOME "$H" --setenv USER "$N" --setenv LOGNAME "$N"     --setenv PATH /bin:/usr/bin:/usr/local/bin --chdir / --die-with-parent -- "$@"
[ -n "$BH" ] && set -- --tmpfs /home --bind "$H" "$H" "$@"
# (the root bound as /: no set-id file in it, and bubblewrap sets no_new_privs)
exec /usr/bin/bwrap --unshare-user --uid "$U" --gid "$G" --dev-bind "$R" / "$@"
EOF
sed -i "s#@TARGET@#$TARGET#" /usr/local/bin/macos
chmod 755 /usr/local/bin/macos
echo MACOS-ROOT-OK
