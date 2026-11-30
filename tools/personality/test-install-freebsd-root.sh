#!/bin/bash
# Group FW (wave 13): tests of install-freebsd-root.sh's Wine parts, on the build machine
# (WSL, as root), without touching the system: everything happens in a private mount
# namespace with temporary directories over /usr/local/bin, /etc/xdg, /usr/share/applications,
# /etc/sudoers.d, /run/user and /usr/bin/bwrap (a fake that prints its arguments), and a fake
# FreeBSD root in a temporary directory.
#   wsl -d Ubuntu-20.04 -u root -e bash /mnt/e/os-NN/tools/personality/test-install-freebsd-root.sh
# Prints "ok ..." / "FAIL ..." lines and "INSTALL-TEST-DONE fails=N".
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
if [ "${1-}" != inner ]; then
    # (a missing /usr/bin/bwrap is made empty for the bind inside, and removed afterwards)
    made=""; [ -e /usr/bin/bwrap ] || { touch /usr/bin/bwrap; made=1; }
    unshare -m --propagation private bash "$0" inner; rc=$?
    [ -n "$made" ] && rm -f /usr/bin/bwrap
    exit $rc
fi
fails=0
ok() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
W=$(mktemp -d /tmp/fwinst.XXXXXX)
for d in usrlocalbin etcxdg apps sudoers runuser home; do mkdir -p "$W/$d"; done
mount --bind "$W/usrlocalbin" /usr/local/bin
mkdir -p /etc/xdg /usr/share/applications /etc/sudoers.d /run/user
mount --bind "$W/etcxdg" /etc/xdg
mount --bind "$W/apps" /usr/share/applications
mount --bind "$W/sudoers" /etc/sudoers.d
mount --bind "$W/runuser" /run/user
# A Linux Wine as Hydra has it: a link to /opt/wine/bin/wine (here a fake in the work dir)
mkdir -p "$W/opt wine/bin"
printf '#!/bin/sh\necho LINUX-WINE "$@"\n' > "$W/opt wine/bin/wine"
chmod 755 "$W/opt wine/bin/wine"
ln -s "$W/opt wine/bin/wine" /usr/local/bin/wine
printf '[Desktop Entry]\nName=Windows Program Loader\nExec=wine %%f\nMimeType=application/x-ms-dos-executable;\n' > /usr/share/applications/wine.desktop
# A fake bubblewrap that prints its arguments, one per line
printf '#!/bin/sh\nfor a in "$@"; do echo "ARG:$a"; done\n' > "$W/bwrap"
chmod 755 "$W/bwrap"
mount --bind "$W/bwrap" /usr/bin/bwrap
# A fake FreeBSD root tarball (rtld, sh), with its checksum
mkdir -p "$W/root/libexec" "$W/root/bin" "$W/root/usr/local/bin"
printf '#!/bin/sh\n' > "$W/root/libexec/ld-elf.so.1"; cp "$W/root/libexec/ld-elf.so.1" "$W/root/bin/sh"
chmod 755 "$W/root/libexec/ld-elf.so.1" "$W/root/bin/sh"
touch "$W/root/usr/local/bin/wine"; chmod 755 "$W/root/usr/local/bin/wine"
tar -C "$W/root" -cJf "$W/root.tar.xz" . && sha256sum "$W/root.tar.xz" > "$W/root.tar.xz.sha256"
export FREEBSD_TARGET="$W/fbsd"
run() { bash "$HERE/install-freebsd-root.sh" "$W/root.tar.xz" "$W/root.tar.xz.sha256" > "$W/inst.out" 2>&1; }

# 1. A first run, then a second: the same files
printf '[Added Associations]\ntext/plain=kate.desktop;\n' > /etc/xdg/mimeapps.list   # no default yet, trailing newline
run; ok "first run ends FREEBSD-ROOT-OK" 'tail -1 "$W/inst.out" | grep -q FREEBSD-ROOT-OK'
ok "the wine dispatcher replaced the link" '[ -f /usr/local/bin/wine ] && [ ! -L /usr/local/bin/wine ] && grep -q "wave13 GFW" /usr/local/bin/wine'
ok "the dispatcher names the Linux Wine (a path with a space), quoted" "grep -qx \"LINUX_WINE='$W/opt wine/bin/wine'\" /usr/local/bin/wine"
ok "plain wine goes to the Linux Wine" '[ "$(WINEPREFIX= /usr/local/bin/wine x)" = "LINUX-WINE x" ]'
ok "wine-freebsd.desktop installed" '[ -f /usr/share/applications/wine-freebsd.desktop ]'
ok "mimeapps.list: the Linux Wine is the default for .exe" 'awk "/^\[Default Applications\]/{s=1;next} /^\[/{s=0} s" /etc/xdg/mimeapps.list | grep -qx "application/x-ms-dos-executable=wine.desktop"'
ok "mimeapps.list: the earlier section is kept" 'grep -qx "text/plain=kate.desktop;" /etc/xdg/mimeapps.list'
for f in /usr/local/bin/wine /usr/local/bin/freebsd /usr/share/applications/wine-freebsd.desktop /etc/xdg/mimeapps.list; do cp "$f" "$W/first.$(basename "$f")"; done
run
ok "second run: the dispatcher is the same" 'cmp -s /usr/local/bin/wine "$W/first.wine"'
ok "second run: the launcher is the same" 'cmp -s /usr/local/bin/freebsd "$W/first.freebsd"'
ok "second run: mimeapps.list is the same" 'cmp -s /etc/xdg/mimeapps.list "$W/first.mimeapps.list"'

# 2. mimeapps.list without a trailing newline, and a default set by someone else
printf '[Default Applications]\napplication/x-msi=other.desktop\n[Added Associations]\napplication/x-ms-dos-executable=x.desktop' > /etc/xdg/mimeapps.list
run
ok "no trailing newline: no line glued to the last one" '! grep -q "x.desktop\[" /etc/xdg/mimeapps.list && grep -qx "application/x-ms-dos-executable=x.desktop" /etc/xdg/mimeapps.list'
ok "an entry in another section does not count as a default" 'awk "/^\[Default Applications\]/{s=1;next} /^\[/{s=0} s" /etc/xdg/mimeapps.list | grep -qx "application/x-ms-dos-executable=wine.desktop"'
ok "an existing default is kept" 'awk "/^\[Default Applications\]/{s=1;next} /^\[/{s=0} s" /etc/xdg/mimeapps.list | grep -qx "application/x-msi=other.desktop" && ! grep -qx "application/x-msi=wine.desktop" /etc/xdg/mimeapps.list'

# 3. The launcher's prefix for users (bubblewrap's arguments; the fake prints them)
U=65534
chmod 755 "$W"
mkdir -p "$W/home/u" && chown $U "$W/home/u"
mkdir -p "/home"; mount --bind "$W/home" /home 2>/dev/null || true
mkdir -p /home/u && chown $U /home/u
mkdir -p "$FREEBSD_TARGET/tmp/.wine-freebsd" && chmod 1777 "$FREEBSD_TARGET/tmp/.wine-freebsd"   # planted in the shared /tmp
args() { runuser -u nobody -- env -i HOME="$1" PATH=/usr/bin:/bin /usr/local/bin/freebsd wine x 2>&1; }
ok "an eligible home: ~/.wine-freebsd" 'args /home/u | grep -qx "ARG:WINEPREFIX=/home/u/.wine-freebsd"'
ok "a home that is not eligible, no session dir: no WINEPREFIX at all" '! args /var/empty | grep -q "WINEPREFIX="'
mkdir -p /run/user/$U && chown $U /run/user/$U && chmod 700 /run/user/$U
ok "a home that is not eligible, with /run/user/UID: the prefix is there" 'args /var/empty | grep -qx "ARG:WINEPREFIX=/run/user/$U/wine-freebsd"'
ok "never the shared /tmp/.wine-freebsd" '! args /var/empty | grep -q "/tmp/.wine-freebsd" && ! args /home/u | grep -q "/tmp/.wine-freebsd"'
ok "a WINEPREFIX the caller set is kept" 'runuser -u nobody -- env -i HOME=/home/u WINEPREFIX=/home/u/p PATH=/usr/bin:/bin /usr/local/bin/freebsd wine x | grep -qx "ARG:WINEPREFIX=/home/u/p"'
# root: only Wine's programs get the prefix (chroot into the fake root: its sh prints the environment)
printf '#!/bin/sh\n' > "$FREEBSD_TARGET/bin/sh"
cp /usr/bin/env "$FREEBSD_TARGET/usr/local/bin/wine" 2>/dev/null
mkdir -p "$FREEBSD_TARGET/lib/x86_64-linux-gnu" "$FREEBSD_TARGET/lib64"
for l in $(ldd /usr/bin/env | grep -o '/[^ ]*'); do mkdir -p "$FREEBSD_TARGET$(dirname "$l")"; cp "$l" "$FREEBSD_TARGET$l"; done
cp /usr/bin/env "$FREEBSD_TARGET/bin/envtest"
ok "root running wine: WINEPREFIX=/root/.wine-freebsd" 'env -u WINEPREFIX HOME=/root /usr/local/bin/freebsd wine | grep -qx "WINEPREFIX=/root/.wine-freebsd"'
ok "root running another program: no WINEPREFIX" '! env -u WINEPREFIX HOME=/root /usr/local/bin/freebsd /bin/envtest | grep -q WINEPREFIX'

echo "INSTALL-TEST-DONE fails=$fails"
trap "" EXIT
cd /; umount -l /home 2>/dev/null; rm -rf "$W"
