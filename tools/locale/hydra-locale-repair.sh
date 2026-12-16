#!/bin/sh
# wave17 17-C: one-time repair of the locale on a Hydra system installed before wave 17 (or a
# pool deployed before it). Run as root INSIDE the Ubuntu system (on the NUC: sudo; on a pool:
# in the chroot), with this directory's files next to it:
#
#   sh hydra-locale-repair.sh [--deb FILE.deb] [--online]
#
# Why: Ubuntu's base system has only the C.UTF-8 locale and no `locales` package (no locale
# sources, no locale-gen). The installer's first start writes LANG=en_US.UTF-8 (the language
# chosen) to /etc/default/locale and the user's plasma-localerc, and its locale-gen step was
# skipped without a word, so every terminal warned "setlocale: LC_ALL: cannot change locale
# (en_US.UTF-8)". The VM pool is not affected only because nothing there names a locale other
# than C.UTF-8 (no /etc/default/locale, plasma-localerc LANG=C.UTF-8).
#
# What it does (each step only when needed; running it again changes nothing):
#  1. installs hydra-locale-ensure (next to this script) as /usr/libexec/hydra-locale-ensure,
#     and hydra-firstboot / hydra-session when they are next to it too;
#  2. installs the `locales` package: from --deb FILE (offline: `apt-get download locales` on
#     any Ubuntu 26.04 machine, the version of the system's libc-bin), else with apt when
#     --online is given;
#  3. runs hydra-locale-ensure: generates every locale the settings name (offline, from the
#     package's sources), or, without the package, switches those settings to C.UTF-8 (no more
#     warnings; put back by the next run that can generate them);
#  4. checks: `locale -a`, and a shell started with the system's LANG prints no warning.
# The last line is LOCALE-REPAIR-OK or LOCALE-REPAIR-FALLBACK (C.UTF-8 in use).
set -u
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
[ "$(id -u)" = 0 ] || { echo "hydra-locale-repair: run as root" >&2; exit 1; }
here=$(cd "$(dirname "$0")" && pwd)
deb=; online=0
while [ $# -gt 0 ]; do
    case $1 in
        --deb) deb=$2; shift 2 ;;
        --online) online=1; shift ;;
        *) echo "usage: $0 [--deb FILE.deb] [--online]" >&2; exit 2 ;;
    esac
done
say() { echo "[locale-repair] $*"; }

# 1. The scripts
for f in hydra-locale-ensure hydra-firstboot hydra-session; do
    [ -f "$here/$f" ] || continue
    if ! cmp -s "$here/$f" "/usr/libexec/$f"; then
        cp "$here/$f" "/usr/libexec/$f.new" && chmod 755 "/usr/libexec/$f.new" && mv -f "/usr/libexec/$f.new" "/usr/libexec/$f" && say "installed /usr/libexec/$f"
    fi
done
[ -x /usr/libexec/hydra-locale-ensure ] || { say "ERROR: no hydra-locale-ensure (put it next to this script)"; exit 1; }

# 2. The locale sources
if dpkg-query -W -f='${db:Status-Status}' locales 2>/dev/null | grep -qx installed; then
    say "locales package: installed"
elif [ -n "$deb" ]; then
    # (only the package this system's C library belongs with: locales, for all architectures,
    # the version of libc-bin)
    libc=$(dpkg-query -W -f='${Version}' libc-bin 2>/dev/null)
    pkg=$(dpkg-deb -f "$deb" Package 2>/dev/null); arch=$(dpkg-deb -f "$deb" Architecture 2>/dev/null)
    ver=$(dpkg-deb -f "$deb" Version 2>/dev/null)
    if [ ! -f "$deb" ] || [ "$pkg" != locales ] || [ "$arch" != all ] || [ -z "$libc" ] || [ "$ver" != "$libc" ]; then
        say "ERROR: $deb is not the locales package for this system (it is: ${pkg:-?} ${ver:-?} ${arch:-?}; needed: locales ${libc:-?} all)"
        exit 1
    fi
    if dpkg -i "$deb"; then say "locales package $ver installed from $deb"; else say "WARNING: dpkg -i $deb failed"; fi
elif [ $online = 1 ]; then
    apt-get -q update 2>&1 | grep -E '^(E|W|Err):' | sed 's/^/[locale-repair] apt-get update: /'
    out=$(apt-get install -y -q --no-install-recommends locales 2>&1) && say "locales package installed (apt)" ||
        { say "WARNING: apt-get install locales failed:"; printf '%s\n' "$out" | tail -5 | sed 's/^/[locale-repair]   /'; }
else
    say "locales package missing and neither --deb nor --online: the settings will use C.UTF-8"
fi

# 3. The locales the settings name
/usr/libexec/hydra-locale-ensure | sed 's/^/[locale-repair] /'

# 4. Check
say "locale -a: $(locale -a | tr '\n' ' ')"
for f in /etc/default/locale /home/*/.config/plasma-localerc; do [ -f "$f" ] && say "$f: $(grep -E '^(LANG|LC_[A-Z_]+)=' "$f" | tr '\n' ' ')"; done
lang=$(sed -n -E 's/^LANG=["'\'']?([^"'\'' ]*).*/\1/p' /etc/default/locale 2>/dev/null | head -1)
w=$(LC_ALL=${lang:-C.UTF-8} bash -c true 2>&1)
if [ -n "$w" ]; then say "ERROR: a shell with LANG=$lang still warns: $w"; exit 1; fi
say "a shell with LANG=${lang:-unset} prints no warning"
if [ -s /var/lib/hydra/locale-fallback ]; then
    say "waiting for the locales package: $(cut -f2,3 /var/lib/hydra/locale-fallback | tr '\t\n' '= ')"
    echo LOCALE-REPAIR-FALLBACK
else
    echo LOCALE-REPAIR-OK
fi
