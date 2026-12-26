#!/bin/bash
# Hydra's own .deb packages from a built tree (w28-u; docs/updater.md). Run in WSL or any
# Linux with dpkg-deb and python3, after the build (cargo + make build); no stick image.
#
#   build-packages.sh [--version V] [--kernel EFI] [--bin DIR] [--out DIR] [--only LIST]
#
#   --version V   the packages' version (default from git: 0.YYYYMMDD.HHMMSS+gHASH of the
#                 commit, plus .dEPOCH when the tree has changes); dpkg orders by it
#   --kernel EFI  the kernel to package (default dist/x86_64/bootx64.efi); it is stamped
#                 ("ID VERSION", tools/updater/kstamp.py) in the package, never in place
#   --bin DIR     its boot files (default esp/bin): the kernel's own \bin, one unit with it
#   --out DIR     where the .debs go (default scratch/debs)
#   --only LIST   a comma list of packages to build (tests: a broken kernel alone)
#
# Packages (version V each):
#   hydra-kernel_V_amd64.deb   /usr/lib/hydra/kernel/{hydra.efi,bin/*,STAMP}; postinst:
#                              hydra-update kernel-stage (a TRIAL: \hydra\kbin\ID +
#                              \EFI\hydra\trial.efi + BootNext once; promoted only when it
#                              comes up)
#   hydra-tools_V_all.deb      hydra-update, the notifier, APT's hook, hydra-trial and the
#                              remote-access commands (tools/remote/root), the feature
#                              scripts in /usr/share/hydra/tools; postinst: a refresh of the
#                              installed features' Hydra files once APT is done
#   hydra-desktop-config_V_all.deb  KDE's system-wide settings (no donation request,
#                              USB stick automount: their install scripts, in postinst)
#   hydra-system_V_all.deb     all of the above (apt install hydra-system)
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
TREE=$(cd "$HERE/../.." && pwd)
VERSION=""; KERNEL=$TREE/dist/x86_64/bootx64.efi; BIN=$TREE/esp/bin; OUT=$TREE/scratch/debs; ONLY=""
while [ $# -gt 0 ]; do
    case $1 in
        --version) VERSION=$2; shift 2 ;;
        --kernel) KERNEL=$2; shift 2 ;;
        --bin) BIN=$2; shift 2 ;;
        --out) OUT=$2; shift 2 ;;
        --only) ONLY=$2; shift 2 ;;
        *) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
    esac
done
die() { echo "build-packages: $*" >&2; exit 1; }
for c in dpkg-deb python3 fakeroot; do command -v $c >/dev/null || [ $c = fakeroot ] || die "$c is missing"; done
if [ -z "$VERSION" ]; then
    VERSION=$(bash "$HERE/version.sh" "$TREE" 2>/dev/null) || die "git does not work for $TREE here: give --version \$(bash tools/updater/version.sh) from Git Bash"
fi
[[ $VERSION =~ ^[0-9][A-Za-z0-9.+~-]{0,47}$ ]] || die "bad version $VERSION"
want() { [ -z "$ONLY" ] || [[ ",$ONLY," == *",$1,"* ]]; }
mkdir -p "$OUT"
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
MAINT="Hydra OS <hydra@localhost>"

# A package from the staging dir $W/$1 (DEBIAN/control written here)
pack() { # NAME ARCH DEPENDS DESCRIPTION [RECOMMENDS]
    local n=$1 d=$W/$1
    mkdir -p "$d/DEBIAN"
    local size; size=$(du -sk --exclude=DEBIAN "$d" | cut -f1)
    {
        echo "Package: $n"
        echo "Version: $VERSION"
        echo "Architecture: $2"
        echo "Maintainer: $MAINT"
        echo "Installed-Size: $size"
        [ -n "$3" ] && echo "Depends: $3"
        [ -n "${5:-}" ] && echo "Recommends: $5"
        echo "Section: admin"
        echo "Priority: optional"
        echo "Homepage: file:///usr/share/doc/hydra"
        echo "Description: $4"
        echo " Hydra OS's own part, packaged by tools/updater/build-packages.sh from the"
        echo " Hydra version $VERSION. See docs/updater.md."
    } > "$d/DEBIAN/control"
    find "$d" -type d -exec chmod 755 {} +
    [ -f "$d/DEBIAN/conffiles" ] && chmod 644 "$d/DEBIAN/conffiles"
    for s in postinst prerm postrm preinst; do [ -f "$d/DEBIAN/$s" ] && chmod 755 "$d/DEBIAN/$s"; done
    local f=$OUT/${n}_${VERSION}_$2.deb
    dpkg-deb --root-owner-group -Zxz -b "$d" "$f" >/dev/null || die "dpkg-deb $n"
    echo "$f ($(stat -c %s "$f") bytes)"
}

if want hydra-kernel; then
    [ -f "$KERNEL" ] || die "no kernel $KERNEL (build it first)"
    [ -d "$BIN" ] || die "no boot files $BIN"
    # The test kernel that panics on purpose (HYDRA_TEST_BROKEN_KERNEL, vm-test.sh) is never
    # packaged by accident (review 1 B8)
    if grep -aq "HYDRA_TEST_BROKEN_KERNEL: this test kernel is broken on purpose" "$KERNEL" && [ "${HYDRA_PACKAGE_BROKEN_TEST_KERNEL:-}" != 1 ]; then
        die "$KERNEL is the broken test kernel (built with HYDRA_TEST_BROKEN_KERNEL): rebuild it (make build) first"
    fi
    d=$W/hydra-kernel/usr/lib/hydra/kernel
    mkdir -p "$d/bin"
    # The boot files: what make build puts into the image's \bin (regular files), FILES.TXT anew
    find "$BIN" -maxdepth 1 -type f ! -iname 'FILES.TXT' ! -iname 'FILES.TXT.new' -exec cp -p {} "$d/bin/" \;
    python3 "$TREE/tools/bootfiles/files_txt.py" "$d/bin" >/dev/null || die "FILES.TXT"
    chmod 644 "$d"/bin/*
    # The ID covers the boot files too (review 1 B9)
    S=$(python3 "$HERE/kstamp.py" stamp "$KERNEL" "$d/hydra.efi" "$VERSION" "$d/bin") || die "stamping $KERNEL"
    echo "$S" > "$d/STAMP"; chmod 644 "$d/hydra.efi" "$d/STAMP"
    mkdir -p "$W/hydra-kernel/DEBIAN"
    cat > "$W/hydra-kernel/DEBIAN/postinst" <<'EOS'
#!/bin/sh
# hydra-kernel: the new kernel becomes a TRIAL (never the default directly; docs/updater.md)
set -e
if [ "$1" = configure ] && [ -x /usr/sbin/hydra-update ]; then
    /usr/sbin/hydra-update kernel-stage /usr/lib/hydra/kernel || {
        echo "hydra-kernel: the new kernel could not be staged (/var/log/hydra-update.log); the running kernel stays the default."
        echo "hydra-kernel: try again with: sudo hydra-update kernel-stage /usr/lib/hydra/kernel"
    }
fi
exit 0
EOS
    cat > "$W/hydra-kernel/DEBIAN/prerm" <<'EOS'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -x /usr/sbin/hydra-update ]; then /usr/sbin/hydra-update kernel-unstage || true; fi
exit 0
EOS
    echo "kernel: $S, $(ls "$d/bin" | wc -l) boot files"
    pack hydra-kernel amd64 "hydra-tools (>= $VERSION)" "Hydra kernel and its boot files (tried once before it becomes the default)"
fi

if want hydra-tools; then
    r=$W/hydra-tools
    mkdir -p "$r"
    cp -a "$TREE/tools/remote/root/." "$r/"
    cp "$TREE/tools/remote/add-lab-key.sh" "$r/usr/local/sbin/add-lab-key"
    cp -a "$HERE/root/." "$r/"
    echo "$VERSION" > "$r/usr/lib/hydra/VERSION"
    find "$r" -name __pycache__ -prune -exec rm -rf {} + || true
    find "$r" -type f -exec chmod 644 {} +
    chmod 755 "$r"/usr/local/sbin/* "$r"/usr/local/libexec/* "$r/usr/sbin/hydra-update" \
        "$r/usr/lib/hydra/update/hydra-update-notifier" "$r"/usr/lib/hydra/update/refresh.d/*.sh
    t=$r/usr/share/hydra/tools
    mkdir -p "$t"
    for f in automount bluetooth bootfiles kde-donate network-applet printing rdp remote services updater usbdrives; do
        cp -a "$TREE/tools/$f" "$t/"
    done
    find "$t" -name __pycache__ -prune -exec rm -rf {} + || true; rm -rf "$t/rdp/krdp" "$t/updater/root"
    find "$t" -type f -exec chmod 644 {} +; find "$t" -name '*.sh' -exec chmod 755 {} +
    mkdir -p "$r/DEBIAN"
    (cd "$r" && find etc -type f | sed 's|^|/|' | sort) > "$r/DEBIAN/conffiles"
    cat > "$r/DEBIAN/postinst" <<'EOS'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    mkdir -p /var/lib/hydra-trial /var/lib/hydra-update /etc/hydra/remote/authorized_keys
    chmod 755 /etc/hydra /etc/hydra/remote /etc/hydra/remote/authorized_keys /var/lib/hydra-update
    # The installed features' Hydra files, once APT is done (APT's hook: hydra-update apt-post)
    : > /var/lib/hydra-update/refresh-pending
fi
exit 0
EOS
    pack hydra-tools all "python3, mtools, efibootmgr, fdisk, util-linux, procps, gpg" \
        "Hydra's updater (hydra-update), trial-boot and remote-access commands" "openssh-server, rsync"
fi

if want hydra-desktop-config; then
    r=$W/hydra-desktop-config
    mkdir -p "$r/DEBIAN" "$r/usr/share/doc/hydra-desktop-config"
    echo "KDE settings for Hydra: written by the scripts in /usr/share/hydra/tools (postinst)." > "$r/usr/share/doc/hydra-desktop-config/README"
    cat > "$r/DEBIAN/postinst" <<'EOS'
#!/bin/sh
# KDE's system-wide settings for Hydra, through the scripts that set them up by hand before
# (each safe to run again; an administrator's own setting is kept)
set -e
if [ "$1" = configure ]; then
    T=/usr/share/hydra/tools
    bash $T/kde-donate/install-no-donate.sh | tail -1 || echo "hydra-desktop-config: install-no-donate.sh failed"
    (cd $T/automount && bash ./install-automount.sh) | tail -1 || echo "hydra-desktop-config: install-automount.sh failed"
fi
exit 0
EOS
    # Removed: the settings go again (each script keeps an administrator's own; review 1 P14)
    cat > "$r/DEBIAN/prerm" <<'EOS'
#!/bin/sh
set -e
T=/usr/share/hydra/tools
if [ "$1" = remove ]; then
    [ -f $T/kde-donate/install-no-donate.sh ] && { bash $T/kde-donate/install-no-donate.sh --remove | tail -1 || true; }
    [ -f $T/automount/install-automount.sh ] && { (cd $T/automount && bash ./install-automount.sh --remove) | tail -1 || true; }
fi
exit 0
EOS
    pack hydra-desktop-config all "hydra-tools (>= $VERSION)" "Hydra's KDE settings (no donation request, USB stick automount)"
fi

if want hydra-system; then
    mkdir -p "$W/hydra-system/usr/share/doc/hydra-system"
    echo "Hydra OS: the kernel, its boot files, the updater and Hydra's settings (docs/updater.md)." > "$W/hydra-system/usr/share/doc/hydra-system/README"
    pack hydra-system all "hydra-kernel (>= $VERSION), hydra-tools (>= $VERSION), hydra-desktop-config (>= $VERSION)" "Hydra OS (all of Hydra's own packages)"
fi
echo "BUILD-PACKAGES OK $VERSION"
