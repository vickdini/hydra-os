#!/bin/bash
# Steam stage S4 (wave 31, group 31-Q): Proton without the Steam client. Run INSIDE the
# pool's Ubuntu root, as root, with network:
#
#   install-proton.sh [--proton DIR] [--no-runtime] [--wintests DIR]
#
# - Downloads Valve's Steam Linux Runtime 4 (steamrt4, the container Proton 11 needs: its
#   toolmanifest asks for tool app 4183110) from the official public image server
#   repo.steampowered.com/steamrt4/images/latest-public-stable/, checks it against the
#   SHA256SUMS published next to it and unpacks it to /opt/steam-s4/SteamLinuxRuntime_4.
#   --no-runtime skips this (it is 175 MB).
# - Proton itself has no public binary outside Steam (the GitHub releases of
#   ValveSoftware/Proton carry no files). Two ways to get one, both without an agent login:
#     * the user installs "Proton 11.0" in their own Steam client; then pass
#       --proton "~hydra/.local/share/Steam/steamapps/common/Proton 11.0";
#     * a build from Valve's public source (tag proton-11.0-3) with Valve's public Proton SDK
#       image, as group 31-Q did ("make dist" gives a directory with proton, files/,
#       toolmanifest.vdf); pass --proton that-directory.
#   The directory is copied to /opt/steam-s4/proton (or linked, if it is in a Steam library).
# - Writes /usr/local/bin/hydra-proton (see its --help): runs a Windows program through
#   Proton inside the runtime, with its own prefix, new WoW64 for 32-bit programs, and
#   switches for WineD3D (the NUC's path: crocus GL, no Vulkan), no ntsync and no fsync.
# - --wintests DIR (this repo's tools/steam/wintests): installs mingw-w64 and builds the S4
#   test programs (D3D9/D3D11 demos, synctest; 32- and 64-bit) into /opt/steam-s4/wintests
#   for tools/steam/s4-test.sh. A DIR that already holds the built .exe files is copied.
# - Checks Hydra's side: /dev/ntsync (10:125), hard RLIMIT_NOFILE >= 524288, unprivileged
#   user namespaces (pressure-vessel needs bwrap). Idempotent.
# - The last line is PROTON-INSTALL-OK on success, PROTON-INSTALL-FAILED: <why> otherwise.
set -u
fail() { echo "PROTON-INSTALL-FAILED: $*"; exit 1; }
[ "$(id -u)" = 0 ] || fail "run as root"
PROTON_SRC=""
RUNTIME=1
WINTESTS=""
while [ $# -gt 0 ]; do
    case $1 in
    --proton) PROTON_SRC=${2:?}; shift 2 ;;
    --no-runtime) RUNTIME=0; shift ;;
    --wintests) WINTESTS=${2:?}; shift 2 ;;
    *) fail "unknown option $1" ;;
    esac
done
S4=/opt/steam-s4
mkdir -p $S4
export DEBIAN_FRONTEND=noninteractive

# Hydra's side
[ -c /dev/ntsync ] || fail "/dev/ntsync missing (a Hydra kernel before wave 31)"
[ "$(stat -c %t:%T /dev/ntsync)" = a:7d ] || fail "/dev/ntsync is not 10:125"
HN=$(su -s /bin/bash nobody -c 'ulimit -Hn' 2>/dev/null || ulimit -Hn)
[ "$HN" = unlimited ] || [ "$HN" -ge 524288 ] || fail "hard nofile limit is $HN, Proton wants 524288"
need=""
PK="python3 xz-utils curl ca-certificates bubblewrap xvfb xauth mesa-utils"
[ -n "$WINTESTS" ] && [ ! -f "$WINTESTS/d3d11demo32.exe" ] && PK="$PK gcc-mingw-w64-i686 gcc-mingw-w64-x86-64"
for p in $PK; do dpkg -s "$p" >/dev/null 2>&1 || need="$need $p"; done
if [ -n "$need" ]; then
    apt-get update >/var/tmp/proton-install-apt.log 2>&1 || fail "apt-get update (see /var/tmp/proton-install-apt.log)"
    apt-get install -y --no-install-recommends $need >>/var/tmp/proton-install-apt.log 2>&1 || fail "apt-get install$need"
fi
su -s /bin/bash nobody -c 'unshare -Ur true' 2>/dev/null || fail "unprivileged user namespaces do not work (unshare -Ur)"

# Steam Linux Runtime 4
# (installed = its VERSION.hydra.txt, written last: an interrupted install is redone)
if [ "$RUNTIME" = 1 ] && [ ! -f $S4/SteamLinuxRuntime_4/VERSION.hydra.txt ]; then
    U=https://repo.steampowered.com/steamrt4/images/latest-public-stable
    T=$(mktemp -d $S4/.install.XXXXXX)   # (on the same file system: the final mv is a rename)
    trap 'rm -rf "$T"' EXIT   # (gone on a failure too)
    curl -fsSL -o $T/SHA256SUMS $U/SHA256SUMS || fail "cannot fetch $U/SHA256SUMS"
    curl -fsSL -o $T/VERSION.txt $U/VERSION.txt || fail "cannot fetch $U/VERSION.txt"
    curl -fsSL -o $T/SteamLinuxRuntime_4.tar.xz $U/SteamLinuxRuntime_4.tar.xz || fail "cannot fetch SteamLinuxRuntime_4.tar.xz"
    want=$(grep ' \*SteamLinuxRuntime_4.tar.xz$' $T/SHA256SUMS | cut -d' ' -f1)
    got=$(sha256sum $T/SteamLinuxRuntime_4.tar.xz | cut -d' ' -f1)
    [ -n "$want" ] && [ "$want" = "$got" ] || fail "SteamLinuxRuntime_4.tar.xz SHA-256 $got does not match SHA256SUMS ($want)"
    # unpacked aside, then moved into place whole (w31-q review)
    mkdir -p $T/unpack
    tar -C $T/unpack -xJf $T/SteamLinuxRuntime_4.tar.xz || fail "unpacking SteamLinuxRuntime_4.tar.xz"
    [ -x $T/unpack/SteamLinuxRuntime_4/run ] || fail "SteamLinuxRuntime_4.tar.xz has no SteamLinuxRuntime_4/run"
    cp $T/VERSION.txt $T/unpack/SteamLinuxRuntime_4/VERSION.hydra.txt
    rm -rf $S4/SteamLinuxRuntime_4
    mv $T/unpack/SteamLinuxRuntime_4 $S4/SteamLinuxRuntime_4 || fail "moving SteamLinuxRuntime_4 into $S4"
    rm -rf $T; trap - EXIT
    echo "runtime: SteamLinuxRuntime_4 $(cat $S4/SteamLinuxRuntime_4/VERSION.hydra.txt)"
fi

# Proton
if [ -n "$PROTON_SRC" ]; then
    [ -x "$PROTON_SRC/proton" ] && [ -d "$PROTON_SRC/files" ] || fail "$PROTON_SRC has no proton script and files/"
    rm -rf $S4/proton $S4/proton.new
    case $PROTON_SRC in
    */steamapps/common/*) ln -s "$PROTON_SRC" $S4/proton ;;
    # (copied aside, then moved into place: an interrupted copy is never taken for Proton)
    *) cp -a "$PROTON_SRC" $S4/proton.new || fail "copying $PROTON_SRC"
       mv $S4/proton.new $S4/proton || fail "moving Proton into $S4" ;;
    esac
fi
[ -x $S4/proton/proton ] || echo "note: no Proton yet (pass --proton DIR); hydra-proton --wine uses /opt/wine meanwhile"

if [ -n "$WINTESTS" ] && [ -f "$WINTESTS/d3d11demo32.exe" ]; then
    mkdir -p $S4/wintests && cp "$WINTESTS"/*.exe $S4/wintests/
elif [ -n "$WINTESTS" ]; then
    bash "$WINTESTS/build.sh" $S4/wintests >/var/tmp/proton-install-wintests.log 2>&1 || fail "building the test programs (see /var/tmp/proton-install-wintests.log)"
    [ -f $S4/wintests/d3d11demo32.exe ] || fail "no test programs in $S4/wintests"
fi

cat > /usr/local/bin/hydra-proton <<'EOF'
#!/bin/bash
# hydra-proton (tools/steam/install-proton.sh): runs a Windows program through Proton.
usage() {
    cat <<'U'
hydra-proton [options] PROGRAM.exe [args]
  --prefix DIR   Proton compat data dir (default ~/.local/share/hydra-proton/default);
                 the Wine prefix is DIR/pfx
  --wined3d      PROTON_USE_WINED3D=1: D3D over OpenGL (the NUC: crocus, no Vulkan)
  --no-ntsync    PROTON_NO_NTSYNC=1: Proton falls back to fsync (futex_waitv)
  --no-fsync     PROTON_NO_FSYNC=1 as well (with --no-ntsync: wineserver sync only)
  --no-runtime   run Proton directly, not in Steam Linux Runtime 4 (debugging only)
  --wine         not Proton: Hydra's /opt/wine (Wine 11, new WoW64), prefix DIR/pfx
  --log          PROTON_LOG=1 (log in ~/steam-hydra-proton.log)
U
}
S4=/opt/steam-s4
DATA=$HOME/.local/share/hydra-proton/default
RT=1 WINE=0
while [ $# -gt 0 ]; do
    case $1 in
    --prefix) DATA=$2; shift 2 ;;
    --wined3d) export PROTON_USE_WINED3D=1; shift ;;
    --no-ntsync) export PROTON_NO_NTSYNC=1; shift ;;
    --no-fsync) export PROTON_NO_FSYNC=1; shift ;;
    --no-runtime) RT=0; shift ;;
    --wine) WINE=1; shift ;;
    --log) export PROTON_LOG=1 PROTON_LOG_DIR=$HOME; shift ;;
    -h|--help) usage; exit 0 ;;
    --) shift; break ;;
    -*) usage >&2; exit 2 ;;
    *) break ;;
    esac
done
[ $# -ge 1 ] || { usage >&2; exit 2; }
mkdir -p "$DATA"
if [ $WINE = 1 ]; then
    export WINEPREFIX=$DATA/pfx
    exec /opt/wine/bin/wine "$@"
fi
[ -x $S4/proton/proton ] || { echo "hydra-proton: no Proton in $S4/proton (install-proton.sh --proton DIR)" >&2; exit 1; }
export STEAM_COMPAT_DATA_PATH=$DATA
# Proton only reads the Steam client's path (for steam.exe helpers); a missing client is fine.
export STEAM_COMPAT_CLIENT_INSTALL_PATH=${STEAM_COMPAT_CLIENT_INSTALL_PATH:-$HOME/.local/share/Steam}
mkdir -p "$STEAM_COMPAT_CLIENT_INSTALL_PATH"
export PROTON_USE_WOW64=${PROTON_USE_WOW64:-1}
# (no SteamGameId/SteamAppId: with one Proton's steam.exe sets up a Steam game and needs the
# client's steamclient.so: "steamclient_init unable to load native steamclient library")
# pressure-vessel shows the container these host directories: Proton's, the program's
export STEAM_COMPAT_TOOL_PATHS=$(readlink -f $S4/proton)
case $1 in
/*) [ -e "$1" ] && export STEAM_COMPAT_INSTALL_PATH=$(dirname "$(readlink -f "$1")") ;;
*) [ -e "$1" ] && export STEAM_COMPAT_INSTALL_PATH=$(pwd) ;;
esac
if [ $RT = 1 ]; then
    [ -x $S4/SteamLinuxRuntime_4/run ] || { echo "hydra-proton: no $S4/SteamLinuxRuntime_4" >&2; exit 1; }
    exec $S4/SteamLinuxRuntime_4/run -- $S4/proton/proton waitforexitandrun "$@"
fi
exec $S4/proton/proton waitforexitandrun "$@"
EOF
chmod 755 /usr/local/bin/hydra-proton
echo PROTON-INSTALL-OK
