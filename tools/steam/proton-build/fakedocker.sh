#!/bin/bash
# w31-q (tools/steam/proton-build; run it only on a disposable Linux, see build-proton.sh): a stand-in for `docker run` (as Proton's build calls it) that runs the command in the
# pulled SDK root with a private mount namespace and chroot, as root on the WSL host:
#   fakedocker run --rm [-v SRC:DST[:opts]] [-w DIR] [-e VAR[=VAL]] [-u UID:GID] IMAGE CMD...
# The image name is ignored: the root is $FAKEDOCKER_ROOT.
ROOT=${FAKEDOCKER_ROOT:?FAKEDOCKER_ROOT (the pulled SDK root)}
[ "$1" = run ] || { echo "fakedocker: only run" >&2; exit 1; }
shift
envs=()
while IFS= read -r kv; do envs+=("$kv"); done < <(python3 -I -c 'import json,sys;[print(e) for e in json.load(open(sys.argv[1]))["config"].get("Env",[])]' "$ROOT.layers/config.json")
binds=()
cwd=/
while [ $# -gt 0 ]; do
    case $1 in
    --rm|-t|-i|-it) shift ;;
    -v) IFS=: read -r s d o <<< "$2"; mkdir -p "$s"; binds+=("$s" "$d"); shift 2 ;;
    -w) cwd=$2; shift 2 ;;
    -e) if [[ $2 == *=* ]]; then envs+=("$2"); elif [ -n "${!2+x}" ]; then envs+=("$2=${!2}"); fi; shift 2 ;;
    -u) shift 2 ;;
    -*) echo "fakedocker: unknown option $1" >&2; exit 1 ;;
    *) break ;;
    esac
done
shift # the image
[ $# -eq 0 ] && set -- /bin/true
envs+=("HOME=/root")
# the mount script runs in the new namespace; arguments after it: binds, then --, the command
setup='
R=$1; shift
mount --make-rprivate / 2>/dev/null
mount --rbind "$R" "$R"
for m in proc sys dev; do mkdir -p "$R/$m"; done
mount -t proc proc "$R/proc"; mount --rbind /sys "$R/sys"; mount --rbind /dev "$R/dev"
mkdir -p "$R/tmp"; mount -t tmpfs tmpfs "$R/tmp"
cp /etc/resolv.conf "$R/etc/resolv.conf" 2>/dev/null
while [ "$1" != -- ]; do mkdir -p "$R$2"; mount --rbind "$1" "$R$2"; shift 2; done
shift
cwd=$1; shift
nenv=$1; shift
E=(); for i in $(seq 1 $nenv); do E+=("$1"); shift; done
exec chroot "$R" /usr/bin/env -i "${E[@]}" /bin/sh -c "cd \"\$0\" && exec \"\$@\"" "$cwd" "$@"
'
exec unshare -m --propagation private bash -c "$setup" fakedocker "$ROOT" "${binds[@]}" -- "$cwd" "${#envs[@]}" "${envs[@]}" "$@"
