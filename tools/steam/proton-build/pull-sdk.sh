#!/bin/bash
# w31-q: pulls Proton's public build image (registry.gitlab.steamos.cloud, anonymous) into a
# root directory, checking the manifest against a pinned digest and each layer's sha256:
#   pull-sdk.sh REPO DIGEST DEST        (DIGEST: sha256:..., the image manifest's)
# Run it ONLY on a disposable Linux (a throwaway WSL instance): it runs as root and unpacks the
# image's files with root's rights, and it is not a safe unpacker. The whiteouts are kept
# inside DEST, but the layers themselves go through GNU tar, which writes through symbolic
# links already in DEST (one an earlier layer made, such as an absolute var/run -> /run):
# a layer member under such a link lands where the link points, on the host. Only the
# pinned digest (the image's content fixed and checked) stands between it and the host.
# Safe to run again: finished layers are skipped, an interrupted one is unpacked again.
set -e
REPO=${1:?REPO}; DIGEST=${2:?DIGEST}; DEST=${3:?DEST}
case $DIGEST in sha256:[0-9a-f]*) ;; *) echo "pull-sdk: DIGEST must be sha256:..." >&2; exit 1 ;; esac
R=registry.gitlab.steamos.cloud
tok() { curl -sf "https://gitlab.steamos.cloud/jwt/auth?service=container_registry&scope=repository:$REPO:pull" | python3 -I -c 'import json,sys;print(json.load(sys.stdin)["token"])'; }
H="Authorization: Bearer $(tok)"
mkdir -p "$DEST.layers" "$DEST"
D=$(realpath "$DEST")
curl -sf -H "$H" -H "Accept: application/vnd.docker.distribution.manifest.v2+json" "https://$R/v2/$REPO/manifests/$DIGEST" > "$DEST.layers/manifest.json"
echo "${DIGEST#sha256:}  $DEST.layers/manifest.json" | sha256sum -c --quiet || { echo "pull-sdk: manifest does not match $DIGEST" >&2; exit 1; }
python3 -I -c 'import json,sys;m=json.load(open(sys.argv[1]));print(m["config"]["digest"]);[print(l["digest"]) for l in m["layers"]]' "$DEST.layers/manifest.json" > "$DEST.layers/digests"
cfg=$(head -1 "$DEST.layers/digests")
curl -sfL -H "$H" "https://$R/v2/$REPO/blobs/$cfg" > "$DEST.layers/config.json"
echo "${cfg#sha256:}  $DEST.layers/config.json" | sha256sum -c --quiet
# A whiteout's path, resolved with realpath: if a symbolic link on the way (DEST's own, an
# absolute one such as var/run -> /run) leads out of DEST, the whiteout is skipped. This
# covers the removals only, not tar's extraction below.
inside() { # inside RELPATH -> prints DEST/RELPATH's real path if it stays in DEST
    local r
    r=$(realpath -m "$D/$1") || return 1
    case $r in "$D"|"$D"/*) printf '%s\n' "$r" ;; *) echo "pull-sdk: $1 leads out of $D ($r): skipped" >&2; return 1 ;; esac
}
tail -n +2 "$DEST.layers/digests" | while read -r d; do
    f="$DEST.layers/${d#sha256:}.tgz"
    # (the marker names the image and the layer: DEST unpacked for another image starts over)
    [ "$(cat "$DEST.layers/${d#sha256:}.done" 2>/dev/null)" = "$DIGEST $d" ] && continue
    if ! echo "${d#sha256:}  $f" | sha256sum -c --quiet 2>/dev/null; then
        H="Authorization: Bearer $(tok)"   # tokens expire in minutes
        curl -sfL -H "$H" "https://$R/v2/$REPO/blobs/$d" -o "$f" || { echo "fetch of $d failed"; exit 1; }
        echo "${d#sha256:}  $f" | sha256sum -c --quiet
    fi
    # whiteouts: .wh.NAME removes NAME, .wh..wh..opq empties the directory
    tar tzf "$f" | { grep -E '(^|/)\.wh\.' || true; } | while read -r w; do
        dir=$(dirname "$w"); base=$(basename "$w")
        if [ "$base" = .wh..wh..opq ]; then
            t=$(inside "$dir") && [ "$t" != "$D" ] && find "$t" -mindepth 1 -maxdepth 1 -exec rm -rf {} + 2>/dev/null || true
        else
            # (the directory resolved, the name itself not: a link named there goes, not
            # what it points to)
            n=${base#.wh.}
            case $n in ""|.|..) continue ;; esac
            t=$(inside "$dir") && rm -rf "$t/$n" || true
        fi
    done
    # (GNU tar strips a leading / and refuses members with "..", but it DOES follow symbolic
    # links already in DEST when it creates a member under one: see the header)
    tar xzf "$f" -C "$DEST" --exclude='*.wh.*' --numeric-owner
    echo "layer $d done"
    echo "$DIGEST $d" > "$DEST.layers/${d#sha256:}.done"
done
echo PULL-OK
