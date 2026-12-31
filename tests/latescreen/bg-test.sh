#!/bin/bash
# w30-d review 1: tools/remote/w30d-login-background.sh on a scratch tree (WSL root, no Qt:
# W30D_FAKE_SCALE copies instead of scaling). Checks: a system package gets its picture; a
# user's wallpaper outside the system directory is skipped; a planted link at the target
# is never written through; a list entry pointing elsewhere is never removed by undo;
# paths with spaces work.
set -u
S=$(cd "$(dirname "$0")/../.." && pwd)/tools/remote/w30d-login-background.sh
T=$(mktemp -d /tmp/w30d-bg.XXXXXX)
trap 'rm -rf "$T"' EXIT
export W30D_WP=$T/usr/share/wallpapers W30D_HOMES=$T/home W30D_ETC=$T/etc W30D_LIST=$T/var/list W30D_FAKE_SCALE=1
mkdir -p "$W30D_WP/Next/contents/images" "$W30D_WP/My Pack/contents/images" "$W30D_WP/Linked/contents/images" \
    "$T/home/u/.config" "$T/home/u/wp/Own/contents/images" "$T/etc/xdg" "$T/var" "$T/secret"
chmod -R go-w "$T/usr"
echo next > "$W30D_WP/Next/contents/images/5120x2880.png"
echo mine > "$W30D_WP/My Pack/contents/images/3840x2160.png"
echo link > "$W30D_WP/Linked/contents/images/3840x2160.png"
echo own > "$T/home/u/wp/Own/contents/images/3840x2160.png"
echo victim > "$T/secret/passwd"
# A planted link where the picture goes (as a user could not, but as the old code followed)
ln -s "$T/secret/passwd" "$W30D_WP/Linked/contents/images/1920x1080.png"
# The user's configuration: their own package, a system package by a path with spaces, a
# link into the system directory from their home
ln -s "$W30D_WP/My Pack" "$T/home/u/pack-link"
printf 'Image=file://%s\nImage=file://%s/\nImage=%s\n' "$T/home/u/wp/Own" "$W30D_WP/My Pack" "$W30D_WP/Linked" > "$T/home/u/.config/kscreenlockerrc"
ok=0; bad=0
check() { if eval "$2"; then echo "PASS $1"; ok=$((ok+1)); else echo "FAIL $1"; bad=$((bad+1)); fi; }
out=$(bash "$S" install 1920x1080 2>&1); echo "$out" | sed 's/^/  | /'
check "Next got its 1920x1080 picture" '[ -f "$W30D_WP/Next/contents/images/1920x1080.png" ]'
check "a package with a space in its name" '[ -f "$W30D_WP/My Pack/contents/images/1920x1080.png" ]'
check "the user's own wallpaper skipped and said so" '[ ! -e "$T/home/u/wp/Own/contents/images/1920x1080.png" ] && echo "$out" | grep -q "skipped (not a system wallpaper"'
check "the planted link not written through" '[ "$(cat "$T/secret/passwd")" = victim ] && [ -L "$W30D_WP/Linked/contents/images/1920x1080.png" ]'
check "no temporary directories left" '[ -z "$(find "$W30D_WP" -name ".w30d.*")" ]'
check "the list holds exactly the two pictures" '[ "$(wc -l < "$W30D_LIST")" = 2 ]'
# A list entry swapped for something else, and one outside
printf '%s\n' "$T/secret/passwd" "$W30D_WP/Linked/contents/images/1920x1080.png" >> "$W30D_LIST"
out=$(bash "$S" undo 2>&1); echo "$out" | sed 's/^/  | /'
check "undo removed the pictures it made" '[ ! -e "$W30D_WP/Next/contents/images/1920x1080.png" ] && [ ! -e "$W30D_WP/My Pack/contents/images/1920x1080.png" ]'
check "undo left the file outside alone" '[ "$(cat "$T/secret/passwd")" = victim ]'
check "undo left the link alone" '[ -L "$W30D_WP/Linked/contents/images/1920x1080.png" ]'
check "the packages' own pictures stay" '[ -f "$W30D_WP/Next/contents/images/5120x2880.png" ] && [ -f "$W30D_WP/My Pack/contents/images/3840x2160.png" ]'
echo "login background script: $ok/$((ok+bad))"
[ $bad = 0 ]
