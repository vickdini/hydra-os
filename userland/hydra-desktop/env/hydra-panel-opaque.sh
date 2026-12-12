# Written by Hydra: Plasma's panels (the taskbar) drawn opaque, set before the desktop starts
# (Plasma runs the scripts in /etc/xdg/plasma-workspace/env/ at the start of a session).
#
# Why: hovering a taskbar icon brightens it (Kirigami's icon shader raises the colours of the
# icon's premultiplied pixels, so its anti-aliased edge gets more colour than its alpha
# allows). Over Plasma's default "Adaptive" panel, which is translucent while no window is
# maximized, those pixels stay in the panel's half-transparent buffer, and KWin's software
# compositor (KWIN_COMPOSE=Q, Hydra's default) adds them to the wallpaper with 8-bit
# arithmetic that wraps: a channel past 255 starts again at 0, which drew a bright green
# fringe around the edges of hovered icons. On an opaque panel the extra colour is cut off at
# white when the icon is drawn, so the hover looks as Plasma means it to (a slightly brighter
# icon). The layout of new users sets the same (look-and-feel layout script); this covers
# desktops made before, and panels added later.
#
# Only panels without an opacity of their own are changed: a user who picks Adaptive or
# Translucent in the panel's settings keeps it (Plasma then writes the key itself).
(
    command -v kwriteconfig6 > /dev/null || exit 0
    rc=${XDG_CONFIG_HOME:-$HOME/.config}/plasmashellrc
    [ -r "$rc" ] || exit 0
    sed -n 's/^\[PlasmaViews\]\[Panel \([0-9][0-9]*\)\].*$/\1/p' "$rc" | sort -u | while read -r id; do
        if [ -z "$(kreadconfig6 --file plasmashellrc --group PlasmaViews --group "Panel $id" --key panelOpacity)" ]; then
            # 1: Opaque (0 Adaptive, 2 Translucent)
            kwriteconfig6 --file plasmashellrc --group PlasmaViews --group "Panel $id" --key panelOpacity 1
        fi
    done
)
