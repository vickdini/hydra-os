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
# desktops made before, and panels added later (from the login after the one that added
# them: a panel's settings exist only once Plasma has written them).
#
# Only panels without an opacity of their own are changed: choosing Adaptive or Translucent
# in a panel's settings writes the key (0 or 2), and that choice stays. One pass over the
# file finds the panels; nothing else runs when there is nothing to do.
(
    rc=${XDG_CONFIG_HOME:-$HOME/.config}/plasmashellrc
    [ -r "$rc" ] || exit 0
    # The IDs of [PlasmaViews][Panel N] groups that have no panelOpacity key of their own
    # (keys of subgroups such as [PlasmaViews][Panel N][Defaults] do not count)
    ids=$(awk '
        /^\[/ {
            cur = ""
            if (match($0, /^\[PlasmaViews\]\[Panel [0-9]+\]/)) {
                id = substr($0, 21, RLENGTH - 21)
                seen[id] = 1
                if ($0 == "[PlasmaViews][Panel " id "]") cur = id
            }
            next
        }
        cur != "" && /^panelOpacity[ \t]*(=|\[)/ { has[cur] = 1 }
        END { for (id in seen) if (!(id in has)) print id }
    ' "$rc")
    [ -n "$ids" ] || exit 0
    command -v kwriteconfig6 > /dev/null || exit 0
    for id in $ids; do
        # 1: Opaque (0 Adaptive, 2 Translucent)
        kwriteconfig6 --file plasmashellrc --group PlasmaViews --group "Panel $id" --key panelOpacity 1 > /dev/null 2>&1
    done
)
:
