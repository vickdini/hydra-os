# Written by Hydra's install-rdp.sh (wave16 GV): KWin shares the screen (screen casts, remote
# desktop) only when it draws with OpenGL; Hydra's sessions draw in software (KWIN_COMPOSE=Q in
# /etc/environment) unless the GPU may be used. So the session of the user remote desktop is on
# for draws with OpenGL: on the GPU where Hydra drives it, else on the processor (Mesa's
# llvmpipe). Empty: KWin tries OpenGL first and falls back to software by itself.
if [ -f /etc/hydra/rdp/enabled ] && [ "$(cat /etc/hydra/rdp/user 2>/dev/null)" = "$(id -un)" ]; then
    export KWIN_COMPOSE=
fi
