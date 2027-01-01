# Written by Hydra's install-webrtc.sh (wave 31, group 31-R): KWin shares the screen only when
# it draws with OpenGL; Hydra's sessions draw in software (KWIN_COMPOSE=Q) unless the GPU may
# be used. The session of the user web remote desktop is on for draws with OpenGL (the GPU's
# driver where Hydra drives it, else Mesa's llvmpipe), as hydra-rdp.sh does for RDP.
if [ -f /etc/hydra/webrtc/enabled ] && [ "$(cat /etc/hydra/webrtc/user 2>/dev/null)" = "$(id -un)" ]; then
    export KWIN_COMPOSE=
fi
