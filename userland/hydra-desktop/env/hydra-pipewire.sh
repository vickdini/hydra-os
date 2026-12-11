# Written by Hydra (wave16 GV): PipeWire before KWin, so KWin's screen sharing (screen casts,
# remote desktop) finds it. startplasma sources this before it starts KWin.
if [ -x /usr/libexec/hydra-pipewire-start ]; then
    /usr/libexec/hydra-pipewire-start --wait </dev/null >/dev/null 2>&1
fi
