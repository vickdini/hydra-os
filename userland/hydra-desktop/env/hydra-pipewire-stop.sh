#!/bin/sh
# Written by Hydra (wave16 GV): the PipeWire this session started before KWin
# (hydra-pipewire-start) ends with the session, as the one autostart started did; startplasma
# runs this when the session ends. Otherwise it would keep the sound card from the next user.
pkill -u "$(id -u)" -x pipewire-pulse 2>/dev/null
pkill -u "$(id -u)" -x wireplumber 2>/dev/null
pkill -u "$(id -u)" -x pipewire 2>/dev/null
:
