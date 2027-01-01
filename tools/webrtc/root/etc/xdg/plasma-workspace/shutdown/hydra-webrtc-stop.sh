#!/bin/sh
# Hydra web remote desktop: stops this user's server at logout (its TERM trap takes the
# portal permission back)
pkill -TERM -u "$(id -u)" -f '^/bin/bash /usr/local/libexec/hydra-webrtc-session' 2>/dev/null
pkill -TERM -u "$(id -u)" -f '^/usr/bin/python3 -I /usr/local/libexec/hydra-webrtc-server' 2>/dev/null
exit 0
