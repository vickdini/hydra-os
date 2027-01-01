#!/bin/bash
# vm-guest.sh PHASE: the guest side of tools/webrtc/test/vm_test.py (wave 31, group 31-R),
# fetched over QEMU's user network (SC_URL, the host's server at 10.0.2.2). Test-only: it
# makes a throwaway VM overlay into a test machine; never run it on a real computer.
#
#   setup   (Hydra shell boot, as the desktop user; root through sudo with SC_PW) installs
#           the web remote desktop from the host's payload, turns it on for USER, logs USER in
#           at boot (SDDM autologin, not locked) and starts the test agent in the session
#   agent   (in the session, from its autostart) asks the host for commands (GET /cmd) and
#           posts what they print (POST /result), until the host says "exit"
set -u
U=${2:-hydra}
URL=${SC_URL:-http://10.0.2.2:18480}
root() {
    if sudo -n true 2>/dev/null; then
        sudo -n "$@"
    else
        printf '%s\n' "${SC_PW:-}" | sudo -S -p '' "$@"
    fi
}
case $1 in
setup)
    cd /tmp || exit 1
    curl -sf "$URL/install-webrtc.sh" -o /tmp/iw.sh && curl -sf "$URL/hydra-webrtc-files.tar.gz" -o /tmp/hw.tgz || { echo "W31R-SETUP FAIL download"; exit 1; }
    SUM=$(sha256sum /tmp/hw.tgz | cut -d' ' -f1)
    t0=$(date +%s)
    root bash /tmp/iw.sh /tmp/hw.tgz "$SUM" 2>&1 | tail -8
    echo "W31R install took $(( $(date +%s) - t0 )) s"
    root hydra-webrtc on "$U" 2>&1
    root bash -c "mkdir -p /etc/sddm.conf.d && printf '[Autologin]\nUser=%s\nSession=plasma\nRelogin=false\n' '$U' > /etc/sddm.conf.d/zz-w31r-test.conf"
    H=$(getent passwd "$U" | cut -d: -f6)
    mkdir -p "$H/.config/autostart" "$H/.local/bin"
    # (the host is 10.0.2.2, or 192.0.2.2 in the public-address boot)
    cat > "$H/.local/bin/w31r-agent" <<'AGENT'
#!/bin/bash
sleep 5
while :; do
    for h in 10.0.2.2 192.0.2.2; do
        if curl -sf -m 5 "http://$h:18480/vm-guest.sh" -o /tmp/w31r-g.sh; then
            SC_URL=http://$h:18480 exec /bin/bash /tmp/w31r-g.sh agent
        fi
    done
    sleep 2
done
AGENT
    chmod 755 "$H/.local/bin/w31r-agent"
    printf '[Desktop Entry]\nType=Application\nName=w31r test agent\nExec=%s\nNoDisplay=true\n' "$H/.local/bin/w31r-agent" > "$H/.config/autostart/w31r-agent.desktop"
    # no screen locking while the test runs, no Konsole questions
    kwriteconfig6 --file kscreenlockerrc --group Daemon --key Autolock --type bool false
    kwriteconfig6 --file kscreenlockerrc --group Daemon --key LockOnStart --type bool false
    hydra-webrtc status
    echo "W31R-SETUP DONE"
    ;;
update)
    # the tree's files as they are now, and on again (a shell boot: the next desktop starts
    # with it on)
    rm -rf /tmp/w31rx && mkdir /tmp/w31rx && curl -sf "$URL/hydra-webrtc-files.tar.gz" -o /tmp/w31rx/p.tgz &&
        tar -xzf /tmp/w31rx/p.tgz -C /tmp/w31rx && root cp -a /tmp/w31rx/root/. / && echo "W31R files updated"
    root hydra-webrtc on "$U" 2>&1
    echo "W31R-UPDATE DONE"
    ;;
agent)
    n=0
    echo "agent up $(date +%T)" | curl -sf -X POST --data-binary @- "$URL/result?n=hello" >/dev/null
    while :; do
        c=$(curl -sf "$URL/cmd?n=$n") || { sleep 1; continue; }
        [ -z "$c" ] && { sleep 0.5; continue; }
        [ "$c" = exit ] && exit 0
        out=$(bash -c "$c" 2>&1 | head -c 200000)
        printf '%s\n' "$out" | curl -sf -X POST --data-binary @- "$URL/result?n=$n" >/dev/null
        n=$((n + 1))
    done
    ;;
esac
