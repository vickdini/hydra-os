#!/bin/bash
# hydra-update refresh (w28-u): Docker's start script (install-services.sh docker), when
# Docker was installed here by it.
T=/usr/share/hydra/tools
# (review 1 P2: removed again by install-services.sh --remove or apt: the start script may stay,
# the package not; and HYDRA_NO_APT: the install script never installs packages here)
[ -e /usr/local/sbin/hydra-docker-start ] || { echo "Docker not installed: skipped"; exit 0; }
dpkg-query -W -f '${db:Status-Abbrev}' docker.io 2>/dev/null | grep -q '^.i' || { echo "docker.io not installed: skipped"; exit 0; }
# (the system manager switched off: install-services.sh refuses; nothing to refresh)
sed 's/^[[:space:]]*//; s/[[:space:]]*$//' /etc/hydra/systemd-system.conf 2>/dev/null | grep -qx 'Manager=off' \
    && { echo "Manager=off (/etc/hydra/systemd-system.conf): skipped"; exit 0; }
HYDRA_NO_APT=1 bash "$T/services/install-services.sh" docker > /var/log/hydra-update-docker.log 2>&1 || { tail -3 /var/log/hydra-update-docker.log; echo "FAILED: install-services.sh docker"; exit 1; }
echo "docker refreshed ($(tail -1 /var/log/hydra-update-docker.log))"
