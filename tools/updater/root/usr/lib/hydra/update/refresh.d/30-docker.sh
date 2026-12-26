#!/bin/bash
# hydra-update refresh (w28-u): Docker's start script (install-services.sh docker), when
# Docker was installed here by it.
T=/usr/share/hydra/tools
[ -e /usr/local/sbin/hydra-docker-start ] || { echo "Docker not installed: skipped"; exit 0; }
bash "$T/services/install-services.sh" docker > /var/log/hydra-update-docker.log 2>&1 || { tail -3 /var/log/hydra-update-docker.log; echo "FAILED: install-services.sh docker"; exit 1; }
echo "docker refreshed ($(tail -1 /var/log/hydra-update-docker.log))"
