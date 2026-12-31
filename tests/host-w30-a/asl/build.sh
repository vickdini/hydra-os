#!/bin/sh
# Compiles the w30-a ASL test programs into .aml (run in WSL, needs iasl: apt install
# acpica-tools). The .aml files are committed so the host tests need no iasl.
set -e
cd "$(dirname "$0")"
for f in *.asl; do
    iasl -vs -ve -p "${f%.asl}" "$f" >/dev/null
done
ls -l *.aml
