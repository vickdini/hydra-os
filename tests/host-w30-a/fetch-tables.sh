#!/bin/sh
# Copies a machine's ACPI tables into tables/NAME/ for the "firmware tables" host tests
# (run as root on the machine, or in WSL as root for WSL's Hyper-V tables):
#   sh fetch-tables.sh NAME [SRC]     SRC: default /sys/firmware/acpi/tables
# Firmware tables are not committed (tables/ is ignored): the tests use what is there.
set -e
name=${1:?name}
src=${2:-/sys/firmware/acpi/tables}
dir="$(dirname "$0")/tables/$name"
mkdir -p "$dir"
for t in "$src"/DSDT "$src"/SSDT* "$src"/FACP; do
    [ -f "$t" ] && cat "$t" > "$dir/$(basename "$t")"
done
ls -l "$dir"
