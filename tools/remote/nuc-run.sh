#!/bin/bash
# nuc-run.sh: run one command on a Hydra machine over ssh as hydra-lab (wave 16, group 16-R).
#
#   nuc-run.sh [-p PORT] [-k KEY] [-K KNOWN_HOSTS] HOST CMD...
#
# KEY: the private key whose public half add-lab-key installed (default $HYDRA_LAB_KEY,
# else ~/.ssh/hydra-lab). KNOWN_HOSTS: the file with the machine's host key (default
# $HYDRA_LAB_KNOWN_HOSTS, else ~/.ssh/hydra-lab.known_hosts); the first contact records it
# (accept-new), a changed host key is refused. CMD runs in the login shell; use sudo in it
# for root (hydra-lab may sudo without a password). The exit status is the command's.
set -u
PORT=22
KEY=${HYDRA_LAB_KEY:-$HOME/.ssh/hydra-lab}
KH=${HYDRA_LAB_KNOWN_HOSTS:-$HOME/.ssh/hydra-lab.known_hosts}
while getopts "p:k:K:" o; do
    case $o in p) PORT=$OPTARG ;; k) KEY=$OPTARG ;; K) KH=$OPTARG ;; *) exit 2 ;; esac
done
shift $((OPTIND - 1))
[ $# -ge 2 ] || { sed -n '3,10p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
HOST=$1; shift
[ -r "$KEY" ] || { echo "nuc-run: no key $KEY" >&2; exit 2; }
exec ssh -i "$KEY" -p "$PORT" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=15 \
    -o UserKnownHostsFile="$KH" -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=15 \
    -o ServerAliveCountMax=4 "hydra-lab@$HOST" -- "$@"
