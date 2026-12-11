#!/bin/bash
# Hydra remote access (wave 16, group 16-R): lets the lab account in by SSH key.
# Run once on the Hydra machine, as root:
#
#   sudo add-lab-key PUBKEY_FILE      (or "-": the key line on standard input)
#   sudo add-lab-key --remove         undoes all of it
#
# Installed as /usr/local/sbin/add-lab-key by install-remote.sh; this is its source.
# What it does (each step safe to repeat):
#   1. the account hydra-lab: no password (none can be typed, the account is not locked for
#      keys), a home, the group sudo is NOT used: its own sudoers file instead;
#   2. /etc/sudoers.d/hydra-lab: "hydra-lab ALL=(ALL) NOPASSWD: ALL" (mode 0440, visudo -c);
#   3. the key into /etc/hydra/remote/authorized_keys/hydra-lab (root's file, the account
#      cannot change it); only an ssh-ed25519, ecdsa or rsa (3072 bits or more) public key;
#   4. this machine's own SSH host keys, the flag /etc/hydra/remote/enabled, and sshd
#      started now (hydra-remote-start); from then on at every boot.
# sshd accepts only this account, only with the key, only from private addresses
# (/etc/hydra/remote/sshd_config). See docs/remote-access.md.
set -u
PATH=/usr/sbin:/usr/bin:/sbin:/bin
ACCT=hydra-lab
DIR=/etc/hydra/remote
KEYS=$DIR/authorized_keys
SUDOERS=/etc/sudoers.d/hydra-lab
SDDM_HIDE=/etc/sddm.conf.d/hydra-lab.conf
die() { echo "add-lab-key: $*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "run as root (sudo add-lab-key ...)"
[ $# = 1 ] || die "usage: add-lab-key PUBKEY_FILE | - | --remove"

# The pid of our sshd, if it runs (the pid file may be an earlier boot's: /run is kept)
sshd_pid() {
    p=$(cat /run/hydra/sshd.pid 2>/dev/null)
    [ -n "$p" ] && [ "$(cat "/proc/$p/comm" 2>/dev/null)" = sshd ] && echo "$p"
}

if [ "$1" = --remove ]; then
    rm -f "$DIR/enabled" "$KEYS/$ACCT" "$SUDOERS"
    p=$(sshd_pid) && kill "$p" 2>/dev/null
    rm -f /run/hydra/sshd.pid
    pkill -u "$ACCT" 2>/dev/null
    if getent passwd "$ACCT" >/dev/null; then
        userdel -r "$ACCT" 2>/dev/null || userdel "$ACCT"
    fi
    rm -f "$SDDM_HIDE" "/var/lib/AccountsService/users/$ACCT"
    echo "add-lab-key: removed (account, key, sudoers file); the SSH server is stopped"
    echo "ADD-LAB-KEY REMOVED"
    exit 0
fi

# 1. The key: one line, a known type, checked by ssh-keygen
if [ "$1" = - ]; then
    LINE=$(head -c 16384 | grep -m1 -E '^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) ')
else
    [ -f "$1" ] || die "no file $1"
    LINE=$(head -c 16384 "$1" | grep -m1 -E '^(ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|ssh-rsa) ')
fi
[ -n "$LINE" ] || die "no public key line (ssh-ed25519, ecdsa-sha2-..., ssh-rsa) found"
case $LINE in *PRIVATE*) die "that is a private key: give the .pub file";; esac
# Only the type, the key and a plain comment: no options (from=, command=, ...) can come in
read -r TYPE BLOB COMMENT _ <<< "$LINE"
COMMENT=${COMMENT:-lab}
[[ $BLOB =~ ^[A-Za-z0-9+/=]+$ ]] || die "the key is damaged"
COMMENT=$(printf '%s' "$COMMENT" | tr -cd 'A-Za-z0-9@._-' | head -c 64)
T=$(mktemp)
trap 'rm -f "$T"' EXIT
printf '%s %s %s\n' "$TYPE" "$BLOB" "$COMMENT" > "$T"
INFO=$(ssh-keygen -l -f "$T" 2>/dev/null) || die "ssh-keygen does not accept the key"
BITS=${INFO%% *}
if [ "$TYPE" = ssh-rsa ] && [ "$BITS" -lt 3072 ]; then die "an RSA key needs 3072 bits or more (this one: $BITS)"; fi

# 2. The account
if ! getent passwd "$ACCT" >/dev/null; then
    # A system account (its number below 1000): login screens do not list it
    useradd --system -m -s /bin/bash -c "Hydra lab (remote tests)" "$ACCT" || die "useradd failed"
fi
# Not on the login screen (also for an account made before as an ordinary one)
mkdir -p /etc/sddm.conf.d /var/lib/AccountsService/users
printf '# add-lab-key: the remote test account is not offered on the login screen\n[Users]\nHideUsers=%s\n' "$ACCT" > "$SDDM_HIDE"
printf '[User]\nSystemAccount=true\n' > "/var/lib/AccountsService/users/$ACCT"
chmod 644 "$SDDM_HIDE"; chmod 600 "/var/lib/AccountsService/users/$ACCT"
# No password at all ("*": nothing typed can match), but not locked ("!"): sshd refuses
# locked accounts even for keys
usermod -p '*' "$ACCT" || die "usermod failed"
chage -E -1 -M -1 "$ACCT" 2>/dev/null
# Groups for the machine's hardware and logs (video for the screenshots)
for g in adm video render input; do getent group "$g" >/dev/null && usermod -aG "$g" "$ACCT"; done

# 3. sudo without a password (the account has none)
S=$(mktemp /etc/sudoers.d/.hydra-lab.XXXXXX)
printf '# Hydra remote access (add-lab-key): the lab account is root-equivalent; key-only, private addresses only.\n%s ALL=(ALL) NOPASSWD: ALL\n' "$ACCT" > "$S"
chmod 440 "$S"
chown root:root "$S"
if ! visudo -c -f "$S" >/dev/null; then
    rm -f "$S"
    die "visudo rejected the sudoers file"
fi
mv -f "$S" "$SUDOERS"
visudo -c >/dev/null || { rm -f "$SUDOERS"; die "visudo -c failed with the new file: removed"; }

# 4. The key, root's file
mkdir -p "$KEYS"
chmod 755 "$DIR" "$KEYS"
chown root:root "$DIR" "$KEYS"
install -m 644 -o root -g root "$T" "$KEYS/$ACCT"
[ -f "$DIR/sshd_config" ] || die "$DIR/sshd_config is missing (install-remote.sh not run?)"
: > "$DIR/enabled"
[ -s /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -q -t ed25519 -N '' -f /etc/ssh/ssh_host_ed25519_key >/dev/null 2>&1
/usr/local/libexec/hydra-remote-start
sleep 1
if sshd_pid >/dev/null; then
    echo "add-lab-key: $ACCT may log in with key $(ssh-keygen -l -f "$KEYS/$ACCT" | cut -d' ' -f2)"
    echo "add-lab-key: this machine's addresses: $(hostname -I 2>/dev/null || ip -4 -o addr 2>/dev/null | awk '{print $4}' | tr '\n' ' ')"
    echo "add-lab-key: host key $(ssh-keygen -l -f /etc/ssh/ssh_host_ed25519_key.pub | cut -d' ' -f2) (compare it at the first login)"
    echo "ADD-LAB-KEY OK"
else
    echo "add-lab-key: the key is installed, but sshd did not start: see /var/log/hydra-remote.log and /var/log/hydra-sshd.log"
    echo "ADD-LAB-KEY PARTIAL"
    exit 1
fi
