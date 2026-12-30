#!/bin/sh
# rootcause collector — gather privilege-escalation evidence from a Linux host.
#
# READ-ONLY: it only runs enumeration commands (id, find, getcap, cat, uname).
# It changes nothing on the target. Pipe the output into rootcause:
#
#     ./collect.sh > ev.txt        # on the target (or over your shell)
#     rootcause ev.txt             # on your machine
#
# or in one go if rootcause is installed on the target:
#     ./collect.sh | rootcause
set -u

section() { printf '\n=== ROOTCAUSE SECTION: %s ===\n' "$1"; }

section id
id 2>/dev/null

section groups
groups 2>/dev/null

section sudo
# -n never prompts for a password, so this can't hang. But on many boxes even
# *listing* the rules needs a password, so this comes back empty while real
# NOPASSWD rules (a very common root) stay hidden. When that happens we leave a
# note so you know to run `sudo -l` yourself and feed it with --section sudo.
sudo_out=$(sudo -n -l 2>/dev/null </dev/null)
if [ -n "$sudo_out" ]; then
    printf '%s\n' "$sudo_out"
elif command -v sudo >/dev/null 2>&1; then
    # sudo is installed but we couldn't list rules without a password (or this old
    # sudo lacks -n). Leave a note so you run `sudo -l` yourself — NOPASSWD rules,
    # a very common root, hide here otherwise.
    echo "# rootcause-note: couldn't list sudo rules without a password — run 'sudo -l' and pipe it with --section sudo"
fi

section suid
find / -perm -4000 -type f 2>/dev/null

section sgid
find / -perm -2000 -type f 2>/dev/null

section caps
if command -v getcap >/dev/null 2>&1; then
    getcap -r / 2>/dev/null
else
    # getcap is often missing for a low-priv user even when a cap_setuid binary
    # exists; an empty result here is "unknown", not "none". Leave a note.
    echo "# rootcause-note: getcap not installed — capabilities not enumerated; check as root or with /sbin/getcap"
fi

section crontab
cat /etc/crontab 2>/dev/null
for d in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly; do
    [ -d "$d" ] && for f in "$d"/*; do [ -f "$f" ] && { echo "# $f"; cat "$f" 2>/dev/null; }; done
done
crontab -l 2>/dev/null

section writable
# sensitive locations only, to stay fast and quiet
find /etc /opt /srv /usr/local /var/www /root -writable 2>/dev/null
for f in /etc/passwd /etc/shadow /etc/sudoers; do [ -w "$f" ] && echo "$f"; done
[ -d /etc/sudoers.d ] && find /etc/sudoers.d -writable 2>/dev/null

section sudover
sudo --version 2>/dev/null | head -1

section creds
# a readable password store is an instant win
[ -r /etc/shadow ] && echo /etc/shadow
[ -r /etc/sudoers ] && echo /etc/sudoers
# readable secrets a low-priv user often finds (paths only, never contents)
# prune the public-cert stores: they hold ~100 world-readable *.pem CA certs
# that are not credentials and would bury the real findings.
find /home /root /var/www /opt /etc -type f -readable \
  -not -path '*/certs/*' 2>/dev/null \( \
  -name 'id_rsa' -o -name 'id_dsa' -o -name 'id_ecdsa' -o -name 'id_ed25519' \
  -o -name '*.pem' -o -name '.env' -o -name 'wp-config.php' -o -name '*.kdbx' \
  -o -name 'credentials' -o -name '.netrc' \
  -o -name '*.ovpn' -o -name 'auth.txt' \
  -o -name '.bash_history' -o -name '.mysql_history' -o -name '.zsh_history' \) 2>/dev/null

section path
echo "$PATH"

section nfs
cat /etc/exports 2>/dev/null

section kernel
uname -a 2>/dev/null

section os
cat /etc/os-release 2>/dev/null

printf '\n'
