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
# -n never prompts for a password, so this can't hang. If a password is needed
# the entry stays hidden; run `sudo -l` yourself to see password-gated rules.
sudo -n -l 2>/dev/null

section suid
find / -perm -4000 -type f 2>/dev/null

section sgid
find / -perm -2000 -type f 2>/dev/null

section caps
getcap -r / 2>/dev/null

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
  -o -name 'credentials' -o -name '.netrc' \) 2>/dev/null

section path
echo "$PATH"

section nfs
cat /etc/exports 2>/dev/null

section kernel
uname -a 2>/dev/null

section os
cat /etc/os-release 2>/dev/null

printf '\n'
