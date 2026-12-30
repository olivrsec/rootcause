#!/bin/sh
# Reproducible end-to-end demo: build a throwaway Linux box with several classic
# privilege-escalation misconfigs, run the real collect.sh on it as a low-priv
# user, then analyze the result with rootcause. Nothing touches your host — the
# whole box is a Docker container that is deleted when the run ends.
#
#     sh demo/vulnbox.sh      (or: make demo-box)
#
# Needs Docker. rootcause itself never runs in the container; it only reads the
# text collect.sh produced.
set -eu

repo=$(cd "$(dirname "$0")/.." && pwd)

echo ">> building a throwaway vulnerable box in Docker (no changes to your host)"
ev=$(docker run --rm -v "$repo":/work:ro ubuntu:24.04 bash -c '
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null && apt-get install -y -qq sudo libcap2-bin python3 >/dev/null

  useradd -m bob

  # 1. sudo a GTFOBins binary with no password -> instant root shell
  echo "bob ALL=(root) NOPASSWD: /usr/bin/find" > /etc/sudoers.d/bob

  # 2. a capability that lets an interpreter set uid 0
  cp /usr/bin/python3 /opt/python3
  setcap cap_setuid+ep /opt/python3

  # 3. a root cron job that runs a world-writable script
  echo "* * * * * root /opt/backup.sh" > /etc/cron.d/backup
  echo "#!/bin/sh" > /opt/backup.sh
  chmod 777 /opt/backup.sh

  # 4. bob is in the shadow group -> can read the hashes
  usermod -aG shadow bob

  # collect read-only evidence exactly as you would on a target box
  su bob -c "sh /work/collect.sh"
' 2>/dev/null)

echo ">> analyzing the collected evidence with rootcause"
echo
printf '%s\n' "$ev" | "${PY:-python3}" -m rootcause --color always
