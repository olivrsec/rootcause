# Changelog

All notable changes to rootcause. Format based on [Keep a Changelog](https://keepachangelog.com);
this project uses [semantic versioning](https://semver.org).

## Unreleased

### Fixed
- The sudo version check dropped the `pN` patch level, so the patched `1.9.5p2` was flagged
  as Baron Samedit (CVE-2021-3156) just like the vulnerable `1.9.5p1`. The suffix is now
  compared, and the vulnerable range is the single span `1.8.2`–`1.9.5p1`.
- A GTFOBins sudo finding was reported as a firm/critical root path even when sudoers pinned
  the command's arguments (e.g. `find /var/log -name '*.log'`), where sudo refuses the generic
  one-liner. Such rules are now reported at "possible" confidence with a note.
- `PASSWD:`/`NOPASSWD:` tags were tracked per **entry**, not per **command**, so a later
  `PASSWD:` command inherited an earlier `NOPASSWD:`. Tags now apply per command.
- Older `getcap` output (`path = cap_setuid+ep`) was silently ignored, so a `cap_setuid`
  root path was missed on boxes using the older libcap format.
- Public CA certificates under `*/certs/` were reported as readable private keys, flooding
  the output with ~100 false findings on any host with `ca-certificates`.
- `sudo vim`/`sed`/`nano`/`ed` were labeled as file-write primitives; they give an
  interactive root shell and are now labeled as such.

### Removed
- The `passwd` `--section` choice, which no rule consumed and `collect.sh` never produced
  (it analysed nothing). Dead `secure_path`/`noauth` fields in the sudo-defaults parser.

### Added
- Resolve a root cron job that runs a script by **bare name** (`* * * * * root overwrite.sh`)
  against the writable set, so a writable `/usr/local/bin/overwrite.sh` is flagged.
- Note when `sudo -l` can't be listed without a password, and when `getcap` is missing, instead
  of silently showing nothing — an empty result there means "unknown", not "safe".
- Collect readable stored-password files: VPN configs (`*.ovpn`, `auth.txt`) and shell
  histories (`.bash_history`, `.mysql_history`, `.zsh_history`).
- More GTFOBins: `iftop`, `apache2` (file read), `strace`, `scp`, `openssl`, `curl`.
- A reproducible end-to-end demo (`make demo-box`) that roots a throwaway Docker box.
- The clean-box test fixture now exercises the PATH and NFS rules, proving they stay silent
  on a normal host.

## 0.5.0

### Added
- Detect `sudoedit` rules vulnerable to CVE-2023-22809 (arbitrary root file write).
- Flag a `$PATH` containing `.`, an empty entry, or a relative entry (PATH-hijack of a SUID
  binary or a root cron job).
- More sudo GTFOBins: `gcc`/`cc`, `tcpdump`, `wget`, `ftp`, `screen`, `pkexec`, `emacs`,
  and others (86 binaries total).
- Match GTFOBins when a sudo rule names a bare binary, not only a full path.

### Fixed
- `sudo -l` command lists that wrap across lines were dropped; they are now folded correctly,
  and only on a real comma/backslash wrap so separate entries don't merge.
- SUID files were missed on SELinux (`.`) and ACL (`+`) systems, whose `ls -l` permission
  column is 11 characters.
- `(ALL, !root)` ranks high, not critical: it can't become root directly.
- A writable `/etc/sudoers.d` directory gets a working new-file command instead of a broken append.
- A writable output directory is no longer mistaken for a root-run cron script.

## 0.4.0

### Added
- Parse `pspy` output to find commands root runs on a schedule.
- Detect writable `/etc/ld.so.preload`, `/etc/crontab`, `/etc/cron.*`, `/etc/profile.d`
  login scripts, `/etc/init.d`, `/etc/rc.local`, and more systemd unit types
  (`.socket`/`.path`/`.timer`/`.mount`).
- Detect membership of the `shadow` group (read `/etc/shadow`).
- De-duplicate findings reported by more than one source (e.g. a job seen in both crontab and pspy).

## 0.3.0

### Added
- Expand the GTFOBins table to 78 binaries, including file-read primitives.
- Flag a readable `/etc/shadow` (crack the root hash) and a readable `/etc/sudoers`.
- Docker integration test: run `collect.sh` on a real vulnerable container, then analyze it.
- `docs/DESIGN.md` — architecture and how to add a binary or a rule.

## 0.2.0

### Fixed
- The single-file `.pyz` bundle now propagates the exit code (1 on a firm critical/high path).

## 0.1.0

- First release: offline Linux privilege-escalation analyzer. Reads enumeration output and
  prints ranked, explained paths to root, each with the command to run. Never executes
  anything, never connects anywhere, never needs root.
