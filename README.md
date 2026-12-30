# rootcause

**Offline Linux privilege-escalation analyzer.** Feed it the enumeration output from
a boot2root box or a post-exploitation web shell, and it prints a ranked, explained
list of ways to become root — each with the exact command to run.

It is the opposite of a scanner: it **never runs anything, never connects anywhere, and
never needs root**. It only reads text you already collected and reasons over it. That
makes it safe to run on your own machine against output you pasted from a target.

![rootcause analyzing a boot2root box](docs/demo.svg)

```
$ ./collect.sh | rootcause
rootcause: 4 findings   (2 critical  1 high  1 medium)

1. [CRITICAL] sudo find -> root shell (GTFOBins)  (firm)
   You may run /usr/bin/find via sudo; find can spawn a root shell.
   ! The sudo rule shown is `/usr/bin/find` — keep its path/args.
      $ sudo /usr/bin/find . -exec /bin/sh \; -quit
   see https://gtfobins.github.io/gtfobins/find/

2. [HIGH] sudo preserves LD_PRELOAD -> root shell  (firm)
   ...
```

## Why

On a boot2root, enumeration is easy; the hard part is looking at a wall of `sudo -l`,
SUID and cron output and knowing *which* line is the way in. `rootcause` does that
reading for you and hands you the escalation command, so you spend time exploiting
instead of grepping. It also works on the privilege-escalation phase of a real web
pentest, after you land a shell through the app.

## Install

Zero dependencies, pure Python 3.9+. Three ways:

```sh
# 1. single file — drop it anywhere, even on the target
make bundle && ./dist/rootcause.pyz --help

# 2. from source
python3 -m rootcause --help

# 3. as a command
pipx install .        # or: pip install .
```

## Use

**On the target** (or through your shell on it), gather read-only evidence:

```sh
./collect.sh > ev.txt           # writes a bundle; changes nothing on the box
```

**On your machine**, analyze it:

```sh
rootcause ev.txt                # ranked report
rootcause ev.txt -f md          # Markdown, ready to paste into a writeup
rootcause ev.txt -f json        # machine-readable
rootcause ev.txt --min high     # hide the low-signal noise
```

Got just one command's output? Skip the bundle:

```sh
sudo -l | rootcause --section sudo
getcap -r / 2>/dev/null | rootcause --section caps
```

Exit code is `1` when there is at least one firm critical/high path, so you can script it.

## What it looks for

| Area | Examples |
|------|----------|
| `sudo -l` | GTFOBins escapes, `(ALL) ALL`, NOPASSWD, `LD_PRELOAD`/`env_keep`, `SETENV`, `sudoedit` (CVE-2023-22809) |
| sudo version | Baron Samedit (CVE-2021-3156) |
| SUID / SGID | GTFOBins SUID escapes, PwnKit (`pkexec`), unusual custom SUID binaries |
| Capabilities | `cap_setuid`, `cap_dac_read_search`/`override` |
| Cron / pspy | writable root-run scripts, wildcard injection (`tar *`); reads `pspy` output too |
| Writable files | `/etc/passwd`, `/etc/shadow`, `/etc/sudoers*`, `/etc/ld.so.preload`, systemd units |
| Credentials | readable SSH private keys, `.env` / config files |
| Group membership | `docker`, `lxd`, `disk`, `adm` |
| NFS | `no_root_squash` exports |
| Kernel | Dirty COW, Dirty Pipe, very old kernels (flagged as last-resort) |

Known system SUIDs (`su`, `mount`, `passwd`, …) are suppressed so the report stays signal.

## How it is built

- `collect.sh` — a read-only enumerator that emits a sectioned text bundle.
- `parse.py` — turns each section into structured evidence.
- `engine.py` — plain rule functions (`evidence -> findings`); easy to extend.
- `gtfobins.py` — a curated, attributed slice of [GTFOBins](https://gtfobins.github.io).
- `report.py` — terminal, JSON, and Markdown output.

Every rule is a small pure function with a fixture test. Run `make test`.
Architecture and how to add a binary or a check: [docs/DESIGN.md](docs/DESIGN.md).

## Limits

- Advisory, not an exploiter: it tells you the path and the command; you run it.
- Rule- and knowledge-based: a trick not in the rules or in the GTFOBins slice won't show
  up. Adding one is a few lines in `engine.py` / `gtfobins.py`.
- Parsers target common tool output (`find`, `getcap`, `sudo -l`, `ls -l`). Odd formats
  may need `--section` or a tweak.

## Credits & license

Payload knowledge is derived from [GTFOBins](https://gtfobins.github.io) (CC BY 3.0) — see
[CREDITS.md](CREDITS.md). rootcause itself is MIT licensed ([LICENSE](LICENSE)).

Use it only on systems you are authorized to test.
