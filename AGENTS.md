# Using rootcause with an AI agent

This file tells a coding/hacking agent (Claude Code, Cursor, etc.) how to drive
rootcause. Humans: see [README.md](README.md).

## What it is

rootcause reads Linux enumeration output and prints ranked, explained
privilege-escalation paths with the exact command for each. It **never executes
anything, never makes a network connection, and never needs root** — it only
reasons over text. That makes it safe for an agent to run unsupervised.

## When to reach for it

Use rootcause when the task involves getting root on a Linux host you are
authorized to test — a boot2root/CTF box, or after landing a shell through a web
app — and you have (or can collect) output like `sudo -l`, SUID/SGID lists,
`getcap`, cron, `id`, `/etc/exports`, or a kernel version.

Do **not** use it for: web-app exploitation, the initial foothold, Windows, or
non-x86 targets. It is Linux privilege-escalation only.

## How to run it

Collect read-only evidence on the target, analyze anywhere:

```sh
./collect.sh > ev.txt            # on the target; changes nothing
python3 -m rootcause ev.txt      # or ./dist/rootcause.pyz ev.txt
```

One command's output, without the bundle:

```sh
sudo -l | python3 -m rootcause --section sudo
getcap -r / 2>/dev/null | python3 -m rootcause --section caps
```

Single-file build to drop on a target (Python 3, no deps): `make bundle` →
`dist/rootcause.pyz`.

Flags an agent will want:

- `-f json` — parse findings programmatically (`id`, `severity`, `confidence`,
  `summary`, `commands[]`, `notes[]`, `refs[]`).
- `-f md` — Markdown for a writeup.
- `--min high` — drop low-signal findings.
- Exit code is `1` when a firm critical/high path exists, else `0`.

## How to act on the output

Findings are ranked (critical→info) with a confidence:

- `firm` — reliable; the `commands` are ready to run (adjust paths to the box).
- `likely` / `possible` — verify first. Examples: `pkexec`/PwnKit needs a
  vulnerable polkit version; kernel exploits (Dirty COW/Pipe) can crash the box,
  so try everything else first.

Always confirm you are authorized to test the target before running any command
rootcause suggests.

## Extending it in a task

- New escalation binary: one line in `rootcause/gtfobins.py` (`{p}` = full path).
- New misconfiguration check: a `rule_x(ev) -> list[Finding]` in
  `rootcause/engine.py`, appended to `RULES`, with a fixture test.
- Run `make test` (stdlib `unittest`, zero deps). See [docs/DESIGN.md](docs/DESIGN.md).
