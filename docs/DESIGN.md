# Design

rootcause is a small pipeline: **collect → split → parse → rules → report**. Every stage is
plain data in, plain data out, with no I/O side effects in the analysis path (the only thing that
touches the filesystem is reading the input file; the only thing that touches a target is the
separate `collect.sh`).

```
collect.sh ──► bundle text ──► split_bundle ──► {section: text}
                                                      │
                                      per-section parsers (parse.py)
                                                      ▼
                                              evidence dict
                                                      │
                                   rule functions (engine.py): evidence → [Finding]
                                                      ▼
                                      sort by (severity, confidence, id)
                                                      │
                                   terminal / json / markdown (report.py)
```

## Why this shape

- **Offline and inert by design.** The analysis never runs a command or opens a socket, so it is
  safe to point at untrusted output and trivial to test. All "danger" lives in `collect.sh`, which
  is deliberately read-only.
- **Rules are pure functions.** `engine.RULES` is a list of `evidence -> list[Finding]`. Each is
  independent, so adding or removing a check is local and testable. No framework, no registration.
- **Knowledge is data.** `gtfobins.GTFOBINS` is a table, not code. Payloads use a `{p}` placeholder
  substituted by `str.replace` (not `.format`) because the payloads are full of shell braces.
- **Findings carry everything the UI needs.** `Finding` holds severity, confidence, a one-line
  summary, ready commands, caveats, and references. Reporters are then dumb formatters.

## The data types

`Finding` (see `model.py`): `id`, `title`, `severity` (critical…info), `confidence`
(firm/likely/possible), `summary`, `commands[]`, `notes[]`, `refs[]`. Rank is
`(severity, confidence, id)` — most-wanted first.

Evidence is a plain dict keyed by section name; values are whatever that section's parser returns
(a list of SUID paths, a parsed-sudo dict, a kernel string, …).

## Extending it

**Add a binary** (most common): one line in `gtfobins.py`.

```python
"xxd": {"sudo": "sudo {p} /etc/shadow | xxd -r"},   # {p} = full path
```

If its basename differs from the GTFOBins key, add an entry to `ALIASES`. If it is a read/write
primitive rather than a shell, add it to `READ_PRIMITIVE` / `WRITE_PRIMITIVE` so the title stays
honest. If it needs an interactive keystroke, add a line to `HINTS`.

**Add a misconfiguration check:** write a `rule_x(ev) -> list[Finding]` in `engine.py` and append it
to `RULES`. Read from `ev[...]` (add a parser + `SINGLE_PARSERS` entry and a `collect.sh` section if
it needs new evidence). Give it a fixture-backed test.

**Keep false positives low.** Prefer `firm` only when the path is certain; use `likely`/`possible`
otherwise, and say what to verify in a note. The `clean.txt` fixture must stay at zero findings.

## Testing

`make test` runs stdlib `unittest` (no third-party deps). Two fixtures anchor the suite:
`boot2root.txt` (asserts the expected finding ids appear and are ranked correctly) and `clean.txt`
(asserts a well-configured box yields nothing). End-to-end behaviour against real tool output is
validated by running `collect.sh` inside throwaway Docker containers — never against the host.
