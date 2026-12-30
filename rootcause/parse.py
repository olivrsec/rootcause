"""Turn raw command output into structured evidence the engine can reason over.

Input is a *bundle*: the stdout of collect.sh, where each command's output is
preceded by a line like `=== ROOTCAUSE SECTION: sudo ===`. Individual sections
can also be parsed on their own (e.g. piping `sudo -l` straight in).
"""
from __future__ import annotations

import re

MARKER = re.compile(r"^===\s*ROOTCAUSE SECTION:\s*(\S+)\s*===\s*$", re.M)


def split_bundle(text: str) -> dict[str, str]:
    """Split a collected bundle into {section_name: body}."""
    parts = MARKER.split(text)
    if len(parts) == 1:
        return {}  # no markers: caller falls back to single-section parsing
    out: dict[str, str] = {}
    # parts = [preamble, name1, body1, name2, body2, ...]
    for i in range(1, len(parts), 2):
        out[parts[i].lower()] = parts[i + 1].strip("\n")
    return out


def parse_id(text: str) -> dict:
    """uid=1000(bob) gid=1000(bob) groups=1000(bob),27(sudo),999(docker)"""
    user = None
    groups: list[str] = []
    m = re.search(r"uid=\d+\(([^)]+)\)", text)
    if m:
        user = m.group(1)
    mg = re.search(r"groups=(.+)", text)
    if mg:
        for g in mg.group(1).split(","):
            name = re.search(r"\(([^)]+)\)", g)
            if name:
                groups.append(name.group(1))
    # a bare `groups` command just lists names
    if not groups and "=" not in text:
        groups = text.split()
    return {"user": user, "groups": groups}


def parse_sudo(text: str) -> dict:
    """Parse `sudo -l`."""
    defaults = {"env_keep": [], "setenv": False, "secure_path": None, "noauth": False}
    for m in re.finditer(r"env_keep\+?=\"?([^\"\n]+)", text):
        defaults["env_keep"] += re.split(r"[,\s]+", m.group(1).strip())
    if re.search(r"\bsetenv\b", text):
        defaults["setenv"] = True
    if re.search(r"!authenticate|NOPASSWD", text):
        defaults["noauth"] = defaults["noauth"] or "!authenticate" in text
    ms = re.search(r"secure_path=(\S+)", text)
    if ms:
        defaults["secure_path"] = ms.group(1)
    defaults["env_keep"] = [e for e in defaults["env_keep"] if e]

    entries: list[dict] = []
    last: dict | None = None
    expect_more = False  # previous line ended with ',' or '\', so a wrap follows
    for raw in text.splitlines():
        stripped = raw.strip()
        cont = stripped[:-1].strip() if stripped.endswith("\\") else stripped
        wrapped = stripped.endswith("\\") or cont.endswith(",")
        if cont.startswith("("):
            m = re.match(r"\(([^)]*)\)\s*(.*)", cont)
            if not m:
                expect_more = False
                continue
            runas, rest = m.group(1).strip(), m.group(2).strip()
            nopasswd = False
            for tag in ("NOPASSWD:", "PASSWD:", "SETENV:", "NOEXEC:"):
                if tag in rest:
                    nopasswd = nopasswd or tag == "NOPASSWD:"
                    rest = rest.replace(tag, "").strip()
            commands = [c.strip() for c in rest.split(",") if c.strip()]
            last = {"runas": runas, "nopasswd": nopasswd, "commands": commands}
            entries.append(last)
            expect_more = wrapped
        elif last is not None and expect_more and cont:
            # a wrapped continuation of the previous entry's command list
            last["commands"] += [c.strip() for c in cont.split(",") if c.strip()]
            expect_more = wrapped
        else:
            expect_more = False
    # collect.sh leaves this note when listing was blocked by a password prompt
    locked = "rootcause-note:" in text and "password" in text
    return {"defaults": defaults, "entries": entries, "locked": locked}


def parse_suid(text: str) -> list[str]:
    """Paths of SUID files, from `find / -perm -4000` or an `ls -l` listing."""
    paths: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        fields = line.split()
        # ls -l perms column: 10 chars, or 11 with a trailing ACL '+' / SELinux '.'
        if fields[0][:1] in "-dlbcps" and 10 <= len(fields[0]) <= 11:
            if "s" in fields[0][:4].lower() and fields[-1].startswith("/"):
                paths.append(fields[-1])
        elif line.startswith("/"):
            paths.append(line)
    return paths


def parse_caps(text: str) -> list[tuple[str, str]]:
    """`getcap -r /` lines, in either format libcap has used:
    `/usr/bin/python3.9 cap_setuid=ep` (newer) or
    `/usr/bin/python3.9 = cap_setuid+ep` (older, still common on CTF boxes)."""
    out: list[tuple[str, str]] = []
    for line in text.splitlines():
        m = re.match(r"(/\S+)\s+=?\s*(cap_\S+)", line.strip())
        if m:
            out.append((m.group(1), m.group(2).lower()))
    return out


def parse_lines(text: str) -> list[str]:
    """Generic: non-empty, non-comment lines (for crontab, exports, writable lists)."""
    out = []
    for line in text.splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


def parse_kernel(text: str) -> str | None:
    """A kernel release like 4.4.0-116-generic from `uname -a`/`uname -r`."""
    m = re.search(r"\b(\d+\.\d+\.\d+[-\w.]*)", text)
    return m.group(1) if m else None


def parse_pspy(text: str) -> list[str]:
    """pspy lines -> commands run as root. `... CMD: UID=0 PID=42 | /bin/bash /x.sh`."""
    out = []
    for line in text.splitlines():
        m = re.search(r"\bUID=0\b.*?\|\s*(.+?)\s*$", line)
        if m:
            out.append(m.group(1))
    return out


def parse_sudover(text: str) -> str | None:
    """`Sudo version 1.8.31` -> 1.8.31 (keeps a trailing patch like 1.9.5p2)."""
    m = re.search(r"version\s+(\d+\.\d+\.\d+\w*)", text, re.I)
    if m:
        return m.group(1)
    m = re.search(r"\b(\d+\.\d+\.\d+\w*)", text)  # bare `sudo -V` number
    return m.group(1) if m else None


SINGLE_PARSERS = {
    "id": parse_id,
    "groups": parse_id,
    "sudo": parse_sudo,
    "suid": parse_suid,
    "sgid": parse_suid,
    "caps": parse_caps,
    "crontab": parse_lines,
    "writable": parse_lines,
    "nfs": parse_lines,
    "passwd": lambda t: t,
    "kernel": parse_kernel,
    "sudover": parse_sudover,
    "creds": parse_lines,
    "pspy": parse_pspy,
    "path": lambda t: t.strip(),
}
