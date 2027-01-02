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


_SUDO_TAGS = ("NOPASSWD", "PASSWD", "NOEXEC", "EXEC", "SETENV", "NOSETENV",
              "LOG_INPUT", "NOLOG_INPUT", "LOG_OUTPUT", "NOLOG_OUTPUT",
              "MAIL", "NOMAIL", "FOLLOW", "NOFOLLOW", "INTERCEPT", "NOINTERCEPT")
_TAG_RE = re.compile(r"^(" + "|".join(_SUDO_TAGS) + r")\s*:\s*")


def _tagged_commands(text: str, state: bool) -> tuple[list[tuple[str, bool]], bool]:
    """Split a comma-separated sudoers command list into (command, nopasswd)
    pairs. A NOPASSWD:/PASSWD: tag applies to the commands that follow it, so
    the password state is tracked left-to-right and returned for a wrap."""
    out: list[tuple[str, bool]] = []
    for item in text.split(","):
        item = item.strip()
        while True:
            m = _TAG_RE.match(item)
            if not m:
                break
            if m.group(1) == "NOPASSWD":
                state = True
            elif m.group(1) == "PASSWD":
                state = False
            item = item[m.end():].strip()
        if item:
            out.append((item, state))
    return out, state


def parse_sudo(text: str) -> dict:
    """Parse `sudo -l`."""
    defaults = {"env_keep": [], "setenv": False}
    for m in re.finditer(r"env_keep\+?=\"?([^\"\n]+)", text):
        defaults["env_keep"] += re.split(r"[,\s]+", m.group(1).strip())
    if re.search(r"\bsetenv\b", text):
        defaults["setenv"] = True
    defaults["env_keep"] = [e for e in defaults["env_keep"] if e]

    entries: list[dict] = []
    cur_runas: str | None = None
    cur_pairs: list[tuple[str, bool]] = []  # (command, nopasswd) for one entry
    state = False  # current password state, carried across wrapped lines
    expect_more = False  # previous line ended with ',' or '\', so a wrap follows

    def flush() -> None:
        # One sudoers entry can change its password state partway through its
        # command list, so split it into one entry per run of same-state commands.
        i = 0
        while i < len(cur_pairs):
            s = cur_pairs[i][1]
            cmds = []
            while i < len(cur_pairs) and cur_pairs[i][1] == s:
                cmds.append(cur_pairs[i][0])
                i += 1
            entries.append({"runas": cur_runas, "nopasswd": s, "commands": cmds})
        cur_pairs.clear()

    for raw in text.splitlines():
        stripped = raw.strip()
        cont = stripped[:-1].strip() if stripped.endswith("\\") else stripped
        wrapped = stripped.endswith("\\") or cont.endswith(",")
        if cont.startswith("("):
            m = re.match(r"\(([^)]*)\)\s*(.*)", cont)
            if not m:
                expect_more = False
                continue
            flush()
            cur_runas = m.group(1).strip()
            state = False
            pairs, state = _tagged_commands(m.group(2).strip(), state)
            cur_pairs.extend(pairs)
            expect_more = wrapped
        elif cur_runas is not None and expect_more and cont:
            # a wrapped continuation of the previous entry's command list
            pairs, state = _tagged_commands(cont, state)
            cur_pairs.extend(pairs)
            expect_more = wrapped
        else:
            expect_more = False
    flush()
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
    "kernel": parse_kernel,
    "sudover": parse_sudover,
    "creds": parse_lines,
    "pspy": parse_pspy,
    "path": lambda t: t.strip(),
}
