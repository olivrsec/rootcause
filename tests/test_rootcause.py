"""Zero-dependency test suite: run with `python3 -m unittest -v`."""
import contextlib
import io
import json
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

from rootcause import __version__, gtfobins, model as m, parse, report
from rootcause.cli import main
from rootcause.engine import analyze, build_evidence

FIX = os.path.join(os.path.dirname(__file__), "fixtures")


def load(name):
    with open(os.path.join(FIX, name), encoding="utf-8") as fh:
        return fh.read()


def ids(findings):
    return {f.id for f in findings}


class TestModel(unittest.TestCase):
    def test_no_dataclasses_import(self):
        import subprocess
        import sys
        out = subprocess.run(
            [sys.executable, "-c",
             "import rootcause.model, sys; "
             "print('dataclasses' in sys.modules, 'inspect' in sys.modules)"],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        self.assertEqual(out, "False False")

    def test_list_defaults_not_shared(self):
        a = m.Finding(id="a", title="t", severity="low", confidence="firm", summary="s")
        b = m.Finding(id="b", title="t", severity="low", confidence="firm", summary="s")
        a.commands.append("x")
        a.notes.append("x")
        a.refs.append("x")
        self.assertIsNot(a.commands, b.commands)
        self.assertIsNot(a.notes, b.notes)
        self.assertIsNot(a.refs, b.refs)
        self.assertEqual(b.commands, [])
        self.assertEqual(b.notes, [])
        self.assertEqual(b.refs, [])


class TestGtfobins(unittest.TestCase):
    def test_every_template_expands(self):
        # No template may leave an unexpanded {p}; lookup() must substitute the path.
        for name, funcs in gtfobins.GTFOBINS.items():
            for func in funcs:
                out = gtfobins.lookup("/usr/bin/" + name, func)
                self.assertIsNotNone(out)
                self.assertNotIn("{p}", out)

    def test_normalise_versioned(self):
        self.assertEqual(gtfobins.normalise("/usr/bin/python3.11"), "python3")
        self.assertEqual(gtfobins.normalise("/usr/bin/vim"), "vim")
        self.assertEqual(gtfobins.normalise("/bin/bash"), "bash")

    def test_lookup_substitutes_full_path(self):
        cmd = gtfobins.lookup("/usr/bin/find", "suid")
        self.assertIn("/usr/bin/find", cmd)
        self.assertIsNone(gtfobins.lookup("/usr/bin/nosuchbin", "suid"))

    def test_common_ctf_binaries_known(self):
        for name in ("gcc", "tcpdump", "wget", "ftp", "screen", "pkexec", "emacs"):
            self.assertIsNotNone(gtfobins.lookup("/usr/bin/" + name, "sudo"), name)
        self.assertEqual(gtfobins.normalise("/usr/bin/cc"), "gcc")  # alias

    def test_iftop_and_apache2_are_known(self):
        # both are real GTFOBins pages; found as "review" before, now proper roots
        self.assertIsNotNone(gtfobins.lookup("/usr/sbin/iftop", "sudo"))
        fs = analyze(build_evidence({"sudo": "(root) NOPASSWD: /usr/sbin/apache2"}))
        f = next(x for x in fs if x.id == "sudo-gtfo-apache2")
        self.assertIn("read any file", f.title)

    def test_read_primitive_titled_accurately(self):
        fs = analyze(build_evidence({"sudo": "(root) NOPASSWD: /usr/bin/cat"}))
        f = next(x for x in fs if x.id == "sudo-gtfo-cat")
        self.assertIn("read any file", f.title)
        self.assertNotIn("root shell", f.title)

    def test_editor_sudo_is_a_shell_not_a_write_primitive(self):
        # vim/sed/nano/ed sudo payloads spawn a root shell; they must not be
        # mislabeled as a mere "write files as root" primitive.
        for b in ("vim", "sed", "nano", "ed"):
            f = next(x for x in analyze(build_evidence(
                {"sudo": f"(root) NOPASSWD: /usr/bin/{b}"})) if x.id == f"sudo-gtfo-{b}")
            self.assertIn("root shell", f.title, b)
            self.assertNotIn("write files", f.title, b)

    def test_genuine_write_primitive_still_labeled(self):
        for b in ("tee", "dd"):
            f = next(x for x in analyze(build_evidence(
                {"sudo": f"(root) NOPASSWD: /usr/bin/{b}"})) if x.id == f"sudo-gtfo-{b}")
            self.assertIn("write files as root", f.title, b)


class TestParse(unittest.TestCase):
    def test_sudo_entries(self):
        s = parse.parse_sudo(
            "User bob may run the following commands:\n"
            "    (root) NOPASSWD: /usr/bin/find\n"
            "    (ALL : ALL) ALL\n"
            "Matching Defaults entries:\n    env_keep+=LD_PRELOAD, setenv\n")
        self.assertTrue(s["entries"][0]["nopasswd"])
        self.assertEqual(s["entries"][0]["commands"], ["/usr/bin/find"])
        self.assertEqual(s["entries"][1]["commands"], ["ALL"])
        self.assertIn("LD_PRELOAD", s["defaults"]["env_keep"])
        self.assertTrue(s["defaults"]["setenv"])

    def test_sudo_wrapped_command_list(self):
        # real `sudo -l` wraps long lists across lines; none may be dropped
        s = parse.parse_sudo(
            "User bob may run the following commands on host:\n"
            "    (root) NOPASSWD: /usr/bin/vim, /usr/bin/find,\n"
            "        /usr/bin/less\n")
        self.assertEqual(s["entries"][0]["commands"],
                         ["/usr/bin/vim", "/usr/bin/find", "/usr/bin/less"])
        # a backslash wrap, and a bare-name command (sudoedit) on the next line
        s2 = parse.parse_sudo(
            "    (root) NOPASSWD: /usr/bin/gcc, \\\n        sudoedit /etc/nginx.conf\n")
        self.assertEqual(s2["entries"][0]["commands"],
                         ["/usr/bin/gcc", "sudoedit /etc/nginx.conf"])

    def test_sudo_two_entries_not_merged(self):
        # without a trailing comma/backslash, separate lines stay separate entries
        s = parse.parse_sudo("    (root) /usr/bin/a\n    (bob) /usr/bin/b\n")
        self.assertEqual(len(s["entries"]), 2)
        self.assertEqual(s["entries"][0]["commands"], ["/usr/bin/a"])

    def test_sudo_passwd_tag_is_per_command(self):
        # a PASSWD: tag mid-list must not leak the NOPASSWD flag onto later commands
        s = parse.parse_sudo(
            "    (root) NOPASSWD: /usr/bin/find, PASSWD: /usr/bin/less /var/log/syslog\n")
        self.assertEqual(s["entries"][0], {
            "runas": "root", "nopasswd": True, "commands": ["/usr/bin/find"]})
        self.assertEqual(s["entries"][1], {
            "runas": "root", "nopasswd": False,
            "commands": ["/usr/bin/less /var/log/syslog"]})

    def test_suid_find_and_ls(self):
        self.assertEqual(parse.parse_suid("/usr/bin/find\n/bin/bash\n"),
                         ["/usr/bin/find", "/bin/bash"])
        ls = "-rwsr-xr-x 1 root root 1234 Jan 1 00:00 /usr/bin/passwd\n" \
             "-rw-r--r-- 1 root root 10 Jan 1 00:00 /etc/hosts\n"
        self.assertEqual(parse.parse_suid(ls), ["/usr/bin/passwd"])
        # SELinux (.) / ACL (+) add an 11th char to the perms column
        self.assertEqual(parse.parse_suid("-rwsr-xr-x. 1 root root 1 Jan 1 /usr/bin/pkexec\n"),
                         ["/usr/bin/pkexec"])
        self.assertEqual(parse.parse_suid("-rwsr-xr-x+ 1 root root 1 Jan 1 /usr/bin/foo\n"),
                         ["/usr/bin/foo"])

    def test_caps(self):
        self.assertEqual(parse.parse_caps("/usr/bin/python3.9 cap_setuid=ep\n"),
                         [("/usr/bin/python3.9", "cap_setuid=ep")])

    def test_caps_old_getcap_format(self):
        # older getcap prints `path = cap+flags`; both formats must parse
        self.assertEqual(parse.parse_caps("/usr/bin/python3.9 = cap_setuid+ep\n"),
                         [("/usr/bin/python3.9", "cap_setuid+ep")])
        self.assertEqual(parse.parse_caps("/usr/bin/foo = cap_net_raw,cap_setuid+eip\n"),
                         [("/usr/bin/foo", "cap_net_raw,cap_setuid+eip")])
        # and the old-format cap_setuid must still drive the engine to a finding
        fs = analyze(build_evidence({"caps": "/usr/bin/python3.9 = cap_setuid+ep"}))
        self.assertIn("cap-setuid-python3.9", {f.id for f in fs})

    def test_id_groups(self):
        g = parse.parse_id("uid=1000(bob) gid=1000(bob) groups=1000(bob),999(docker)")
        self.assertEqual(g["user"], "bob")
        self.assertIn("docker", g["groups"])

    def test_bundle_split(self):
        s = parse.split_bundle("=== ROOTCAUSE SECTION: sudo ===\nx\n=== ROOTCAUSE SECTION: suid ===\n/a\n")
        self.assertEqual(set(s), {"sudo", "suid"})
        self.assertEqual(parse.split_bundle("no markers here"), {})


class TestEngineFixture(unittest.TestCase):
    def setUp(self):
        self.findings = analyze(build_evidence(parse.split_bundle(load("boot2root.txt"))))
        self.ids = ids(self.findings)

    def test_expected_paths_found(self):
        for fid in ("sudo-gtfo-find", "cap-setuid-python3.11", "writable-passwd",
                    "cron-writable-cleanup.sh", "cron-wildcard-tar", "nfs-no-root-squash",
                    "group-docker", "suid-pkexec", "suid-vim.basic",
                    "sudo-baron-samedit", "cred-key-id_rsa", "cred-file-.env",
                    "writable-unit-backup.service"):
            self.assertIn(fid, self.ids, fid)

    def test_custom_binaries_flagged_not_hidden(self):
        self.assertIn("suid-custom-weirdtool", self.ids)
        self.assertIn("sudo-custom-custombackup", self.ids)

    def test_default_suid_suppressed(self):
        # sudo/passwd are normal system SUID and must not create findings
        self.assertNotIn("suid-custom-passwd", self.ids)
        self.assertNotIn("suid-sudo", self.ids)

    def test_sorted_critical_first(self):
        ranks = [f.rank for f in self.findings]
        self.assertEqual(ranks, sorted(ranks))
        self.assertEqual(self.findings[0].severity, "critical")

    def test_kernel_dirtypipe(self):
        self.assertIn("kernel-dirtypipe", self.ids)


class TestSudoCorrelation(unittest.TestCase):
    def _ids(self, sudo, writable=""):
        return ids(analyze(build_evidence({"sudo": sudo, "writable": writable})))

    def test_writable_sudo_script_is_critical(self):
        got = self._ids("(root) NOPASSWD: /opt/run.sh", "/opt/run.sh")
        self.assertIn("sudo-writable-run.sh", got)
        self.assertNotIn("sudo-custom-run.sh", got)

    def test_dir_writable_counts(self):
        self.assertIn("sudo-writable-run.sh",
                      self._ids("(root) NOPASSWD: /opt/run.sh", "/opt"))

    def test_non_writable_sudo_script_is_review_only(self):
        got = self._ids("(root) NOPASSWD: /opt/run.sh", "/somewhere/else")
        self.assertIn("sudo-custom-run.sh", got)
        self.assertNotIn("sudo-writable-run.sh", got)

    def test_sudoedit_flagged(self):
        self.assertIn("sudo-sudoedit", self._ids("(root) NOPASSWD: sudoedit /etc/nginx/nginx.conf"))
        self.assertIn("sudo-sudoedit", self._ids("(root) /usr/bin/sudoedit /etc/hosts"))

    def test_bare_binary_name_matches(self):
        # some sudoers list a bare name rather than a full path
        self.assertIn("sudo-gtfo-vim", self._ids("(root) NOPASSWD: vim"))

    def test_runas_all_excluding_root_is_not_critical(self):
        # (ALL, !root) lets you be any user EXCEPT root -> not a direct root path
        fs = analyze(build_evidence({"sudo": "(ALL, !root) NOPASSWD: /usr/bin/find"}))
        f = next(x for x in fs if x.id == "sudo-gtfo-find")
        self.assertEqual(f.severity, "high")
        self.assertNotIn("sudo-all", self._ids("(ALL, !root) NOPASSWD: /usr/bin/find"))

    def test_password_gated_sudo_listing_hinted(self):
        # collect.sh leaves this note when `sudo -n -l` was blocked by a password
        note = "# rootcause-note: sudo needs a password to list rules — run 'sudo -l'"
        self.assertIn("sudo-locked", self._ids(note))

    def test_normal_empty_sudo_stays_quiet(self):
        self.assertNotIn("sudo-locked", self._ids("(root) NOPASSWD: /usr/bin/find"))

    def test_bash_env_and_pythonpath(self):
        got = ids(analyze(build_evidence({"sudo":
              "Matching Defaults entries:\n    env_keep+=\"BASH_ENV PYTHONPATH\""})))
        self.assertIn("sudo-bash-env", got)
        self.assertIn("sudo-env-pythonpath", got)


class TestPspyAndLdPreload(unittest.TestCase):
    def test_pspy_parse(self):
        lines = parse.parse_pspy(
            "2024/01/01 12:00:01 CMD: UID=0    PID=1 | /bin/bash /opt/x.sh\n"
            "2024/01/01 12:00:02 CMD: UID=1000 PID=2 | /usr/bin/pspy64\n")
        self.assertEqual(lines, ["/bin/bash /opt/x.sh"])  # only UID=0

    def test_pspy_feeds_cron_rules(self):
        ev = build_evidence({
            "pspy": "CMD: UID=0 PID=1 | /bin/bash /opt/x.sh\n"
                    "CMD: UID=0 PID=2 | cd /opt && tar czf /b.tgz *\n",
            "writable": "/opt/x.sh"})
        got = ids(analyze(ev))
        self.assertIn("cron-writable-x.sh", got)   # writable script seen via pspy
        self.assertIn("cron-wildcard-tar", got)

    def test_bare_name_cron_script_resolves_to_writable(self):
        # lpeworkshop vector: `* * * * * root overwrite.sh` + a writable
        # /usr/local/bin/overwrite.sh. The cron names the script by bare name;
        # resolve it against the writable set and flag it.
        ev = build_evidence({"crontab": "* * * * * root overwrite.sh",
                             "writable": "/usr/local/bin/overwrite.sh"})
        self.assertIn("cron-writable-overwrite.sh", ids(analyze(ev)))

    def test_bare_name_cron_not_writable_is_quiet(self):
        ev = build_evidence({"crontab": "* * * * * root overwrite.sh", "writable": ""})
        self.assertNotIn("cron-writable-overwrite.sh", ids(analyze(ev)))

    def test_ld_preload_writable(self):
        self.assertIn("writable-ld-preload",
                      ids(analyze(build_evidence({"writable": "/etc/ld.so.preload"}))))

    def test_writable_cron_file_and_profile(self):
        self.assertIn("writable-cron-crontab",
                      ids(analyze(build_evidence({"writable": "/etc/crontab"}))))
        self.assertIn("writable-cron-cron.d",
                      ids(analyze(build_evidence({"writable": "/etc/cron.d"}))))
        self.assertIn("writable-profile-backup.sh",
                      ids(analyze(build_evidence({"writable": "/etc/profile.d/backup.sh"}))))

    def test_output_file_in_writable_dir_is_not_a_cron_script(self):
        # tar writes /var/backups/all.tgz; a writable /var/backups must NOT be
        # reported as "root cron runs writable script"
        ev = build_evidence({
            "crontab": "* * * * * root cd /opt && tar czf /var/backups/all.tgz *",
            "writable": "/var/backups"})
        self.assertFalse(any(f.id.startswith("cron-writable-") for f in analyze(ev)))

    def test_findings_deduped_by_id(self):
        ev = build_evidence({"crontab": "* * * * * root tar czf /b *",
                             "pspy": "CMD: UID=0 PID=1 | tar czf /b *"})
        hits = [f for f in analyze(ev) if f.id == "cron-wildcard-tar"]
        self.assertEqual(len(hits), 1)


class TestPath(unittest.TestCase):
    def _ids(self, p):
        return ids(analyze(build_evidence({"path": p})))

    def test_dot_and_empty_flagged(self):
        self.assertIn("path-writable-entry", self._ids("/usr/bin:.:/bin"))
        self.assertIn("path-writable-entry", self._ids("/usr/bin::/bin"))   # empty = cwd
        self.assertIn("path-writable-entry", self._ids("relative/bin:/usr/bin"))

    def test_normal_path_quiet(self):
        self.assertEqual(self._ids("/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"), set())


class TestGroups(unittest.TestCase):
    def _ids(self, groups):
        return ids(analyze(build_evidence({"id": f"uid=1000(x) groups=1000(x),{groups}"})))

    def test_shadow_group(self):
        self.assertIn("group-shadow", self._ids("42(shadow)"))

    def test_docker_and_lxd(self):
        self.assertIn("group-docker", self._ids("999(docker)"))
        self.assertIn("group-lxd", self._ids("999(lxd)"))

    def test_ordinary_group_quiet(self):
        self.assertEqual(self._ids("100(users)"), set())


class TestCreds(unittest.TestCase):
    def test_readable_shadow(self):
        got = ids(analyze(build_evidence({"creds": "/etc/shadow\n/home/x/.ssh/id_rsa"})))
        self.assertIn("readable-shadow", got)
        self.assertIn("cred-key-id_rsa", got)

    def test_public_ca_certs_are_not_private_keys(self):
        # a stock box has ~100 world-readable public certs under /etc/ssl/certs;
        # those must not drown the report as "readable private key".
        creds = ("/etc/ssl/certs/Amazon_Root_CA_1.pem\n"
                 "/etc/pki/tls/certs/ca-bundle.pem\n"
                 "/etc/ssl/private/server.pem\n"      # a real key -> still flagged
                 "/home/bob/backup.pem")              # a real key -> still flagged
        got = ids(analyze(build_evidence({"creds": creds})))
        self.assertNotIn("cred-key-Amazon_Root_CA_1.pem", got)
        self.assertNotIn("cred-key-ca-bundle.pem", got)
        self.assertIn("cred-key-server.pem", got)
        self.assertIn("cred-key-backup.pem", got)


class TestWritableSudoers(unittest.TestCase):
    def _cmds(self, w):
        f = next(x for x in analyze(build_evidence({"writable": w})) if x.id == "writable-sudoers")
        return "\n".join(f.commands)

    def test_sudoers_file_appends(self):
        self.assertIn(">> /etc/sudoers", self._cmds("/etc/sudoers"))

    def test_sudoers_d_dir_writes_new_file(self):
        self.assertIn("> /etc/sudoers.d/pwn", self._cmds("/etc/sudoers.d"))


class TestCaps(unittest.TestCase):
    def _find(self, caps_line):
        fs = analyze(build_evidence({"caps": caps_line}))
        return next(f for f in fs if f.id.startswith("cap-"))

    def test_known_binary_links_to_gtfobins(self):
        f = self._find("/usr/bin/python3 cap_setuid=ep")
        self.assertTrue(any("gtfobins" in r for r in f.refs))

    def test_unknown_binary_has_no_dead_link(self):
        # a custom cap_setuid binary isn't on GTFOBins; don't emit a 404 reference
        f = self._find("/opt/pycap cap_setuid=ep")
        self.assertEqual(f.refs, [])


class TestFuzzRobustness(unittest.TestCase):
    """Pasted enum output is arbitrary text: parsing must never crash or hang."""

    # pathological inputs a real paste (or a hostile target) could contain
    BATTERY = [
        "",
        "\n" * 1000,
        "A" * 1_000_000,                       # one huge line, no newline
        "\n".join("x" * 50 for _ in range(50000)),  # many lines
        "(" * 100_000,                         # unbalanced parens (sudo entries)
        "{" * 100_000 + "}" * 100_000,         # braces (gtfobins templates)
        "\\" * 100_000,                        # backslashes (line-wrap folding)
        " " * 500_000 + "===",                 # whitespace flood before a marker
        "CMD: UID=0 PID=1 | " + "a" * 500_000 + " " * 200_000,  # pspy trailing run
        'env_keep+="' + ("X " * 100_000) + '"',                  # huge env_keep
        "\n".join("(" + "A" * 100 + ") " + "B" * 100 + ", " * 20 for _ in range(1000)),
        "=== ROOTCAUSE SECTION: sudo ===\r\n(root) NOPASSWD: /usr/bin/find\r\n",  # CRLF
        "=== ROOTCAUSE SECTION: " + " " * 500_000,               # marker, no close
        "\x00\xff\xfe binary \x80\x81 bytes � null",        # control/replacement chars
        "‮​\U0001f4a9 unicode " * 10000,               # RTL override, ZWSP, emoji
    ]

    def test_every_parser_survives_battery(self):
        start = time.monotonic()
        for name, fn in parse.SINGLE_PARSERS.items():
            for data in self.BATTERY:
                fn(data)  # must not raise
        # whole pipeline, as a bundle and as a single --section
        for data in self.BATTERY:
            analyze(build_evidence(parse.split_bundle(data)))
            for name in parse.SINGLE_PARSERS:
                analyze(build_evidence({name: data}))
        elapsed = time.monotonic() - start
        # generous bound: a ReDoS/superlinear regression would blow past this
        self.assertLess(elapsed, 10.0, f"parsing the battery took {elapsed:.1f}s")


class TestStoredPasswords(unittest.TestCase):
    def test_config_and_history_files_flagged(self):
        creds = "/home/user/myvpn.ovpn\n/etc/openvpn/auth.txt\n/home/user/.bash_history"
        got = ids(analyze(build_evidence({"creds": creds})))
        self.assertIn("cred-file-myvpn.ovpn", got)
        self.assertIn("cred-file-.bash_history", got)


class TestCapsNote(unittest.TestCase):
    def test_getcap_missing_surfaced(self):
        note = "# rootcause-note: getcap not installed — capabilities not enumerated"
        self.assertIn("caps-not-enumerated", ids(analyze(build_evidence({"caps": note}))))

    def test_real_caps_present_no_note(self):
        got = ids(analyze(build_evidence({"caps": "/usr/bin/python3 cap_setuid=ep"})))
        self.assertNotIn("caps-not-enumerated", got)
        self.assertIn("cap-setuid-python3", got)


class TestNoFalsePositives(unittest.TestCase):
    def test_clean_box_has_no_findings(self):
        findings = analyze(build_evidence(parse.split_bundle(load("clean.txt"))))
        self.assertEqual(findings, [], [f.id for f in findings])


class TestSudoVersion(unittest.TestCase):
    def _ids(self, ver):
        return ids(analyze(build_evidence({"sudover": f"Sudo version {ver}"})))

    def test_vulnerable_ranges(self):
        for ver in ("1.8.2", "1.8.31", "1.9.0", "1.9.5"):
            self.assertIn("sudo-baron-samedit", self._ids(ver), ver)

    def test_patched_ranges(self):
        for ver in ("1.8.1", "1.9.6", "1.9.15"):
            self.assertNotIn("sudo-baron-samedit", self._ids(ver), ver)

    def test_patch_level_suffix(self):
        # the pN suffix decides it: 1.9.5p1 is vulnerable, 1.9.5p2 is the fix
        self.assertIn("sudo-baron-samedit", self._ids("1.9.5p1"))
        self.assertNotIn("sudo-baron-samedit", self._ids("1.9.5p2"))
        # 1.8.31p2 is the last vulnerable legacy release
        self.assertIn("sudo-baron-samedit", self._ids("1.8.31p2"))


class TestSudoRestrictedArgs(unittest.TestCase):
    def _find(self, sudo):
        f = [x for x in analyze(build_evidence({"sudo": sudo})) if x.id == "sudo-gtfo-find"]
        self.assertTrue(f, sudo)
        return f[0]

    def test_bare_binary_is_firm(self):
        # no arguments pinned -> the GTFOBins one-liner really works
        self.assertEqual(self._find("(root) NOPASSWD: /usr/bin/find").confidence, "firm")

    def test_pinned_args_downgrade_confidence(self):
        # sudoers fixes the arguments, so the generic exploit probably will not run
        f = self._find("(root) NOPASSWD: /usr/bin/find /var/log -name x")
        self.assertEqual(f.confidence, "possible")
        self.assertTrue(any("sudoers pins this" in n for n in f.notes))


class TestReport(unittest.TestCase):
    def setUp(self):
        self.findings = analyze(build_evidence(parse.split_bundle(load("boot2root.txt"))))

    def test_json_roundtrip(self):
        import json
        data = json.loads(report.to_json(self.findings))
        self.assertEqual(len(data), len(self.findings))
        self.assertIn("commands", data[0])

    def test_import_does_not_load_json(self):
        # Fresh interpreter: this process has json loaded already.
        code = ("import sys, rootcause.report as r\n"
                "assert 'json' not in sys.modules\n"
                "assert r.to_json([]) == '[]\\n'\n")
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        subprocess.run([sys.executable, "-c", code], cwd=root, check=True)

    def test_markdown_has_fences(self):
        md = report.markdown(self.findings)
        self.assertIn("```sh", md)
        self.assertIn("## Privilege escalation", md)

    def test_markdown_writeup_structure(self):
        md = report.markdown(self.findings)
        n = len(self.findings)
        # summary count line
        self.assertIn(f"**{n} findings —", md)
        # an index table with one row per finding
        self.assertIn("| # | Severity | Finding | Confidence |", md)
        self.assertEqual(md.count("\n| 1 | "), 1)
        # numbered per-finding headings for every finding
        for i in range(1, n + 1):
            self.assertIn(f"### {i}. ", md)
        self.assertIn("References:", md)

    def test_markdown_single_finding_has_no_table(self):
        one = analyze(build_evidence({"sudo": "(root) NOPASSWD: /usr/bin/find"}))
        md = report.markdown(one)
        self.assertIn("**1 finding —", md)
        self.assertNotIn("| # | Severity", md)
        self.assertIn("### 1. ", md)

    def test_markdown_table_pipe_escaped(self):
        # a pipe in a title must be escaped in the index table so it can't break it
        fs = [m.Finding(id="x", title="a | b", severity="low", confidence="firm", summary="s"),
              m.Finding(id="y", title="plain", severity="low", confidence="firm", summary="s")]
        md = report.markdown(fs)
        self.assertIn(r"| a \| b |", md)

    def test_terminal_no_color_when_not_tty(self):
        out = report.terminal(self.findings, stream=io.StringIO())
        self.assertNotIn("\033[", out)

    def test_empty(self):
        self.assertIn("No privilege-escalation", report.terminal([], stream=io.StringIO()))


class TestCli(unittest.TestCase):
    def test_section_mode_exit_code(self):
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main(["--section", "sudo", os.path.join(FIX, "..", "fixtures", "boot2root.txt")])
        # boot2root fixture's sudo section alone still yields a firm critical -> exit 1
        self.assertEqual(rc, 1)

    def test_bundle_json(self):
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main([os.path.join(FIX, "boot2root.txt"), "-f", "json"])
        self.assertIn("writable-passwd", buf.getvalue())

    def test_min_filter(self):
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            main([os.path.join(FIX, "boot2root.txt"), "--min", "critical", "-f", "json"])
        self.assertNotIn("MEDIUM", buf.getvalue())
        self.assertNotIn("group-adm", buf.getvalue())

    def test_color_flag(self):
        import contextlib
        for mode, present in (("always", True), ("never", False)):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                main([os.path.join(FIX, "boot2root.txt"), "--color", mode])
            self.assertEqual("\033[" in buf.getvalue(), present)


class TestCliArguments(unittest.TestCase):
    BUNDLE = os.path.join(FIX, "boot2root.txt")

    def run_cli(self, *argv):
        """Run main() and return (exit code, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = main(list(argv))
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    def test_help(self):
        for flag in ("-h", "--help"):
            rc, out, err = self.run_cli(flag)
            self.assertEqual((rc, err), (0, ""))
            self.assertTrue(out.startswith("usage: rootcause"))
            for opt in ("--format", "--section", "--min", "--color", "--version"):
                self.assertIn(opt, out)

    def test_version(self):
        for flag in ("-V", "--version"):
            self.assertEqual(self.run_cli(flag), (0, f"rootcause {__version__}\n", ""))

    def test_usage_errors_exit_2_on_stderr(self):
        for argv, msg in (
            (["--format", "xml"], "argument -f/--format: invalid choice: 'xml'"),
            (["--format=xml"], "invalid choice: 'xml'"),
            (["-fxml"], "invalid choice: 'xml'"),
            (["--section", "nope"], "argument --section: invalid choice: 'nope'"),
            # the orphan passwd section was removed (nothing consumed it)
            (["--section", "passwd"], "argument --section: invalid choice: 'passwd'"),
            (["--min", "nope"], "argument --min: invalid choice: 'nope'"),
            (["--color", "nope"], "argument --color: invalid choice: 'nope'"),
            (["--format="], "invalid choice: ''"),
            (["--format"], "expected one argument"),
            (["--format", "--min", "high"], "expected one argument"),
            (["--bogus"], "unrecognized arguments: --bogus"),
            (["-x"], "unrecognized arguments: -x"),
            (["--help=x"], "ignored explicit argument 'x'"),
            (["--=x"], "ambiguous option"),
            ([self.BUNDLE, "extra"], "unrecognized arguments: extra"),
            ([os.devnull], "no 'ROOTCAUSE SECTION' markers found"),
        ):
            with self.subTest(argv=argv):
                rc, out, err = self.run_cli(*argv)
                self.assertEqual((rc, out), (2, ""))
                self.assertIn(msg, err)

    def test_option_forms_are_equivalent(self):
        want = self.run_cli(self.BUNDLE, "--format", "json")
        self.assertEqual(want[0], 1)
        self.assertIsInstance(json.loads(want[1]), (list, dict))
        for argv in (["--format=json", self.BUNDLE], ["-f", "json", self.BUNDLE],
                     ["-fjson", self.BUNDLE], ["-f=json", self.BUNDLE],
                     ["--form", "json", self.BUNDLE], ["-f", "json", "--", self.BUNDLE],
                     ["-f", "md", "-f", "json", self.BUNDLE]):
            with self.subTest(argv=argv):
                self.assertEqual(self.run_cli(*argv), want)

    def test_stdin_and_sys_argv(self):
        with open(self.BUNDLE, "rb") as fh:
            data = fh.read()
        want = self.run_cli(self.BUNDLE, "-f", "json")
        for argv in (["-f", "json"], ["-f", "json", "-"]):
            stdin = io.TextIOWrapper(io.BytesIO(data))
            with self.subTest(argv=argv), mock.patch("sys.stdin", stdin):
                self.assertEqual(self.run_cli(*argv), want)
        out = io.StringIO()
        with mock.patch("sys.argv", ["rootcause", self.BUNDLE, "-f", "json"]), \
                contextlib.redirect_stdout(out):
            self.assertEqual(main(), 1)
        self.assertEqual(out.getvalue(), want[1])

    def test_argparse_is_not_imported(self):
        # importing and building argparse was the largest part of startup time
        code = "import rootcause.cli, sys; sys.exit('argparse' in sys.modules)"
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        self.assertEqual(subprocess.run([sys.executable, "-c", code], cwd=root).returncode, 0)


if __name__ == "__main__":
    unittest.main()
