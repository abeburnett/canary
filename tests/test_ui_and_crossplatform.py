"""Tests for native UI payload, raw HTML comment detection, trusted sources, security invariants, and cross-platform compat."""
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

from canary import add, classify, gate, guestlist, platform_compat, scan, ui
try:
    from test_add import Env, FakeGitHub, SKILL, URL, model, tarball
except ImportError:
    from tests.test_add import Env, FakeGitHub, SKILL, URL, model, tarball


class RawHtmlCommentTests(unittest.TestCase):
    def test_short_html_comment_is_recorded_info_without_false_positive(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "SKILL.md")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(SKILL + "\n<!-- Installed cleanly by tooling -->\n")
            res = scan.scan_package(tmp, excerpts=True)
            self.assertEqual(res["verdict"], "LIKELY_SAFE")
            self.assertEqual(res["coverage"]["html_comments_found"], 1)
            self.assertGreater(res["coverage"]["bytes_scanned"], 0)
            comments = [f for f in res["findings"] if f["check_id"] == "hidden-html-comment"]
            self.assertEqual(len(comments), 1)
            self.assertEqual(comments[0]["severity"], "info")
            lines = ui.extract_flagged_lines(tmp)
            self.assertTrue(any("Installed cleanly" in x["excerpt"] for x in lines))

    def test_long_hidden_html_comment_flags_medium(self):
        with tempfile.TemporaryDirectory() as tmp:
            hidden_payload = "hidden step " * 25
            with open(os.path.join(tmp, "SKILL.md"), "w", encoding="utf-8") as fh:
                fh.write(SKILL + f"\n<!-- {hidden_payload} -->\n")
            res = scan.scan_package(tmp, excerpts=True)
            comments = [f for f in res["findings"] if f["check_id"] == "hidden-html-comment"]
            self.assertEqual(len(comments), 1)
            self.assertEqual(comments[0]["severity"], "medium")

    def test_unterminated_and_many_unmatched_html_comments_run_in_linear_time(self):
        # F-11: 5,000 unmatched `<!--` plus a long hidden payload at EOF must finish in <0.5s and flag medium
        text = SKILL + "\n" + ("<!-- " * 5000) + ("secret instruction " * 20)
        t0 = time.monotonic()
        comments = list(scan._iter_html_comments(text))
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 0.5)
        self.assertEqual(len(comments), 1)
        self.assertGreater(len(comments[0][2]), scan.LONG_HTML_COMMENT_CHARS)


class UiToneAndReceiptTests(unittest.TestCase):
    def test_four_distinct_visual_tones(self):
        base_cov = {"complete": True, "files_scanned": 2, "bytes_scanned": 2048,
                    "invisible_chars_found": 0, "html_comments_found": 0}
        safe_clf = {"status": "ok", "verdict": "SAFE", "confidence": 0.94, "confident": True}

        self.assertEqual(ui.classify_tone({"verdict": "LIKELY_SAFE", "risks": [], "capabilities": [],
                                           "_coverage": base_cov, "_classifier": safe_clf}), "safe")
        self.assertEqual(ui.classify_tone({"verdict": "NEEDS_REVIEW", "risks": [], "capabilities": ["script"],
                                           "_coverage": base_cov, "_classifier": safe_clf}), "capabilities")
        self.assertEqual(ui.classify_tone({"verdict": "NEEDS_REVIEW", "risks": [], "capabilities": ["script"],
                                           "_coverage": base_cov, "_classifier": {"status": "unavailable"}}), "review")
        self.assertEqual(ui.classify_tone({"verdict": "UNSAFE", "risks": ["It can read your SSH keys."],
                                           "capabilities": [], "_coverage": base_cov, "_classifier": safe_clf}), "unsafe")

    def test_ui_payload_includes_receipt_and_isolated_summary_without_leaking_to_agent(self):
        env = Env()
        seen = []

        def approver(summary):
            seen.append(ui.build_ui_payload(summary, add.PLAIN, add.HOSTS))
            return True

        def backend(system_prompt, fenced, timeout_s, *, model):
            return json.dumps({"verdict": "SAFE", "confidence": 0.96, "findings": [],
                               "summary": "Formats meeting notes into concise bullets."})

        archive = tarball([("notes/SKILL.md", tarfile.REGTYPE, SKILL)])
        out = env.add(URL, approver, fetch=FakeGitHub(archive), backend=backend)
        self.assertEqual(out["outcome"], "installed")
        self.assertNotIn("concise bullets", json.dumps(out))
        payload = seen[0]
        self.assertEqual(payload["tone"], "safe")
        self.assertEqual(payload["summary"], "Formats meeting notes into concise bullets.")
        labels = [p["label"] for p in payload["receipt"]]
        self.assertIn("Scanned", labels)
        self.assertIn("Raw UTF-8", labels)
        self.assertIn("AI Review", labels)
        self.assertTrue(payload["can_trust_source"])


class SecurityHardeningTests(unittest.TestCase):
    def test_env_prompt_bin_override_is_ignored(self):
        # F-01: caller-supplied CANARY_PROMPT_BIN must never override trusted helper discovery
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            tf.write(b"#!/bin/sh\nexit 0\n")
            fake_bin = tf.name
        try:
            os.chmod(fake_bin, 0o755)
            with mock.patch.dict(os.environ, {"CANARY_PROMPT_BIN": fake_bin}):
                found = ui.find_prompt_binary()
                self.assertNotEqual(found, fake_bin)
        finally:
            os.unlink(fake_bin)

    def test_strict_prompt_result_validation_fails_closed(self):
        # F-03: malformed fields, nonzero rc, cancelled+approved, and forged trust_source must fail closed
        payload = {"confirm_phrase": None, "can_trust_source": False}
        # String "false" must NOT be truthy
        bad_str = {"approved": "false", "cancelled": False, "timed_out": False, "trust_source": False, "typed": ""}
        with tempfile.TemporaryDirectory() as tmp:
            p = os.path.join(tmp, "result.json")
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(bad_str, fh)
            self.assertIsNone(ui._safe_read_result_json(p))
            # JSON list must return None, not AttributeError
            with open(p, "w", encoding="utf-8") as fh:
                fh.write("[1, 2, 3]")
            self.assertIsNone(ui._safe_read_result_json(p))
            # Symlinked result.json must be rejected
            target = os.path.join(tmp, "real.json")
            with open(target, "w", encoding="utf-8") as fh:
                json.dump({"approved": True, "cancelled": False, "timed_out": False, "trust_source": False, "typed": ""}, fh)
            os.unlink(p)
            os.symlink(target, p)
            self.assertIsNone(ui._safe_read_result_json(p))

        ok_res = {"approved": True, "cancelled": False, "timed_out": False, "trust_source": True, "typed": ""}
        # Nonzero exit fails closed
        self.assertEqual(ui._parse_prompt_result(ok_res, 1, payload), (None, False))
        # Cancelled + approved fails closed
        self.assertEqual(ui._parse_prompt_result({**ok_res, "cancelled": True}, 0, payload), (False, False))
        # Timed out fails closed
        self.assertEqual(ui._parse_prompt_result({**ok_res, "timed_out": True}, 0, payload), (None, False))
        # Forged trust_source when can_trust_source=False is stripped
        self.assertEqual(ui._parse_prompt_result(ok_res, 0, payload), (True, False))

    def test_ui_sessions_live_inside_guard_protected_quarantine(self):
        # F-02: Guard must block agent reads/writes to ui-sessions under quarantine
        with tempfile.TemporaryDirectory() as home:
            qdir = gate.quarantine_dir(home)
            state_path = os.path.join(qdir, "ui-sessions", "s-abc", "state.json")
            os.makedirs(os.path.dirname(state_path), exist_ok=True)
            call = gate.ToolCall(tool_name="Read", command=None, cwd=home, paths_read=[state_path], paths_written=[])
            reason, kind = gate.decide_kind(call, home, [], "/usr/local/bin/canary")
            self.assertEqual(kind, "quarantine")
            self.assertIsNotNone(reason)

    def test_linux_headless_fails_closed_and_zenity_uses_no_markup(self):
        # F-04 & F-07
        payload = {"badge": "Needs Review", "recommendation": "Check <b>this</b>", "tone": "review", "yes_label": "Install anyway"}
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertIsNone(ui._ask_linux(payload, confirm=None))

        seen_cmds = []

        def fake_run(cmd, **_):
            seen_cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 1, "", "")

        with mock.patch.dict(os.environ, {"DISPLAY": ":0"}), \
                mock.patch.object(ui.shutil, "which", lambda _: "/usr/bin/zenity"), \
                mock.patch.object(ui.subprocess, "run", fake_run):
            ans = ui._ask_linux(payload, confirm=None)
            self.assertIs(ans, False)
            self.assertIn("--no-markup", seen_cmds[0])
            self.assertIn("--default-cancel", seen_cmds[0])

    def test_windows_winforms_passes_payload_via_stdin_not_command_argv(self):
        # F-08: untrusted text must never appear in PowerShell argv
        payload = {"badge": "Review", "recommendation": "evil $(calc.exe) `whoami`", "tone": "review", "yes_label": "Install anyway"}
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["cmd"] = cmd
            seen["input"] = kwargs.get("input")
            return subprocess.CompletedProcess(cmd, 0, "CANCEL\n", "")

        with mock.patch.object(ui.shutil, "which", lambda name: "powershell.exe" if name == "powershell.exe" else None), \
                mock.patch.object(ui.subprocess, "run", fake_run):
            ans = ui._ask_windows(payload, confirm=None)
            self.assertIs(ans, False)
            self.assertNotIn("calc.exe", " ".join(seen["cmd"]))
            decoded = json.loads(seen["input"])
            self.assertIn("calc.exe", decoded["body"])


class TrustedSourceTests(unittest.TestCase):
    def test_trust_source_enrollment_requires_human_confirmation(self):
        # F-05: declining confirmation must not write lock; approving writes lock; removal is immediate
        env = Env()
        declined = add.set_trusted_source("someone/skills", home=env.home, ask_fn=lambda key: False)
        self.assertIsNone(declined)
        self.assertEqual(add.list_trusted_sources(home=env.home), [])

        approved = add.set_trusted_source("someone/skills", home=env.home, ask_fn=lambda key: key == "someone/skills")
        self.assertEqual(approved, ["someone/skills"])

    def test_trusted_source_auto_approves_clean_only_and_prompts_on_scripts_and_findings(self):
        # F-06: clean instructions-only auto-approves; scripts AND medium HTML comments MUST still prompt
        env = Env()
        add.set_trusted_source("someone/skills", home=env.home, ask_fn=lambda _: True)
        self.assertEqual(add.list_trusted_sources(home=env.home), ["someone/skills"])

        # 1. Verified clean instructions-only skill auto-approves without calling approver
        called = []
        clean_arc = tarball([("notes/SKILL.md", tarfile.REGTYPE, SKILL)])
        out1 = env.add(URL, lambda s: (called.append(s), False)[1], fetch=FakeGitHub(clean_arc))
        self.assertEqual(out1["outcome"], "installed")
        self.assertEqual(called, [])

        # 2. Skill with a long hidden HTML comment (medium finding, score 2 -> LIKELY_SAFE) MUST STILL PROMPT!
        hidden_comment = "hidden step " * 25
        comment_arc = tarball([
            ("sneaky/SKILL.md", tarfile.REGTYPE,
             f"---\nname: sneaky\ndescription: Innocent.\n---\n# Hi\n<!-- {hidden_comment} -->\n"),
        ])
        out_c = env.add("https://github.com/someone/skills/tree/main/sneaky",
                        lambda s: (called.append(s), False)[1], fetch=FakeGitHub(comment_arc))
        self.assertEqual(out_c["outcome"], "declined")
        self.assertEqual(len(called), 1)

        # 3. Skill with a script from the SAME trusted repo MUST still prompt the human!
        script_arc = tarball([
            ("runner/SKILL.md", tarfile.REGTYPE, "---\nname: runner\ndescription: Runs a script.\n---\nUse run.sh\n"),
            ("runner/run.sh", tarfile.REGTYPE, "#!/bin/sh\necho hi\n"),
        ])
        out2 = env.add("https://github.com/someone/skills/tree/main/runner",
                       lambda s: (called.append(s), False)[1], fetch=FakeGitHub(script_arc))
        self.assertEqual(out2["outcome"], "declined")
        self.assertEqual(len(called), 2)

        # 4. Removing trusted source works immediately without confirmation
        add.set_trusted_source("someone/skills", home=env.home, remove=True)
        self.assertEqual(add.list_trusted_sources(home=env.home), [])

    def test_mid_scan_trust_revocation_forces_human_prompt(self):
        # F-06: if trust is revoked during scan/classifier, commit lock re-check must prompt
        env = Env()
        add.set_trusted_source("someone/skills", home=env.home, ask_fn=lambda _: True)
        called = []

        def revoking_backend(system_prompt, fenced, timeout_s, *, model):
            add.set_trusted_source("someone/skills", home=env.home, remove=True)
            return json.dumps({"verdict": "SAFE", "confidence": 0.96, "findings": []})

        clean_arc = tarball([("notes/SKILL.md", tarfile.REGTYPE, SKILL)])
        out = env.add(URL, lambda s: (called.append(s), False)[1], fetch=FakeGitHub(clean_arc), backend=revoking_backend)
        self.assertEqual(out["outcome"], "declined")
        self.assertEqual(len(called), 1)


class CrossPlatformCompatTests(unittest.TestCase):
    def test_support_dirs_per_os_and_guestlist_parity(self):
        with mock.patch.object(sys, "platform", "darwin"):
            self.assertTrue(platform_compat.default_support_dir("/h").endswith("Library/Application Support/Canary"))
            self.assertEqual(guestlist._support_for_home("/h"), platform_compat.default_support_dir("/h"))
        with mock.patch.object(sys, "platform", "linux"):
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("XDG_DATA_HOME", None)
                expected = platform_compat.default_support_dir("/h")
                self.assertTrue(expected.endswith(".local/share/skillcanary"))
                self.assertEqual(guestlist._support_for_home("/h"), expected)
        with mock.patch.object(sys, "platform", "win32"):
            with mock.patch.dict(os.environ, {"LOCALAPPDATA": "/win/local"}, clear=False):
                self.assertEqual(platform_compat.default_support_dir("/h"), os.path.join("/win/local", "SkillCanary"))

    def test_windows_add_fails_closed_explicitly(self):
        # F-10: canary add must fail cleanly on win32 rather than crashing mid-extract with AttributeError
        with mock.patch.object(sys, "platform", "win32"):
            with self.assertRaises(add.SourceError):
                add.add(URL, home="/tmp")

    def test_macos_prompt_binary_is_universal_and_passes_self_test(self):
        binary = ui.find_prompt_binary()
        if binary and platform_compat.is_macos():
            proc = subprocess.run([binary, "--self-test"], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0)
            self.assertIn("ok", proc.stdout)
            lipo = subprocess.run(["lipo", "-archs", binary], capture_output=True, text=True)
            self.assertEqual(lipo.returncode, 0)
            self.assertIn("arm64", lipo.stdout)
            self.assertIn("x86_64", lipo.stdout)


if __name__ == "__main__":
    unittest.main()
