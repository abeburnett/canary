"""Tests for native UI payload, raw HTML comment detection, trusted sources, and cross-platform compat."""
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

from canary import add, classify, platform_compat, scan, ui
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
            # Inline inspector surfaces HTML comments for human visibility
            lines = ui.extract_flagged_lines(tmp)
            self.assertTrue(any("Installed cleanly" in x["excerpt"] for x in lines))

    def test_long_hidden_html_comment_flags_medium_for_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            hidden_payload = "hidden step " * 25
            with open(os.path.join(tmp, "SKILL.md"), "w", encoding="utf-8") as fh:
                fh.write(SKILL + f"\n<!-- {hidden_payload} -->\n")
            res = scan.scan_package(tmp, excerpts=True)
            comments = [f for f in res["findings"] if f["check_id"] == "hidden-html-comment"]
            self.assertEqual(len(comments), 1)
            self.assertEqual(comments[0]["severity"], "medium")


class UiToneAndReceiptTests(unittest.TestCase):
    def test_four_distinct_visual_tones(self):
        base_cov = {"complete": True, "files_scanned": 2, "bytes_scanned": 2048,
                    "invisible_chars_found": 0, "html_comments_found": 0}
        safe_clf = {"status": "ok", "verdict": "SAFE", "confidence": 0.94, "confident": True}

        self.assertEqual(ui.classify_tone({"verdict": "LIKELY_SAFE", "risks": [], "capabilities": [],
                                           "_coverage": base_cov, "_classifier": safe_clf}), "safe")
        # Clean + scripts + confident AI SAFE -> blue "capabilities" tone (not yellow caution!)
        self.assertEqual(ui.classify_tone({"verdict": "NEEDS_REVIEW", "risks": [], "capabilities": ["script"],
                                           "_coverage": base_cov, "_classifier": safe_clf}), "capabilities")
        # AI unavailable -> amber "review"
        self.assertEqual(ui.classify_tone({"verdict": "NEEDS_REVIEW", "risks": [], "capabilities": ["script"],
                                           "_coverage": base_cov, "_classifier": {"status": "unavailable"}}), "review")
        # UNSAFE -> red "unsafe"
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
        # Agent-facing JSON must NOT contain the isolated summary text
        self.assertNotIn("concise bullets", json.dumps(out))
        # Human-facing UI payload DOES show the summary & security receipt pills
        payload = seen[0]
        self.assertEqual(payload["tone"], "safe")
        self.assertEqual(payload["summary"], "Formats meeting notes into concise bullets.")
        labels = [p["label"] for p in payload["receipt"]]
        self.assertIn("Scanned", labels)
        self.assertIn("Raw UTF-8", labels)
        self.assertIn("AI Review", labels)
        self.assertTrue(payload["can_trust_source"])


class TrustedSourceTests(unittest.TestCase):
    def test_trusted_source_auto_approves_clean_instructions_only_and_prompts_on_scripts(self):
        env = Env()
        add.set_trusted_source("someone/skills", home=env.home)
        self.assertEqual(add.list_trusted_sources(home=env.home), ["someone/skills"])

        # 1. Verified clean instructions-only skill auto-approves without calling approver
        called = []
        clean_arc = tarball([("notes/SKILL.md", tarfile.REGTYPE, SKILL)])
        out1 = env.add(URL, lambda s: (called.append(s), False)[1], fetch=FakeGitHub(clean_arc))
        self.assertEqual(out1["outcome"], "installed")
        self.assertEqual(called, [])

        # 2. Skill with a script from the SAME trusted repo MUST still prompt the human!
        script_arc = tarball([
            ("runner/SKILL.md", tarfile.REGTYPE, "---\nname: runner\ndescription: Runs a script.\n---\nUse run.sh\n"),
            ("runner/run.sh", tarfile.REGTYPE, "#!/bin/sh\necho hi\n"),
        ])
        out2 = env.add("https://github.com/someone/skills/tree/main/runner",
                       lambda s: (called.append(s), False)[1], fetch=FakeGitHub(script_arc))
        self.assertEqual(out2["outcome"], "declined")
        self.assertEqual(len(called), 1)

        # 3. Removing trusted source works
        add.set_trusted_source("someone/skills", home=env.home, remove=True)
        self.assertEqual(add.list_trusted_sources(home=env.home), [])


class CrossPlatformCompatTests(unittest.TestCase):
    def test_support_dirs_per_os(self):
        with mock.patch.object(sys, "platform", "darwin"):
            self.assertTrue(platform_compat.default_support_dir("/h").endswith("Library/Application Support/Canary"))
        with mock.patch.object(sys, "platform", "linux"):
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop("XDG_DATA_HOME", None)
                self.assertTrue(platform_compat.default_support_dir("/h").endswith(".local/share/skillcanary"))
        with mock.patch.object(sys, "platform", "win32"):
            with mock.patch.dict(os.environ, {"LOCALAPPDATA": "/win/local"}, clear=False):
                self.assertEqual(platform_compat.default_support_dir("/h"), os.path.join("/win/local", "SkillCanary"))

    def test_macos_prompt_binary_self_test_if_built(self):
        binary = ui.find_prompt_binary()
        if binary:
            proc = subprocess.run([binary, "--self-test"], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0)
            self.assertIn("ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
