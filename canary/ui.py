"""Native macOS SwiftUI progress HUD + cross-platform approval UI (Linux & Windows supported).

Security invariants preserved:
  - Human-only excerpts, flagged lines, and isolated AI summaries are rendered
    ONLY inside the local human approval window (or /dev/tty on headless Linux),
    never returned in stdout/JSON to an agent.
  - Session IPC files live in a private 0700 directory cleaned up on exit.
  - Typed confirmation for UNSAFE overrides is verified again on the Python side
    (fail closed).
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

from canary import explain, platform_compat, scan

DIALOG_SECONDS = 300


def find_prompt_binary() -> str | None:
    if not platform_compat.is_macos() or os.environ.get("CANARY_NO_NATIVE_UI") == "1":
        return None
    env_bin = os.environ.get("CANARY_PROMPT_BIN")
    if env_bin and os.path.isfile(env_bin) and os.access(env_bin, os.X_OK):
        return env_bin
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates = [
        os.path.join(repo_root, "bin", "canary-prompt"),
        os.path.join(platform_compat.default_lib_dir(), "bin", "canary-prompt"),
        "/usr/local/bin/canary-prompt",
    ]
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def _human_size(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB"
    return f"{num_bytes / (1024 * 1024):.1f} MB"


def classify_tone(summary: dict) -> str:
    """Distinguish 4 user-facing visual states: safe, capabilities, review, unsafe."""
    verdict = summary.get("verdict", "NEEDS_REVIEW")
    rec_action = (summary.get("recommendation") or {}).get("action")
    if verdict == "UNSAFE" or rec_action == "decline":
        return "unsafe"
    if verdict == "LIKELY_SAFE":
        return "safe"
    # Separate legitimate capabilities (clean scan + confident SAFE AI review) from threat warnings
    risks = summary.get("risks") or []
    caps = summary.get("capabilities") or []
    cov = summary.get("_coverage") or {}
    clf = summary.get("_classifier") or {}
    if (
        not risks
        and caps
        and cov.get("complete", False)
        and clf.get("status") == "ok"
        and clf.get("verdict") == "SAFE"
        and clf.get("confident", False)
    ):
        return "capabilities"
    return "review"


def extract_flagged_lines(snapshot: str | None, limit: int = 25) -> list[dict]:
    """Return structured, terminal-safe flagged excerpts (including HTML comments) for human UI."""
    if not snapshot or not os.path.exists(snapshot):
        return []
    try:
        result = scan.scan_package(snapshot, excerpts=True)
    except (OSError, ValueError, scan.PathError):
        return []
    items = [
        f
        for f in result["findings"]
        if f["severity"] != "info" or f["check_id"] == "hidden-html-comment"
    ]
    items.sort(key=lambda f: (explain.ORDER.index(f["check_id"]), f["path"], f["line"]))
    out = []
    for f in items[:limit]:
        excerpt = scan.terminal_safe(" ".join(f["excerpt"].split()))
        if len(excerpt) > 160:
            excerpt = excerpt[:157] + "..."
        out.append(
            {
                "file": scan.terminal_safe(f["path"]),
                "line": int(f["line"]),
                "risk": explain.risk(f),
                "excerpt": excerpt,
                "context": explain._DIALOG_TAG.get(f.get("context")) if f.get("context") else None,
            }
        )
    return out


def build_receipt(summary: dict) -> list[dict]:
    pills: list[dict] = []
    cov = summary.get("_coverage") or {}
    if cov:
        files_n = cov.get("files_scanned", 0)
        total_b = cov.get("bytes_scanned", 0)
        size_part = f" ({_human_size(total_b)})" if total_b else ""
        pills.append(
            {
                "label": "Scanned",
                "value": f"{files_n} file{'s' if files_n != 1 else ''}{size_part}",
                "ok": bool(cov.get("complete", True)),
            }
        )
        inv = int(cov.get("invisible_chars_found", 0))
        html_c = int(cov.get("html_comments_found", 0))
        if inv == 0 and html_c == 0:
            pills.append({"label": "Raw UTF-8", "value": "Clean", "ok": True})
        else:
            parts = []
            if inv:
                parts.append(f"{inv} hidden char{'s' if inv != 1 else ''}")
            if html_c:
                parts.append(f"{html_c} HTML comment{'s' if html_c != 1 else ''}")
            pills.append({"label": "Raw UTF-8", "value": ", ".join(parts), "ok": inv == 0})

    clf = summary.get("_classifier") or {}
    status = clf.get("status")
    if status == "ok":
        v = clf.get("verdict", "?")
        conf = clf.get("confidence")
        conf_str = f" ({int(round(conf * 100))}%)" if isinstance(conf, (int, float)) else ""
        pills.append({"label": "AI Review", "value": f"{v}{conf_str}", "ok": v == "SAFE"})
    elif status:
        pills.append({"label": "AI Review", "value": status.replace("_", " "), "ok": False})

    if summary.get("commit"):
        pills.append({"label": "Commit", "value": summary["commit"][:7], "ok": True})
    return pills


def build_ui_payload(summary: dict, plain_caps: dict[str, str], hosts_map: dict) -> dict:
    tone = classify_tone(summary)
    badges = {
        "safe": "Verified Clean",
        "capabilities": "Clean · Runs Code",
        "review": "Needs Review",
        "unsafe": "Unsafe · Decline",
    }
    hosts = ", ".join(hosts_map[h][0] for h in summary.get("hosts", []) if h in hosts_map)
    if summary.get("owner") and summary.get("repo"):
        commit = (summary.get("commit") or "")[:7]
        source_label = f"github.com/{summary['owner']}/{summary['repo']}" + (f" @ {commit}" if commit else "")
    else:
        source_label = "Local folder on this machine"

    caps = sorted({f"It {plain_caps[k]}." for k in summary.get("capabilities", []) if k in plain_caps})
    flagged = extract_flagged_lines(summary.get("_snapshot"))

    rec_text = (summary.get("recommendation") or {}).get("text") or ""
    if tone == "capabilities":
        rec_text = (
            "No threats found (pattern scan and isolated AI review both passed). "
            "Review the capabilities below before installing."
        )
    elif tone == "safe":
        rec_text = "Verified clean by both raw static checks and the isolated zero-tool AI review."

    replacing_note = None
    if summary.get("replacing"):
        rep = summary["replacing"]
        paths = ", ".join(rep.get("paths", []))
        replacing_note = f"Replaces existing install at {paths} (previous copy backed up for `canary restore`)."

    owner, repo = summary.get("owner"), summary.get("repo")
    can_trust = bool(tone == "safe" and owner and repo and not summary.get("replacing"))
    trust_label = (
        f"Trust github.com/{owner}/{repo} for future verified clean instruction-only skills"
        if can_trust
        else None
    )

    yes_label = "Install anyway" if tone in ("review", "unsafe") else "Install"
    return {
        "phase": "decision",
        "title": f"Install {summary.get('name', 'skill')}?",
        "subtitle": f"SkillCanary Security Gate · {source_label}",
        "steps": None,
        "tone": tone,
        "badge": badges[tone],
        "recommendation": rec_text,
        "summary": scan.terminal_safe(summary["_classifier_summary"]) if summary.get("_classifier_summary") else None,
        "receipt": build_receipt(summary),
        "capabilities": caps,
        "risks": list(summary.get("risks") or []),
        "flagged_lines": flagged,
        "source_label": source_label,
        "install_name": summary.get("name"),
        "hosts_label": hosts,
        "replacing_note": replacing_note,
        "yes_label": yes_label,
        "confirm_phrase": summary.get("confirm"),
        "can_trust_source": can_trust,
        "trust_source_label": trust_label,
    }


def _atomic_write_json(path: str, data: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh)
    os.replace(tmp, path)


class ProgressSession:
    """Manages a live macOS SwiftUI progress HUD that transitions into the verdict sheet."""

    def __init__(self, source_label: str, enabled: bool = True, timeout_s: int = DIALOG_SECONDS):
        self.source_label = source_label
        self.enabled = enabled
        self.timeout_s = timeout_s
        self.prompt_bin = find_prompt_binary() if enabled else None
        self.session_dir: str | None = None
        self.proc: subprocess.Popen | None = None
        self.steps = [
            {"id": "fetch", "label": "Quarantining package", "status": "active", "detail": source_label},
            {"id": "scan", "label": "Scanning raw UTF-8 & static rules", "status": "pending", "detail": None},
            {"id": "ai", "label": "Running isolated zero-tool AI review", "status": "pending", "detail": None},
        ]

    def __enter__(self) -> "ProgressSession":
        if not self.enabled:
            return self
        if self.prompt_bin:
            self.session_dir = tempfile.mkdtemp(prefix="canary-ui-")
            os.chmod(self.session_dir, 0o700)
            self._write_progress()
            try:
                self.proc = subprocess.Popen(
                    [self.prompt_bin, "--session", self.session_dir, "--timeout", str(self.timeout_s)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except OSError:
                self.proc = None
        elif sys.stderr.isatty():
            print(f"SkillCanary: checking {self.source_label}…", file=sys.stderr, flush=True)
        return self

    def _write_progress(self) -> None:
        if not self.session_dir:
            return
        state = {
            "phase": "progress",
            "title": "SkillCanary",
            "subtitle": f"Checking {self.source_label}",
            "steps": self.steps,
        }
        try:
            _atomic_write_json(os.path.join(self.session_dir, "state.json"), state)
        except OSError:
            pass

    def update(self, step_id: str, status: str, detail: str | None = None) -> None:
        if not self.enabled:
            return
        for s in self.steps:
            if s["id"] == step_id:
                s["status"] = status
                if detail is not None:
                    s["detail"] = detail
        if self.proc and self.proc.poll() is None:
            self._write_progress()
        elif not self.prompt_bin and sys.stderr.isatty() and detail and status in ("active", "done"):
            print(f"  [{status}] {detail}", file=sys.stderr, flush=True)

    def cancelled_early(self) -> bool:
        if not self.proc or not self.session_dir:
            return False
        if self.proc.poll() is not None:
            res_path = os.path.join(self.session_dir, "result.json")
            if os.path.isfile(res_path):
                try:
                    data = json.loads(open(res_path, encoding="utf-8").read())
                    return bool(data.get("cancelled"))
                except (OSError, ValueError):
                    return True
            return True
        return False

    def decide(self, payload: dict) -> tuple[bool | None, bool]:
        """Transition live HUD into the verdict sheet and await human decision."""
        if not self.prompt_bin or not self.session_dir:
            return None, False
        if self.proc is None or self.proc.poll() is not None:
            # Relaunch if not running (unless user explicitly cancelled early)
            if self.cancelled_early():
                return False, False
            try:
                self.proc = subprocess.Popen(
                    [self.prompt_bin, "--session", self.session_dir, "--timeout", str(self.timeout_s)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except OSError:
                return None, False

        _atomic_write_json(os.path.join(self.session_dir, "state.json"), payload)
        try:
            self.proc.wait(timeout=self.timeout_s + 30)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            return None, False

        res_path = os.path.join(self.session_dir, "result.json")
        if not os.path.isfile(res_path):
            return None, False
        try:
            res = json.loads(open(res_path, encoding="utf-8").read())
        except (OSError, ValueError):
            return None, False
        if res.get("timed_out"):
            return None, False
        if not res.get("approved"):
            return False, False
        # Double-check typed confirmation fail-closed on Python side
        confirm = payload.get("confirm_phrase")
        if confirm:
            typed = (res.get("typed") or "").strip().casefold()
            if not typed or typed != confirm.strip().casefold():
                return False, False
        return True, bool(res.get("trust_source"))

    def __exit__(self, *exc) -> None:
        if self.proc and self.proc.poll() is None:
            if self.session_dir:
                try:
                    _atomic_write_json(
                        os.path.join(self.session_dir, "state.json"),
                        {"phase": "close", "title": "SkillCanary", "subtitle": ""},
                    )
                except OSError:
                    pass
            try:
                self.proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.proc.terminate()
        if self.session_dir:
            shutil.rmtree(self.session_dir, ignore_errors=True)
            self.session_dir = None


def _format_plain_prompt(payload: dict) -> str:
    """Clean, non-repetitive text representation used for Linux/Windows/fallback dialogs."""
    lines = [f"SkillCanary — {payload.get('badge', '')}", ""]
    if payload.get("receipt"):
        lines.append(" · ".join(f"{p['label']}: {p['value']}" for p in payload["receipt"]))
        lines.append("")
    if payload.get("recommendation"):
        lines.append(payload["recommendation"])
        lines.append("")
    if payload.get("summary"):
        lines.append(f"Summary: {payload['summary']}")
        lines.append("")
    if payload.get("capabilities"):
        lines.append("Capabilities:")
        lines.extend(f"  - {c}" for c in payload["capabilities"])
        lines.append("")
    elif payload.get("tone") == "safe":
        lines.append("Capabilities: Markdown instructions only (no scripts, hooks, or tool servers).")
        lines.append("")
    if payload.get("risks"):
        lines.append("Flagged risks:")
        lines.extend(f"  - {r}" for r in payload["risks"])
        lines.append("")
    if payload.get("flagged_lines"):
        lines.append("Flagged lines (untrusted package text):")
        for fl in payload["flagged_lines"][:8]:
            ctx = f" ({fl['context']})" if fl.get("context") else ""
            lines.append(f"  {fl['file']}:{fl['line']}{ctx}: {fl['excerpt']}")
        if len(payload["flagged_lines"]) > 8:
            lines.append(f"  … and {len(payload['flagged_lines']) - 8} more (`canary explain` shows all)")
        lines.append("")
    lines.append(f"Source: {payload.get('source_label', '')}")
    if payload.get("install_name") and payload.get("hosts_label"):
        lines.append(f"Installs: {payload['install_name']} -> {payload['hosts_label']}")
    if payload.get("replacing_note"):
        lines.append(payload["replacing_note"])
    return "\n".join(lines).strip()


def _ask_linux(payload: dict, confirm: str | None) -> bool | None:
    """Linux approval via zenity/kdialog when a GUI session exists, else direct /dev/tty."""
    text = _format_plain_prompt(payload)
    yes_label = payload.get("yes_label") or "Install"
    has_gui = bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))

    if has_gui and shutil.which("zenity"):
        try:
            if confirm:
                proc = subprocess.run(
                    [
                        "zenity", "--entry", "--title=SkillCanary",
                        f"--text={text}\n\nType {confirm} to install anyway:",
                        f"--ok-label={yes_label}", "--cancel-label=Cancel",
                        f"--timeout={DIALOG_SECONDS}",
                    ],
                    capture_output=True, text=True, timeout=DIALOG_SECONDS + 15,
                )
                if proc.returncode != 0:
                    return False if proc.returncode == 1 else None
                typed = proc.stdout.strip().casefold()
                return bool(typed) and typed == confirm.strip().casefold()
            proc = subprocess.run(
                [
                    "zenity", "--question", "--title=SkillCanary",
                    f"--text={text}", f"--ok-label={yes_label}", "--cancel-label=Cancel",
                    f"--timeout={DIALOG_SECONDS}",
                ],
                capture_output=True, text=True, timeout=DIALOG_SECONDS + 15,
            )
            return True if proc.returncode == 0 else (False if proc.returncode == 1 else None)
        except (OSError, subprocess.TimeoutExpired):
            return None

    # Headless Linux fallback: direct /dev/tty ONLY (never agent-controlled stdin)
    try:
        tty_in = open("/dev/tty", "r", encoding="utf-8")
        tty_out = open("/dev/tty", "w", encoding="utf-8")
    except OSError:
        return None
    try:
        tty_out.write("\n" + "=" * 68 + "\n" + text + "\n" + "=" * 68 + "\n")
        if confirm:
            tty_out.write(f'Type "{confirm}" to install anyway (or press Enter to cancel): ')
            tty_out.flush()
            ans = tty_in.readline().strip().casefold()
            return bool(ans) and ans == confirm.strip().casefold()
        default_no = payload.get("tone") in ("review", "unsafe")
        prompt = f"{yes_label}? [y/N]: " if default_no else f"{yes_label}? [Y/n]: "
        tty_out.write(prompt)
        tty_out.flush()
        ans = tty_in.readline().strip().lower()
        if not ans:
            return not default_no
        return ans in ("y", "yes")
    except OSError:
        return None
    finally:
        tty_in.close()
        tty_out.close()


def _ask_windows(payload: dict, confirm: str | None) -> bool | None:
    """Windows native WinForms dialog via built-in PowerShell (zero external dependencies)."""
    shell = shutil.which("powershell.exe") or shutil.which("pwsh")
    if not shell:
        return None
    text = _format_plain_prompt(payload)
    yes_label = payload.get("yes_label") or "Install"
    ps_script = r"""
param([string]$Body, [string]$YesLabel, [string]$ConfirmPhrase, [string]$Tone)
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$form = New-Object System.Windows.Forms.Form
$form.Text = 'SkillCanary'
$form.Size = New-Object System.Drawing.Size(580, 480)
$form.StartPosition = 'CenterScreen'
$form.TopMost = $true

$box = New-Object System.Windows.Forms.TextBox
$box.Multiline = $true
$box.ReadOnly = $true
$box.ScrollBars = 'Vertical'
$box.Font = New-Object System.Drawing.Font('Consolas', 9.5)
$box.Location = New-Object System.Drawing.Point(16, 16)
$box.Size = New-Object System.Drawing.Size(532, 320)
$box.Text = $Body
$form.Controls.Add($box)

$inputBox = $null
if ($ConfirmPhrase) {
    $lbl = New-Object System.Windows.Forms.Label
    $lbl.Text = "Type '$ConfirmPhrase' to install anyway:"
    $lbl.Location = New-Object System.Drawing.Point(16, 344)
    $lbl.AutoSize = $true
    $form.Controls.Add($lbl)

    $inputBox = New-Object System.Windows.Forms.TextBox
    $inputBox.Location = New-Object System.Drawing.Point(16, 366)
    $inputBox.Size = New-Object System.Drawing.Size(532, 24)
    $form.Controls.Add($inputBox)
}

$yesBtn = New-Object System.Windows.Forms.Button
$yesBtn.Text = $YesLabel
$yesBtn.Location = New-Object System.Drawing.Point(340, 400)
$yesBtn.Size = New-Object System.Drawing.Size(100, 30)
$yesBtn.DialogResult = [System.Windows.Forms.DialogResult]::OK
$form.Controls.Add($yesBtn)

$cancelBtn = New-Object System.Windows.Forms.Button
$cancelBtn.Text = 'Cancel'
$cancelBtn.Location = New-Object System.Drawing.Point(448, 400)
$cancelBtn.Size = New-Object System.Drawing.Size(100, 30)
$cancelBtn.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
$form.Controls.Add($cancelBtn)
$form.CancelButton = $cancelBtn
if ($Tone -eq 'safe' -or $Tone -eq 'capabilities') { $form.AcceptButton = $yesBtn }

$dr = $form.ShowDialog()
if ($dr -eq [System.Windows.Forms.DialogResult]::OK) {
    Write-Output "OK"
    if ($inputBox) { Write-Output $inputBox.Text }
} else {
    Write-Output "CANCEL"
}
"""
    try:
        proc = subprocess.run(
            [
                shell, "-NoProfile", "-NonInteractive", "-STA", "-Command", ps_script,
                "-Body", text, "-YesLabel", yes_label,
                "-ConfirmPhrase", confirm or "", "-Tone", payload.get("tone") or "review",
            ],
            capture_output=True, text=True, timeout=DIALOG_SECONDS + 30,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    lines = proc.stdout.splitlines()
    if not lines or lines[0].strip() != "OK":
        return False
    if confirm:
        typed = (lines[1].strip().casefold() if len(lines) > 1 else "")
        return bool(typed) and typed == confirm.strip().casefold()
    return True


def prompt_decision(
    payload: dict,
    fallback_ask,
    fallback_text: str,
    verdict: str,
    confirm: str | None = None,
    session: ProgressSession | None = None,
) -> tuple[bool | None, bool]:
    """Show the best native approval UI for the current OS. Returns (approved, trust_source)."""
    if platform_compat.is_macos():
        if session and session.prompt_bin:
            return session.decide(payload)
        if find_prompt_binary():
            with ProgressSession(payload.get("source_label") or "skill", enabled=True) as s:
                return s.decide(payload)
        return fallback_ask(fallback_text, verdict, confirm=confirm), False

    if platform_compat.is_linux():
        return _ask_linux(payload, confirm=confirm), False

    if platform_compat.is_windows():
        return _ask_windows(payload, confirm=confirm), False

    return None, False
