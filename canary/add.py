"""`canary add`: fetch into quarantine, check, ask the person, install the
checked bytes. The rules are fixed in docs/architecture.md ("canary add").

The agent that runs this passes a link and receives only the outcome. Every
string that comes from the package or the link is attacker text: it goes to
the person's dialog labelled as such, and to the agent only as a sanitized
name or a validated GitHub identifier.
"""

import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

from canary import classify, explain, guestlist, platform_compat, scan, ui
from canary.hosts import claude as claude_host
from canary.hosts import codex as codex_host

EXIT_FOR_OUTCOME = {"installed": 0, "declined": 10, "not_installed": 10, "refused": 20}
HOSTS = {"claude": ("Claude Code", claude_host, (".claude",)),
         "codex": ("Codex", codex_host, (".codex", ".agents"))}
SUPPORT_DIR = platform_compat.default_support_dir()
MAX_DOWNLOAD = 50 * 1024 * 1024
MAX_EXTRACTED = 200 * 1024 * 1024
MAX_ENTRIES = 5000
DIALOG_SECONDS = 300

OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})"
REPO = r"[A-Za-z0-9._-]{1,100}"
GITHUB = re.compile(rf"https://github\.com/({OWNER})/({REPO}?)(?:\.git)?"
                    r"(?:/(tree|blob)/([A-Za-z0-9._-]{1,255})(/[^?#\s]*)?)?/?")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
SHA = re.compile(r"[0-9a-f]{40}")


class SourceError(Exception):
    """The link, download or package cannot be used. Safe to show the agent."""


class LockError(Exception):
    pass


# ---- sources ------------------------------------------------------------

def parse_source(source):
    """("github", owner, repo, ref, path) or ("local", absolute path, ...)."""
    m = GITHUB.fullmatch(source)
    if m:
        owner, repo, kind, ref, path = m.groups()
        if not repo or repo in (".", ".."):
            raise SourceError("That GitHub link has no repository name.")
        if ref is not None and (ref.startswith(".") or "%" in ref):
            raise SourceError("That GitHub link has an unusable branch or tag name.")
        parts = [p for p in (path or "").split("/") if p]
        if any(p in (".", "..") or "\x00" in p or "%" in p for p in parts):
            raise SourceError("That GitHub link has an unusable path.")
        if kind == "blob":
            if not parts or parts[-1] != "SKILL.md":
                raise SourceError("Link a skill folder, or its SKILL.md file.")
            parts = parts[:-1]
        return ("github", owner, repo, ref or "HEAD", "/".join(parts))
    if source.startswith(("http://", "https://")) or "://" in source:
        raise SourceError("Only https://github.com links and local folders are supported.")
    path = os.path.abspath(os.path.expanduser(source))
    if not os.path.isdir(path) or os.path.islink(path):
        raise SourceError("No such folder.")
    return ("local", path, None, None, "")


def _https(host, path, headers, dest=None, cap=None):
    """One GET with no redirects. Returns the body, or streams it to dest."""
    conn = http.client.HTTPSConnection(host, timeout=60)
    try:
        conn.request("GET", path, headers={"User-Agent": "skillcanary", **headers})
        resp = conn.getresponse()
        if resp.status != 200:
            raise SourceError(f"GitHub answered HTTP {resp.status}.")
        if dest is None:
            return resp.read(4096)
        total = 0
        with open(dest, "wb") as fh:
            while True:
                chunk = resp.read(1 << 16)
                if not chunk:
                    break
                total += len(chunk)
                if total > cap:
                    raise SourceError("The download is larger than 50 MB.")
                fh.write(chunk)
        return None
    except OSError:
        raise SourceError("Could not reach GitHub.") from None
    finally:
        conn.close()


def github_fetch(owner, repo, ref, dest):
    """Resolve ref to a commit SHA, then download that exact commit."""
    body = _https("api.github.com", f"/repos/{owner}/{repo}/commits/{ref}",
                  {"Accept": "application/vnd.github.sha"})
    sha = body.decode("ascii", "replace").strip()
    if not SHA.fullmatch(sha):
        raise SourceError("GitHub did not return a commit for that link.")
    _https("codeload.github.com", f"/{owner}/{repo}/tar.gz/{sha}", {}, dest, MAX_DOWNLOAD)
    return sha


def _extract(archive, dest):
    """Extract by hand. Anything but plain files and folders refuses the whole
    archive; every member must sit under one top-level folder."""
    try:
        tar = tarfile.open(archive, "r:gz")
    except (tarfile.TarError, OSError):
        raise SourceError("The download is not a readable archive.") from None
    top, count, total = None, 0, 0
    with tar:
        for member in tar:
            count += 1
            if count > MAX_ENTRIES:
                raise SourceError("The package has too many files.")
            name = member.name
            if "\x00" in name or name.startswith("/") or "\\" in name:
                raise SourceError("The archive has an unsafe file name.")
            parts = [p for p in name.split("/") if p]
            if not parts or any(p in (".", "..") for p in parts):
                raise SourceError("The archive has an unsafe file name.")
            if top is None:
                top = parts[0]
            if parts[0] != top:
                raise SourceError("The archive has more than one top-level folder.")
            target = os.path.join(dest, *parts)
            if member.isdir():
                os.makedirs(target, exist_ok=True)
                continue
            if not member.isreg():
                raise SourceError("The package contains links or special files.")
            total += member.size
            if total > MAX_EXTRACTED:
                raise SourceError("The package is too large.")
            os.makedirs(os.path.dirname(target), exist_ok=True)
            mode = 0o755 if member.mode & 0o100 else 0o644
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
            with os.fdopen(fd, "wb") as out:
                shutil.copyfileobj(tar.extractfile(member), out)
    if top is None:
        raise SourceError("The archive is empty.")
    return os.path.join(dest, top)


def _copy_regular(path, target):
    """Copy one regular file through a handle opened without following links,
    so a file swapped for a link after it was listed is refused."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        raise SourceError("The folder changed or contains links or special files.") from None
    with os.fdopen(fd, "rb") as src:
        st = os.fstat(src.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise SourceError("The folder contains links or special files.")
        mode = 0o755 if st.st_mode & 0o100 else 0o644
        out_fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
        with os.fdopen(out_fd, "wb") as out:
            shutil.copyfileobj(src, out)
            os.fchmod(out.fileno(), mode)


def _copy_local(src, dest):
    """Copy a local folder without following links and without .git."""
    count = 0
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        rel = os.path.relpath(dirpath, src)
        os.makedirs(os.path.join(dest, rel), exist_ok=True)
        for name in dirnames + filenames:
            count += 1
            if count > MAX_ENTRIES:
                raise SourceError("The package has too many files.")
            path = os.path.join(dirpath, name)
            st = os.lstat(path)
            if stat.S_ISLNK(st.st_mode) or not (stat.S_ISDIR(st.st_mode) or stat.S_ISREG(st.st_mode)):
                raise SourceError("The folder contains links or special files.")
            if stat.S_ISREG(st.st_mode):
                _copy_regular(path, os.path.join(dest, rel, name))
    return dest


def tree_digest(root):
    """A fingerprint of every file's full bytes, path and program bit, read
    without following links. Unlike the scan digest it has no size or depth
    limit, so it binds exactly what gets installed. Links or special files
    raise SourceError."""
    entries = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            rel = os.path.relpath(path, root)
            st = os.lstat(path)
            if stat.S_ISDIR(st.st_mode):
                entries.append(f"d\0{rel}")
                continue
            if not stat.S_ISREG(st.st_mode):
                raise SourceError("The package contains links or special files.")
            h = hashlib.sha256()
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 16), b""):
                    h.update(chunk)
            entries.append(f"f\0{rel}\0{'x' if st.st_mode & 0o100 else '-'}\0{h.hexdigest()}")
    data = "skillcanary.tree.v1\n" + "\n".join(sorted(entries))
    return "sha256:" + hashlib.sha256(data.encode("utf-8", "surrogateescape")).hexdigest()


def _select(root, path):
    """The one skill folder a link names."""
    folder = os.path.join(root, *path.split("/")) if path else root
    if not os.path.isdir(folder) or os.path.islink(folder):
        raise SourceError("The link's folder is not in the repository.")
    if os.path.isfile(os.path.join(folder, "SKILL.md")):
        return folder
    found = [d for d, _, files in os.walk(folder) if "SKILL.md" in files]
    if len(found) == 1:
        return found[0]
    if not found:
        raise SourceError("No skill (SKILL.md) found at that link.")
    raise SourceError(f"That link holds {len(found)} skills; link the folder of the one you want.")


def _name(folder, fallback):
    try:
        with open(os.path.join(folder, "SKILL.md"), encoding="utf-8") as fh:
            text = fh.read(65536)
    except (OSError, UnicodeDecodeError):
        text = ""
    m = re.match(r"---\r?\n(.*?)\r?\n---", text, re.S)
    if m:
        for line in m.group(1).splitlines():
            key, _, value = line.partition(":")
            if key == "name":
                value = value.strip().strip("\"'")
                if NAME.fullmatch(value):
                    return value
                break
    if NAME.fullmatch(fallback or ""):
        return fallback
    raise SourceError("The skill has no usable name (lowercase letters, digits and dashes).")


# ---- filesystem helpers --------------------------------------------------

def _set_modes(root, writable):
    """Change modes without following links; a link means the tree changed."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            if os.path.islink(os.path.join(dirpath, name)):
                raise SourceError("The package contains links or special files.")
        for name in filenames:
            path = os.path.join(dirpath, name)
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise SourceError("The package contains links or special files.")
                x = st.st_mode & 0o100
                os.fchmod(fd, (0o755 if x else 0o644) if writable else (0o555 if x else 0o444))
            finally:
                os.close(fd)
        os.chmod(dirpath, 0o755 if writable else 0o555)


def _remove(path):
    if not os.path.lexists(path):
        return
    for dirpath, _, _ in os.walk(path):
        try:
            os.chmod(dirpath, 0o755)
        except OSError:
            pass
    shutil.rmtree(path, ignore_errors=True)


def _lock_path(home):
    return os.path.join(home, ".agents", ".canary-lock.json")


def _unique_pairs(pairs):
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("duplicate key")
    return dict(pairs)


def _read_lock(home):
    path = _lock_path(home)
    if not os.path.exists(path):
        return {"schema": "canary.lock/1", "skills": {}}
    try:
        with open(path, encoding="utf-8") as fh:
            lock = json.load(fh, object_pairs_hook=_unique_pairs)
        if lock.get("schema") != "canary.lock/1" or not isinstance(lock.get("skills"), dict):
            raise ValueError
        return lock
    except (OSError, ValueError, AttributeError):
        raise LockError(f"{path} is not a Canary lockfile; not changing it.") from None


def _write_lock(home, lock):
    path = _lock_path(home)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".canary-lock-", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(lock, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---- lock records: where they are, and whether they still stand -----------

DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def _short(path, home):
    return "~" + path[len(home):] if path.startswith(home + os.sep) else path


def _join(items):
    """a, a and b, a, b and c."""
    items = list(items)
    if not items:
        return ""
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def record_paths(rec):
    """A record's installed paths; [] for a record that is not well formed."""
    installed = rec.get("installed") if isinstance(rec, dict) else None
    if isinstance(installed, list) and all(isinstance(p, str) and p for p in installed):
        return list(installed)
    return []


def is_live(rec):
    """True while at least one of the record's installed paths still exists."""
    return any(os.path.exists(p) for p in record_paths(rec))


def places_of(paths):
    """The skills folders a set of installs sit in: each path's parent folder,
    resolved, never a link's target."""
    return sorted({os.path.realpath(os.path.dirname(p)) for p in paths})


def record_places(rec):
    stored = rec.get("places") if isinstance(rec, dict) else None
    if isinstance(stored, list) and stored and all(isinstance(p, str) and p for p in stored):
        return stored
    return places_of(record_paths(rec))


def record_name(key, rec):
    """The name a record is for. An older record has no `name`: its key is it."""
    name = rec.get("name") if isinstance(rec, dict) else None
    return name if isinstance(name, str) and name else key


def plan_key(lock, name, places):
    """(key, None) for the key a new record of `name` in `places` goes under, or
    (None, record) for the live record in the way."""
    skills = lock["skills"]
    mine = set(places)
    for key, rec in skills.items():
        if record_name(key, rec) == name and is_live(rec) and mine & set(record_places(rec)):
            return None, rec
    if name not in skills or not is_live(skills[name]):
        return name, None
    hashed = name + "@" + hashlib.sha256("\n".join(sorted(places)).encode("utf-8")).hexdigest()[:12]
    other = skills.get(hashed)
    if other is None or not is_live(other):
        return hashed, None
    return None, other


def _blocked_sentence(name, rec, home):
    """The refusal for a live record, or None when its folders have vanished."""
    paths = [_short(p, home) for p in record_paths(rec) if os.path.exists(p)]
    if not paths:
        return None
    stamp = rec.get("installed_at")
    date = f" (recorded {stamp[:10]})" if isinstance(stamp, str) and DATE.match(stamp) else ""
    return (f"A skill named {name} is already installed at {_join(paths)}{date}. "
            "Nothing was installed. To replace it, run this again with --replace.")


def choose_key(lock, name, places):
    """The key for a new record once conflict_reason found nothing in the way.
    A record that was live a moment ago and has since vanished is read again;
    None only when something still blocks."""
    return plan_key(lock, name, places)[0] or plan_key(lock, name, places)[0]


def conflict_reason(lock, names, places, destinations, home):
    """The sentence for what is in the way of installing `names` into `places`
    (a live record first, then a destination that exists), or None. A
    destination that a live record holds is reported as that record."""
    for name in names:
        blocker = plan_key(lock, name, places)[1]
        sentence = _blocked_sentence(name, blocker, home) if blocker is not None else None
        if sentence:
            return sentence
    existing = [d for d in destinations if os.path.lexists(d)]
    if existing:
        for key, rec in lock["skills"].items():
            if existing[0] in record_paths(rec):
                sentence = _blocked_sentence(record_name(key, rec), rec, home)
                if sentence:
                    return sentence
        return (f"{_short(existing[0], home)} already exists. Nothing was installed. "
                "To replace it, run this again with --replace.")
    return None


class _Commit:
    """One install commits at a time: destinations and the lockfile are
    re-read and written under an exclusive lock, never while the person is
    still deciding."""

    def __init__(self, home):
        self.path = _lock_path(home) + ".lock"

    def __enter__(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT | platform_compat.nofollow_flag(), 0o600)
        platform_compat.lock_file(self.fd)
        return self

    def __exit__(self, *exc):
        platform_compat.unlock_file(self.fd)
        os.close(self.fd)


TRUSTED_SOURCE_RE = re.compile(rf"^{OWNER}/{REPO}$")


def normalize_trusted_source(spec):
    cleaned = (spec or "").strip().lower()
    if not TRUSTED_SOURCE_RE.fullmatch(cleaned):
        raise SourceError("Expected owner/repo (for example: anthropics/skills).")
    return cleaned


def list_trusted_sources(home=None):
    home = home or os.path.expanduser("~")
    lock = _read_lock(home)
    items = lock.get("trusted_sources")
    return sorted({s.lower() for s in items if isinstance(s, str) and TRUSTED_SOURCE_RE.fullmatch(s)}) if isinstance(items, list) else []


def _confirm_trust_source(key):
    """Require explicit human-only confirmation before enrolling a trusted GitHub source."""
    text = (
        f"Trust github.com/{key} for future verified clean instruction-only skills?\n\n"
        "Future skills from this repository that pass both static checks and the isolated AI review "
        "with zero findings and zero code/tool capabilities will install without prompting. "
        "Any script, hook, MCP server, replacement, or finding will still prompt.\n\n"
        "Agents can request this; only you can approve."
    )
    if platform_compat.is_macos():
        return ask(text, "NEEDS_REVIEW", yes="Trust source") is True
    if platform_compat.is_linux():
        payload = {
            "badge": "Trust Source",
            "recommendation": text,
            "yes_label": "Trust source",
            "tone": "review",
            "source_label": f"github.com/{key}",
        }
        return ui._ask_linux(payload, confirm=None) is True
    return False


def set_trusted_source(spec, *, home=None, remove=False, ask_fn=None):
    """Add or remove a trusted GitHub owner/repo. Enrolling trust requires human
    confirmation; removing trust is immediate. Returns updated list, or None if declined."""
    home = home or os.path.expanduser("~")
    key = normalize_trusted_source(spec)
    if not remove:
        confirm_cb = ask_fn if ask_fn is not None else _confirm_trust_source
        if confirm_cb(key) is not True:
            return None
    with _Commit(home):
        lock = _read_lock(home)
        current = set(list_trusted_sources(home))
        if remove:
            current.discard(key)
        else:
            current.add(key)
        lock["trusted_sources"] = sorted(current)
        _write_lock(home, lock)
    return sorted(current)


def _is_trusted_auto_approve(
    lock, owner, repo, verdict, capabilities, replacing, *,
    coverage=None, classifier=None, confident=False, scan_findings=(),
):
    """Auto-approve ONLY when verified GitHub owner/repo is trusted, coverage is complete,
    isolated AI review is confident SAFE, verdict is LIKELY_SAFE, ZERO non-info findings
    exist, ZERO review capabilities exist, and no existing install is being replaced."""
    if replacing or not owner or not repo or verdict != "LIKELY_SAFE":
        return False
    if not (isinstance(coverage, dict) and coverage.get("complete") is True):
        return False
    if not (
        isinstance(classifier, dict)
        and classifier.get("status") == "ok"
        and classifier.get("verdict") == "SAFE"
        and confident is True
    ):
        return False
    if any(f.get("severity") != "info" for f in (scan_findings or ())):
        return False
    if any(k in scan.REVIEW_CAPABILITIES for k in capabilities):
        return False
    sources = lock.get("trusted_sources")
    if not isinstance(sources, list):
        return False
    target = f"{owner}/{repo}".lower()
    return any(isinstance(s, str) and s.lower() == target for s in sources)


# ---- the person's approval -------------------------------------------------

PLAIN = {
    "shell_injection": "runs shell commands as soon as the skill loads",
    "allowed_tools": "pre-approves tools, so the agent may not ask you first",
    "skill_hooks": "adds hooks that run automatically",
    "plugin_hooks": "adds hooks that run automatically",
    "plugin_power": "is a plugin that does more than give instructions",
    "mcp_config": "connects the agent to a tool server (MCP)",
    "skill_dependencies": "asks for extra tools, servers or permissions",
    "unparsed_frontmatter": "has a settings header SkillCanary cannot fully read",
    "instructs_execution": "tells the agent to run a program",
    "bin_dir": "includes a folder of programs",
    "script": "includes scripts the agent can run",
    "executable_bit": "includes files marked as programs",
    "package_manifest": "installs other software packages",
    "unrecognized_file": "includes files of a type SkillCanary does not recognise",
}

def dialog_text(summary):
    """What the person reads. Canary's verdict and reasons first; strings from
    the link or package are labelled, and the package's own description is
    never shown."""
    hosts = ", ".join(HOSTS[h][0] for h in summary["hosts"])
    if summary["owner"]:
        source = f"github.com/{summary['owner']}/{summary['repo']} at {summary['commit'][:7]}"
    else:
        source = "a folder on this Mac"
    verdict = {"LIKELY_SAFE": "no problems found",
               "NEEDS_REVIEW": "needs your judgment"}.get(summary["verdict"], summary["verdict"])
    blocks = [[f"SkillCanary checked this skill: {verdict}."]]
    if summary.get("recommendation"):
        blocks.append([summary["recommendation"]["text"]])
    if summary.get("headline") and not (summary.get("recommendation")
                                        and summary["headline"] == explain.GENERIC_HEADLINE):
        blocks.append([summary["headline"]])
    found = found_block(summary)
    if found:
        blocks.append(found)
    can = sorted({PLAIN[k] for k in summary["capabilities"] if k in PLAIN})
    if can:
        blocks.append(["What it can do:"] + [f"- It {c}." for c in can])
    other = [r for r in summary["reasons"] if not r.startswith(_SAID_ELSEWHERE)
             and not (found and r.startswith("Threat patterns found"))]
    if other:
        blocks.append([f"- {r}" for r in other])
    if summary.get("next_steps"):
        blocks.append(["What you can do:"] + [f"- {s}" for s in summary["next_steps"]])
    blocks.append([f"From the link: {source}", f"Installs as: {summary['name']}",
                   f"Into: {hosts}"])
    if summary.get("replacing"):
        blocks.append(replacing_lines(summary["name"], summary["replacing"]))
    blocks.append(["The source and name, and any file names and quoted lines, come from the "
                   "link and package, not from SkillCanary."])
    if summary["verdict"] == "UNSAFE":
        blocks.append([override_sentence(summary.get("confirm") or summary["name"])])
    return "\n\n".join("\n".join(b) for b in blocks)


def replacing_lines(name, replacing):
    """The dialog's block for a replace (program 2026-10-17): what it replaces,
    and that the copy there now is set aside, not deleted."""
    if replacing.get("recorded"):
        when = f" (recorded {replacing['recorded']})"
    elif replacing.get("tracked"):
        when = ""
    else:
        when = " (not installed by SkillCanary)"
    return [f"This replaces the installed {name} at {_join(replacing['paths'])}{when}.",
            "The copy there now is set aside, not deleted; canary restore puts it back."]


def override_sentence(phrase):
    """What ends every dialog about an unsafe skill: the recommendation stands,
    and typing `phrase` is the one way to go ahead."""
    return (f"SkillCanary recommends you don't install this. To install it anyway, type "
            f"{phrase} below and choose Install anyway.")


# Reasons a dialog already says another way: the capabilities list, and (when
# the plain risks are shown) the pattern scan's category line.
_SAID_ELSEWHERE = "Runs code or grants tools"


def found_block(summary):
    """`What SkillCanary found:` for a dialog: each risk in plain words and,
    from the checked snapshot, the lines that raised it (the person's dialog
    only; owner decision 2026-10-12). Falls back to the risks alone."""
    lines = []
    if summary.get("_snapshot") and summary.get("risks"):
        lines = explain.evidence_lines(summary["_snapshot"])
    if not lines:
        lines = [f"- {r}" for r in summary.get("risks", [])]
    return ["What SkillCanary found:"] + lines if lines else []


DIALOG_SCRIPT = """on run argv
  set theText to item 1 of argv
  set yesLabel to item 4 of argv
  if item 5 of argv is "confirm" then
    set r to display dialog theText with title "SkillCanary" default answer "" buttons {yesLabel, "Cancel"} default button "Cancel" cancel button "Cancel" with icon stop giving up after (item 3 of argv as integer)
    if gave up of r then return "timeout"
    return (button returned of r) & linefeed & (text returned of r)
  else if item 2 of argv is "review" then
    set r to display dialog theText with title "SkillCanary" buttons {yesLabel, "Cancel"} default button "Cancel" cancel button "Cancel" with icon caution giving up after (item 3 of argv as integer)
  else
    set r to display dialog theText with title "SkillCanary" buttons {"Cancel", yesLabel} default button yesLabel cancel button "Cancel" giving up after (item 3 of argv as integer)
  end if
  if gave up of r then return "timeout"
  return button returned of r
end run"""


def macos_dialog(summary):
    """Show the native approval UI for the current OS (SwiftUI sheet on macOS,
    zenity/tty on Linux, WinForms on Windows, AppleScript fallback on macOS).
    When a test patches `add.ask`, delegate directly to `ask` without launching
    an external UI helper."""
    if ask is not _REAL_ASK:
        return ask(dialog_text(summary), summary["verdict"], confirm=summary.get("confirm"))
    payload = ui.build_ui_payload(summary, PLAIN, HOSTS)
    approved, trust_checked = ui.prompt_decision(
        payload,
        ask,
        dialog_text(summary),
        summary["verdict"],
        confirm=summary.get("confirm"),
        session=summary.get("_session"),
    )
    if approved is True and trust_checked:
        summary["_trust_source_checked"] = True
    return approved


def ask(text, verdict, yes=None, confirm=None):
    """Show `text` in SkillCanary's dialog: True when the person picks the yes
    button, False when they cancel, None when no dialog could be shown or
    nobody answered. With `confirm` (a phrase), the dialog also has a text
    field, and True needs the yes button and the phrase typed in it, ignoring
    case and surrounding spaces; the yes button with other text is False."""
    if confirm is not None and not confirm.strip():
        return None  # a blank phrase would match an empty answer: fail closed
    if sys.platform != "darwin" or not shutil.which("osascript"):
        return None
    kind = "review" if verdict != "LIKELY_SAFE" else "safe"
    yes = yes or ("Install anyway" if kind == "review" else "Install")
    try:
        proc = subprocess.run(["osascript", "-e", DIALOG_SCRIPT, "--", text,
                               kind, str(DIALOG_SECONDS), yes, "confirm" if confirm else ""],
                              capture_output=True, text=True, timeout=DIALOG_SECONDS + 30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return False if "-128" in proc.stderr else None
    if not confirm:
        return True if proc.stdout.strip() == yes else None
    button, _, typed = proc.stdout.partition("\n")
    if button.strip() != yes:
        return None
    return bool(typed.strip()) and typed.strip().casefold() == confirm.strip().casefold()


_REAL_ASK = ask


# ---- the flow ------------------------------------------------------------

def _hosts(home, wanted):
    if wanted:
        return list(dict.fromkeys(wanted))
    return [h for h, (_, _, dirs) in HOSTS.items()
            if any(os.path.isdir(os.path.join(home, d)) for d in dirs)]


def _unpack(kind, rest, fetch, work, quarantine):
    """Fetch or copy the package, select the linked skill, and move it into
    a read-only quarantine snapshot."""
    if kind == "github":
        owner, repo, ref, path = rest
        archive = os.path.join(work, "package.tar.gz")
        commit = fetch(owner, repo, ref, archive)
        if not SHA.fullmatch(commit or ""):
            raise SourceError("GitHub did not return a commit for that link.")
        root = _extract(archive, os.path.join(work, "x"))
        fallback = path.rsplit("/", 1)[-1] if path else repo.lower()
    else:
        owner = repo = ref = commit = None
        path = ""
        root = _copy_local(rest[0], os.path.join(work, "x"))
        fallback = os.path.basename(rest[0]).lower()
    folder = _select(root, path)
    if folder != root and kind == "github":
        fallback = os.path.basename(folder).lower()
    name = _name(folder, fallback)
    snapshot = os.path.join(quarantine, "package")
    os.rename(folder, snapshot)
    _remove(work)
    _set_modes(snapshot, writable=False)
    return snapshot, name, owner, repo, ref, commit, path


def add(source, *, home=None, support_dir=None, approve=None, fetch=None,
        backend="auto", model=None, timeout_s=classify.DEFAULT_TIMEOUT_S, hosts=None,
        prefix="/", replace=False):
    """Run the whole add flow and return a canary.add/1 result. With
    `replace`, a copy already at the destinations is set aside first
    (canary/replace.py). Raises SourceError (exit 2) or LockError (exit 3)."""
    if platform_compat.is_windows():
        raise SourceError(
            "canary add requires POSIX symlink-safe file operations (macOS or Linux); "
            "Windows installation is not yet enabled. Use `canary check` on Windows."
        )
    home = home or os.path.expanduser("~")
    support_dir = support_dir or platform_compat.default_support_dir(home)
    interactive_ui = approve is None and ask is _REAL_ASK
    approve = approve or macos_dialog
    fetch = fetch or github_fetch
    kind, *rest = parse_source(source)
    hosts = _hosts(home, hosts)
    if not hosts:
        raise SourceError("Neither Claude Code nor Codex is set up for this user.")
    lock = _read_lock(home)

    source_display = f"github.com/{rest[0]}/{rest[1]}" if kind == "github" else os.path.basename(rest[0])
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + secrets.token_hex(4)
    quarantine = os.path.join(support_dir, "quarantine", run_id)
    ui_session_parent = os.path.join(support_dir, "quarantine", "ui-sessions")
    os.makedirs(quarantine, mode=0o700)
    work = None
    try:
        with ui.ProgressSession(
            source_display,
            enabled=interactive_ui,
            timeout_s=DIALOG_SECONDS,
            session_parent=ui_session_parent,
        ) as session:
            work = tempfile.mkdtemp(prefix="canary-add-")
            try:
                snapshot, name, owner, repo, ref, commit, path = _unpack(
                    kind, rest, fetch, work, quarantine)
            except (OSError, ValueError, UnicodeError, tarfile.TarError):
                # Error text from the file system can quote package file names.
                raise SourceError("The package could not be unpacked safely.") from None
            commit_note = f"Pinned commit {commit[:7]}" if commit else f"Snapshotted {name}"
            session.update("fetch", "done", commit_note)
            session.update("scan", "active", "Checking raw UTF-8, invisible chars, HTML comments & rules…")
            if session.cancelled_early():
                out = {"schema": "canary.add/1", "outcome": "declined", "verdict": "NEEDS_REVIEW",
                       "name": name, "source": {"owner": owner, "repo": repo, "commit": commit},
                       "installed": [], "reasons": ["The person declined the install."],
                       "headline": "", "next_steps": [], "recommendation": None, "risks": []}
                return out

            snapshot_digest = tree_digest(snapshot)
            clf_summaries = []

            def _on_stage(stage, data):
                if stage == "scan_done" and isinstance(data, dict):
                    cov = data.get("coverage") or {}
                    n_files = cov.get("files_scanned", 0)
                    b_size = ui._human_size(cov.get("bytes_scanned", 0))
                    session.update("scan", "done", f"{n_files} file(s) ({b_size}) scanned")
                elif stage == "ai_start":
                    session.update("ai", "active", "Zero-tool sandbox — your coding agent cannot see this skill")
                elif stage == "ai_done":
                    session.update("ai", "done", "Complete")

            result, confident = classify._check(
                snapshot, backend=backend, model=model, timeout_s=timeout_s,
                log_dir=os.path.join(support_dir, "logs"),
                _summary_out=clf_summaries, on_stage=_on_stage,
            )
            verdict, reasons = result["verdict"], result["reasons"]
            out = {"schema": "canary.add/1", "outcome": None, "verdict": verdict, "name": name,
                   "source": {"owner": owner, "repo": repo, "commit": commit},
                   "installed": [], "reasons": list(reasons),
                   "headline": result["headline"], "next_steps": result["next_steps"],
                   "recommendation": result["recommendation"], "risks": result["risks"]}
            destinations = [os.path.join(HOSTS[h][1].install_root(home), name) for h in hosts]
            places = places_of(destinations)
            replacing = None
            if replace:
                from canary import replace as replacing
                reason, plan = replacing.plan(lock, name, destinations, guestlist.user_roots(home),
                                              home, support_dir)
            else:
                reason = conflict_reason(lock, [name], places, destinations, home)
            if reason:
                out["outcome"] = "not_installed"
                out["reasons"].append(reason)
                _record(guestlist.record_decision, home, name, verdict, "not_installed",
                        support=support_dir)
                return out
            unwritable = [os.path.dirname(d) for d in destinations
                          if os.path.isdir(os.path.dirname(d))
                          and not os.access(os.path.dirname(d), os.W_OK)]
            if unwritable:
                # Ask nobody to approve an install that cannot happen.
                out["outcome"] = "not_installed"
                out["reasons"].append(f"SkillCanary cannot write to {unwritable[0]}. If this Mac "
                                      "was set to Lockdown by an earlier SkillCanary, run canary "
                                      "setup --level guard to return the folder to you.")
                _record(guestlist.record_decision, home, name, verdict, "not_installed",
                        support=support_dir)
                return out

            caps_list = sorted({c["kind"] for c in result["scan"]["capabilities"]})
            scan_findings = result["scan"]["findings"]
            has_scored_findings = any(f.get("severity") != "info" for f in scan_findings)
            clf_info = dict(result["classifier"], confident=confident)
            summary = {"verdict": verdict, "reasons": reasons, "name": name, "owner": owner,
                       "capabilities": caps_list,
                       "repo": repo, "commit": commit, "hosts": hosts, "_snapshot": snapshot,
                       "_coverage": result["scan"]["coverage"],
                       "_classifier": clf_info,
                       "_has_scored_findings": has_scored_findings,
                       "_classifier_summary": clf_summaries[0] if clf_summaries else None,
                       "_session": session if interactive_ui else None,
                       "headline": result["headline"], "next_steps": result["next_steps"],
                       "recommendation": result["recommendation"], "risks": result["risks"]}
            if replacing and plan["existing"]:
                summary["replacing"] = replacing.summary(plan, home)
            unsafe = verdict == "UNSAFE"
            if unsafe:
                summary["confirm"] = name

            fields = {"source": source if kind == "github" else "local", "owner": owner,
                      "repo": repo, "ref": ref, "commit": commit, "path": path}
            origin = ({"kind": "github", "owner": owner, "repo": repo, "commit": commit}
                      if kind == "github" else {"kind": "local"})

            # Check trusted auto-approval under the commit lock first so mid-scan revocation takes effect.
            auto_approved_committed = False
            if _is_trusted_auto_approve(
                lock, owner, repo, verdict, caps_list, replacing,
                coverage=result["scan"]["coverage"], classifier=clf_info,
                confident=confident, scan_findings=scan_findings,
            ):
                with _Commit(home):
                    lock = _read_lock(home)
                    if _is_trusted_auto_approve(
                        lock, owner, repo, verdict, caps_list, replacing,
                        coverage=result["scan"]["coverage"], classifier=clf_info,
                        confident=confident, scan_findings=scan_findings,
                    ):
                        out["reasons"].append(
                            f"Auto-approved: github.com/{owner}/{repo} is a trusted source "
                            "(verified clean, instructions only)."
                        )
                        reason = conflict_reason(lock, [name], places, destinations, home)
                        if reason:
                            out["outcome"] = "not_installed"
                            out["reasons"].append(reason)
                            return out
                        key = choose_key(lock, name, places)
                        if key is None:
                            out["outcome"] = "not_installed"
                            out["reasons"].append("Another install got there first; nothing was installed.")
                            return out
                        _record(guestlist.record_install, home, destinations, name, verdict,
                                support=support_dir, source=snapshot, override=False, origin=origin)
                        done = _install(snapshot, destinations, snapshot_digest, run_id, name, out)
                        if done is None:
                            return out
                        try:
                            return _finish(out, lock, home, key, name, verdict, result, done, fields,
                                           overridden=False)
                        except OSError:
                            for dest in done:
                                _remove(dest)
                            out["outcome"] = "not_installed"
                            out["installed"] = []
                            out["reasons"].append("SkillCanary could not record the install, so it "
                                                  "removed it again.")
                            return out
                # Trust was revoked while scanning; release lock before prompting the person.

            answer = approve(summary)
            if unsafe and answer is not True:
                # Only the person's answer to the confirm dialog refuses an unsafe skill.
                out["outcome"] = "refused"
                out["reasons"].append("Not installed: SkillCanary judged it unsafe.")
                out["reasons"].append("You chose not to install it anyway." if answer is False else
                                      "Nobody answered the SkillCanary dialog.")
                _record(guestlist.record_decision, home, name, verdict, "refused", support=support_dir)
                return out
            if answer is not True:
                out["outcome"] = "declined" if answer is False else "not_installed"
                _record(guestlist.record_decision, home, name, verdict, out["outcome"],
                        support=support_dir)
                out["reasons"].append("The person declined the install." if answer is False else
                                      "Nobody approved it on the Mac's screen; ask the person to "
                                      "run canary add again and answer the SkillCanary dialog.")
                return out

            with _Commit(home):
                lock = _read_lock(home)
                if (
                    summary.get("_trust_source_checked")
                    and owner and repo
                    and not replacing
                    and not has_scored_findings
                    and not any(k in scan.REVIEW_CAPABILITIES for k in caps_list)
                    and verdict == "LIKELY_SAFE"
                    and confident is True
                    and result["scan"]["coverage"].get("complete") is True
                ):
                    ts = set(lock.get("trusted_sources") or [])
                    ts.add(f"{owner}/{repo}".lower())
                    lock["trusted_sources"] = sorted(ts)
                if replacing:
                    return _replace_committed(
                        replacing, out, lock, plan, home, support_dir, snapshot, snapshot_digest,
                        run_id, name, verdict, result, fields, places, destinations, unsafe, origin)
                reason = conflict_reason(lock, [name], places, destinations, home)
                if reason:
                    out["outcome"] = "not_installed"
                    out["reasons"].append(reason)
                    return out
                # Chosen now: once the files exist, a dead record of the same
                # name would look live.
                key = choose_key(lock, name, places)
                if key is None:
                    out["outcome"] = "not_installed"
                    out["reasons"].append("Another install got there first; nothing was installed.")
                    return out
                # Recorded before the files appear, so the watcher leaves them alone.
                _record(guestlist.record_install, home, destinations, name, verdict,
                        support=support_dir, source=snapshot, override=unsafe, origin=origin)
                done = _install(snapshot, destinations, snapshot_digest, run_id, name, out)
                if done is None:
                    return out
                try:
                    return _finish(out, lock, home, key, name, verdict, result, done, fields,
                                   overridden=unsafe)
                except OSError:
                    for dest in done:
                        _remove(dest)
                    out["outcome"] = "not_installed"
                    out["installed"] = []
                    out["reasons"].append("SkillCanary could not record the install, so it "
                                          "removed it again.")
                    return out
    finally:
        if work:
            _remove(work)
        _remove(quarantine)


def _replace_committed(replacing, out, lock, before, home, support, snapshot, digest, run_id,
                       name, verdict, result, fields, places, destinations, unsafe, origin):
    """`canary add --replace` under the commit lock (program 2026-10-17,
    section 1.1, steps 7 to 14): re-plan, set the old copies aside, then the
    fresh-install path; the old copies go back on any failure."""
    reason, plan = replacing.plan(lock, name, destinations, guestlist.user_roots(home), home,
                                  support)
    if reason is None and (plan["paths"] != before["paths"]
                           or sorted(plan["records"]) != sorted(before["records"])):
        reason = replacing.changed_sentence(name)
    if reason:
        out["outcome"] = "not_installed"
        out["reasons"].append(reason)
        return out
    states = replacing.ledger_states(support, [d for d, kind in plan["existing"]
                                               if kind == "folder"])
    try:
        group = replacing.set_aside(support, name, "canary add", plan, states)
    except replacing.SetAsideError as exc:
        out["outcome"] = "not_installed"
        out["reasons"].append(replacing.set_aside_sentence(name))
        if exc.left:
            out["reasons"].append(replacing.undo_incomplete(name, exc.left, exc.group_id, home))
        return out
    # The new record takes the one old record's key; with none or several,
    # the existing rule picks one, with the old keys gone.
    for key in plan["records"]:
        del lock["skills"][key]
    key = (next(iter(plan["records"])) if len(plan["records"]) == 1
           else choose_key(lock, name, places))
    if key is None:
        # No approval is recorded yet, so the files go back with no ledger write.
        left = replacing.put_back_files(support, group) if group else []
        out["outcome"] = "not_installed"
        out["reasons"].append("Another install got there first; nothing was installed.")
        if left:
            out["reasons"].append(replacing.undo_incomplete(name, left, group["id"], home))
        return out
    # Recorded before the files appear, so the watcher leaves them alone.
    _record(guestlist.record_install, home, destinations, name, verdict,
            support=support, source=snapshot, override=unsafe, origin=origin)
    done = _install(snapshot, destinations, digest, run_id, name, out)
    if done is None:
        _undo_replace(replacing, out, home, support, group, states, name)
        return out
    try:
        _finish(out, lock, home, key, name, verdict, result, done, fields, overridden=unsafe,
                replaced=group["id"] if group else None)
    except OSError:
        for dest in done:
            _remove(dest)
        out["outcome"] = "not_installed"
        out["installed"] = []
        out["reasons"].append("SkillCanary could not record the install, so it "
                              "removed it again.")
        _undo_replace(replacing, out, home, support, group, states, name)
        return out
    if group:
        _record(replacing.record_replaced, support, group, "canary add")
        out["replaced"] = {"id": group["id"],
                           "paths": [_short(m["origin"], home) for m in group["members"]]}
    return out


def _undo_replace(replacing, out, home, support, group, states, name):
    """Put the old copies back after a failed install or lock write, and say so."""
    if not group:
        return
    left = replacing.undo(home, support, group, states, name)
    out["reasons"].append(replacing.undo_incomplete(name, left, group["id"], home) if left
                          else replacing.BACK)


def _record(fn, *args, **kwargs):
    """Write to the guest list; a failure there never undoes an install."""
    try:
        fn(*args, **kwargs)
    except (OSError, ValueError):
        pass


def _install(snapshot, destinations, digest, run_id, name, out):
    """Stage a copy beside each destination, confirm each is byte-for-byte
    the checked snapshot, then rename them in. None when nothing was installed."""
    staged = []
    try:
        for dest in destinations:
            parent = os.path.dirname(dest)
            os.makedirs(parent, exist_ok=True)
            stage = os.path.join(parent, f".canary-staging-{run_id}-{name}")
            staged.append((stage, dest))
            shutil.copytree(snapshot, stage, symlinks=True)
            _set_modes(stage, writable=True)
            if tree_digest(stage) != digest:
                raise SourceError("changed")
    except (SourceError, OSError):
        for stage, _ in staged:
            _remove(stage)
        out["outcome"] = "not_installed"
        out["reasons"].append("The package changed after it was checked; nothing was installed.")
        return None
    done = []
    try:
        for stage, dest in staged:
            os.rename(stage, dest)
            done.append(dest)
    except OSError:
        for dest in done:
            _remove(dest)
        for stage, _ in staged:
            _remove(stage)
        out["outcome"] = "not_installed"
        out["reasons"].append("Another install got there first; nothing was installed.")
        return None
    return done


def _finish(out, lock, home, key, name, verdict, result, done, source_fields, overridden=False,
            replaced=None):
    lock["skills"][key] = dict(source_fields, name=name, places=places_of(done),
                               package_digest=result["package_digest"],
                               verdict=verdict, installed=done,
                               installed_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                               **({"overridden": True} if overridden else {}),
                               **({"replaced": replaced} if replaced else {}))
    _write_lock(home, lock)
    out["outcome"] = "installed"
    if overridden:
        out["overridden"] = True
    out["installed"] = [_short(d, home) for d in done]
    return out


def render_text(out):
    lines = [f"SkillCanary add: {out['outcome']} ({out['verdict']})"]
    if out["name"]:
        lines.append(f"Name: {out['name']}")
    lines += [f"  - {r}" for r in out["reasons"]]
    lines += [f"  Installed: {p}" for p in out["installed"]]
    if out.get("replaced"):
        gid = out["replaced"]["id"]
        lines.append(f"  Replaced: {_join(out['replaced']['paths'])} (set aside as {gid}; "
                     f"canary restore {gid} puts it back)")
    return "\n".join(lines)
