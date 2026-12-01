"""Command-line entry point. Exit codes are fixed in docs/architecture.md."""

import json
import math
import os
import sys

from canary import add, classify, scan, setup

EXIT_FOR_VERDICT = {"LIKELY_SAFE": 0, "NEEDS_REVIEW": 10, "UNSAFE": 20}
EXIT_USAGE = 2
EXIT_INTERNAL = 3

USAGE = ("usage: canary scan <skill-file-or-directory> [--json | --text] [--excerpts]"
         " [--exclude <relative-path>]...\n"
         "       canary check <skill-file-or-directory> [--json | --text] [--excerpts]"
         " [--backend auto|claude|anthropic_api|openai_api|none] [--model <id>]"
         " [--timeout <seconds>]\n"
         "       canary explain <github-link-or-folder> [--backend <name>] [--model <id>]"
         " [--timeout <seconds>]\n"
         "       canary add <github-link-or-folder> [--replace] [--host claude|codex]..."
         " [--json | --text] [--backend <name>] [--model <id>] [--timeout <seconds>]\n"
         "       canary install [--replace] [--json | --text] [--backend <name>] [--model <id>]"
         " [--timeout <seconds>] -- <installer command>\n"
         "       canary bench [--json] [--layer 1|2] [--backend <name>] [--model <id>]"
         " [--corpus <folder>]\n"
         "       canary list [--json]    (ends with a total of the installs checked and"
         " what the hook recorded stopping)\n"
         "       canary restore <held-id-or-replaced-id>\n"
         "       canary drop <held-id>\n"
         "       canary trust <skill-folder-or-skills-folder>\n"
         "       canary trust-source [<owner/repo> | --remove <owner/repo> | --list]\n"
         "       canary setup [--level scan|guard]\n"
         "       canary doctor [--json | --prune]\n"
         "       canary digest <folder>")
VALUE_FLAGS = {"--backend", "--model", "--timeout"}


def _stdout_is_terminal():
    return sys.stdout.isatty()


def _needs_terminal(command):
    """True (after saying so) when `command` would show the skill's own text
    but this output is not a person's terminal. An agent's shell is not one,
    and nothing skips this check."""
    if _stdout_is_terminal():
        return False
    what = "canary explain" if command == "explain" else f"canary {command} --excerpts"
    print(f"{what} shows the skill's own text, so it runs only in your own terminal.",
          file=sys.stderr)
    return True


def _scan(args):
    if "--excerpts" in args and _needs_terminal("scan"):
        return EXIT_USAGE
    exclude, rest, i = [], [], 0
    while i < len(args):
        if args[i] == "--exclude" and i + 1 < len(args):
            exclude.append(args[i + 1])
            i += 2
            continue
        rest.append(args[i])
        i += 1
    args = rest
    paths = [a for a in args if not a.startswith("--")]
    flags = {a for a in args if a.startswith("--")}
    unknown = flags - {"--json", "--text", "--excerpts"}
    if len(paths) != 1 or unknown:
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    try:
        result = scan.scan_package(paths[0], excerpts="--excerpts" in flags, exclude=exclude)
    except scan.PathError as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if "--text" in flags:
        print(scan.render_text(result))
    else:
        print(json.dumps(result, indent=2))
    return EXIT_FOR_VERDICT[result["verdict"]]


def _check(args):
    if "--excerpts" in args and _needs_terminal("check"):
        return EXIT_USAGE
    values, rest, i = {}, [], 0
    while i < len(args):
        if args[i] in VALUE_FLAGS:
            if i + 1 >= len(args) or args[i] in values:
                print(USAGE, file=sys.stderr)
                return EXIT_USAGE
            values[args[i]] = args[i + 1]
            i += 2
            continue
        rest.append(args[i])
        i += 1
    paths = [a for a in rest if not a.startswith("--")]
    flags = {a for a in rest if a.startswith("--")}
    backend = values.get("--backend", "auto")
    try:
        timeout = float(values.get("--timeout", classify.DEFAULT_TIMEOUT_S))
    except ValueError:
        timeout = -1
    if (len(paths) != 1 or flags - {"--json", "--text", "--excerpts"}
            or not math.isfinite(timeout) or timeout <= 0
            or backend not in ("auto", "claude", "anthropic_api", "openai_api", "none")):
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    try:
        result = classify.check(paths[0], backend=backend, model=values.get("--model"),
                                timeout_s=timeout, excerpts="--excerpts" in flags)
    except scan.PathError as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if "--text" in flags:
        print(classify.render_text(result))
    else:
        print(json.dumps(result, indent=2))
    return EXIT_FOR_VERDICT[result["verdict"]]


def _explain(args):
    """`canary explain <link-or-folder>`: what Canary found, with the skill's
    own text, for the person's terminal only."""
    if _needs_terminal("explain"):
        return EXIT_USAGE
    values, rest, i = {}, [], 0
    while i < len(args):
        if args[i] in VALUE_FLAGS:
            if i + 1 >= len(args) or args[i] in values:
                print(USAGE, file=sys.stderr)
                return EXIT_USAGE
            values[args[i]] = args[i + 1]
            i += 2
            continue
        rest.append(args[i])
        i += 1
    sources = [a for a in rest if not a.startswith("-")]
    backend = values.get("--backend", "auto")
    try:
        timeout = float(values.get("--timeout", classify.DEFAULT_TIMEOUT_S))
    except ValueError:
        timeout = -1
    if (len(sources) != 1 or len(sources) != len(rest) or not math.isfinite(timeout)
            or timeout <= 0
            or backend not in ("auto", "claude", "anthropic_api", "openai_api", "none")):
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    from canary import explain
    try:
        result = explain.run(sources[0], backend=backend, model=values.get("--model"),
                             timeout_s=timeout)
    except (add.SourceError, scan.PathError) as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(explain.render(result))
    return EXIT_FOR_VERDICT[result["verdict"]]


def _add(args):
    values, hosts, rest, i = {}, [], [], 0
    while i < len(args):
        if args[i] in VALUE_FLAGS | {"--host"}:
            if i + 1 >= len(args) or args[i] in values:
                print(USAGE, file=sys.stderr)
                return EXIT_USAGE
            if args[i] == "--host":
                hosts.append(args[i + 1])
            else:
                values[args[i]] = args[i + 1]
            i += 2
            continue
        rest.append(args[i])
        i += 1
    sources = [a for a in rest if not a.startswith("-")]
    flags = {a for a in rest if a.startswith("-")}
    backend = values.get("--backend", "auto")
    try:
        timeout = float(values.get("--timeout", classify.DEFAULT_TIMEOUT_S))
    except ValueError:
        timeout = -1
    # No flag approves an install: only the person, in the dialog. --replace
    # only changes what happens to a copy already there.
    if (len(sources) != 1 or flags - {"--json", "--text", "--replace"}
            or not math.isfinite(timeout) or timeout <= 0
            or set(hosts) - set(add.HOSTS)
            or backend not in ("auto", "claude", "anthropic_api", "openai_api", "none")):
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    try:
        out = add.add(sources[0], backend=backend, model=values.get("--model"),
                      timeout_s=timeout, hosts=hosts or None, replace="--replace" in flags)
    except add.SourceError as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except add.LockError as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_INTERNAL
    print(add.render_text(out) if "--text" in flags else json.dumps(out, indent=2))
    return add.EXIT_FOR_OUTCOME[out["outcome"]]


def _install(args):
    """`canary install [options] -- <installer command>`."""
    if "--" not in args:
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    cut = args.index("--")
    options, command = args[:cut], args[cut + 1:]
    values, flags, i = {}, set(), 0
    while i < len(options):
        if options[i] in VALUE_FLAGS and i + 1 < len(options) and options[i] not in values:
            values[options[i]] = options[i + 1]
            i += 2
            continue
        flags.add(options[i])
        i += 1
    backend = values.get("--backend", "auto")
    try:
        timeout = float(values.get("--timeout", classify.DEFAULT_TIMEOUT_S))
    except ValueError:
        timeout = -1
    # No flag approves an install: only the person, in the dialog.
    if (not command or flags - {"--json", "--text", "--replace"} or not math.isfinite(timeout)
            or timeout <= 0
            or backend not in ("auto", "claude", "anthropic_api", "openai_api", "none")):
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    from canary import install
    try:
        out = install.install(command, backend=backend, model=values.get("--model"),
                              timeout_s=timeout, replace="--replace" in flags)
    except install.InstallError as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except add.LockError as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_INTERNAL
    print(install.render_text(out) if "--text" in flags else json.dumps(out, indent=2))
    return install.EXIT_FOR_OUTCOME[out["outcome"]]


CANARY_BIN = "/Library/Application Support/SkillCanary/bin/canary"


def _hook(args):
    """Answer a host's pre-tool-use hook. Never raises and never exits with
    anything but allow (0, silent), a rewrite, or the host's deny. It fails
    closed: any error while deciding denies the call as unreadable.

    A call it refuses, redirects or rewrites appends one `hook` record to the
    ledger, with a fixed kind code and no text from the call (program
    2026-11-22, slice 1). The answer is fixed before the record is written,
    and a failed record never changes it or adds output. An allowed call
    records nothing."""
    host = args[1] if len(args) == 2 and args[0] == "--host" else None
    try:
        from canary import gate
        from canary.hosts import claude, codex
        adapters = {"claude": claude, "codex": codex}
        adapter = adapters.get(host, claude)
    except BaseException:
        sys.stdout.write('{"hookSpecificOutput":{"hookEventName":"PreToolUse",'
                         '"permissionDecision":"deny","permissionDecisionReason":'
                         '"SkillCanary could not start."}}')
        sys.stderr.write("SkillCanary could not start.\n")
        return 2 if host != "codex" else 0
    answer, kind = None, None    # answer: (out, code) for a rewrite
    try:
        if host is None:
            raise ValueError("unknown host")
        payload = gate.envelope(sys.stdin.read())
        home = os.path.expanduser("~")
        try:
            call = adapter.parse_pre_tool_use(payload)
        except ValueError:
            call = gate.unmapped(payload)
        roots = gate.user_skill_roots(home, adapters.values())
        can_rewrite = getattr(adapter, "CAN_REWRITE", False)
        reason, kind = gate.decide_kind(call, home, roots, CANARY_BIN, can_rewrite=can_rewrite)
        if isinstance(reason, gate.Rewrite):
            out, code = adapter.rewrite(payload["tool_input"], reason.command)
            answer = (out, code)
    except BaseException:
        reason, kind, answer = gate.UNREADABLE, "unreadable", None
    if reason is None:
        return 0                 # allow: nothing below runs
    try:
        from canary import guestlist
        guestlist.note_hook(os.path.expanduser("~"),
                            host if host in ("claude", "codex") else "unknown", kind)
    except BaseException:
        pass                     # a record failure never changes the answer
    if answer is not None:
        out, code = answer
        sys.stdout.write(out)
        return code
    out, code = adapter.deny(reason)
    sys.stdout.write(out)
    sys.stderr.write(reason + "\n")
    return code


def _setup(args):
    level = None
    if args[:1] == ["--level"] and len(args) == 2 and args[1] in setup.LEVELS:
        level = args[1]
    elif args == ["--level", "lockdown"]:
        print("canary: Lockdown was removed; use canary setup --level guard, which also "
              "returns locked skill folders to you.", file=sys.stderr)
        return EXIT_USAGE
    elif args:
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    out, code = setup.setup(level)
    if out["outcome"] == "cancelled":
        print("Setup cancelled; nothing changed.")
    elif out["outcome"] == "not_changed":
        print(f"The password step was not completed; this Mac stays at {out['level']}.")
    else:
        print(f"SkillCanary is set to {out['level']}: {setup.CLAIMS[out['level']]}")
        for m in out["manual"]:
            print(f"\n{m['path']} already exists and belongs to an administrator. "
                  "Add this block to it, then run canary doctor:\n" + m["block"])
    return code


def _doctor(args):
    if args not in ([], ["--json"], ["--prune"]):
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    if args == ["--prune"]:
        return setup.prune_records()
    level, gaps, claim = setup.doctor()
    home = os.path.expanduser("~")
    try:
        old = setup.old_records(home)
    except add.LockError as exc:
        print(f"canary: {exc}", file=sys.stderr)
        old = []
    if args:
        print(json.dumps({"level": level, "gaps": gaps, "claim": claim,
                          "old_records": old}, indent=2))
    else:
        print(f"Protection level: {level}\nWhat SkillCanary can claim here: {claim}")
        for g in gaps:
            print(f"  Gap: {g}")
        if old:
            print(setup.render_old_records(old, home))
    return 10 if gaps else 0


def _list(args):
    from canary import guestlist
    if args not in ([], ["--json"]):
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    try:
        report = guestlist.scan(cwd=os.getcwd())
    except OSError as exc:
        print(f"canary: could not read the guest list ({exc.strerror or exc}).", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2) if args else guestlist.render_text(report))
    return 0


def _trust(args):
    from canary import guestlist
    if len(args) != 1 or args[0].startswith("-"):
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    try:
        names = guestlist.trust(args[0])
    except ValueError as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"canary: could not write the guest list ({exc.strerror or exc}).", file=sys.stderr)
        return 1
    if not names:
        print("Not marked: the person did not agree in SkillCanary's dialog.")
        return 10
    print("Marked as yours: " + ", ".join(names))
    return 0


def _bench(args):
    """Rates over the benchmark corpus; layer 1 unless --layer 2."""
    values, flags, i = {}, set(), 0
    while i < len(args):
        if args[i] in VALUE_FLAGS | {"--layer", "--corpus"} and i + 1 < len(args):
            values[args[i]] = args[i + 1]
            i += 2
            continue
        flags.add(args[i])
        i += 1
    backend = values.get("--backend", "auto")
    try:
        timeout = float(values.get("--timeout", classify.DEFAULT_TIMEOUT_S))
    except ValueError:
        timeout = -1
    if (flags - {"--json"} or values.get("--layer", "1") not in ("1", "2")
            or not math.isfinite(timeout) or timeout <= 0
            or backend not in ("auto", "claude", "anthropic_api", "openai_api", "none")
            or (values.get("--layer") == "2" and backend == "none")):
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    from canary import bench
    root = values.get("--corpus") or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "bench")
    try:
        result = bench.run(root, layer=int(values.get("--layer", "1")),
                           backend=backend, model=values.get("--model"), timeout_s=timeout)
    except bench.BenchError as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_USAGE
    print(json.dumps(result, indent=2) if "--json" in flags else bench.render_text(result))
    return 0


def _restore(args):
    """Check a held skill again and ask the person; only their approval puts
    it back."""
    if len(args) != 1 or args[0].startswith("-"):
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    from canary import watcher
    try:
        back, reason = watcher.restore(args[0])
    except ValueError as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"canary: {exc.strerror or exc}; it stays held.", file=sys.stderr)
        return 1
    print((reason or "Put back where it was.") if back else reason)
    return 0 if back else 10


def _drop(args):
    """Delete a held copy; only the person's yes in the dialog deletes it."""
    if len(args) != 1 or args[0].startswith("-"):
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    from canary import watcher
    try:
        dropped, line = watcher.drop(args[0])
    except ValueError as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except OSError as exc:
        print(f"canary: {exc.strerror or exc}; it stays held.", file=sys.stderr)
        return 1
    print(line)
    return 0 if dropped else 10


def _watch(args):
    """The launch agent's entry point (canary setup installs it at Guard)."""
    if args:
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    from canary import watcher
    watcher.Watcher(os.path.expanduser("~")).run()
    return 0


def _session_start(args):
    """A host's SessionStart hook: one notice when a skill needs a look,
    nothing otherwise. Never fails the session: any error is silence."""
    try:
        # The AI review's own session: silent, and no scan (the scan writes
        # ledger events). A leftover variable only silences this notice.
        if os.environ.get("CANARY_CLASSIFIER") == "1":
            return 0
        from canary import guestlist
        host = args[1] if len(args) == 2 and args[0] == "--host" else None
        try:
            payload = json.loads(sys.stdin.read() or "{}")
        except ValueError:
            payload = {}
        cwd = payload.get("cwd") if isinstance(payload, dict) else None
        line = guestlist.session_line(guestlist.scan(cwd=cwd if isinstance(cwd, str) else None))
        if line and host in ("claude", "codex"):
            sys.stdout.write(json.dumps({"systemMessage": line, "hookSpecificOutput": {
                "hookEventName": "SessionStart", "additionalContext": line}}))
    except BaseException:
        pass
    return 0


def _trust_source(args):
    """Manage GitHub owner/repo trusted sources (auto-approves verified clean
    instructions-only skills only; scripts, hooks, MCP, or findings still prompt)."""
    if not args or args == ["--list"]:
        sources = add.list_trusted_sources()
        if not sources:
            print("No trusted sources configured.")
        else:
            for s in sources:
                print(f"github.com/{s}")
        return 0
    remove = False
    if args[0] == "--remove" and len(args) == 2:
        remove, spec = True, args[1]
    elif len(args) == 1 and not args[0].startswith("-"):
        spec = args[0]
    else:
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    try:
        updated = add.set_trusted_source(spec, remove=remove)
    except (add.SourceError, add.LockError) as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_USAGE
    if updated is None:
        print(f"Not trusted: github.com/{spec.lower()} was not approved by the person.")
        return 1
    verb = "Removed" if remove else "Trusted"
    print(f"{verb} github.com/{spec.lower()} ({len(updated)} trusted source(s) total).")
    return 0


def _digest(args):
    if len(args) != 1 or not os.path.isdir(args[0]):
        print(USAGE, file=sys.stderr)
        return EXIT_USAGE
    try:
        print(add.tree_digest(args[0]))
    except add.SourceError as exc:
        print(f"canary: {exc}", file=sys.stderr)
        return EXIT_USAGE
    return 0


def main(argv):
    if argv[:1] == ["--version"]:
        from canary import __version__
        print(f"canary {__version__}")
        return 0
    if argv[:1] == ["hook"]:
        return _hook(argv[1:])
    if argv[:1] == ["session-start"]:
        return _session_start(argv[1:])
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE)
        return 0 if argv else EXIT_USAGE
    command, rest = argv[0], argv[1:]
    try:
        if command == "scan":
            return _scan(rest)
        if command == "check":
            return _check(rest)
        if command == "explain":
            return _explain(rest)
        if command == "add":
            return _add(rest)
        if command == "install":
            return _install(rest)
        if command == "setup":
            return _setup(rest)
        if command == "doctor":
            return _doctor(rest)
        if command == "list":
            return _list(rest)
        if command == "trust":
            return _trust(rest)
        if command == "trust-source":
            return _trust_source(rest)
        if command == "restore":
            return _restore(rest)
        if command == "drop":
            return _drop(rest)
        if command == "bench":
            return _bench(rest)
        if command == "watch":
            return _watch(rest)
        if command == "digest":
            return _digest(rest)
        if command == "evidence":
            if len(rest) != 1:
                print(USAGE, file=sys.stderr)
                return EXIT_USAGE
            from canary import evidence
            ev = evidence.produce(rest[0])
            print(json.dumps(ev, indent=2))
            return evidence.EXIT[ev["deterministic"]["verdict"]]
        if command == "_roots" and len(rest) >= 5 and rest[0] == "unlock":
            # Internal: run by the privileged setup step only.
            # It acts as the owner the setup step names: root on a real Mac
            # (tests stand the current user in for root, with owner set to it).
            if os.geteuid() != setup._ids(rest[1])[0]:
                print("canary: _roots runs only inside canary setup's administrator step",
                      file=sys.stderr)
                return EXIT_USAGE
            return setup.change_roots(rest[0], rest[1], rest[2], rest[3], rest[4:])
    except Exception as exc:  # fail closed: callers treat 3 as NEEDS_REVIEW
        # Exception text can quote file names from the package being checked.
        print(f"canary: internal error ({type(exc).__name__})", file=sys.stderr)
        return EXIT_INTERNAL
    print(USAGE, file=sys.stderr)
    return EXIT_USAGE
