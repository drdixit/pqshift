"""Finds quantum-vulnerable encryption in a project, says what to fix first, and drafts the fixes with AI."""

import argparse
import difflib
import json
import os
import sys
from pathlib import Path

from pqshift import ai, antigravity, export, plan, review, signing, target
from pqshift.workspace import ERRORS, Workspace

COMMANDS = ("web", "scan", "plan", "export", "draft", "migrate-draft", "show", "approve", "reject", "log", "diff", "reset", "setup", "login", "keygen")
AI = ["auto", "antigravity", "agy", "claude", "api", "claude-code", "off"]
FAIL_ON_BANDS = {
    "fix-now": {"Fix now"},
    "fix-next": {"Fix now", "Fix next"},
    "plan": {"Fix now", "Fix next", "Plan"},
}


_WEB_FLAGS = ("--host", "--port", "--no-browser", "--ai", "--model")


def _looks_like_target(arg: str) -> bool:
    return (
        arg in _WEB_FLAGS
        or any(arg.startswith(flag + "=") for flag in ("--host", "--port", "--ai", "--model"))
        or bool(target.GITHUB.match(arg))
        or Path(arg).expanduser().exists()
        or "/" in arg
        or "\\" in arg
        or ":" in arg
    )


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        argv.insert(0, "web")
    elif argv[0] not in COMMANDS and argv[0] not in ("-h", "--help"):
        if _looks_like_target(argv[0]):
            argv.insert(0, "web")  # `pqshift https://github.com/owner/project` is all most people need
        else:
            guess = difflib.get_close_matches(argv[0], COMMANDS, n=1, cutoff=0.6)
            hint = f" Did you mean '{guess[0]}'?" if guess else ""
            print(f"pqshift: unknown command '{argv[0]}'.{hint} Commands: {', '.join(COMMANDS)}.", file=sys.stderr)
            return 2
    args = _parser().parse_args(argv)
    try:
        return _run(args)
    except ERRORS as error:
        print(f"Error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pqshift", description=__doc__,
        epilog="Most people only need: pqshift https://github.com/owner/project",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")

    def add(name: str, text: str, needs_target: bool = True) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text, description=text)
        if needs_target:
            command.add_argument("target", help="a folder or a GitHub link")
        else:
            command.add_argument("target", nargs="?", default="", help="a folder or a GitHub link")
        return command

    def add_ai(command) -> None:
        command.add_argument("--ai", default="auto", choices=AI, help="AI provider (default: your choice on the review page, else Antigravity, else Claude)")
        command.add_argument("--model", default="", help="Model override (default: built-in selection)")

    web = add("web", "scan a project and open the review page (the default)", needs_target=False)
    web.add_argument("--host", default=os.environ.get("PQSHIFT_HOST") or "127.0.0.1", help="bind address (default: 127.0.0.1)")
    web.add_argument("--port", type=int, default=8420)
    web.add_argument("--no-browser", action="store_true", help="print the address instead of opening it")
    add_ai(web)
    scan_cmd = add("scan", "print what to fix, most urgent first")
    scan_cmd.add_argument("--fail-on", choices=tuple(FAIL_ON_BANDS), default="", help="exit 3 if any unupgraded finding is at or above this band")
    add_ai(scan_cmd)
    written = add("plan", "write the upgrade plan as Markdown")
    written.add_argument("-o", "--output", type=Path, help="file to write (default: print it)")
    add_ai(written)
    exported = add("export", "export scan results as CycloneDX CBOM or SARIF JSON")
    exported.add_argument("--format", required=True, choices=("cyclonedx", "sarif"), help="export format")
    exported.add_argument("-o", "--output", type=Path, help="file to write (default: print it)")
    add_ai(exported)
    draft = add("draft", "have AI draft replacements and check them")
    draft.add_argument("files", nargs="*", help="files from the scan, such as bank/kyc.py")
    draft.add_argument("--top", type=int, default=0, metavar="N", help="draft the N most urgent files")
    draft.add_argument("--run-tests", action=argparse.BooleanOptionalAction, default=None, help="run (or skip) the project's tests, which runs its code on this computer")
    add_ai(draft)
    mig = add("migrate-draft", "draft a standalone migration script for stored legacy records")
    mig.add_argument("--file", required=True, dest="file", help="upgraded file from the scan, such as bank/card_vault.py")
    add_ai(mig)
    for name, text in (("show", "print a draft's diff and checks"), ("approve", "apply a draft"), ("reject", "turn a draft down")):
        command = add(name, text)
        command.add_argument("draft_id")
        if name != "show":
            command.add_argument("--by", required=True, help="your name, for the log")
        if name == "reject":
            command.add_argument("--reason", required=True)
    add("log", "print every draft and decision")
    add("diff", "print the git diff of approved changes")
    reset = add("reset", "discard approved edits in a cached GitHub clone and sync upstream")
    reset.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    setup_cmd = commands.add_parser("setup", help="download and verify Antigravity CLI", description="Download and verify the official Antigravity ACP binary.")
    setup_cmd.add_argument("--force", action="store_true", help="re-download even if already installed")
    sign_in = commands.add_parser("login", help="sign in to Antigravity with your Google Account, or to Claude", description="Sign in to Antigravity with your Google Account, or to Claude.")
    sign_in.add_argument("--claude", action="store_true", help="sign in to Claude instead, through Claude Code")
    sign_in.add_argument("--no-browser", action="store_true", help="use terminal link-and-code flow instead of opening a browser")
    keygen_cmd = commands.add_parser("keygen", help="create an ML-DSA-65 signing key for a reviewer", description="Create an ML-DSA-65 signing key for a reviewer.")
    keygen_cmd.add_argument("--name", required=True, help="reviewer's full name")
    return parser


def _say(message: str) -> None:
    print(f"{message}...", file=sys.stderr, flush=True)


def _run(args) -> int:
    if args.command == "setup":
        exe = antigravity.install(progress=_say, force=args.force)
        print(f"Antigravity CLI ready at {exe}. Next: pqshift login")
        return 0
    if args.command == "login":
        if args.claude:
            from pqshift import claude_login

            st = claude_login.login()
            print(f"Signed in to Claude ({st.account})." if st.account else "Signed in to Claude.")
            if ai.preferred() != "claude":
                print("Antigravity is still used first. Add --ai claude to use Claude, or choose it on the review page.")
            return 0
        no_browser = True if args.no_browser else None
        st = antigravity.login(no_browser=no_browser, progress=_say)
        print(f"Signed in with Antigravity ({st.account})." if st.account else "Signed in with Antigravity.")
        return 0
    if args.command == "keygen":
        path, fingerprint = signing.generate_key(args.name)
        print(f"Saved ML-DSA-65 key to {path}")
        print(f"Public key fingerprint: {fingerprint}")
        return 0
    if args.command == "web":
        from pqshift.web.app import serve

        no_browser = args.no_browser or os.environ.get("PQSHIFT_NO_BROWSER") == "1"
        serve(args.target, args.port, args.ai, open_browser=not no_browser, model=args.model, host=args.host)
        return 0
    if args.command in ("scan", "plan", "export", "draft", "migrate-draft"):
        space = Workspace(args.target, args.ai, getattr(args, "run_tests", None), _say, model=args.model)
        return {"scan": _scan, "plan": _plan, "export": _export, "draft": _draft, "migrate-draft": _migrate_draft}[args.command](space, args)
    if args.command == "diff":
        patch = target.diff_project(args.target)
        print(patch, end="" if patch.endswith("\n") or not patch else "\n")
        return 0
    if args.command == "reset":
        if not args.yes:
            if not sys.stdin.isatty():
                raise review.ReviewError("Reset needs --yes when not running in an interactive terminal.")
            if input(f"Discard local changes in the cached copy of {args.target}? Type yes: ").strip().lower() != "yes":
                print("Nothing was changed.")
                return 1
        path = target.reset_cached_repo(args.target)
        print(f"Reset {path}.")
        return 0

    # These only need the saved drafts, so they don't scan again.
    reviews = review.Reviews(target.open_project(args.target))
    if args.command == "show":
        _show(reviews.get(args.draft_id))
        return 0
    if args.command == "approve":
        return _approve(reviews, args)
    if args.command == "reject":
        reviews.reject(args.draft_id, args.by, args.reason)
        print("Rejected. The next draft will be told why.")
        return 0
    entries, intact = reviews.history()
    sig_labels = {"valid": "signed:valid", "invalid": "signed:INVALID", "unsigned": "unsigned"}
    for entry in entries:
        marker = sig_labels.get(entry.get("signature_status", "unsigned"), "unsigned")
        print(
            f"{entry.get('time', '')}  {str(entry.get('event', '')):<21} "
            f"{str(entry.get('path', '')):<24} {entry.get('by', '')}  [{marker}]  {entry.get('draft', '')}"
        )
    print("The log is intact." if intact else "WARNING: someone has edited the log.")
    return 0 if intact else 1


def _scan(space: Workspace, args) -> int:
    ranked, report = space.ranked, space.report
    print(f"{space.project.name}: {plan.headline(ranked, report)}\n")
    for item in ranked:
        band = "Upgraded" if item.site.legacy_only else item.band
        print(f"{item.score:>3}  {band:<9} {item.site.path}")
        if item.site.legacy_only:
            next_step = ""
        elif item.site.review_note:
            next_step = f"{item.site.review_note}. {item.site.step}"
        else:
            next_step = item.site.step
        print(f"               {item.asset.data}. {next_step}")
    for reason, paths in plan.groups(report.waiting):
        print(f"\nWaiting for others, {len(paths)} files such as {paths[0]}\n               {reason}")
    if report.leave:
        print(f"\nNo change needed in {len(report.leave)} files, according to AI.")
    ms = space.milestones()
    print(f"\n{ms['notice']}")
    for item in ms["items"]:
        print(
            f"  {item['label']:<22} {item['deadline']}  "
            f"{item['upgraded']}/{item['total']} upgraded, {item['remaining']} left, "
            f"{item['days_left']} days left  [{item['status']}]"
        )
    if space.note:
        print(f"\n{space.note}")
    fail_on = getattr(args, "fail_on", "")
    if fail_on:
        failing = [item for item in ranked if not item.site.legacy_only and item.band in FAIL_ON_BANDS[fail_on]]
        if failing:
            names = ", ".join(item.site.path for item in failing[:5])
            more = f" and {len(failing) - 5} more" if len(failing) > 5 else ""
            print(
                f"Scan gate failed (--fail-on {fail_on}): {len(failing)} unupgraded item(s) at or above {fail_on}: {names}{more}.",
                file=sys.stderr,
            )
            return 3
    return 0


def _export(space: Workspace, args) -> int:
    payload = export.to_cyclonedx(space) if args.format == "cyclonedx" else export.to_sarif(space)
    text = json.dumps(payload, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
        print(f"Wrote {args.output.resolve()}")
    else:
        print(text, end="")
    return 0


def _plan(space: Workspace, args) -> int:
    text = space.plan()
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8", newline="\n")
        print(f"Wrote {args.output.resolve()}")
    else:
        print(text)
    return 0


def _draft(space: Workspace, args) -> int:
    if args.top < 0:
        raise review.ReviewError("--top must be 0 or greater.")
    files = args.files or [r.site.path for r in space.ranked if r.site.draftable][: args.top]
    if not files:
        raise review.ReviewError("Name a file from the scan, or use --top 3 to draft the three most urgent.")
    saved, failed = [], []
    for path in files:
        try:
            record = space.draft(path, args.run_tests, _say)
        except ERRORS as error:
            print(f"\n{path}\nERROR: {error}", file=sys.stderr)
            failed.append(path)
            continue
        print(f"\n{record['path']}")
        print(f"Written by: {review.written_by(record)}")
        _print_checks(record)
        print(f"Draft {record['id']} is {record['status']}. Read it with: pqshift show {args.target} {record['id']}")
        if record["status"] == review.READY:
            saved.append(record["path"])
        else:
            failed.append(record["path"])
    if len(files) > 1:
        print(f"\nFinished {len(files)} files: {len(saved)} ready, {len(failed)} failed or errored.")
    return 1 if failed else 0


def _migrate_draft(space: Workspace, args) -> int:
    record = space.migrate_draft(args.file, _say)
    print(f"\n{record['path']}")
    print(f"Written by: {review.written_by(record)}")
    _print_checks(record)
    print(f"Draft {record['id']} is {record['status']}. Read it with: pqshift show {args.target} {record['id']}")
    return 0 if record["status"] == review.READY else 1


def _show(record: dict) -> None:
    print(review.diff(record))
    print(f"\nWritten by: {review.written_by(record)}")
    print(f"\n{record['summary']}")
    for title, key in (("Look closely at", "look_closely_at"), ("Before release", "before_release")):
        if record[key]:
            print(f"\n{title}:")
            print("\n".join(f"- {line}" for line in record[key]))
    print()
    _print_checks(record)


def _approve(reviews: review.Reviews, args) -> int:
    record = reviews.get(args.draft_id)
    if not sys.stdin.isatty():
        raise review.ReviewError("Approval needs a person at the keyboard. Run this in a terminal.")
    _show(record)
    if input(f"\nApply this to {record['path']}? Type yes: ").strip().lower() != "yes":
        print("Nothing was changed.")
        return 1
    reviews.approve(args.draft_id, args.by, record["after_sha256"])
    dest_root = reviews.project.state_dir if record.get("kind") == "migration" else reviews.project.root
    print(f"Applied to {dest_root / record['path']}.")
    return 0


def _print_checks(record: dict) -> None:
    for check in record["checks"]:
        word = {True: "PASS", False: "FAIL", None: "SKIP"}[check["passed"]]
        print(f"{word}  {check['name']}: {check['detail']}")


if __name__ == "__main__":
    sys.exit(main())
