"""Writes the upgrade plan as Markdown."""

from collections import Counter
from collections.abc import Iterable
from datetime import date

from pqshift import milestones
from pqshift.config import Project
from pqshift.ranking import Ranked
from pqshift.scanner import Report

LIMIT = 200


def _code(text: str) -> str:
    return "`" + text.replace("`", "'").replace("|", "\\|").replace("\n", " ") + "`"


def _plain(text: str) -> str:
    """Text that came from code or from Claude, made safe for a Markdown table."""
    return " ".join(text.replace("|", "\\|").replace("<", "&lt;").split())


def groups(sites) -> list[tuple[str, list[str]]]:
    """Files that wait for the same reason, biggest group first."""
    found: dict[str, list[str]] = {}
    for site in sites:
        found.setdefault(site.reason or "An outside party must support it first.", []).append(site.path)
    return sorted(found.items(), key=lambda g: -len(g[1]))


def headline(ranked: list[Ranked], report: Report) -> str:
    """The whole result in one or two sentences."""
    todo = [r for r in ranked if not r.site.legacy_only]
    code = [r for r in todo if not r.site.connection]
    if not todo:
        if report.waiting:
            return "You cannot change these files now. Other companies must change first."
        return "The scan found no old encryption. The code has no RSA or ECC, and no unprotected connections."
    if not code:
        return "The code does not use RSA or ECC. Only the connections to other systems must change."
    bands = Counter(r.band for r in todo)
    return f"{len(todo)} to change: " + ", ".join(f"{bands[b]} {b.lower()}" for b in ("Fix now", "Fix next", "Plan") if bands[b]) + "."


def write(
    project: Project,
    ranked: list[Ranked],
    report: Report,
    note: str = "",
    approved_paths: Iterable[str] = (),
    today: date | None = None,
) -> str:
    todo = [r for r in ranked if not r.site.legacy_only]
    ms = milestones.evaluate(project, ranked, approved_paths=approved_paths, today=today)
    out = [
        f"# Post-quantum upgrade plan for {project.name}", "",
        f"{today or date.today():%d %B %Y}. pqshift read {report.files:,} files in {report.seconds:.0f} seconds. {headline(ranked, report)}", "",
    ]
    if note:
        out += [_plain(note), ""]
    out += [
        "## Proposed RBI milestones (not final rules)",
        "",
        ms["notice"] + " Priority covers the top-urgency band. Wider adoption covers all other items.",
        "",
        "| Milestone | Scope | Deadline | Total | Upgraded | Remaining | Days left | Status |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for item in ms["items"]:
        out.append(
            f"| {item['label']} | {_plain(item['scope'])} | {item['deadline']} | {item['total']} | {item['upgraded']} | {item['remaining']} | {item['days_left']} | {item['status']} |"
        )
    out.append("")
    if todo:
        out += ["## What to fix, most urgent first", "", "| # | Score | When | File | What it protects | Next step |", "|---|---|---|---|---|---|"]
        for number, item in enumerate(todo[:LIMIT], 1):
            step_text = f"{item.site.review_note}. {item.site.step}" if item.site.review_note else item.site.step
            out.append(
                f"| {number} | {item.score} | {item.band} | {_code(item.site.path)} | {_plain(item.asset.data)} | {_plain(step_text)} |"
            )
        if len(todo) > LIMIT:
            out += ["", f"{len(todo) - LIMIT} more are in the review page."]
        out += ["", "## Why, for the first ten", ""]
        for item in todo[:10]:
            first = item.site.findings[0]
            out += [f"### {_code(item.site.path)}", "", f"Line {first.line}: {_plain(first.message)}", ""]
            out += [f"- {part.label}, {part.points} of {part.out_of}: {_plain(part.reason)}" for part in item.parts] + [""]
    if report.waiting:
        out += ["## Waiting for others", "", "You cannot finish these alone. Ask each party for its date.", ""]
        for reason, paths in groups(report.waiting):
            shown = ", ".join(_code(p) for p in paths[:3]) + (f" and {len(paths) - 3} more" if len(paths) > 3 else "")
            out.append(f"- {_plain(reason)} {len(paths)} {'file' if len(paths) == 1 else 'files'}: {shown}")
        out.append("")
    if report.done:
        out += ["## Already post-quantum", ""]
        out += [f"- {_code(f.file)}, line {f.line}: {_plain(f.message)}" for f in report.done[:15]]
        out += ([f"- and {len(report.done) - 15} more files"] if len(report.done) > 15 else []) + [""]
    if report.leave:
        out += ["## No change needed, according to AI", "", "Check these if you disagree.", ""]
        out += [f"- {_code(s.path)}: {_plain(s.step)}" for s in report.leave[:30]] + [""]
    aside = []
    if report.not_live:
        aside.append(f"- {len(report.not_live)} tests, examples or documents use the old algorithms. Change them together with the code they cover.")
    if report.other:
        first = report.other[0]
        aside.append(f"- {len(report.other)} other security problems have nothing to do with quantum computers. The first is {_code(first.file)}, line {first.line}: {_plain(first.message)}")
    if report.libraries:
        names = set()
        for f in report.libraries:
            token = f.snippet.strip('"').split(" ")[0]
            pkg = token.rsplit("@", 1)[0] if "@" in token.lstrip("@") else token
            names.add(pkg or f.algorithm)
        names = sorted(names)
        aside.append(f"- {len(names)} {'library contains' if len(names) == 1 else 'libraries contain'} classical crypto the code may not use: {', '.join(_code(n) for n in names[:12])}.")
    if aside:
        out += ["## Also seen", "", *aside, ""]
    out += [
        "## How to read the score", "",
        f"40 points for how sensitive the data is, 35 for whether it outlives today's encryption, 15 for who can reach it and 10 for how serious the "
        f"weakness is. The plan assumes RSA and ECC stop being safe in {project.policy.quantum_year}. Correct any wrong guess in a `pqshift.toml` file.", "",
    ]
    return "\n".join(out)
