"""Finds classical crypto and unprotected connections, and groups them into one item per file.

qScan from pqc-tools does the first pass. rules.py corrects it, codeview.py reads Python more
closely, and platform.py checks the versions that decide how connections are protected.
"""

import ast
import io
import json
import os
import re
import secrets
import shutil
import subprocess
import threading
import time
import tokenize
import warnings
from collections import Counter
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from pqshift import codeview, languages, platform, rules
from pqshift.config import Project
from pqshift.target import home, which as _which

LOCKED = Path(__file__).resolve().parent / "qscan"  # package.json and the lock file that pin qScan
SKIP_FOLDERS = {
    ".git", ".hg", ".svn", ".pqshift", "node_modules", "bower_components", "vendor", "Pods", ".venv", "venv", "__pycache__",
    "dist", "build", "target", "bin", "obj", ".gradle", ".idea", ".next", ".pytest_cache", "coverage",
}
MAX_READ = 600_000
MAX_DRAFT = 120_000
SEVERITIES = ("critical", "high", "medium", "low", "info")
ORDER = (rules.KEY, rules.FIX, rules.SETTING, rules.WAIT)
_qscan_lock = threading.Lock()


class ScanError(Exception):
    pass


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    rule: str
    algorithm: str
    category: str
    severity: str
    message: str
    snippet: str


@dataclass
class Site:
    """One file that needs work, with everything found in it."""

    path: str
    findings: list[Finding]
    algorithms: list[str]
    roles: list[str]
    legacy_only: bool = False
    draftable: bool = False
    action: str = rules.FIX
    reason: str = ""  # who has to move first, when it isn't this project
    step: str = ""
    connection: bool = False
    review_note: str = ""

    @property
    def harvestable(self) -> bool:
        """True if someone can copy the data now and decrypt it later."""
        return bool({codeview.ENCRYPTS, codeview.AGREES} & set(self.roles))


@dataclass
class Report:
    """Everything one scan learned about a project."""

    sites: list[Site] = field(default_factory=list)  # this project can act on these
    waiting: list[Site] = field(default_factory=list)  # someone else has to act first
    leave: list[Site] = field(default_factory=list)  # Claude read these and says they protect nothing
    done: list[Finding] = field(default_factory=list)  # already post-quantum
    not_live: list[str] = field(default_factory=list)  # tests, examples and documents with old crypto
    other: list[Finding] = field(default_factory=list)  # security problems that aren't about quantum
    libraries: list[Finding] = field(default_factory=list)  # dependencies that contain classical crypto
    languages: Counter = field(default_factory=Counter)
    files: int = 0
    seconds: float = 0.0
    has_network: bool = False
    runtimes: dict[str, list] = field(default_factory=dict)


def qscan_path(progress: Callable[[str], None] = lambda message: None) -> Path:
    """Return qScan's entry point, installing the pinned version the first time."""
    for prebuilt in (
        os.environ.get("PQSHIFT_QSCAN_PATH", "").strip(),
        "/opt/pqshift/qscan/node_modules/@quantakrypto/qscan/dist/cli.js",
    ):
        if prebuilt and Path(prebuilt).is_file():
            return Path(prebuilt)
    lock = (LOCKED / "package-lock.json").read_bytes()
    version = json.loads(lock)["packages"]["node_modules/@quantakrypto/qscan"]["version"]
    folder = home() / f"qscan-{version}"
    entry = folder / "node_modules/@quantakrypto/qscan/dist/cli.js"
    if entry.is_file():
        return entry
    npm = _which("npm")
    if not npm:
        raise ScanError("Node.js 20 or newer is necessary. Install it from https://nodejs.org. Then do the scan again.")
    with _qscan_lock:
        if entry.is_file():
            return entry
        progress("pqshift installs the scanner. This occurs only one time.")
        folder.parent.mkdir(parents=True, exist_ok=True)
        staging = folder.with_name(f".qscan-{version}-{secrets.token_hex(4)}")
        staging.mkdir(parents=True, exist_ok=True)
        try:
            for name in ("package.json", "package-lock.json"):
                shutil.copy(LOCKED / name, staging / name)
            # `npm ci` checks the download against the hashes in the lock file.
            result = subprocess.run(
                [npm, "ci", "--ignore-scripts", "--no-audit", "--no-fund"], cwd=staging,
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=300,
            )
            staged_entry = staging / "node_modules/@quantakrypto/qscan/dist/cli.js"
            if result.returncode or not staged_entry.is_file():
                raise ScanError(f"pqshift cannot install the scanner. {result.stderr.strip()[-400:]}")
            if folder.exists():
                shutil.rmtree(folder, ignore_errors=True)
            os.replace(staging, folder)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
    return entry


def run_qscan(root: Path, source: tuple[str, ...], progress: Callable[[str], None] = lambda message: None) -> list[Finding]:
    """Scan folders or single files under root and return qScan's findings, unchanged."""
    node = _which("node")
    if not node:
        raise ScanError("Node.js 20 or newer is necessary. Install it from https://nodejs.org. Then do the scan again.")
    entry = qscan_path(progress)
    findings = []
    for folder in source:
        target = root / folder
        if not target.exists():
            raise ScanError(f"{root} does not contain the source folder {folder}.")
        # A project can't switch off its own checks with a qScan config file.
        try:
            result = subprocess.run(
                [node, str(entry), str(target), "--format", "json", "--no-config-file"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=600,
            )
        except subprocess.TimeoutExpired:
            raise ScanError("The scan did not complete in 10 minutes. Open only one folder of the project.") from None
        # Exit 1 means "found something". Anything above that is a real failure.
        if result.returncode > 1:
            raise ScanError(f"The scan did not complete. {result.stderr.strip() or result.returncode}")
        try:
            report = json.loads(result.stdout)
        except json.JSONDecodeError:
            raise ScanError(f"qScan returned something other than JSON: {result.stderr.strip()}") from None
        base = Path(folder).parent if target.is_file() else Path(folder)
        for item in report["findings"]:
            location = item["location"]
            findings.append(
                Finding(
                    file=(base / location["file"].replace("\\", "/")).as_posix(),
                    line=location["line"],
                    rule=item["ruleId"],
                    algorithm=item.get("algorithm") or "Unknown",
                    category=item["category"],
                    severity=item["severity"],
                    message=item["message"].replace(" \u2014 ", ". ").replace("\u2014", ", "),
                    snippet=location.get("snippet", "").strip(),
                )
            )
    return findings


# Reading the project ourselves


def _walk(root: Path, source: tuple[str, ...]) -> Iterable[tuple[str, int]]:
    """Yield (path, size) for files in the source folders and at the top level."""
    seen = set()
    for folder in dict.fromkeys((*source, None)):
        start = root / folder if folder else root
        if folder is not None and start.is_file() and not start.is_symlink():
            path = start.relative_to(root).as_posix()
            if path not in seen:
                seen.add(path)
                try:
                    yield path, start.stat().st_size
                except OSError:
                    pass
            continue
        for here, folders, names in os.walk(start):
            folders[:] = [] if folder is None else sorted(f for f in folders if f not in SKIP_FOLDERS)
            for name in sorted(names):
                full = Path(here, name)
                path = full.relative_to(root).as_posix()
                if path not in seen and not full.is_symlink():
                    seen.add(path)
                    try:
                        yield path, full.stat().st_size
                    except OSError:
                        continue


@dataclass
class _Read:
    path: str
    language: str = ""
    runtimes: list = field(default_factory=list)
    extra: list[Finding] = field(default_factory=list)
    pqc: Finding | None = None
    network: bool = False
    text: str = ""


VERSION_FILE = re.compile(
    r"(?:^|/)(?:Cargo\.(?:lock|toml)|Gemfile|\.ruby-version|\.python-version|Pipfile|setup\.py|pyproject\.toml|requirements\.txt|composer\.json|"
    r"pom\.xml|build\.gradle(?:\.kts)?|package\.json|go\.mod|\.nvmrc|\.node-version|Package\.swift|Podfile|CMakeLists\.txt|"
    r"Directory\.Build\.props|[^/]+\.(?:csproj|vbproj|fsproj|pbxproj)|(?:Docker|Container)file[^/]*|[^/]+\.dockerfile|(?:docker-)?compose\.ya?ml)$", re.IGNORECASE,
)


_STR_OR_BLOCK_COMMENT = re.compile(
    r'("""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`)|'
    r'(/\*[\s\S]*?\*/|<!--[\s\S]*?-->)'
)
_STR_OR_ANY_COMMENT = re.compile(
    r'("""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`)|'
    r'(/\*[\s\S]*?\*/|(?<!:)//[^\n]*|<!--[\s\S]*?-->|(?:^\s*|\s+)#(?!include|\[|!|define|if|end|el)[^\n]*)',
    re.M,
)


def _strip_block_comments(text: str) -> str:
    return _STR_OR_BLOCK_COMMENT.sub(lambda m: m[1] if m[1] is not None else "\n" * m[2].count("\n"), text)


def _strip_python_comments_and_docstrings(text: str) -> str:
    """Strip Python # comments and standalone docstrings while preserving line count and assigned strings."""
    docstring_spans: set[tuple[int, int]] = set()
    try:
        tree = ast.parse(text)
    except SyntaxError:
        tree = None
    if tree is not None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                docstring_spans.add((node.lineno, node.end_lineno or node.lineno))
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(text).readline))
    except (tokenize.TokenError, IndentationError):
        return _STR_OR_ANY_COMMENT.sub(lambda m: m[1] if m[1] is not None else "\n" * m[2].count("\n"), text)

    lines = text.splitlines(keepends=True)
    if not lines:
        return text
    offsets = [0]
    for line in lines[:-1]:
        offsets.append(offsets[-1] + len(line))

    def pos(row: int, col: int) -> int:
        return offsets[row - 1] + col

    out: list[str] = []
    cursor = 0
    for tok in tokens:
        if tok.type == tokenize.COMMENT or (
            tok.type == tokenize.STRING
            and any(start_row <= tok.start[0] and tok.end[0] <= end_row for start_row, end_row in docstring_spans)
        ):
            start_idx = pos(*tok.start)
            end_idx = pos(*tok.end)
            out.append(text[cursor:start_idx])
            out.append("\n" * tok.string.count("\n"))
            cursor = end_idx
    out.append(text[cursor:])
    return "".join(out)


def _strip_comments_for_pqc(path: str, text: str) -> str:
    if path.endswith(".py"):
        return _strip_python_comments_and_docstrings(text)
    return _STR_OR_ANY_COMMENT.sub(lambda m: m[1] if m[1] is not None else "\n" * m[2].count("\n"), text)


def _read(root: Path, path: str, size: int) -> _Read:
    out = _Read(path)
    language = languages.of(path)
    is_code = language and language is not languages.CONFIG
    version_file = VERSION_FILE.search(path)
    if not (language or version_file) or size > (MAX_READ if not version_file else 4_000_000):
        return out
    try:
        text = (root / path).read_bytes().decode("utf-8", errors="replace")
    except OSError:
        return out
    live = rules.is_live(path)
    if is_code:
        out.language = language.name
    if version_file and live and not re.search(r"(?i)file\.[\w-]*tests?$", path):
        out.runtimes = platform.read_file(path, text)
    if path.endswith(".py") and (codeview.ASYMMETRIC in text or ("cryptography.hazmat.primitives" in text and "asymmetric" in text)):
        out.text = text  # worth a closer look even if qScan finds nothing
    if language and live:
        clean = _strip_comments_for_pqc(path, text)
        out.network = bool(platform.NETWORK.search(clean)) if is_code else False
        lowered = clean.lower()
        found = rules.PQC_NAME.search(clean) if any(clue in lowered for clue in rules.PQC_CLUES) else None
        while found:
            start = clean.rfind("\n", 0, found.start()) + 1
            line = clean[start:].split("\n", 1)[0].strip()
            if not rules.COMMENT.match(line):
                number = clean.count("\n", 0, start) + 1
                out.pqc = Finding(path, number, "post-quantum", found[0], "post-quantum", "info", f"Already uses {found[0]}.", line[:160])
                break
            end = clean.find("\n", found.end())
            found = rules.PQC_NAME.search(clean, end) if end > 0 else None
    if is_code:
        out.extra = _extra(path, text)
    return out


_STRING_LITERAL = re.compile(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`')
_STRING_EXTRA = {"pqshift-algorithm-name", "pqshift-noble-curves", "secp256k1-usage"}


def _strip_strings(text: str) -> str:
    def replace(match: re.Match[str]) -> str:
        literal = match[0]
        if literal.startswith("`"):
            expressions = re.findall(r"(?<!\\)\$\{([^{}]*)\}", literal)
            return "\n".join(expressions) + "\n" * literal.count("\n")
        return '""' + "\n" * literal.count("\n")

    return _STRING_LITERAL.sub(replace, text)


def _extra(path: str, text: str) -> list[Finding]:
    found = []
    no_comments = _strip_comments_for_pqc(path, text)
    no_strings = _strip_strings(no_comments)
    for rule, suffixes, pattern, algorithm, category, message in rules.EXTRA:
        if path.endswith(suffixes):
            target = no_comments if rule in _STRING_EXTRA else no_strings
            for match in pattern.finditer(target):
                start = match.start() + len(match[0]) - len(match[0].lstrip())
                begin = target.rfind("\n", 0, start) + 1
                snippet = target[begin:].split("\n", 1)[0].strip()[:200]
                if not rules.COMMENT.match(snippet):
                    line = target.count("\n", 0, begin) + 1
                    found.append(Finding(path, line, rule, algorithm, category, "high" if category == "kem" else "medium", message, snippet))
    return found


def _clean_code_lines(path: str, text: str) -> list[str] | None:
    """Return block-comment-stripped lines for recognized source files so line numbers stay aligned."""
    if languages.of(path) is None:
        return None
    return _strip_block_comments(text).splitlines()


def _in_comment_line(clean_lines: list[str] | None, line_number: int) -> bool:
    if clean_lines is None or not 0 < line_number <= len(clean_lines):
        return False
    line = clean_lines[line_number - 1]
    return not line.strip() or bool(rules.COMMENT.match(line))


def findings_in(root: Path, path: str) -> list[Finding]:
    """Scan one file. Used to check a draft without scanning the whole project again."""
    text = (root / path).read_bytes().decode("utf-8", errors="replace")
    clean_lines = _clean_code_lines(path, text)
    return _combine([f for f in run_qscan(root, (path,)) if _ours(f, clean_lines)], _extra(path, text), text, path)


def _ours(finding: Finding, clean_lines: list[str] | None = None) -> bool:
    return not (
        rules.mistaken(finding.rule, finding.snippet)
        or _in_comment_line(clean_lines, finding.line)
        or rules.OTHER_PROBLEMS.match(finding.rule)
        or finding.rule == "dep-vulnerable"
    )


def _combine(found: list[Finding], extra: list[Finding], text: str, path: str = "") -> list[Finding]:
    clean = _strip_comments_for_pqc(path, text)
    if any(rules.PQC_NAME.search(line) and not rules.COMMENT.match(line) for line in clean.splitlines()):
        found = [f for f in found if not f.rule.startswith("proxy-")]
    lines = {f.line for f in found}
    return found + [e for e in extra if e.line not in lines]


def scan(project: Project) -> list[Site]:
    """Return the files this project can fix."""
    return survey(project).sites


def survey(project: Project, progress: Callable[[str], None] = lambda message: None) -> Report:
    """Scan the whole project."""
    started = time.monotonic()
    progress("pqshift looks for RSA, ECC and other old encryption")
    files = list(_walk(project.root, project.source))
    progress(f"Reading {len(files)} files")
    with ThreadPoolExecutor(9) as pool:
        first_pass = pool.submit(run_qscan, project.root, project.source, progress)
        reads = list(pool.map(lambda f: _read(project.root, *f), files))
        raw = first_pass.result()
    report = Report()
    by_file: dict[str, list[Finding]] = {}
    clean_cache: dict[str, list[str] | None] = {}
    for finding in raw:
        if rules.mistaken(finding.rule, finding.snippet):
            continue
        if finding.rule == "dep-vulnerable":
            report.libraries.append(finding)
        elif rules.OTHER_PROBLEMS.match(finding.rule):
            if rules.is_live(finding.file):
                report.other.append(finding)
        else:
            if finding.file not in clean_cache:
                try:
                    clean_cache[finding.file] = _clean_code_lines(finding.file, _text(project.root, finding.file))
                except OSError:
                    clean_cache[finding.file] = None
            if _in_comment_line(clean_cache[finding.file], finding.line):
                continue
            by_file.setdefault(finding.file, []).append(finding)

    for item in reads:
        if item.language:
            report.languages[item.language] += 1
        if item.pqc:
            report.done.append(item.pqc)
        found = by_file.pop(item.path, [])
        text = item.text or (_text(project.root, item.path) if found or item.extra else "")
        site = _site(item.path, _combine(found, item.extra, text, item.path), text)
        if site:
            _file_away(report, site)
    for path, found in by_file.items():  # files we skip but qScan reads, such as key stores
        _file_away(report, _site(path, found, ""))
    report.has_network = any(item.network for item in reads)
    for item in reads:
        if item.runtimes:
            report.runtimes[item.path] = item.runtimes
    if report.has_network:
        _connections(report, [runtime for runtimes in report.runtimes.values() for runtime in runtimes])
    report.files = len(files)
    report.sites.sort(key=lambda site: site.path)
    report.seconds = time.monotonic() - started
    return report


def _text(root: Path, path: str) -> str:
    return (root / path).read_bytes().decode("utf-8", errors="replace")


def _file_away(report: Report, site: Site) -> None:
    if not rules.is_live(site.path):
        report.not_live.append(site.path)
    elif site.action == rules.WAIT:
        report.waiting.append(site)
    else:
        report.sites.append(site)


def _connections(report: Report, found: list[platform.Runtime]) -> None:
    for item in platform.summarise(found):
        places = sorted(item.places, key=lambda p: (p[0].count("/"), p[0]))
        severity = {"old": "medium", "check": "low", "ok": "info"}[item.verdict]
        findings = [Finding(path, line, item.rule, "TLS key exchange", "key-exchange", severity, item.message, text) for path, line, text in places]
        if item.verdict == platform.OK:
            report.done.append(findings[0])
            continue
        path = places[0][0]
        taken = next((s for s in report.sites if s.path == path), None)
        if taken:  # one item per file, because one draft covers it
            taken.findings += findings
            if languages.of(path) is not None and not taken.legacy_only and (item.verdict == platform.OLD or item.rule == "runtime-node"):
                taken.draftable = True
            if item.step and item.step not in taken.step:
                taken.step = " ".join(filter(None, (taken.step, item.step)))
            continue
        report.sites.append(
            Site(
                path, findings, ["TLS key exchange"], [codeview.AGREES], action=rules.SETTING, step=item.step, connection=True,
                draftable=languages.of(path) is not None and (item.verdict == platform.OLD or item.rule == "runtime-node"),
            )
        )


def rescan(project: Project, report: Report, path: str, findings: list[Finding] | None = None) -> None:
    """Refresh one file after a change was applied to it."""
    for group in (report.sites, report.waiting, report.leave):
        group[:] = [site for site in group if site.path != path]
    report.not_live[:] = [p for p in report.not_live if p != path]
    report.done[:] = [done for done in report.done if done.file != path]
    text = (project.root / path).read_bytes().decode("utf-8", errors="replace")
    found = findings_in(project.root, path) if findings is None else findings
    site = _site(path, found, text)
    if site:
        _file_away(report, site)
    if VERSION_FILE.search(path):
        report.runtimes[path] = platform.read_file(path, text) if rules.is_live(path) else []
        kept_sites = []
        for existing in report.sites:
            if existing.connection:
                continue
            existing.findings = [f for f in existing.findings if not f.rule.startswith("runtime-")]
            if existing.findings:
                kept_sites.append(existing)
        report.sites[:] = kept_sites
        report.done[:] = [done for done in report.done if not done.rule.startswith("runtime-")]
        if report.has_network:
            _connections(report, [runtime for runtimes in report.runtimes.values() for runtime in runtimes])
    elif rules.PQC_NAME.search(_strip_comments_for_pqc(path, text)):
        report.done += filter(None, [_read(project.root, path, len(text)).pqc])
    report.sites.sort(key=lambda s: s.path)


# Deciding what a file's findings mean


def _site(path: str, findings: list[Finding], text: str) -> Site | None:
    if path.endswith(".py") and text:
        site = _python_site(path, list(findings), text)
        if site is not NotImplemented:
            return site
    if not findings:
        return None
    actions = {f.rule: rules.action(f.rule) for f in findings}
    action = min((a for a, _ in actions.values()), key=ORDER.index)
    kept = [f for f in findings if actions[f.rule][0] == action]
    lines = text.splitlines()
    in_use = [f for f in kept if not codeview.is_import(f.snippet)]
    legacy_only = bool(text and in_use) and all(codeview.in_legacy(lines, f.line) for f in in_use)
    language = languages.of(path)
    return Site(
        path, _ordered(findings), _algorithms(kept), sorted({rules.role(f.rule, f.category, text) for f in kept}),
        legacy_only=legacy_only, action=action, reason=next((r for a, r in actions.values() if a == action and r), ""),
        draftable=bool(language) and 0 < len(text) < MAX_DRAFT and not legacy_only and action in (rules.FIX, rules.SETTING),
    )


CATEGORY_ROLE = {"kem": codeview.ENCRYPTS, "key-exchange": codeview.AGREES, "signature": codeview.SIGNS}


def _python_site(path: str, findings: list[Finding], source: str) -> Site | None:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            uses, seen_roles = codeview.read(source)
    except (SyntaxError, ValueError, RecursionError):
        return NotImplemented
    if not uses:
        return NotImplemented  # another library, or none: the general rules do better
    lines = source.splitlines()
    reported = {f.line for f in findings}
    for use in uses:
        decides_role = (use.module, use.name) in codeview.NAME_ROLE or use.name == "PKCS1v15"
        if use.line in reported or not use.called or not decides_role:
            continue
        use_role = codeview.NAME_ROLE.get((use.module, use.name))
        if use_role == codeview.SIGNS:
            category = "signature"
        elif use_role == codeview.AGREES:
            category = "key-exchange"
        elif use_role == codeview.ENCRYPTS:
            category = "kem"
        else:
            category = "signature" if codeview.SIGNS in seen_roles else "kem"
        findings.append(
            Finding(
                file=path, line=use.line, rule="pqshift-padding-or-curve-use", algorithm=use.family,
                category=category, severity="high",
                message=f"Uses {use.name} with a classical {use.family} key.",
                snippet=lines[use.line - 1].strip(),
            )
        )
        reported.add(use.line)
    if not findings:
        return None
    actions = {f.rule: rules.action(f.rule) for f in findings}
    action = min((a for a, _ in actions.values()), key=ORDER.index)
    reason = next((r for a, r in actions.values() if a == action and r), "")
    roles = {CATEGORY_ROLE[f.category] for f in findings if f.category in CATEGORY_ROLE}
    tree = ast.parse(source)
    legacy_only = all(
        codeview.is_legacy(codeview.scope_at(source, f.line))
        or codeview.legacy_only_import(tree, f.line)
        for f in findings
    )
    return Site(
        path, _ordered(findings), sorted({use.family for use in uses}), sorted(seen_roles or roles),
        legacy_only=legacy_only, action=action, reason=reason,
        draftable=not legacy_only and len(source) < MAX_DRAFT and action in (rules.FIX, rules.SETTING),
    )


def _algorithms(findings: list[Finding]) -> list[str]:
    names = {f.algorithm for f in findings}
    return sorted(names - {"unknown", "Unknown"}) or ["Classical key exchange"]


def _ordered(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.line, f.rule))
