"""Drafts and statically checks standalone migration scripts for stored legacy records.

pqshift never reads or writes real stored records and never runs a migration
script against user data. It only drafts, checks, stores for review, and writes
the approved script under <state>/migrations/.
"""

import ast
import re
from collections.abc import Callable
from pathlib import Path

from pqshift import checks, drafter
from pqshift.ai import AIError, Ask, Question
from pqshift.checks import Check
from pqshift.config import Project
from pqshift.scanner import Site, _walk

SCRIPT_IMPORTS = checks.SAFE_IMPORTS | {"argparse", "pathlib", "sys", "os", "tempfile", "cryptography"}
FORBIDDEN_WRITE_ATTRS = {"write_text", "write_bytes", "unlink", "rmdir", "rename", "replace"}
REQUIRED_COUNTS = ("migrated", "skipped", "tampered")

MIGRATE_SCHEMA = {
    "type": "object",
    "properties": {
        "code": {"type": "string", "description": "Complete standalone Python migration script."},
        "summary": {"type": "string", "description": "Two or three plain sentences explaining what the script migrates and verifies."},
        "look_closely_at": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Lines or assumptions the reviewer should check before approving.",
        },
        "before_release": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Operational steps for running dry-run first and backing up records.",
        },
    },
    "required": ["code", "summary", "look_closely_at", "before_release"],
    "additionalProperties": False,
}

MIGRATE_SYSTEM = """\
You write a standalone Python migration script to re-encrypt or re-sign stored legacy records using an already-upgraded module.
You return only text and have no access to stored data.

Requirements for the script:
- Default to a dry run (`--apply` is required to write anything).
- Accept `--input` (read-only) and `--output` (a new file path, required when `--apply` is set). Refuse if `--output` resolves to `--input`.
- Never modify the input file. Write the output atomically via a temporary file in `--output`'s folder and `os.replace`.
- Verify before writing anything that every migrated record decrypts/verifies back to the exact original plaintext.
- Refuse to migrate any record that fails authentication (e.g. `InvalidTag`, `ValueError`, `KeyError`) and count it under `tampered`.
- Skip records already using the new algorithm or belonging to other modules (`skipped`).
- Report counts of `migrated`, `skipped`, and `tampered`.
- Import only standard helpers (`argparse`, `json`, `os`, `pathlib`, `sys`, `tempfile`, `cryptography`) and the project's own Python modules.
- Never use `subprocess`, network calls, `eval`, `exec`, `write_text`, or `write_bytes`.
"""


def script_relpath(source_path: str) -> str:
    """Return the relative path inside state_dir for a migration script."""
    clean = re.sub(r"[^A-Za-z0-9]+", "_", source_path.removesuffix(".py")).strip("_") or "script"
    return f"migrations/migrate_{clean}.py"


def _local_modules(project: Project, source_path: str) -> set[str]:
    """Top-level Python module/package names inside the project's configured source folders."""
    blocked = checks.DANGEROUS_MODULE_ATTRS | {"os", "sys", "builtins"}
    source_prefixes = [folder.strip("./") for folder in project.source if folder.strip("./")]
    modules = {source_path.split("/")[0].removesuffix(".py")}
    for prefix in source_prefixes:
        modules.add(prefix.split("/")[0])
        if source_path.startswith(prefix + "/"):
            modules.add(source_path[len(prefix) + 1 :].split("/")[0].removesuffix(".py"))
    for rel, _ in _walk(project.root, project.source):
        if not rel.endswith(".py"):
            continue
        modules.add(rel.split("/")[0].removesuffix(".py"))
        for prefix in source_prefixes:
            if rel.startswith(prefix + "/"):
                modules.add(rel[len(prefix) + 1 :].split("/")[0].removesuffix(".py"))
    return {m for m in modules if m and m not in blocked}


def _literal_write_mode(call: ast.Call, is_method: bool = False) -> bool:
    if any(isinstance(arg, ast.Starred) for arg in call.args) or any(kw.arg is None for kw in call.keywords):
        return True
    pos = 0 if is_method else 1
    mode_node = call.args[pos] if len(call.args) > pos else None
    if mode_node is None:
        for kw in call.keywords:
            if kw.arg == "mode":
                mode_node = kw.value
                break
    if isinstance(mode_node, ast.Constant) and isinstance(mode_node.value, str):
        return any(ch in mode_node.value for ch in ("w", "a", "x", "+"))
    return mode_node is not None  # non-literal mode is unsafe


SAFE_SYS_ATTRS = {"argv", "exit", "stderr", "stdout", "stdin", "version_info", "path"}


def check_script_safe(project: Project, source_path: str, code: str) -> Check:
    """Verify via AST that the migration script has no unsafe imports, calls, or stray writes."""
    name = "Migration script uses only safe imports and atomic output write"
    try:
        tree = checks._parse_python(code)
    except (SyntaxError, ValueError) as error:
        return Check(name, False, str(error))
    allowed = SCRIPT_IMPORTS | _local_modules(project, source_path)
    problems: list[str] = []
    safe_write_attrs = {
        id(n.func)
        for n in ast.walk(tree)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "replace"
        and (
            (isinstance(n.func.value, ast.Name) and n.func.value.id == "os")
            or (len(n.args) == 2 and all(isinstance(a, ast.Constant) for a in n.args))
        )
    }
    os_attr_parents = {
        id(n.value) for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "os"
    }
    sys_attr_parents = {
        id(n.value) for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "sys"
    }

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                top = item.name.split(".")[0]
                if top not in allowed or (top == "cryptography" and not checks.is_allowed_cryptography_module(item.name)):
                    problems.append(f"imports disallowed module {item.name} on line {node.lineno}")
                if item.name in ("os", "sys") and item.asname:
                    problems.append(f"aliases {item.name} on line {node.lineno}")
        elif isinstance(node, ast.ImportFrom):
            if node.level > 0:
                problems.append(f"uses relative import on line {node.lineno}")
                continue
            mod = node.module or ""
            top = mod.split(".")[0]
            if top not in allowed or (top == "cryptography" and not checks.is_allowed_cryptography_module(mod)):
                problems.append(f"imports disallowed module {mod} on line {node.lineno}")
            if mod == "os":
                for item in node.names:
                    if item.name not in ("replace", "urandom"):
                        problems.append(f"imports os.{item.name} on line {node.lineno}")
            elif mod == "sys":
                for item in node.names:
                    if item.name not in SAFE_SYS_ATTRS:
                        problems.append(f"imports sys.{item.name} on line {node.lineno}")
            else:
                for item in node.names:
                    if item.name in checks.DANGEROUS_MODULE_ATTRS:
                        problems.append(f"imports {mod}.{item.name} on line {node.lineno}")
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Name) and node.value.id in ("os", "sys"):
            problems.append(f"aliases {node.value.id} on line {node.lineno}")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                if node.func.id in checks.BANNED_CALLS - {"open"}:
                    problems.append(f"calls {node.func.id}() on line {node.lineno}")
                elif node.func.id == "open" and _literal_write_mode(node):
                    target_arg = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "file"), None)
                    if isinstance(target_arg, ast.Constant):
                        problems.append(f"opens hardcoded literal path for writing on line {node.lineno}")
            elif isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "os":
                    if attr not in ("replace", "urandom"):
                        problems.append(f"calls os.{attr}() on line {node.lineno}")
                elif isinstance(node.func.value, ast.Name) and node.func.value.id == "sys":
                    if attr not in SAFE_SYS_ATTRS:
                        problems.append(f"calls sys.{attr}() on line {node.lineno}")
                elif attr in FORBIDDEN_WRITE_ATTRS:
                    if not (attr == "replace" and isinstance(node.func.value, ast.Name) and node.func.value.id == "os"):
                        if not (attr == "replace" and len(node.args) == 2 and all(isinstance(a, ast.Constant) for a in node.args)):
                            problems.append(f"calls .{attr}() on line {node.lineno}")
                elif attr == "open" and _literal_write_mode(node, is_method=True):
                    problems.append(f"opens file via .open() in write mode on line {node.lineno}")
        elif isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id == "sys" and node.attr not in SAFE_SYS_ATTRS:
                problems.append(f"uses sys.{node.attr} on line {node.lineno}")
            elif isinstance(node.value, ast.Name) and node.value.id == "os" and node.attr not in ("replace", "urandom"):
                problems.append(f"uses os.{node.attr} on line {node.lineno}")
            if node.attr in checks.DANGEROUS_MODULE_ATTRS:
                problems.append(f"uses .{node.attr} on line {node.lineno}")
            if node.attr in FORBIDDEN_WRITE_ATTRS and id(node) not in safe_write_attrs:
                problems.append(f"uses .{node.attr} on line {node.lineno}")
            if node.attr.startswith("__"):
                problems.append(f"uses {node.attr} on line {node.lineno}")
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id in checks.BANNED_CALLS - {"open"}:
                problems.append(f"references {node.id} on line {node.lineno}")
            elif node.id == "os" and id(node) not in os_attr_parents:
                problems.append(f"aliases or passes os on line {node.lineno}")
            elif node.id == "sys" and id(node) not in sys_attr_parents:
                problems.append(f"aliases or passes sys on line {node.lineno}")

    if problems:
        return Check(name, False, "; ".join(problems))
    return Check(name, True, "Only allowed imports, safe calls, and atomic output replacement.")


def check_script_contract(code: str) -> Check:
    """Verify via AST that dry-run default, atomic write, round-trip check, auth handling, and counts exist."""
    name = "Migration script meets dry-run, verification, and tamper-handling rules"
    try:
        tree = checks._parse_python(code)
    except (SyntaxError, ValueError) as error:
        return Check(name, False, str(error))
    problems: list[str] = []

    strings = {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }
    attrs = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}

    has_apply_flag = "--apply" in strings
    has_store_true = "store_true" in strings
    if not (has_apply_flag and has_store_true):
        problems.append("missing --apply store_true flag (dry run must be the default)")

    has_os_replace = any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "os"
        and node.func.attr == "replace"
        for node in ast.walk(tree)
    )
    if not has_os_replace:
        problems.append("missing atomic os.replace() write")

    for count_key in REQUIRED_COUNTS:
        if count_key not in strings and count_key not in names:
            problems.append(f"does not track or report '{count_key}' count")

    auth_exceptions = {"InvalidTag", "InvalidSignature", "Exception", "ValueError", "KeyError", "TypeError"}
    has_auth_handler = any(
        isinstance(node, ast.ExceptHandler)
        and node.type is not None
        and any(isinstance(sub, ast.Name) and sub.id in auth_exceptions for sub in ast.walk(node.type))
        for node in ast.walk(tree)
    )
    if not has_auth_handler:
        problems.append("missing authentication failure handling for tampered records")

    # Round-trip verification: must compare a decrypt/open/verify call against the original plaintext before writing
    read_ops = {"reveal", "open", "decrypt", "decapsulate", "verify"}

    def _has_read_call(expr: ast.AST, only: set[str] | None = None) -> bool:
        wanted = only or read_ops
        for sub in ast.walk(expr):
            if isinstance(sub, ast.Call):
                cname = sub.func.attr if isinstance(sub.func, ast.Attribute) else sub.func.id if isinstance(sub.func, ast.Name) else ""
                if cname in wanted:
                    return True
        return False

    record_vars: set[str] = set()
    source_vars: set[str] = set()
    verified_vars: set[str] = set()

    def _loaded_names(expr: ast.AST) -> set[str]:
        return {
            sub.id
            for sub in ast.walk(expr)
            if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Load)
        }

    def _call_name(call: ast.Call) -> str:
        if isinstance(call.func, ast.Attribute):
            return call.func.attr
        if isinstance(call.func, ast.Name):
            return call.func.id
        return ""

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = [target.id for target in node.targets if isinstance(target, ast.Name)]
            value = node.value
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            targets = [node.target.id] if isinstance(node.target, ast.Name) else []
            value = node.value
        else:
            continue
        if value is None:
            continue
        for call in (sub for sub in ast.walk(value) if isinstance(sub, ast.Call)):
            if _call_name(call) in {"store", "encrypt", "seal", "wrap"}:
                record_vars.update(targets)
                for arg in (*call.args, *(keyword.value for keyword in call.keywords)):
                    source_vars.update(_loaded_names(arg))
            if _call_name(call) in read_ops and any(
                name in record_vars
                for arg in (*call.args, *(keyword.value for keyword in call.keywords))
                for name in _loaded_names(arg)
            ):
                verified_vars.update(targets)

    def _has_new_record_read(expr: ast.AST) -> bool:
        return any(
            _call_name(sub) in read_ops
            and any(
                name in record_vars
                for arg in (*sub.args, *(keyword.value for keyword in sub.keywords))
                for name in _loaded_names(arg)
            )
            for sub in ast.walk(expr)
            if isinstance(sub, ast.Call)
        ) or bool(_loaded_names(expr) & verified_vars)

    def _has_source_plaintext(expr: ast.AST) -> bool:
        return bool(_loaded_names(expr) & source_vars)

    def _is_round_trip_compare(node: ast.Compare) -> bool:
        if not any(isinstance(op, (ast.NotEq, ast.Eq)) for op in node.ops):
            return False
        operands = [node.left, *node.comparators]
        return any(
            (
                _has_new_record_read(left) and _has_source_plaintext(right)
            )
            or (
                _has_source_plaintext(left) and _has_new_record_read(right)
            )
            for left, right in zip(operands, operands[1:])
        )

    write_lines = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and _call_name(node) == "replace"
    ]
    first_write = min(write_lines, default=float("inf"))
    has_round_trip = any(
        getattr(node, "lineno", 0) < first_write
        and (
            (isinstance(node, ast.Compare) and _is_round_trip_compare(node))
            or (
                isinstance(node, (ast.If, ast.Assert))
                and _has_new_record_read(node.test)
                and _has_source_plaintext(node.test)
            )
        )
        for node in ast.walk(tree)
    )
    if not has_round_trip:
        problems.append("missing round-trip plaintext comparison before writing")

    # Never call _legacy_ helpers directly to create new records
    legacy_writes = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and (
            (isinstance(node.func, ast.Attribute) and node.func.attr.startswith("_legacy_"))
            or (isinstance(node.func, ast.Name) and node.func.id.startswith("_legacy_"))
        )
    ]
    if legacy_writes:
        problems.append(f"calls _legacy_ helper directly on line {legacy_writes[0]}")

    if problems:
        return Check(name, False, "; ".join(problems))
    return Check(name, True, "Dry-run default, atomic output write, round-trip check, and tamper refusal present.")


def run_checks(project: Project, source_path: str, code: str) -> list[Check]:
    """Run static checks on a migration script without executing it."""
    steps = [
        lambda: checks._valid_python(code),
        lambda: check_script_safe(project, source_path, code),
        lambda: check_script_contract(code),
    ]
    results: list[Check] = []
    for step in steps:
        results.append(step())
        if results[-1].passed is False:
            break
    return results


def build_prompt(project: Project, site: Site, source: str, notes: list[str]) -> str:
    """Build a prompt using only Python source code (never stored data fixtures)."""
    asset = project.asset(site.path)
    related = "\n\n".join(
        f'<file path="{path}">\n{text}\n</file>' for path, text in drafter._related(project, site.path, source)
    )
    prompt = f"""\
Write a standalone Python migration script for `{site.path}`.

Asset: {asset.data} (stored = {asset.stored}).
Current roles: {", ".join(site.roles)}.
Legacy algorithms still in file: {", ".join(site.algorithms)}.

<file path="{site.path}">
{source}
</file>

Related Python modules in this project, for reference only:
{related or "None."}
"""
    for note in notes:
        prompt += f"\n{note}\n"
    return prompt


def draft_migration(
    project: Project,
    site: Site,
    source: str,
    ask: Ask,
    source_name: str,
    rejected_because: str = "",
    progress: Callable[[str], None] = lambda message: None,
    model: str = "",
) -> drafter.Draft:
    """Have AI write a standalone migration script and check it statically."""
    first_notes = [f"A reviewer rejected the last script: {rejected_because}"] if rejected_because else []
    notes, failures = list(first_notes), []
    for attempt in range(1, drafter.MAX_ATTEMPTS + 1):
        progress(f"Writing migration script {attempt} of up to {drafter.MAX_ATTEMPTS}")
        question = Question(
            MIGRATE_SYSTEM,
            build_prompt(project, site, source.removeprefix("\ufeff"), notes),
            MIGRATE_SCHEMA,
            model=model,
            effort="high",
            tier="strong",
        )
        try:
            reply = drafter._validate(ask(question))
        except AIError as error:
            raise drafter.DraftError(str(error)) from error
        code = reply["code"].replace("\r\n", "\n").rstrip() + "\n"
        progress(f"Checking migration script {attempt}")
        results = run_checks(project, site.path, code)
        draft = drafter.Draft(
            code,
            reply["summary"],
            reply["look_closely_at"],
            reply["before_release"],
            results,
            attempt,
            source_name,
            failures,
            (),
            **drafter.written_by(reply),
        )
        if draft.passed:
            break
        failed = results[-1]
        failures.append(f"{failed.name}: {failed.detail}")
        notes = [
            *first_notes,
            f'Your previous migration script failed a check.\n<file path="previous script">\n{code}</file>\n'
            f"Failed check: {failed.name}\n{failed.detail}\nFix the cause and return the whole script again.",
        ]
    return draft
