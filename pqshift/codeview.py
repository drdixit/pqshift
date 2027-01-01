"""Reads Python source to see how RSA and ECC keys are used.

qScan finds the lines. It can't always tell what a key is for: it reports every RSA
key as an encryption key, even one that only signs. That matters for ranking, because
encrypted data can be copied today and decrypted later, while a signature can't be
forged until the quantum computer exists. This module settles the question.
"""

import ast
import re
from dataclasses import dataclass

from pqshift.rules import AGREES, ENCRYPTS, SIGNS

ASYMMETRIC = "cryptography.hazmat.primitives.asymmetric"
CLASSICAL_MODULES = {"rsa", "ec", "dsa", "dh", "x25519", "x448", "ed25519", "ed448", "padding"}
FAMILY = {
    "rsa": "RSA", "padding": "RSA", "ec": "ECC", "dsa": "DSA", "dh": "Diffie-Hellman",
    "x25519": "X25519", "x448": "X448", "ed25519": "Ed25519", "ed448": "Ed448",
}
MODULE_ROLE = {
    "dsa": SIGNS, "ed25519": SIGNS, "ed448": SIGNS, "dh": AGREES, "x25519": AGREES, "x448": AGREES,
}
NAME_ROLE = {
    ("padding", "OAEP"): ENCRYPTS, ("padding", "PSS"): SIGNS,
    ("ec", "ECDSA"): SIGNS, ("ec", "ECDH"): AGREES,
}


@dataclass(frozen=True)
class Use:
    """One mention of a classical algorithm."""

    line: int
    module: str
    name: str
    scope: str  # dotted name of the function or class around it, or "" at the top level
    called: bool = False  # False for a type hint such as `-> padding.OAEP`
    type_only: bool = False  # True only in a type hint or an isinstance check, where nothing can run

    @property
    def family(self) -> str:
        return FAMILY[self.module]


class _Reader(ast.NodeVisitor):
    def __init__(self):
        self.modules: dict[str, str] = {}
        self.asymmetric_aliases: set[str] = set()
        self.names: dict[str, tuple[str, str]] = {}
        self.uses: list[Use] = []
        self.roles: set[str] = set()
        self.scope: list[str] = []
        self.calls: set[int] = set()
        self.type_positions: set[int] = set()

    def visit_ImportFrom(self, node):
        for item in node.names:
            local = item.asname or item.name
            if node.module == "cryptography.hazmat.primitives" and item.name == "asymmetric":
                self.asymmetric_aliases.add(local)
            elif node.module == ASYMMETRIC and item.name in CLASSICAL_MODULES:
                self.modules[local] = item.name
            elif node.module and node.module.startswith(ASYMMETRIC + "."):
                module = node.module.removeprefix(ASYMMETRIC + ".")
                if module in CLASSICAL_MODULES:
                    self.names[local] = (module, item.name)

    def visit_Import(self, node):
        for item in node.names:
            if item.name == ASYMMETRIC and item.asname:
                self.asymmetric_aliases.add(item.asname)
            elif item.name.startswith(ASYMMETRIC + "."):
                module = item.name.removeprefix(ASYMMETRIC + ".")
                if module in CLASSICAL_MODULES and item.asname:
                    self.modules[item.asname] = module

    def _type_position(self, node):
        if node is not None:
            self.type_positions.update(id(part) for part in ast.walk(node))

    def _scoped(self, node):
        self._type_position(getattr(node, "returns", None))
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()

    visit_FunctionDef = visit_AsyncFunctionDef = visit_ClassDef = _scoped

    def visit_arg(self, node):
        self._type_position(node.annotation)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        self._type_position(node.annotation)
        self.generic_visit(node)

    def visit_MatchClass(self, node):
        self._type_position(node.cls)
        self.generic_visit(node)

    def _resolve(self, node) -> tuple[str, str] | None:
        if isinstance(node, ast.Name):
            return self.names.get(node.id)
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id in self.modules:
                return self.modules[node.value.id], node.attr
            if (
                isinstance(node.value, ast.Attribute)
                and isinstance(node.value.value, ast.Name)
                and node.value.value.id in self.asymmetric_aliases
                and node.value.attr in CLASSICAL_MODULES
            ):
                return node.value.attr, node.attr
            full = ast.unparse(node)
            if full.startswith(ASYMMETRIC + "."):
                parts = full.removeprefix(ASYMMETRIC + ".").split(".")
                if len(parts) == 2 and parts[0] in CLASSICAL_MODULES:
                    return parts[0], parts[1]
        return None

    def _record(self, node):
        found = self._resolve(node)
        if found:
            called = id(node) in self.calls
            type_only = id(node) in self.type_positions and not called
            self.uses.append(Use(node.lineno, *found, ".".join(self.scope), called, type_only))
            role = NAME_ROLE.get(found) or MODULE_ROLE.get(found[0])
            if role:
                self.roles.add(role)
        return found

    def visit_Name(self, node):
        self._record(node)

    def visit_Attribute(self, node):
        if not self._record(node):
            self.generic_visit(node)

    def visit_Call(self, node):
        self.calls.add(id(node.func))
        if isinstance(node.func, ast.Name) and node.func.id in ("isinstance", "issubclass") and len(node.args) == 2:
            self._type_position(node.args[1])
        # PKCS#1 v1.5 padding is used for both jobs, so the method it is passed to decides.
        if isinstance(node.func, ast.Attribute):
            role = {"sign": SIGNS, "verify": SIGNS, "encrypt": ENCRYPTS, "decrypt": ENCRYPTS}.get(
                node.func.attr
            )
            arguments = [*node.args, *(k.value for k in node.keywords)]
            for part in (p for a in arguments for p in ast.walk(a)):
                if role and self._resolve(part) == ("padding", "PKCS1v15"):
                    self.roles.add(role)
        self.generic_visit(node)


def read(source: str) -> tuple[list[Use], set[str]]:
    """Return every use of a classical algorithm in the source, and what the keys do."""
    reader = _Reader()
    tree = ast.parse(source)
    # Imports first, so a use inside a function above a late import still resolves.
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            reader.visit_ImportFrom(node)
        elif isinstance(node, ast.Import):
            reader.visit_Import(node)
    reader.visit(tree)
    # When one line mentions a name twice, keep the mention that can run.
    ordered = sorted(reader.uses, key=lambda u: (u.called, not u.type_only))
    unique = {(u.line, u.module, u.name): u for u in ordered}
    return sorted(unique.values(), key=lambda u: u.line), reader.roles


def scope_at(source: str, line: int) -> str:
    """Return the dotted function or class name around a line, or the name assigned at top level."""
    best: list[str] = []

    def walk(node, names):
        nonlocal best
        for child in ast.iter_child_nodes(node):
            if not hasattr(child, "lineno") or not child.lineno <= line <= child.end_lineno:
                continue
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                best = [*names, child.name]
                walk(child, best)
            elif isinstance(child, ast.Assign) and not names and isinstance(child.targets[0], ast.Name):
                best = [child.targets[0].id]
            elif isinstance(child, ast.AnnAssign) and not names and isinstance(child.target, ast.Name):
                best = [child.target.id]
            else:
                walk(child, names)

    walk(ast.parse(source), [])
    return ".".join(best)


def is_legacy(scope: str) -> bool:
    """True for code set aside to read old records: `_legacy_...`, `LEGACY_...` or `_Legacy...`."""
    return any(part.lstrip("_").lower().startswith("legacy") for part in scope.split(".") if part)


# Other languages. Indentation is enough to tell which declaration a line sits in.

_LEGACY_NAME = re.compile(
    r"\b_*legacy\w*\s*[(=:{<]|\b(?:def\s+(?:self\.)?|(?:class|object|struct|interface|enum|module|impl|fn|func|function|fun)\s+)_*legacy",
    re.IGNORECASE,
)


def legacy_only_import(tree: ast.AST, line: int) -> bool:
    """True if classical bindings imported on `line` are only referenced inside _legacy_* code (or type hints)."""
    pqc_imports = {"mlkem", "mldsa", "MLKEM768PrivateKey", "MLKEM768PublicKey", "MLKEM1024PrivateKey", "MLKEM1024PublicKey", "MLDSA65PrivateKey", "MLDSA65PublicKey", "MLDSA87PrivateKey", "MLDSA87PublicKey"}
    bound: set[str] = set()
    exported: set[str] = set()
    for node in getattr(tree, "body", []):
        value = None
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == "__all__" for target in node.targets
        ):
            value = node.value
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.target.id == "__all__":
            value = node.value
        if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
            exported.update(
                item.value
                for item in value.elts
                if isinstance(item, ast.Constant) and isinstance(item.value, str)
            )
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)) and node.lineno <= line <= (node.end_lineno or node.lineno):
            mod = node.module if isinstance(node, ast.ImportFrom) else ""
            is_asymmetric = (mod or "").startswith(ASYMMETRIC)
            for item in node.names:
                if item.name != "*":
                    if is_asymmetric and item.name in pqc_imports:
                        continue
                    bound.add(item.asname or (item.name.split(".")[0] if isinstance(node, ast.Import) else item.name))
    if not bound:
        return False
    used_legacy = False
    used_live = bool(bound & exported)

    def visit(node: ast.AST, in_legacy: bool, in_annotation: bool) -> None:
        nonlocal used_legacy, used_live
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            next_legacy = in_legacy or is_legacy(node.name)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in node.decorator_list:
                    visit(dec, next_legacy, False)
                for arg in (*node.args.posonlyargs, *node.args.args, node.args.vararg, *node.args.kwonlyargs, node.args.kwarg):
                    if arg and arg.annotation:
                        visit(arg.annotation, next_legacy, True)
                for default in (*node.args.defaults, *(d for d in node.args.kw_defaults if d is not None)):
                    visit(default, next_legacy, False)
                if node.returns:
                    visit(node.returns, next_legacy, True)
                for stmt in node.body:
                    visit(stmt, next_legacy, False)
            else:
                for dec in node.decorator_list:
                    visit(dec, next_legacy, False)
                for base in (*node.bases, *node.keywords):
                    visit(base, next_legacy, False)
                for stmt in node.body:
                    visit(stmt, next_legacy, False)
            return
        if isinstance(node, ast.AnnAssign):
            visit(node.annotation, in_legacy, True)
            if node.value is not None:
                visit(node.value, in_legacy, in_annotation)
            return
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load) and node.id in bound and not in_annotation:
            if in_legacy:
                used_legacy = True
            else:
                used_live = True
        for child in ast.iter_child_nodes(node):
            visit(child, in_legacy, in_annotation)

    visit(tree, False, False)
    return used_legacy and not used_live
_DECLARES = re.compile(
    r"^\s*(?:@\w+\s*)?(?:(?:public|private|protected|internal|static|final|const|let|var|val|export|async|pub(?:\(\w+\))?|override|readonly)\s+)*"
    r"(?:function|def|fun|func|fn|class|object|const|let|var|val|static|private|[\w<>\[\],.?*&]+\s+)[^=(]*\b_*legacy", re.IGNORECASE,
)
_IMPORT = re.compile(r"^\s*(?:import\b|from\s+\S+\s+import\b|using\s+[\w.]+;|use\s+[\w:\\{]|#include|require\b|const\s+[^=]+=\s*require\()|^\"[\w./-]+\"$")


def is_import(line: str) -> bool:
    return bool(_IMPORT.match(line))


def _indent(line: str) -> int:
    return len(line.expandtabs(4)) - len(line.expandtabs(4).lstrip())


def in_legacy(lines: list[str], number: int) -> bool:
    """True if a line is inside, or is, a declaration whose name starts with `legacy`."""
    if not 0 < number <= len(lines):
        return False
    line = lines[number - 1]
    if "legacy" in line.lower() and _DECLARES.match(line):
        return True
    depth = _indent(line)
    for above in reversed(lines[: number - 1]):
        stripped = above.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*/")) or stripped == "*" or stripped.startswith("* "):
            continue
        if _indent(above) >= depth:
            continue
        if "legacy" in above.lower() and _LEGACY_NAME.search(above):
            return True
        # A line such as `): Boolean {` closes a long signature, so the name is further up at the same depth.
        depth = _indent(above) + (stripped[0] in "){")
        if depth == 0:
            return False
    return False


COMMENT_LINE = re.compile(r"^\s*(?://|\*|#)")
