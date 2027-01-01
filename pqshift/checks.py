"""Checks a drafted change before anyone is asked to approve it.

The checks read the code first and only then, if the person allows it, run the project's tests
on a temporary copy. That order matters, because the tests execute code that a model wrote.
Python gets the closest reading. checks_other.py covers the other languages.
"""

import ast
import io
import os
import shutil
import subprocess
import sys
import tempfile
import tokenize
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from pqshift import codeview, languages, scanner, target
from pqshift.config import Project
from pqshift.scanner import ScanError, Site

TEST_TIMEOUT = 600
SKIP = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".pqshift", "target", ".gradle"}
SAFE_IMPORTS = {"base64", "hashlib", "hmac", "json", "secrets", "struct", "typing", "collections", "dataclasses"}
BANNED_CALLS = {"eval", "exec", "compile", "__import__", "__builtins__", "open", "getattr", "setattr", "delattr", "globals", "vars", "locals", "breakpoint"}
DANGEROUS_MODULE_ATTRS = {
    "os", "sys", "io", "builtins", "__builtins__", "_os", "_shutil", "shutil", "subprocess", "importlib",
    "_sys", "_io", "codecs", "operator", "inspect", "types", "functools", "_create_fn",
    "posixpath", "ntpath", "ctypes", "pickle", "marshal", "runpy", "pkgutil", "zipimport", "_thread",
    "threading", "multiprocessing", "socket", "http", "urllib",
    "get_type_hints", "ForwardRef", "_eval_type", "Binding", "bindings", "backends", "ffi", "_ffi", "lib", "_lib", "cffi", "_cffi_backend",
}


def is_allowed_cryptography_module(module: str) -> bool:
    """Permit public cryptography exception/primitive submodules while blocking CFFI bindings and backends."""
    return (
        module in ("cryptography", "cryptography.exceptions", "cryptography.hazmat.primitives")
        or module.startswith("cryptography.hazmat.primitives.")
    )
PQC_CLASSES = {
    "ML-KEM-768": ("MLKEM768PrivateKey", "MLKEM768PublicKey"),
    "ML-KEM-1024": ("MLKEM1024PrivateKey", "MLKEM1024PublicKey"),
    "ML-DSA-65": ("MLDSA65PrivateKey", "MLDSA65PublicKey"),
    "ML-DSA-87": ("MLDSA87PrivateKey", "MLDSA87PublicKey"),
}
_PQC_CLASS_TO_ALG = {cls: alg for alg, classes in PQC_CLASSES.items() for cls in classes}
_PQC_KEY_BUILDERS = {"generate", "from_seed_bytes", "from_public_bytes"}
_KEY_LOADERS = {"load_pem_private_key", "load_der_private_key", "load_pem_public_key", "load_der_public_key"}
_KEM_OPS = {"encapsulate", "decapsulate"}
_DSA_OPS = {"sign", "sign_mu", "verify", "verify_mu"}
_LEGACY_FORBIDDEN_CALLS = {"sign", "encrypt", "generate_private_key", "generate", "generate_key", "generate_parameters"}
# The only environment variables the tests get. API keys and other secrets stay out.
KEEP_ENV = {
    "PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "LANG",
    "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "JAVA_HOME", "GOPATH", "GOCACHE", "GOROOT",
    "CARGO_HOME", "RUSTUP_HOME", "DOTNET_ROOT", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
}


@dataclass(frozen=True)
class Check:
    name: str
    passed: bool | None  # None means it was not run
    detail: str


@dataclass(frozen=True)
class Edit:
    """A change to a second file, such as a new library in a build file."""

    path: str
    before: str
    after: str


def _unannotated_args(args: ast.arguments) -> str:
    def strip(arg: ast.arg | None) -> ast.arg | None:
        return None if arg is None else ast.arg(arg=arg.arg, annotation=None, type_comment=None)

    clean = ast.arguments(
        posonlyargs=[strip(a) for a in args.posonlyargs],
        args=[strip(a) for a in args.args],
        vararg=strip(args.vararg),
        kwonlyargs=[strip(a) for a in args.kwonlyargs],
        kw_defaults=args.kw_defaults,
        kwarg=strip(args.kwarg),
        defaults=args.defaults,
    )
    return ast.unparse(clean)


def _parse_python(source: str) -> ast.AST:
    """Parse Python source from UTF-8 bytes so PEP 263 coding cookies cannot hide statements."""
    raw = source.encode("utf-8")
    encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
    if encoding not in ("utf-8", "utf-8-sig", "ascii"):
        raise SyntaxError(f"Unsupported source encoding declaration: {encoding}")
    return ast.parse(raw)


def _interface(source: str) -> dict[str, str]:
    """Public functions, classes and constants that other files may rely on."""
    found = {}

    def add(node, prefix=""):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if not node.name.startswith("_") or node.name == "__init__":
                kind = "async " if isinstance(node, ast.AsyncFunctionDef) else ""
                found[prefix + node.name] = kind + _unannotated_args(node.args)
        elif isinstance(node, ast.ClassDef) and not node.name.startswith("_"):
            found[prefix + node.name] = "class"
            for child in node.body:
                add(child, f"{prefix}{node.name}.")
        elif isinstance(node, ast.Assign) and not prefix:
            for target in node.targets:
                if isinstance(target, ast.Name) and not target.id.startswith("_"):
                    found[target.id] = "constant"
        elif isinstance(node, ast.AnnAssign) and not prefix and node.value is not None:
            if isinstance(node.target, ast.Name) and not node.target.id.startswith("_"):
                found[node.target.id] = "constant"

    for node in _parse_python(source).body:
        add(node)
    return found


def check_interface(before: str, after: str) -> Check:
    name = "Other code can still call it"
    old, new = _interface(before), _interface(after)
    broken = [f"{key}({value})" for key, value in old.items() if new.get(key) != value]
    if broken:
        return Check(name, False, "Changed or removed: " + ", ".join(broken))
    return Check(name, True, f"All {len(old)} public names keep the same signature.")


def _imports(tree: ast.AST) -> set[str]:
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules |= {item.name for item in node.names}
        elif isinstance(node, ast.ImportFrom):
            modules.add("." * node.level + (node.module or ""))
    return modules


def check_safe(before: str, after: str) -> Check:
    """Refuse code that reaches for files, processes or packages the original didn't use."""
    name = "No unexpected imports or calls"
    try:
        old_tree, tree = _parse_python(before), _parse_python(after)
    except (SyntaxError, ValueError) as error:
        return Check(name, False, str(error))
    allowed = _imports(old_tree)
    before_calls = {n.func.id for n in ast.walk(old_tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    before_banned = {
        n.id for n in ast.walk(old_tree)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id in BANNED_CALLS
    }
    before_os_attrs = {
        n.attr for n in ast.walk(old_tree)
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "os"
    }
    old_os_attr_parents = {
        id(n.value) for n in ast.walk(old_tree)
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
    }
    before_os_bare = {
        n.id for n in ast.walk(old_tree)
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load) and n.id == "os" and id(n) not in old_os_attr_parents
    }
    before_dunders = {n.attr for n in ast.walk(old_tree) if isinstance(n, ast.Attribute) and n.attr.startswith("__")}
    before_attrs = {n.attr for n in ast.walk(old_tree) if isinstance(n, ast.Attribute)}
    before_from_imports = {
        (n.module or "", item.name)
        for n in ast.walk(old_tree)
        if isinstance(n, ast.ImportFrom)
        for item in n.names
    }
    os_aliases = {"os"}
    os_imported = "os" in (allowed | _imports(tree))
    os_attr_parents = {
        id(n.value) for n in ast.walk(tree)
        if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name)
    }
    direct_banned_nodes = {
        id(n.func) for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in BANNED_CALLS
    }
    problems = []
    for module in sorted(_imports(tree) - allowed):
        if module == "os" or module.split(".")[0] in SAFE_IMPORTS:
            continue
        if module.split(".")[0] == "cryptography" and is_allowed_cryptography_module(module):
            continue
        problems.append(f"imports {module}")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.name == "os" and item.asname:
                    problems.append(f"renames os on line {node.lineno}")
                    os_aliases.add(item.asname)
        if isinstance(node, ast.ImportFrom) and node.module == "os":
            for item in node.names:
                if item.name != "urandom":
                    problems.append(f"imports os.{item.name}")
        elif isinstance(node, ast.ImportFrom):
            for item in node.names:
                if item.name in DANGEROUS_MODULE_ATTRS and (node.module or "", item.name) not in before_from_imports:
                    problems.append(f"imports {node.module}.{item.name}")
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Name) and node.value.id in os_aliases:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    os_aliases.add(target.id)
                    problems.append(f"aliases os on line {node.lineno}")
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in BANNED_CALLS:
            if node.func.id not in before_calls:
                problems.append(f"calls {node.func.id}() on line {node.lineno}")
        if (
            isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
            and node.id in BANNED_CALLS and node.id not in before_banned and id(node) not in direct_banned_nodes
        ):
            problems.append(f"references {node.id} on line {node.lineno}")
        if (
            os_imported and isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
            and node.id in os_aliases and id(node) not in os_attr_parents and node.id not in before_os_bare
        ):
            problems.append(f"aliases or passes {node.id} on line {node.lineno}")
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in os_aliases and node.attr != "urandom":
            if node.attr not in before_os_attrs:
                problems.append(f"uses os.{node.attr} on line {node.lineno}")
        if isinstance(node, ast.Attribute) and node.attr.startswith("__") and node.attr not in before_dunders:
            problems.append(f"uses {node.attr} on line {node.lineno}")
        if isinstance(node, ast.Attribute) and node.attr in DANGEROUS_MODULE_ATTRS and node.attr not in before_attrs:
            problems.append(f"uses .{node.attr} on line {node.lineno}")
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "open"
            and "open" not in before_attrs
            and (
                any(isinstance(a, ast.Constant) and isinstance(a.value, str) for a in node.args[:2])
                or any(kw.arg == "mode" for kw in node.keywords)
            )
        ):
            problems.append(f"calls .open() on line {node.lineno}")
    if problems:
        return Check(name, False, "; ".join(problems))
    return Check(name, True, "Only the original imports, the cryptography package and basic helpers.")


class _PqcUsageAnalyzer:
    """AST-only tracker for approved PQC key creation, loaded keys, and crypto operations.

    Decision on loaded keys (serialization.load_{pem,der}_{private,public}_key):
    An AST check cannot inspect the algorithm inside an external PEM/DER blob at runtime.
    Rejecting opaque loaded keys would break legitimate keyring-backed code (such as
    PaymentSigner and CardVault) and single-role decapsulators/signers. Instead, we treat
    a key returned by cryptography's serialization loaders outside _legacy_* as valid when
    an approved operation (encapsulate/decapsulate or sign/verify) is actually called on
    that loaded key (or its public_key()) outside _legacy_*, provided no classical crypto
    or unapproved PQC size remains outside _legacy_*. Runtime tests and the reviewer verify
    the stored keys themselves.
    """

    def __init__(self, tree: ast.AST):
        self.tree = tree
        self.asymmetric_aliases: set[str] = set()
        self.primitives_aliases: set[str] = set()
        self.serialization_aliases: set[str] = set()
        self.pqc_modules: set[str] = set()
        self.pqc_classes: dict[str, str] = {}
        self.loader_names: set[str] = set()
        self.referenced_algs: set[str] = set()
        self.constructed_algs: set[str] = set()
        self.annotated_algs: set[str] = set()
        self.has_loaded_key = False
        self.kem_ops: set[str] = set()
        self.dsa_ops: set[str] = set()
        # (scope_key, target_name) -> (alg, lineno) for created PQC keys assigned to a name/attr.
        self.assigned_keys: dict[tuple[str, str], tuple[str, int]] = {}
        self.used_assigned_keys: set[tuple[str, str]] = set()
        self.discarded_keys: list[tuple[str, int]] = []
        self.scope_bindings: dict[str, set[str]] = {}
        self.func_returns: dict[str, str] = {}
        self._collect_imports()

    def _collect_imports(self) -> None:
        asymmetric = "cryptography.hazmat.primitives.asymmetric"
        serialization = "cryptography.hazmat.primitives.serialization"
        for node in ast.walk(self.tree):
            if isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for item in node.names:
                    local = item.asname or item.name
                    if mod == "cryptography.hazmat" and item.name == "primitives":
                        self.primitives_aliases.add(local)
                    elif mod == "cryptography.hazmat.primitives":
                        if item.name == "asymmetric":
                            self.asymmetric_aliases.add(local)
                        elif item.name == "serialization":
                            self.serialization_aliases.add(local)
                    elif mod == asymmetric and item.name in ("mlkem", "mldsa"):
                        self.pqc_modules.add(local)
                    elif mod in (f"{asymmetric}.mlkem", f"{asymmetric}.mldsa") and item.name in _PQC_CLASS_TO_ALG:
                        self.pqc_classes[local] = item.name
                    elif mod == serialization and item.name in _KEY_LOADERS:
                        self.loader_names.add(local)
            elif isinstance(node, ast.Import):
                for item in node.names:
                    if item.name == "cryptography.hazmat.primitives" and item.asname:
                        self.primitives_aliases.add(item.asname)
                    elif item.name == asymmetric and item.asname:
                        self.asymmetric_aliases.add(item.asname)
                    elif item.name == serialization and item.asname:
                        self.serialization_aliases.add(item.asname)
                    elif item.name in (f"{asymmetric}.mlkem", f"{asymmetric}.mldsa") and item.asname:
                        self.pqc_modules.add(item.asname)

    def _dotted_parts(self, node: ast.AST) -> list[str] | None:
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
            parts.reverse()
            return parts
        return None

    def _resolve_pqc_class(self, node: ast.AST) -> str | None:
        if isinstance(node, ast.Name):
            return self.pqc_classes.get(node.id)
        parts = self._dotted_parts(node)
        if not parts:
            return None
        cls = parts[-1]
        if cls not in _PQC_CLASS_TO_ALG:
            return None
        prefix = parts[:-1]
        if len(prefix) == 1 and prefix[0] in self.pqc_modules:
            return cls
        if len(prefix) == 2 and prefix[0] in self.asymmetric_aliases and prefix[1] in ("mlkem", "mldsa"):
            return cls
        if len(prefix) == 3 and prefix[0] in self.primitives_aliases and prefix[1:] in (["asymmetric", "mlkem"], ["asymmetric", "mldsa"]):
            return cls
        if prefix in (["cryptography", "hazmat", "primitives", "asymmetric", "mlkem"], ["cryptography", "hazmat", "primitives", "asymmetric", "mldsa"]):
            return cls
        return None

    def _is_key_loader(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.loader_names
        parts = self._dotted_parts(node)
        if not parts or parts[-1] not in _KEY_LOADERS:
            return False
        prefix = parts[:-1]
        return (
            (len(prefix) == 1 and prefix[0] in self.serialization_aliases)
            or (len(prefix) == 2 and prefix[0] in self.primitives_aliases and prefix[1] == "serialization")
            or prefix == ["cryptography", "hazmat", "primitives", "serialization"]
        )

    def _annotation_algs(self, node: ast.AST | None) -> set[str]:
        if node is None:
            return set()
        found: set[str] = set()
        for sub in ast.walk(node):
            cls = self._resolve_pqc_class(sub)
            if cls:
                found.add(_PQC_CLASS_TO_ALG[cls])
        return found

    def _expr_kind(
        self,
        node: ast.AST,
        env: dict[str, str],
        class_attrs: dict[str, str],
        self_names: set[str],
    ) -> str | None:
        if isinstance(node, ast.Await):
            return self._expr_kind(node.value, env, class_attrs, self_names)
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.Attribute):
            if isinstance(node.value, ast.Name) and node.value.id in self_names:
                return class_attrs.get(node.attr)
            return None
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and node.func.attr in _PQC_KEY_BUILDERS:
                cls = self._resolve_pqc_class(node.func.value)
                if cls:
                    return _PQC_CLASS_TO_ALG[cls]
            if self._is_key_loader(node.func):
                return "loaded"
            if isinstance(node.func, ast.Attribute) and node.func.attr == "public_key":
                return self._expr_kind(node.func.value, env, class_attrs, self_names)
            if isinstance(node.func, ast.Name) and node.func.id in self.func_returns:
                return self.func_returns[node.func.id]
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in self_names
                and f"self.{node.func.attr}" in self.func_returns
            ):
                return self.func_returns[f"self.{node.func.attr}"]
        return None

    def _target_names(self, target: ast.AST, self_names: set[str]) -> list[tuple[str, str]]:
        if isinstance(target, ast.Name):
            return [("var", target.id)]
        if isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id in self_names:
            return [("attr", target.attr)]
        return []

    def _is_staticmethod(self, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        return any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in fn.decorator_list)

    def _fn_env(
        self,
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        outer_env: dict[str, str],
        in_class: bool,
    ) -> tuple[dict[str, str], set[str]]:
        env = dict(outer_env)
        args = [*fn.args.posonlyargs, *fn.args.args, *fn.args.kwonlyargs]
        if fn.args.vararg:
            args.append(fn.args.vararg)
        if fn.args.kwarg:
            args.append(fn.args.kwarg)
        self_names: set[str] = set()
        skip_first = in_class and not self._is_staticmethod(fn)
        for idx, arg in enumerate(args):
            ann_algs = self._annotation_algs(arg.annotation)
            self.annotated_algs |= ann_algs
            if idx == 0 and skip_first:
                self_names.add(arg.arg)
                if len(ann_algs) == 1:
                    env[arg.arg] = next(iter(ann_algs))
                continue
            env[arg.arg] = next(iter(ann_algs)) if len(ann_algs) == 1 else "param"
        return env, self_names

    def _function_bindings(self, fn: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
        bindings = {
            arg.arg
            for arg in (
                *fn.args.posonlyargs,
                *fn.args.args,
                *fn.args.kwonlyargs,
                *([fn.args.vararg] if fn.args.vararg else []),
                *([fn.args.kwarg] if fn.args.kwarg else []),
            )
        }
        global_names: set[str] = set()
        nonlocal_names: set[str] = set()

        def visit(node: ast.AST) -> None:
            if node is not fn and isinstance(
                node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
            ):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    bindings.add(node.name)
                return
            if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                bindings.add(node.id)
            elif isinstance(node, (ast.Import, ast.ImportFrom)):
                bindings.update(
                    alias.asname
                    or (alias.name.split(".")[0] if isinstance(node, ast.Import) else alias.name)
                    for alias in node.names
                )
            elif isinstance(node, ast.ExceptHandler) and node.name:
                bindings.add(node.name)
            elif isinstance(node, ast.Global):
                global_names.update(node.names)
            elif isinstance(node, ast.Nonlocal):
                nonlocal_names.update(node.names)
            for child in ast.iter_child_nodes(node):
                visit(child)

        visit(fn)
        return bindings - global_names - nonlocal_names

    def _bind_targets(
        self,
        targets: list[ast.AST],
        kind: str,
        env: dict[str, str],
        attrs: dict[str, str],
        self_names: set[str],
    ) -> None:
        for target in targets:
            for ttype, name in self._target_names(target, self_names):
                if ttype == "attr":
                    attrs[name] = kind
                elif ttype == "var":
                    env[name] = kind

    def _collect_class_attrs(self, cls_node: ast.ClassDef, module_env: dict[str, str]) -> dict[str, str]:
        attrs: dict[str, str] = {}
        for item in cls_node.body:
            if isinstance(item, ast.Assign):
                kind = self._expr_kind(item.value, module_env, attrs, set())
                if kind:
                    self._bind_targets(item.targets, kind, attrs, attrs, set())
                continue
            if isinstance(item, ast.AnnAssign) and item.value is not None:
                kind = self._expr_kind(item.value, module_env, attrs, set())
                if kind:
                    self._bind_targets([item.target], kind, attrs, attrs, set())
                continue
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) or codeview.is_legacy(item.name):
                continue
            env, self_names = self._fn_env(item, module_env, in_class=True)
            for node in ast.walk(item):
                if isinstance(node, ast.Assign):
                    kind = self._expr_kind(node.value, env, attrs, self_names)
                    if kind:
                        self._bind_targets(node.targets, kind, env, attrs, self_names)
                elif isinstance(node, ast.AnnAssign) and node.value is not None:
                    kind = self._expr_kind(node.value, env, attrs, self_names)
                    if kind:
                        self._bind_targets([node.target], kind, env, attrs, self_names)
        return attrs

    def _collect_func_returns(self, stmts: list[ast.stmt], env: dict[str, str], class_attrs: dict[str, str], self_names: set[str], prefix: str = "") -> None:
        for stmt in stmts:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and not codeview.is_legacy(stmt.name):
                fn_env, fn_self = self._fn_env(stmt, env, in_class=bool(prefix))
                local_env = dict(fn_env)
                for node in ast.walk(stmt):
                    if isinstance(node, ast.Assign):
                        k = self._expr_kind(node.value, local_env, class_attrs, fn_self)
                        if k:
                            self._bind_targets(node.targets, k, local_env, {}, fn_self)
                    elif isinstance(node, ast.Return) and node.value is not None:
                        k = self._expr_kind(node.value, local_env, class_attrs, fn_self)
                        if k and k != "param":
                            self.func_returns[prefix + stmt.name] = k

    def analyze(self) -> None:
        for node in ast.walk(self.tree):
            cls = self._resolve_pqc_class(node)
            if cls:
                self.referenced_algs.add(_PQC_CLASS_TO_ALG[cls])

        module_env: dict[str, str] = {}
        # Two passes on module functions so helpers calling helpers resolve return kinds.
        for _ in range(2):
            self._collect_func_returns(self.tree.body, module_env, {}, set())
        self._walk_stmts(self.tree.body, scope=[], env=module_env, class_attrs={}, self_names=set(), scope_id="module")

    def _walk_stmts(
        self,
        stmts: list[ast.stmt],
        scope: list[str],
        env: dict[str, str],
        class_attrs: dict[str, str],
        self_names: set[str],
        scope_id: str,
        in_class_body: bool = False,
    ) -> None:
        for stmt in stmts:
            self._visit_node(stmt, scope, env, class_attrs, self_names, scope_id, in_class_body)

    def _record_assigned_key(self, target: ast.AST, value: ast.AST, kind: str | None, env: dict[str, str], class_attrs: dict[str, str], self_names: set[str], scope: list[str], scope_id: str, in_class_body: bool = False) -> None:
        is_direct_pqc = (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Attribute)
            and value.func.attr in _PQC_KEY_BUILDERS
            and self._resolve_pqc_class(value.func.value) is not None
        )
        targets = self._target_names(target, self_names)
        if not targets:
            return
        for ttype, name in targets:
            if ttype == "var":
                if name == "_" and is_direct_pqc:
                    self.discarded_keys.append((kind or "", value.lineno))
                elif kind:
                    if in_class_body:
                        class_attrs[name] = kind
                        if is_direct_pqc:
                            self.assigned_keys[(scope_id, f"self.{name}")] = (kind, value.lineno)
                    else:
                        env[name] = kind
                        if is_direct_pqc:
                            self.assigned_keys[(scope_id, name)] = (kind, value.lineno)
            elif ttype == "attr" and kind:
                class_attrs[name] = kind
                if is_direct_pqc:
                    class_scope = ".".join(scope[:-1]) if scope else scope_id
                    self.assigned_keys[(class_scope, f"self.{name}")] = (kind, value.lineno)

    def _visit_node(
        self,
        node: ast.AST,
        scope: list[str],
        env: dict[str, str],
        class_attrs: dict[str, str],
        self_names: set[str],
        scope_id: str,
        in_class_body: bool = False,
    ) -> None:
        if isinstance(node, ast.ClassDef):
            next_scope = [*scope, node.name]
            if codeview.is_legacy(".".join(next_scope)):
                return
            attrs = self._collect_class_attrs(node, env)
            self._collect_func_returns(node.body, env, attrs, {"self", "cls"}, prefix="self.")
            self._walk_stmts(node.body, next_scope, env, attrs, {"self", "cls"}, ".".join(next_scope), in_class_body=True)
            return

        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            next_scope = [*scope, node.name]
            if codeview.is_legacy(".".join(next_scope)):
                return
            fn_env, fn_self = self._fn_env(node, env, in_class=bool(scope) and bool(self_names))
            function_scope = ".".join(next_scope)
            self.scope_bindings[function_scope] = self._function_bindings(node)
            self._walk_stmts(node.body, next_scope, fn_env, class_attrs, fn_self, function_scope)
            return

        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call):
            call = node.value
            if isinstance(call.func, ast.Attribute) and call.func.attr in _PQC_KEY_BUILDERS:
                cls = self._resolve_pqc_class(call.func.value)
                if cls:
                    self.discarded_keys.append((_PQC_CLASS_TO_ALG[cls], call.lineno))

        if isinstance(node, ast.Assign):
            self._visit_expr(node.value, scope, env, class_attrs, self_names, scope_id)
            kind = self._expr_kind(node.value, env, class_attrs, self_names)
            for target in node.targets:
                self._record_assigned_key(target, node.value, kind, env, class_attrs, self_names, scope, scope_id, in_class_body)
            return

        if isinstance(node, ast.AnnAssign):
            self.annotated_algs |= self._annotation_algs(node.annotation)
            if node.value is not None:
                self._visit_expr(node.value, scope, env, class_attrs, self_names, scope_id)
                kind = self._expr_kind(node.value, env, class_attrs, self_names)
                self._record_assigned_key(node.target, node.value, kind, env, class_attrs, self_names, scope, scope_id, in_class_body)
            return

        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self._visit_expr(child, scope, env, class_attrs, self_names, scope_id)
            elif isinstance(child, (ast.stmt, ast.ExceptHandler, ast.withitem, ast.match_case)):
                self._visit_node(child, scope, env, class_attrs, self_names, scope_id, in_class_body)

    def _visit_expr(
        self,
        expr: ast.expr,
        scope: list[str],
        env: dict[str, str],
        class_attrs: dict[str, str],
        self_names: set[str],
        scope_id: str,
    ) -> None:
        if isinstance(expr, ast.Name) and isinstance(expr.ctx, ast.Load):
            for cand in (".".join(scope[:i]) for i in range(len(scope), 0, -1)):
                key = (cand, expr.id)
                if key in self.assigned_keys:
                    self.used_assigned_keys.add(key)
                    break
                if expr.id in self.scope_bindings.get(cand, set()):
                    break
            else:
                key = ("module", expr.id)
                if key in self.assigned_keys:
                    self.used_assigned_keys.add(key)
        elif isinstance(expr, ast.Attribute) and isinstance(expr.ctx, ast.Load):
            if isinstance(expr.value, ast.Name) and expr.value.id in self_names and scope:
                class_key = (".".join(scope[:-1]), f"self.{expr.attr}")
                if class_key in self.assigned_keys:
                    self.used_assigned_keys.add(class_key)
        elif isinstance(expr, ast.NamedExpr):
            self._visit_expr(expr.value, scope, env, class_attrs, self_names, scope_id)
            kind = self._expr_kind(expr.value, env, class_attrs, self_names)
            self._record_assigned_key(expr.target, expr.value, kind, env, class_attrs, self_names, scope, scope_id)
            return
        elif isinstance(expr, ast.Call):
            if isinstance(expr.func, ast.Attribute) and expr.func.attr in _PQC_KEY_BUILDERS:
                cls = self._resolve_pqc_class(expr.func.value)
                if cls:
                    self.constructed_algs.add(_PQC_CLASS_TO_ALG[cls])
            if self._is_key_loader(expr.func):
                self.has_loaded_key = True
            if isinstance(expr.func, ast.Attribute) and expr.func.attr in (_KEM_OPS | _DSA_OPS):
                kind = self._expr_kind(expr.func.value, env, class_attrs, self_names)
                if kind:
                    if expr.func.attr in _KEM_OPS:
                        self.kem_ops.add(kind)
                    else:
                        self.dsa_ops.add(kind)
        elif isinstance(expr, ast.Lambda):
            lam_env = {**env, **{a.arg: "param" for a in expr.args.args}}
            self._visit_expr(expr.body, scope, lam_env, class_attrs, self_names, scope_id)
            return

        for child in ast.iter_child_nodes(expr):
            if isinstance(child, ast.expr):
                self._visit_expr(child, scope, env, class_attrs, self_names, scope_id)
            elif isinstance(child, ast.comprehension):
                self._visit_expr(child.iter, scope, env, class_attrs, self_names, scope_id)
                for cond in child.ifs:
                    self._visit_expr(cond, scope, env, class_attrs, self_names, scope_id)

    def has_valid_op(self, ops: set[str], wanted: str) -> bool:
        if wanted in ops or "loaded" in ops:
            return True
        if "param" in ops and (wanted in self.constructed_algs or wanted in self.annotated_algs or self.has_loaded_key):
            return True
        return False

    def unused_keys_for(self, wanted: str) -> list[int]:
        lines = [line for alg, line in self.discarded_keys if alg == wanted]
        for key, (alg, line) in self.assigned_keys.items():
            if alg == wanted and key not in self.used_assigned_keys:
                lines.append(line)
        return sorted(lines)


def check_replacement(project: Project, site: Site, after: str) -> Check:
    """New data must use the approved algorithms. RSA and ECC may only read old records."""
    name = "RSA and ECC no longer protect new data"
    uses, _ = codeview.read(after)
    problems = [
        f"line {use.line} still uses {use.module}.{use.name} outside a _legacy_ function"
        for use in uses
        if not use.type_only and not codeview.is_legacy(use.scope)
    ]
    tree = _parse_python(after)
    for node in ast.walk(tree):
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and codeview.is_legacy(node.name):
            for call in ast.walk(node):
                if not isinstance(call, ast.Call):
                    continue
                called = call.func.attr if isinstance(call.func, ast.Attribute) else call.func.id if isinstance(call.func, ast.Name) else ""
                if called in _LEGACY_FORBIDDEN_CALLS:
                    problems.append(
                        f"{node.name} calls {called}() on line {call.lineno}, "
                        "but legacy code may only decrypt or verify"
                    )

    analyzer = _PqcUsageAnalyzer(tree)
    analyzer.analyze()
    needed = []
    if site.harvestable:
        wanted = project.policy.encryption
        other = "ML-KEM-1024" if wanted == "ML-KEM-768" else "ML-KEM-768"
        needed.append(wanted)
        if other in analyzer.referenced_algs:
            problems.append(f"uses {other} instead of {wanted}")
        for line in analyzer.unused_keys_for(wanted):
            problems.append(f"creates a {wanted} key on line {line} that is never used")
        if not analyzer.has_valid_op(analyzer.kem_ops, wanted):
            problems.append(f"never calls encapsulate or decapsulate on a {wanted} key")
    if codeview.SIGNS in site.roles:
        wanted_sig = project.policy.signatures
        other_sig = "ML-DSA-87" if wanted_sig == "ML-DSA-65" else "ML-DSA-65"
        needed.append(wanted_sig)
        if other_sig in analyzer.referenced_algs:
            problems.append(f"uses {other_sig} instead of {wanted_sig}")
        for line in analyzer.unused_keys_for(wanted_sig):
            problems.append(f"creates a {wanted_sig} key on line {line} that is never used")
        if not analyzer.has_valid_op(analyzer.dsa_ops, wanted_sig):
            problems.append(f"never calls sign or verify with a {wanted_sig} key")
    if problems:
        return Check(name, False, "; ".join(problems))
    kept = sorted({use.family for use in uses})
    tail = f" {' and '.join(kept)} remains only to read old records." if kept else " No RSA or ECC is left."
    return Check(name, True, f"New data uses {' and '.join(needed)}.{tail}")


def _python_legacy_only_import(tree: ast.AST, line: int) -> bool:
    """True if classical bindings imported on `line` are only referenced inside _legacy_* code (or type hints)."""
    return codeview.legacy_only_import(tree, line)


def check_rescan(site: Site, after: str) -> Check:
    name = "The scanner agrees"
    try:
        findings = scan_text(site.path, after)
    except ScanError as error:
        return Check(name, False, str(error))
    if site.path.endswith(".py"):
        tree = _parse_python(after)
        left = [
            f for f in findings
            if not (
                codeview.is_legacy(codeview.scope_at(after, f.line))
                or _python_legacy_only_import(tree, f.line)
            )
        ]
    else:
        lines = after.splitlines()
        left = [f for f in findings if not (codeview.in_legacy(lines, f.line) or codeview.is_import(f.snippet))]
    if left:
        return Check(name, False, "; ".join(f"line {f.line}: {f.message}" for f in left))
    if findings:
        lines = ", ".join(str(f.line) for f in findings)
        return Check(name, True, f"What it still finds is in code that reads old records, at line {lines}.")
    return Check(name, True, "No findings left in this file.")


def scan_text(path: str, text: str) -> list[scanner.Finding]:
    """Scan one drafted file on its own, leaving out what other parties have to fix."""
    from pqshift import rules

    with tempfile.TemporaryDirectory(prefix="pqshift-", ignore_cleanup_errors=True) as folder:
        target = Path(folder) / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(text.encode("utf-8"))
        found = scanner.findings_in(Path(folder), path)
    return [f for f in found if rules.action(f.rule)[0] != rules.WAIT]


def _copy(project: Project, copy: Path, skip_node_modules: set[str] = ()) -> None:
    """Copy the project, without following links that lead out of it."""

    def skip(folder, names):
        return [n for n in names if n in SKIP or os.path.islink(os.path.join(folder, n))]

    shutil.copytree(project.root, copy, ignore=skip)
    skip_dirs = set(skip_node_modules)
    for here, folders, _ in os.walk(project.root):
        folders[:] = [f for f in folders if f not in SKIP and not os.path.islink(os.path.join(here, f))]
        packages = Path(here) / "node_modules"
        if not packages.is_dir() or packages.is_symlink():
            continue
        rel = Path(here).relative_to(project.root).as_posix()
        if rel in skip_dirs:
            continue
        dest = copy / packages.relative_to(project.root)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "nt":
            import _winapi

            _winapi.CreateJunction(str(packages), str(dest))
        else:
            os.symlink(packages, dest)


def test_plan(project: Project, path: str) -> tuple[str, list[str]] | None:
    """Return the folder and command to test with: from pqshift.toml, else guessed."""
    if project.test_command:
        cmd = [part.replace("{python}", sys.executable) for part in project.test_command]
        if cmd[0] and not (os.sep in cmd[0] or "/" in cmd[0]):
            cmd[0] = target.which(cmd[0]) or cmd[0]
        return ".", cmd
    return languages.test_command(project.root, path)


def _isolated_env(work_dir: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() in KEEP_ENV}
    # Isolate HOME/XDG/profile dirs so untrusted repo tests cannot read Antigravity OAuth tokens.
    isolated_home = work_dir / ".test-home"
    isolated_home.mkdir(parents=True, exist_ok=True)
    npm_cache = work_dir / ".npm-cache"
    npm_cache.mkdir(parents=True, exist_ok=True)
    return env | {
        "HOME": str(isolated_home),
        "USERPROFILE": str(isolated_home),
        "APPDATA": str(isolated_home),
        "LOCALAPPDATA": str(isolated_home),
        "XDG_CONFIG_HOME": str(isolated_home / ".config"),
        "XDG_DATA_HOME": str(isolated_home / ".local" / "share"),
        "XDG_CACHE_HOME": str(isolated_home / ".cache"),
        "NPM_CONFIG_CACHE": str(npm_cache),
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONIOENCODING": "utf-8",
        "CI": "1",
    }


def check_tests(copy: Path, folder: str, command: list[str]) -> Check:
    name = "The project's tests pass"
    env = _isolated_env(copy.parent)
    here = copy / folder
    if not command or not command[0]:
        return Check(name, False, "The configured test command is empty.")
    exe_name = Path(command[0]).name.lower()
    if exe_name.startswith(("python", "pytest", "py.test")) or ("-m" in command and "pytest" in command):
        # Ensure the copied tree shadows any editable install inside the target's .venv.
        paths = [str(here), str(copy)] if here != copy else [str(copy)]
        if env.get("PYTHONPATH"):
            paths.append(env["PYTHONPATH"])
        env["PYTHONPATH"] = os.pathsep.join(paths)
    if command[0].startswith("gradlew") or command[0].startswith("mvnw"):
        command = [str(here / command[0]), *command[1:]]
    try:
        result = subprocess.run(
            command, cwd=here, env=env, stdin=subprocess.DEVNULL, capture_output=True,
            text=True, encoding="utf-8", errors="replace", timeout=TEST_TIMEOUT,
        )
    except subprocess.TimeoutExpired:
        return Check(name, False, f"The tests did not finish within {TEST_TIMEOUT // 60} minutes.")
    except OSError as error:
        return Check(name, False, f"Could not start the tests: {error}")
    output = (result.stdout + result.stderr).strip()
    if result.returncode:
        return Check(name, False, output[-6000:] or f"Exit code {result.returncode}")
    return Check(name, True, output.splitlines()[-1] if output else "Exit code 0")


def run_tests(project: Project, path: str, after: str | None = None, edits: tuple[Edit, ...] = ()) -> Check:
    """Run the tests on a copy, with or without a drafted change."""
    name = "The project's tests pass"
    plan = test_plan(project, path)
    if not project.run_tests:
        return Check(name, None, "Not run. Running them runs this project's code, so you have to allow it.")
    if not plan:
        return Check(name, None, "Not run. pqshift could not find this project's tests. Set test_command in pqshift.toml.")
    with tempfile.TemporaryDirectory(prefix="pqshift-", ignore_cleanup_errors=True) as folder:
        copy = Path(folder) / "project"
        pkg_dirs = {
            (Path(e.path).parent.as_posix() or ".") for e in edits if e.path.endswith("package.json")
        }
        _copy(project, copy, skip_node_modules=pkg_dirs)
        if after is not None:
            (copy / path).write_bytes(after.encode("utf-8"))
            for edit in edits:
                (copy / edit.path).write_bytes(edit.after.encode("utf-8"))
        if pkg_dirs:
            npm = target.which("npm")
            if not npm:
                return Check(name, False, "npm is needed to install updated Node dependencies.")
            npm_env = _isolated_env(Path(folder))
            for pkg_dir in sorted(pkg_dirs):
                res = subprocess.run(
                    [npm, "install", "--ignore-scripts", "--no-audit", "--no-fund"],
                    cwd=copy / pkg_dir, env=npm_env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=TEST_TIMEOUT,
                )
                if res.returncode:
                    return Check(name, False, (res.stderr or res.stdout).strip()[-3000:] or "npm install failed")
        return check_tests(copy, *plan)


def run_all(
    project: Project, site: Site, before: str, after: str, edits: tuple[Edit, ...] = (),
    watch: Callable[[list[dict]], None] = lambda checks: None,
) -> list[Check]:
    """Run every check in order and stop at the first failure. `watch` gets the whole list each time one starts or ends."""
    from pqshift import checks_other as other

    before, after = before.removeprefix("\ufeff"), after.removeprefix("\ufeff")
    if site.path.endswith(".py"):
        steps = [
            ("It is valid Python", lambda: _valid_python(after)),
            (other.CALLABLE, lambda: check_interface(before, after)),
            ("No unexpected imports or calls", lambda: check_safe(before, after)),
            (other.REPLACED, lambda: check_replacement(project, site, after)),
            ("The scanner agrees", lambda: check_rescan(site, after)),
        ]
    elif languages.of(site.path) is languages.CONFIG:
        steps = [
            (other.syntax_name(site.path), lambda: other.check_syntax(site.path, before, after)),
            (other.SAFE, lambda: other.check_safe(site.path, before, after)),
            (other.SETTING, lambda: other.check_setting(site, before, after)),
        ]
    else:
        steps = [
            (other.syntax_name(site.path), lambda: other.check_syntax(site.path, before, after)),
            (other.CALLABLE, lambda: other.check_interface(site.path, before, after)),
            (other.SAFE, lambda: other.check_safe(site.path, before, after)),
            (other.REPLACED, lambda: other.check_replacement(site, after)),
            ("The scanner agrees", lambda: check_rescan(site, after)),
        ]
    if edits:
        for edit in edits:
            steps.append((other.syntax_name(edit.path), lambda e=edit: other.check_syntax(e.path, e.before, e.after)))
            steps.append((other.SAFE, lambda e=edit: other.check_safe(e.path, e.before, e.after)))
    if edits or languages.BUILD_FILES.search(site.path):
        steps.append((other.BUILD, lambda: other.check_build_files([*edits, *([Edit(site.path, before, after)] if languages.BUILD_FILES.search(site.path) else [])])))
    steps.append(("The project's tests pass", lambda: run_tests(project, site.path, after, edits)))
    results = []
    shown = [{"name": name, "state": "wait"} for name, _ in steps]
    for at, (_, step) in enumerate(steps):
        shown[at]["state"] = "live"
        watch([dict(check) for check in shown])
        results.append(result := step())
        shown[at] = {"name": result.name, "state": "ok" if result.passed else "skip" if result.passed is None else "bad"}
        watch([dict(check) for check in shown])
        if result.passed is False:
            break
    return results


def _valid_python(source: str) -> Check:
    try:
        _parse_python(source)
    except (SyntaxError, ValueError) as error:
        return Check("It is valid Python", False, str(error))
    return Check("It is valid Python", True, "Parsed without errors.")
