"""Checks for languages other than Python, and for settings files.

They read text, not a syntax tree, so they are stricter about names and layout than a compiler
would be. The project's own tests and the reviewer still have the last word.
"""

import json
import re
import shutil
import subprocess
import tempfile
import tomllib
import xml.etree.ElementTree as ElementTree
from collections import Counter
from pathlib import Path, PurePosixPath

from pqshift import codeview, languages, platform, rules, target
from pqshift.checks import Check, Edit, scan_text
from pqshift.scanner import ScanError, Site

STRIP = re.compile(
    r'r(#*)"[\s\S]*?"\1|R"([^()\s\\]{0,16})\([\s\S]*?\)\2"|@"(?:""|[^"])*"|"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|/\*[\s\S]*?\*/|//[^\n]*|'
    r'(?<![\w$&])#(?!include|\[|!|define|if|end|el)[^\n]*|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`'
)
COMMENTS = re.compile(r"/\*.*?\*/|(?<!:)//[^\n]*|<!--.*?-->|(?:^|\s+)#(?!include|\[|!)[^\n]*", re.S | re.M)
_STRING_OR_COMMENT = re.compile(
    r'(r(#*)"[\s\S]*?"\2|R"([^()\s\\]{0,16})\([\s\S]*?\)\3"|@"(?:""|[^"])*"|"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`)|'
    r'(/\*[\s\S]*?\*/|(?<!:)//[^\n]*|<!--[\s\S]*?-->|(?:^\s*|\s+)#(?!include|\[|!|define|if|end|el)[^\n]*)',
    re.M,
)
_STRING_OR_COMMENT_HASH_ALL = re.compile(
    r'(r(#*)"[\s\S]*?"\2|R"([^()\s\\]{0,16})\([\s\S]*?\)\3"|@"(?:""|[^"])*"|"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`)|'
    r'(/\*[\s\S]*?\*/|(?<!:)//[^\n]*|<!--[\s\S]*?-->|(?:^\s*|\s+)#[^\n]*)',
    re.M,
)
_STRING_OR_COMMENT_NO_HASH = re.compile(
    r'(r(#*)"[\s\S]*?"\2|R"([^()\s\\]{0,16})\([\s\S]*?\)\3"|@"(?:""|[^"])*"|"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*"|`(?:\\.|[^`\\])*`)|'
    r'(/\*[\s\S]*?\*/|(?<!:)//[^\n]*|<!--[\s\S]*?-->|(?:^\s*)#![^\n]*)',
    re.M,
)
_DIRECTIVE_LANGUAGES = (languages.C, languages.RUST, languages.CSHARP)


def _strip_comments(text: str, path: str = "") -> str:
    """Remove comments while keeping string literals and line numbers intact."""
    language = languages.of(path)
    if language in _DIRECTIVE_LANGUAGES:
        pattern = _STRING_OR_COMMENT
    elif language is languages.NODE:
        pattern = _STRING_OR_COMMENT_NO_HASH
    else:
        pattern = _STRING_OR_COMMENT_HASH_ALL
    return pattern.sub(lambda m: m[1] if m[1] is not None else "\n" * m[4].count("\n"), text)
WEAKER = re.compile(r"ML[-_]?KEM[-_]?512|ML[-_]?DSA[-_]?44", re.I)
KEM, DSA = re.compile(r"ML[-_]?KEM", re.I), re.compile(r"ML[-_]?DSA", re.I)
# Things code that only reads old records has no reason to do.
CREATES = re.compile(
    r"(?:generateKeyPair\w*|\bGenerateKey|initSign|\bSign(?:PKCS1v15|PSS|ASN1|Data|Hash)|publicEncrypt|createSign|openssl_(?:sign|public_encrypt|pkey_new)|"
    r"\bEncrypt(?:OAEP|PKCS1v15)?|ENCRYPT_MODE|(?i:\.(?:sign|encrypt|SignData|SignHash|GenerateKey))|EVP_DigestSign\w*|EVP_PKEY_(?:Q_)?keygen|EVP_PKEY_encrypt|"
    r"RSA_public_encrypt|RSA_generate_key_ex|RSA\.Create|ECDsa\.Create|ECDSA_do_sign|SecKeyCreateRandomKey|SecKeyCreateSignature|subtle\.generateKey|SigningKey::random|generate_key)\s*[(,)]"
)
CRYPTO_LIBRARY = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    r"bouncycastle|bcprov(?:-[\w.-]+)?|bcpkix(?:-[\w.-]+)?|bcutil(?:-[\w.-]+)?|bcpg(?:-[\w.-]+)?|"
    r"@noble/(?:post-quantum|hashes|ciphers|curves)|liboqs(?:-[\w.-]+)?|cryptography|circl|"
    r"ml-?_?kem(?:[-_]?(?:512|768|1024))?|ml-?_?dsa(?:[-_]?(?:44|65|87))?|aws-lc(?:-rs|-fips-sys)?|"
    r"hkdf|aes-gcm|sha2|pq-?_?crypto|openssl|swift-crypto|rustls|golang\.org/x/crypto|\"engines\""
    r")(?![A-Za-z0-9_-])|\"node\"\s*:\s*\"[\d.>=^~<| *x-]+\"",
    re.I,
)
_SAFE_NODE_ENGINES = re.compile(r'"node"\s*:\s*"[\d.>=^~<| *x-]+"', re.I)
BUILD_UNSAFE = re.compile(
    r"\b(?:curl|wget)\b|(?:https?|ftp)://|git\+|ssh://|\bfile:|(?:github|gitlab|bitbucket):|\bnpm:(?!\s*\")|\$\(|[|;&`]|\bpath\s*="
    r"|\"(?:(?:pre|post)\w+|install|prepare|prepack|prepublish\w*)\"\s*:",
    re.I,
)
LAYOUT = re.compile(r"^(?:</?(?:dependency|dependencies|scope|type)>|<version>[\w.${}-]+</version>|[\[\]{}(),\"'\s]*|(?:#|//|<!--).*|\"?\w[\w-]*\"?\s*[=:]?\s*[\[{(]|require\s*\(?|\[[\w.-]+\])$")


def _run(command: list[str], folder: str) -> tuple[int, str]:
    result = subprocess.run(command, cwd=folder, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
    return result.returncode, (result.stderr or result.stdout).strip()


def _parser(language: languages.Language, suffix: str, text: str) -> tuple[str, list[str], str] | None:
    """A tool that parses a file without running it: (file name, command, what it proves)."""
    if language is languages.NODE and target.which("node"):
        if suffix in (".ts", ".mts", ".cts"):
            script = (
                "const m=require('module'),fs=require('fs');"
                "if(typeof m.stripTypeScriptTypes!=='function')process.exit(42);"
                "m.stripTypeScriptTypes(fs.readFileSync('draft.ts','utf8'),{mode:'transform'})"
            )
            return "draft.ts", ["node", "--no-warnings", "-e", script], "Node.js parsed it."
        if suffix != ".tsx" and suffix != ".jsx":
            name = "draft.mjs" if re.search(r"^\s*(?:import|export)\b", text, re.M) else "draft.cjs"
            return name, ["node", "--check", name], "Node.js parsed it."
    if language is languages.GO and target.which("gofmt"):
        return "draft.go", ["gofmt", "-e", "-l", "draft.go"], "gofmt parsed it."
    if language is languages.JAVA and target.which("javac"):
        return "Draft.java", ["javac", "-proc:none", "-XDshould-stop.ifNoError=PARSE", "-XDshould-stop.ifError=PARSE", "Draft.java"], "The Java compiler parsed it."
    if language is languages.RUST and target.which("rustfmt"):
        return "draft.rs", ["rustfmt", "--edition", "2021", "--emit", "stdout", "draft.rs"], "rustfmt parsed it."
    if language is languages.PHP and target.which("php"):
        return "draft.php", ["php", "-l", "draft.php"], "PHP parsed it."
    if language is languages.RUBY and target.which("ruby"):
        return "draft.rb", ["ruby", "-c", "draft.rb"], "Ruby parsed it."
    return None


def _unbalanced(text: str) -> int:
    bare = STRIP.sub("", text)
    return sum(abs(bare.count(a) - bare.count(b)) for a, b in ("()", "[]", "{}"))


CALLABLE = "Other code can still call it"
SAFE = "No unexpected calls"
REPLACED = "RSA and ECC no longer protect new data"
SETTING = "The setting turns on post-quantum protection"
BUILD = "Build files only gain known crypto libraries"


def syntax_name(path: str) -> str:
    language = languages.of(path)
    return "It is a valid file" if language is languages.CONFIG else f"It is valid {language.name}"


def check_syntax(path: str, before: str, after: str) -> Check:
    language = languages.of(path)
    name = syntax_name(path)
    if not after.strip():
        return Check(name, False, "The draft is empty.")
    suffix = PurePosixPath(path).suffix.lower()
    try:
        if suffix == ".json":
            json.loads(after)
        elif suffix == ".toml":
            tomllib.loads(after)
        elif suffix in (".xml", ".csproj"):
            ElementTree.fromstring(after)
        if suffix in (".json", ".toml", ".xml", ".csproj"):
            return Check(name, True, "Parsed without errors.")
    except (ValueError, ElementTree.ParseError) as error:
        return Check(name, False, str(error))
    tool = _parser(language, suffix, after)
    if tool:
        with tempfile.TemporaryDirectory(prefix="pqshift-", ignore_cleanup_errors=True) as folder:
            file, command, proof = tool
            (Path(folder) / file).write_bytes(after.encode("utf-8"))
            try:
                code, output = _run([target.which(command[0]) or command[0], *command[1:]], folder)
                if not (language is languages.NODE and suffix in (".ts", ".mts", ".cts") and code == 42):
                    return Check(name, code == 0, proof if code == 0 else output[-1500:])
            except (OSError, subprocess.TimeoutExpired):
                pass
    if _unbalanced(after) > _unbalanced(before):
        return Check(name, False, "The brackets do not match.")
    return Check(name, True, "The brackets match. It has not been compiled, so compile it before release.")


def _public(language: languages.Language, text: str) -> dict[str, set[str]]:
    """Names other files can use, with their parameters written without spaces."""
    if language in (languages.PHP, languages.RUBY):
        text = _strip_comments(text)
    else:
        text = re.sub(r"/\*.*?\*/|(?<!:)//[^\n]*", lambda m: "\n" * m[0].count("\n"), text, flags=re.S)
    found: dict[str, set[str]] = {}
    for match in re.finditer(language.public, text, re.M) if language.public else []:
        if codeview.COMMENT_LINE.match(match[0].lstrip("\n")):
            continue
        name = next(group for group in match.groups() if group)
        end, depth = match.end(), 0
        opened = text.find("(", match.start(match.lastindex))
        parameters = ""
        gap = text[match.end(match.lastindex) : opened] if opened != -1 else ""
        if opened != -1 and not any(ch in gap for ch in "{};=") and "\n\n" not in gap:
            for end in range(opened, min(len(text), opened + 4000)):
                depth += {"(": 1, ")": -1}.get(text[end], 0)
                if depth == 0:
                    parameters = re.sub(r"//[^\n]*|\s+|,(?=\s*\))", "", text[opened : end + 1])
                    break
        found.setdefault(name, set()).add(parameters)
    return found


def check_interface(path: str, before: str, after: str) -> Check:
    name = CALLABLE
    language = languages.of(path)
    old, new = _public(language, before), _public(language, after)
    gone = [key for key in old if key not in new]
    changed = [key for key in old if key in new and not old[key] <= new[key]]
    if gone or changed:
        return Check(name, False, "; ".join(filter(None, (
            "Removed: " + ", ".join(gone) if gone else "", "Changed parameters: " + ", ".join(changed) if changed else "",
        ))))
    return Check(name, True, f"All {len(old)} public names keep the same parameters.")


def check_safe(path: str, before: str, after: str) -> Check:
    name = SAFE
    pattern = languages.of(path).risky
    if not pattern:
        return Check(name, True, "Nothing to compare.")
    clean_before = _strip_comments(before, path)
    clean_after = _strip_comments(after, path)
    known = Counter(" ".join(m[0].split()) for m in re.finditer(pattern, clean_before, re.M))
    added = []
    for match in re.finditer(pattern, clean_after, re.M):
        token = " ".join(match[0].split())
        if known[token] > 0:
            known[token] -= 1
        else:
            added.append(match)
    if added:
        return Check(name, False, "; ".join(f"adds {m[0].strip()[:80]} on line {clean_after.count(chr(10), 0, m.start()) + 1}" for m in added[:5]))
    return Check(name, True, "It adds no calls that run programs, load code or open files.")


def check_replacement(site: Site, after: str) -> Check:
    """The approved algorithms must be in real code, and old ones may only read old records."""
    name = REPLACED
    code = _strip_comments(after, site.path)
    problems = []
    if site.harvestable and not KEM.search(code):
        problems.append("the code never uses ML-KEM")
    if codeview.SIGNS in site.roles and not DSA.search(code):
        problems.append("the code never uses ML-DSA")
    if weak := WEAKER.search(code):
        problems.append(f"{weak[0]} is weaker than the approved sizes")
    lines = after.splitlines()
    clean_lines = code.splitlines()
    for number, clean_line in enumerate(clean_lines, 1):
        if (made := CREATES.search(clean_line)) and codeview.in_legacy(lines, number):
            problems.append(f"line {number} calls {made[0].rstrip('(,) ')} in legacy code, which may only decrypt or verify")
    if problems:
        return Check(name, False, "; ".join(problems))
    used = [label for label, pattern in (("ML-KEM", KEM), ("ML-DSA", DSA)) if pattern.search(code)]
    return Check(name, True, f"New data uses {' and '.join(used)}.")


def check_setting(site: Site, before: str, after: str) -> Check:
    name = SETTING
    if before.strip() == after.strip():
        return Check(name, False, "The draft changes nothing.")
    verdicts = platform.read_file(site.path, after)
    old = [r for r in verdicts if r.verdict == platform.OLD]
    if old:
        return Check(name, False, old[0].message)
    runtime_ok = ""
    if any(f.rule.startswith("runtime-") for f in site.findings):
        old_rules = {r.rule for r in platform.read_file(site.path, before) if r.verdict == platform.OLD}
        unresolved = [r for r in verdicts if r.verdict == platform.CHECK and r.rule in old_rules]
        if unresolved:
            return Check(name, False, unresolved[0].message)
        good = [r for r in verdicts if r.verdict == platform.OK]
        if not good:
            return Check(name, False, "The version is still not one that turns on hybrid key exchange.")
        runtime_ok = good[0].message
    try:
        left = scan_text(site.path, after)
    except ScanError as error:
        return Check(name, False, str(error))
    if left:
        return Check(name, False, "; ".join(f"line {f.line}: {f.message}" for f in left[:4]))
    if runtime_ok:
        return Check(name, True, runtime_ok)
    if rules.PQC_NAME.search(_strip_comments(after, site.path)) and not rules.PQC_NAME.search(_strip_comments(before, site.path)):
        return Check(name, True, "It now names a post-quantum algorithm.")
    return Check(name, True, "No findings left in this file.")


_PKG_ALLOWED_TOP = {"dependencies", "devDependencies", "peerDependencies", "optionalDependencies", "engines"}
_PKG_DEP_KEYS = ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies")
_PKG_UNSAFE_SPEC = re.compile(r"^(?:npm|file|git\+[\w-]+|git|https?|ftp|ssh|github|gitlab|bitbucket|workspace):|/|\$\(|[|;&`#]", re.I)
_PKG_SAFE_ENGINES = re.compile(r"^[\d.>=^~<| *x-]+$")


def _check_package_json_edit(edit: Edit) -> list[str]:
    try:
        old_data = json.loads(edit.before) if edit.before.strip() else {}
        new_data = json.loads(edit.after)
    except ValueError as error:
        return [f"{edit.path} is not valid JSON: {error}"]
    if not isinstance(old_data, dict) or not isinstance(new_data, dict):
        return [f"{edit.path} must contain a JSON object"]
    problems: list[str] = []
    for key in set(old_data) | set(new_data):
        if old_data.get(key) == new_data.get(key):
            continue
        if key not in _PKG_ALLOWED_TOP:
            problems.append(f"{edit.path} modifies disallowed section {key!r}")
    engines = new_data.get("engines")
    if engines != old_data.get("engines"):
        if engines is None:
            problems.append(f"{edit.path} removes engines constraint")
        elif not isinstance(engines, dict):
            problems.append(f"{edit.path} has invalid engines block")
        else:
            for k, v in engines.items():
                if k not in ("node", "npm", "yarn", "pnpm") or not isinstance(v, str) or not _PKG_SAFE_ENGINES.match(v):
                    problems.append(f"{edit.path} has unsafe engine constraint {k!r}")
    for section in _PKG_DEP_KEYS:
        old_deps = old_data.get(section) or {}
        new_deps = new_data.get(section)
        if new_deps is None:
            continue
        if not isinstance(old_deps, dict) or not isinstance(new_deps, dict):
            problems.append(f"{edit.path} has invalid {section}")
            continue
        for pkg, spec in new_deps.items():
            if old_deps.get(pkg) == spec:
                continue
            if not isinstance(pkg, str) or not isinstance(spec, str):
                problems.append(f"{edit.path} has non-string dependency {pkg!r}")
                continue
            if pkg not in old_deps and not CRYPTO_LIBRARY.search(json.dumps(pkg)):
                problems.append(f"{edit.path} gains `{pkg}: {spec}`")
                continue
            if _PKG_UNSAFE_SPEC.search(spec.strip()):
                problems.append(f"{edit.path} has unsafe version specifier for {pkg!r}")
    return problems


def check_build_files(edits: list[Edit]) -> Check:
    """A build file can pull in any code, so only version changes and known crypto libraries pass."""
    name = BUILD

    def shape(line: str) -> str:
        return re.sub(r"[\d.,\s\"'v]+", "", line)

    problems = []
    for edit in edits:
        if PurePosixPath(edit.path).name.lower() == "package.json":
            problems.extend(_check_package_json_edit(edit))
            continue
        old = [line.strip() for line in edit.before.splitlines()]
        shapes = {shape(line) for line in old}
        for line in (line.strip() for line in edit.after.splitlines()):
            if line in old:
                continue
            no_comment = _strip_comments(line, edit.path).strip()
            unsafe_target = _SAFE_NODE_ENGINES.sub("", no_comment)
            new_unsafe = bool(BUILD_UNSAFE.search(unsafe_target))
            if not new_unsafe and (LAYOUT.match(line) or CRYPTO_LIBRARY.search(no_comment) or shape(line) in shapes):
                continue
            problems.append(f"{edit.path} gains `{line[:100]}`")
    if problems:
        return Check(name, False, "; ".join(problems[:5]))
    return Check(name, True, "Changed: " + ", ".join(edit.path for edit in edits) + ".")
