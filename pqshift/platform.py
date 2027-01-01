"""Finds out whether a project's connections are post-quantum yet.

Most bank projects never touch RSA themselves. Their exposure is TLS, and the version of the
language or operating system decides that. These files say which version is in use.
"""

import json
import re
from dataclasses import dataclass, field
from pathlib import PurePosixPath

OLD, OK, CHECK = "old", "ok", "check"
RISK = "A quantum computer can read data that a person records today."


@dataclass
class Runtime:
    """One thing that decides how connections are protected, and the files that say so."""

    rule: str
    verdict: str
    message: str
    step: str
    places: list[tuple[str, int, str]] = field(default_factory=list)


NETWORK = re.compile(
    r"https?://|\blisten\s*\(|HttpClient|RestController|WebClient|\baxios\b|\bfetch\s*\(|requests\.|urllib|httpx|aiohttp|"
    r"\bflask\b|\bdjango\b|fastapi|\bexpress\b|net/http|URLSession|Retrofit|curl_|Guzzle|reqwest|hyper::|QNetwork|WebApplication|socket|kafka|redis|postgres|mysql|mongodb|\btls\b", re.I,
)


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", text)[:3])


def _node(version: tuple[int, ...]) -> str:
    major, minor = version[0], version[1] if len(version) > 1 else None
    if major >= 25 or (major == 24 and (minor is None or minor >= 5)) or (major == 22 and minor is not None and minor >= 20):
        return OK
    if major == 22 and minor is None:
        return CHECK
    return OLD


def _system(tag: str) -> str | None:
    """Does this image's operating system ship OpenSSL 3.5 or newer?"""
    if re.search(r"trixie|forky|resolute|questing", tag):
        return OK
    if re.search(r"bookworm|bullseye|buster|stretch|jammy|focal|noble|bionic|windowsservercore|nanoserver", tag):
        return OLD
    alpine = re.search(r"alpine-?(\d+)\.(\d+)", tag)
    if alpine:
        return OK if (int(alpine[1]), int(alpine[2])) >= (3, 22) else OLD
    return None


SYSTEM_STEP = "Use an image with OpenSSL 3.5 or newer. Examples are Debian trixie, Alpine 3.22 and Ubuntu 26.04."
END_OF_LIFE = {"python": (3, 9), "php": (8, 1), "ruby": (3, 2)}  # older images stopped being rebuilt on a newer system


def _split_image(image: str) -> tuple[str, str]:
    base_part = image.split("@")[0]
    if ":" in base_part.rsplit("/", 1)[-1]:
        name, _, tag = base_part.partition(":")
    else:
        name, tag = base_part, ""
    if "/" in tag:  # registry.example:5000/node:20
        name, _, tag = base_part.rpartition(":")
    return name.lower(), tag.lower()


def _image(name: str, tag: str) -> tuple[str, str, str, str] | None:
    """Judge a base image: (rule, verdict, what it is, step)."""
    base = name.rsplit("/", 1)[-1]
    version = _version(tag)
    sys_verdict = _system(tag)
    if base == "node":
        lead = re.match(r"v?(\d+(?:\.\d+)*)(?:-|$)", tag)
        if not lead:
            return "runtime-node", CHECK, f"Node.js ({tag or 'untagged'}) possibly does not contain OpenSSL 3.5.", NODE_STEP
        node_ver = _version(lead[1])
        return "runtime-node", _node(node_ver), f"Node.js {node_ver[0]}", "Use Node.js 24.5 or newer. It contains OpenSSL 3.5, which starts hybrid key exchange."
    if base in ("openjdk", "eclipse-temurin", "amazoncorretto", "maven", "gradle", "java", "sapmachine", "liberica-openjdk-alpine") or "openjdk" in base:
        found = re.search(r"(?:jdk-?|jre-?|java-?|temurin-?|corretto-?|openjdk-?)(\d+)", tag if base in ("maven", "gradle") else f"{base}-{tag}")
        found = found or (re.match(r"(\d+)", tag) if base not in ("maven", "gradle") else None)
        if found:
            return "runtime-java", OK if int(found[1]) >= 27 else OLD, f"Java {found[1]}", JAVA_STEP
    if "dotnet" in name and version and base in ("aspnet", "runtime", "runtime-deps", "sdk"):
        verdict = sys_verdict or OLD  # the default images are still on systems with OpenSSL 3.0
        return "runtime-dotnet", verdict, f".NET {version[0]} on the image's own Linux", ".NET uses the system's OpenSSL. " + SYSTEM_STEP
    if base in END_OF_LIFE:
        lead = re.match(r"v?(\d+(?:\.\d+)*)(?:-|$)", tag)
        lang_ver = _version(lead[1]) if lead else ()
        if sys_verdict:
            verdict = sys_verdict
        elif len(lang_ver) >= 2 and lang_ver < END_OF_LIFE[base]:
            verdict = OLD
        else:
            verdict = CHECK
        label = f"{base} {tag}".strip()
        what = label if verdict != CHECK else f"{label} possibly contains an older OpenSSL. Run `openssl version` in the image."
        return f"runtime-{base}", verdict, what, f"{base.capitalize() if base != 'php' else 'PHP'} uses the image's OpenSSL. " + SYSTEM_STEP
    if base in ("ubuntu", "debian", "alpine"):
        lead = re.match(r"v?(\d+(?:\.\d+)*)(?:-|$)", tag)
        os_ver = _version(lead[1]) if lead else ()
        min_len = 1 if base == "debian" else 2
        known = {"ubuntu": lambda v: v >= (25, 10), "debian": lambda v: v >= (13,), "alpine": lambda v: v >= (3, 22)}[base]
        if sys_verdict:
            verdict = sys_verdict
        elif len(os_ver) >= min_len:
            verdict = OK if known(os_ver) else OLD
        else:
            verdict = CHECK
        label = f"{base} {tag}".strip()
        what = label if verdict != CHECK else f"{label} does not have a fixed version. Make sure that it contains OpenSSL 3.5 or newer."
        return "runtime-system", verdict, what, SYSTEM_STEP
    if base in ("nginx", "httpd", "haproxy"):
        lead = re.match(r"v?(\d+(?:\.\d+)*)(?:-|$)", tag)
        proxy_ver = _version(lead[1]) if lead else ()
        if sys_verdict:
            verdict = sys_verdict
        elif base == "nginx" and len(proxy_ver) >= 2 and proxy_ver < (1, 27):
            verdict = OLD
        else:
            verdict = CHECK
        label = f"{base} {tag}".strip()
        what = label if verdict != CHECK else f"{label} possibly contains an older OpenSSL. Run `openssl version` in the image."
        return "runtime-proxy", verdict, what, SYSTEM_STEP
    return None


JAVA_STEP = (
    "Use Java 27 or newer, which starts hybrid key exchange automatically. "
    "For an older release, use a proxy with OpenSSL 3.5 or the TLS provider of Bouncy Castle."
)


_STR_OR_COMMENT = re.compile(
    r'("(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`(?:\\.|[^`\\])*`)|'
    r'(/\*[\s\S]*?\*/|(?<!:)//[^\n]*)'
)


def _strip_comments(text: str, xml: bool = False) -> str:
    """Blank out comments while keeping line numbers intact."""
    if xml:
        return re.sub(r"<!--.*?-->", lambda m: "\n" * m[0].count("\n"), text, flags=re.S)
    return _STR_OR_COMMENT.sub(lambda m: m[1] if m[1] is not None else "\n" * m[2].count("\n"), text)


def read_file(path: str, text: str) -> list[Runtime]:
    """Return what one version file says. Files that say nothing return an empty list."""
    name = PurePosixPath(path).name
    lines = text.splitlines()

    def at(pattern: str, source_lines: list[str] = lines) -> list[tuple[int, re.Match]]:
        return [(n, m) for n, line in enumerate(source_lines, 1) if (m := re.search(pattern, line))]

    def result(rule, verdict, what, step, line):
        if verdict == OLD:
            message = f"{what} makes connections without post-quantum protection. {RISK}"
        elif verdict == OK:
            message = f"{what} starts hybrid post-quantum connections."
        else:
            message = what
        return [Runtime(rule, verdict, message, step, [(path, line, lines[line - 1].strip() if lines else "")])]

    if name == "go.mod":
        for line, match in at(r"^go\s+(\d+)\.(\d+)"):
            new = (int(match[1]), int(match[2])) >= (1, 24)
            what = f"Go {match[1]}.{match[2]}" if new else f"The line `{match[0]}` stops hybrid key exchange, also with a newer Go. It"
            return result("runtime-go", OK if new else OLD, what, "Change the go line in go.mod to 1.24 or newer. Then build the program again.", line)
    if name.lower().startswith(("dockerfile", "containerfile")) or name.lower().endswith(".dockerfile"):
        return _dockerfile(at, result)
    if re.fullmatch(r"(?:docker-)?compose\.ya?ml", name, re.I):
        return _compose(at, result)
    if name in (".nvmrc", ".node-version"):
        for line, match in at(r"^v?(\d+(?:\.\d+)*)"):
            return result("runtime-node", _node(_version(match[1])), f"Node.js {match[1]}", NODE_STEP, line)
    if name == "package.json":
        return _package_json(text, result, at)
    if name == "pom.xml":
        clean_lines = _strip_comments(text, xml=True).splitlines()
        matches = at(r"<(?:java\.version|maven\.compiler\.(?:release|target|source)|release|jdk\.version)>\s*(?:1\.)?(\d+)", clean_lines)
        if matches:
            line, match = min(matches, key=lambda item: int(item[1][1]))
            return result("runtime-java", OK if int(match[1]) >= 27 else OLD, f"Java {match[1]}", JAVA_STEP, line)
        return result("runtime-java", CHECK, "The project uses Java, but this file does not give the version.", JAVA_STEP, 1)
    if re.fullmatch(r"build\.gradle(\.kts)?", name):
        clean_text = _strip_comments(text, xml=False)
        if "com.android" in clean_text or "applicationId" in clean_text:
            return result("runtime-android", CHECK, "An Android app uses the TLS of the phone or of its HTTP library.",
                          "Install the newest HTTP library. Then do a test of the app with a server that has X25519MLKEM768.", 1)
        matches = at(
            r"(?:VERSION_(?:1_)?|JavaLanguageVersion\.of\(|jvmToolchain\(|(?:source|target)Compatibility\s*=?\s*['\"]?(?:1\.)?)(\d+)",
            clean_text.splitlines(),
        )
        if matches:
            line, match = min(matches, key=lambda item: int(item[1][1]))
            return result("runtime-java", OK if int(match[1]) >= 27 else OLD, f"Java {match[1]}", JAVA_STEP, line)
        if re.search(r"\bjava\b|kotlin|spring", clean_text):
            return result("runtime-java", CHECK, "The project uses Java, but this file does not give the version.", JAVA_STEP, 1)
    if name.endswith((".csproj", ".vbproj", ".fsproj")) or name == "Directory.Build.props":
        for line, match in at(r"<TargetFrameworks?>\s*([^<]+)"):
            newest = max((_version(part) for part in re.findall(r"net(?:coreapp|standard)?(\d+(?:\.\d+)?)", match[1])), default=(0,))
            modern = 10 <= newest[0] < 40
            what = f"The project uses {match[1].strip()}. " + ("The operating system controls the protection of connections." if modern else "Only .NET 10 or newer has the new algorithms.")
            return result("runtime-dotnet", CHECK if modern else OLD, what if modern else f"{match[1].strip()}", DOTNET_STEP, line)
    if name == "Cargo.lock":
        rustls_entries = list(re.finditer(r'name = "rustls"\s+version = "([^"]+)"', text))
        if rustls_entries:
            old_entries = [m for m in rustls_entries if _version(m[1]) < (0, 23, 27)]
            chosen = old_entries[0] if old_entries else rustls_entries[0]
            line = text.count("\n", 0, chosen.start(1)) + 1
            return result("runtime-rust", OLD if old_entries else OK, f"rustls {chosen[1]}",
                          "Use rustls 0.23.27 or newer with the aws-lc-rs provider.", line)
        if re.search(r'name = "(?:native-tls|openssl)"', text):
            return result("runtime-rust", CHECK, "The project uses the OpenSSL of the computer.", SYSTEM_STEP, 1)
    if name == "Cargo.toml" and re.search(r"reqwest|hyper|rustls|axum|actix|native-tls", text):
        return result("runtime-rust", CHECK, "The project uses a Rust TLS library, but this file does not give a fixed version.", "Use rustls 0.23.27 or newer with the aws-lc-rs provider.", 1)
    if name in ("pyproject.toml", "setup.py", "requirements.txt", ".python-version", "Pipfile"):
        return result("runtime-python", CHECK, "Python uses its own OpenSSL. The protection is different for each version.", PYTHON_STEP, 1)
    if name == "composer.json":
        return result("runtime-php", CHECK, "PHP uses the OpenSSL of the server. The protection is different for each version.", "Run `php -r 'echo OPENSSL_VERSION_TEXT;'` on the server. The result must show 3.5 or newer.", 1)
    if name in ("Gemfile", ".ruby-version"):
        return result("runtime-ruby", CHECK, "Ruby uses the OpenSSL of the server. The protection is different for each version.", "Run `ruby -ropenssl -e 'puts OpenSSL::OPENSSL_LIBRARY_VERSION'` on the server. The result must show 3.5 or newer.", 1)
    if name in ("Package.swift", "Podfile") or name.endswith(".pbxproj"):
        return result("runtime-apple", CHECK, "An Apple app uses the TLS of the device.", "iOS 26 and macOS 26 have hybrid key exchange. Make sure that the server also has it.", 1)
    if name == "CMakeLists.txt" and re.search(r"OpenSSL|CURL|Qt\d|boost|gnutls|mbedtls", text, re.I):
        return result("runtime-c", CHECK, "The program uses a TLS library. The protection is different for each version.", "Build and release the program with OpenSSL 3.5 or newer.", 1)
    return []


NODE_STEP = "Use Node.js 24 or newer. It contains OpenSSL 3.5, which starts hybrid key exchange."
PYTHON_STEP = "Run `python -c \"import ssl; print(ssl.OPENSSL_VERSION)\"` on the server. The result must show 3.5 or newer."
DOTNET_STEP = "Use .NET 10 or newer. The system must be Windows 11 or Linux with OpenSSL 3.5."


def _node_clause(clause: str) -> str:
    """Evaluate one npm semver comparator set (e.g., '^20.0.0', '>=22 <24', '>=24 <24.5')."""
    if re.search(r"\bv?\d+(?:\.\d+)*\s+-\s+v?\d+(?:\.\d+)*\b", clause):
        return CHECK
    if re.fullmatch(r"v?(?:22|24)\.(?:x|\*)|[*x]", clause.strip(), re.I):
        return CHECK
    if re.fullmatch(r"v?(?:22|24)", clause.strip()):
        return CHECK
    comparators = re.findall(r"(<=?|>=?|~|\^|=)?\s*v?(\d+(?:\.[0-9]+)*)", clause)
    if not comparators:
        return CHECK
    lower_bound = None
    upper_old = False
    upper_spans_23_or_24 = False
    upper_reaches_safe_floor = False
    has_bounded_upper = False
    for op, raw in comparators:
        ver = _version(raw)
        if not ver:
            continue
        if op == "^":
            maj, minor = ver[0], ver[1] if len(ver) > 1 else 0
            if maj < 22 or maj == 23:
                return OLD
            if maj == 22:
                return OK if minor >= 20 else CHECK
            if maj == 24:
                return OK if minor >= 5 else CHECK
            return OK
        if op == "~":
            if len(ver) == 1 and ver[0] in (22, 24):
                return CHECK
            return _node(ver if len(ver) > 1 else (ver[0], 0))
        if op in ("<", "<="):
            has_bounded_upper = True
            normalized = (*ver[:3], *(0 for _ in range(3 - len(ver[:3]))))
            maj, minor = normalized[:2]
            safe_floor = (22, 20, 0)
            if normalized < safe_floor or (op == "<" and normalized == safe_floor):
                return OLD
            if normalized > safe_floor or (op == "<=" and normalized == safe_floor):
                upper_reaches_safe_floor = True
            if maj == 24 and ((op == "<" and minor <= 5) or (op == "<=" and minor < 5)):
                upper_old = True
                upper_spans_23_or_24 = True
            elif maj < 24 and op == "<":
                upper_old = True
                if (maj, minor) > (23, 0):
                    upper_spans_23_or_24 = True
            elif maj == 23 and op == "<=":
                upper_old = True
                upper_spans_23_or_24 = True
        else:
            v = _node(ver)
            if op == ">" and ver[0] < 25:
                v = CHECK
            normalized = (*ver[:3], *(0 for _ in range(3 - len(ver[:3]))))
            candidate = (normalized, op == ">")
            if lower_bound is None or candidate > lower_bound:
                lower_bound = candidate
    lower_verdict = None
    if lower_bound is not None:
        lower_verdict = _node(lower_bound[0])
        if lower_bound[1] and lower_verdict == OLD:
            lower_verdict = CHECK
    if upper_old and lower_verdict == OLD:
        if lower_bound and lower_bound[0] < (22, 20, 0) and upper_reaches_safe_floor:
            return CHECK
        return OLD
    if has_bounded_upper and upper_old and any(_version(raw)[0] >= 24 for op, raw in comparators if op not in ("<", "<=")):
        return OLD
    if has_bounded_upper and (lower_verdict != OK or upper_spans_23_or_24):
        return CHECK
    return lower_verdict or _node(_version(clause))


def _package_json(text: str, result, at) -> list[Runtime]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    packages = {k for key in ("dependencies", "devDependencies") if isinstance(data.get(key), dict) for k in data[key]}
    engines = data.get("engines")
    wanted = engines.get("node") if isinstance(engines, dict) else None
    if isinstance(wanted, str) and _version(wanted):
        line = next((n for n, _ in at(r'"node"\s*:')), 1)
        clauses = [c.strip() for c in wanted.split("||") if c.strip()]
        verdicts = [_node_clause(c) for c in clauses if _version(c)]
        if verdicts and len(clauses) == len(verdicts) and all(v == OK for v in verdicts):
            return result("runtime-node", OK, f"Node.js {wanted}", NODE_STEP, line)
        if verdicts and len(clauses) == len(verdicts) and all(v == OLD for v in verdicts):
            return result("runtime-node", OLD, f"Node.js {wanted}", NODE_STEP, line)
        return result("runtime-node", CHECK, f"The project can use Node.js {wanted}. Versions before 22.20 do not have post-quantum protection.", NODE_STEP, line)
    if not packages:
        return []
    return result("runtime-node", CHECK, "The project uses Node.js, but this file does not give the version.", 'Add "engines": {"node": ">=24.5"} to the file. Then use that version.', 1)


def _compose(at, result) -> list[Runtime]:
    found = []
    for line, match in at(r"^\s*(?:-\s*)?image\s*:\s*['\"]?([^'\"\s#]+)"):
        image = re.sub(r"\$\{?(\w+)(?::-([^}]*))?\}?", lambda m: m[2] or "", match[1])
        if not image or "$" in image:
            continue
        judged = _image(*_split_image(image))
        if not judged:
            continue
        rule, verdict, what, step = judged
        found += result(rule, verdict, f"The image runs {what}, which" if verdict == OLD else what, step, line)
    return found


def _dockerfile(at, result) -> list[Runtime]:
    arguments = {m[1]: m[2].strip("\"'") for _, m in at(r"^\s*ARG\s+(\w+)=(\S+)")}
    stages, last = {}, None
    for line, match in at(r"(?i)^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?"):
        image = re.sub(r"\$\{?(\w+)(?::-([^}]*))?\}?", lambda m: arguments.get(m[1], m[2] or ""), match[1])
        last = stages.get(image.lower(), (image, line))
        if match[2]:
            stages[match[2].lower()] = last
    if not last:
        return []
    image, line = last  # only the last stage is what runs
    judged = _image(*_split_image(image))
    if not judged:
        return []
    rule, verdict, what, step = judged
    return result(rule, verdict, f"The image runs {what}, which" if verdict == OLD else what, step, line)


def summarise(found: list[Runtime]) -> list[Runtime]:
    """Merge the same news from many files, and let a definite answer replace a "check this"."""
    merged: dict[tuple, Runtime] = {}
    for item in found:
        known = merged.setdefault((item.rule, item.verdict, item.message), Runtime(item.rule, item.verdict, item.message, item.step))
        known.places += item.places
    settled = {r.rule for r in merged.values() if r.verdict != CHECK}
    return [r for r in merged.values() if r.verdict != CHECK or r.rule not in settled]
