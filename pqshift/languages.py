"""What pqshift knows about each language: how to upgrade it, check it and test it."""

import json
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from pqshift import target


@dataclass(frozen=True)
class Language:
    name: str
    needs: str  # the shortest true answer to "what do I need to use the new algorithms?"
    api: str  # notes for Claude, so it doesn't have to remember an API that is only months old
    public: str = ""  # finds declarations that other files can call
    risky: str = ""  # calls that a cryptography change has no reason to add


_SHELL = r"\b(?:system|popen|proc_open|shell_exec|passthru|eval|exec)\s*\("

PYTHON = Language("Python", "the `cryptography` package, version 49 or newer", "")

NODE = Language(
    "JavaScript or TypeScript",
    "Node.js 24.7 or newer, or the `@noble/post-quantum` package",
    """\
Node.js 24.7+ has these in `node:crypto`:
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ml-kem-768')   // also 'ml-kem-1024'
  const { sharedKey, ciphertext } = crypto.encapsulate(publicKey)
  const sharedKey = crypto.decapsulate(privateKey, ciphertext)   // an altered ciphertext gives a different key, no error
  crypto.generateKeyPairSync('ml-dsa-65')                         // also 'ml-dsa-87'
  crypto.sign(null, data, privateKey); crypto.verify(null, data, publicKey, signature)   // the first argument is null
  crypto.hkdfSync('sha256', ikm, salt, info, 32) returns an ArrayBuffer
PEM export and import work as for other keys. If the project's Node version is older or the code runs in a browser, use
`@noble/post-quantum`: import { ml_kem768 } from '@noble/post-quantum/ml-kem.js'; import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'.
  ml_kem768.keygen() -> { publicKey, secretKey }; ml_kem768.encapsulate(publicKey) -> { cipherText, sharedSecret };
  ml_kem768.decapsulate(cipherText, secretKey); ml_dsa65.sign(message, secretKey); ml_dsa65.verify(signature, message, publicKey)""",
    r"^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function\*?|class|const|let|interface|type|enum)\s+(\w+)|\bexports\.(\w+)\s*=",
    r"child_process|\beval\b|\bFunction\s*\(|\bfs\.\w+\s*\(|\bfetch\s*\(|\bimport\s*\(|\brequire\(\s*[^'\"\s]|['\"](?:node:)?(?:fs|fs/promises|child_process|vm|net|http|https|dgram|worker_threads|module)['\"]|\bprocess\.(?:getBuiltinModule|binding|dlopen|mainModule)\b",
)

_JVM_API = """\
Java 24+ has both built in (JEP 496 and 497):
  KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair()             // also "ML-KEM-1024"
  KEM.Encapsulated e = KEM.getInstance("ML-KEM").newEncapsulator(publicKey).encapsulate();  // e.key(), e.encapsulation()
  SecretKey k = KEM.getInstance("ML-KEM").newDecapsulator(privateKey).decapsulate(encapsulation);
  KeyPairGenerator.getInstance("ML-DSA-65"); Signature.getInstance("ML-DSA")   // then initSign/update/sign, initVerify/update/verify
  KeyFactory.getInstance("ML-DSA") reads X509EncodedKeySpec and PKCS8EncodedKeySpec
On Java 21 to 23 use Bouncy Castle (org.bouncycastle:bcprov-jdk18on:1.87), register BouncyCastleProvider once and pass "BC" as \
the provider: the same algorithm names work. On Java 17 to 20 javax.crypto.KEM is missing unless the JDK was patched, so use \
Bouncy Castle's KEMGenerateSpec and KEMExtractSpec with KeyGenerator.getInstance("ML-KEM", "BC").
Java 25+ has HKDF as javax.crypto.KDF. Before that, use HMAC-SHA256 by hand (RFC 5869) or Bouncy Castle's HKDFBytesGenerator."""

JAVA = Language(
    "Java", "Java 24 or newer, or Bouncy Castle 1.87 on Java 17 or 21", _JVM_API,
    r"^\s*(?:public|protected)\s+[^=;{]*?\b(\w+)\s*\(|^\s*public\s+(?:\w+\s+)*(?:class|interface|enum|record)\s+(\w+)",
    r"Runtime\.getRuntime|ProcessBuilder|\bnew\s+(?:File|URL|Socket)\w*\s*\(|Class\.forName|Files\.\w+\s*\(",
)
KOTLIN = Language(
    "Kotlin", JAVA.needs, _JVM_API,
    r"^\s*(?!.*\b(?:private|internal)\b)(?:\w+\s+)*?(?:fun\s+(?:<[^>]*>\s*)?(?:\w+\.)?|class\s+|object\s+|interface\s+)(\w+)",
    JAVA.risky.replace(r"\bnew\s+", ""),
)
GO = Language(
    "Go", "Go 1.24 or newer for encryption, or Go 1.27 or newer for signatures",
    """\
Go 1.24+ has crypto/mlkem:
  dk, err := mlkem.GenerateKey768(); ek := dk.EncapsulationKey(); sharedKey, ciphertext := ek.Encapsulate()
  sharedKey, err := dk.Decapsulate(ciphertext)   // an altered ciphertext gives a different key, no error
  dk.Bytes() is a 64-byte seed, mlkem.NewDecapsulationKey768(seed), ek.Bytes(), mlkem.NewEncapsulationKey768(b). Also ...1024.
Go 1.24+ has crypto/hkdf: hkdf.Key(sha256.New, secret, salt, info string, 32) ([]byte, error)
Go 1.27+ has crypto/mldsa:
  sk, err := mldsa.GenerateKey(mldsa.MLDSA65()); sig, err := sk.Sign(nil, message, nil)   // message, not a digest
  err := mldsa.Verify(sk.PublicKey(), message, sig, nil); mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
  mldsa.NewPublicKey(mldsa.MLDSA65(), encoded); sk.Bytes() is the 32-byte seed
On older Go use github.com/cloudflare/circl/sign/mldsa/mldsa65. Raise the go line in go.mod if you use a newer package.""",
    r"^func\s+(?:\([^)]*\)\s*)?([A-Z]\w*)|^type\s+([A-Z]\w*)|^(?:var|const)\s+([A-Z]\w*)",
    r"\"os/exec\"|\"unsafe\"|\"net/http\"|\"plugin\"|\bos\.\w+\s*\(",
)
CSHARP = Language(
    "C#", ".NET 10 or newer, on Windows 11 or a Linux with OpenSSL 3.5",
    """\
.NET 10+ has these in System.Security.Cryptography. They need Windows 11 or OpenSSL 3.5, so check MLKem.IsSupported:
  using MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);   // also MLKem1024
  key.Encapsulate(out byte[] ciphertext, out byte[] sharedSecret);  byte[] s = key.Decapsulate(ciphertext);
  key.ExportSubjectPublicKeyInfoPem(), key.ExportPkcs8PrivateKeyPem(), MLKem.ImportFromPem(pem)
  using MLDsa sk = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);     // also MLDsa87
  byte[] sig = sk.SignData(data);  bool ok = pk.VerifyData(data, sig);  MLDsa.ImportFromPem(pem)
  HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, info); new AesGcm(key, 16)
Some members carry the experimental warning SYSLIB5006. On older .NET use BouncyCastle.Cryptography 2.6 or newer.""",
    r"^\s*(?:public|protected)\s+[^=;{]*?\b(\w+)\s*\(|^\s*public\s+(?:\w+\s+)*(?:class|interface|enum|record|struct)\s+(\w+)",
    r"Process\.Start|\bFile\.\w+\s*\(|new\s+HttpClient|DllImport|Assembly\.Load",
)
PHP = Language(
    "PHP", "a PHP extension such as `paragonie/ext-pqcrypto`",
    """\
PHP core has no ML-KEM call yet. The usual choices are the extension paragonie/ext-pqcrypto or a small service next to PHP that \
does the ML-KEM or ML-DSA step. If you aren't certain of a class or function name, put it behind one small interface in this file \
and say so in look_closely_at.""",
    r"^\s*(?:(?:public|static|final|abstract)\s+)*function\s+&?(\w+)|^\s*(?:final\s+|abstract\s+)?(?:class|interface|trait)\s+(\w+)",
    _SHELL + r"|\bfile_(?:get|put)_contents\s*\(|\bcurl_\w+\s*\(|\bunserialize\s*\(|\binclude|\brequire",
)
RUBY = Language(
    "Ruby", "the `openssl` gem with OpenSSL 3.5, or the `pq_crypto` gem",
    """\
With OpenSSL 3.5 the openssl gem can generate keys by name: OpenSSL::PKey.generate_key("ML-DSA-65"), key.sign(nil, data) and \
key.verify(nil, signature, data). For ML-KEM the pq_crypto gem offers key generation, encapsulate and decapsulate. If you aren't certain \
of a method, put it behind one small method and say so in look_closely_at.""",
    r"^\s*def\s+((?:self\.)?\w+[?!=]?)|^\s*(?:class|module)\s+(\w+)",
    r"\b(?:system|exec|eval|spawn|popen)\b|`|\bFile\.\w+|Net::HTTP|\bMarshal\.load",
)
RUST = Language(
    "Rust", "the `ml-kem` and `ml-dsa` crates from RustCrypto, or `aws-lc-rs`",
    """\
RustCrypto has the crates ml-kem 0.3 and ml-dsa 0.1. aws-lc-rs has kem::{DecapsulationKey, EncapsulationKey, ML_KEM_768} in its \
stable API, with encapsulate() returning (ciphertext, shared_secret). Prefer whichever the project already depends on. If you aren't certain \
of a call, say so in look_closely_at. Use the hkdf and aes-gcm crates for the rest.""",
    r"^\s*pub(?:\([^)]*\))?\s+(?:async\s+|const\s+|unsafe\s+)*(?:fn|struct|enum|trait|type|const|static)\s+(\w+)",
    r"\bunsafe\b|std::process|std::fs|std::net|Command::new",
)
SWIFT = Language(
    "Swift", "CryptoKit on iOS 26 or macOS 26",
    """\
CryptoKit on iOS 26 and macOS 26 has MLKEM768.PrivateKey(), publicKey.encapsulate() returning sharedSecret and encapsulated, \
privateKey.decapsulate(_:), MLDSA65.PrivateKey(), signature(for:) and publicKey.isValidSignature(_:for:). Keep an #available check for \
older systems, or use swift-crypto. HPKE with X-Wing is also available for encrypting to a public key.""",
    r"^\s*(?:(?:public|open|static|class|final|override)\s+)*(?:func|struct|class|enum|protocol)\s+(\w+)",
    r"\bProcess\s*\(|URLSession|FileManager",
)
C = Language(
    "C or C++", "OpenSSL 3.5 or newer",
    """\
OpenSSL 3.5+ has both in the EVP API:
  EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");   // also "ML-KEM-1024", "ML-DSA-65", "ML-DSA-87"
  EVP_PKEY_encapsulate_init(ctx, NULL); EVP_PKEY_encapsulate(ctx, ct, &ctlen, secret, &secretlen);
  EVP_PKEY_decapsulate_init(ctx, NULL); EVP_PKEY_decapsulate(ctx, secret, &secretlen, ct, ctlen);
  ML-DSA signs whole messages: EVP_DigestSignInit_ex(mctx, NULL, NULL, NULL, NULL, key, NULL), then EVP_DigestSign.
Check every return value, free everything you allocate, and clear shared secrets with OPENSSL_cleanse.""",
    r"^(?!\s*(?:static|return|else|if|for|while|switch)\b)[\w:<>*&~ ]+?\b([\w:~]+)\s*\([^;{}]*(?:$|\)\s*\{)",
    r"\b(?:system|popen|exec[lv]\w*|strcpy|strcat|sprintf|gets)\s*\(",
)
CONFIG = Language(
    "Settings", "",
    """\
This is a settings or build file, not program code. Make the smallest edit that turns on post-quantum protection:
- go.mod: `go 1.24` or newer turns on the hybrid key exchange X25519MLKEM768 for all TLS connections.
- Docker images: node 24 or newer, Java 27 or newer, or an operating system with OpenSSL 3.5 or newer: Debian trixie, Alpine 3.22+, \
Ubuntu 26.04. Keep the same variant (slim, alpine) when it exists.
- Java build files: only Java 27+ turns on hybrid TLS by itself.
- nginx with OpenSSL 3.5: `ssl_protocols TLSv1.3 TLSv1.2;` and `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`. HAProxy: `curves` on the \
bind line. Keep a classical group in the list so older clients can still connect.
- Terraform and cloud key services: AWS KMS has ML_DSA_65 key specs. A new key has a new id, so never edit a live key in place.
Keep everything else byte for byte.""",
    risky=r"^\s*(?:RUN|ADD|COPY|CMD|ENTRYPOINT|USER|ENV|ONBUILD|SHELL|HEALTHCHECK)\b.*|\bcurl\b.*|\bwget\b.*|\"(?:(?:pre|post)\w+|install|prepare)\"\s*:.*",
)

BY_SUFFIX = {
    ".py": PYTHON, ".js": NODE, ".jsx": NODE, ".mjs": NODE, ".cjs": NODE, ".ts": NODE, ".tsx": NODE, ".mts": NODE, ".cts": NODE,
    ".java": JAVA, ".kt": KOTLIN, ".kts": KOTLIN, ".go": GO, ".cs": CSHARP, ".php": PHP, ".rb": RUBY, ".rs": RUST, ".swift": SWIFT,
    ".c": C, ".h": C, ".cc": C, ".cpp": C, ".cxx": C, ".hpp": C, ".scala": Language("Scala", JAVA.needs, _JVM_API, KOTLIN.public.replace("fun", "def")),
}
CONFIG_SUFFIXES = {".conf", ".yml", ".yaml", ".toml", ".tf", ".json", ".xml", ".cfg", ".ini", ".properties", ".mod", ".csproj", ".gradle"}
CONFIG_NAMES = {"dockerfile", "containerfile", "go.mod", ".nvmrc", ".node-version", "gemfile", "sshd_config", "caddyfile"}
BUILD_FILES = re.compile(
    r"(?:^|/)(?:pom\.xml|(?:build|settings)\.gradle(?:\.kts)?|libs\.versions\.toml|package\.json|go\.mod|Cargo\.toml|[^/]+\.csproj|"
    r"Directory\.Packages\.props|composer\.json|Gemfile|[^/]+\.gemspec|requirements[^/]*\.txt|pyproject\.toml|Package\.swift|CMakeLists\.txt)$"
)


def of(path: str) -> Language | None:
    """Return the language of a file, or None if pqshift can't draft a change to it."""
    name = PurePosixPath(path).name.lower()
    if name in CONFIG_NAMES or name.startswith(("dockerfile.", "dockerfile-", "containerfile.", "containerfile-")) or name.endswith(".dockerfile") or BUILD_FILES.search(path):
        return CONFIG
    suffix = PurePosixPath(path).suffix.lower()
    return BY_SUFFIX.get(suffix) or (CONFIG if suffix in CONFIG_SUFFIXES else None)


def build_files(root: Path, path: str) -> list[str]:
    """Return the build files that apply to a source file, nearest first."""
    found, folder = [], PurePosixPath(path).parent
    while True:
        here = root / folder
        for item in sorted(here.iterdir()) if here.is_dir() else []:
            relative = (folder / item.name).as_posix()
            if item.is_file() and BUILD_FILES.search(relative) and relative != path:
                found.append(relative)
        if folder == folder.parent or str(folder) == ".":
            break
        folder = folder.parent
    catalog = "gradle/libs.versions.toml"
    if (root / catalog).is_file() and catalog not in found:
        found.append(catalog)
    return found


def test_command(root: Path, path: str) -> tuple[str, list[str]] | None:
    """Guess how to test the part of the project a file belongs to: (folder, command)."""
    folder = PurePosixPath(path).parent
    while True:
        here = root / folder
        if here.is_dir() and (command := _command(here, root)):
            return folder.as_posix(), command
        if str(folder) in (".", "/"):
            return None
        folder = folder.parent


def _command(here: Path, root: Path) -> list[str] | None:
    package = here / "package.json"
    if package.is_file():
        try:
            scripts = json.loads(package.read_text(encoding="utf-8")).get("scripts")
            script = scripts.get("test", "") if isinstance(scripts, dict) else ""
        except (ValueError, AttributeError, OSError):
            script = ""
        if isinstance(script, str) and script and "no test specified" not in script:
            return [target.which("npm") or "npm", "test"]
    if (here / "go.mod").is_file():
        return ["go", "test", "./..."]
    if (here / "Cargo.toml").is_file():
        return ["cargo", "test", "--quiet"]
    for wrapper, build in (("gradlew.bat" if sys.platform == "win32" else "gradlew", "gradle"), ("mvnw.cmd" if sys.platform == "win32" else "mvnw", "maven")):
        if (here / wrapper).is_file():
            return [str(Path(".") / wrapper), "test"] if build == "gradle" else [str(Path(".") / wrapper), "-q", "test"]
    if (here / "pom.xml").is_file() and target.which("mvn"):
        return [target.which("mvn"), "-q", "test"]
    if any(here.glob("*.sln")) or any(here.glob("*.slnx")) or any(here.glob("*Test*.csproj")):
        return ["dotnet", "test", "--nologo"]
    if (here / "manage.py").is_file():
        return [_python(here, root), "manage.py", "test"]
    if any((here / name).exists() for name in ("pytest.ini", "conftest.py", "tests", "tox.ini")) and any(here.glob("**/test_*.py")):
        return [_python(here, root), "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider"]
    if (here / "phpunit.xml").is_file() or (here / "phpunit.xml.dist").is_file():
        return ["php", "vendor/bin/phpunit"]
    if (here / "Gemfile").is_file():
        return ["bundle", "exec", "rspec" if (here / "spec").is_dir() else "rake", *([] if (here / "spec").is_dir() else ["test"])]
    return None


def _python(here: Path, root: Path) -> str:
    folder = here
    while True:
        for candidate in (".venv/Scripts/python.exe", ".venv/bin/python", "venv/Scripts/python.exe", "venv/bin/python"):
            if (folder / candidate).is_file():
                return str(folder / candidate)
        if folder == root or folder == folder.parent:
            break
        folder = folder.parent
    return sys.executable
