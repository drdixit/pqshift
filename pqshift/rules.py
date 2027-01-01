"""Corrects and completes what qScan reports, and says who can act on each finding.

qScan is broad, but on real bank projects it has some gaps: it reads "ML-DSA" as the old DSA,
calls every RSA key an encryption key, and doesn't know that some fixes belong to
Apple, a browser or a certificate authority rather than to the project.
"""

import re

ENCRYPTS, AGREES, SIGNS = "encryption", "key agreement", "signature"
FIX, SETTING, KEY, WAIT = "Fix in code", "Change a setting", "Replace a saved key", "Wait for others"
NONE = "No change needed"

PQC_NAME = re.compile(
    r"\b(?:X25519|SecP256r1|SecP384r1|P256|x25519_?)?(?:ML[-_]?KEM[-_]?(?:512|768|1024)?|ML[-_]?DSA(?:[-_]?(?:44|65|87))?|"
    r"SLH[-_]?DSA|Kyber[-_]?(?:512|768|1024)|CRYSTALS[-_ ](?:Kyber|Dilithium)|Dilithium[-_]?[235]|SPHINCS|Falcon[-_]?(?:512|1024)|sntrup761)(?:(?<=\d)(?!\d)|\b|(?=_))",
    re.IGNORECASE,
)
PQC_CLUES = ("kem", "dsa", "kyber", "dilithium", "sphincs", "falcon", "sntrup")  # a quick test before the slow one
COMMENT = re.compile(r"^\s*(?://|/\*|#(?!include|\[|!|if|define)|--\s|<!--)")

# Real security problems, but not ones a quantum computer causes. They are counted, not ranked.
OTHER_PROBLEMS = re.compile(
    r"^(?:tls-reject-unauthorized|.*-verify-none|.*-insecure-skip-verify|.*-cert-validation|.*-hostname-verification-disabled|"
    r".*accept-invalid-certs|.*rustls-dangerous|python-tls-reject|weak-hash.*|db-weak-sslmode|tls-weak-cipher|sc-docker-content-trust|stateful-hbs.*)$"
)

WAITING = [
    (r"^webauthn-", "First, browsers, phones and security keys must have post-quantum passkeys."),
    (r"^(?:codesign-|ci-codesign|ci-jarsigner)", "Apple, Google, Microsoft or the package host controls app signatures."),
    (r"^(?:ci-|sc-|cicd-)", "First, the signature tool for the build must have ML-DSA."),
    (r"^(?:pem-cert|cert-signature|k8s-certmanager|spire-|mesh-|vault-pki|cfn-acm|java-x509|keystore-)",
     "First, certificate authorities and all users of these certificates must have ML-DSA."),
    (r"^(?:dnssec-|dkim-)", "First, mail and domain name providers must have post-quantum keys."),
    (r"^ssh-", "OpenSSH has a hybrid key exchange for connections. It does not have post-quantum login keys."),
    (r"^(?:secp256k1-|sol-|cairo-)", "The blockchain controls this algorithm. First, the blockchain must change."),
    (r"^jwk-", "First, all users of this public key must have ML-DSA."),
    (r"^pem-(?:public-key|pgp-message)", "The owner of this public key must make a new key."),
]
SETTINGS = re.compile(
    r"^(?:runtime-|proxy-|tls-|mq-|net-|tf-|cfn-|bicep-|cloudformation-|ansible-|pulumi-|vault-|k8s-|db-|secrets-|grpc-|.*-tls-legacy-version)"
)
SAVED_KEY = re.compile(r"^(?:pem-.*private-key|age-secret-key)$")

# A generated key says nothing about its job. The code around it does.
AMBIGUOUS = re.compile(r"(?:keygen|java-rsa|java-ec|csharp-rsa|csharp-ec|c-evp|kms|keyvault|jwk-|-key$|elliptic-ec|rust-rsa|rust-openssl|ruby-rsa|ruby-ec|swift-sec|node-rsa)")
SIGN_HINT = re.compile(
    r"with(?:RSA|ECDSA)|createSign|createVerify|\b[RPE]S(?:256|384|512)\b|SignatureAlgorithm|signWith|JWSSigner|JWSVerifier|RSASSA|"
    r"Signature\.getInstance|\.(?:SignData|SignHash|VerifyData|VerifyHash)\b|openssl_(?:sign|verify)|\bSign(?:PKCS1v15|PSS|ASN1)\b|"
    r"\bVerify(?:PKCS1v15|PSS|ASN1)\b|SIGN_VERIFY|ECDSA|EdDSA|jsonwebtoken|\.sign\(|\.verify\(|DigestSign|DigestVerify"
)
ENCRYPT_HINT = re.compile(
    r"RSA/|OAEP|publicEncrypt|privateDecrypt|openssl_(?:public_encrypt|private_decrypt)|KeyAgreement|diffieHellman|ECDH\b(?!E_)|"
    r"computeSecret|\bEncryptPKCS1v15|\bEncryptOAEP|RSACrypt|ENCRYPT_DECRYPT|JWE|JSEncrypt|EVP_PKEY_(?:encrypt|derive)|deriveBits|deriveKey"
)

# (rule, file suffixes, pattern, algorithm, category, message)
EXTRA = [
    ("pqshift-openpgp", (".java", ".kt", ".scala"), re.compile(r"\b(?:JcePublicKey|BcPublicKey)KeyEncryptionMethodGenerator\s*\("),
     "OpenPGP public key", "kem", "Encrypts to an OpenPGP public key, which is RSA or ECC. Recorded messages can be opened later."),
    ("pqshift-bc-engine", (".java", ".kt", ".cs", ".scala"), re.compile(r"\bnew\s+(?:RSAEngine|OAEPEncoding|PKCS1Encoding|IESEngine)\s*\(|\b(?:RSAEngine|OAEPEncoding)\("),
     "RSA", "kem", "Encrypts with a classical key through Bouncy Castle."),
    ("pqshift-java-rsa-key", (".java", ".kt", ".scala"), re.compile(r"^[ \t]*import\s+java\.security\.interfaces\.(?:RSA|EC)(?:Public|Private)Key\b", re.M),
     "RSA or ECC", "signature", "Works with a classical RSA or EC key."),
    ("pqshift-algorithm-name", (".java", ".kt", ".scala"),
     re.compile(r"\"(?:Ed25519|Ed448|SHA(?:1|224|256|384|512)with(?:RSA|ECDSA)\w*|RSASSA-PSS)\""),
     "Classical signature", "signature", "Names a classical signature algorithm."),
    ("pqshift-noble-curves", (".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs"), re.compile(r"from\s+['\"]@noble/(?:curves/(?!secp256k1)[\w.-]+|ed25519|p256)['\"]"),
     "ECC", "signature", "Uses elliptic curves through @noble/curves."),
    ("secp256k1-usage", (".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs"), re.compile(r"from\s+['\"](?:@noble/(?:curves/)?secp256k1(?:\.js)?|tiny-secp256k1)['\"]"),
     "ECC", "signature", "Uses the secp256k1 curve that Bitcoin and Ethereum are built on."),
    ("pqshift-jsencrypt", (".js", ".ts", ".tsx", ".jsx", ".vue", ".html"), re.compile(r"new\s+JSEncrypt\s*\("),
     "RSA", "kem", "Encrypts with RSA in the browser. Recorded data can be opened later."),
    ("pqshift-dalek", (".rs",), re.compile(r"^[ \t]*use\s+(?:ed25519_dalek|x25519_dalek|p256|p384|rsa)::", re.M),
     "ECC or RSA", "signature", "Uses a classical public-key crate."),
    ("pqshift-pycryptodome", (".py",), re.compile(r"^[ \t]*from\s+Crypto(?:dome)?\.PublicKey\s+import\s+.*\b(?:RSA|ECC|DSA)\b", re.M),
     "RSA or ECC", "kem", "Uses a classical key through PyCryptodome."),
    ("pqshift-pyca-load", (".py",), re.compile(r"^[ \t]*import\s+rsa\b", re.M), "RSA", "kem", "Uses RSA through the rsa package."),
    ("pqshift-c-ed25519", (".c", ".cc", ".cpp"), re.compile(r"\bed25519_(?:sign|verify|create_keypair)\s*\("),
     "Ed25519", "signature", "Signs or verifies with Ed25519."),
]

NOT_LIVE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|__mocks__|specs?|e2e|testdata|test-?fixtures?|fixtures?|mocks?|examples?|demos?|samples?|docs?|benchmarks?|test-?utils?)/|"
    r"(?:^|/)src/(?:test|tests|androidTest|test-?fixtures?)/|(?:^|/)test_[^/]+$|[._-](?:test|tests|spec|stories|e2e)\.[^/]+$|(?:Tests?|IT|Spec|TestCase)\.(?:java|kt|cs|swift|php|scala)$|"
    r"(?:^|/)(?:conftest\.py|pqshift\.toml)$|\.(?:md|mdx|rst|adoc|txt|csr)$|[\w.]+[._]Tests?/|(?:^|/)(?:Unit|Integration)Tests?/"
)


def is_live(path: str) -> bool:
    """False for tests, examples and documents, which don't protect real data."""
    return not NOT_LIVE.search(path)


def mistaken(rule: str, snippet: str) -> bool:
    """True if qScan misread post-quantum code or a comment as classical crypto."""
    if COMMENT.match(snippet):
        return True
    if "dsa" in rule and PQC_NAME.search(snippet):
        return not re.search(r"DSA", PQC_NAME.sub("", snippet), re.IGNORECASE)
    return False


def action(rule: str) -> tuple[str, str]:
    """Return who can fix this and, when it's someone else, why."""
    if SAVED_KEY.match(rule):
        return KEY, "The code contains a private key. All users of the repository can read it."
    if SETTINGS.match(rule) and not rule.startswith(("vault-pki", "cfn-acm", "k8s-certmanager")):
        return SETTING, ""
    for pattern, reason in WAITING:
        if re.match(pattern, rule):
            return WAIT, reason
    return FIX, ""


def role(rule: str, category: str, text: str) -> str:
    """Work out what a key is for. Encrypted data is at risk today; signatures aren't until later."""
    if category in ("signature", "certificate"):
        return SIGNS
    if AMBIGUOUS.search(rule) and SIGN_HINT.search(text) and not ENCRYPT_HINT.search(text):
        return SIGNS
    return ENCRYPTS if category == "kem" else AGREES
