"""ML-DSA-65 reviewer key management and log entry signing."""

import base64
import hashlib
import json
import os
import re
import unicodedata
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa

from pqshift import target

SIGNING_CONTEXT = b"pqshift-review-v1"
SIG_ALG = "ML-DSA-65"
MAX_NAME_LENGTH = 200
VALID, INVALID, UNSIGNED = "valid", "invalid", "unsigned"


class SigningError(Exception):
    pass


def normalize_name(name: str) -> str:
    """Normalize a reviewer name with Unicode NFC and reject empty or oversized names."""
    norm = unicodedata.normalize("NFC", name.strip())
    if not norm:
        raise SigningError("Enter the reviewer's name.")
    if len(norm) > MAX_NAME_LENGTH:
        raise SigningError(f"Reviewer name must be {MAX_NAME_LENGTH} characters or fewer.")
    return norm


def _reviewers_dir() -> Path:
    root = target.home().resolve()
    reviewers = root / "reviewers"
    if reviewers.is_symlink():
        raise SigningError(f"{reviewers} is a symlink and cannot store reviewer keys.")
    return reviewers


def key_path(name: str) -> Path:
    """Return the deterministic private-key path under $PQSHIFT_HOME/reviewers/."""
    norm = normalize_name(name)
    reviewers = _reviewers_dir()
    slug = re.sub(r"[^a-z0-9]+", "-", norm.lower()).strip("-")[:48] or "reviewer"
    digest_16 = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]
    candidate = reviewers / f"{slug}-{digest_16}.pem"
    if not candidate.resolve().is_relative_to(reviewers.resolve()):
        raise SigningError("Reviewer key path escaped the reviewers folder.")
    return candidate


def fingerprint_public_key(public_key: mldsa.MLDSA65PublicKey) -> str:
    """Return the canonical SHA-256 fingerprint of SubjectPublicKeyInfo DER bytes."""
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return "SHA256:" + hashlib.sha256(der).hexdigest()


def generate_key(name: str) -> tuple[Path, str]:
    """Generate a new ML-DSA-65 key pair without overwriting any existing key."""
    norm = normalize_name(name)
    reviewers = _reviewers_dir()
    reviewers.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(reviewers, 0o700)

    path = key_path(norm)
    if path.is_symlink() or path.exists():
        raise SigningError(f"A reviewer key for {norm} already exists at {path}.")

    private_key = mldsa.MLDSA65PrivateKey.generate()
    pem_bytes = private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags, 0o600)
    except FileExistsError:
        raise SigningError(f"A reviewer key for {norm} already exists at {path}.") from None
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(pem_bytes)
        if os.name == "posix":
            os.chmod(path, 0o600)
    except OSError as error:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise SigningError(f"Could not write reviewer key {path}: {error.strerror or error}.") from None
    return path, fingerprint_public_key(private_key.public_key())


def load_private_key(name: str) -> mldsa.MLDSA65PrivateKey | None:
    """Load the ML-DSA-65 private key for `name`, or return None if none is configured."""
    path = key_path(name)
    if path.is_symlink():
        raise SigningError(f"Reviewer key {path} is a symlink and cannot be used.")
    if not path.exists():
        return None
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError as error:
        raise SigningError(f"Could not read reviewer key {path}: {error.strerror or error}.") from None
    try:
        with os.fdopen(fd, "rb") as handle:
            data = handle.read()
        key = serialization.load_pem_private_key(data, password=None)
    except Exception as error:
        raise SigningError(f"Reviewer key {path} is invalid or encrypted: {error}.") from None
    if not isinstance(key, mldsa.MLDSA65PrivateKey):
        raise SigningError(f"Reviewer key {path} is not an ML-DSA-65 private key.")
    return key


def canonical_payload(entry: dict) -> bytes:
    """Serialize a log entry (excluding signature) deterministically for signing/verification."""
    unsigned = {k: v for k, v in entry.items() if k != "signature"}
    return json.dumps(
        unsigned,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")


def sign_entry(entry: dict, private_key: mldsa.MLDSA65PrivateKey) -> dict:
    """Attach sig_alg, public_key (SPKI PEM), and ML-DSA-65 signature to `entry`."""
    pub_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    signed = dict(entry)
    signed["sig_alg"] = SIG_ALG
    signed["public_key"] = pub_pem
    sig = private_key.sign(canonical_payload(signed), SIGNING_CONTEXT)
    signed["signature"] = base64.b64encode(sig).decode("ascii")
    return signed


def verify_entry(entry: dict) -> str:
    """Return 'valid', 'invalid', or 'unsigned' for one parsed log entry."""
    has_sig = "signature" in entry
    has_pub = "public_key" in entry
    has_alg = "sig_alg" in entry
    if not has_sig and not has_pub and not has_alg:
        return UNSIGNED
    if not (has_sig and has_pub):
        return INVALID
    if entry.get("sig_alg") != SIG_ALG:
        return INVALID
    pub_pem = entry.get("public_key")
    sig_b64 = entry.get("signature")
    if not isinstance(pub_pem, str) or not isinstance(sig_b64, str):
        return INVALID
    try:
        sig_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
        pub = serialization.load_pem_public_key(pub_pem.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError, UnsupportedAlgorithm):
        return INVALID
    if not isinstance(pub, mldsa.MLDSA65PublicKey):
        return INVALID
    try:
        pub.verify(sig_bytes, canonical_payload(entry), SIGNING_CONTEXT)
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        return INVALID
    return VALID
