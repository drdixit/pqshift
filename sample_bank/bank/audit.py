"""Append-only audit trail. Each entry is RSA-signed and linked to the one before it."""

import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from bank.encoding import b64, canonical, unb64
from bank.keyring import Keyring

PURPOSE = "audit"
ALG = "RSA-PSS-2048"


def _create_key() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _pss() -> padding.PSS:
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256.digest_size)


class AuditTrail:
    def __init__(self, keyring: Keyring, entries: list[dict] | None = None):
        self._keyring = keyring
        self.entries = list(entries or [])

    def append(self, event: str, detail: dict) -> dict:
        """Sign an event and add it to the end of the trail."""
        kid, pem = self._keyring.active(PURPOSE, ALG, _create_key)
        previous = hashlib.sha256(canonical(self.entries[-1])).hexdigest() if self.entries else ""
        body = {"event": event, "detail": detail, "previous": previous}
        signature = serialization.load_pem_private_key(pem, password=None).sign(
            canonical(body), _pss(), hashes.SHA256()
        )
        entry = {"alg": ALG, "kid": kid, "body": body, "signature": b64(signature)}
        self.entries.append(entry)
        return entry

    def verify(self) -> bool:
        """True only if every entry is intact and in its original order."""
        previous = ""
        for entry in self.entries:
            try:
                if not isinstance(entry, dict) or entry.get("alg") != ALG or not isinstance(entry.get("body"), dict) or entry["body"].get("previous") != previous:
                    return False
                pem = self._keyring.get(entry["kid"], PURPOSE)
                serialization.load_pem_private_key(pem, password=None).public_key().verify(
                    unb64(entry["signature"]), canonical(entry["body"]), _pss(), hashes.SHA256()
                )
            except (InvalidSignature, KeyError, ValueError, TypeError):
                return False
            previous = hashlib.sha256(canonical(entry)).hexdigest()
        return True
