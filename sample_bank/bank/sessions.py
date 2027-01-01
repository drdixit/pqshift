"""Issues 15-minute login tokens signed with RSA (the JWT "RS256" scheme)."""

import json
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from bank.encoding import b64, canonical, unb64
from bank.keyring import Keyring

PURPOSE = "sessions"
ALG = "RS256"
LIFETIME_SECONDS = 15 * 60


def _create_key() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


class SessionTokens:
    def __init__(self, keyring: Keyring):
        self._keyring = keyring

    def issue(self, customer_id: str, now: float | None = None) -> str:
        """Return a signed token of the form header.claims.signature."""
        kid, pem = self._keyring.active(PURPOSE, ALG, _create_key)
        expires = int((time.time() if now is None else now) + LIFETIME_SECONDS)
        header = b64(canonical({"alg": ALG, "kid": kid}))
        claims = b64(canonical({"sub": customer_id, "exp": expires}))
        signature = serialization.load_pem_private_key(pem, password=None).sign(
            f"{header}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256()
        )
        return f"{header}.{claims}.{b64(signature)}"

    def customer(self, token: str, now: float | None = None) -> str | None:
        """Return the customer id for a valid token, or None."""
        try:
            header, claims, signature = token.split(".")
            fields = json.loads(unb64(header))
            if fields["alg"] != ALG:
                return None
            pem = self._keyring.get(fields["kid"], PURPOSE)
            serialization.load_pem_private_key(pem, password=None).public_key().verify(
                unb64(signature), f"{header}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256()
            )
            body = json.loads(unb64(claims))
            if not isinstance(body, dict) or not isinstance(body.get("sub"), str) or type(body.get("exp")) not in (int, float):
                return None
            return body["sub"] if body["exp"] > (time.time() if now is None else now) else None
        except (InvalidSignature, KeyError, ValueError, TypeError):
            return None
