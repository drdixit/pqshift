"""Signs payment instructions with ECDSA so they can't be altered after approval."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from bank.encoding import b64, canonical, unb64
from bank.keyring import Keyring

PURPOSE = "payments"
ALG = "ECDSA-P256-SHA256"


def _create_key() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


class PaymentSigner:
    def __init__(self, keyring: Keyring):
        self._keyring = keyring

    def sign(self, instruction: dict) -> dict:
        """Return the instruction with a signature attached."""
        kid, pem = self._keyring.active(PURPOSE, ALG, _create_key)
        private_key = serialization.load_pem_private_key(pem, password=None)
        signature = private_key.sign(canonical(instruction), ec.ECDSA(hashes.SHA256()))
        return {"alg": ALG, "kid": kid, "instruction": instruction, "signature": b64(signature)}

    def verify(self, signed: dict) -> bool:
        """True only if the instruction is exactly what was signed."""
        if not isinstance(signed, dict) or signed.get("alg") != ALG:
            return False
        try:
            pem = self._keyring.get(signed["kid"], PURPOSE)
            public_key = serialization.load_pem_private_key(pem, password=None).public_key()
            public_key.verify(
                unb64(signed["signature"]),
                canonical(signed["instruction"]),
                ec.ECDSA(hashes.SHA256()),
            )
        except (InvalidSignature, KeyError, ValueError, TypeError):
            return False
        return True
