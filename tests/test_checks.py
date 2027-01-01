import ast

import pytest

from pqshift import checks
from pqshift.scanner import Site

from conftest import PQC_VAULT, RSA_VAULT

SITE = Site("app/vault.py", [], ["RSA"], ["encryption"])


def last(project, code):
    return checks.run_all(project.with_tests(True), SITE, RSA_VAULT, code)[-1]


def test_a_good_draft_passes_every_check_and_leaves_the_project_alone(project):
    results = checks.run_all(project.with_tests(True), SITE, RSA_VAULT, PQC_VAULT)
    assert len(results) == 6 and all(r.passed for r in results), results
    assert (project.root / "app/vault.py").read_text() == RSA_VAULT


LEGACY = '''

def _legacy_{name}(key, data):
    from cryptography.hazmat.primitives.asymmetric import padding
    return key.{call}(data, padding.OAEP(None, None, None))
'''


@pytest.mark.parametrize(
    "code, check, detail",
    [
        ("def broken(:", "valid Python", ""),
        (PQC_VAULT.replace("def seal(key, note", "def seal(note, key"), "still call it", "seal"),
        (PQC_VAULT.replace("def open_", "def unseal"), "still call it", "open_"),
        (PQC_VAULT + "\nimport subprocess\n", "unexpected imports", "subprocess"),
        (PQC_VAULT + "\nos.system('x')\n", "unexpected imports", "os.system"),
        (PQC_VAULT + "\nimport os as o\n", "unexpected imports", "renames os"),
        (PQC_VAULT + "\nfrom os import environ\n", "unexpected imports", "os.environ"),
        (PQC_VAULT + "\nopen('x')\n", "unexpected imports", "open()"),
        (PQC_VAULT + "\n().__class__\n", "unexpected imports", "__class__"),
        (RSA_VAULT, "no longer protect", "rsa.generate_private_key"),
        (RSA_VAULT + "\n# MLKEM768PrivateKey encapsulate decapsulate\n", "no longer protect", "never calls encapsulate"),
        (PQC_VAULT.replace("768", "1024"), "no longer protect", "ML-KEM-1024 instead of ML-KEM-768"),
        (PQC_VAULT + LEGACY.format(name="seal", call="encrypt"), "no longer protect", "may only decrypt or verify"),
    ],
)
def test_bad_drafts_are_refused_before_any_of_their_code_runs(project, monkeypatch, code, check, detail):
    monkeypatch.setattr(checks, "check_tests", lambda *a: pytest.fail("ran the draft"))
    result = last(project, code)
    assert not result.passed
    assert check in result.name
    assert detail in result.detail


def test_legacy_code_may_still_decrypt(project):
    assert last(project, PQC_VAULT + LEGACY.format(name="open", call="decrypt")).passed


def test_a_draft_that_breaks_the_tests_is_refused(project):
    result = last(project, PQC_VAULT.replace("return AESGCM(_derive(secret)).decrypt", "return b'' and AESGCM(_derive(secret)).decrypt"))
    assert not result.passed
    assert "tests pass" in result.name and "test_round_trip" in result.detail


def test_secrets_in_the_environment_are_hidden_from_the_tests(project, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-real-key")
    (project.root / "test_env.py").write_text(
        "import os\ndef test_env():\n    assert 'ANTHROPIC_API_KEY' not in os.environ\n"
    )
    assert checks.run_tests(project.with_tests(True), "app/vault.py").passed


def test_run_tests_stays_off_when_not_allowed(project):
    result = checks.run_all(project, SITE, RSA_VAULT, PQC_VAULT)[-1]
    assert result.passed is None and "allow it" in result.detail


def test_check_safe_blocks_indirect_aliasing_and_check_replacement_handles_type_hints(project):
    assert not checks.check_safe(RSA_VAULT, PQC_VAULT + "\nf = eval\nf('1')\n").passed
    assert not checks.check_safe(RSA_VAULT, PQC_VAULT + "\n(lambda g: g('os'))(__import__)\n").passed
    assert not checks.check_safe(RSA_VAULT, PQC_VAULT + "\nbreakpoint()\n").passed
    assert not checks.check_safe(RSA_VAULT, PQC_VAULT + "\nx: object = os\nx.system('id')\n").passed
    assert not checks.check_safe(RSA_VAULT, PQC_VAULT + "\npack = (os,)\n").passed

    hinted = (
        "from cryptography.hazmat.primitives.asymmetric import mlkem, rsa\n"
        "def new_key():\n    return mlkem.MLKEM768PrivateKey.generate()\n"
        "def seal(key: mlkem.MLKEM768PrivateKey | rsa.RSAPrivateKey, note: bytes) -> bytes:\n"
        "    s, ct = key.public_key().encapsulate()\n    return ct + s + note\n"
    )
    assert checks.check_replacement(project, SITE, hinted).passed
    checked = hinted + "def is_old(key):\n    return isinstance(key, rsa.RSAPrivateKey)\n"
    assert checks.check_replacement(project, SITE, checked).passed
    # Naming RSA without calling it there must not hide it: it can be called under the new name
    for hidden in (
        "make = rsa.generate_private_key\n",
        "def old():\n    make = rsa.generate_private_key\n    return make(public_exponent=65537, key_size=2048)\n",
        "def old(make=rsa.generate_private_key):\n    return make(public_exponent=65537, key_size=2048)\n",
        "makers = {'old': rsa.generate_private_key}\n",
        "make: rsa.generate_private_key = rsa.generate_private_key\n",
    ):
        assert not checks.check_replacement(project, SITE, hinted + hidden).passed, hidden

    sig_site = Site("app/sign.py", [], ["RSA"], ["signature"])
    fake_sig = "def verify(k, m, s):\n    return k.verify(s, m)\n"
    assert not checks.check_replacement(project, sig_site, fake_sig).passed

    dh_legacy = PQC_VAULT + "\ndef _legacy_dh():\n    return dh.generate_parameters(2, 2048)\n"
    assert not checks.check_replacement(project, SITE, dh_legacy).passed


def test_fake_signing_draft_with_unused_mldsa_key_is_rejected(project):
    fake_signing = '''\
import hmac, hashlib
from cryptography.hazmat.primitives.asymmetric import mldsa

class PaymentSigner:
    def __init__(self, keyring):
        self._k = mldsa.MLDSA65PrivateKey.generate()
        self._secret = b"x" * 32
    def sign(self, instruction):
        return {"signature": hmac.new(self._secret, repr(instruction).encode(), hashlib.sha256).hexdigest()}
    def verify(self, signed):
        return True
'''
    sig_site = Site("bank/payments.py", [], ["ECC"], ["signature"])
    result = checks.check_replacement(project, sig_site, fake_signing)
    assert not result.passed
    assert "never used" in result.detail
    assert "never calls sign or verify" in result.detail


def test_key_use_lookup_stops_at_shadowing_function_bindings():
    source = """\
from cryptography.hazmat.primitives.asymmetric import mlkem
key = mlkem.MLKEM768PrivateKey.generate()

def seal(key):
    return key.public_key().encapsulate()
"""
    analyzer = checks._PqcUsageAnalyzer(ast.parse(source))
    analyzer.analyze()
    assert analyzer.unused_keys_for("ML-KEM-768") == [2]

    assigned = source.replace(
        "def seal(key):\n    return key.public_key().encapsulate()",
        "def seal():\n    key = None\n    return key.public_key().encapsulate()",
    )
    analyzer = checks._PqcUsageAnalyzer(ast.parse(assigned))
    analyzer.analyze()
    assert analyzer.unused_keys_for("ML-KEM-768") == [2]

    closure = source.replace(
        "def seal(key):\n    return key.public_key().encapsulate()",
        "def seal():\n    def nested():\n        return key.public_key().encapsulate()\n    return nested()",
    )
    analyzer = checks._PqcUsageAnalyzer(ast.parse(closure))
    analyzer.analyze()
    assert analyzer.unused_keys_for("ML-KEM-768") == []


def test_fake_encryption_draft_with_unused_mlkem_key_is_rejected(project):
    fake_encryption = '''\
import os
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class CardVault:
    def __init__(self, keyring):
        self._k = mlkem.MLKEM768PrivateKey.generate()
        self._aes_key = b"x" * 32
    def store(self, card_number):
        nonce = os.urandom(12)
        return {"nonce": nonce, "ciphertext": AESGCM(self._aes_key).encrypt(nonce, card_number.encode(), None)}
    def reveal(self, record):
        return AESGCM(self._aes_key).decrypt(record["nonce"], record["ciphertext"], None).decode()
'''
    enc_site = Site("bank/card_vault.py", [], ["RSA"], ["encryption"])
    result = checks.check_replacement(project, enc_site, fake_encryption)
    assert not result.passed
    assert "never used" in result.detail
    assert "never calls encapsulate or decapsulate" in result.detail


def test_sneaky_non_key_calls_and_legacy_only_pqc_are_rejected(project):
    sig_site = Site("bank/payments.py", [], ["ECC"], ["signature"])
    enc_site = Site("bank/card_vault.py", [], ["RSA"], ["encryption"])

    # Calls self.sign() instead of signing with the generated ML-DSA key.
    self_call = '''\
from cryptography.hazmat.primitives.asymmetric import mldsa

class PaymentSigner:
    def __init__(self):
        self._k = mldsa.MLDSA65PrivateKey.generate()
    def sign(self, data):
        return b"fake"
    def process(self, data):
        return self.sign(data)
'''
    assert not checks.check_replacement(project, sig_site, self_call).passed

    # Calls .encapsulate() on an unrelated class while the ML-KEM key sits unused.
    fake_kem_obj = '''\
from cryptography.hazmat.primitives.asymmetric import mlkem

class Dummy:
    def encapsulate(self):
        return b"k", b"c"

def seal():
    k = mlkem.MLKEM768PrivateKey.generate()
    return Dummy().encapsulate()
'''
    assert not checks.check_replacement(project, enc_site, fake_kem_obj).passed

    # Only uses ML-KEM inside a _legacy_ helper while non-legacy code does nothing PQC.
    legacy_only_pqc = '''\
from cryptography.hazmat.primitives.asymmetric import mlkem

def _legacy_open(ct):
    k = mlkem.MLKEM768PrivateKey.generate()
    return k.decapsulate(ct)

def seal(data):
    return data
'''
    assert not checks.check_replacement(project, enc_site, legacy_only_pqc).passed


def test_realistic_upgraded_payments_and_card_vault_drafts_pass(project):
    upgraded_payments = '''\
"""Signs payment instructions with ML-DSA-65 so they can't be altered after approval."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from bank.encoding import b64, canonical, unb64
from bank.keyring import Keyring

PURPOSE = "payments"
ALG = "ML-DSA-65"
_LEGACY_ALG = "ECDSA-P256-SHA256"


def _create_key() -> bytes:
    return mldsa.MLDSA65PrivateKey.generate().private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _legacy_verify(pem: bytes, signed: dict) -> bool:
    public_key = serialization.load_pem_private_key(pem, password=None).public_key()
    public_key.verify(
        unb64(signed["signature"]),
        canonical(signed["instruction"]),
        ec.ECDSA(hashes.SHA256()),
    )
    return True


class PaymentSigner:
    def __init__(self, keyring: Keyring):
        self._keyring = keyring

    def sign(self, instruction: dict) -> dict:
        """Return the instruction with a signature attached."""
        kid, pem = self._keyring.active(PURPOSE, ALG, _create_key)
        private_key = serialization.load_pem_private_key(pem, password=None)
        signature = private_key.sign(canonical(instruction))
        return {"alg": ALG, "kid": kid, "instruction": instruction, "signature": b64(signature)}

    def verify(self, signed: dict) -> bool:
        """True only if the instruction is exactly what was signed."""
        alg = signed.get("alg")
        if alg not in (ALG, _LEGACY_ALG):
            return False
        try:
            pem = self._keyring.get(signed["kid"], PURPOSE)
            if alg == _LEGACY_ALG:
                return _legacy_verify(pem, signed)
            public_key = serialization.load_pem_private_key(pem, password=None).public_key()
            public_key.verify(unb64(signed["signature"]), canonical(signed["instruction"]))
        except (InvalidSignature, KeyError, ValueError):
            return False
        return True
'''
    sig_site = Site("bank/payments.py", [], ["ECC"], ["signature"])
    sig_result = checks.check_replacement(project, sig_site, upgraded_payments)
    assert sig_result.passed, sig_result.detail

    upgraded_card_vault = '''\
"""Stores card numbers using ML-KEM-768 key encapsulation and AES-256-GCM."""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import mlkem, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from bank.encoding import b64, canonical, unb64
from bank.keyring import Keyring

PURPOSE = "card-vault"
ALG = "ML-KEM-768+A256GCM"
_LEGACY_ALG = "RSA-OAEP-2048"


def _create_key() -> bytes:
    key = mlkem.MLKEM768PrivateKey.generate()
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _derive(shared_secret: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=None, info=b"northgate card-vault v2").derive(shared_secret)


def _legacy_oaep() -> padding.OAEP:
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def _legacy_reveal(private_key, record: dict) -> str:
    try:
        card_number = private_key.decrypt(unb64(record["ciphertext"]), _legacy_oaep()).decode()
    except ValueError as error:
        raise InvalidTag from error
    if card_number[-4:] != record["last4"]:
        raise InvalidTag
    return card_number


class CardVault:
    def __init__(self, keyring: Keyring):
        self._keyring = keyring

    def store(self, card_number: str) -> dict:
        """Encrypt a card number and return the record to save."""
        kid, pem = self._keyring.active(PURPOSE, ALG, _create_key)
        public_key = serialization.load_pem_private_key(pem, password=None).public_key()
        shared_secret, wrapped_key = public_key.encapsulate()
        nonce = os.urandom(12)
        last4 = card_number[-4:]
        aad = canonical({"alg": ALG, "kid": kid, "last4": last4})
        ciphertext = AESGCM(_derive(shared_secret)).encrypt(nonce, card_number.encode(), aad)
        return {
            "alg": ALG,
            "kid": kid,
            "last4": last4,
            "wrapped_key": b64(wrapped_key),
            "nonce": b64(nonce),
            "ciphertext": b64(ciphertext),
        }

    def reveal(self, record: dict) -> str:
        """Decrypt a saved record. Raises InvalidTag if it was altered."""
        alg = record.get("alg")
        if alg not in (ALG, _LEGACY_ALG):
            raise ValueError(f"unsupported algorithm: {alg}")
        private_key = serialization.load_pem_private_key(
            self._keyring.get(record["kid"], PURPOSE), password=None
        )
        if alg == _LEGACY_ALG:
            return _legacy_reveal(private_key, record)
        try:
            shared_secret = private_key.decapsulate(unb64(record["wrapped_key"]))
        except ValueError as error:
            raise InvalidTag from error
        aad = canonical({"alg": ALG, "kid": record["kid"], "last4": record["last4"]})
        card_number = AESGCM(_derive(shared_secret)).decrypt(
            unb64(record["nonce"]), unb64(record["ciphertext"]), aad
        ).decode()
        if card_number[-4:] != record["last4"]:
            raise InvalidTag
        return card_number
'''
    enc_site = Site("bank/card_vault.py", [], ["RSA"], ["encryption"])
    enc_result = checks.check_replacement(project, enc_site, upgraded_card_vault)
    assert enc_result.passed, enc_result.detail


def test_legitimate_loaded_and_stored_key_patterns_pass(project):
    sig_site = Site("bank/sign.py", [], ["RSA"], ["signature"])

    loaded_signer = '''\
from cryptography.hazmat.primitives import serialization

def sign_payload(pem: bytes, payload: bytes) -> bytes:
    key = serialization.load_pem_private_key(pem, password=None)
    return key.sign(payload)
'''
    assert checks.check_replacement(project, sig_site, loaded_signer).passed

    stored_attr_signer = '''\
from cryptography.hazmat.primitives.asymmetric import mldsa

class Signer:
    def __init__(self):
        self._key = mldsa.MLDSA65PrivateKey.generate()
    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)
    def verify(self, sig: bytes, data: bytes) -> None:
        self._key.public_key().verify(sig, data)
'''
    assert checks.check_replacement(project, sig_site, stored_attr_signer).passed


def test_check_interface_tracks_annotated_constants():
    before = "ALG: str = 'RSA'\nTIMEOUT: int = 5\n_SECRET: str = 'x'\ndef f(x): return x\n"

    removed = checks.check_interface("ALG: str = 'RSA'\nTIMEOUT: int = 5\ndef f(x): return x\n", "def f(x): return x\n")
    assert not removed.passed
    assert "ALG" in removed.detail and "TIMEOUT" in removed.detail

    renamed = checks.check_interface(before, "ALG: str = 'ML-DSA'\nWAIT: int = 5\ndef f(x): return x\n")
    assert not renamed.passed
    assert "TIMEOUT" in renamed.detail and "ALG" not in renamed.detail

    unchanged = checks.check_interface(before, "ALG: str = 'ML-DSA'\nTIMEOUT: int = 10\ndef f(x): return x\n")
    assert unchanged.passed
    assert "3 public names" in unchanged.detail


def test_python_ast_checks_cover_pycryptodome_except_comprehensions_and_type_hints(project, monkeypatch):
    from pqshift.scanner import Finding

    # 1. PyCryptodome files still run Python AST replacement checks (no regex-only bypass)
    before_crypto = (
        "from Crypto.PublicKey import RSA\n"
        "from Crypto.Cipher import PKCS1_OAEP\n"
        "def seal(pub_pem: bytes, data: bytes) -> bytes:\n"
        "    return PKCS1_OAEP.new(RSA.import_key(pub_pem)).encrypt(data)\n"
    )
    bad_after = (
        "from cryptography.hazmat.primitives.asymmetric import mlkem\n"
        "def seal(pub_pem: bytes, data: bytes) -> bytes:\n"
        "    _k = mlkem.MLKEM1024PrivateKey.generate()\n"
        "    return data\n"
    )
    crypto_site = Site("app/crypto.py", [Finding("app/crypto.py", 1, "pqshift-pycryptodome", "RSA", "kem", "high", "m", "s")], ["RSA"], ["encryption"])
    res = checks.run_all(project, crypto_site, before_crypto, bad_after)
    assert not res[-1].passed and "ML-KEM-1024" in res[-1].detail

    # 2. _PqcUsageAnalyzer traverses except handlers and comprehension iterators
    except_code = (
        "from cryptography.hazmat.primitives.asymmetric import mlkem\n"
        "def open_doc(key: mlkem.MLKEM768PrivateKey, ct: bytes):\n"
        "    try:\n        pass\n"
        "    except ValueError:\n        return key.decapsulate(ct)\n"
    )
    assert checks.check_replacement(project, SITE, except_code).passed
    comp_code = (
        "from cryptography.hazmat.primitives.asymmetric import mlkem\n"
        "def seal_many():\n"
        "    pub = mlkem.MLKEM768PrivateKey.generate().public_key()\n"
        "    return [x for x in [pub.encapsulate()]]\n"
    )
    assert checks.check_replacement(project, SITE, comp_code).passed

    # 3. Updating parameter type hints from classical to PQC preserves interface check
    before_hint = "from cryptography.hazmat.primitives.asymmetric import rsa\ndef seal(key: rsa.RSAPublicKey, data: bytes) -> bytes: ...\n"
    after_hint = "from cryptography.hazmat.primitives.asymmetric import mlkem\ndef seal(key: mlkem.MLKEM768PublicKey, data: bytes) -> bytes: ...\n"
    assert checks.check_interface(before_hint, after_hint).passed
    assert not checks.check_interface(before_hint, "def seal(key, data, extra=1): ...\n").passed

    # 4. check_rescan allows top-level import used only inside _legacy_*, but rejects live use
    legacy_pycrypto = (
        "from Crypto.PublicKey import RSA\n"
        "from Crypto.Cipher import PKCS1_OAEP\n"
        "from cryptography.hazmat.primitives.asymmetric import mlkem\n"
        "def seal(pub: mlkem.MLKEM768PublicKey, data: bytes) -> bytes:\n"
        "    s, ct = pub.encapsulate()\n    return ct\n"
        "def _legacy_decrypt(priv_pem: bytes, ct: bytes) -> bytes:\n"
        "    return PKCS1_OAEP.new(RSA.import_key(priv_pem)).decrypt(ct)\n"
    )
    assert checks.check_rescan(crypto_site, legacy_pycrypto).passed
    live_rsa = "import rsa\ndef seal(pub, data):\n    return rsa.encrypt(data, pub)\n"
    assert not checks.check_rescan(crypto_site, live_rsa).passed

    # 5. check_tests sets PYTHONPATH when command invokes pytest directly
    seen_env = {}

    def fake_run(cmd, cwd, env, **kw):
        seen_env.update(env)
        return type("R", (), {"returncode": 0, "stdout": "1 passed", "stderr": ""})()

    monkeypatch.setattr(checks.subprocess, "run", fake_run)
    assert checks.check_tests(project.root, ".", ["pytest", "-q"]).passed
    assert str(project.root) in seen_env.get("PYTHONPATH", "")


def test_check_safe_blocks_builtins_and_stdlib_reexports():
    before = "def f(x):\n    return x\n"
    for bad in (
        "def f(x):\n    return __builtins__['eval']('1+1')\n",
        "from typing import sys\ndef f(x):\n    return sys.exit(1)\n",
        "import typing\ndef f(x):\n    return typing.sys.exit(1)\n",
        "import dataclasses\ndef f(x):\n    return dataclasses.sys.modules\n",
        "import typing\ndef f(x):\n    return typing.get_type_hints(f)\n",
        "from typing import ForwardRef\ndef f(x):\n    return ForwardRef('1+1')\n",
        "from cryptography.hazmat.bindings.openssl.binding import Binding\ndef f(x):\n    return Binding.ffi\n",
        "from cryptography.hazmat.backends.openssl import backend\ndef f(x):\n    return backend._ffi\n",
    ):
        assert not checks.check_safe(before, bad).passed, bad


def test_check_rescan_handles_multiline_legacy_only_imports():
    site = Site("app/vault.py", [], ["RSA"], ["encryption"])
    code = (
        "from cryptography.hazmat.primitives.asymmetric import (\n"
        "    mlkem,\n"
        "    rsa,\n"
        ")\n"
        "def seal(pub: mlkem.MLKEM768PublicKey, data: bytes) -> bytes:\n"
        "    s, ct = pub.encapsulate()\n"
        "    return ct\n"
        "def _legacy_open(pem: bytes):\n"
        "    return isinstance(pem, rsa.RSAPrivateKey)\n"
    )
    assert checks.check_rescan(site, code).passed
