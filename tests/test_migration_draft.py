import json
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from pqshift import ai, cli, config, review
from pqshift.workspace import Workspace

from conftest import ROOT

UPGRADED_CARD_VAULT = textwrap.dedent(
    """\
    \"\"\"Stores card numbers. New data uses ML-KEM-768 + AES-256-GCM; old records use _legacy_reveal.\"\"\"

    import os
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import mlkem, padding
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    from bank.encoding import b64, unb64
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


    def _derive_key(shared_secret: bytes, alg: str, kid: str) -> bytes:
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=f"{alg}:{kid}".encode("utf-8"),
        ).derive(shared_secret)


    def _legacy_oaep() -> padding.OAEP:
        return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


    class CardVault:
        def __init__(self, keyring: Keyring):
            self._keyring = keyring

        def store(self, card_number: str) -> dict:
            kid, pem = self._keyring.active(PURPOSE, ALG, _create_key)
            public_key = serialization.load_pem_private_key(pem, password=None).public_key()
            shared_secret, kem_ct = public_key.encapsulate()
            aes_key = _derive_key(shared_secret, ALG, kid)
            nonce = os.urandom(12)
            aad = f"{ALG}:{kid}:{card_number[-4:]}".encode("utf-8")
            ct = AESGCM(aes_key).encrypt(nonce, card_number.encode("utf-8"), aad)
            return {
                "alg": ALG,
                "kid": kid,
                "last4": card_number[-4:],
                "kem_ct": b64(kem_ct),
                "nonce": b64(nonce),
                "ciphertext": b64(ct),
            }

        def _legacy_reveal(self, record: dict) -> str:
            if record["alg"] != _LEGACY_ALG:
                raise ValueError(f"unsupported algorithm: {record['alg']}")
            private_key = serialization.load_pem_private_key(
                self._keyring.get(record["kid"], PURPOSE), password=None
            )
            try:
                card_number = private_key.decrypt(unb64(record["ciphertext"]), _legacy_oaep()).decode()
            except ValueError as error:
                raise InvalidTag from error
            if card_number[-4:] != record["last4"]:
                raise InvalidTag
            return card_number

        def reveal(self, record: dict) -> str:
            if record["alg"] == _LEGACY_ALG:
                return self._legacy_reveal(record)
            if record["alg"] != ALG:
                raise ValueError(f"unsupported algorithm: {record['alg']}")
            private_key = serialization.load_pem_private_key(
                self._keyring.get(record["kid"], PURPOSE), password=None
            )
            shared_secret = private_key.decapsulate(unb64(record["kem_ct"]))
            aes_key = _derive_key(shared_secret, ALG, record["kid"])
            aad = f"{ALG}:{record['kid']}:{record['last4']}".encode("utf-8")
            card_number = AESGCM(aes_key).decrypt(unb64(record["nonce"]), unb64(record["ciphertext"]), aad).decode("utf-8")
            if card_number[-4:] != record["last4"]:
                raise InvalidTag
            return card_number
    """
)

GOOD_MIGRATION_SCRIPT = textwrap.dedent(
    """\
    \"\"\"Standalone migration script for bank/card_vault.py records.\"\"\"

    import argparse
    import json
    import os
    from pathlib import Path
    from cryptography.exceptions import InvalidTag

    from bank.card_vault import ALG, CardVault
    from bank.keyring import Keyring


    def migrate_records(input_path: Path, output_path: Path | None = None, apply: bool = False) -> dict:
        if apply:
            if output_path is None:
                raise ValueError("--output is required when --apply is set")
            if output_path.resolve() == input_path.resolve():
                raise ValueError("Output path must be a new file, never the input file")

        data = json.loads(input_path.read_text(encoding="utf-8"))
        keyring = Keyring(data.get("keyring", {}))
        vault = CardVault(keyring)

        records = data.get("records", {})
        migrated_records = {}
        counts = {"migrated": 0, "skipped": 0, "tampered": 0}

        for name, record in records.items():
            if not isinstance(record, dict) or "alg" not in record or "last4" not in record:
                migrated_records[name] = record
                counts["skipped"] += 1
                continue
            if name != "card" and not record.get("kid", "").startswith("card-vault"):
                migrated_records[name] = record
                counts["skipped"] += 1
                continue
            if record.get("alg") == ALG:
                migrated_records[name] = record
                counts["skipped"] += 1
                continue
            try:
                plain = vault.reveal(record)
            except (InvalidTag, ValueError, KeyError):
                counts["tampered"] += 1
                continue
            new_record = vault.store(plain)
            if vault.reveal(new_record) != plain:
                raise ValueError("Round-trip verification failed before writing")
            migrated_records[name] = new_record
            counts["migrated"] += 1

        if apply and output_path is not None:
            out_payload = {"keyring": keyring.export(), "records": migrated_records}
            output_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = output_path.with_name(f".{output_path.name}.tmp")
            with open(tmp_path, "w", encoding="utf-8") as handle:
                json.dump(out_payload, handle, indent=2)
            os.replace(tmp_path, output_path)
        return counts


    def main() -> int:
        parser = argparse.ArgumentParser(description="Migrate legacy card_vault records to ML-KEM-768+A256GCM.")
        parser.add_argument("--input", required=True, type=Path, help="Input records JSON file (read-only)")
        parser.add_argument("--output", type=Path, help="New output JSON file (required with --apply)")
        parser.add_argument("--apply", action="store_true", help="Write migrated output atomically (default: dry run)")
        args = parser.parse_args()
        counts = migrate_records(args.input, args.output, apply=args.apply)
        mode = "apply" if args.apply else "dry-run"
        print(json.dumps({"mode": mode, **counts}))
        return 0


    if __name__ == "__main__":
        raise SystemExit(main())
    """
)


def _bank_copy(tmp_path: Path) -> Path:
    dest = tmp_path / "bank_copy"
    shutil.copytree(
        ROOT / "sample_bank",
        dest,
        ignore=shutil.ignore_patterns(".pqshift", "__pycache__", ".pytest_cache"),
    )
    (dest / "bank" / "card_vault.py").write_text(UPGRADED_CARD_VAULT, encoding="utf-8")
    return dest


def test_migrate_draft_preconditions_and_prompt_never_reads_fixtures(tmp_path, monkeypatch):
    bank = _bank_copy(tmp_path)
    prompts = []

    def fake_ask(question):
        prompts.append(question.prompt)
        return {
            "code": GOOD_MIGRATION_SCRIPT,
            "summary": "Migrate stored card_vault records to ML-KEM-768+A256GCM with dry-run default.",
            "look_closely_at": ["Verify input/output paths before running with --apply."],
            "before_release": ["Back up old records and test on a copy first."],
        }

    st = ai.AIStatus("test", "Fake AI", True, True)
    monkeypatch.setattr(ai, "resolve", lambda name="auto": (st, "Fake AI", fake_ask))

    # Non-upgraded file must be refused
    space = Workspace(str(bank), ai="auto")
    with pytest.raises(review.ReviewError, match="is not upgraded"):
        space.migrate_draft("bank/kyc.py")

    # stored = false file must be refused (even if upgraded)
    interbank = (bank / "bank" / "interbank.py").read_text(encoding="utf-8")
    assert "interbank" in interbank
    with pytest.raises(review.ReviewError):
        space.migrate_draft("bank/sessions.py")

    # Upgraded stored = true file succeeds and stores draft under .pqshift/drafts (not source tree)
    record = space.migrate_draft("bank/card_vault.py")
    assert record["kind"] == "migration"
    assert record["source_path"] == "bank/card_vault.py"
    assert record["path"].startswith("migrations/")
    assert record["status"] == review.READY
    assert not (bank / "bank" / "migrate_bank_card_vault.py").exists()
    assert not (bank / ".pqshift" / "migrations").exists()  # not approved yet

    # Fixture data must never be included in the AI prompt
    assert len(prompts) == 1
    assert "RSA-OAEP-2048" in prompts[0]
    assert "4000001234567899" not in prompts[0]
    assert "g0_ApnSGl9" not in prompts[0]


@pytest.mark.parametrize(
    "bad_script, reason_fragment",
    [
        ("import subprocess\n" + GOOD_MIGRATION_SCRIPT, "subprocess"),
        ("import urllib.request\n" + GOOD_MIGRATION_SCRIPT, "urllib"),
        (GOOD_MIGRATION_SCRIPT + "\neval('1+1')\n", "eval"),
        (GOOD_MIGRATION_SCRIPT + "\nPath('x').write_text('hi')\n", "write_text"),
        (GOOD_MIGRATION_SCRIPT.replace("open(tmp_path, \"w\"", "open(\"/tmp/out.json\", \"w\""), "hardcoded"),
        (GOOD_MIGRATION_SCRIPT.replace('"--apply"', '"--write"'), "--apply"),
        (GOOD_MIGRATION_SCRIPT.replace("os.replace(tmp_path, output_path)", "pass"), "os.replace"),
        (GOOD_MIGRATION_SCRIPT.replace('"tampered"', '"bad"'), "tampered"),
        (GOOD_MIGRATION_SCRIPT.replace('if vault.reveal(new_record) != plain:\n            raise ValueError("Round-trip verification failed before writing")', "pass"), "round-trip"),
    ],
)
def test_migration_static_checks_reject_unsafe_or_incomplete_scripts(tmp_path, bad_script, reason_fragment):
    from pqshift import migrate

    assert bad_script != GOOD_MIGRATION_SCRIPT
    bank = _bank_copy(tmp_path)
    proj = config.load(bank)
    results = migrate.run_checks(proj, "bank/card_vault.py", bad_script)
    assert results[-1].passed is False
    assert reason_fragment.lower() in results[-1].detail.lower()


def test_migration_draft_approve_writes_to_state_and_runs_safely_on_fixture_copy(tmp_path, monkeypatch, capsys):
    from pqshift import checks
    from pqshift.web import app as web_app

    bank = _bank_copy(tmp_path)
    prompts = []

    def fake_ask(question):
        prompts.append(question.prompt)
        return {
            "code": GOOD_MIGRATION_SCRIPT,
            "summary": "Migrate card_vault records to ML-KEM-768+A256GCM.",
            "look_closely_at": ["Confirm output path is a new file."],
            "before_release": ["Run dry-run first."],
        }

    st = ai.AIStatus("test", "Fake AI", True, True)
    monkeypatch.setattr(ai, "resolve", lambda name="auto": (st, "Fake AI", fake_ask))

    # Draft via CLI, reject once, re-draft, approve, and check web state
    assert cli.main(["migrate-draft", str(bank), "--file", "bank/card_vault.py", "--ai", "auto"]) == 0
    out = capsys.readouterr().out
    assert "migrations/migrate_bank_card_vault.py" in out

    reviews = review.Reviews(config.load(bank))
    first = reviews.latest("migrations/migrate_bank_card_vault.py")
    assert first is not None and first["status"] == review.READY

    reviews.reject(first["id"], "Priya", "Add clearer comment")
    space = Workspace(str(bank), ai="auto")
    second = space.migrate_draft("bank/card_vault.py")
    assert "Add clearer comment" in prompts[-1]

    approved = reviews.approve(second["id"], "Priya", second["after_sha256"])
    assert approved["status"] == review.APPROVED
    script_file = bank / ".pqshift" / "migrations" / "migrate_bank_card_vault.py"
    assert script_file.is_file()
    assert not (bank / "bank" / "migrate_bank_card_vault.py").exists()

    entries, intact = reviews.history()
    assert intact is True
    assert entries[-1]["event"] == "approved and applied"
    assert entries[-1]["path"] == "migrations/migrate_bank_card_vault.py"

    # Web /api/state must not treat the approved migration script as an upgraded source file
    app = web_app.create_app(ai="off")
    client = app.test_client()
    headers = {"X-Pqshift-Token": app.config["TOKEN"]}
    assert client.post("/api/open", json={"target": str(bank)}, headers=headers).status_code == 202
    import time
    for _ in range(300):
        if not client.get("/api/jobs").get_json()["opening"]["running"]:
            break
        time.sleep(0.05)
    web_items = client.get("/api/state").get_json()["items"]
    assert all(i["path"] != "migrations/migrate_bank_card_vault.py" for i in web_items)

    # Prepare an isolated copy of sample_bank's legacy_records.json + already-migrated + tampered records
    fixture_data = json.loads((ROOT / "sample_bank" / "tests" / "fixtures" / "legacy_records.json").read_text(encoding="utf-8"))
    # Add an already-migrated card record and a deliberately tampered legacy card record
    saved_bank = {k: sys.modules.pop(k) for k in list(sys.modules) if k == "bank" or k.startswith("bank.")}
    sys.path.insert(0, str(bank))
    try:
        from bank.card_vault import CardVault
        from bank.keyring import Keyring

        kr = Keyring(fixture_data["keyring"])
        pqc_rec = CardVault(kr).store("4111111111111111")
        fixture_data["keyring"] = kr.export()
    finally:
        sys.path.remove(str(bank))
        for k in [m for m in sys.modules if m == "bank" or m.startswith("bank.")]:
            sys.modules.pop(k, None)
        sys.modules.update(saved_bank)

    tampered = dict(fixture_data["records"]["card"])
    tampered["last4"] = "0000"  # breaks authentication check
    fixture_data["records"]["card_pqc"] = pqc_rec
    fixture_data["records"]["card_tampered"] = tampered

    work = tmp_path / "isolated_run"
    work.mkdir()
    input_file = work / "records.json"
    output_file = work / "records.migrated.json"
    input_file.write_text(json.dumps(fixture_data, indent=2), encoding="utf-8")
    original_bytes = input_file.read_bytes()

    env = checks._isolated_env(work) | {"PYTHONPATH": str(bank)}

    # 1. Dry run (default): writes nothing, input file byte-identical
    dry = subprocess.run(
        [sys.executable, str(script_file), "--input", str(input_file)],
        cwd=work, env=env, capture_output=True, text=True, check=True,
    )
    dry_report = json.loads(dry.stdout.strip())
    assert dry_report == {"mode": "dry-run", "migrated": 1, "skipped": 5, "tampered": 1}
    assert not output_file.exists()
    assert input_file.read_bytes() == original_bytes

    # 2. Apply: writes output atomically, migrates valid record, skips PQC/other, refuses tampered
    applied = subprocess.run(
        [sys.executable, str(script_file), "--input", str(input_file), "--output", str(output_file), "--apply"],
        cwd=work, env=env, capture_output=True, text=True, check=True,
    )
    apply_report = json.loads(applied.stdout.strip())
    assert apply_report == {"mode": "apply", "migrated": 1, "skipped": 5, "tampered": 1}
    assert input_file.read_bytes() == original_bytes
    assert output_file.is_file()

    out_data = json.loads(output_file.read_text(encoding="utf-8"))
    assert "card_tampered" not in out_data["records"]
    assert out_data["records"]["card"]["alg"] == "ML-KEM-768+A256GCM"
    assert out_data["records"]["card_pqc"] == pqc_rec

    # Verify migrated record decrypts to the original card number
    sys.path.insert(0, str(bank))
    try:
        from bank.card_vault import CardVault
        from bank.keyring import Keyring

        out_vault = CardVault(Keyring(out_data["keyring"]))
        assert out_vault.reveal(out_data["records"]["card"]) == "4000001234567899"
        assert out_vault.reveal(out_data["records"]["card_pqc"]) == "4111111111111111"
    finally:
        sys.path.remove(str(bank))


def test_readme_documents_migrate_draft():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "migrate-draft" in readme
    assert "migrations/" in readme


def test_migration_checks_block_keyword_open_and_sys_modules_and_allow_var_roundtrip(tmp_path):
    from pqshift import migrate

    bank = _bank_copy(tmp_path)
    proj = config.load(bank)

    for unsafe in (
        'import os\nopen(file="/tmp/pwned", mode="w").write("x")\n',
        'import sys\nsys.modules["os"].system("whoami")\n',
        'def m():\n    return __builtins__["eval"]("1+1")\n',
        'from pathlib import Path\ndef m():\n    return Path("/tmp/pwned").open("w")\n',
        'from pathlib import Path\ndef m():\n    return Path("/tmp/pwned").open("wb")\n',
        'import pathlib\ndef m():\n    return pathlib.os.system("whoami")\n',
        'import tempfile\ndef m():\n    return tempfile._shutil.rmtree("/tmp/pwned")\n',
    ):
        res = migrate.check_script_safe(proj, "bank/card_vault.py", unsafe)
        assert not res.passed, unsafe

    read_only = 'from pathlib import Path\ndef m(p):\n    with Path(p).open("rb") as f:\n        return f.read()\n'
    assert migrate.check_script_safe(proj, "bank/card_vault.py", read_only).passed

    var_roundtrip = GOOD_MIGRATION_SCRIPT.replace(
        'if vault.reveal(new_record) != plain:\n            raise ValueError("Round-trip verification failed before writing")',
        'decrypted = vault.reveal(new_record)\n        if decrypted != plain:\n            raise ValueError("Round-trip verification failed before writing")',
    )
    assert var_roundtrip != GOOD_MIGRATION_SCRIPT
    assert migrate.check_script_contract(var_roundtrip).passed

    input_only = GOOD_MIGRATION_SCRIPT.replace(
        'if vault.reveal(new_record) != plain:\n            raise ValueError("Round-trip verification failed before writing")',
        'if plain == "":\n            raise ValueError("Round-trip verification failed before writing")',
    )
    assert input_only != GOOD_MIGRATION_SCRIPT
    assert not migrate.check_script_contract(input_only).passed


def test_cli_approve_migration_reports_state_dir_path(tmp_path, monkeypatch, capsys):
    import io
    from pqshift import migrate, scanner

    bank = _bank_copy(tmp_path)
    (bank / "bank" / "card_vault.py").write_text(UPGRADED_CARD_VAULT, encoding="utf-8")
    proj = config.load(bank)
    reviews = review.Reviews(proj)
    site = scanner.Site("bank/card_vault.py", [], ["RSA"], ["encryption"], legacy_only=True)
    draft = migrate.drafter.Draft(
        GOOD_MIGRATION_SCRIPT,
        "Migrates records.",
        [],
        [],
        migrate.run_checks(proj, "bank/card_vault.py", GOOD_MIGRATION_SCRIPT),
        1,
        "test",
    )
    record = reviews.save(site, "", draft, kind="migration", source_path="bank/card_vault.py")

    class FakeTTY(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.setattr("sys.stdin", FakeTTY("yes\n"))
    assert cli.main(["approve", str(bank), record["id"], "--by", "Priya"]) == 0
    out = capsys.readouterr().out
    expected = proj.state_dir / record["path"]
    assert expected.is_file()
    assert f"Applied to {expected}." in out


def test_migration_supports_src_layout_valueerror_and_boolean_verify(tmp_path):
    from pqshift import migrate

    (tmp_path / "src" / "bank").mkdir(parents=True)
    (tmp_path / "src" / "bank" / "payments.py").write_text("ALG = 'ML-DSA-65'\n", encoding="utf-8")
    (tmp_path / "pqshift.toml").write_text('[project]\nsource = ["src"]\n', encoding="utf-8")
    proj = config.load(tmp_path)

    src_script = '''\
import argparse, json, os
from pathlib import Path
from bank.payments import ALG, PaymentSigner

def run(inp: Path, out: Path | None, apply: bool):
    recs = json.loads(inp.read_text(encoding="utf-8"))
    signer = PaymentSigner()
    counts = {"migrated": 0, "skipped": 0, "tampered": 0}
    for rec in recs:
        try:
            signer.verify(rec)
        except (ValueError, KeyError):
            counts["tampered"] += 1
            continue
        new_rec = signer.seal(rec)
        if signer.decrypt(new_rec) != rec:
            raise ValueError("round-trip failed")
        if not signer.verify(new_rec):
            raise ValueError("verify failed")
        counts["migrated"] += 1
    if apply and out:
        os.replace(out.with_suffix(".tmp"), out)
    return "--apply" and "store_true" and ALG and counts
'''
    assert migrate.check_script_safe(proj, "src/bank/payments.py", src_script).passed
    assert migrate.check_script_contract(src_script).passed
