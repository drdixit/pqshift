import json
from pathlib import Path

import jsonschema
import pytest
from referencing import Registry, Resource

from pqshift import cli, config, export, ranking, scanner
from pqshift.workspace import Workspace

SCHEMAS = Path(__file__).resolve().parent / "schemas"
FIXTURES = Path(__file__).resolve().parent / "fixtures"
ROOT = Path(__file__).resolve().parent.parent


def _validate_cyclonedx(data: dict) -> None:
    bom = json.loads((SCHEMAS / "bom-1.6.schema.json").read_text(encoding="utf-8"))
    spdx = json.loads((SCHEMAS / "spdx.schema.json").read_text(encoding="utf-8"))
    jsf = json.loads((SCHEMAS / "jsf-0.82.schema.json").read_text(encoding="utf-8"))
    registry = Registry().with_resources(
        [
            ("spdx.schema.json", Resource.from_contents(spdx)),
            ("jsf-0.82.schema.json", Resource.from_contents(jsf)),
            ("http://cyclonedx.org/schema/spdx.schema.json", Resource.from_contents(spdx)),
            ("http://cyclonedx.org/schema/jsf-0.82.schema.json", Resource.from_contents(jsf)),
        ]
    )
    jsonschema.Draft7Validator(bom, registry=registry).validate(data)


def _validate_sarif(data: dict) -> None:
    sarif = json.loads((SCHEMAS / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
    jsonschema.Draft4Validator(sarif).validate(data)


def test_cyclonedx_and_sarif_export_validate_against_official_schemas_and_are_deterministic(tmp_path):
    space = Workspace(str(ROOT / "sample_bank"), ai="off")
    cdx_first = export.to_cyclonedx(space)
    cdx_second = export.to_cyclonedx(space)
    assert cdx_first == cdx_second
    assert "timestamp" not in cdx_first.get("metadata", {})
    _validate_cyclonedx(cdx_first)

    sarif_first = export.to_sarif(space)
    sarif_second = export.to_sarif(space)
    assert sarif_first == sarif_second
    _validate_sarif(sarif_first)

    # CLI export writes identical JSON to disk.
    out_cdx = tmp_path / "cbom.json"
    out_sarif = tmp_path / "results.sarif"
    assert cli.main(["export", str(ROOT / "sample_bank"), "--format", "cyclonedx", "--ai", "off", "-o", str(out_cdx)]) == 0
    assert cli.main(["export", str(ROOT / "sample_bank"), "--format", "sarif", "--ai", "off", "-o", str(out_sarif)]) == 0
    assert json.loads(out_cdx.read_text(encoding="utf-8")) == cdx_first
    assert json.loads(out_sarif.read_text(encoding="utf-8")) == sarif_first


def test_sample_bank_matches_golden_exports(monkeypatch):
    from datetime import date as real_date

    class FixedDate(real_date):
        @classmethod
        def today(cls):
            return cls(2026, 12, 26)

    monkeypatch.setattr(ranking, "date", FixedDate)
    space = Workspace(str(ROOT / "sample_bank"), ai="off")
    cdx_golden = json.loads((FIXTURES / "sample_bank.cdx.json").read_text(encoding="utf-8"))
    sarif_golden = json.loads((FIXTURES / "sample_bank.sarif.json").read_text(encoding="utf-8"))
    assert export.to_cyclonedx(space) == cdx_golden
    assert export.to_sarif(space) == sarif_golden


def test_saved_private_key_snippet_and_key_material_are_never_exported(tmp_path):
    secret_marker = "MIIEowIBAAKCAQEA7fakeprivatekeymaterial999"
    pem = f'KEY = """\n-----BEGIN RSA PRIVATE KEY-----\n{secret_marker}\n-----END RSA PRIVATE KEY-----\n"""\n'
    (tmp_path / "app").mkdir()
    (tmp_path / "app/keys.py").write_text(pem, encoding="utf-8")
    (tmp_path / "pqshift.toml").write_text('[project]\nsource = ["app"]\n', encoding="utf-8")

    space = Workspace(str(tmp_path), ai="off")
    cdx_text = json.dumps(export.to_cyclonedx(space))
    sarif_text = json.dumps(export.to_sarif(space))
    assert secret_marker not in cdx_text
    assert "BEGIN RSA PRIVATE KEY" not in cdx_text
    assert secret_marker not in sarif_text
    assert "BEGIN RSA PRIVATE KEY" not in sarif_text


def test_scan_fail_on_gate_exit_codes(tmp_path, capsys):
    # sample_bank has Fix now (98, 83), Fix next (70, 67, 64, 54), and Plan (40) items.
    for band in ("fix-now", "fix-next", "plan"):
        assert cli.main(["scan", str(ROOT / "sample_bank"), "--ai", "off", "--fail-on", band]) == 3
        err = capsys.readouterr().err
        assert "--fail-on" in err

    # Clean project with only symmetric crypto passes all --fail-on gates with exit code 0.
    (tmp_path / "app").mkdir()
    (tmp_path / "app/sym.py").write_text("import hashlib\n", encoding="utf-8")
    (tmp_path / "pqshift.toml").write_text('[project]\nsource = ["app"]\n', encoding="utf-8")
    assert cli.main(["scan", str(tmp_path), "--ai", "off", "--fail-on", "plan"]) == 0

    # Errors still return exit code 1.
    assert cli.main(["scan", str(tmp_path / "missing"), "--ai", "off", "--fail-on", "plan"]) == 1


def test_cyclonedx_labels_mixed_role_algorithms_individually(tmp_path):
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "mixed.py").write_text(
        "from cryptography.hazmat.primitives import hashes\n"
        "from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa\n"
        "def seal_and_sign(pub, sk, data):\n"
        "    ct = pub.encrypt(data, padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None))\n"
        "    sig = sk.sign(ct)\n"
        "    return ct, sig\n"
        "def make_keys():\n"
        "    return rsa.generate_private_key(65537, 2048), ed25519.Ed25519PrivateKey.generate()\n",
        encoding="utf-8",
    )
    (tmp_path / "pqshift.toml").write_text('[project]\nsource = ["app"]\n', encoding="utf-8")
    cdx = export.to_cyclonedx(Workspace(str(tmp_path), ai="off"))
    _validate_cyclonedx(cdx)
    primitives = {c["name"]: c["cryptoProperties"]["algorithmProperties"]["primitive"] for c in cdx["components"]}
    assert primitives["RSA"] == "pke"
    assert primitives["Ed25519"] == "signature"
