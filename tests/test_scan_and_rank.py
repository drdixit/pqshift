import pytest

from pqshift import codeview, config, ranking, scanner
from pqshift.config import Asset, Policy
from pqshift.scanner import Finding, Site

from conftest import ROOT


def site(role, severity="high"):
    return Site("x.py", [Finding("x.py", 1, "r", "RSA", "kem", severity, "", "")], ["RSA"], [role])


def asset(**changes):
    values = dict(path="x.py", data="Data", sensitivity="confidential", protect_years=10,
                  exposure="internal", stored=True, owner="Me")
    return Asset(**{**values, **changes})


@pytest.fixture(scope="module")
def bank():
    # A copy of the original settings and code would drift, so check roles on code we control
    # elsewhere and only use the real sample for the end-to-end order.
    project = config.load(ROOT / "sample_bank")
    return ranking.rank(project, scanner.scan(project), year=2026)


def test_the_bank_ranking_is_ordered_and_explained(bank):
    todo = [r for r in bank if not r.site.legacy_only]
    assert [r.score for r in todo] == sorted((r.score for r in todo), reverse=True)
    assert all(r.asset.declared for r in bank)
    for item in bank:
        assert all(0 <= p.points <= p.out_of and p.reason for p in item.parts)
        assert sum(p.out_of for p in item.parts) == 100


@pytest.mark.parametrize(
    "code, role",
    [
        ("key.sign(d, padding.PSS(m, 32), h)", "signature"),
        ("key.sign(d, padding.PKCS1v15(), h)", "signature"),
        ("pub.verify(s, d, padding=padding.PKCS1v15(), algorithm=h)", "signature"),
        ("pub.encrypt(d, padding.PKCS1v15())", "encryption"),
        ("pub.encrypt(d, padding.OAEP(m, h, None))", "encryption"),
        ("key.sign(d, ec.ECDSA(h))", "signature"),
        ("key.exchange(ec.ECDH(), peer)", "key agreement"),
    ],
)
def test_the_reader_works_out_what_a_key_is_for(code, role):
    source = f"from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa\n{code}\n"
    assert codeview.read(source)[1] == {role}


def test_the_reader_follows_renamed_imports():
    source = (
        "from cryptography.hazmat.primitives.asymmetric import rsa as r\n"
        "from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as X\n"
        "import cryptography.hazmat.primitives.asymmetric.ed25519\n"
        "def make():\n    r.generate_private_key(65537, 2048)\n    X.generate()\n"
        "    cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey.generate()\n"
    )
    uses, roles = codeview.read(source)
    assert [(u.family, u.scope) for u in uses] == [("RSA", "make"), ("X25519", "make"), ("Ed25519", "make")]
    assert roles == {"key agreement", "signature"}


def test_the_scan_catches_signing_that_qscan_misses(project):
    (project.root / "app/seal.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import padding\n"
        "def sign(key, data, h, hint: padding.PSS = None):\n    return key.sign(data, padding.PSS(padding.MGF1(h), 32), h)\n"
    )
    assert not [f for f in scanner.run_qscan(project.root, project.source) if f.file == "app/seal.py"]
    found = {s.path: s for s in scanner.scan(project)}
    assert found["app/seal.py"].roles == ["signature"]
    assert [f.line for f in found["app/seal.py"].findings] == [3], "the type hint on line 2 isn't a finding"
    assert found["app/vault.py"].roles == ["encryption"]


def test_a_project_cannot_switch_off_its_own_scan(project):
    (project.root / "app/quantakrypto.config.json").write_text('{"exclude": ["**/*.py", "vault.py"]}')
    assert "app/vault.py" in {f.file for f in scanner.run_qscan(project.root, project.source)}


def test_more_sensitive_data_scores_higher():
    scores = [ranking.score(site("encryption"), asset(sensitivity=s), Policy(), 2026).score for s in config.SENSITIVITIES]
    assert scores == sorted(scores, reverse=True) and len(set(scores)) == 4


def test_longer_secrecy_scores_higher_and_encryption_beats_signatures():
    def points(role, years):
        return ranking.score(site(role), asset(protect_years=years), Policy(), 2026).score

    assert points("encryption", 25) > points("encryption", 5) > points("encryption", 0)
    assert points("encryption", 25) > points("signature", 25)


def test_undescribed_files_are_treated_as_restricted(project):
    unknown = project.asset("app/mystery.py")
    result = ranking.score(site("encryption"), unknown, project.policy, 2026)
    assert result.parts[0].points == 40
    assert "Nobody has described this file" in result.parts[0].reason


@pytest.mark.parametrize(
    "old, new, message",
    [
        ('"confidential"', '"secret"', "sensitivity for app/vault.py"),
        ("protect_years = 10", "protect_years = -1", "protect_years"),
        ("stored = false", 'stored = "false"', "stored"),
        ("quantum_year", "quantom_year", "policy"),
    ],
)
def test_mistakes_in_the_settings_are_named(project, old, new, message):
    path = project.root / "pqshift.toml"
    path.write_text(path.read_text().replace(old, new))
    with pytest.raises(config.ConfigError, match=message):
        config.load(project.root)


def test_config_rejects_unknown_top_project_and_asset_keys(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8")
    for body, fragment in (
        ('[assets]\npath = "a.py"\n', "unknown section"),
        ('[project]\nsources = ["."]\n', "\\[project\\] has an unknown setting"),
        ('[[asset]]\npath = "a.py"\nsensitivity = "restricted"\nprotect_years = 5\nexposure = "internal"\nstord = false\n', "unknown setting: stord"),
    ):
        (tmp_path / "pqshift.toml").write_text(body, encoding="utf-8")
        with pytest.raises(config.ConfigError, match=fragment):
            config.load(tmp_path)


def test_scanner_compose_draftable_multiline_strings_imports_and_rescan(tmp_path, monkeypatch):
    # 1. Multi-service compose: CHECK before OLD still sets draftable=True
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n  py:\n    image: python:3.12-slim\n  web:\n    image: node:18\n",
        encoding="utf-8",
    )
    (tmp_path / "api.py").write_text("import requests\nrequests.get('https://example.com')\n", encoding="utf-8")
    (tmp_path / "pqshift.toml").write_text('[project]\nsource = ["."]\n', encoding="utf-8")
    monkeypatch.setattr(scanner, "run_qscan", lambda *a, **kw: [])
    report = scanner.survey(config.load(tmp_path))
    compose_site = next(s for s in report.sites if s.path == "docker-compose.yml")
    assert compose_site.draftable is True

    # 2. Assigned triple-quoted string before import rsa + later docstring must not hide import rsa
    py_src = (
        'SQL = """\nSELECT * FROM cards\n"""\n'
        "import rsa\n"
        'def f():\n    """doc"""\n    return 1\n'
    )
    assert [f.rule for f in scanner._extra("app/db.py", py_src)] == ["pqshift-pyca-load"]

    # 3. Multi-line parenthesized import used only in _legacy_* marks legacy_only=True
    ml_src = (
        "from cryptography.hazmat.primitives.asymmetric import (\n"
        "    mlkem,\n"
        "    rsa,\n"
        ")\n"
        "def seal(k: mlkem.MLKEM768PublicKey):\n"
        "    return k.encapsulate()\n"
        "def _legacy_check(k):\n"
        "    return isinstance(k, rsa.RSAPrivateKey)\n"
    )
    ml_findings = [Finding("app/v.py", 3, "python-rsa", "RSA", "kem", "high", "rsa", "rsa,")]
    assert scanner._python_site("app/v.py", ml_findings, ml_src).legacy_only is True

    # 4. Mixed OAEP + PSS assigns OAEP finding category="kem" (not "signature")
    mixed_src = (
        "from cryptography.hazmat.primitives.asymmetric import padding\n"
        "def f(k, m, s, d, h):\n"
        "    k.encrypt(d, padding.OAEP(padding.MGF1(h), h, None))\n"
        "    k.sign(m, padding.PSS(padding.MGF1(h), 32), h)\n"
    )
    mixed_site = scanner._python_site("app/m.py", [], mixed_src)
    oaep_f = next(f for f in mixed_site.findings if f.line == 3)
    pss_f = next(f for f in mixed_site.findings if f.line == 4)
    assert oaep_f.category == "kem" and pss_f.category == "signature"

    # 5. rescan does not duplicate report.not_live
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_x.py").write_text("import rsa\n", encoding="utf-8")
    r2 = scanner.Report(not_live=["tests/test_x.py"])
    scanner.rescan(config.load(tmp_path), r2, "tests/test_x.py", findings=[Finding("tests/test_x.py", 1, "pqshift-pyca-load", "RSA", "kem", "high", "m", "import rsa")])
    assert r2.not_live.count("tests/test_x.py") == 1
