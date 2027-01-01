import json
import os
import stat
import textwrap

import pytest

from pqshift import cli, config


def test_keygen_creates_mldsa65_key_refuses_overwrite_and_never_prints_private_key(tmp_path, monkeypatch, capsys):
    pq_home = tmp_path / "pqhome"
    monkeypatch.setenv("PQSHIFT_HOME", str(pq_home))

    code = cli.main(["keygen", "--name", "Priya Sharma"])
    assert code == 0
    out = capsys.readouterr().out
    assert "SHA256:" in out
    assert "PRIVATE KEY" not in out

    reviewers_dir = pq_home / "reviewers"
    files = list(reviewers_dir.glob("*.pem"))
    assert len(files) == 1
    key_file = files[0]
    raw_text = key_file.read_text(encoding="utf-8")
    assert "BEGIN PRIVATE KEY" in raw_text
    assert raw_text not in out

    if os.name == "posix":
        assert stat.S_IMODE(reviewers_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(key_file.stat().st_mode) == 0o600

    # Refuses to overwrite existing key
    assert cli.main(["keygen", "--name", "Priya Sharma"]) == 1
    err = capsys.readouterr().err
    assert "already exists" in err.lower()
    assert key_file.read_text(encoding="utf-8") == raw_text


def test_policy_require_signed_approval_defaults_false_and_validates_bool(tmp_path):
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "pqshift.toml").write_text(
        '[project]\nname = "demo"\nsource = ["."]\n',
        encoding="utf-8",
    )
    assert config.load(tmp_path).policy.require_signed_approval is False

    (tmp_path / "pqshift.toml").write_text(
        '[project]\nname = "demo"\nsource = ["."]\n\n[policy]\nrequire_signed_approval = true\n',
        encoding="utf-8",
    )
    assert config.load(tmp_path).policy.require_signed_approval is True

    (tmp_path / "pqshift.toml").write_text(
        '[project]\nname = "demo"\nsource = ["."]\n\n[policy]\nrequire_signed_approval = "yes"\n',
        encoding="utf-8",
    )
    with pytest.raises(config.ConfigError, match="require_signed_approval"):
        config.load(tmp_path)


def _save_ready_draft(project):
    from pqshift import drafter, review, scanner
    from conftest import PQC_VAULT, RSA_VAULT, reply

    site = scanner.scan(project)[0]
    draft = drafter.write_draft(project, site, RSA_VAULT, lambda q: reply(PQC_VAULT), "test")
    return review.Reviews(project).save(site, RSA_VAULT, draft)


def test_signed_approve_and_reject_verify_and_detect_tampering_or_wrong_key(project, tmp_path, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from pqshift import review

    monkeypatch.setenv("PQSHIFT_HOME", str(tmp_path / "pqhome"))
    assert cli.main(["keygen", "--name", "Priya"]) == 0

    reviews = review.Reviews(project)
    first = _save_ready_draft(project)
    reviews.approve(first["id"], "Priya", first["after_sha256"])

    entries, intact = reviews.history()
    assert intact is True
    assert [e["signature_status"] for e in entries] == ["unsigned", "valid"]
    approved_entry = entries[1]
    assert approved_entry["event"] == "approved and applied"
    assert "-----BEGIN PUBLIC KEY-----" in approved_entry["public_key"]
    assert "PRIVATE KEY" not in json.dumps(approved_entry)

    # Tampering any field fails verification (even if hash chain were intact)
    raw_lines = reviews.log_path.read_text(encoding="utf-8").splitlines()
    tampered = json.loads(raw_lines[1])
    tampered["by"] = "Mallory"
    reviews.log_path.write_text("\n".join([raw_lines[0], json.dumps(tampered, sort_keys=True)]) + "\n", encoding="utf-8")
    bad_entries, bad_intact = reviews.history()
    assert bad_intact is False
    assert bad_entries[1]["signature_status"] == "invalid"

    # Replacing public_key with another key fails verification
    other_pub = mldsa.MLDSA65PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    wrong_key = json.loads(raw_lines[1])
    wrong_key["public_key"] = other_pub
    reviews.log_path.write_text("\n".join([raw_lines[0], json.dumps(wrong_key, sort_keys=True)]) + "\n", encoding="utf-8")
    wrong_entries, wrong_intact = reviews.history()
    assert wrong_intact is False
    assert wrong_entries[1]["signature_status"] == "invalid"


def test_legacy_unsigned_logs_load_as_unsigned_without_error(project, tmp_path, monkeypatch):
    from pqshift import review

    monkeypatch.setenv("PQSHIFT_HOME", str(tmp_path / "pqhome"))
    reviews = review.Reviews(project)
    rec = _save_ready_draft(project)
    reviews.approve(rec["id"], "LegacyReviewer", rec["after_sha256"])

    entries, intact = reviews.history()
    assert intact is True
    assert all(e["signature_status"] == "unsigned" for e in entries)


def test_require_signed_approval_blocks_missing_key_without_writing_anything(project, tmp_path, monkeypatch):
    from pqshift import review, signing

    monkeypatch.setenv("PQSHIFT_HOME", str(tmp_path / "pqhome"))
    toml = project.root / "pqshift.toml"
    toml.write_text(toml.read_text(encoding="utf-8") + "\nrequire_signed_approval = true\n", encoding="utf-8")
    # Append inside [policy] cleanly
    toml_text = (project.root / "pqshift.toml").read_text(encoding="utf-8")
    # Actually place it right under [policy]
    toml.write_text(
        toml_text.replace("\nrequire_signed_approval = true\n", "").replace("[policy]\n", "[policy]\nrequire_signed_approval = true\n"),
        encoding="utf-8",
    )
    enforced = config.load(project.root)
    assert enforced.policy.require_signed_approval is True

    reviews = review.Reviews(enforced)
    rec = _save_ready_draft(enforced)
    before_source = (enforced.root / "app/vault.py").read_text(encoding="utf-8")
    before_log = reviews.log_path.read_text(encoding="utf-8")

    with pytest.raises((review.ReviewError, signing.SigningError), match="does not have a key"):
        reviews.approve(rec["id"], "UnsignedBob", rec["after_sha256"])

    assert (enforced.root / "app/vault.py").read_text(encoding="utf-8") == before_source
    assert reviews.get(rec["id"])["status"] == review.READY
    assert reviews.log_path.read_text(encoding="utf-8") == before_log

    # Now generate a key for Priya and approve successfully
    assert cli.main(["keygen", "--name", "Priya"]) == 0
    reviews.approve(rec["id"], "Priya", rec["after_sha256"])
    entries, intact = reviews.history()
    assert intact is True
    assert entries[-1]["signature_status"] == "valid"


def test_corrupted_key_file_raises_instead_of_silently_downgrading(project, tmp_path, monkeypatch):
    from pqshift import review, signing

    pq_home = tmp_path / "pqhome"
    monkeypatch.setenv("PQSHIFT_HOME", str(pq_home))
    assert cli.main(["keygen", "--name", "Priya"]) == 0
    key_file = next((pq_home / "reviewers").glob("*.pem"))
    key_file.write_text("not a pem key", encoding="utf-8")

    reviews = review.Reviews(project)
    rec = _save_ready_draft(project)
    with pytest.raises(signing.SigningError):
        reviews.approve(rec["id"], "Priya", rec["after_sha256"])


def test_web_and_cli_reject_unsigned_approval_when_required(project, tmp_path, monkeypatch):
    import io
    import time
    from pqshift.web import app as web_app

    monkeypatch.setenv("PQSHIFT_HOME", str(tmp_path / "pqhome"))
    toml = project.root / "pqshift.toml"
    toml.write_text(
        toml.read_text(encoding="utf-8").replace("[policy]\n", "[policy]\nrequire_signed_approval = true\n"),
        encoding="utf-8",
    )
    proj = config.load(project.root)
    rec = _save_ready_draft(proj)
    before = (proj.root / "app/vault.py").read_text(encoding="utf-8")

    app = web_app.create_app(ai="off")
    client = app.test_client()
    headers = {"X-Pqshift-Token": app.config["TOKEN"]}
    assert client.post("/api/open", json={"target": str(proj.root)}, headers=headers).status_code == 202
    for _ in range(300):
        if not client.get("/api/jobs").get_json()["opening"]["running"]:
            break
        time.sleep(0.05)

    res = client.post(
        "/api/approve",
        json={"draft": rec["id"], "reviewer": "Priya", "sha256": rec["after_sha256"]},
        headers=headers,
    )
    assert res.status_code == 409
    assert "does not have a key" in res.get_json()["error"]
    assert (proj.root / "app/vault.py").read_text(encoding="utf-8") == before

    class FakeTTY(io.StringIO):
        def isatty(self):
            return True

    monkeypatch.setattr("sys.stdin", FakeTTY("yes\n"))
    assert cli.main(["approve", str(proj.root), rec["id"], "--by", "Priya"]) == 1
    assert (proj.root / "app/vault.py").read_text(encoding="utf-8") == before


def test_cli_log_and_web_api_and_ui_show_signature_markers(project, tmp_path, monkeypatch, capsys):
    import time
    from pqshift import review
    from pqshift.web import app as web_app
    from conftest import ROOT

    monkeypatch.setenv("PQSHIFT_HOME", str(tmp_path / "pqhome"))
    assert cli.main(["keygen", "--name", "Priya"]) == 0
    capsys.readouterr()

    app = web_app.create_app(ai="off")
    client = app.test_client()
    headers = {"X-Pqshift-Token": app.config["TOKEN"]}
    assert client.post("/api/open", json={"target": str(project.root)}, headers=headers).status_code == 202
    for _ in range(300):
        if not client.get("/api/jobs").get_json()["opening"]["running"]:
            break
        time.sleep(0.05)

    rec = _save_ready_draft(project)
    res = client.post(
        "/api/approve",
        json={"draft": rec["id"], "reviewer": "Priya", "sha256": rec["after_sha256"]},
        headers=headers,
    )
    assert res.status_code == 200

    state = client.get("/api/state").get_json()
    assert state["log_intact"] is True
    assert state["log"][0]["signature_status"] == "valid"
    assert state["log"][1]["signature_status"] == "unsigned"
    assert "PRIVATE KEY" not in json.dumps(state)

    assert cli.main(["log", str(project.root)]) == 0
    log_out = capsys.readouterr().out
    assert "signed:valid" in log_out
    assert "unsigned" in log_out

    # Tamper and confirm CLI log reports signed:INVALID and returns 1
    reviews = review.Reviews(project)
    lines = reviews.log_path.read_text(encoding="utf-8").splitlines()
    bad = json.loads(lines[1])
    bad["by"] = "Mallory"
    reviews.log_path.write_text("\n".join([lines[0], json.dumps(bad, sort_keys=True)]) + "\n", encoding="utf-8")
    assert cli.main(["log", str(project.root)]) == 1
    bad_out = capsys.readouterr().out
    assert "signed:INVALID" in bad_out

    js = (ROOT / "pqshift" / "web" / "static" / "status.js").read_text(encoding="utf-8")
    assert "signature_status" in js
    assert "innerHTML" not in js


def test_readme_documents_signed_approval_limits():
    from conftest import ROOT

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "keygen" in readme
    assert "require_signed_approval" in readme
    assert "holder of the key" in readme.lower()
    assert "deleting the last" in readme.lower() or "deleting trailing" in readme.lower()
