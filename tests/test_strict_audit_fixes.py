"""Regression tests for the strict-audit bug contract."""

import ast
import asyncio
import base64
import io
import json
import sys
import threading
import time
from datetime import date
from pathlib import Path
from unittest import mock

import pytest

from pqshift import (
    antigravity,
    checks,
    checks_other,
    claude,
    cli,
    codeview,
    config,
    drafter,
    languages,
    migrate,
    plan,
    platform,
    review,
    rules,
    scanner,
    signing,
    steps,
    target,
    triage,
    workspace,
)
from pqshift.checks import Check
from pqshift.drafter import Draft
from pqshift.scanner import Finding, Site
from pqshift.web.app import create_app


def test_python_ast_blocks_coding_cookies_and_stdlib_attribute_leaks(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8", newline="\n")
    proj = config.load(tmp_path)

    cookie_payload = "# coding: unicode_escape\n# \\x0aimport subprocess; subprocess.run(['echo', 'ok'])\n"
    assert not checks._valid_python(cookie_payload).passed
    assert not checks.check_safe("x = 1\n", cookie_payload).passed
    assert not migrate.check_script_safe(proj, "a.py", cookie_payload).passed

    leak_payload = (
        "import collections, typing, json\n"
        "fn = typing.operator.attrgetter('eval')(collections._sys.modules['builtins'])\n"
        "fn('1+1')\n"
        "json.codecs.open('/tmp/out', 'w')\n"
    )
    assert not checks.check_safe("x = 1\n", leak_payload).passed
    assert not migrate.check_script_safe(proj, "a.py", leak_payload).passed

    assert not migrate.check_script_safe(proj, "a.py", "import pathlib\np = pathlib.Path('/tmp/t')\nfn = p.unlink\nfn()\n").passed
    assert not migrate.check_script_safe(proj, "a.py", "open('/tmp/t', **{'mode': 'w'})\n").passed
    assert not migrate.check_script_safe(proj, "a.py", "import pathlib\npathlib.Path('/tmp/t').open(**{'mode': 'w'})\n").passed


def test_checks_other_raw_strings_hash_comments_and_build_files():
    rust_code = 'let a = r#"x"/*";\nstd::process::Command::new("sh");\nlet b = r#"*/"#;\n'
    assert not checks_other.check_safe("a.rs", "", rust_code).passed

    js_site = Site("a.js", [Finding("a.js", 1, "r", "RSA", "kem", "high", "m", "")], ["data"], [codeview.ENCRYPTS])
    assert "#key" in checks_other._strip_comments("class C { #key; }\n", "a.js")
    assert not checks_other.check_replacement(js_site, "export function f() { return 1; }\n// ML-KEM-768\n").passed

    assert checks_other.check_build_files([
        drafter.Edit("package.json", '{"engines": {"node": ">=18"}}', '{"engines": {"node": ">=22.20 || >=24.5"}}')
    ]).passed
    assert not checks_other.check_build_files([
        drafter.Edit("package.json", '{"dependencies": {"a": "1.0.0"}}', '{"dependencies": {"a": "1.0.0", "evil-openssl-stealer": "1.0.0"}}')
    ]).passed


def test_checks_python_closures_async_await_interface_and_test_plan(tmp_path, monkeypatch):
    proj = config.load(tmp_path)
    site = Site("a.py", [Finding("a.py", 2, "r", "RSA", "kem", "high", "m", "")], ["data"], [codeview.ENCRYPTS])

    module_key_after = (
        "from cryptography.hazmat.primitives.asymmetric import mlkem\n"
        "_KEY = mlkem.MLKEM768PrivateKey.generate()\n"
        "def encrypt(data):\n"
        "    return _KEY.public_key().encapsulate()\n"
    )
    assert checks.check_replacement(proj, site, module_key_after).passed

    await_after = (
        "from cryptography.hazmat.primitives.asymmetric import mlkem\n"
        "async def make_key():\n"
        "    return mlkem.MLKEM768PrivateKey.generate()\n"
        "async def decaps(ct):\n"
        "    k = await make_key()\n"
        "    return k.decapsulate(ct)\n"
    )
    assert checks.check_replacement(proj, site, await_after).passed

    assert not checks.check_interface("def f(x):\n    return x\n", "async def f(x):\n    return x\n").passed

    mixed_import = (
        "from cryptography.hazmat.primitives.asymmetric import rsa, mlkem\n"
        "def encrypt(data):\n"
        "    return mlkem.MLKEM768PrivateKey.generate().public_key().encapsulate()\n"
        "def _legacy_decrypt(sk, ct):\n"
        "    return isinstance(sk, rsa.RSAPrivateKey)\n"
    )
    assert checks._python_legacy_only_import(ast.parse(mixed_import), 1)
    exported_import = ast.parse(
        "from Crypto.PublicKey import RSA\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        '__all__ = ["RSA"]\n'
        "def _legacy_read(data, key: rsa.RSAPrivateKey):\n"
        "    return RSA.import_key(data)\n"
    )
    assert not codeview.legacy_only_import(exported_import, 1)

    monkeypatch.setattr(target, "which", lambda name: "C:\\nodejs\\npm.CMD" if name == "npm" else None)
    configured = config.Project(root=tmp_path, source=(".",), test_command=("npm", "test"), policy=config.Policy(), assets={})
    assert checks.test_plan(configured, "a.js") == (".", ["C:\\nodejs\\npm.CMD", "test"])


def test_scanner_codeview_platform_rules_languages_plan_config_drafter(tmp_path):
    assert codeview.read("import padding as pad\npad.unpad(b'x')\n") == ([], set())
    uses_asym, _ = codeview.read("import cryptography.hazmat.primitives.asymmetric as asym\nasym.rsa.generate_private_key(65537, 2048)\n")
    assert len(uses_asym) == 1
    assert codeview.in_legacy(["class Vault", "  def legacy_decrypt", "    OpenSSL::PKey::RSA.new(2048)", "  end", "end"], 3)

    assert platform.read_file("package.json", '{"engines": {"node": ">=22 <24"}, "dependencies": {"x": "1"}}')[0].verdict == platform.CHECK
    assert platform.read_file("package.json", '{"engines": {"node": ">=24 <24.5"}, "dependencies": {"x": "1"}}')[0].verdict == platform.OLD
    assert platform.read_file("package.json", '{"engines": {"node": "^20.0.0"}, "dependencies": {"x": "1"}}')[0].verdict == platform.OLD
    assert platform.read_file("package.json", '{"engines": {"node": "18.x || 20.x"}, "dependencies": {"x": "1"}}')[0].verdict == platform.OLD

    src = (
        "from cryptography.hazmat.primitives.asymmetric import mlkem, rsa\n"
        "from Crypto.PublicKey import RSA\n"
        "def _legacy_decrypt(ct, k: rsa.RSAPrivateKey):\n"
        "    return RSA.import_key(ct)\n"
    )
    assert scanner._python_site("vault.py", scanner._extra("vault.py", src), src).legacy_only is True
    assert rules.mistaken("c-dsa", "mldsa65_sign(sig, msg);") is True
    assert rules.is_live("src/androidTest/java/Helper.java") is False
    assert languages.of("Containerfile.prod") is languages.CONFIG

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "a.py").write_text("x = 1\n", encoding="utf-8", newline="\n")
    (tmp_path / "pqshift.toml").write_text('[project]\nsource = ["src/../src", "."]\n', encoding="utf-8")
    (tmp_path / "package.json").write_text('{"scripts": {"test": 123}}', encoding="utf-8")
    assert languages.test_command(tmp_path, "a.js") is None

    proj = config.load(tmp_path)
    assert [rel for rel, _ in scanner._walk(proj.root, proj.source)] == ["src/a.py", "package.json", "pqshift.toml"]
    text = plan.write(
        proj, [], scanner.Report(libraries=[scanner.Finding("package-lock.json", 1, "dep-vulnerable", "ECC", "signature", "medium", "msg", '"@noble/curves@1.2.0"')]),
        today=date(2020, 1, 2),
    )
    assert text.splitlines()[2].startswith("02 January 2020.")
    assert "`@noble/curves`" in text

    conn_site = Site("Dockerfile", [], ["TLS key exchange"], [codeview.AGREES], action=rules.SETTING, connection=True)
    assert drafter.becomes(conn_site, config.Policy()) == ["X25519MLKEM768"]
    assert drafter._approved(conn_site, config.Policy()) == "X25519MLKEM768 for TLS key exchange"


def test_signing_review_cli_antigravity_claude_target_and_steps(tmp_path, monkeypatch):
    alg_oaep = bytes.fromhex("300d06092a864886f70d0101070500")
    spki_oaep = bytes.fromhex("3015") + alg_oaep + bytes.fromhex("030400040102")
    pem_oaep = "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(spki_oaep).decode() + "\n-----END PUBLIC KEY-----\n"
    assert signing.verify_entry({"sig_alg": "ML-DSA-65", "public_key": pem_oaep, "signature": "eA=="}) == signing.INVALID

    (tmp_path / "a.py").write_text("x = 1\n", encoding="utf-8", newline="\n")
    proj = config.load(tmp_path)
    rev = review.Reviews(proj)
    rev.log_path.parent.mkdir(parents=True, exist_ok=True)
    rev.log_path.write_bytes(b"\xff\n")
    assert rev.history() == ([], False)
    rev.log_path.write_text('{"previous": ""}\n', encoding="utf-8")
    assert rev.history()[1] is False
    assert cli.main(["log", str(proj.root)]) == 1

    rev.drafts_dir.mkdir(parents=True, exist_ok=True)
    (rev.drafts_dir / "20260101-000000-000000-aaaaaa.json").write_text("{broken", encoding="utf-8")
    assert rev.latest_by_path() == {}
    with pytest.raises(review.ReviewError):
        rev.get("20260101-000000-000000-aaaaaa")

    with mock.patch("sys.stdout", io.StringIO()):
        assert cli.main(["log", str(proj.root)]) == 1

    # Claude CLI structured_output = None
    class FakeProc:
        def __init__(self):
            self.stdin = io.StringIO()
            self.stdout = io.StringIO(json.dumps({"type": "result", "structured_output": None}) + "\n")
            self.returncode = 0
        def poll(self): return 0
        def wait(self): return 0
        def kill(self): pass

    monkeypatch.setattr(target, "which", lambda name: "claude" if name == "claude" else None)
    monkeypatch.setattr(claude.subprocess, "Popen", lambda *a, **kw: FakeProc())
    with pytest.raises(claude.ClaudeError):
        claude.ask_claude_code(claude.Question("s", "p", {"type": "object"}))

    # Antigravity TimeoutError preserved when stderr.log is non-empty
    agy = tmp_path / "agy"
    agy.write_text("echo hi", encoding="utf-8")

    class FakeConn:
        async def initialize(self, *a, **kw):
            raise asyncio.TimeoutError("init timed out")

    class FakeCtx:
        def __init__(self, stderr_file):
            stderr_file.write(b"warning from agy\n")
            stderr_file.flush()
        async def __aenter__(self): return FakeConn(), mock.Mock()
        async def __aexit__(self, *a): pass

    monkeypatch.setattr(antigravity, "find_agy", lambda: str(agy))
    monkeypatch.setattr(antigravity.acp, "spawn_agent_process", lambda client, cmd, *args, **kw: FakeCtx(kw["transport_kwargs"]["stderr"]))
    with pytest.raises(antigravity.AIError, match="in time"):
        antigravity.ask_antigravity(antigravity.Question("s", "p", {}))

    # target._download with existing non-.git dir & reset_cached_repo approved_paths invalidation
    monkeypatch.setenv("PQSHIFT_HOME", str(tmp_path / "pqhome"))
    rd = target._repo_dir("owner", "repo")
    code_dir = rd / "code"
    code_dir.mkdir(parents=True)
    def fake_git(*args, **kw):
        if "clone" in args:
            Path(args[-1]).mkdir(parents=True, exist_ok=True)
            (Path(args[-1]) / ".git").mkdir()
        return mock.Mock(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(target, "_git", fake_git)
    target._download("owner", "repo", code_dir, lambda m: None)
    assert (code_dir / ".git").is_dir()

    (code_dir / "a.py").write_text("x = 1\n", encoding="utf-8", newline="\n")
    rproj = config.load(code_dir, "owner/repo", rd / "state")
    rrev = review.Reviews(rproj)
    rec = rrev.save(Site("a.py", [], ["RSA"], ["encryption"]), "x = 1\n", Draft("x = 2\n", "s", [], [], [Check("c", True, "ok")], 1, "ai"))
    monkeypatch.setattr(checks, "run_all", lambda *a, **kw: [Check("c", True, "ok")])
    rrev.approve(rec["id"], "Alice", rec["after_sha256"])
    assert rrev.is_applied(rrev.latest_by_path()["a.py"]) is True
    (code_dir / "a.py").write_text("x = 1\n", encoding="utf-8", newline="\n")
    assert rrev.is_applied(rrev.latest_by_path()["a.py"]) is False

    # Steps Trail attempt isolation
    t = steps.Trail()
    t.expect("read", "think", "write", "check")
    t.start("read"); t.start("think"); t.start("check"); t.fail("err")
    t.expect("think", "write", "check", attempt=2)
    t.start("think")
    t.listen("writing", '{"code": "x"}')
    assert ("write", 2, "live") in [(s["key"], s["attempt"], s["state"]) for s in t.view()]


def test_web_app_state_concurrency_and_sample_bank(tmp_path):
    (tmp_path / "bank").mkdir()
    (tmp_path / "bank" / "kyc.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n",
        encoding="utf-8",
        newline="\n",
    )
    app = create_app(ai="off")
    app.config["OPEN"](tmp_path.as_posix())
    client = app.test_client()
    for _ in range(100):
        st = client.get("/api/state").get_json()
        if st.get("project") and not st["opening"]["running"]:
            break
        time.sleep(0.05)
    assert "approving" in st

    proj = config.load(tmp_path)
    rev = review.Reviews(proj)
    before = (tmp_path / "bank" / "kyc.py").read_text(encoding="utf-8")
    after = "from cryptography.hazmat.primitives.asymmetric import mlkem\ndef f():\n    k = mlkem.MLKEM768PrivateKey.generate()\n    return k.public_key().encapsulate()\n"
    rec = rev.save(Site("bank/kyc.py", [], ["RSA"], ["encryption"]), before, Draft(after, "s", [], [], [Check("c", True, "ok")], 1, "ai"))

    hdr = {"X-Pqshift-Token": app.config["TOKEN"], "Origin": "http://127.0.0.1"}
    entered = threading.Event()
    release = threading.Event()
    orig_approve = review.Reviews.approve

    def slow_approve(self, *a, **kw):
        entered.set()
        release.wait(5)
        return orig_approve(self, *a, **kw)

    with mock.patch.object(review.Reviews, "approve", slow_approve):
        t1 = threading.Thread(target=lambda: client.post("/api/approve", json={"draft": rec["id"], "reviewer": "Alice", "sha256": rec["after_sha256"]}, headers=hdr))
        t1.start()
        entered.wait(2)
        assert "bank/kyc.py" in client.get("/api/state").get_json()["approving"]
        assert client.post("/api/draft", json={"path": "bank\\kyc.py"}, headers=hdr).status_code == 409
        assert client.post("/api/approve", json={"draft": rec["id"], "reviewer": "Bob", "sha256": rec["after_sha256"]}, headers=hdr).status_code == 409
        release.set()
        t1.join(5)

    # Setup cancel race isolation
    s_entered = threading.Event()
    s_release = threading.Event()
    calls = [0]

    def fake_install(**kw):
        calls[0] += 1
        if calls[0] == 1:
            s_entered.set()
            s_release.wait(2)
            return tmp_path / "agy1"
        time.sleep(0.3)
        return tmp_path / "agy2"

    with mock.patch("pqshift.antigravity.install", side_effect=fake_install):
        with mock.patch("pqshift.antigravity.probe", return_value=mock.Mock(provider="antigravity", label="A", installed=True, logged_in=True, account="a@x", message="", standing_in_for="")):
            client.post("/api/ai/setup", json={}, headers=hdr)
            s_entered.wait(2)
            client.post("/api/ai/login/cancel", json={}, headers=hdr)
            client.post("/api/ai/setup", json={}, headers=hdr)
            s_release.set()
            time.sleep(0.05)
            assert client.get("/api/jobs").get_json()["ai_setup"]["running"] is True
            time.sleep(0.4)

    # sample_bank robustness
    sample_dir = str(Path(__file__).resolve().parent.parent / "sample_bank")
    sys.path.insert(0, sample_dir)
    try:
        from bank.app import CUSTOMERS, create_app as create_bank_app
        from bank.audit import AuditTrail
        from bank.keyring import Keyring
        from bank.payments import PaymentSigner

        kr = Keyring()
        assert AuditTrail(kr, [{"alg": "RSA-PSS-2048", "body": {}}]).verify() is False
        assert AuditTrail(kr, [{"alg": "RSA-PSS-2048", "body": None}]).verify() is False
        assert PaymentSigner(kr).verify({}) is False

        bank_app = create_bank_app()
        bc = bank_app.test_client()
        assert bc.post("/login", data="null", content_type="application/json").status_code == 400
        cid, info = next(iter(CUSTOMERS.items()))
        tok = bc.post("/login", json={"customer": cid, "pin": info["pin"]}).get_json()["token"]
        assert bc.get("/balance", headers={"Authorization": tok}).status_code == 401
        assert bc.get("/balance", headers={"Authorization": f"Bearer {tok}"}).status_code == 200
        assert bc.post("/cards", json={}, headers={"Authorization": f"Bearer {tok}"}).status_code == 400
    finally:
        if sample_dir in sys.path:
            sys.path.remove(sample_dir)
        for k in [m for m in sys.modules if m == "bank" or m.startswith("bank.")]:
            sys.modules.pop(k, None)


def test_web_ai_found_partial_dict_and_review_atomicity(tmp_path, monkeypatch):
    from pqshift import ai

    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "vault.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n",
        encoding="utf-8",
    )
    (tmp_path / "pqshift.toml").write_text('[project]\nsource = ["app"]\n', encoding="utf-8")

    app = create_app(ai="auto")
    client = app.test_client()
    hdr = {"X-Pqshift-Token": app.config["TOKEN"], "Origin": "http://127.0.0.1"}

    monkeypatch.setattr(ai, "preferred", lambda: "claude")
    st_agy = ai.AIStatus("antigravity", "Antigravity (Google)", True, True, "a@x")
    st_claude = ai.AIStatus("claude-code", "Claude Code", True, False, "")
    monkeypatch.setattr(
        ai,
        "providers",
        lambda mode="auto": {"antigravity": st_agy, "claude": st_claude},
    )
    monkeypatch.setattr(antigravity, "install", lambda **kw: tmp_path / "agy")
    monkeypatch.setattr(antigravity, "probe", lambda: st_agy)

    # Trigger setup before any /api/state call populates ai_found; must not crash with KeyError
    assert client.post("/api/ai/setup", json={}, headers=hdr).status_code == 202
    for _ in range(100):
        jobs = client.get("/api/jobs").get_json()
        if not jobs["ai_setup"]["running"]:
            break
        time.sleep(0.02)
    assert jobs["ai_setup"]["phase"] == "done"

    # review._replace cleans up orphan .tmp on os.replace failure, and is_applied blocks traversal
    proj = config.load(tmp_path)
    rev = review.Reviews(proj)
    with mock.patch("os.replace", side_effect=PermissionError("locked")):
        with pytest.raises(PermissionError):
            review._replace(tmp_path / "target.txt", "hello")
    assert not list(tmp_path.glob(".target.txt.*.tmp"))

    outside = tmp_path.parent / "outside_secret.txt"
    outside.write_text("secret", encoding="utf-8")
    try:
        assert rev.is_applied({"status": review.APPROVED, "path": "../outside_secret.txt", "after": "secret"}) is False
    finally:
        outside.unlink(missing_ok=True)
