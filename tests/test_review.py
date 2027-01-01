import json
import os
import time
from pathlib import Path

import pytest

from pqshift import ai, checks, cli, config, drafter, review, scanner, target
from pqshift.web import app as web

from conftest import PQC_VAULT, RSA_VAULT, reply


@pytest.fixture
def saved(project):
    """A project with one draft that passed its checks."""
    tested = project.with_tests(True)
    site = scanner.scan(tested)[0]
    draft = drafter.write_draft(tested, site, RSA_VAULT, lambda q: reply(PQC_VAULT), "test")
    reviews = review.Reviews(tested)
    return tested, reviews, reviews.save(site, RSA_VAULT, draft)


def current(project):
    return (project.root / "app/vault.py").read_bytes().decode()


def test_approval_applies_the_draft_and_records_who(saved):
    project, reviews, record = saved
    assert current(project) == RSA_VAULT
    reviews.approve(record["id"], " Priya ", record["after_sha256"])
    assert current(project) == PQC_VAULT
    assert scanner.scan(project) == []
    entries, intact = reviews.history()
    assert intact and [(e["event"], e["by"]) for e in entries] == [("draft saved", "pqshift"), ("approved and applied", "Priya")]
    with pytest.raises(review.ReviewError, match="approved"):
        reviews.approve(record["id"], "Priya", record["after_sha256"])


def test_the_model_is_recorded_with_the_draft_and_the_decision(project, capsys):
    site, reviews = scanner.scan(project)[0], review.Reviews(project)
    ask = lambda q: ai.Reply(reply(PQC_VAULT), "gemini-helium", "Gemini Helium", q.effort)
    record = reviews.save(site, RSA_VAULT, drafter.write_draft(project, site, RSA_VAULT, ask, "Antigravity (Google)"))
    line = "Antigravity (Google) · Gemini Helium · high effort"
    assert review.written_by(record) == line
    reviews.approve(record["id"], "Priya", record["after_sha256"])
    entries, intact = reviews.history()
    assert intact and [(e["source"], e["model"], e["effort"]) for e in entries] == [("Antigravity (Google)", "gemini-helium", "high")] * 2
    cli.main(["show", str(project.root), record["id"]])
    assert f"Written by: {line}" in capsys.readouterr().out
    client = web.create_app(str(project.root), ai="off")
    client.config["OPEN"](str(project.root))
    client = client.test_client()
    for _ in range(200):
        if not client.get("/api/jobs").get_json()["opening"]["running"]:
            break
        time.sleep(0.05)
    assert client.get("/api/state").get_json()["items"][0]["draft"]["written_by"] == line
    # Drafts saved before this was recorded say so
    assert review.written_by({"source": "Claude API"}) == "Claude API · model not known"


def test_nothing_is_applied_without_a_name_or_the_reviewed_code(saved):
    project, reviews, record = saved
    with pytest.raises(review.ReviewError, match="name"):
        reviews.approve(record["id"], "  ", record["after_sha256"])
    with pytest.raises(review.ReviewError, match="not the new code that you examined"):
        reviews.approve(record["id"], "Priya", "0" * 64)
    path = reviews.drafts_dir / f"{record['id']}.json"
    path.write_text(json.dumps({**record, "after": PQC_VAULT + "\n# swapped\n"}))
    with pytest.raises(review.ReviewError, match="not the new code that you examined"):
        reviews.approve(record["id"], "Priya", record["after_sha256"])
    assert current(project) == RSA_VAULT


def test_nothing_is_applied_if_the_source_changed(saved):
    project, reviews, record = saved
    (project.root / "app/vault.py").write_bytes((RSA_VAULT + "# newer\n").encode())
    with pytest.raises(review.ReviewError, match="changed after AI wrote"):
        reviews.approve(record["id"], "Priya", record["after_sha256"])
    assert current(project).endswith("# newer\n")


def test_approval_tests_again_and_stops_if_another_file_broke_it(saved):
    project, reviews, record = saved
    (project.root / "test_vault.py").write_text("def test_no():\n    assert False\n")
    with pytest.raises(review.ReviewError, match="Your code did not change"):
        reviews.approve(record["id"], "Priya", record["after_sha256"])
    assert current(project) == RSA_VAULT
    assert reviews.get(record["id"])["status"] == "failed"


def test_failed_drafts_cannot_be_approved(project):
    site = scanner.scan(project)[0]
    draft = drafter.write_draft(project, site, RSA_VAULT, lambda p: reply(RSA_VAULT), "test")
    reviews = review.Reviews(project)
    record = reviews.save(site, RSA_VAULT, draft)
    with pytest.raises(review.ReviewError, match="failed"):
        reviews.approve(record["id"], "Priya", record["after_sha256"])


def test_windows_line_endings_are_kept(project):
    windows = RSA_VAULT.replace("\n", "\r\n")
    (project.root / "app/vault.py").write_bytes(windows.encode())
    site, reviews = scanner.scan(project)[0], review.Reviews(project)
    draft = drafter.write_draft(project, site, windows, lambda p: reply(PQC_VAULT), "test")
    record = reviews.save(site, windows, draft)
    reviews.approve(record["id"], "Priya", record["after_sha256"])
    assert current(project) == PQC_VAULT.replace("\n", "\r\n")


def test_editing_the_log_is_noticed(saved):
    project, reviews, record = saved
    reviews.reject(record["id"], "Priya", "Wrong info string")
    text = reviews.log_path.read_text()
    reviews.log_path.write_text(text.replace('"ready"', '"failed"', 1))
    assert not reviews.history()[1]


def test_the_command_line_needs_a_person(saved, capsys, monkeypatch):
    project, _, record = saved
    monkeypatch.setattr("sys.stdin", open(project.root / "pytest.ini"))
    assert cli.main(["approve", str(project.root), record["id"], "--by", "Priya"]) == 1
    assert "person at the keyboard" in capsys.readouterr().err
    assert current(project) == RSA_VAULT


def test_the_page_drafts_rejects_and_approves(project, monkeypatch):
    prompts = []

    def ask(question):
        prompts.append(question.prompt)
        if "protects" in question.schema.get("properties", {}).get("files", {}).get("items", {}).get("properties", {}):
            return {
                "files": [{
                    "path": "app/vault.py",
                    "protects": "Customer notes",
                    "sensitivity": "confidential",
                    "protect_years": 10,
                    "exposure": "internal",
                    "stored": False,
                    "action": "fix_in_code",
                    "waiting_on": "",
                    "step": "Replace RSA with ML-KEM-768.",
                }]
            }
        return reply(PQC_VAULT)

    st = ai.AIStatus("test", "Test AI", True, True)
    monkeypatch.setattr(ai, "resolve", lambda name="auto": (st, "test", ask))
    monkeypatch.setattr(ai, "providers", lambda mode="auto": {"antigravity": st, "claude": st})
    app = web.create_app()
    client = app.test_client()
    headers = {"X-Pqshift-Token": app.config["TOKEN"]}

    def post(url, **body):
        return client.post(url, json=body, headers=headers)

    assert post("/api/open", target=str(project.root)).status_code == 202
    for _ in range(300):
        if not client.get("/api/jobs").get_json()["opening"]["running"]:
            break
        time.sleep(0.05)

    def draft():
        assert post("/api/draft", path="app/vault.py", run_tests=True).status_code == 202
        for _ in range(300):
            if not client.get("/api/jobs").get_json()["jobs"]["app/vault.py"]["running"]:
                break
            time.sleep(0.05)
        return client.get("/api/state").get_json()["items"][0]["draft"]

    first = draft()
    assert first["status"] == "ready" and "+    return mlkem.MLKEM768PrivateKey.generate()" in first["diff"]
    assert post("/api/reject", draft=first["id"], reviewer="Priya", reason="").status_code == 409
    assert post("/api/reject", draft=first["id"], reviewer="Priya", reason="Bind the key id").status_code == 200
    second = draft()
    assert "Bind the key id" in prompts[-1]
    assert post("/api/approve", draft=second["id"], reviewer="Priya", sha256=second["after_sha256"]).status_code == 200
    assert current(project) == PQC_VAULT
    assert client.get("/api/state").get_json()["items"][0]["upgraded"]


def test_other_sites_cannot_use_the_page(project):
    client = web.create_app(project).test_client()
    assert client.get("/").status_code == 200
    assert client.get("/api/state", headers={"Host": "evil.example"}).status_code == 403
    assert client.post("/api/draft", json={"path": "app/vault.py"}).status_code == 403
    assert client.post("/api/draft", json={"path": "app/vault.py"}, headers={"X-Pqshift-Token": "é"}).status_code == 403


def test_docker_host_headers_workspace_confinement_and_home_isolation(tmp_path, project, monkeypatch):
    # Wildcard bind 0.0.0.0 still rejects arbitrary Host headers and cross-site Origin
    monkeypatch.setenv("PQSHIFT_ALLOW_HOSTS", "devbox.local")
    app = web.create_app(host="0.0.0.0")
    client = app.test_client()
    headers = {"X-Pqshift-Token": app.config["TOKEN"]}
    assert client.get("/", headers={"Host": "127.0.0.1:8420"}).status_code == 200
    assert client.get("/", headers={"Host": "localhost:8420"}).status_code == 200
    assert client.get("/", headers={"Host": "[::1]:8420"}).status_code == 200
    assert client.get("/", headers={"Host": "devbox.local:8420"}).status_code == 200
    assert client.get("/", headers={"Host": "0.0.0.0:8420"}).status_code == 403
    assert client.get("/", headers={"Host": "evil.example:8420"}).status_code == 403
    assert client.post("/api/open", json={"target": "x"}, headers={**headers, "Origin": "https://evil.example"}).status_code == 403

    # CLI web --host and --no-browser forwarding
    seen = {}
    monkeypatch.setattr(web, "serve", lambda *a, **kw: seen.update(kw))
    assert cli.main(["web", "--host", "0.0.0.0", "--no-browser"]) == 0
    assert seen["host"] == "0.0.0.0" and seen["open_browser"] is False

    # PQSHIFT_WORKSPACE_ROOT confines local folder targets in Docker
    ws_root = tmp_path / "ws"
    ws_root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    monkeypatch.setenv("PQSHIFT_WORKSPACE_ROOT", str(ws_root))
    with pytest.raises(target.TargetError, match="can open only a folder in"):
        target.open_project(str(outside))
    assert target.open_project(str(ws_root)).root == ws_root.resolve()

    # check_tests isolates HOME / USERPROFILE away from host Google OAuth files
    secret_home = tmp_path / "real_home"
    (secret_home / ".gemini").mkdir(parents=True)
    (secret_home / ".gemini" / "oauth.json").write_text("top-secret")
    monkeypatch.setenv("HOME", str(secret_home))
    monkeypatch.setenv("USERPROFILE", str(secret_home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(secret_home / ".config"))
    copy_root = tmp_path / "copy_root" / "project"
    copy_root.mkdir(parents=True)
    import sys
    res = checks.check_tests(copy_root, ".", [sys.executable, "-c", "import os, pathlib; assert not (pathlib.Path.home() / '.gemini' / 'oauth.json').exists()"])
    assert res.passed is True, res.detail

    # PQSHIFT_STATE_DIR isolates draft/log state outside project root (e.g. :ro workspace)
    ext_state = tmp_path / "ext_state"
    monkeypatch.setenv("PQSHIFT_STATE_DIR", str(ext_state))
    loaded = config.load(project.root)
    assert loaded.state_dir.is_relative_to(ext_state.resolve())

    # review._safe_target rejects traversal outside project root
    with pytest.raises(review.ReviewError, match="is not in the project"):
        review._safe_target(project.root, "../outside.py")


def test_web_api_rejects_non_object_json_and_malformed_host(project):
    app = web.create_app(project)
    client = app.test_client()
    headers = {"X-Pqshift-Token": app.config["TOKEN"]}
    assert client.get("/api/state", headers={"Host": "evil:bad:port"}).status_code == 403
    for path in ("/api/open", "/api/draft", "/api/ai/setup", "/api/ai/login", "/api/ai/login/cancel"):
        res = client.post(path, data="[]", content_type="application/json", headers=headers)
        assert res.status_code == 400


def test_review_approve_rollback_on_oserror_and_malformed_log(project, monkeypatch):
    tested = project.with_tests(False)
    (project.root / "pyproject.toml").write_bytes(b"[project]\nname = 'x'\n")
    site = scanner.scan(tested)[0]
    draft = drafter.Draft(
        PQC_VAULT,
        "Moved to ML-KEM.",
        [],
        [],
        [checks.Check("ok", True, "ok")],
        1,
        "test",
        edits=(checks.Edit("pyproject.toml", "[project]\nname = 'x'\n", "[project]\nname = 'x'\ndependencies = ['cryptography>=51']\n"),),
    )
    reviews = review.Reviews(tested)
    record = reviews.save(site, RSA_VAULT, draft)
    orig_replace = review._replace
    calls = {"n": 0}

    def fail_second(path, text):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("disk full")
        return orig_replace(path, text)

    monkeypatch.setattr(review, "_replace", fail_second)
    with pytest.raises(review.ReviewError, match="cannot write the changes"):
        reviews.approve(record["id"], "Priya", record["after_sha256"])
    assert (project.root / "pyproject.toml").read_text() == "[project]\nname = 'x'\n"
    assert current(project) == RSA_VAULT

    # Malformed line in log.jsonl marks intact=False instead of crashing
    reviews.log_path.write_text("not-json\n", encoding="utf-8")
    entries, intact = reviews.history()
    assert entries == [] and intact is False


def test_review_rollback_keeps_newer_file_content(project, monkeypatch):
    from pqshift.scanner import Site

    tested = project.with_tests(False)
    original = "[project]\nname = 'x'\n"
    newer = "[project]\nname = 'edited elsewhere'\n"
    (project.root / "pyproject.toml").write_bytes(original.encode("utf-8"))
    site = Site("app/vault.py", [], ["RSA"], ["encryption"])
    draft = drafter.Draft(
        PQC_VAULT,
        "Moved to ML-KEM.",
        [],
        [],
        [checks.Check("ok", True, "ok")],
        1,
        "test",
        edits=(checks.Edit("pyproject.toml", original, original + "dependencies = ['cryptography>=51']\n"),),
    )
    reviews = review.Reviews(tested)
    record = reviews.save(site, RSA_VAULT, draft)
    orig_replace = review._replace
    calls = {"n": 0}

    def edit_then_fail(path, text):
        calls["n"] += 1
        if calls["n"] == 2:
            (project.root / "pyproject.toml").write_bytes(newer.encode("utf-8"))
            raise OSError("disk full")
        return orig_replace(path, text)

    monkeypatch.setattr(review, "_replace", edit_then_fail)
    with pytest.raises(review.ReviewError, match="newer file content was kept"):
        reviews.approve(record["id"], "Priya", record["after_sha256"])
    assert (project.root / "pyproject.toml").read_text(encoding="utf-8") == newer


def test_state_cache_matches_uncached_bytes_and_invalidates_on_draft_or_log_change(project):
    site = scanner.scan(project)[0]
    reviews = review.Reviews(project)
    draft = drafter.Draft(PQC_VAULT, "Initial summary", [], [], [checks.Check("ok", True, "ok")], 1, "test")
    record = reviews.save(site, RSA_VAULT, draft)

    # Create additional draft files and verify cached poll matches an uncached app instance byte-for-byte.
    for idx in range(50):
        extra = dict(record, id=f"20260101-000000-{idx:06d}-abc{idx:03x}", path=f"app/extra_{idx % 5}.py")
        (reviews.drafts_dir / f"{extra['id']}.json").write_text(json.dumps(extra), encoding="utf-8")

    def open_client():
        app = web.create_app(str(project.root), ai="off")
        app.config["OPEN"](str(project.root))
        c = app.test_client()
        for _ in range(200):
            if c.get("/api/state").get_json()["project"] is not None:
                return app, c
            time.sleep(0.05)
        pytest.fail("project did not finish opening")

    app, client = open_client()
    first = client.get("/api/state").get_data()
    second = client.get("/api/state").get_data()
    assert first == second

    _, fresh_client = open_client()
    assert fresh_client.get("/api/state").get_data() == second

    # Changing an existing draft file on disk must be visible on the very next poll.
    draft_file = reviews.drafts_dir / f"{record['id']}.json"
    updated = json.loads(draft_file.read_text(encoding="utf-8"))
    updated["summary"] = "Updated summary after edit"
    draft_file.write_text(json.dumps(updated, indent=2), encoding="utf-8")
    third = client.get("/api/state")
    assert third.get_json()["items"][0]["draft"]["summary"] == "Updated summary after edit"

    # Rejecting a draft updates both the draft and log on the very next poll.
    headers = {"X-Pqshift-Token": app.config["TOKEN"]}
    assert client.post("/api/reject", json={"draft": record["id"], "reviewer": "Priya", "reason": "Needs work"}, headers=headers).status_code == 200
    fourth = client.get("/api/state").get_json()
    assert fourth["items"][0]["draft"]["status"] == "rejected"
    assert fourth["log"][0]["event"] == "rejected"

    # Removing the draft file invalidates the cache on the next poll.
    draft_file.unlink()
    fifth = client.get("/api/state").get_json()
    assert fifth["items"][0]["draft"] is None


def test_api_state_does_not_block_while_approve_runs_slow_tests(project, monkeypatch):
    import threading

    tested = project.with_tests(True)
    site = scanner.scan(tested)[0]
    draft = drafter.write_draft(tested, site, RSA_VAULT, lambda q: reply(PQC_VAULT), "test")
    record = review.Reviews(tested).save(site, RSA_VAULT, draft)

    app = web.create_app(str(tested.root), ai="off", run_tests=True)
    app.config["OPEN"](str(tested.root))
    client = app.test_client()
    for _ in range(200):
        if client.get("/api/state").get_json()["project"] is not None:
            break
        time.sleep(0.05)

    entered, release = threading.Event(), threading.Event()
    orig_check_tests = checks.check_tests

    def slow_check_tests(copy, folder, command):
        entered.set()
        release.wait(timeout=3.0)
        return orig_check_tests(copy, folder, command)

    monkeypatch.setattr(checks, "check_tests", slow_check_tests)
    headers = {"X-Pqshift-Token": app.config["TOKEN"]}
    approve_res = {}

    def do_approve():
        resp = app.test_client().post(
            "/api/approve",
            json={"draft": record["id"], "reviewer": "Priya", "sha256": record["after_sha256"]},
            headers=headers,
        )
        approve_res["status"] = resp.status_code

    t = threading.Thread(target=do_approve)
    t.start()
    try:
        assert entered.wait(timeout=5.0)
        t0 = time.monotonic()
        state_resp = client.get("/api/state")
        elapsed = time.monotonic() - t0
        assert state_resp.status_code == 200
        assert elapsed < 1.0, f"/api/state blocked for {elapsed:.2f}s during approval"

        # Opening another project while an approval is in flight is rejected.
        open_resp = client.post("/api/open", json={"target": str(tested.root)}, headers=headers)
        assert open_resp.status_code == 409
    finally:
        release.set()
        t.join(timeout=10.0)

    assert approve_res.get("status") == 200
    assert client.get("/api/state").get_json()["items"][0]["upgraded"] is True


def test_concurrent_reject_during_approve_tests_is_not_overwritten(project, monkeypatch):
    import threading

    tested = project.with_tests(True)
    site = scanner.scan(tested)[0]
    draft = drafter.write_draft(tested, site, RSA_VAULT, lambda q: reply(PQC_VAULT), "test")
    reviews = review.Reviews(tested)
    record = reviews.save(site, RSA_VAULT, draft)

    entered, release = threading.Event(), threading.Event()

    def failing_slow_tests(copy, folder, command):
        entered.set()
        release.wait(timeout=5.0)
        return checks.Check(review.TESTS, False, "simulated failure")

    monkeypatch.setattr(checks, "check_tests", failing_slow_tests)
    err = {}

    def do_approve():
        try:
            reviews.approve(record["id"], "Priya", record["after_sha256"])
        except review.ReviewError as exc:
            err["msg"] = str(exc)

    t = threading.Thread(target=do_approve)
    t.start()
    try:
        assert entered.wait(timeout=5.0)
        reviews.reject(record["id"], "Priya", "Wrong info string")
    finally:
        release.set()
        t.join(timeout=10.0)

    assert "rejected" in err.get("msg", "")
    final = reviews.get(record["id"])
    assert final["status"] == review.REJECTED
    assert final["reason"] == "Wrong info string"
    assert current(tested) == RSA_VAULT


def test_different_projects_approve_independently(tmp_path, monkeypatch):
    import threading
    from conftest import SETTINGS, VAULT_TEST

    def make_proj(name):
        root = tmp_path / name
        (root / "app").mkdir(parents=True)
        (root / "app/__init__.py").touch()
        (root / "app/vault.py").write_bytes(RSA_VAULT.encode())
        (root / "test_vault.py").write_text(VAULT_TEST)
        (root / "pytest.ini").write_text("[pytest]\npythonpath = .\n")
        (root / "pqshift.toml").write_text(SETTINGS)
        proj = config.load(root).with_tests(True)
        site = scanner.scan(proj)[0]
        draft = drafter.write_draft(proj, site, RSA_VAULT, lambda q: reply(PQC_VAULT), "test")
        rev = review.Reviews(proj)
        rec = rev.save(site, RSA_VAULT, draft)
        return proj, rev, rec

    _, rev_a, rec_a = make_proj("a")
    _, rev_b, rec_b = make_proj("b")

    a_entered, a_release = threading.Event(), threading.Event()
    orig_check_tests = checks.check_tests

    def slow_a(copy, folder, command):
        if "test_a" in str(copy) or (copy / "app/vault.py").exists() and not a_entered.is_set():
            a_entered.set()
            a_release.wait(timeout=5.0)
        return orig_check_tests(copy, folder, command)

    monkeypatch.setattr(checks, "check_tests", slow_a)
    t = threading.Thread(target=lambda: rev_a.approve(rec_a["id"], "Priya", rec_a["after_sha256"]))
    t.start()
    try:
        assert a_entered.wait(timeout=5.0)
        t0 = time.monotonic()
        rev_b.approve(rec_b["id"], "Priya", rec_b["after_sha256"])
        assert time.monotonic() - t0 < 5.0
    finally:
        a_release.set()
        t.join(timeout=10.0)

    assert rev_a.get(rec_a["id"])["status"] == review.APPROVED
    assert rev_b.get(rec_b["id"])["status"] == review.APPROVED


def _concurrent_save_worker(root_str: str, worker_id: int, count: int) -> None:
    from pqshift import config as cfg, drafter as dr, review as rev_mod
    from pqshift.scanner import Site

    project = cfg.load(Path(root_str))
    reviews = rev_mod.Reviews(project)
    site = Site(f"app/f{worker_id}.py", [], ["RSA"], ["encryption"])
    draft = dr.Draft("x = 1\n", "ok", [], [], [], 1, "test")
    for _ in range(count):
        reviews.save(site, "x = 0\n", draft)


def test_concurrent_processes_keep_log_chain_intact(tmp_path):
    import multiprocessing

    (tmp_path / "app").mkdir()
    (tmp_path / "pqshift.toml").write_text('[project]\nsource = ["app"]\n', encoding="utf-8")
    ctx = multiprocessing.get_context("spawn")
    procs = [ctx.Process(target=_concurrent_save_worker, args=(str(tmp_path), idx, 15)) for idx in range(4)]
    for proc in procs:
        proc.start()
    for proc in procs:
        proc.join(timeout=30)
        assert proc.exitcode == 0

    reviews = review.Reviews(config.load(tmp_path))
    entries, intact = reviews.history()
    assert len(entries) == 60
    assert intact is True


def test_approve_rolls_back_on_non_oserror_log_failure_and_plan_creates_parent_dir(saved, tmp_path, monkeypatch):
    project, reviews, record = saved
    monkeypatch.setattr(reviews, "_log", lambda *a, **kw: (_ for _ in ()).throw(review.ReviewError("log failure")))
    with pytest.raises(review.ReviewError, match="log failure"):
        reviews.approve(record["id"], "Priya", record["after_sha256"])
    assert current(project) == RSA_VAULT
    assert reviews.get(record["id"])["status"] == review.READY

    out_plan = tmp_path / "nested" / "dir" / "plan.md"
    assert cli.main(["plan", str(project.root), "--ai", "off", "-o", str(out_plan)]) == 0
    assert out_plan.is_file()


def test_web_draft_and_approve_block_during_post_login_triage(project, monkeypatch):
    import threading

    entered, release = threading.Event(), threading.Event()
    monkeypatch.setattr(web.antigravity, "find_agy", lambda: "agy")
    monkeypatch.setattr(
        web.antigravity,
        "probe",
        lambda: ai.AIStatus("antigravity", "Antigravity (Google)", True, False),
    )

    (project.root / "app" / "extra.py").write_bytes(RSA_VAULT.encode())
    app = web.create_app(str(project.root), ai="antigravity")
    client = app.test_client()
    headers = {"X-Pqshift-Token": app.config["TOKEN"]}
    assert client.post("/api/open", json={"target": str(project.root)}, headers=headers).status_code == 202
    for _ in range(200):
        if not client.get("/api/jobs").get_json()["opening"]["running"]:
            break
        time.sleep(0.05)

    # Simulate active post-login triage via a blocking LoginSession -> triage_ai
    class FakeSession:
        def __init__(self, *a, **kw):
            pass

        def start(self):
            pass

        def wait(self):
            return ai.AIStatus("antigravity", "Antigravity (Google)", True, True, account="u@example.com")

        def cancel(self):
            pass

    monkeypatch.setattr(web.antigravity, "LoginSession", FakeSession)
    monkeypatch.setattr(web.antigravity, "ask_antigravity", lambda q: (entered.set(), release.wait(timeout=3.0), {"files": []})[2])
    assert client.post("/api/ai/login", json={}, headers=headers).status_code == 202
    assert entered.wait(timeout=5.0)
    try:
        assert client.post("/api/draft", json={"path": "app/vault.py"}, headers=headers).status_code == 409
        assert client.post("/api/approve", json={"draft": "x", "reviewer": "Priya", "sha256": "y"}, headers=headers).status_code == 409
    finally:
        release.set()
        for _ in range(200):
            if not client.get("/api/jobs").get_json()["ai_triage"]["running"]:
                break
            time.sleep(0.05)


def test_frontend_copy_fallback_fast_open_error_and_sign_in_redirect():
    import shutil
    import subprocess
    from conftest import ROOT

    node = shutil.which("node")
    if not node:
        pytest.skip("Node.js is not installed")
    static_dir = (ROOT / "pqshift" / "web" / "static").as_uri()
    script = f"""
class FakeNode {{
  constructor(tag) {{
    this.tagName = tag?.toUpperCase(); this.localName = tag; this.nodeType = tag ? 1 : 3;
    this.childNodes = []; this.attrs = {{}}; this.style = {{}};
    this.dataset = {{ token: "t", sample: "", workspace: "", inDocker: "" }};
    this.classList = {{ toggle() {{}}, add() {{}}, remove() {{}} }};
    this.scrollHeight = 100; this.scrollTop = 0; this.clientHeight = 100;
  }}
  setAttribute(k, v) {{ this.attrs[k] = String(v); }}
  removeAttribute(k) {{ delete this.attrs[k]; }}
  insertBefore(n) {{ if (!this.childNodes.includes(n)) this.childNodes.push(n); }}
  remove() {{}} querySelectorAll() {{ return []; }} querySelector() {{ return null; }} focus() {{}}
}}
const byIdMap = {{ app: new FakeNode("div"), notice: new FakeNode("div") }};
globalThis.document = {{
  body: new FakeNode("body"), hidden: false, title: "",
  createElement: (t) => new FakeNode(t), createElementNS: (_, t) => new FakeNode(t),
  createTextNode: (t) => Object.assign(new FakeNode(null), {{ data: t }}),
  getElementById: (id) => byIdMap[id], querySelector: () => null, addEventListener: () => {{}},
}};
globalThis.location = {{ hash: "", pathname: "/" }};
globalThis.history = {{ pushState: () => {{}}, replaceState: () => {{}} }};
globalThis.scrollTo = () => {{}}; globalThis.addEventListener = () => {{}};
globalThis.localStorage = {{ getItem: () => null, setItem: () => {{}} }};
Object.defineProperty(globalThis, "navigator", {{
  value: {{ clipboard: {{ writeText: async () => {{ throw new Error("denied"); }} }} }},
  configurable: true,
}});
const state = {{
  project: "sample_bank", headline: "1", note: "",
  opening: {{ running: false, message: "", error: "bad_dir is not a folder", target: "bad_dir", steps: [] }},
  ai: {{ providers: [{{ id: "antigravity", name: "Antigravity", installed: true, logged_in: false }}] }},
  ai_setup: {{}}, ai_login: {{}}, ai_triage: {{}},
  can_draft: false, run_tests: false,
  items: [{{ path: "bank/kyc.py", score: 90, band: "Fix now", data: "P", owner: "U", algorithms: ["RSA"], becomes: ["ML-KEM-768"], step: "x", action: "Fix in code", draftable: true, upgraded: false, tests: "", parts: [], findings: [], facts: null, draft: null }}],
  aside: [], log: [], log_intact: true,
  jobs: {{ "bank/kyc.py": {{ running: false, message: "", error: "Sign in expired", steps: [] }} }},
  approving: {{}}, milestones: null,
}};
globalThis.fetch = async (url) => ({{
  ok: true, status: url === "/api/open" ? 202 : 200,
  json: async () => url === "/api/open" ? {{ running: true, error: "" }} : structuredClone(state),
}});
await import("{static_dir}/app.js");
const {{ store, ui, openProject, ai, refresh, attempt }} = await import("{static_dir}/store.js");
const {{ startAI, aiScreen }} = await import("{static_dir}/work.js");
await new Promise((r) => setTimeout(r, 30));

await ai.copy("https://accounts.google.com/o/oauth2/auth?test=1");
if (ui.notice !== "The browser did not copy the link. Copy the link of the button.") throw new Error("bad copy notice: " + ui.notice);

await openProject("bad_dir");
if (ui.notice !== "bad_dir is not a folder") throw new Error("bad open notice: " + ui.notice);

startAI(store.state.items[0]);
const view = aiScreen();
if (view.key !== "signin") throw new Error("expected signin card, got: " + view.key);

// Whitespace-only reviewer name keeps nameField visible; whitespace wish yields empty reason
const {{ move, youScreen }} = await import("{static_dir}/you.js");
const readyDraft = {{
  id: "d1", status: "ready", created: "2026-12-28T00:00:00Z", summary: "ok",
  look_closely_at: [], before_release: [], checks: [{{ name: "It is valid Python", passed: true, detail: "ok" }}],
  attempts: 1, failures: [], source: "test", after_sha256: "abc", steps: [], written_by: "test", diff: "", also: [],
}};
store.state.can_draft = true;
store.state.jobs = {{}};
store.state.items[0].draft = readyDraft;
ui.name = "   ";
move(readyDraft, 1);
if (!JSON.stringify(youScreen()).includes('"reviewer"')) throw new Error("expected nameField for whitespace name");
let rejectBody = null;
globalThis.fetch = async (url, opts) => {{
  if (url === "/api/reject") rejectBody = JSON.parse(opts.body);
  return {{ ok: true, status: 200, json: async () => structuredClone(store.state) }};
}};
ui.wish = {{ point: "Check hkdf", text: "   " }};
await youScreen().kids.find((k) => k.tag === "form").props.onsubmit({{ preventDefault() {{}}, submitter: {{ name: "only" }} }});
if (!rejectBody || rejectBody.reason !== "") throw new Error("expected empty reason for whitespace wish");

// An older in-flight poll must not clear a newer poll timer.
const realSetTimeout = globalThis.setTimeout;
const realClearTimeout = globalThis.clearTimeout;
const timers = new Map();
let nextTimer = 0;
globalThis.setTimeout = (callback) => {{
  const id = ++nextTimer;
  timers.set(id, callback);
  return id;
}};
globalThis.clearTimeout = (id) => timers.delete(id);
state.jobs["bank/kyc.py"] = {{ running: true, message: "", error: "", steps: [] }};
let resolveOldPoll;
globalThis.fetch = async (url) => {{
  if (url === "/api/jobs") return new Promise((resolve) => {{ resolveOldPoll = resolve; }});
  return {{ ok: true, status: 200, json: async () => structuredClone(state) }};
}};
await refresh();
const [oldId] = timers.keys();
const oldCallback = timers.get(oldId);
timers.delete(oldId);
const oldPoll = oldCallback();
await refresh();
const beforeOldResponse = timers.size;
resolveOldPoll({{ ok: true, status: 200, json: async () => structuredClone(state) }});
await oldPoll;
let releaseAttempt;
const pendingAttempt = attempt("probe", () => new Promise((resolve) => {{ releaseAttempt = resolve; }}));
await Promise.resolve();
if (timers.size !== beforeOldResponse) throw new Error("stale poll cleared the newer timer");
releaseAttempt();
await pendingAttempt;
timers.clear();
globalThis.setTimeout = realSetTimeout;
globalThis.clearTimeout = realClearTimeout;
"""
    res = subprocess.run([node, "--input-type=module"], input=script, capture_output=True, text=True, timeout=15)
    assert res.returncode == 0, res.stderr or res.stdout


def test_web_origin_validation_and_approve_blocked_while_draft_running(project, monkeypatch):
    import threading

    app = web.create_app()
    client = app.test_client()
    headers = {"X-Pqshift-Token": app.config["TOKEN"]}
    for bad_origin in ("http://127.0.0.1?@evil.com", "data://127.0.0.1/foo", "http://user@127.0.0.1", "https://127.0.0.1/path"):
        assert client.post("/api/open", json={"target": ""}, headers={**headers, "Origin": bad_origin}).status_code == 403
    assert client.post("/api/open", json={"target": ""}, headers={**headers, "Referer": "http://127.0.0.1:8420/#you"}).status_code == 202

    entered, release = threading.Event(), threading.Event()

    def slow_ask(q):
        if q.tier == "fast":
            return {"files": []}
        entered.set()
        release.wait(timeout=5.0)
        return reply(PQC_VAULT)

    st = ai.AIStatus("antigravity", "Antigravity", True, True)
    monkeypatch.setattr(ai, "resolve", lambda name="auto": (st, "test", slow_ask))
    monkeypatch.setattr(ai, "providers", lambda mode="auto": {"antigravity": st, "claude": st})

    app2 = web.create_app(str(project.root), ai="auto")
    app2.config["OPEN"](str(project.root))
    c2 = app2.test_client()
    h2 = {"X-Pqshift-Token": app2.config["TOKEN"]}
    for _ in range(200):
        if not c2.get("/api/jobs").get_json()["opening"]["running"]:
            break
        time.sleep(0.02)

    site = scanner.scan(project)[0]
    draft1 = drafter.write_draft(project, site, RSA_VAULT, lambda q: reply(PQC_VAULT), "test")
    rec1 = review.Reviews(project).save(site, RSA_VAULT, draft1)

    assert c2.post("/api/draft", json={"path": "app/vault.py"}, headers=h2).status_code == 202
    assert entered.wait(timeout=5.0)
    try:
        res = c2.post("/api/approve", json={"draft": rec1["id"], "reviewer": "Priya", "sha256": rec1["after_sha256"]}, headers=h2)
        assert res.status_code == 409 and "already writes" in res.get_json()["error"]
    finally:
        release.set()
        for _ in range(200):
            if not c2.get("/api/jobs").get_json()["jobs"]["app/vault.py"]["running"]:
                break
            time.sleep(0.02)
