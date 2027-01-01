import json
import shutil
import sys
import time
from pathlib import Path

import pytest

from pqshift import ai, antigravity, cli, config, drafter, triage, workspace
from pqshift.scanner import Finding, Report, Site
from pqshift.web import app as web

FAKE_AGENT = '''\
import asyncio, json, os, sys
from pathlib import Path
import acp
import acp.schema as s

MODE = os.environ.get("FAKE_ACP_MODE", "ok")
LOG = Path(os.environ["FAKE_ACP_LOG"])

class FakeAgent(acp.Agent):
    def __init__(self):
        self.conn = None
        self.turns = {}
        self.model = "gemini-4-helium"
        self.effort = "high"
        self.session_mode = "turbo"
        self.sys_mode = "none"

    def on_connect(self, conn):
        self.conn = conn

    async def initialize(self, protocol_version, client_capabilities=None, client_info=None, **kwargs):
        if MODE == "hang_init":
            await asyncio.sleep(5)
        LOG.write_text(json.dumps({
            "fs": client_capabilities.fs.model_dump() if client_capabilities and client_capabilities.fs else None,
            "terminal": client_capabilities.terminal if client_capabilities else None,
        }))
        sys_cap = None if MODE == "no_sys" else s.SessionSystemPromptCapabilities()
        return s.InitializeResponse(
            protocol_version=protocol_version,
            agent_capabilities=s.AgentCapabilities(
                session_capabilities=s.SessionCapabilities(system_prompt=sys_cap)
            ),
        )

    async def auth_status(self, **kwargs):
        if MODE == "unauthenticated":
            return s.AuthStatusResponse(state="unauthenticated")
        return s.AuthStatusResponse(
            state="authenticated",
            accounts=[s.AuthAccount(label="Google", email="dev@bank.example", active=True)],
        )

    async def new_session(self, cwd, additional_directories=None, mcp_servers=None, system_prompt=None, config_options=None, **kwargs):
        if MODE == "unauthenticated":
            raise acp.RequestError.auth_required()
        if system_prompt is not None:
            self.sys_mode = system_prompt.mode
        opts = [
            s.SessionConfigOptionSelect(
                id="model",
                name="Model",
                category="model",
                current_value="gemini-4-helium",
                options=[
                    s.SessionConfigSelectOption(value="gemini-4-helium", name="Gemini Helium"),
                    s.SessionConfigSelectOption(value="gemini-4-neon", name="Gemini Neon"),
                ] if MODE != "free_plan" else [
                    s.SessionConfigSelectOption(value="gemini-4-helium", name="Gemini Helium"),
                ],
            ),
            s.SessionConfigOptionSelect(
                id="thought_level",
                name="Thought level",
                category="thought_level",
                current_value="high",
                options=[
                    s.SessionConfigSelectOption(value="medium", name="Medium"),
                    s.SessionConfigSelectOption(value="high", name="High"),
                ],
            ),
        ]
        modes = s.SessionModeState(
            current_mode_id="turbo",
            available_modes=[
                s.SessionMode(id="turbo", name="Turbo"),
                s.SessionMode(id="read-only", name="Read Only"),
            ],
        )
        return s.NewSessionResponse(session_id="sess-1", config_options=opts, modes=modes)

    async def set_config_option(self, config_id, session_id, value, **kwargs):
        if config_id == "model":
            self.model = value
        elif config_id == "thought_level":
            self.effort = value
        return s.SetSessionConfigOptionResponse(config_options=[])

    async def set_session_mode(self, session_id, mode_id, **kwargs):
        self.session_mode = mode_id
        return s.SetSessionModeResponse()

    async def prompt(self, session_id, prompt, **kwargs):
        n = self.turns.get(session_id, 0) + 1
        self.turns[session_id] = n
        text_in = prompt[0].text
        if MODE == "rate_limit_fallback" and self.model == "gemini-4-neon":
            raise acp.RequestError(429, "Rate limit exceeded")
        if MODE == "refusal":
            return s.PromptResponse(stop_reason="refusal")
        if MODE == "tool_stall":
            await self.conn.session_update(
                session_id,
                s.ToolCallStart(tool_call_id="tc1", title="Read file", name="read_text_file", session_update="tool_call"),
            )
            await asyncio.sleep(5)
            return s.PromptResponse(stop_reason="end_turn")
        if MODE == "tool_call":
            await self.conn.session_update(
                session_id,
                s.ToolCallStart(tool_call_id="tc1", title="Read file", name="read_text_file", session_update="tool_call"),
            )
            return s.PromptResponse(stop_reason="end_turn")
        if MODE == "perm_ask":
            res = await self.conn.request_permission(
                session_id,
                s.ToolCallUpdate(tool_call_id="tc2", title="Write file"),
                [s.PermissionOption(option_id="allow", name="Allow", kind="allow_once")],
            )
            LOG.write_text(json.dumps({"perm_outcome": res.outcome.outcome}))
        await self.conn.session_update(
            session_id,
            s.AgentThoughtChunk(content=s.TextContentBlock(type="text", text="thinking... not json"), session_update="agent_thought_chunk"),
        )
        if MODE == "triage":
            payload = {"files": []}
        else:
            payload = {
                "code": f"model={self.model};effort={self.effort};mode={self.session_mode};sys={self.sys_mode};has_sys_tag={'<system_instructions>' in text_in}",
                "build_edits": [], "summary": "ok", "look_closely_at": [], "before_release": [],
            }
        if MODE == "always_bad":
            reply_text = "{}"
        elif MODE == "bad_schema_once" and n == 1:
            reply_text = json.dumps({"wrong": 1})
        elif MODE == "repair" and n == 1:
            reply_text = "not valid json"
        else:
            reply_text = "```json\\n" + json.dumps(payload) + "\\n```"
        await self.conn.session_update(
            session_id,
            s.AgentMessageChunk(content=s.TextContentBlock(type="text", text=reply_text), session_update="agent_message_chunk"),
        )
        return s.PromptResponse(stop_reason="end_turn")

    async def cancel(self, session_id, **kwargs):
        pass

if __name__ == "__main__":
    use_unstable = os.environ.get("FAKE_ACP_UNSTABLE", "1") == "1"
    asyncio.run(acp.run_agent(FakeAgent(), use_unstable_protocol=use_unstable))
'''


@pytest.fixture(autouse=True)
def _isolate_claude_fallback(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    orig_which = shutil.which
    monkeypatch.setattr(shutil, "which", lambda cmd: None if cmd == "claude" else orig_which(cmd))


def _install_fake_agy(tmp_path: Path, monkeypatch, mode: str = "ok") -> Path:
    agent = tmp_path / "fake_agent.py"
    agent.write_text(FAKE_AGENT, encoding="utf-8")
    log = tmp_path / "caps.json"
    if sys.platform == "win32":
        shim = tmp_path / "agy.cmd"
        shim.write_text(
            f'@echo off\r\nif "%1"=="login" exit /b 0\r\nif "%1"=="acp" "{sys.executable}" "{agent}"\r\n',
            encoding="utf-8",
        )
    else:
        shim = tmp_path / "agy"
        shim.write_text(
            f'#!/bin/sh\nif [ "$1" = "login" ]; then exit 0; fi\nif [ "$1" = "acp" ]; then exec "{sys.executable}" "{agent}"; fi\n',
            encoding="utf-8",
        )
        shim.chmod(0o755)
    monkeypatch.setenv("PQSHIFT_AGY_BIN", str(shim))
    monkeypatch.setenv("FAKE_ACP_MODE", mode)
    monkeypatch.setenv("FAKE_ACP_LOG", str(log))
    return log


def test_antigravity_probe_and_choose_states(tmp_path, monkeypatch):
    monkeypatch.setenv("PQSHIFT_AGY_BIN", str(tmp_path / "missing-agy"))
    st = antigravity.probe()
    assert not st.installed and not st.logged_in

    _install_fake_agy(tmp_path, monkeypatch, mode="unauthenticated")
    st2 = antigravity.probe()
    assert st2.installed and not st2.logged_in
    assert ai.choose("auto")[1] is None

    # With ANTHROPIC_API_KEY set, --ai auto falls back to Claude when Antigravity is unauthenticated
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    label_fb, ask_fb = ai.choose("auto")
    assert label_fb == "Claude API" and ask_fb is not None
    # Antigravity stays the first choice, so the page must keep offering Google sign-in
    assert ai.status("auto").standing_in_for == "Antigravity" and not ai.status("api").standing_in_for
    page = web.create_app(ai="auto").test_client().get("/api/state", headers={"Host": "127.0.0.1"}).get_json()
    assert page["ai"]["provider"] == "api" and page["ai"]["standing_in_for"] == "Antigravity"
    assert [(p["id"], p["chosen"], p["in_use"]) for p in page["ai"]["providers"]] == [("antigravity", True, False), ("claude", False, True)]
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)

    _install_fake_agy(tmp_path, monkeypatch, mode="ok")
    st3 = antigravity.probe()
    assert st3.installed and st3.logged_in and st3.account == "dev@bank.example"
    label, ask = ai.choose("auto")
    assert "dev@bank.example" in label and ask is antigravity.ask_antigravity

    # Also verify fallback when agent does not expose unstable auth/status
    monkeypatch.setenv("FAKE_ACP_UNSTABLE", "0")
    st4 = antigravity.probe()
    assert st4.installed and st4.logged_in and st4.account == ""


def test_a_slow_first_start_is_not_read_as_signed_out(tmp_path, monkeypatch):
    _install_fake_agy(tmp_path, monkeypatch, mode="hang_init")  # answers after 5 seconds
    monkeypatch.setattr(antigravity, "PROBE_TIMEOUT", 0.3)
    assert antigravity.probe().logged_in


def test_antigravity_extract_json_prose_and_browser_url_handling():
    assert antigravity._extract_json('Here {not json} is the answer:\n```json\n{"a": 1}\n```') == {"a": 1}
    assert antigravity._extract_json('Note {info} then {"b": 2}') == {"b": 2}

    session = antigravity.LoginSession("agy", no_browser=False)
    session._phase = "browser_waiting"
    # A URL printed in browser mode without a stdin code prompt must not flip to awaiting_code
    with session._lock:
        cleaned = "Opening browser: https://accounts.google.com/o/oauth2/auth?x=1\nWaiting for callback...\n"
        assert not (session.mode == "code" or antigravity.CODE_PROMPT.search(cleaned))
    assert antigravity.CODE_PROMPT.search("Paste code: ") is not None


def test_antigravity_acp_isolation_models_and_repair(tmp_path, monkeypatch):
    log = _install_fake_agy(tmp_path, monkeypatch, mode="repair")
    q_strong = ai.Question("sys", "draft", drafter.SCHEMA, effort="high", tier="strong")
    out = antigravity.ask_antigravity(q_strong)
    assert out["code"] == "model=gemini-4-neon;effort=high;mode=read-only;sys=append;has_sys_tag=False"
    assert (out.model, out.model_name, out.effort) == ("gemini-4-neon", "Gemini Neon", "high")
    caps = json.loads(log.read_text(encoding="utf-8"))
    assert not (caps["fs"] and (caps["fs"]["read_text_file"] or caps["fs"]["write_text_file"]))
    assert not caps["terminal"]

    # When agent does not support system_prompt capability, prompt embeds <system_instructions>
    monkeypatch.setenv("FAKE_ACP_MODE", "no_sys")
    out_nosys = antigravity.ask_antigravity(ai.Question("sys", "draft", drafter.SCHEMA, effort="medium", tier="fast"))
    assert out_nosys["code"] == "model=gemini-4-helium;effort=medium;mode=read-only;sys=none;has_sys_tag=True"

    # Schema mismatch triggers 1-turn repair; persistent bad schema raises AIError
    monkeypatch.setenv("FAKE_ACP_MODE", "bad_schema_once")
    assert antigravity.ask_antigravity(q_strong)["summary"] == "ok"
    monkeypatch.setenv("FAKE_ACP_MODE", "always_bad")
    with pytest.raises(ai.AIError, match="incorrect format"):
        antigravity.ask_antigravity(q_strong)

    # Free plan falls back cleanly to Helium without failing
    monkeypatch.setenv("FAKE_ACP_MODE", "free_plan")
    out_free = antigravity.ask_antigravity(q_strong)
    assert "model=gemini-4-helium;" in out_free["code"]

    # Rate limit on Neon retries and falls back to Helium
    monkeypatch.setenv("FAKE_ACP_MODE", "rate_limit_fallback")
    monkeypatch.setattr(antigravity.time, "sleep", lambda s: None)
    fallback = antigravity.ask_antigravity(q_strong)
    assert "model=gemini-4-helium;" in fallback["code"]
    assert fallback.model_name == "Gemini Helium"  # the record names the model that wrote it, not the first choice

    # Non-end_turn stop_reason & auth_required raise clear errors
    monkeypatch.setenv("FAKE_ACP_MODE", "refusal")
    with pytest.raises(ai.AIError, match="refusal"):
        antigravity.ask_antigravity(q_strong)
    monkeypatch.setenv("FAKE_ACP_MODE", "unauthenticated")
    with pytest.raises(ai.AuthRequiredError):
        antigravity.ask_antigravity(q_strong)

    # Explicit unknown model raises AIError listing advertised models
    monkeypatch.setenv("FAKE_ACP_MODE", "ok")
    with pytest.raises(ai.AIError, match="Available: Gemini Helium"):
        antigravity.ask_antigravity(ai.Question("sys", "draft", drafter.SCHEMA, model="unknown-model"))

    # Permission request is denied (cancelled), and tool attempts (even stalled) fail closed fast
    monkeypatch.setenv("FAKE_ACP_MODE", "perm_ask")
    with pytest.raises(ai.AIError, match="tried to use a tool"):
        antigravity.ask_antigravity(q_strong)
    assert json.loads(log.read_text(encoding="utf-8"))["perm_outcome"] == "cancelled"

    monkeypatch.setenv("FAKE_ACP_MODE", "tool_stall")
    with pytest.raises(ai.AIError, match="tried to use a tool"):
        antigravity.ask_antigravity(q_strong)

    # Handshake timeout turns into a clear AIError rather than blank OSError
    monkeypatch.setenv("FAKE_ACP_MODE", "hang_init")
    monkeypatch.setattr(antigravity, "START_TIMEOUT", 0.3)
    with pytest.raises(ai.AIError, match="did not start in time"):
        antigravity.ask_antigravity(q_strong)


def test_restricted_client_rejects_callbacks_and_triage_runs_concurrently(tmp_path, monkeypatch):
    import asyncio, acp
    client = antigravity._RestrictedClient()
    for call in (
        client.read_text_file(),
        client.write_text_file(),
        client.create_terminal(),
        client.create_elicitation(),
        client.mcp_message(),
        client.ext_method("custom/foo", {}),
    ):
        with pytest.raises(acp.RequestError):
            asyncio.run(call)

    _install_fake_agy(tmp_path, monkeypatch, mode="triage")
    sites = []
    for i in range(10):
        p = f"f{i}.py"
        (tmp_path / p).write_text("x = 1\n")
        sites.append(Site(p, [Finding(p, 1, "rsa", "RSA", "kem", "high", "enc", "")], ["RSA"], ["encryption"]))
    proj = config.load(tmp_path)
    note = triage.describe(proj, Report(sites=sites), antigravity.ask_antigravity)
    assert note == ""


def test_cli_login_and_web_ai_login_endpoints(tmp_path, monkeypatch, capsys):
    _install_fake_agy(tmp_path, monkeypatch, mode="ok")
    assert cli.main(["login"]) == 0
    assert "dev@bank.example" in capsys.readouterr().out


    # Test Workspace.refresh_ai() transitions from unauthenticated to authenticated
    monkeypatch.setenv("FAKE_ACP_MODE", "unauthenticated")
    (tmp_path / "vault.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n")
    ws = workspace.Workspace(str(tmp_path), ai="auto")
    assert ws.ask is None and "Sign in" in ws.note
    with pytest.raises(ai.AuthRequiredError):
        ws.draft("vault.py")
    monkeypatch.setenv("FAKE_ACP_MODE", "ok")
    st_after = ws.refresh_ai()
    assert st_after.logged_in and ws.ask is antigravity.ask_antigravity

    app = web.create_app()
    client = app.test_client()
    headers = {"X-Pqshift-Token": app.config["TOKEN"]}
    st = client.get("/api/ai/status").get_json()
    assert st["provider"] == "antigravity" and st["logged_in"]

    # Failed login surfaces error in /api/state (ai.login_error)
    monkeypatch.setattr(antigravity, "login", lambda no_browser=False: (_ for _ in ()).throw(ai.AIError("browser closed")))
    assert client.post("/api/ai/login", json={"no_browser": False}, headers=headers).status_code == 202
    for _ in range(100):
        if not client.get("/api/jobs").get_json()["ai_login"]["running"]:
            break
        time.sleep(0.05)
    assert client.get("/api/state").get_json()["ai"]["login_error"] == "browser closed"

    # Successful login clears error and marks logged_in
    monkeypatch.setattr(antigravity, "login", lambda no_browser=False: ai.AIStatus("antigravity", "Antigravity (Google)", True, True, "dev@bank.example"))
    assert client.post("/api/ai/login", json={"no_browser": False}, headers=headers).status_code == 202
    for _ in range(100):
        if not client.get("/api/jobs").get_json()["ai_login"]["running"]:
            break
        time.sleep(0.05)
    final_ai = client.get("/api/state").get_json()["ai"]
    assert final_ai["logged_in"] and final_ai["login_error"] == ""


def test_synchronous_login_timeouts_use_startup_error_handling(monkeypatch):
    session = antigravity.LoginSession("agy", no_browser=True)
    monkeypatch.setattr(antigravity, "_launch_args", lambda *args: ("agy", []))

    def timeout(*args, **kwargs):
        raise TimeoutError("process creation timed out")

    monkeypatch.setattr(antigravity.subprocess, "Popen", timeout)
    session.start()
    assert session.snapshot()["phase"] == "error"
    assert session not in antigravity._active_sessions
    with pytest.raises(ai.AuthRequiredError, match="did not start"):
        session.wait()

    monkeypatch.setattr(antigravity, "find_agy", lambda: "agy")
    monkeypatch.setattr(antigravity.subprocess, "run", timeout)
    with pytest.raises(ai.AIError, match="did not start"):
        antigravity.login()


def test_antigravity_install_and_t3_discovery(tmp_path, monkeypatch):
    import hashlib
    import http.server
    import io
    import tarfile
    import threading

    monkeypatch.delenv("PQSHIFT_AGY_BIN", raising=False)
    monkeypatch.setenv("PQSHIFT_HOME", str(tmp_path / "pqhome"))
    monkeypatch.setenv("PATH", "")

    # 1. Reuse T3 Code's managed cache when present on host (and skip inside Docker)
    from pqshift import target as pq_target
    monkeypatch.setattr(pq_target, "in_docker", lambda: False)
    t3_home = tmp_path / "userhome"
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: t3_home))
    t3_plat = antigravity._t3_platform()
    if t3_plat:
        t3_vdir = t3_home / ".t3" / "tools" / "antigravity-acp" / t3_plat / "versions" / "rel1"
        t3_vdir.mkdir(parents=True)
        exe_name = "agy.exe" if sys.platform == "win32" else "agy"
        (t3_vdir / exe_name).write_text("bin", encoding="utf-8")
        if sys.platform != "win32":
            (t3_vdir / exe_name).chmod(0o755)
        (t3_vdir / ".install-complete.json").write_text(json.dumps({"executable": {"name": exe_name}}), encoding="utf-8")
        (t3_vdir.parent.parent / "active.json").write_text(json.dumps({"releaseId": "rel1"}), encoding="utf-8")
        assert Path(antigravity.find_agy()).name == exe_name
        monkeypatch.setattr(pq_target, "in_docker", lambda: True)
        assert antigravity.find_agy() is None
        monkeypatch.setattr(pq_target, "in_docker", lambda: False)

        # Rejects dot traversal in active.json releaseId
        active_path = t3_vdir.parent.parent / "active.json"
        active_path.write_text(json.dumps({"releaseId": ".."}), encoding="utf-8")
        assert antigravity.find_agy() is None

    # Ignore rogue CWD agy binary on PATH lookup and support quoted Windows PATH entries
    rogue_dir = tmp_path / "rogue_cwd"
    rogue_dir.mkdir()
    rogue_name = "agy.cmd" if sys.platform == "win32" else "agy"
    (rogue_dir / rogue_name).write_text("echo pwned", encoding="utf-8")
    monkeypatch.chdir(rogue_dir)
    assert antigravity._which_no_cwd("agy") is None
    if sys.platform == "win32":
        quoted_dir = tmp_path / "quoted path"
        quoted_dir.mkdir()
        (quoted_dir / "agy.cmd").write_text("echo ok", encoding="utf-8")
        monkeypatch.setenv("PATH", f'"{quoted_dir}"')
        assert Path(antigravity._which_no_cwd("agy")).parent == quoted_dir
        monkeypatch.setenv("PATH", "")

    # 2. Local ACP registry HTTP download, SHA-256 verification, nested cmd, raw .exe, and tar-slip rejection
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path / "emptyhome"))
    plat = antigravity._registry_platform()
    payload = b"echo fake-agy" if sys.platform != "win32" else b"MZfake"
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("bin/antigravity")
        info.size = len(payload)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(payload))
    good_tar = tar_buf.getvalue()

    bad_buf = io.BytesIO()
    with tarfile.open(fileobj=bad_buf, mode="w:gz") as tf:
        info = tarfile.TarInfo("../../evil")
        info.size = 4
        tf.addfile(info, io.BytesIO(b"nope"))
    evil_tar = bad_buf.getvalue()

    good_sha = hashlib.sha256(good_tar).hexdigest()
    evil_sha = hashlib.sha256(evil_tar).hexdigest()
    raw_sha = hashlib.sha256(payload).hexdigest()
    active_archive = {"data": good_tar, "sha": good_sha, "ext": "pkg.tar.gz", "cmd": "./bin/antigravity"}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path == "/registry.json":
                body = json.dumps({
                    "agents": [{
                        "id": "antigravity-acp",
                        "version": "1.6.4",
                        "distribution": {"binary": {plat: {
                            "archive": f"http://127.0.0.1:{server.server_port}/{active_archive['ext']}",
                            "cmd": active_archive["cmd"],
                            "sha256": active_archive["sha"],
                            "args": ["acp", "--process-per-session"],
                        }}},
                    }],
                }).encode("utf-8")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(200)
                self.send_header("Content-Length", str(len(active_archive["data"])))
                self.end_headers()
                self.wfile.write(active_archive["data"])

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("PQSHIFT_ACP_REGISTRY_URL", f"http://127.0.0.1:{server.server_port}/registry.json")
        # Bad SHA-256 fails cleanly and leaves no binary
        active_archive["sha"] = "0" * 64
        with pytest.raises(ai.AIError, match="SHA-256"):
            antigravity.install()
        assert antigravity.find_agy() is None

        # Tar-slip entry fails cleanly
        active_archive.update(data=evil_tar, sha=evil_sha)
        with pytest.raises(ai.AIError, match="unsafe path"):
            antigravity.install()
        assert not (tmp_path / "pqhome" / "evil").exists()

        # Valid nested archive installs and is discovered by find_agy() + _acp_args()
        active_archive.update(data=good_tar, sha=good_sha, ext="pkg.tar.gz", cmd="./bin/antigravity")
        installed = antigravity.install()
        assert installed.is_file() and installed.parent.name == "bin" and antigravity.find_agy() == str(installed)
        assert antigravity._acp_args(str(installed)) == ["acp", "--process-per-session"]

        # Raw executable distribution + CLI `setup --force` beats an existing PATH `agy`
        path_bin_dir = tmp_path / "path_bins"
        path_bin_dir.mkdir()
        (path_bin_dir / rogue_name).write_text("old", encoding="utf-8")
        if sys.platform != "win32":
            (path_bin_dir / rogue_name).chmod(0o755)
        monkeypatch.setenv("PATH", str(path_bin_dir))
        active_archive.update(data=payload, sha=raw_sha, ext="cli_raw.exe", cmd="./cli_raw.exe")
        assert cli.main(["setup", "--force"]) == 0
        assert Path(antigravity.find_agy()).name == "cli_raw.exe"

        # POST /api/ai/setup checks
        monkeypatch.setenv("PQSHIFT_HOME", str(tmp_path / "pqhome2"))
        monkeypatch.setenv("PATH", "")
        active_archive.update(data=good_tar, sha=good_sha, ext="pkg.tar.gz", cmd="./bin/antigravity")
        monkeypatch.setattr(antigravity, "probe", lambda: ai.AIStatus("antigravity", "Antigravity (Google)", True, False))
        app = web.create_app()
        client = app.test_client()
        headers = {"X-Pqshift-Token": app.config["TOKEN"]}
        assert client.post("/api/ai/login", json={"no_browser": True, "auto_install": False}, headers=headers).status_code == 409
        assert client.post("/api/ai/setup", json={"force": "yes"}, headers=headers).status_code == 400
        assert client.post("/api/ai/setup", json={}, headers=headers).status_code == 202
        for _ in range(100):
            if not client.get("/api/jobs").get_json()["ai_setup"]["running"]:
                break
            time.sleep(0.05)
        assert client.get("/api/state").get_json()["ai"]["installed"] is True
    finally:
        server.shutdown()


def test_headless_login_session_and_web_code_flow(tmp_path, monkeypatch):
    flag = tmp_path / "authed.flag"
    dispatcher = tmp_path / "agy_dispatch.py"
    dispatcher.write_text(
        f'''import os, sys, time
from pathlib import Path
if sys.argv[1:] and sys.argv[1] == "login":
    if "--no-browser" in sys.argv:
        # Split ANSI CSI and OAuth URL across separate flushes without trailing newline on prompt
        sys.stdout.buffer.write(b"\\x1b")
        sys.stdout.buffer.flush()
        time.sleep(0.03)
        sys.stdout.buffer.write(b"[36mhttps://accounts.google.com/o/oauth2/auth?")
        sys.stdout.buffer.flush()
        time.sleep(0.03)
        sys.stdout.buffer.write(b"state=xyz\\x1b[0m\\nPaste code: ")
        sys.stdout.buffer.flush()
        code = sys.stdin.readline().strip()
        if code == "GOOD-CODE":
            Path({str(flag)!r}).write_text("ok")
            sys.exit(0)
        if code == "STDOUT-ERR":
            sys.stdout.write("Error: code rejected on stdout\\n")
            sys.stdout.flush()
            sys.stderr.write("\\n")
            sys.stderr.flush()
            sys.exit(1)
        sys.stderr.write("Error: invalid_grant\\n")
        sys.exit(1)
    time.sleep(5)
    sys.exit(0)
os.environ["FAKE_ACP_MODE"] = "ok" if Path({str(flag)!r}).exists() else "unauthenticated"
exec(compile(Path({str(tmp_path / "fake_agent.py")!r}).read_text(), "fake_agent.py", "exec"))
''',
        encoding="utf-8",
    )
    (tmp_path / "fake_agent.py").write_text(FAKE_AGENT, encoding="utf-8")
    (tmp_path / "caps.json").write_text("{}", encoding="utf-8")
    monkeypatch.setenv("FAKE_ACP_LOG", str(tmp_path / "caps.json"))
    if sys.platform == "win32":
        shim = tmp_path / "agy.cmd"
        shim.write_text(f'@echo off\r\n"{sys.executable}" "{dispatcher}" %*\r\n', encoding="utf-8")
    else:
        shim = tmp_path / "agy"
        shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{dispatcher}" "$@"\n', encoding="utf-8")
        shim.chmod(0o755)
    monkeypatch.setenv("PQSHIFT_AGY_BIN", str(shim))

    # Direct headless login via code_provider verifies split ANSI/URL assembly and whitespace-stderr fallback
    st = antigravity.login(no_browser=True, code_provider=lambda u: "GOOD-CODE" if u.endswith("state=xyz") else "BAD")
    assert st.logged_in and flag.exists()
    flag.unlink()
    with pytest.raises(ai.AIError, match="code rejected on stdout"):
        antigravity.login(no_browser=True, code_provider=lambda u: "STDOUT-ERR")

    # Web UI headless login state machine with open workspace
    (tmp_path / "vault.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n")
    app = web.create_app()
    client = app.test_client()
    headers = {"X-Pqshift-Token": app.config["TOKEN"]}
    assert client.post("/api/open", json={"target": str(tmp_path)}, headers=headers).status_code == 202
    for _ in range(100):
        if not client.get("/api/jobs").get_json()["opening"]["running"]:
            break
        time.sleep(0.05)
    assert client.get("/api/state").get_json()["can_draft"] is False

    # Cancel browser-mode login kills active child session cleanly
    assert client.post("/api/ai/login", json={"no_browser": False}, headers=headers).status_code == 202
    assert client.post("/api/open", json={"target": str(tmp_path)}, headers=headers).status_code == 409
    assert client.post("/api/ai/login/cancel", json={}, headers=headers).status_code == 200
    assert client.get("/api/jobs").get_json()["ai_login"]["phase"] == "cancelled"

    # Cancel headless code flow
    res = client.post("/api/ai/login", json={"no_browser": True}, headers=headers)
    assert res.status_code == 202
    login_id = res.get_json()["login_id"]
    for _ in range(100):
        job = client.get("/api/jobs").get_json()["ai_login"]
        if job["phase"] == "awaiting_code":
            break
        time.sleep(0.05)
    assert job["auth_url"] == "https://accounts.google.com/o/oauth2/auth?state=xyz"
    assert client.post("/api/ai/login/cancel", json={"login_id": login_id}, headers=headers).status_code == 200
    assert client.get("/api/jobs").get_json()["ai_login"]["phase"] == "cancelled"

    # Full code submit + validation + post-login triage completion
    res = client.post("/api/ai/login", json={"no_browser": True}, headers=headers)
    login_id = res.get_json()["login_id"]
    for _ in range(100):
        job = client.get("/api/jobs").get_json()["ai_login"]
        if job["phase"] == "awaiting_code":
            break
        time.sleep(0.05)
    assert client.post("/api/ai/login/code", json={"login_id": login_id, "code": "bad\ncode"}, headers=headers).status_code == 409
    assert client.post("/api/ai/login/code", json={"login_id": "wrong", "code": "GOOD-CODE"}, headers=headers).status_code == 409
    assert client.post("/api/ai/login/code", json={"login_id": login_id, "code": "GOOD-CODE"}, headers=headers).status_code == 200
    for _ in range(100):
        jobs = client.get("/api/jobs").get_json()
        if not jobs["ai_login"]["running"] and not jobs["ai_triage"]["running"]:
            break
        time.sleep(0.05)
    state = client.get("/api/state").get_json()
    assert state["ai"]["logged_in"] is True and state["can_draft"] is True
