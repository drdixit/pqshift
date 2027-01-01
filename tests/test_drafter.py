import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from pqshift import claude, drafter, scanner

from conftest import PQC_VAULT, RSA_VAULT, reply


def site_of(project):
    return scanner.scan(project)[0]


def test_a_failed_check_goes_back_to_claude(project):
    prompts, answers = [], [RSA_VAULT, PQC_VAULT]

    def ask(question):
        prompts.append(question.prompt)
        return reply(answers[len(prompts) - 1])

    draft = drafter.write_draft(project.with_tests(True), site_of(project), RSA_VAULT, ask, "test", "Too many comments")
    assert draft.passed and draft.attempts == 2 and len(draft.failures) == 1
    assert "Failed check" not in prompts[0] and "rsa.generate_private_key" in prompts[1]
    assert all("Too many comments" in p for p in prompts)
    assert "none are kept" in prompts[0] and "ML-KEM-768" in prompts[0]


def test_it_gives_up_after_three_attempts(project):
    calls = []
    draft = drafter.write_draft(
        project.with_tests(True), site_of(project), RSA_VAULT, lambda q: calls.append(q.prompt) or reply(RSA_VAULT), "test"
    )
    assert not draft.passed and len(calls) == draft.attempts == 3


def test_it_will_not_draft_when_the_tests_already_fail(project):
    (project.root / "test_vault.py").write_text("def test_no():\n    assert False\n")
    with pytest.raises(drafter.DraftError, match="already show errors"):
        drafter.write_draft(project.with_tests(True), site_of(project), RSA_VAULT, lambda q: pytest.fail("asked"), "test")


@pytest.fixture
def fake_api(monkeypatch):
    """A local server that speaks the Claude API's streaming format."""
    seen = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen["path"] = self.path
            seen["headers"] = dict(self.headers)
            seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            events = [
                {"type": "message_start", "message": {
                    "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-6", "content": [],
                    "stop_reason": None, "stop_sequence": None, "usage": {"input_tokens": 1, "output_tokens": 1}}},
                {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": "", "signature": ""}},
                {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "Use a KEM."}},
                {"type": "content_block_stop", "index": 0},
                {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}},
                {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": seen["text"]}},
                {"type": "content_block_stop", "index": 1},
                {"type": "message_delta", "delta": {"stop_reason": seen["stop"], "stop_sequence": None}, "usage": {"output_tokens": 9}},
                {"type": "message_stop"},
            ]
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for event in events:
                self.wfile.write(f"event: {event['type']}\ndata: {json.dumps(event)}\n\n".encode())

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("ANTHROPIC_BASE_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "not-a-real-key")
    yield seen
    server.shutdown()


def test_the_api_request_and_reply(fake_api):
    fake_api |= {"text": json.dumps(reply("x = 1")), "stop": "end_turn"}
    heard = []
    q = claude.Question("sys", "Rewrite this", drafter.SCHEMA, "claude-opus-5-6", listen=lambda *said: heard.append(said))
    out = claude.ask_api(q)
    assert ("thinking", "Use a KEM.") in heard and heard[-1] == ("writing", fake_api["text"])
    assert out["code"] == "x = 1" and (out.model, out.effort) == ("claude-opus-5-6", "high")
    body = fake_api["body"]
    assert body["model"] == "claude-opus-5-6"
    assert body["output_config"]["format"]["schema"] == drafter.SCHEMA
    assert body["thinking"] == {"type": "adaptive", "display": "summarized"}
    assert body["fallbacks"] == "default" and "tools" not in body


@pytest.mark.parametrize("text, stop", [("{}", "end_turn"), ("not json", "end_turn"), ("", "refusal"), ("{", "max_tokens")])
def test_unusable_api_replies_become_clear_errors(fake_api, text, stop):
    fake_api |= {"text": text, "stop": stop}
    q = claude.Question("sys", "Rewrite this", drafter.SCHEMA, "claude-opus-5-6")
    with pytest.raises((claude.ClaudeError, drafter.DraftError)):
        drafter._validate(claude.ask_api(q))


@pytest.fixture
def fake_claude(monkeypatch, tmp_path):
    """Runs a small program in place of Claude Code. It prints `lines`, then whatever `tail` does."""
    seen = {"lines": [], "tail": ""}
    start = subprocess.Popen

    def popen(command, **kwargs):
        script = tmp_path / "fake_claude.py"
        script.write_text(
            "import sys\nprompt = sys.stdin.read()\n"
            + "".join(f"print({json.dumps(line)!r}, flush=True)\n" for line in seen["lines"]) + seen["tail"], encoding="utf-8",
        )
        seen["command"] = command
        return start([sys.executable, str(script)], **kwargs)

    monkeypatch.setattr(claude.subprocess, "Popen", popen)
    return seen


def _event(kind, **rest):
    return {"type": "stream_event", "event": {"type": kind, **rest}}


def test_claude_code_shows_its_thinking_and_the_answer_as_they_arrive(fake_claude):
    piece = lambda text: _event("content_block_delta", delta={"type": "input_json_delta", "partial_json": text})
    fake_claude["lines"] = [
        {"type": "system", "subtype": "init"},
        _event("content_block_start", content_block={"type": "thinking"}),
        _event("content_block_delta", delta={"type": "thinking_delta", "thinking": "Use a KEM."}),
        _event("content_block_start", content_block={"type": "tool_use", "name": "StructuredOutput"}),
        piece('{"code": "x'), piece(' = 1"'),
        {"type": "result", "is_error": False, "structured_output": reply("x = 1")},
    ]
    heard = []
    out = claude.ask_claude_code(claude.Question("sys", "Rewrite this", drafter.SCHEMA, listen=lambda *said: heard.append(said)))
    assert out["code"] == "x = 1"
    assert ("thinking", "Use a KEM.") in heard
    assert [text for kind, text in heard if kind == "writing"] == ['{"code": "x', ' = 1"']
    command = fake_claude["command"]
    assert command[command.index("--tools") + 1] == "" and "stream-json" in command


@pytest.mark.parametrize("lines, tail, message", [
    ([], "print('no such model', file=sys.stderr); sys.exit(1)", "no such model"),
    ([], "print('plain words')", "plain words"),
    ([{"type": "result", "is_error": True, "result": "Please run /login"}], "", "Please run /login"),
    ([{"type": "result", "subtype": "error_max_turns"}], "", "error_max_turns"),
])
def test_a_failing_claude_code_says_why(fake_claude, lines, tail, message):
    fake_claude |= {"lines": lines, "tail": tail}
    with pytest.raises(claude.ClaudeError, match=message):
        claude.ask_claude_code(claude.Question("sys", "Rewrite this", drafter.SCHEMA))


def test_claude_code_is_stopped_when_it_takes_too_long(fake_claude, monkeypatch):
    monkeypatch.setattr(claude, "ANSWER_LIMIT", 1)
    fake_claude["tail"] = "import time; time.sleep(60)"
    with pytest.raises(claude.ClaudeError, match="did not answer"):
        claude.ask_claude_code(claude.Question("sys", "Rewrite this", drafter.SCHEMA))


def test_claude_code_names_the_model_that_wrote_the_answer(fake_claude):
    usage = {"claude-haiku-5-5": {"outputTokens": 12}, "claude-opus-5-6": {"outputTokens": 900}}
    printed = {"structured_output": reply("x = 1"), "modelUsage": usage}
    fake_claude["lines"] = [{"type": "result"} | printed]
    out = claude.ask_claude_code(claude.Question("sys", "Rewrite this", drafter.SCHEMA))
    assert out["code"] == "x = 1" and out.model == "claude-opus-5-6"
    # An alias such as "opus" isn't in the report, so take the model that wrote the most
    assert claude._model_used(usage, "opus") == "claude-opus-5-6"
    assert claude._model_used(None, "claude-opus-5-6") == ""  # never guess


def test_claude_code_windows_cmd_shim_preserves_multiline_system_prompt(tmp_path, monkeypatch):
    import sys

    if sys.platform != "win32":
        pytest.skip("Windows .cmd shim test")
    args_file = tmp_path / "args.json"
    helper = tmp_path / "fake_claude.py"
    helper.write_text(
        "import json, sys\n"
        f"open({str(args_file)!r}, 'w', encoding='utf-8').write(json.dumps(sys.argv[1:]))\n"
        "sys.stdin.read()\n"
        'print(json.dumps({"type": "result", "is_error": False, "structured_output": {"code": "x = 1", "build_edits": [], "summary": "s", "look_closely_at": [], "before_release": []}}))\n',
        encoding="utf-8",
    )
    shim = tmp_path / "claude.cmd"
    shim.write_text(f'@echo off\r\n"{sys.executable}" "{helper}" %*\r\n', encoding="utf-8")
    monkeypatch.setattr(claude.target, "which", lambda name: str(shim) if name == "claude" else None)

    out = claude.ask_claude_code(claude.Question("Line 1\nLine 2", "prompt", drafter.SCHEMA))
    assert out["code"] == "x = 1"
    received = json.loads(args_file.read_text(encoding="utf-8"))
    assert "--json-schema" in received
    assert "--output-format" in received
