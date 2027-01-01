"""Two ways to ask Claude a question: the API, or the Claude Code login already on this computer.

Claude only returns text in a fixed shape. It has no tools, so it can't read or change anything itself.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

from pqshift import target
from pqshift.ai import AIError, AIStatus, Ask, Question, Reply, choose as _choose


ClaudeError = AIError
ANSWER_LIMIT = 900  # seconds
DEFAULT_MODELS = {"fast": "claude-sonnet-5-6", "strong": "claude-opus-5-6"}


def _model_for(question: Question) -> str:
    return question.model or DEFAULT_MODELS.get(question.tier, "claude-opus-5-6")


_NPM_SHIM_JS = re.compile(r'%dp0%\\([^"\r\n]+\.(?:js|mjs|cjs))', re.I)


def _cli_command(exe: str, *subargs: str) -> list[str]:
    """Launch Claude CLI safely on Windows when resolved to an npm .cmd/.bat shim."""
    if sys.platform == "win32" and exe.lower().endswith((".cmd", ".bat")):
        try:
            text = Path(exe).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            text = ""
        if match := _NPM_SHIM_JS.search(text):
            script = Path(exe).parent / match.group(1).replace("\\", os.sep)
            node = target.which("node")
            if node and script.is_file():
                return [node, str(script), *subargs]
        safe_args = [re.sub(r"[\r\n]+", " ", arg) for arg in subargs]
        return ["cmd.exe", "/d", "/c", exe, *safe_args]
    return [exe, *subargs]


def probe() -> AIStatus:
    """Detect whether Claude Code is installed and signed in."""
    exe = target.which("claude")
    if not exe:
        return AIStatus(
            "claude-code", "Claude Code", False, False,
            message="Claude Code is not installed. Install it from https://claude.com/claude-code, or set ANTHROPIC_API_KEY.",
        )
    try:
        result = subprocess.run(
            _cli_command(exe, "auth", "status"), capture_output=True, text=True, encoding="utf-8", errors="replace",
            stdin=subprocess.DEVNULL, timeout=30,
        )
    except subprocess.TimeoutExpired:
        return AIStatus("claude-code", "Claude Code", True, False, message="Claude did not give its sign-in status in time.")
    except OSError as error:
        return AIStatus("claude-code", "Claude Code", True, False, message=f"Claude Code did not start. {error}")
    try:
        login = json.loads(result.stdout)
        signed_in, account = bool(login["loggedIn"]), login.get("email") or ""
    except (ValueError, KeyError, TypeError):
        signed_in, account = True, ""  # older versions can't say, so let the first question find out
    return AIStatus(
        "claude-code", "Claude Code", True, signed_in, account if signed_in else "",
        "" if signed_in else "Sign in to Claude on the page, or use the command pqshift login --claude.",
    )


def ask_api(question: Question) -> dict:
    """Call the Claude API with a key or an `ant auth login` profile."""
    import anthropic

    def call(model: str):
        question.listen("again", "")
        with anthropic.Anthropic().beta.messages.stream(
            model=model,
            max_tokens=64000,
            system=question.system,
            messages=[{"role": "user", "content": question.prompt}],
            thinking={"type": "adaptive", "display": "summarized"},  # otherwise the thinking arrives empty
            output_config={"effort": question.effort, "format": {"type": "json_schema", "schema": question.schema}},
            # If a safety filter declines the request, the API retries it on another Claude model.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        ) as stream:
            for event in stream:
                if event.type == "thinking":
                    question.listen("thinking", event.thinking)
                elif event.type == "text":
                    question.listen("writing", event.text)
                elif event.type == "content_block_start" and event.content_block.type == "thinking":
                    question.listen("thinking", "\n\n")
                elif event.type == "content_block_start" and event.content_block.type == "fallback":
                    question.listen("again", "A different Claude model continues the work")
            return stream.get_final_message()

    base_model = _model_for(question)
    models = [base_model]
    if base_model == "claude-opus-5-6" and os.environ.get("PQSHIFT_NO_FALLBACK") != "1":
        models.append("claude-sonnet-5-6")
    reply = None
    for idx, model in enumerate(models):
        for delay in (2, 5, None):
            try:
                reply = call(model)
                break
            except anthropic.AuthenticationError as error:
                raise ClaudeError("The Claude API did not accept the API key.") from error
            except anthropic.RateLimitError as error:
                if delay is not None:
                    question.listen("note", "The usage limit stopped AI. pqshift starts AI again automatically")
                    time.sleep(delay)
                    continue
                if idx == len(models) - 1:
                    raise ClaudeError("The usage limit of the Claude API stopped AI. Start AI again after some minutes.") from error
            except anthropic.APIStatusError as error:
                raise ClaudeError(f"The Claude API sent an error. {error.message}") from error
            except anthropic.APIConnectionError as error:
                raise ClaudeError("pqshift cannot connect to the Claude API.") from error
        if reply is not None:
            break
    if reply.stop_reason != "end_turn":
        raise ClaudeError(f"Claude stopped and did not give an answer. Cause: {reply.stop_reason}.")
    text = next((b.text for b in reversed(reply.content) if b.type == "text"), "")
    try:
        return Reply(json.loads(text), reply.model, effort=question.effort)
    except (TypeError, ValueError):
        raise ClaudeError("The answer from Claude is not valid JSON.") from None


def _model_used(usage, asked: str) -> str:
    """Claude Code also runs small side tasks on other models, so find the one that wrote the answer."""
    if not isinstance(usage, dict) or not usage:
        return ""
    if asked in usage:
        return asked
    written = {name: use.get("outputTokens", 0) for name, use in usage.items() if isinstance(use, dict)}
    return max(written, key=written.get, default="")


def _follow(line: str, question: Question) -> dict | None:
    """Pass on one line of what Claude Code prints while it works. Returns the last line, which has the answer."""
    try:
        said = json.loads(line)
    except ValueError:
        return None
    if not isinstance(said, dict) or said.get("type") == "result":
        return said if isinstance(said, dict) else None
    event = said.get("event")
    if said.get("type") != "stream_event" or not isinstance(event, dict):
        return None
    if event.get("type") == "content_block_start":
        kind = (event.get("content_block") or {}).get("type")
        if kind == "thinking":
            question.listen("thinking", "\n\n")
        elif kind == "tool_use":  # the answer. A second one means the first had the wrong shape
            question.listen("again", "")
    elif event.get("type") == "content_block_delta":
        delta = event.get("delta") or {}
        if delta.get("type") == "thinking_delta" and delta.get("thinking"):
            question.listen("thinking", delta["thinking"])
        elif delta.get("type") == "input_json_delta" and delta.get("partial_json"):
            question.listen("writing", delta["partial_json"])
    return None


def ask_claude_code(question: Question) -> dict:
    """Use the Claude Code CLI and its existing login, with every tool turned off."""
    from pqshift import antigravity

    command = _cli_command(
        target.which("claude") or "claude", "-p", "--model", _model_for(question), "--effort", question.effort,
        "--tools", "", "--setting-sources", "", "--strict-mcp-config", "--disable-slash-commands",
        "--no-session-persistence", "--system-prompt", question.system,
        "--settings", '{"showThinkingSummaries": true}',
        "--output-format", "stream-json", "--verbose", "--include-partial-messages", "--json-schema", json.dumps(question.schema),
    )
    reply, said, late = None, "", threading.Event()
    # An empty folder, so the CLI can't pick up project instructions from the scanned code.
    with tempfile.TemporaryDirectory(prefix="pqshift-ai-", ignore_cleanup_errors=True) as folder:
        errors = os.path.join(folder, "errors.log")
        work = os.path.join(folder, "work")
        os.mkdir(work)
        try:
            with open(errors, "wb") as stderr:
                running = subprocess.Popen(
                    command, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
                    text=True, encoding="utf-8", errors="replace",
                    **(dict(start_new_session=True) if sys.platform != "win32" else {}),
                )
        except OSError as error:
            raise ClaudeError(f"The Claude CLI did not start. {error}") from error

        def stop() -> None:
            late.set()
            if hasattr(running, "pid"):
                antigravity._kill_process_tree(running)
            else:
                running.kill()
            try:
                if running.stdout:
                    running.stdout.close()
            except OSError:
                pass

        def send() -> None:
            try:
                with running.stdin:
                    running.stdin.write(question.prompt)
            except OSError:
                pass  # it ended early, and what it printed says why

        timer = threading.Timer(ANSWER_LIMIT, stop)
        timer.start()
        sender = threading.Thread(target=send, daemon=True)
        sender.start()
        try:
            with running.stdout:
                for line in running.stdout:
                    if last := _follow(line, question):
                        reply = last
                    elif not line.startswith("{"):
                        said = (said + line)[-500:]
            running.wait()
        except ValueError:
            pass  # stdout closed on timeout
        finally:
            timer.cancel()
            if running.poll() is None:
                if hasattr(running, "pid"):
                    antigravity._kill_process_tree(running)
                    try:
                        running.wait(timeout=2)
                    except Exception:
                        pass
                else:
                    running.kill()
                    running.wait()
            sender.join(timeout=1.0)
        with open(errors, encoding="utf-8", errors="replace") as stderr:
            said = stderr.read().strip()[-500:] or said.strip()
    if reply is None and late.is_set():
        raise ClaudeError("Claude did not answer in 15 minutes.")
    if reply is None:
        raise ClaudeError(f"The Claude CLI sent an error. {said or f'exit code {running.returncode}'}")
    if reply.get("is_error") or "structured_output" not in reply:
        raise ClaudeError(f"The Claude CLI sent an error. {reply.get('result') or reply.get('subtype')}")
    if not isinstance(reply.get("structured_output"), dict):
        raise ClaudeError("The answer from Claude is not valid JSON.")
    return Reply(reply["structured_output"], _model_used(reply.get("modelUsage"), _model_for(question)), effort=question.effort)


def choose(name: str = "auto") -> tuple[str, Ask | None]:
    """Compatibility wrapper forwarding to pqshift.ai.choose."""
    return _choose(name)
