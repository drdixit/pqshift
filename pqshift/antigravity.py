"""Official Antigravity ACP client (`agent-client-protocol` + `agy acp`) with Google Account login."""

import asyncio
import codecs
import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import acp
import acp.schema as s

from pqshift import target
from pqshift.ai import AIError, AIStatus, AuthRequiredError, Question, Reply

STREAM_LIMIT = 16 * 1024 * 1024  # 16 MiB so large JSON-RPC file payloads never overrun 64 KiB
PROBE_TIMEOUT = 10.0
START_TIMEOUT = 45.0  # the first start after a container rebuild takes more than 10 s
PROMPT_TIMEOUT = 900.0
DOWNLOAD_TIMEOUT = 30.0
MAX_DOWNLOAD_BYTES = 1024 * 1024 * 1024  # 1 GiB
URL_WAIT_TIMEOUT = 20.0
EXCHANGE_TIMEOUT = 30.0
LOGIN_TIMEOUT = 300.0
ACP_REGISTRY_URL = "https://cdn.agentclientprotocol.com/registry/v1/latest/registry.json"
AGENT_ID = "antigravity-acp"
OAUTH_HOST = "accounts.google.com"
STRONG_MODELS = ("neon", "carbon", "helium", "hydrogen")
FAST_MODELS = ("helium", "hydrogen", "neon", "carbon")
STRIP_KEYS = ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "OPENAI_API_KEY")
FENCE = re.compile(r"^\s*```(?:json)?\s*\n(.*?)\n\s*```\s*$", re.S)
INNER_FENCE = re.compile(r"```(?:json)?\s*\n(.*?)\n\s*```", re.S)
ANSI_ESCAPE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[A-Za-z]")
GOOGLE_OAUTH_URL = re.compile(r"https://accounts\.google\.com/[^\s\"'<>\x00-\x1f\x7f]+")
ANY_HTTP_URL = re.compile(r"https?://[^\s\"'<>\x00-\x1f\x7f]+")
CODE_PROMPT = re.compile(r"(?:paste|enter).*?(?:code|url)|[:>]\s*$", re.I)
RELEASE_ID_RE = re.compile(r"^(?!\.\.?$)[A-Za-z0-9][A-Za-z0-9._-]*$")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_install_lock = threading.Lock()
_sessions_lock = threading.Lock()
_active_sessions: set["LoginSession"] = set()


def _registry_platform() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64", "x64"):
        arch = "x86_64"
    elif machine in ("arm64", "aarch64"):
        arch = "aarch64"
    else:
        raise AIError(f"Antigravity does not support this processor: {machine!r}. Install Antigravity from https://antigravity.google")
    if sys.platform == "win32":
        return f"windows-{arch}"
    if sys.platform == "darwin":
        return f"darwin-{arch}"
    if sys.platform.startswith("linux"):
        return f"linux-{arch}"
    raise AIError(f"Antigravity does not support this operating system: {sys.platform!r}. Install Antigravity from https://antigravity.google")


def _t3_platform() -> str | None:
    machine = platform.machine().lower()
    arch = "x64" if machine in ("x86_64", "amd64", "x64") else "arm64" if machine in ("arm64", "aarch64") else ""
    if not arch:
        return None
    if sys.platform == "win32":
        return f"win32-{arch}"
    if sys.platform == "darwin":
        return f"darwin-{arch}"
    if sys.platform.startswith("linux"):
        return f"linux-{arch}"
    return None


def _is_executable_file(path: Path) -> bool:
    if not path.is_file() or path.is_symlink():
        return False
    return sys.platform == "win32" or os.access(path, os.X_OK)


def _which_no_cwd(name: str) -> str | None:
    """Resolve a command from PATH without searching CWD first on Windows."""
    path_dirs = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d and d != "."]
    if not path_dirs:
        return None
    if sys.platform != "win32":
        return shutil.which(name, path=os.pathsep.join(path_dirs))
    exts = [e.strip() for e in os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD").split(";") if e.strip()]
    has_ext = Path(name).suffix.lower() in {e.lower() for e in exts}
    candidates = [name] if has_ext else [f"{name}{ext}" for ext in exts]
    for raw_dir in path_dirs:
        clean_dir = raw_dir.strip().strip('"')
        if not clean_dir or clean_dir == ".":
            continue
        base = Path(clean_dir)
        if not base.is_absolute() or not base.is_dir():
            continue
        for cand in candidates:
            full = base / cand
            if full.is_file() and not full.is_symlink():
                return str(full)
    return None


def _pqshift_roots() -> list[Path]:
    roots: list[Path] = []
    try:
        roots.append(target.home() / "tools" / AGENT_ID / _registry_platform())
    except AIError:
        pass
    if t3_plat := _t3_platform():
        roots.append(target.home() / "tools" / AGENT_ID / t3_plat)
    return roots


def _t3_roots() -> list[Path]:
    if target.in_docker():
        return []
    t3_plat = _t3_platform()
    return [Path.home() / ".t3" / "tools" / AGENT_ID / t3_plat] if t3_plat else []


def _read_active_binary(base: Path) -> str | None:
    active_file = base / "active.json"
    if not active_file.is_file():
        return None
    try:
        active = json.loads(active_file.read_text(encoding="utf-8"))
        release_id = active.get("releaseId", "") if isinstance(active, dict) else ""
        if not isinstance(release_id, str) or not RELEASE_ID_RE.fullmatch(release_id):
            return None
        vdir = (base / "versions" / release_id).resolve()
        if not vdir.is_relative_to(base.resolve()):
            return None
        meta_file = vdir / ".install-complete.json"
        if not meta_file.is_file():
            return None
        meta = json.loads(meta_file.read_text(encoding="utf-8"))
        exe_info = meta.get("executable") if isinstance(meta, dict) else None
        exe_name = exe_info.get("name", "") if isinstance(exe_info, dict) else ""
        if not isinstance(exe_name, str) or not exe_name or "\\" in exe_name or exe_name.startswith("/"):
            return None
        rel_parts = Path(exe_name).parts
        if not rel_parts or ".." in rel_parts:
            return None
        candidate = (vdir / exe_name).resolve()
        if not candidate.is_relative_to(vdir) or not _is_executable_file(candidate):
            return None
        return str(candidate)
    except (OSError, ValueError, TypeError):
        return None


def find_agy() -> str | None:
    """Return the Antigravity CLI path if installed locally or managed by pqshift/T3."""
    explicit = os.environ.get("PQSHIFT_AGY_BIN", "").strip()
    if explicit:
        path = Path(explicit)
        if path.is_absolute() or os.sep in explicit or (os.altsep and os.altsep in explicit):
            return str(path) if path.is_file() else None
        return _which_no_cwd(explicit)

    for root in _pqshift_roots():
        if found := _read_active_binary(root):
            return found

    if found := _which_no_cwd("agy"):
        return found

    for root in _t3_roots():
        if found := _read_active_binary(root):
            return found

    return _which_no_cwd("antigravity")


def is_headless() -> bool:
    """Return True when running without an interactive desktop browser environment."""
    if os.environ.get("PQSHIFT_HEADLESS") == "1" or os.environ.get("PQSHIFT_NO_BROWSER") == "1":
        return True
    if target.in_docker():
        return True
    if sys.platform != "win32" and sys.platform != "darwin":
        return not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))
    return False


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, allow_local_http: bool = False) -> None:
        self.allow_local_http = allow_local_http

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _validate_download_url(newurl, self.allow_local_http)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _validate_download_url(url: str, allow_local_http: bool = False) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme == "https" and parsed.netloc:
        return
    if allow_local_http and parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1"):
        return
    raise AIError(f"The Antigravity download address is not safe: {url}")


def _open_url(url: str, allow_local_http: bool = False):
    _validate_download_url(url, allow_local_http)
    opener = urllib.request.build_opener(_SafeRedirectHandler(allow_local_http))
    req = urllib.request.Request(url, headers={"User-Agent": "pqshift/0.1.0"})
    return opener.open(req, timeout=DOWNLOAD_TIMEOUT)


def _extract_archive(archive_path: Path, suffix: str, unpack_dir: Path, cmd_rel: str) -> Path:
    unpack_dir.mkdir(parents=True, exist_ok=True)
    unpack_root = unpack_dir.resolve()
    rel = Path(cmd_rel.lstrip("./\\"))
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise AIError("The Antigravity release data has an incorrect program path.")

    if suffix.endswith((".tar.gz", ".tgz")):
        with tarfile.open(archive_path, mode="r:gz") as tf:
            for member in tf.getmembers():
                dest = (unpack_root / member.name).resolve()
                if not dest.is_relative_to(unpack_root):
                    raise AIError("The Antigravity download contains an unsafe path.")
                if member.issym() or member.islnk():
                    raise AIError("The Antigravity download contains a link that is not permitted.")
            tf.extractall(unpack_root, filter="data")
        target_exe = (unpack_root / rel).resolve()
    elif suffix.endswith(".zip"):
        with zipfile.ZipFile(archive_path, mode="r") as zf:
            for info in zf.infolist():
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise AIError("The Antigravity download contains a link that is not permitted.")
                dest = (unpack_root / info.filename).resolve()
                if not dest.is_relative_to(unpack_root):
                    raise AIError("The Antigravity download contains an unsafe path.")
                if info.is_dir():
                    dest.mkdir(parents=True, exist_ok=True)
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(dest, "wb") as dst:
                    shutil.copyfileobj(src, dst)
        target_exe = (unpack_root / rel).resolve()
    else:
        target_exe = (unpack_root / rel.name).resolve()
        shutil.move(str(archive_path), str(target_exe))

    if not target_exe.is_relative_to(unpack_root) or not target_exe.is_file() or target_exe.is_symlink():
        raise AIError("The Antigravity download does not contain the program.")
    if sys.platform != "win32":
        os.chmod(target_exe, 0o755)
    return target_exe


def install(
    progress: Callable[[str], None] = lambda message: None,
    force: bool = False,
    cancel_check: Callable[[], bool] | None = None,
) -> Path:
    """Download, SHA-256 verify, and install the official Antigravity ACP binary."""
    explicit = os.environ.get("PQSHIFT_AGY_BIN", "").strip()
    if explicit:
        existing = find_agy()
        if existing:
            return Path(existing)
        raise AIError(f"PQSHIFT_AGY_BIN is {explicit!r}. This file does not exist.")

    with _install_lock:
        if not force and (existing := find_agy()):
            return Path(existing)
        if os.environ.get("PQSHIFT_NO_AUTO_DOWNLOAD") == "1" or os.environ.get("PQSHIFT_OFFLINE") == "1":
            raise AIError("Antigravity is not installed, and the automatic download is off.")

        plat = _registry_platform()
        registry_url = (os.environ.get("PQSHIFT_ACP_REGISTRY_URL") or ACP_REGISTRY_URL).strip()
        allow_local = bool(os.environ.get("PQSHIFT_ACP_REGISTRY_URL")) and (
            urllib.parse.urlsplit(registry_url).hostname in ("127.0.0.1", "localhost", "::1")
        )

        progress("pqshift finds the newest Antigravity")
        try:
            with _open_url(registry_url, allow_local_http=allow_local) as resp:
                raw_reg = resp.read(8 * 1024 * 1024)
            registry = json.loads(raw_reg.decode("utf-8"))
        except (OSError, ValueError, urllib.error.URLError) as error:
            raise AIError(f"pqshift cannot get the Antigravity release data. {error}") from error

        if not isinstance(registry, (list, dict)):
            raise AIError("The Antigravity release data has an unexpected format.")
        agents = registry if isinstance(registry, list) else registry.get("agents", [])
        if not isinstance(agents, list):
            raise AIError("The Antigravity release data has an unexpected format.")
        entry = next((a for a in agents if isinstance(a, dict) and a.get("id") == AGENT_ID), None)
        if not entry:
            raise AIError("The release data does not contain Antigravity.")
        dist = entry.get("distribution")
        binary_map = dist.get("binary") if isinstance(dist, dict) else None
        spec = binary_map.get(plat) if isinstance(binary_map, dict) else None
        if not isinstance(spec, dict):
            raise AIError(f"Antigravity is not available for {plat}.")

        archive_url = str(spec.get("archive", ""))
        expected_sha = str(spec.get("sha256", ""))
        cmd_rel = str(spec.get("cmd", ""))
        raw_args = spec.get("args")
        if raw_args is not None and not isinstance(raw_args, list):
            raise AIError("The Antigravity release data has an unexpected format.")
        acp_args = [str(a) for a in (raw_args or ["acp"])]
        version = str(entry.get("version", "latest"))
        pinned_version = os.environ.get("PQSHIFT_AGY_VERSION", "").strip()
        pinned_sha = os.environ.get("PQSHIFT_AGY_SHA256", "").strip()
        if pinned_version and version != pinned_version:
            raise AIError(f"Antigravity release version {version!r} does not match pinned {pinned_version!r}.")
        if not SHA256_RE.fullmatch(expected_sha):
            raise AIError("The Antigravity release data does not have a correct SHA-256 checksum.")
        if pinned_sha:
            if not SHA256_RE.fullmatch(pinned_sha):
                raise AIError("PQSHIFT_AGY_SHA256 is not a valid SHA-256 checksum.")
            if not hmac.compare_digest(expected_sha.lower(), pinned_sha.lower()):
                raise AIError("The Antigravity release SHA-256 does not match PQSHIFT_AGY_SHA256.")
        if not RELEASE_ID_RE.fullmatch(version):
            version = "release"

        base = target.home() / "tools" / AGENT_ID / plat
        versions_dir = base / "versions"
        versions_dir.mkdir(parents=True, exist_ok=True)
        release_id = f"{version}-{expected_sha[:12].lower()}"
        final_dir = versions_dir / release_id
        if not force and (ready := _read_active_binary(base)) and Path(ready).is_relative_to(final_dir):
            return Path(ready)

        staging = base / f".staging-{os.getpid()}-{secrets.token_hex(4)}"
        staging.mkdir(parents=True, exist_ok=True)
        archive_path = staging / "download.bin"
        unpack_dir = staging / "unpack"

        try:
            url_path = urllib.parse.urlsplit(archive_url).path.lower()
            suffix = ".tar.gz" if url_path.endswith(".tar.gz") else ".tgz" if url_path.endswith(".tgz") else Path(url_path).suffix
            progress("pqshift downloads Antigravity")
            hasher = hashlib.sha256()
            total_read = 0
            last_pct = -1
            with _open_url(archive_url, allow_local_http=allow_local) as resp, open(archive_path, "wb") as out:
                content_len = resp.headers.get("Content-Length")
                total_size = int(content_len) if content_len and content_len.isdigit() else 0
                while True:
                    if cancel_check and cancel_check():
                        raise AIError("You stopped the Antigravity download.")
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > MAX_DOWNLOAD_BYTES:
                        raise AIError("The Antigravity download is larger than the safety limit of 1 GiB.")
                    hasher.update(chunk)
                    out.write(chunk)
                    if total_size > 0:
                        pct = min(99, (total_read * 100) // total_size)
                        if pct >= last_pct + 10:
                            last_pct = pct
                            progress(f"pqshift downloads Antigravity ({pct}%)")

            progress("Verifying Antigravity download")
            actual_sha = hasher.hexdigest().lower()
            if not hmac.compare_digest(actual_sha, expected_sha.lower()):
                raise AIError("The Antigravity download does not agree with its SHA-256 checksum.")

            progress("Installing Antigravity CLI")
            staged_exe = _extract_archive(archive_path, suffix, unpack_dir, cmd_rel)
            rel_exe = staged_exe.relative_to(unpack_dir.resolve()).as_posix()
            meta = {
                "releaseId": release_id,
                "version": version,
                "sha256": actual_sha,
                "executable": {"name": rel_exe, "bytes": staged_exe.stat().st_size},
                "args": acp_args,
            }
            (unpack_dir / ".install-complete.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")

            if final_dir.exists():
                shutil.rmtree(final_dir, ignore_errors=True)
            os.replace(unpack_dir, final_dir)
            active_tmp = base / f".active.{secrets.token_hex(4)}.tmp"
            active_tmp.write_text(json.dumps({"releaseId": release_id}, indent=2), encoding="utf-8")
            os.replace(active_tmp, base / "active.json")
            return final_dir / rel_exe
        except (OSError, ValueError, urllib.error.URLError, tarfile.TarError, zipfile.BadZipFile) as error:
            if isinstance(error, AIError):
                raise
            raise AIError(f"pqshift cannot install Antigravity. {error}") from error
        finally:
            shutil.rmtree(staging, ignore_errors=True)


def _acp_args(exe: str) -> list[str]:
    """Return ACP launch flags declared by the installed release, defaulting to ['acp']."""
    resolved = Path(exe).resolve()
    for parent in list(resolved.parents)[:3]:
        meta_file = parent / ".install-complete.json"
        if meta_file.is_file():
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                args = meta.get("args")
                if isinstance(args, list) and args and all(isinstance(a, str) for a in args) and args[0] == "acp":
                    return args
            except (OSError, ValueError):
                pass
            break
    return ["acp"]


def _launch_args(exe: str, *subargs: str) -> tuple[str, list[str]]:
    if sys.platform == "win32" and exe.lower().endswith((".cmd", ".bat")):
        return "cmd.exe", ["/d", "/c", exe, *subargs]
    return exe, list(subargs)


def _clean_env() -> dict[str, str]:
    # Keep HOME / USERPROFILE / AppData so `agy` reads cached Google OAuth credentials.
    return {k: v for k, v in os.environ.items() if k not in STRIP_KEYS}


def _run_coro(coro):
    """Run an async ACP coroutine on a fresh loop (ProactorEventLoop on Windows)."""
    loop = asyncio.ProactorEventLoop() if sys.platform == "win32" else asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        try:
            loop.run_until_complete(loop.shutdown_asyncgens())
        finally:
            loop.close()


class _RestrictedClient(acp.Client):
    """Tool-less ACP client: denies every permission request and cancels on any tool call."""

    def __init__(self, listen: Callable[[str, str], None] = lambda kind, text: None) -> None:
        self.listen = listen
        self.chunks: list[str] = []
        self.tool_attempted: str = ""
        self.conn: Any = None
        self.session_id: str = ""
        self.abort_event = asyncio.Event()

    def on_connect(self, conn: acp.Agent) -> None:
        self.conn = conn

    async def session_update(self, session_id: str, update: Any, **kwargs: Any) -> None:
        kind = getattr(update, "session_update", "")
        if isinstance(update, s.AgentMessageChunk) or kind == "agent_message_chunk":
            content = getattr(update, "content", None)
            if isinstance(content, s.TextContentBlock) or getattr(content, "type", "") == "text":
                self.chunks.append(getattr(content, "text", ""))
                self.listen("writing", self.chunks[-1])
        elif isinstance(update, s.AgentThoughtChunk) or kind == "agent_thought_chunk":
            self.listen("thinking", getattr(getattr(update, "content", None), "text", ""))
        elif isinstance(update, (s.ToolCallStart, s.ToolCallProgress)) or kind in ("tool_call", "tool_call_update"):
            name = getattr(update, "name", "") or getattr(update, "title", "") or "tool"
            self.tool_attempted = self.tool_attempted or name
            self.abort_event.set()
            if self.conn and self.session_id:
                try:
                    await self.conn.cancel(self.session_id)
                except Exception:
                    pass

    async def request_permission(
        self, session_id: str, tool_call: s.ToolCallUpdate, options: list[s.PermissionOption], **kwargs: Any,
    ) -> s.RequestPermissionResponse:
        name = getattr(tool_call, "name", "") or getattr(tool_call, "title", "") or "tool"
        self.tool_attempted = self.tool_attempted or name
        asyncio.get_running_loop().call_later(0.2, self.abort_event.set)
        return s.RequestPermissionResponse(outcome=s.DeniedOutcome())

    async def read_text_file(self, *args: Any, **kwargs: Any) -> s.ReadTextFileResponse:
        raise acp.RequestError.method_not_found("fs/read_text_file")

    async def write_text_file(self, *args: Any, **kwargs: Any) -> s.WriteTextFileResponse:
        raise acp.RequestError.method_not_found("fs/write_text_file")

    async def create_terminal(self, *args: Any, **kwargs: Any) -> s.CreateTerminalResponse:
        raise acp.RequestError.method_not_found("terminal/create")

    async def terminal_output(self, *args: Any, **kwargs: Any) -> s.TerminalOutputResponse:
        raise acp.RequestError.method_not_found("terminal/output")

    async def wait_for_terminal_exit(self, *args: Any, **kwargs: Any) -> s.WaitForTerminalExitResponse:
        raise acp.RequestError.method_not_found("terminal/wait_for_exit")

    async def kill_terminal(self, *args: Any, **kwargs: Any) -> s.KillTerminalResponse:
        raise acp.RequestError.method_not_found("terminal/kill")

    async def release_terminal(self, *args: Any, **kwargs: Any) -> s.ReleaseTerminalResponse:
        raise acp.RequestError.method_not_found("terminal/release")

    async def create_elicitation(self, *args: Any, **kwargs: Any) -> s.CreateElicitationResponse:
        raise acp.RequestError.method_not_found("elicitation/create")

    async def mcp_message(self, *args: Any, **kwargs: Any) -> Any:
        raise acp.RequestError.method_not_found("mcp/message")

    async def ext_method(self, method: str, params: dict[str, Any], **kwargs: Any) -> dict[str, Any]:
        raise acp.RequestError.method_not_found(method)


def _flatten_options(options: list[Any]) -> list[tuple[str, str]]:
    """Return (value, label) pairs from SelectOption or SelectGroup lists."""
    flat = []
    for item in options or []:
        if hasattr(item, "options"):
            for sub in item.options:
                flat.append((sub.value, getattr(sub, "name", sub.value)))
        elif hasattr(item, "value"):
            flat.append((item.value, getattr(item, "name", item.value)))
    return flat


def _pick_model(options: list[tuple[str, str]], requested: str, tier: str, strict: bool = True) -> str | None:
    if requested:
        req = requested.lower()
        for value, label in options:
            if value.lower() == req or label.lower() == req:
                return value
        for value, label in options:
            if req in value.lower() or req in label.lower():
                return value
        if not strict:
            return None
        available = ", ".join(label for _, label in options) or "none advertised"
        raise AIError(f"Your Google account cannot use the model {requested!r}. Available: {available}.")
    order = FAST_MODELS if tier == "fast" else STRONG_MODELS
    for keyword in order:
        for value, label in options:
            if keyword in value.lower() or keyword in label.lower():
                return value
    return None


SAFE_MODES = ("read-only", "plan", "default")


def _safe_choice(choices: list[tuple[str, str]]) -> str | None:
    by_lower = {v.lower(): v for v, _ in choices}
    for wanted in SAFE_MODES:
        if wanted in by_lower:
            return by_lower[wanted]
    return None


@dataclass(frozen=True)
class _Selected:
    """What the session is set to. Antigravity's replies don't name the model that answered."""

    model: str = ""
    model_name: str = ""
    effort: str = ""


async def _configure_session(
    conn: Any, session: s.NewSessionResponse, question: Question, forced_model: str = "",
) -> _Selected:
    """Apply model, effort, and non-turbo mode on the ACP session; return the model and effort it is set to."""
    model = model_name = effort = ""
    options = list(session.config_options or [])
    saw_mode = False

    def find_opt(pred):
        return next((o for o in options if getattr(o, "type", "select") == "select" and pred(o)), None)

    model_opt = find_opt(lambda o: (getattr(o, "category", None) or "").lower() == "model" or o.id.lower() == "model")
    if model_opt is not None:
        choices = _flatten_options(getattr(model_opt, "options", []))
        chosen = _pick_model(choices, forced_model or question.model, question.tier, strict=not forced_model)
        model = getattr(model_opt, "current_value", None) or ""
        if chosen:
            if chosen != model:
                resp = await asyncio.wait_for(
                    conn.set_config_option(model_opt.id, session.session_id, chosen), timeout=PROBE_TIMEOUT,
                )
                model = chosen
                if getattr(resp, "config_options", None):
                    options = list(resp.config_options)
                    confirmed = find_opt(lambda o: o.id == model_opt.id)
                    model = getattr(confirmed, "current_value", None) or chosen
        model_name = dict(choices).get(model, model)

    effort_opt = find_opt(
        lambda o: (getattr(o, "category", None) or "").lower() == "thought_level" or o.id.lower() in ("thought_level", "effort")
    )
    if effort_opt is not None:
        choices = _flatten_options(getattr(effort_opt, "options", []))
        target_val = next((v for v, _ in choices if v.lower() == question.effort.lower()), None)
        effort = getattr(effort_opt, "current_value", None) or ""
        if target_val and target_val != effort:
            await asyncio.wait_for(
                conn.set_config_option(effort_opt.id, session.session_id, target_val), timeout=PROBE_TIMEOUT,
            )
            effort = target_val

    mode_opt = find_opt(lambda o: (getattr(o, "category", None) or "").lower() == "mode" or o.id.lower() == "mode")
    if mode_opt is not None:
        saw_mode = True
        safe = _safe_choice(_flatten_options(getattr(mode_opt, "options", [])))
        if safe and safe != getattr(mode_opt, "current_value", None):
            await asyncio.wait_for(
                conn.set_config_option(mode_opt.id, session.session_id, safe), timeout=PROBE_TIMEOUT,
            )

    if not saw_mode and getattr(session, "modes", None):
        mode_choices = [(m.id, getattr(m, "name", m.id)) for m in (session.modes.available_modes or [])]
        safe = _safe_choice(mode_choices)
        if safe and safe != getattr(session.modes, "current_mode_id", None):
            await asyncio.wait_for(conn.set_session_mode(session.session_id, safe), timeout=PROBE_TIMEOUT)

    return _Selected(model, model_name, effort)


def _account_label(resp: s.AuthStatusResponse) -> str:
    accounts = getattr(resp, "accounts", None) or []
    active = next((a for a in accounts if getattr(a, "active", False)), accounts[0] if accounts else None)
    if not active:
        return ""
    return getattr(active, "email", None) or getattr(active, "label", None) or getattr(active, "name", "") or ""


def _read_stderr_tail(path: Path) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace").strip()
        return text[-400:] if text else ""
    except OSError:
        return ""


async def _probe_async(exe: str) -> AIStatus:
    cmd, args = _launch_args(exe, *_acp_args(exe))
    with tempfile.TemporaryDirectory(prefix="pqshift-acp-probe-", ignore_cleanup_errors=True) as temp_dir:
        stderr_path = Path(temp_dir) / "stderr.log"
        client = _RestrictedClient()
        try:
            with open(stderr_path, "wb") as stderr_file:
                async with acp.spawn_agent_process(
                    client, cmd, *args, env=_clean_env(), cwd=temp_dir,
                    transport_kwargs={"limit": STREAM_LIMIT, "stderr": stderr_file},
                ) as (conn, _proc):
                    await asyncio.wait_for(
                        conn.initialize(
                            acp.PROTOCOL_VERSION,
                            client_capabilities=s.ClientCapabilities(fs=None, terminal=False, auth=None),
                            client_info=s.Implementation(name="pqshift", version="0.1.0"),
                        ),
                        timeout=START_TIMEOUT,
                    )
                    try:
                        auth = await asyncio.wait_for(conn.auth_status(), timeout=START_TIMEOUT)
                        if auth.state in ("authenticated", "not_required"):
                            return AIStatus("antigravity", "Antigravity (Google)", True, True, account=_account_label(auth))
                        if auth.state == "unauthenticated":
                            return AIStatus(
                                "antigravity", "Antigravity (Google)", True, False,
                                message="Sign in with your Google Account on the page, or use the command pqshift login.",
                            )
                    except acp.RequestError as error:
                        if error.code == -32000:
                            return AIStatus(
                                "antigravity", "Antigravity (Google)", True, False,
                                message="Sign in with your Google Account on the page, or use the command pqshift login.",
                            )
                        if error.code != -32601:
                            raise
                    # Fallback if agent does not implement auth/status: test session creation.
                    try:
                        await asyncio.wait_for(conn.new_session(cwd=temp_dir, mcp_servers=[]), timeout=START_TIMEOUT)
                        return AIStatus("antigravity", "Antigravity (Google)", True, True)
                    except acp.RequestError as error:
                        if error.code == -32000:
                            return AIStatus(
                                "antigravity", "Antigravity (Google)", True, False,
                                message="Sign in with your Google Account on the page, or use the command pqshift login.",
                            )
                        raise
        except TimeoutError:
            return AIStatus("antigravity", "Antigravity (Google)", True, False, message="Antigravity did not give its sign-in status in time.")
        except (OSError, acp.RequestError) as error:
            detail = _read_stderr_tail(stderr_path) or str(error)
            return AIStatus("antigravity", "Antigravity (Google)", True, False, message=f"Antigravity did not start correctly. {detail}")


def probe() -> AIStatus:
    """Detect whether `agy` is available and signed into a Google Account."""
    exe = find_agy()
    if not exe:
        return AIStatus(
            "antigravity", "Antigravity (Google)", False, False,
            message="Antigravity is not installed. Install it on the page, or use the command pqshift login.",
        )
    return _run_coro(_probe_async(exe))


def _valid_oauth_url(raw: str, hosts: tuple[str, ...] = (OAUTH_HOST,)) -> str:
    cleaned = raw.strip().rstrip(").,;]>")
    parsed = urllib.parse.urlsplit(cleaned)
    try:
        port = parsed.port
    except ValueError:
        return ""
    if parsed.scheme == "https" and parsed.hostname in hosts and not parsed.username and not parsed.password and port is None:
        return cleaned
    return ""


def _kill_process_tree(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5,
            )
        except Exception:
            pass
    else:
        try:
            os.killpg(proc.pid, 15)
            proc.wait(timeout=1.5)
        except Exception:
            pass
        if proc.poll() is None:
            try:
                os.killpg(proc.pid, 9)
                proc.wait(timeout=1.0)
            except Exception:
                pass
    if proc.poll() is None:
        try:
            proc.terminate()
            proc.wait(timeout=1.0)
        except Exception:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
            proc.wait(timeout=1.0)
        except Exception:
            pass


def _format_login_error(text: str) -> str:
    low = text.lower()
    if any(tok in low for tok in ("429", "rate limit", "too many requests", "resource exhausted")):
        return "The Google usage limit stopped the sign-in. Sign in again after some minutes."
    if "invalid_grant" in low or "expired" in low or "invalid authorization code" in low:
        return "The code is incorrect or too old. Start the sign-in again."
    if "no authorization code" in low:
        return "The Google sign-in stopped because it did not get a code."
    clean = ANSI_ESCAPE.sub("", text).strip()
    clean = ANY_HTTP_URL.sub("[sign-in link]", clean)
    last = clean.splitlines()[-1].strip() if clean else ""
    return last or "The Google sign-in did not complete."


class LoginSession:
    """Thread-safe subprocess driver for browser or `--no-browser` URL-and-code Google login.

    Another provider's login works the same way, so it overrides the parts below.
    """

    brand = "Google"
    cli = "Antigravity CLI"
    url_pattern = GOOGLE_OAUTH_URL
    url_hosts: tuple[str, ...] = (OAUTH_HOST,)
    link_text = "Open the Google link and sign in. Then enter the code or the address."
    try_again = ""  # what the command prints when it wants the code again, if it ever does

    def _subargs(self) -> tuple[str, ...]:
        return ("login", "--no-browser") if self.mode == "code" else ("login",)

    def _env(self) -> dict[str, str]:
        return _clean_env()

    def _probe(self) -> AIStatus:
        return probe()

    def _explain(self, text: str) -> str:
        return _format_login_error(text)

    def __init__(
        self,
        exe: str,
        no_browser: bool = True,
        on_update: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.login_id = secrets.token_urlsafe(16)
        self.exe = exe
        self.mode = "code" if no_browser else "browser"
        self.on_update = on_update
        self._lock = threading.Lock()
        self._done_event = threading.Event()
        self._url_event = threading.Event()
        self._proc: subprocess.Popen | None = None
        self._stdout_thread: threading.Thread | None = None
        self._stderr_thread: threading.Thread | None = None
        self._cancelled = False
        self._phase = "starting"
        self._auth_url = ""
        self._message = f"The {self.brand} sign-in starts."
        self._error = ""
        self._code_submitted = False
        self._status: AIStatus | None = None
        self._stderr_tail = ""
        self._stdout_tail = ""

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "login_id": self.login_id,
                "running": self._phase in ("installing", "starting", "browser_waiting", "awaiting_code", "verifying"),
                "phase": self._phase,
                "mode": self.mode,
                "auth_url": self._auth_url,
                "message": self._message,
                "code_submitted": self._code_submitted,
                "error": self._error,
            }

    def _emit(self) -> None:
        if self.on_update:
            self.on_update(self.snapshot())

    def start(self) -> None:
        with self._lock:
            if self._cancelled:
                return
        with _sessions_lock:
            _active_sessions.add(self)
        cmd, args = _launch_args(self.exe, *self._subargs())
        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "bufsize": 0,
            "env": self._env(),
        }
        if sys.platform == "win32":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True
        try:
            proc = subprocess.Popen([cmd, *args], **popen_kwargs)
        except OSError as error:
            with _sessions_lock:
                _active_sessions.discard(self)
            self._finish_error(f"{self.cli} did not start. {error}")
            return

        emit_needed = False
        with self._lock:
            self._proc = proc
            if self._cancelled:
                _kill_process_tree(proc)
                with _sessions_lock:
                    _active_sessions.discard(self)
                return
            if self.mode == "browser":
                self._phase = "browser_waiting"
                self._message = f"Sign in to {self.brand} in your browser."
                emit_needed = True
        if emit_needed:
            self._emit()

        self._stdout_thread = threading.Thread(target=self._watch_stream, args=(proc.stdout, True), daemon=True)
        self._stderr_thread = threading.Thread(target=self._watch_stream, args=(proc.stderr, False), daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()
        threading.Thread(target=self._supervise, daemon=True).start()

    def _watch_stream(self, stream, is_stdout: bool) -> None:
        if not stream:
            return
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        fd = stream.fileno()
        raw_buf = ""

        def scan(eof: bool = False) -> None:
            nonlocal raw_buf
            cleaned = ANSI_ESCAPE.sub("", raw_buf)
            changed = False
            with self._lock:
                if is_stdout:
                    self._stdout_tail = cleaned[-1024:]
                else:
                    self._stderr_tail = cleaned[-1024:]
                if self.try_again and self._phase == "verifying" and self.try_again in cleaned:
                    raw_buf = ""  # so the next attempt is judged on what it prints
                    self._phase = "awaiting_code"
                    self._code_submitted = False
                    self._message = self.link_text
                    self._error = "The code is not complete. Copy all of the code and enter it again."
                    changed = True
                if not self._auth_url:
                    match = self.url_pattern.search(cleaned)
                    # Wait until whitespace/delimiter or EOF so a 4 KiB read split cannot truncate the URL.
                    if match and (eof or match.end() < len(cleaned)):
                        if valid := _valid_oauth_url(match.group(0), self.url_hosts):
                            if self.mode == "code" or CODE_PROMPT.search(cleaned):
                                self._auth_url = valid
                                self.mode = "code"
                                if self._phase in ("starting", "browser_waiting"):
                                    self._phase = "awaiting_code"
                                    self._message = self.link_text
                                self._url_event.set()
                                changed = True
            if changed:
                self._emit()

        try:
            while True:
                data = os.read(fd, 4096)
                if not data:
                    break
                raw_buf = (raw_buf + decoder.decode(data, final=False))[-16384:]
                scan(eof=False)
            tail = decoder.decode(b"", final=True)
            if tail:
                raw_buf = (raw_buf + tail)[-16384:]
            scan(eof=True)
        except OSError:
            pass

    def _supervise(self) -> None:
        proc = self._proc
        if not proc:
            return
        try:
            deadline = time.monotonic() + LOGIN_TIMEOUT
            url_deadline = time.monotonic() + URL_WAIT_TIMEOUT
            exchange_deadline: float | None = None
            while True:
                rc = proc.poll()
                if rc is not None:
                    self._close_pipes(proc)
                    for reader in (self._stdout_thread, self._stderr_thread):
                        if reader is not None:
                            reader.join(timeout=0.5)
                    if self._cancelled:
                        self._finish_cancelled()
                    elif rc == 0:
                        self._finish_success()
                    else:
                        with self._lock:
                            err_text = self._stderr_tail.strip() or self._stdout_tail.strip()
                        self._finish_error(self._explain(err_text))
                    return

                now = time.monotonic()
                with self._lock:
                    phase = self._phase
                    has_url = bool(self._auth_url)
                    if phase != "verifying":
                        exchange_deadline = None
                    elif exchange_deadline is None:
                        exchange_deadline = now + EXCHANGE_TIMEOUT

                if self._cancelled:
                    _kill_process_tree(proc)
                    self._close_pipes(proc)
                    self._finish_cancelled()
                    return
                if self.mode == "code" and not has_url and now > url_deadline:
                    _kill_process_tree(proc)
                    self._close_pipes(proc)
                    self._finish_error(f"{self.cli} did not give a {self.brand} sign-in link.")
                    return
                if exchange_deadline is not None and now > exchange_deadline:
                    _kill_process_tree(proc)
                    self._close_pipes(proc)
                    self._finish_error("The check of the code did not complete in time.")
                    return
                if now > deadline:
                    _kill_process_tree(proc)
                    self._close_pipes(proc)
                    self._finish_error(f"The {self.brand} sign-in did not complete in 5 minutes.")
                    return
                time.sleep(0.1)
        finally:
            with _sessions_lock:
                _active_sessions.discard(self)

    def _finish_success(self) -> None:
        try:
            st = self._probe()
        except Exception as error:
            self._finish_error(f"pqshift cannot examine the {self.brand} sign-in. {error}")
            return
        if not st.logged_in:
            self._finish_error(st.message or f"The {self.brand} sign-in did not complete.")
            return
        with self._lock:
            if self._cancelled or self._phase in ("done", "error", "cancelled"):
                return
            self._status = st
            self._phase = "done"
            self._auth_url = ""
            self._message = f"You are signed in as {st.account}." if st.account else f"You are signed in to {self.brand}."
            self._error = ""
        self._url_event.set()
        self._done_event.set()
        self._emit()

    def _finish_error(self, message: str) -> None:
        with self._lock:
            if self._phase in ("done", "cancelled"):
                return
            self._phase = "error"
            self._auth_url = ""
            self._error = message
            self._message = message
        self._url_event.set()
        self._done_event.set()
        self._emit()

    def _finish_cancelled(self) -> None:
        with self._lock:
            if self._phase in ("done", "cancelled"):
                return
            self._phase = "cancelled"
            self._auth_url = ""
            self._error = ""
            self._message = f"You stopped the {self.brand} sign-in."
        self._url_event.set()
        self._done_event.set()
        self._emit()

    def wait_for_url(self, timeout: float = URL_WAIT_TIMEOUT) -> str:
        self._url_event.wait(timeout=timeout)
        snap = self.snapshot()
        if snap["phase"] == "error":
            raise AIError(snap["error"])
        return snap["auth_url"]

    def submit_code(self, code: str) -> None:
        if any(ch in code for ch in ("\r", "\n", "\x00")):
            raise AIError("The code must be on one line.")
        cleaned = code.strip()
        if not cleaned:
            raise AIError("Enter the code or the address.")
        proc = self._proc
        with self._lock:
            if self._phase != "awaiting_code" or self._code_submitted:
                raise AIError("The sign-in does not accept a code now.")
            if not proc or proc.poll() is not None or not proc.stdin:
                raise AIError("The sign-in stopped. Start it again.")
            self._code_submitted = True
            self._phase = "verifying"
            self._message = f"{self.brand} examines the code."
            self._error = ""
        self._emit()
        try:
            proc.stdin.write(f"{cleaned}\n".encode("utf-8"))
            proc.stdin.flush()
            if not self.try_again:
                proc.stdin.close()
        except (OSError, ValueError) as error:
            self._finish_error(f"pqshift cannot send the code to {self.cli}. {error}")

    @staticmethod
    def _close_pipes(proc: subprocess.Popen) -> None:
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

    def cancel(self) -> None:
        self._cancelled = True
        proc = self._proc
        if proc:
            _kill_process_tree(proc)
            self._close_pipes(proc)
        self._finish_cancelled()

    def wait(self, timeout: float = LOGIN_TIMEOUT + 10.0) -> AIStatus:
        if not self._done_event.wait(timeout=timeout):
            self.cancel()
            raise AIError(f"The {self.brand} sign-in did not complete in 5 minutes.")
        with self._lock:
            if self._phase == "done" and self._status is not None:
                return self._status
            if self._phase == "cancelled":
                raise AIError(f"You stopped the {self.brand} sign-in.")
            raise AuthRequiredError(self._error or f"The {self.brand} sign-in did not complete.")


def cancel_active_logins() -> None:
    """Terminate any running LoginSession child processes cleanly."""
    with _sessions_lock:
        sessions = list(_active_sessions)
    for session in sessions:
        session.cancel()


def login(
    no_browser: bool | None = None,
    progress: Callable[[str], None] = lambda message: None,
    code_provider: Callable[[str], str] | None = None,
) -> AIStatus:
    """Run interactive Google Account sign-in, auto-installing `agy` if missing."""
    exe = find_agy() or str(install(progress=progress))
    use_code = is_headless() if no_browser is None else no_browser
    if not use_code:
        cmd, args = _launch_args(exe, "login")
        try:
            res = subprocess.run([cmd, *args], env=_clean_env(), timeout=LOGIN_TIMEOUT)
            if res.returncode != 0:
                cmd2, args2 = _launch_args(exe, "acp", "--login")
                res = subprocess.run([cmd2, *args2], env=_clean_env(), timeout=LOGIN_TIMEOUT)
        except subprocess.TimeoutExpired:
            raise AIError("The Google sign-in did not complete in 5 minutes.") from None
        except OSError as error:
            raise AIError(f"Antigravity did not start. {error}") from error
        if res.returncode != 0:
            raise AIError("The Google sign-in did not complete.")
        st = probe()
        if not st.logged_in:
            raise AuthRequiredError(st.message or "The Google sign-in did not complete.")
        return st

    session = LoginSession(exe, no_browser=True)
    session.start()
    try:
        url = session.wait_for_url(timeout=URL_WAIT_TIMEOUT)
        if not url:
            snap = session.snapshot()
            if snap["phase"] == "done":
                return session.wait()
            raise AIError(snap["error"] or "Antigravity did not give a Google sign-in link.")
        if code_provider is not None:
            code = code_provider(url)
        else:
            if not sys.stdin.isatty():
                session.cancel()
                raise AIError("Use a terminal or the page to enter the Google code.")
            print(f"\nOpen this URL in a browser to sign in with Google:\n\n  {url}\n", flush=True)
            code = input("Paste the authorization code (or full callback URL): ")
        session.submit_code(code)
        return session.wait()
    except BaseException:
        session.cancel()
        raise


def _extract_json(text: str) -> Any:
    stripped = text.strip()
    if m := FENCE.match(stripped):
        stripped = m[1].strip()
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        for m in INNER_FENCE.finditer(stripped):
            try:
                return json.loads(m[1].strip())
            except json.JSONDecodeError:
                pass
        decoder = json.JSONDecoder()
        pos = 0
        while (idx := stripped.find("{", pos)) != -1:
            try:
                obj, _ = decoder.raw_decode(stripped[idx:])
                return obj
            except json.JSONDecodeError:
                pos = idx + 1
    raise ValueError("Reply is not valid JSON.")


def _validate_schema(data: Any, schema: dict, path: str = "$") -> list[str]:
    """Validate parsed JSON against the subset of JSON Schema used by pqshift."""
    errors: list[str] = []
    expected = schema.get("type")
    if expected == "object":
        if not isinstance(data, dict):
            return [f"{path} must be an object"]
        for req in schema.get("required", []):
            if req not in data:
                errors.append(f"{path}.{req} is required")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            for key in data:
                if key not in props:
                    errors.append(f"{path}.{key} is not allowed")
        for key, subschema in props.items():
            if key in data:
                errors.extend(_validate_schema(data[key], subschema, f"{path}.{key}"))
    elif expected == "array":
        if not isinstance(data, list):
            return [f"{path} must be an array"]
        if "items" in schema:
            for idx, item in enumerate(data):
                errors.extend(_validate_schema(item, schema["items"], f"{path}[{idx}]"))
    elif expected == "string":
        if not isinstance(data, str):
            errors.append(f"{path} must be a string")
    elif expected == "integer":
        if type(data) is not int:
            errors.append(f"{path} must be an integer")
    elif expected == "boolean":
        if type(data) is not bool:
            errors.append(f"{path} must be a boolean")
    if "enum" in schema and data not in schema["enum"]:
        errors.append(f"{path} must be one of {schema['enum']}")
    return errors


def _format_prompt(question: Question, use_system_field: bool) -> str:
    schema_text = json.dumps(question.schema, separators=(",", ":"))
    parts = []
    if not use_system_field and question.system:
        parts.append(f"<system_instructions>\n{question.system}\n</system_instructions>")
    parts.append(
        "Do not call any tools, read or write files, or run commands.\n"
        f"Return ONLY a single raw JSON object matching this JSON Schema (no markdown fences, no prose):\n{schema_text}"
    )
    parts.append(question.prompt)
    return "\n\n".join(parts)


async def _ask_once_async(exe: str, question: Question, forced_model: str = "") -> Reply:
    cmd, args = _launch_args(exe, *_acp_args(exe))
    with tempfile.TemporaryDirectory(prefix="pqshift-acp-", ignore_cleanup_errors=True) as temp_dir:
        stderr_path = Path(temp_dir) / "stderr.log"
        client = _RestrictedClient(question.listen)
        try:
            with open(stderr_path, "wb") as stderr_file:
                async with acp.spawn_agent_process(
                    client, cmd, *args, env=_clean_env(), cwd=temp_dir,
                    transport_kwargs={"limit": STREAM_LIMIT, "stderr": stderr_file},
                ) as (conn, _proc):
                    init = await asyncio.wait_for(
                        conn.initialize(
                            acp.PROTOCOL_VERSION,
                            client_capabilities=s.ClientCapabilities(fs=None, terminal=False, auth=None),
                            client_info=s.Implementation(name="pqshift", version="0.1.0"),
                        ),
                        timeout=START_TIMEOUT,
                    )
                    supports_sys = bool(getattr(getattr(init.agent_capabilities, "session_capabilities", None), "system_prompt", None))
                    session_kwargs: dict[str, Any] = {"cwd": temp_dir, "mcp_servers": []}
                    if supports_sys and question.system:
                        session_kwargs["system_prompt"] = s.SystemPrompt(
                            mode="append",
                            content=[s.TextContentBlock(type="text", text=question.system)],
                        )
                    try:
                        session = await asyncio.wait_for(conn.new_session(**session_kwargs), timeout=START_TIMEOUT)
                    except acp.RequestError as error:
                        if error.code == -32000:
                            raise AuthRequiredError("Sign in with your Google Account on the page, or use the command pqshift login.") from error
                        raise
                    client.session_id = session.session_id
                    selected = await _configure_session(conn, session, question, forced_model)

                    text = _format_prompt(question, supports_sys)
                    for repair_turn in range(2):
                        client.chunks.clear()
                        prompt_task = asyncio.create_task(
                            conn.prompt(session.session_id, [s.TextContentBlock(type="text", text=text)])
                        )
                        abort_task = asyncio.create_task(client.abort_event.wait())
                        try:
                            done, pending = await asyncio.wait(
                                {prompt_task, abort_task}, timeout=PROMPT_TIMEOUT, return_when=asyncio.FIRST_COMPLETED,
                            )
                            for task in pending:
                                task.cancel()
                            if pending:
                                await asyncio.gather(*pending, return_exceptions=True)
                            if abort_task in done and client.tool_attempted:
                                try:
                                    await conn.cancel(session.session_id)
                                except Exception:
                                    pass
                                raise AIError(f"pqshift stopped Antigravity because it tried to use a tool ({client.tool_attempted}).")
                            if prompt_task not in done:
                                try:
                                    await conn.cancel(session.session_id)
                                except Exception:
                                    pass
                                raise AIError("Antigravity did not answer in 15 minutes.")
                            resp = prompt_task.result()
                        finally:
                            for task in (prompt_task, abort_task):
                                if not task.done():
                                    task.cancel()
                        if client.tool_attempted:
                            raise AIError(f"pqshift stopped Antigravity because it tried to use a tool ({client.tool_attempted}).")
                        if resp.stop_reason != "end_turn":
                            raise AIError(f"Antigravity stopped and did not give an answer. Cause: {resp.stop_reason}.")

                        raw = "".join(client.chunks)
                        try:
                            parsed = _extract_json(raw)
                            errors = _validate_schema(parsed, question.schema)
                            if not errors:
                                return Reply(parsed, selected.model, selected.model_name, selected.effort)
                            problem = "; ".join(errors[:5])
                        except ValueError as err:
                            problem = str(err)

                        if repair_turn == 1:
                            raise AIError(f"The answer from Antigravity had an incorrect format. {problem}")
                        question.listen("again", "The answer had an incorrect format. AI writes it again")
                        text = (
                            f"Your previous reply failed JSON validation: {problem}\n"
                            "Return ONLY a single valid raw JSON object matching the required schema, with no markdown fences."
                        )
        except TimeoutError:
            raise
        except OSError as error:
            detail = _read_stderr_tail(stderr_path)
            if detail:
                raise OSError(f"{error}: {detail}") from error
            raise
    raise AIError("Antigravity did not give an answer.")


def _is_rate_limit(error: Exception) -> bool:
    text = str(error).lower()
    return any(tok in text for tok in ("429", "rate limit", "too many requests", "resource exhausted"))


def ask_antigravity(question: Question) -> dict:
    """Ask Antigravity over official ACP (`agy acp`) using the user's Google login."""
    exe = find_agy()
    if not exe:
        raise AIError("Antigravity is not installed. Install it on the page, or use the command pqshift login.")

    models_to_try = [""]
    if not question.model and question.tier == "strong" and os.environ.get("PQSHIFT_NO_FALLBACK") != "1":
        models_to_try.append("helium")

    for idx, forced in enumerate(models_to_try):
        for delay in (2, 5, None):
            try:
                return _run_coro(_ask_once_async(exe, question, forced))
            except AuthRequiredError:
                raise
            except TimeoutError:
                raise AIError("Antigravity did not start in time.") from None
            except acp.RequestError as error:
                if error.code == -32000:
                    raise AuthRequiredError("Sign in with your Google Account on the page, or use the command pqshift login.") from error
                if _is_rate_limit(error):
                    if delay is not None:
                        question.listen("note", "The usage limit stopped AI. pqshift starts AI again automatically")
                        time.sleep(delay)
                        continue
                    already_light = "helium" in str(error).lower() or "hydrogen" in str(error).lower()
                    if idx < len(models_to_try) - 1 and not already_light:
                        question.listen("again", "The usage limit stopped AI. A smaller model continues the work")
                        break
                    raise AIError("The usage limit of Antigravity stopped AI. Start AI again after some minutes.") from error
                raise AIError(f"Antigravity sent an error. {error}") from error
            except OSError as error:
                raise AIError(f"Antigravity did not start. {error}") from error
    raise AIError("The usage limit of Antigravity stopped AI. Start AI again after some minutes.")


if __name__ == "__main__":
    if "--install" in sys.argv:
        has_link = "--link" in sys.argv
        installed = install(progress=lambda m: print(m, flush=True), force=has_link)
        if has_link:
            idx = sys.argv.index("--link")
            if idx + 1 < len(sys.argv):
                link_path = Path(sys.argv[idx + 1])
                if link_path.resolve() != installed.resolve():
                    link_path.parent.mkdir(parents=True, exist_ok=True)
                    if link_path.exists() or link_path.is_symlink():
                        link_path.unlink()
                    os.symlink(installed, link_path)
        print(installed)
