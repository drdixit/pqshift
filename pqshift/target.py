"""Turns a folder or a GitHub link into something to scan."""

import os
import re
import secrets
import shutil
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

from pqshift import config

GITHUB = re.compile(
    r"^(?:https?://(?:www\.)?|git@|ssh://git@)?github\.com[/:]([A-Za-z0-9][\w-]*)/(\w[\w.-]*?)(?:\.git)?(?:/(?:tree|blob)/([^/?#]+)(?:/([^?#]*))?)?(?:[/?#].*)?$"
)
CLONE_TIMEOUT = 600
SAMPLE = Path(os.environ["PQSHIFT_SAMPLE_DIR"]).resolve() if os.environ.get("PQSHIFT_SAMPLE_DIR") else Path(__file__).resolve().parent.parent / "sample_bank"
_ORIG_WHICH = shutil.which


def which(name: str) -> str | None:
    """Resolve a command from PATH without searching CWD first on Windows."""
    if shutil.which is not _ORIG_WHICH:
        res = shutil.which(name)
        if res is None:
            return None
        if sys.platform != "win32" or (Path(res).is_absolute() and Path(res).parent.resolve() != Path.cwd().resolve()):
            return res
    path_dirs = [
        d
        for d in os.environ.get("PATH", os.defpath).split(os.pathsep)
        if d and d != "."
    ]
    if not path_dirs:
        return None
    if sys.platform != "win32":
        return _ORIG_WHICH(name, path=os.pathsep.join(path_dirs))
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


class TargetError(Exception):
    pass


def in_docker() -> bool:
    """Return True when running inside a Linux/OCI container."""
    return os.environ.get("PQSHIFT_DOCKER") == "1" or Path("/.dockerenv").exists() or Path("/run/.containerenv").exists()


def home() -> Path:
    """Where pqshift keeps the scanner and its copies of GitHub projects."""
    return Path(os.environ.get("PQSHIFT_HOME") or Path.home() / ".pqshift")


def _repo_dir(owner: str, repo: str, branch: str = "") -> Path:
    suffix = f"__{re.sub(r'[^A-Za-z0-9._-]', '_', branch)}" if branch else ""
    return home() / "repos" / f"{owner}__{repo}{suffix}"


def open_project(target: str, run_tests: bool | None = None, progress=lambda message: None) -> config.Project:
    """Load a project from a folder or a GitHub link.

    Its tests stay off unless the caller turns them on, because running them runs its code.
    The sample bank is ours, so its tests are on by default.
    """
    target = target.strip().strip('"')
    if not target:
        raise TargetError("Enter a folder or a GitHub link.")
    link = GITHUB.match(target)
    if link and not Path(target).exists():
        owner, repo, branch, subdir = link.groups()
        folder = _repo_dir(owner, repo, branch or "")
        _download(owner, repo, folder / "code", progress, branch or "")
        project = config.load(folder / "code", f"{owner}/{repo}" + (f"@{branch}" if branch else ""), folder / "state", bool(run_tests))
        if subdir:
            sub = (project.root / subdir.strip("/")).resolve()
            if not sub.is_relative_to(project.root) or not sub.exists():
                raise TargetError(f"{owner}/{repo} does not contain {subdir}.")
            return replace(project, source=(subdir.strip("/"),))
        return project
    root = Path(target).expanduser()
    if not root.is_dir():
        extra = " In Docker, mount the folder at /workspace or enter a GitHub link." if in_docker() else ""
        raise TargetError(f"{target} is not a folder or a GitHub link. An example of a link is https://github.com/owner/project.{extra}")
    resolved = root.resolve()
    ours = resolved == SAMPLE
    workspace_root = os.environ.get("PQSHIFT_WORKSPACE_ROOT", "").strip()
    if workspace_root and not ours:
        allowed = Path(workspace_root).resolve()
        if not resolved.is_relative_to(allowed):
            raise TargetError(f"This container can open only a folder in {allowed}, the sample bank or a GitHub link.")
    return config.load(resolved, run_tests=ours if run_tests is None else run_tests)


def diff_project(target: str) -> str:
    """Return the git diff for approved changes in a target folder or cached GitHub clone."""
    project = open_project(target)
    if not (project.root / ".git").exists():
        raise TargetError(f"{project.root} is not a git repository.")
    res = _git("-C", str(project.root), "diff", "--no-ext-diff")
    if res.returncode:
        raise TargetError(res.stderr.strip() or "Git cannot compare the files.")
    return res.stdout


def _safe_branch(branch: str) -> str:
    if branch and (branch.startswith("-") or any(ch.isspace() or ord(ch) < 32 for ch in branch)):
        raise TargetError(f"This branch name is incorrect: {branch!r}.")
    return branch


def reset_cached_repo(target: str) -> Path:
    """Discard approved edits in a cached GitHub clone and sync it back to upstream."""
    link = GITHUB.match(target.strip().strip('"'))
    if not link:
        raise TargetError("You can use reset only for a GitHub link.")
    owner, repo, branch, _ = link.groups()
    branch = _safe_branch(branch or "")
    code = _repo_dir(owner, repo, branch) / "code"
    if not (code / ".git").is_dir():
        raise TargetError(f"pqshift does not have a copy of {owner}/{repo}.")
    args = ["-C", str(code), "fetch", "-q", "--depth", "1", "origin", "--", branch or "HEAD"]
    if _git(*args, timeout=CLONE_TIMEOUT).returncode == 0:
        _git("-C", str(code), "reset", "-q", "--hard", "FETCH_HEAD")
    else:
        _git("-C", str(code), "reset", "-q", "--hard", "HEAD")
    _git("-C", str(code), "clean", "-fd")
    return code


def _git(*args: str, timeout: int = 60) -> subprocess.CompletedProcess:
    # Symlinks and hooks stay off: the code comes from a stranger, and we only want to read it.
    git_exe = which("git")
    if not git_exe:
        raise TargetError("Git is necessary to download a project from GitHub. Install Git.")
    command = [git_exe, "-c", "core.symlinks=false", "-c", "core.longpaths=true", "-c", "core.hooksPath=", *args]
    env = os.environ | {"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    try:
        return subprocess.run(
            command, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
        )
    except FileNotFoundError:
        raise TargetError("Git is necessary to download a project from GitHub. Install Git.") from None
    except subprocess.TimeoutExpired:
        raise TargetError(f"The download did not complete in {timeout // 60} minutes.") from None


def _download(owner: str, repo: str, code: Path, progress, branch: str = "") -> None:
    branch = _safe_branch(branch)
    if (code / ".git").is_dir():
        # Keep a copy that holds approved changes. Otherwise bring it up to date.
        status = _git("-C", str(code), "status", "--porcelain")
        if status.returncode == 0 and not status.stdout.strip():
            progress(f"Updating {owner}/{repo}")
            if _git("-C", str(code), "fetch", "-q", "--depth", "1", "origin", "--", branch or "HEAD", timeout=CLONE_TIMEOUT).returncode == 0:
                _git("-C", str(code), "reset", "-q", "--hard", "FETCH_HEAD")
        return
    progress(f"Downloading {owner}/{repo}")
    code.parent.mkdir(parents=True, exist_ok=True)
    partial = code.with_name(f"code.partial.{secrets.token_hex(4)}")
    cmd = ["clone", "-q", "--depth", "1", "--single-branch", "--no-tags"]
    if branch:
        cmd += ["--branch", branch]
    cmd += ["--", f"https://github.com/{owner}/{repo}.git", str(partial)]
    try:
        result = _git(*cmd, timeout=CLONE_TIMEOUT)
        if result.returncode:
            reason = result.stderr.strip().splitlines()[-1:] or ["unknown error"]
            raise TargetError(f"pqshift cannot download {owner}/{repo}. {reason[0]}")
        if (code / ".git").is_dir():
            return
        try:
            if code.exists():
                shutil.rmtree(code)
            partial.rename(code)
        except OSError as error:
            if (code / ".git").is_dir():
                return
            raise TargetError(f"pqshift cannot prepare {owner}/{repo}. {error.strerror or error}.") from None
    finally:
        shutil.rmtree(partial, ignore_errors=True)
