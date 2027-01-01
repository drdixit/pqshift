"""Saves drafts and applies one only after a named person approves it."""

import errno
import hashlib
import json
import os
import re
import secrets
import threading
import time
from contextlib import contextmanager
from dataclasses import asdict
from datetime import datetime, timezone
from difflib import unified_diff
from pathlib import Path

from pqshift import checks, migrate, signing
from pqshift.checks import Edit
from pqshift.config import Project
from pqshift.drafter import Draft
from pqshift.scanner import Finding, Site
from pqshift.steps import Trail

READY, FAILED, APPROVED, REJECTED = "ready", "failed", "approved", "rejected"
TESTS = "The project's tests pass"
_lock = threading.RLock()
_held_file_locks = threading.local()
_approve_locks_guard = threading.Lock()
_approve_locks: dict[Path, threading.RLock] = {}


def _approval_lock(state_dir: Path) -> threading.RLock:
    key = state_dir.resolve()
    with _approve_locks_guard:
        lock = _approve_locks.get(key)
        if lock is None:
            lock = threading.RLock()
            _approve_locks[key] = lock
        return lock


class ReviewError(Exception):
    pass


def digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def fingerprint(record: dict) -> str:
    """A hash of everything the reviewer approves: the new file and any build file changes."""
    edits = record.get("edits") or []
    return digest(record["after"] + json.dumps(edits, sort_keys=True) if edits else record["after"])


def written_by(record: dict) -> str:
    """Who wrote a draft, in one line. Works on drafts and on log entries."""
    model = record.get("model_name") or record.get("model") or "model not known"
    effort = f"{record['effort']} effort" if record.get("effort") else ""
    return " · ".join(filter(None, (record.get("source", ""), model, effort)))


def read_source(project: Project, path: str) -> str:
    """Read a source file exactly as stored, including its line endings."""
    file = (project.root / path).resolve()
    if not file.is_relative_to(project.root):
        raise ReviewError(f"{path} is not in the project.")
    try:
        return file.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        raise ReviewError(f"{path} is not UTF-8 text. pqshift cannot change it safely.") from None
    except OSError as error:
        raise ReviewError(f"pqshift cannot read {path}. {error.strerror}.") from None


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Reviews:
    def __init__(self, project: Project):
        self.project = project
        self.drafts_dir = project.state_dir / "drafts"
        self.log_path = project.state_dir / "log.jsonl"
        self._draft_cache: dict[str, tuple[int, int, dict]] = {}
        self._drafts_sig: tuple[tuple[str, int, int], ...] | None = None
        self._latest_cache: dict[str, dict] = {}
        self._log_sig: tuple[int, int] | None = None
        self._log_lines_cache: list[str] = []
        self._history_cache: tuple[list[dict], bool] = ([], True)

    # Drafts

    def save(
        self,
        site: Site,
        before: str,
        draft: Draft,
        kind: str = "upgrade",
        source_path: str = "",
    ) -> dict:
        code = draft.code.replace("\n", "\r\n") if "\r\n" in before else draft.code
        if before.startswith("\ufeff") and not code.startswith("\ufeff"):
            code = "\ufeff" + code
        record_path = migrate.script_relpath(source_path or site.path) if kind == "migration" else site.path
        record = {
            "id": f"{datetime.now(timezone.utc):%Y%m%d-%H%M%S-%f}-{secrets.token_hex(3)}",
            "kind": kind,
            "path": record_path,
            "source_path": source_path or site.path,
            "created": _now(),
            "status": READY if draft.passed else FAILED,
            "roles": site.roles,
            "algorithms": site.algorithms,
            "before": before,
            "after": code,
            "edits": [asdict(edit) for edit in draft.edits],
            "connection": site.connection,
            "tested": any(check.name == TESTS and check.passed for check in draft.checks),
            "rules": sorted({f.rule for f in site.findings}),
            "summary": draft.summary,
            "look_closely_at": draft.look_closely_at,
            "before_release": draft.before_release,
            "checks": [asdict(check) for check in draft.checks],
            "attempts": draft.attempts,
            "failures": draft.failures,
            "source": draft.source,
            "model": draft.model,
            "model_name": draft.model_name,
            "effort": draft.effort,
            "steps": draft.steps,
        }
        record["after_sha256"] = fingerprint(record)
        with _lock, _file_lock(self.log_path.with_suffix(".lock")):
            self._write(record)
            self._log("draft saved", record, by="pqshift", status=record["status"])
        return record

    def get(self, draft_id: str) -> dict:
        path = self.drafts_dir / f"{draft_id}.json"
        if not re.fullmatch(r"[0-9a-f-]+", draft_id) or not path.is_file():
            raise ReviewError(f"The new code {draft_id} is not available.")
        with _lock:
            try:
                record = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, ValueError):
                raise ReviewError(f"The new code {draft_id} is damaged and cannot be read.") from None
            if not isinstance(record, dict) or not isinstance(record.get("path"), str) or not isinstance(record.get("status"), str):
                raise ReviewError(f"The new code {draft_id} is damaged and cannot be read.")
            return record

    def latest(self, path: str) -> dict | None:
        """Return the newest draft for a source file."""
        return self.latest_by_path().get(path)

    def _scan_drafts(self) -> list[tuple[str, int, int, Path]]:
        if not self.drafts_dir.is_dir():
            return []
        entries: list[tuple[str, int, int, Path]] = []
        with os.scandir(self.drafts_dir) as it:
            for entry in it:
                if entry.name.endswith(".json") and entry.is_file():
                    st = entry.stat()
                    entries.append((entry.name, st.st_mtime_ns, st.st_size, Path(entry.path)))
        entries.sort(key=lambda item: item[0])
        return entries

    def _log_stat(self) -> tuple[int, int] | None:
        try:
            st = self.log_path.stat()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_size)

    def cache_stamp(self) -> tuple[tuple[tuple[str, int, int], ...], tuple[int, int] | None]:
        """Lightweight filesystem signature of drafts and log for poll caching."""
        with _lock:
            drafts_sig = tuple((name, mtime_ns, size) for name, mtime_ns, size, _ in self._scan_drafts())
            return drafts_sig, self._log_stat()

    def latest_by_path(self) -> dict[str, dict]:
        """Return the newest draft for every source file, caching unchanged files by mtime and size."""
        with _lock:
            entries = self._scan_drafts()
            sig = tuple((name, mtime_ns, size) for name, mtime_ns, size, _ in entries)
            if sig == self._drafts_sig:
                return dict(self._latest_cache)
            newest: dict[str, dict] = {}
            new_cache: dict[str, tuple[int, int, dict]] = {}
            for name, mtime_ns, size, path in entries:
                cached = self._draft_cache.get(name)
                if cached and cached[0] == mtime_ns and cached[1] == size:
                    record = cached[2]
                else:
                    try:
                        record = json.loads(path.read_text(encoding="utf-8"))
                    except (OSError, UnicodeDecodeError, ValueError):
                        continue
                    if not isinstance(record, dict) or not isinstance(record.get("path"), str) or not isinstance(record.get("status"), str):
                        continue
                new_cache[name] = (mtime_ns, size, record)
                newest[record["path"]] = record
            self._draft_cache = new_cache
            self._drafts_sig = sig
            self._latest_cache = newest
            return dict(newest)

    def is_applied(self, record: dict) -> bool:
        """True when an upgrade draft is approved and still present on disk."""
        if record.get("status") != APPROVED or record.get("kind", "upgrade") == "migration":
            return False
        path = record.get("path")
        if not isinstance(path, str):
            return False
        try:
            target_path = _safe_target(self.project.root, path)
            return target_path.read_bytes().decode("utf-8") == record.get("after")
        except (ReviewError, OSError, UnicodeDecodeError):
            return False

    def approved(self) -> list[dict]:
        """Return the newest draft of each file, where that draft was approved and remains on disk."""
        return [record for record in self.latest_by_path().values() if self.is_applied(record)]

    def _write(self, record: dict) -> None:
        self.drafts_dir.mkdir(parents=True, exist_ok=True)
        ignore = self.project.state_dir / ".gitignore"
        try:
            with ignore.open("x", encoding="utf-8") as handle:
                handle.write("*\n")  # drafts stay out of the project's own repository
        except FileExistsError:
            pass
        _replace(self.drafts_dir / f"{record['id']}.json", json.dumps(record, indent=2))
        self._draft_cache.pop(f"{record['id']}.json", None)
        self._drafts_sig = None

    # Decisions

    def approve(self, draft_id: str, reviewer: str, seen_sha256: str, trail: Trail | None = None) -> dict:
        """Check the draft again and write it to the source file.

        `seen_sha256` is the hash of the code the reviewer was shown. If the draft or the
        source file has changed since then, nothing is written.
        """
        trail = trail or Trail()
        reviewer = _named(reviewer)
        private_key = signing.load_private_key(reviewer)
        if self.project.policy.require_signed_approval and private_key is None:
            raise ReviewError(
                f"A signature is necessary, but {reviewer} does not have a key. "
                f"Run: pqshift keygen --name {reviewer!r}"
            )
        with _approval_lock(self.project.state_dir):
            with _lock:
                record = self.get(draft_id)
                if record["status"] != READY:
                    raise ReviewError(f"You cannot approve this new code. Its status is: {record['status']}.")
                if not fingerprint(record) == record["after_sha256"] == seen_sha256:
                    raise ReviewError("This is not the new code that you examined. Load the page again and examine the code.")
                self._unchanged(record, "changed after AI wrote the new code")

                phase1_key = (
                    record["path"],
                    record.get("kind", "upgrade"),
                    record.get("source_path", ""),
                    record["before"],
                    record.get("tested"),
                )
                kind = record.get("kind", "upgrade")
                source_path = record.get("source_path") or record["path"]
                edits = () if kind == "migration" else tuple(Edit(**edit) for edit in record.get("edits", []))
                findings = [Finding(record["path"], 1, rule, "", "", "info", "", "") for rule in record.get("rules", [])]
                site = Site(record["path"], findings, record["algorithms"], record["roles"], connection=record.get("connection", False))
                project = self.project.with_tests(record.get("tested", self.project.run_tests))
                before, after = record["before"], record["after"]

            # Run checks outside _lock so state reads and rejections are not blocked by slow test suites.
            trail.start("check")
            if kind == "migration":
                results = migrate.run_checks(self.project, source_path, after)
            else:
                results = checks.run_all(project, site, before, after, edits, trail.checks)

            with _lock:
                record = self.get(draft_id)
                if record["status"] != READY:
                    raise ReviewError(f"You cannot approve this new code. Its status is: {record['status']}.")
                current_key = (
                    record["path"],
                    record.get("kind", "upgrade"),
                    record.get("source_path", ""),
                    record["before"],
                    record.get("tested"),
                )
                if not fingerprint(record) == record["after_sha256"] == seen_sha256 or current_key != phase1_key:
                    raise ReviewError("This is not the new code that you examined. Load the page again and examine the code.")

                record["checks"] = [asdict(check) for check in results]
                if results[-1].passed is False:
                    record["status"] = FAILED
                    self._write(record)
                    self._log("approval blocked", record, by=reviewer, reason=results[-1].name)
                    raise ReviewError(f"Your code did not change. This is not correct: {results[-1].name}.")
                self._unchanged(record, "changed during the checks")
                trail.start("apply")

                if kind == "migration":
                    dest = _safe_target(self.project.state_dir, record["path"])
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    targets = [(dest, record["before"], record["after"])]
                else:
                    targets = [(_safe_target(self.project.root, edit.path), edit.before, edit.after) for edit in edits]
                    targets.append((_safe_target(self.project.root, record["path"]), record["before"], record["after"]))
                original_record = dict(record)
                written: list[tuple[Path, str, bool, str]] = []
                record_written = False
                try:
                    with _file_lock(self.log_path.with_suffix(".lock")):
                        latest_record = self.get(draft_id)
                        if latest_record["status"] != READY:
                            raise ReviewError(f"You cannot approve this new code. Its status is: {latest_record['status']}.")
                        if not fingerprint(latest_record) == latest_record["after_sha256"] == seen_sha256:
                            raise ReviewError("This is not the new code that you examined. Load the page again and examine the code.")
                        self._unchanged(latest_record, "changed before applying")
                        for dest, original, updated in targets:
                            existed = dest.exists()
                            _replace(dest, updated)
                            written.append((dest, original, existed, updated))
                        record |= {"status": APPROVED, "decided": _now(), "reviewer": reviewer}
                        self._write(record)
                        record_written = True
                        self._log("approved and applied", record, by=reviewer, signing_key=private_key)
                except Exception as error:
                    rollback_conflicts: list[Path] = []
                    for dest, original, existed, updated in reversed(written):
                        try:
                            current = dest.read_bytes() if dest.exists() else None
                            if current != updated.encode("utf-8"):
                                rollback_conflicts.append(dest)
                                continue
                            if existed:
                                _replace(dest, original)
                            else:
                                dest.unlink(missing_ok=True)
                        except OSError:
                            rollback_conflicts.append(dest)
                    if record_written:
                        try:
                            self._write(original_record)
                        except OSError:
                            pass
                    if rollback_conflicts:
                        paths = ", ".join(str(path) for path in rollback_conflicts)
                        raise ReviewError(
                            f"pqshift could not safely roll back changes to {paths}; newer file content was kept."
                        ) from error
                    if isinstance(error, OSError):
                        raise ReviewError(f"pqshift cannot write the changes. {error.strerror or error}.") from None
                    raise
                return record

    def _unchanged(self, record: dict, problem: str) -> None:
        if record.get("kind") == "migration":
            dest = _safe_target(self.project.state_dir, record["path"])
            current = dest.read_bytes().decode("utf-8") if dest.exists() else ""
            if current != record["before"]:
                raise ReviewError(f"{record['path']} {problem}. Start AI again.")
            return
        for item in (record, *record.get("edits", [])):
            if read_source(self.project, item["path"]) != item["before"]:
                raise ReviewError(f"{item['path']} {problem}. Start AI again.")

    def reject(self, draft_id: str, reviewer: str, reason: str) -> dict:
        reviewer, reason = _named(reviewer), reason.strip()
        if not reason:
            raise ReviewError("Write what AI must change.")
        private_key = signing.load_private_key(reviewer)
        with _lock, _file_lock(self.log_path.with_suffix(".lock")):
            record = self.get(draft_id)
            if record["status"] not in (READY, FAILED):
                raise ReviewError(f"The status of this new code is already: {record['status']}.")
            record |= {"status": REJECTED, "decided": _now(), "reviewer": reviewer, "reason": reason}
            self._write(record)
            self._log("rejected", record, by=reviewer, reason=reason, signing_key=private_key)
        return record

    # Log. Each line holds the hash of the line before it, so an edit breaks the chain.

    def _log(self, event: str, record: dict, by: str, signing_key=None, **extra) -> None:
        if {"signature", "public_key", "sig_alg"} & set(extra):
            raise ReviewError("Reserved signature field in log entry.")
        with _lock, _file_lock(self.log_path.with_suffix(".lock")):
            lines = self._log_lines()
            entry = {
                "time": _now(), "event": event, "by": by, "path": record["path"], "draft": record["id"],
                "before_sha256": digest(record["before"]), "after_sha256": record["after_sha256"],
                "source": record.get("source", ""), "model": record.get("model", ""), "effort": record.get("effort", ""),
                **extra, "previous": digest(lines[-1]) if lines else "",
            }
            if signing_key is not None:
                entry = signing.sign_entry(entry, signing_key)
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8", newline="\n") as file:
                file.write(json.dumps(entry, sort_keys=True, allow_nan=False) + "\n")
            self._log_sig = None

    def _refresh_log_cache(self) -> None:
        sig = self._log_stat()
        if sig is None:
            self._log_sig = None
            self._log_lines_cache = []
            self._history_cache = ([], True)
            return
        if sig == self._log_sig:
            return
        try:
            lines = self.log_path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            self._log_sig = sig
            self._log_lines_cache = []
            self._history_cache = ([], False)
            return
        previous, entries, intact = "", [], True
        required_str = ("time", "event", "path", "by", "draft")
        for line in lines:
            try:
                entry = _strict_json_loads(line)
                if (
                    not isinstance(entry, dict)
                    or not isinstance(entry.get("previous"), str)
                    or any(not isinstance(entry.get(field), str) for field in required_str)
                ):
                    intact = False
                    continue
            except ValueError:
                intact = False
                continue
            sig_status = signing.verify_entry(entry)
            entry["signature_status"] = sig_status
            intact = intact and entry["previous"] == previous and sig_status != signing.INVALID
            previous = digest(line)
            entries.append(entry)
        self._log_sig = sig
        self._log_lines_cache = lines
        self._history_cache = (entries, intact)

    def _log_lines(self) -> list[str]:
        with _lock:
            self._refresh_log_cache()
            return list(self._log_lines_cache)

    def history(self) -> tuple[list[dict], bool]:
        """Return log entries, oldest first, and whether the chain and signatures are intact."""
        with _lock:
            self._refresh_log_cache()
            entries, intact = self._history_cache
            return list(entries), intact


def _strict_json_loads(line: str):
    def no_dups(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"Duplicate JSON key: {key}")
            obj[key] = value
        return obj

    return json.loads(line, object_pairs_hook=no_dups)


def _named(reviewer: str) -> str:
    try:
        return signing.normalize_name(reviewer)
    except signing.SigningError as error:
        raise ReviewError(str(error)) from None


def _safe_target(root: Path, rel: str) -> Path:
    raw = root / rel
    if raw.is_symlink():
        raise ReviewError(f"{rel} is a symlink. pqshift cannot write to it.")
    resolved = raw.resolve()
    if not resolved.is_relative_to(root.resolve()):
        raise ReviewError(f"{rel} is not in the project.")
    return resolved


def _replace(path, text: str) -> None:
    """Write a file in one step, so a crash can't leave half of it behind."""
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    try:
        temporary.write_bytes(text.encode("utf-8"))
        os.replace(temporary, path)
    except BaseException:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
        raise


@contextmanager
def _file_lock(lock_path: Path):
    """Serialize log appends across processes on Windows and POSIX."""
    held = getattr(_held_file_locks, "paths", None)
    if held is None:
        held = {}
        _held_file_locks.paths = held
    key = str(lock_path.resolve())
    if held.get(key, 0) > 0:
        held[key] += 1
        try:
            yield
        finally:
            held[key] -= 1
        return

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as handle:
        fd = handle.fileno()
        if os.name == "nt":
            import msvcrt

            deadline = time.monotonic() + 30.0
            while True:
                try:
                    handle.seek(0)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    break
                except OSError as error:
                    retryable = error.errno in (errno.EACCES, errno.EDEADLK) or getattr(error, "winerror", None) == 33
                    if not retryable or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.005)
            held[key] = 1
            try:
                yield
            finally:
                held[key] -= 1
                handle.seek(0)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX)
            held[key] = 1
            try:
                yield
            finally:
                held[key] -= 1
                fcntl.flock(fd, fcntl.LOCK_UN)


def diff(record: dict) -> str:
    """The whole change as one diff, build files last."""
    parts = []
    for item in (record, *record.get("edits", [])):
        before, after = (item[key].removeprefix("\ufeff").splitlines() for key in ("before", "after"))
        parts += unified_diff(before, after, f"current/{item['path']}", f"draft/{item['path']}", lineterm="")
    return "\n".join(parts)
