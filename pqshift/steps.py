"""Keeps track of what pqshift is doing, step by step, so the page can show it live."""

import json
import re
import threading
import time
from collections.abc import Callable

WAIT, LIVE, OK, BAD = "wait", "live", "ok", "bad"
MAX_THINKING = 20_000
LINES_SHOWN = 40

# The start of the "code" value in a JSON answer that may still be arriving.
_CODE = re.compile(r'"code"\s*:\s*"((?:[^"\\]|\\u[0-9a-fA-F]{4}|\\[^u])*)', re.S)


def code_so_far(raw: str) -> str:
    """The code in a JSON answer that isn't finished yet."""
    found = _CODE.search(raw)
    if not found:
        return ""
    try:
        return json.loads(f'"{found[1]}"', strict=False)
    except ValueError:
        return ""


class Trail:
    """A list of steps. One thread works through it while others read it.

    Calling it with a message works like a plain progress function: the message goes to `say`
    (the command line prints it) and becomes the detail of the running step.
    """

    def __init__(self, say: Callable[[str], None] = lambda message: None):
        self._say = say
        self._lock = threading.RLock()
        self._steps: list[dict] = []
        self.version = 0  # goes up with every change

    @classmethod
    def of(cls, progress: Callable[[str], None]) -> "Trail":
        return progress if isinstance(progress, cls) else cls(progress)

    def __call__(self, message: str) -> None:
        self.note(message)
        self._say(message)

    def say(self, message: str) -> None:
        """Print a message without adding it to the steps, which already show the same thing."""
        self._say(message)

    def _live(self) -> dict | None:
        return next((step for step in self._steps if step["state"] == LIVE), None)

    def _find(self, key: str) -> dict | None:
        return next((step for step in reversed(self._steps) if step["key"] == key and step["state"] != WAIT), None)

    def _end(self, state: str) -> None:
        if live := self._live():
            live["state"] = state
            live["seconds"] = time.monotonic() - live.pop("since")

    def expect(self, *keys: str, attempt: int = 1) -> None:
        """Add steps that come later."""
        with self._lock:
            self._steps += [{"key": key, "attempt": attempt, "state": WAIT, "seconds": 0.0, "detail": ""} for key in keys]
            self.version += 1

    def start(self, key: str, detail: str = "") -> None:
        """End the running step and start the next one with this key."""
        with self._lock:
            self._end(OK)
            latest_attempt = self._steps[-1]["attempt"] if self._steps else 1
            step = next(
                (step for step in self._steps if step["key"] == key and step["state"] == WAIT and step["attempt"] == latest_attempt),
                None,
            ) or next((step for step in self._steps if step["key"] == key and step["state"] == WAIT), None)
            if step is None:
                self.expect(key, attempt=latest_attempt)
                step = self._steps[-1]
            step.update(state=LIVE, since=time.monotonic(), detail=detail)
            self.version += 1

    def note(self, detail: str) -> None:
        """Say more about the running step."""
        with self._lock:
            if live := self._live():
                live["detail"] = detail
                self.version += 1

    def put(self, **facts) -> None:
        """Add facts to the running step, such as the files it read."""
        with self._lock:
            if live := self._live():
                live.update(facts)
                self.version += 1

    def checks(self, checks: list[dict]) -> None:
        self.put(checks=checks)

    def listen(self, kind: str, text: str) -> None:
        """Take what an AI sends while it answers. The first bit of the answer ends the thinking step."""
        with self._lock:
            if kind == "thinking":
                if step := self._find("think"):
                    step["text"] = (step.get("text", "") + text).lstrip()
                    if step["state"] == LIVE:
                        step["detail"] = ""  # it's thinking again, so it no longer waits for anything
                    if len(step["text"]) > MAX_THINKING:
                        step["text"], step["cut"] = step["text"][-MAX_THINKING:], True
            elif kind == "writing":
                live = self._live()
                if live and live["key"] == "think":
                    self.start("write")
                if step := self._find("write"):
                    step["raw"] = step.get("raw", "") + text
            elif kind == "note":
                self.note(text)
            elif kind == "again":
                if step := self._find("write"):
                    step["raw"] = ""
                self.note(text)
            self.version += 1

    def done(self) -> None:
        with self._lock:
            self._end(OK)
            self.version += 1

    def fail(self, detail: str = "") -> None:
        """End the running step as failed."""
        with self._lock:
            if detail:
                self.note(detail)
            self._end(BAD)
            self.version += 1

    def view(self, keep_code: bool = True) -> list[dict]:
        """A copy to send to the page or save. The code is left out of saved steps, since the draft has it."""
        with self._lock:
            steps = [dict(step) for step in self._steps]
        for step in steps:
            if "since" in step:
                step["seconds"] = time.monotonic() - step.pop("since")
            step["seconds"] = round(step["seconds"], 1)
            raw = step.pop("raw", "")
            if step["key"] == "write" and raw:
                lines = code_so_far(raw).splitlines()
                step["lines"] = len(lines)
                if keep_code and step["state"] == LIVE:
                    step["code"] = "\n".join(lines[-LINES_SHOWN:])
        return steps

    def record(self) -> list[dict]:
        return [step for step in self.view(keep_code=False) if step["state"] != WAIT]
