"""Signing in to Claude with a Claude account, through Claude Code's own login command."""

import os
import re
import shutil
import subprocess

from pqshift import antigravity, claude, target
from pqshift.ai import AIError, AIStatus, AuthRequiredError

URL_HOSTS = ("claude.ai", "claude.com")
FAILED = "Couldn't log in:"


def find() -> str:
    exe = target.which("claude")
    if not exe:
        raise AIError(claude.probe().message)
    return exe


class ClaudeLoginSession(antigravity.LoginSession):
    """Claude Code prints a link too. Unlike Antigravity, it asks again when the pasted code is incomplete."""

    brand = "Claude"
    cli = "Claude Code"
    url_pattern = re.compile(r"https://claude\.(?:ai|com)/[^\s\"'<>\x00-\x1f\x7f]*oauth/authorize\?[^\s\"'<>\x00-\x1f\x7f]+")
    url_hosts = URL_HOSTS
    link_text = "Open the Claude link and sign in. Then enter the code that Claude shows."
    try_again = "look like the full code"

    def _subargs(self) -> tuple[str, ...]:
        return ("auth", "login")  # it has no --no-browser, and prints the link either way

    def _env(self) -> dict[str, str]:
        return dict(os.environ)

    def _probe(self) -> AIStatus:
        return claude.probe()

    def _explain(self, text: str) -> str:
        clean = antigravity.ANY_HTTP_URL.sub("[sign-in link]", antigravity.ANSI_ESCAPE.sub("", text)).strip()
        if FAILED in clean:
            return clean.rsplit(FAILED, 1)[1].strip()
        return "The Claude sign-in did not complete. Start it again."


def login() -> AIStatus:
    """Sign in from a terminal. Claude Code talks to the person itself."""
    try:
        done = subprocess.run(claude._cli_command(find(), "auth", "login"), timeout=antigravity.LOGIN_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise AIError("The Claude sign-in did not complete in 5 minutes.") from None
    except OSError as error:
        raise AIError(f"Claude Code did not start. {error}") from error
    status = claude.probe()
    if done.returncode != 0 or not status.logged_in:
        raise AuthRequiredError("The Claude sign-in did not complete.")
    return status
