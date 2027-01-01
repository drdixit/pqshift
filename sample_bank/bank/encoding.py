"""Shared helpers for turning records into bytes and back."""

import base64
import json


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode()


def unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), altchars=b"-_", validate=True)


def canonical(value) -> bytes:
    """Stable JSON bytes, so the same content always signs the same way."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
