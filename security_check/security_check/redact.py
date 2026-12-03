"""Redaction: last filter before anything is rendered, exported or logged."""

from __future__ import annotations

import logging
import re
from typing import Any

MASK = "[geschwärzt]"

_SECRET_KEYS = (
    r"password|passwd|pwd|secret|token|api[_-]?key|client_secret|psk|private_key|access_key"
)

# Order matters: specific patterns first.
_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # JWT
    (re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]+)?"), MASK),
    # Authorization header value
    (re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + MASK),
    # key: value / key=value with a secret-like key
    (
        re.compile(rf"(?i)\b((?:[a-z0-9]+_)*(?:{_SECRET_KEYS})(?:_[a-z0-9]+)*)(\s*[:=]\s*)(\"[^\"]+\"|'[^']+'|\S+)"),
        r"\1\2" + MASK,
    ),
    # long hex blocks (keys, hashes, ids)
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), MASK),
    # long base64-like blocks with mixed character classes
    (
        re.compile(r"(?<![A-Za-z0-9+/_-])(?=[A-Za-z0-9+/_-]*[a-z])(?=[A-Za-z0-9+/_-]*[A-Z])(?=[A-Za-z0-9+/_-]*\d)[A-Za-z0-9+/_-]{40,}={0,2}"),
        MASK,
    ),
    # e-mail addresses
    (re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), MASK),
    # coordinate pairs
    (re.compile(r"-?\b\d{1,3}\.\d{4,}\s*[,;]\s*-?\d{1,3}\.\d{4,}\b"), MASK),
    # MAC addresses: keep the vendor part
    (re.compile(r"(?i)\b((?:[0-9a-f]{2}[:-]){3})(?:[0-9a-f]{2}[:-]){2}[0-9a-f]{2}\b"), r"\1**:**:**"),
]


def redact_text(text: str) -> str:
    """Mask secret-looking parts of a string."""
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


def redact(value: Any) -> Any:
    """Apply redact_text to every string in a JSON-like structure."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


def mask_name(name: str | None) -> str:
    """Shorten a display name to its first three characters."""
    if not name:
        return "***"
    return name[:3] + "***"


def mask_agent_id(agent_id: str) -> str:
    """Backup agent ids may end in a serial number; keep only harmless suffixes."""
    prefix, _, suffix = agent_id.partition(".")
    if prefix == "hassio" or suffix in ("local", "cloud", ""):
        return agent_id
    return prefix


class RedactFilter(logging.Filter):
    """Logging filter using the same patterns."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = redact_text(record.getMessage())
            record.args = ()
        except Exception:  # never break logging
            record.msg = MASK
            record.args = ()
        return True
