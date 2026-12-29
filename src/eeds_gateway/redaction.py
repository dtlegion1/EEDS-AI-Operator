"""Secret redaction for logs, audit records, and API responses."""

from __future__ import annotations

import re
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_KEY = re.compile(
    r"(password|passwd|secret|token|authorization|api[_-]?key|cookie|"
    r"credential|private[_-]?key|bearer|meshauth)",
    re.IGNORECASE,
)

_BEARER = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._\-+/=]{8,}")
_PVE_TOKEN = re.compile(r"(?i)(PVEAPIToken=)[^\s\"']+")
_BASIC = re.compile(r"(?i)(basic\s+)[A-Za-z0-9+/=]{8,}")
_QUERY_SECRET = re.compile(
    r"(?i)([?&](?:token|password|secret|api[_-]?key|auth)=)[^&\s\"']+"
)


class Redactor:
    """Replace known secret values and sensitive keys with a placeholder."""

    def __init__(self, secrets: list[str] | None = None) -> None:
        values = [s for s in (secrets or []) if s and len(s) >= 4]
        # Longest first so overlapping secrets redact cleanly.
        self._secrets = sorted(set(values), key=len, reverse=True)

    def add_secret(self, value: str | None) -> None:
        if value and len(value) >= 4 and value not in self._secrets:
            self._secrets.append(value)
            self._secrets.sort(key=len, reverse=True)

    def redact_text(self, text: str) -> str:
        if not text:
            return text
        out = text
        for secret in self._secrets:
            if secret in out:
                out = out.replace(secret, REDACTED)
        out = _BEARER.sub(rf"\1{REDACTED}", out)
        out = _PVE_TOKEN.sub(rf"\1{REDACTED}", out)
        out = _BASIC.sub(rf"\1{REDACTED}", out)
        out = _QUERY_SECRET.sub(rf"\1{REDACTED}", out)
        return out

    def redact(self, value: Any) -> Any:
        if value is None or isinstance(value, (bool, int, float)):
            return value
        if isinstance(value, str):
            return self.redact_text(value)
        if isinstance(value, bytes):
            return self.redact_text(value.decode("utf-8", errors="replace"))
        if isinstance(value, dict):
            redacted: dict[Any, Any] = {}
            for key, item in value.items():
                key_str = str(key)
                if _SENSITIVE_KEY.search(key_str):
                    redacted[key] = REDACTED
                else:
                    redacted[key] = self.redact(item)
            return redacted
        if isinstance(value, (list, tuple)):
            return [self.redact(item) for item in value]
        return self.redact_text(str(value))
