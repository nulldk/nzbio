"""Structured JSON logging with strict secret and query-string redaction."""

from __future__ import annotations

import json
import logging
import re
import time
from typing import Any, Iterable

_SENSITIVE_QUERY_RE = re.compile(
    r"([?&](?:apikey|api_key|token|access_token|password|pass|secret|key)=)([^&\s\"']+)",
    re.IGNORECASE,
)
_USERINFO_URL_RE = re.compile(r"(nntps?://)([^@\s\"']+@)", re.IGNORECASE)
_ANY_QUERY_RE = re.compile(r"(\?[A-Za-z0-9_=&%.:/+~-]+)")


class SecretRedactor:
    """Scrubs configured secrets, NNTP credentials, and query strings from text."""

    def __init__(self, secrets: Iterable[str] = ()) -> None:
        # Sort longest first so partial overlaps never leak a suffix.
        self._literals = tuple(sorted({s for s in secrets if s}, key=len, reverse=True))

    def scrub(self, value: str) -> str:
        text = value
        for secret in self._literals:
            if secret in text:
                text = text.replace(secret, "[REDACTED]")
        text = _USERINFO_URL_RE.sub(r"\1[REDACTED]@", text)
        text = _SENSITIVE_QUERY_RE.sub(r"\1[REDACTED]", text)
        text = _ANY_QUERY_RE.sub("?[REDACTED]", text)
        return text

    def scrub_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self.scrub(value)
        if isinstance(value, dict):
            return {str(k): self.scrub_obj(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self.scrub_obj(item) for item in value]
        return value


class StructuredJsonFormatter(logging.Formatter):
    """Formats LogRecords as single-line JSON with redaction."""

    def __init__(self, redactor: SecretRedactor) -> None:
        super().__init__()
        self._redactor = redactor

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)),
            "level": record.levelname,
            "logger": record.name,
            "msg": self._redactor.scrub(record.getMessage()),
        }
        fields = getattr(record, "fields", None)
        if isinstance(fields, dict):
            for key, val in fields.items():
                if key in ("access_token", "apikey", "nzbgeek_apikey", "nntp_servers", "query"):
                    payload[key] = "[REDACTED]"
                else:
                    payload[key] = self._redactor.scrub_obj(val)
        if record.exc_info:
            payload["exc"] = self._redactor.scrub(self.formatException(record.exc_info))
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True)


def build_logger(
    name: str,
    redactor: SecretRedactor,
    *,
    level: int = logging.INFO,
    stream: Any = None,
) -> logging.Logger:
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False
    logger.handlers.clear()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(StructuredJsonFormatter(redactor))
    logger.addHandler(handler)
    return logger


def log_event(
    logger: logging.Logger,
    level: int,
    message: str,
    **fields: Any,
) -> None:
    logger.log(level, message, extra={"fields": fields})
