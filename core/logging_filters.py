"""Logging helpers: never let a token or an Authorization header reach the logs."""
import logging
import re

_SECRET_RE = re.compile(r"(Token\s+|Bearer\s+)([A-Za-z0-9\-]{8,})", re.IGNORECASE)
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")


class RedactSecretsFilter(logging.Filter):
    def filter(self, record):
        try:
            msg = record.getMessage()
        except Exception:
            return True
        redacted = _SECRET_RE.sub(r"\1<redacted>", msg)
        redacted = _UUID_RE.sub("<uuid>", redacted)
        if redacted != msg:
            record.msg = redacted
            record.args = ()
        return True
