"""Structured, secret-safe logging reusing Implementation 01's redaction filter."""

from __future__ import annotations

import logging

from backend.supabase_core.logging_utils import SecretRedactingFilter, get_safe_logger


def configure_logging(*, level: str = "INFO", extra_secrets: tuple[str, ...] = ()) -> None:
    """Configure root/app loggers with secret and PII redaction."""
    root = logging.getLogger("loanshield")
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    root.setLevel(numeric_level)
    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter(
                fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%SZ",
            )
        )
        root.addHandler(handler)
    if not any(isinstance(f, SecretRedactingFilter) for f in root.filters):
        root.addFilter(SecretRedactingFilter(extra_secrets=extra_secrets))


def get_app_logger(name: str = "loanshield.api", *, level: str = "INFO") -> logging.Logger:
    return get_safe_logger(name, level=level)
