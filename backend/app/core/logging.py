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
    for handler in root.handlers:
        existing_filters = [f for f in handler.filters if isinstance(f, SecretRedactingFilter)]
        if not existing_filters:
            handler.addFilter(SecretRedactingFilter(extra_secrets=extra_secrets))
            continue

        merged: list[str] = []
        for filt in existing_filters:
            for secret in getattr(filt, "_extra_secrets", ()):
                if secret and secret not in merged:
                    merged.append(secret)
        for secret in extra_secrets:
            if secret and secret not in merged:
                merged.append(secret)

        if len(existing_filters) > 1 or tuple(merged) != tuple(
            getattr(existing_filters[0], "_extra_secrets", ())
        ):
            for filt in existing_filters:
                handler.removeFilter(filt)
            handler.addFilter(SecretRedactingFilter(extra_secrets=tuple(merged)))


def get_app_logger(name: str = "loanshield.api", *, level: str = "INFO") -> logging.Logger:
    return get_safe_logger(name, level=level)
