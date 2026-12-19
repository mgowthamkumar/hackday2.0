"""Privacy-first logging and identifier normalization helpers.

Ensures secrets, JWT tokens, service-role keys, phone numbers, OTP codes,
and SMS bodies are never emitted into application logs.
"""

from __future__ import annotations

import hashlib
import logging
import re
from typing import Optional

from backend.supabase_core.exceptions import ValidationError

_E164_PATTERN = re.compile(r"^\+[1-9][0-9]{6,14}$")
_SHA256_HEX_PATTERN = re.compile(r"^[a-f0-9]{64}$")
_BEARER_PATTERN = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)
_JWT_PATTERN = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_SECRET_KV_PATTERN = re.compile(
    r"(?i)(service_role_key|anon_key|jwt_secret|database_url|password|otp|token)(\s*[:=]\s*)([^\s,;'\"]+)"
)
_PHONE_IN_TEXT_PATTERN = re.compile(r"\+?[1-9][0-9]{9,14}\b")

# Conservative OTP-message detection so raw OTP messages are never stored as previews.
_OTP_KEYWORD_PATTERN = re.compile(
    r"\b(otp|one[\s-]?time\s*password|verification\s*code|security\s*code|passcode|login\s*code)\b",
    re.IGNORECASE,
)
_OTP_DIGITS_PATTERN = re.compile(r"\b\d{4,8}\b")


def redact_sensitive_text(text: str, extra_secrets: tuple[str, ...] = ()) -> str:
    """Redact tokens, secrets, passwords, and phone numbers from log text."""
    sanitized = text
    for secret in extra_secrets:
        if secret and len(secret) >= 6:
            sanitized = sanitized.replace(secret, "[REDACTED_SECRET]")
    sanitized = _BEARER_PATTERN.sub(r"\1[REDACTED_TOKEN]", sanitized)
    sanitized = _JWT_PATTERN.sub("[REDACTED_JWT]", sanitized)
    sanitized = _SECRET_KV_PATTERN.sub(r"\1\2[REDACTED]", sanitized)
    sanitized = _PHONE_IN_TEXT_PATTERN.sub(lambda m: mask_phone(m.group(0)), sanitized)
    return sanitized


class SecretRedactingFilter(logging.Filter):
    """Logging filter that strips secrets, JWTs, and raw phone numbers."""

    def __init__(self, extra_secrets: tuple[str, ...] = ()) -> None:
        super().__init__()
        self._extra_secrets = tuple(s for s in extra_secrets if s)

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_sensitive_text(record.msg, self._extra_secrets)
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: redact_sensitive_text(str(v), self._extra_secrets)
                    if isinstance(v, str)
                    else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    redact_sensitive_text(v, self._extra_secrets)
                    if isinstance(v, str)
                    else v
                    for v in record.args
                )
        return True


def get_safe_logger(
    name: str = "loanshield.supabase_core",
    *,
    level: str = "INFO",
    extra_secrets: tuple[str, ...] = (),
) -> logging.Logger:
    """Return a logger configured with secret/PII redaction."""
    logger = logging.getLogger(name)
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)
    if not any(isinstance(f, SecretRedactingFilter) for f in logger.filters):
        logger.addFilter(SecretRedactingFilter(extra_secrets=extra_secrets))
    return logger


def normalize_e164_phone(phone_number: str) -> str:
    """Normalize and validate a phone number in strict E.164 format.

    Strips whitespace, hyphens, and parentheses before validating.
    Raises ``ValidationError`` if the result is not valid E.164.
    """
    if not isinstance(phone_number, str):
        raise ValidationError("Phone number must be a string.", code="invalid_phone")
    cleaned = re.sub(r"[\s\-()]+", "", phone_number.strip())
    if not cleaned:
        raise ValidationError("Phone number cannot be empty.", code="invalid_phone")
    if not _E164_PATTERN.match(cleaned):
        raise ValidationError(
            "Phone number must be in valid E.164 format (e.g. +919876543210).",
            code="invalid_phone",
        )
    return cleaned


def mask_phone(phone_number: Optional[str]) -> str:
    """Return a privacy-safe masked representation of a phone number."""
    if not phone_number:
        return "[none]"
    cleaned = re.sub(r"\s+", "", phone_number)
    if len(cleaned) <= 4:
        return "****"
    prefix = cleaned[:3] if cleaned.startswith("+") else cleaned[:1]
    return f"{prefix}****{cleaned[-2:]}"


def hash_identifier(value: str, *, salt: Optional[str] = None) -> str:
    """Return a lowercase SHA-256 hex digest for senders or device identifiers."""
    if not isinstance(value, str) or not value.strip():
        raise ValidationError("Identifier value cannot be empty.", code="invalid_identifier")
    normalized = value.strip().lower()
    material = f"{salt}:{normalized}" if salt else normalized
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def ensure_sha256_hex(value: str, *, field_name: str = "hash") -> str:
    """Validate that ``value`` is a lowercase 64-character SHA-256 hex string."""
    if not isinstance(value, str):
        raise ValidationError(f"{field_name} must be a string.", code="invalid_hash")
    lowered = value.strip().lower()
    if not _SHA256_HEX_PATTERN.match(lowered):
        raise ValidationError(
            f"{field_name} must be a 64-character lowercase SHA-256 hex digest.",
            code="invalid_hash",
        )
    return lowered


def is_likely_otp_message(text: str) -> bool:
    """Return True if text appears to contain a one-time passcode message."""
    if not text:
        return False
    return bool(_OTP_KEYWORD_PATTERN.search(text) and _OTP_DIGITS_PATTERN.search(text))


def sanitize_message_preview(
    text: Optional[str],
    *,
    store_preview: bool = False,
    max_length: int = 280,
) -> Optional[str]:
    """Apply data minimization before persisting ``messages.message_preview``.

    - Returns ``None`` unless ``store_preview=True`` (opt-in retention).
    - Always returns ``None`` for likely OTP messages (never persist OTPs).
    - Collapses control characters and truncates to ``max_length``.
    """
    if not store_preview or not text:
        return None
    if is_likely_otp_message(text):
        return None
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text).strip()
    if not cleaned:
        return None
    return cleaned[:max_length]
