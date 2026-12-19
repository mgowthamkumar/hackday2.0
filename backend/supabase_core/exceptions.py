"""Typed exception hierarchy for LoanShield AI Supabase Core.

Every exception exposes a safe public ``code`` and ``message`` suitable for
mapping to HTTP responses in the upcoming FastAPI layer without leaking
secrets, stack traces, or raw database/JWT internals.
"""

from __future__ import annotations

from typing import Optional


class SupabaseCoreError(Exception):
    """Base exception for all Supabase Core errors."""

    default_code: str = "supabase_core_error"
    default_status_code: int = 500

    def __init__(
        self,
        message: str,
        *,
        code: Optional[str] = None,
        status_code: Optional[int] = None,
        details: Optional[dict[str, str]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.default_code
        self.status_code = status_code or self.default_status_code
        self.details = details or {}

    def to_public_dict(self) -> dict[str, object]:
        """Return a sanitized error payload safe to serialize to API callers."""
        payload: dict[str, object] = {
            "error_code": self.code,
            "message": self.message,
        }
        if self.details:
            payload["details"] = self.details
        return payload


class ConfigurationError(SupabaseCoreError):
    """Raised when required Supabase configuration is missing or invalid."""

    default_code = "configuration_error"
    default_status_code = 500


class AuthenticationError(SupabaseCoreError):
    """Raised for missing, invalid, expired, or failed authentication."""

    default_code = "authentication_failed"
    default_status_code = 401


class AuthorizationError(SupabaseCoreError):
    """Raised when an authenticated caller lacks permission for an action."""

    default_code = "forbidden"
    default_status_code = 403


class OwnershipError(AuthorizationError):
    """Raised when a caller attempts to access or link another user's resource."""

    default_code = "ownership_violation"
    default_status_code = 403


class ConsentRequiredError(AuthorizationError):
    """Raised when explicit SMS-processing consent has not been granted."""

    default_code = "consent_required"
    default_status_code = 403


class ValidationError(SupabaseCoreError):
    """Raised when input data violates LoanShield data contracts."""

    default_code = "validation_error"
    default_status_code = 422


class NotFoundError(SupabaseCoreError):
    """Raised when a requested resource does not exist or is not visible."""

    default_code = "not_found"
    default_status_code = 404


class ConflictError(SupabaseCoreError):
    """Raised on uniqueness or state-conflict errors (e.g., duplicate active sender)."""

    default_code = "conflict"
    default_status_code = 409


class DatabaseError(SupabaseCoreError):
    """Raised when a Supabase/PostgreSQL operation fails unexpectedly."""

    default_code = "database_error"
    default_status_code = 502
