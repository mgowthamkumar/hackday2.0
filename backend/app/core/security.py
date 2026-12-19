"""Security helpers reusing Implementation 01's JWT/JWKS authentication."""

from __future__ import annotations

from typing import Optional

from backend.supabase_core.auth import AuthenticatedUser, JwtVerifier, extract_bearer_token


def verify_authorization_header(
    authorization_header: Optional[str],
    *,
    verifier: JwtVerifier,
) -> AuthenticatedUser:
    """Validate an HTTP Authorization Bearer header using Supabase JWKS/JWT verifier."""
    token = extract_bearer_token(authorization_header)
    return verifier.verify_token(token)
