"""FastAPI-dependency-compatible interfaces for the Supabase foundation.

No HTTP routes are registered in this module. The upcoming FastAPI API layer
(Implementation 02) can import these callables directly with ``Depends(...)``.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from typing import Any, Optional

from backend.supabase_core.auth import (
    AuthenticatedUser,
    JwtVerifier,
    SupabasePhoneAuthService,
    extract_bearer_token,
)
from backend.supabase_core.clients import (
    create_user_client,
    get_cached_admin_client,
    get_cached_public_client,
)
from backend.supabase_core.config import SupabaseSettings, load_settings
from backend.supabase_core.repositories import (
    AuditLogsRepository,
    BlockedSendersRepository,
    ConsentRepository,
    DevicesRepository,
    MessagesRepository,
    ScanResultsRepository,
    SpamReportsRepository,
    UserFeedbackRepository,
    UsersRepository,
)


@dataclass(frozen=True)
class RepositoryBundle:
    """Container bundling all RLS-scoped repositories for a single request."""

    users: UsersRepository
    devices: DevicesRepository
    consent: ConsentRepository
    messages: MessagesRepository
    scan_results: ScanResultsRepository
    spam_reports: SpamReportsRepository
    blocked_senders: BlockedSendersRepository
    user_feedback: UserFeedbackRepository
    audit_logs: AuditLogsRepository


def build_repository_bundle(client: Any) -> RepositoryBundle:
    """Instantiate all core repositories bound to the given Supabase client."""
    consent_repo = ConsentRepository(client)
    return RepositoryBundle(
        users=UsersRepository(client),
        devices=DevicesRepository(client),
        consent=consent_repo,
        messages=MessagesRepository(client, consent_repo=consent_repo),
        scan_results=ScanResultsRepository(client),
        spam_reports=SpamReportsRepository(client),
        blocked_senders=BlockedSendersRepository(client),
        user_feedback=UserFeedbackRepository(client),
        audit_logs=AuditLogsRepository(client),
    )


@lru_cache(maxsize=1)
def get_supabase_settings() -> SupabaseSettings:
    """Return process-cached validated ``SupabaseSettings``."""
    return load_settings()


@lru_cache(maxsize=1)
def get_jwt_verifier() -> JwtVerifier:
    """Return process-cached ``JwtVerifier`` configured from settings."""
    settings = get_supabase_settings()
    remote_fn = None
    if settings.jwt.verify_remote:
        public_client = get_cached_public_client(settings)
        remote_fn = lambda token: public_client.auth.get_user(token)  # noqa: E731
    return JwtVerifier(settings.jwt, remote_verifier=remote_fn)


def get_public_supabase_client() -> Any:
    """FastAPI dependency returning the stateless anon-key Supabase client."""
    return get_cached_public_client(get_supabase_settings())


def get_admin_supabase_client() -> Any:
    """Server-side-only helper returning the privileged service-role client."""
    return get_cached_admin_client(get_supabase_settings())


def get_phone_auth_service() -> SupabasePhoneAuthService:
    """FastAPI dependency returning ``SupabasePhoneAuthService``."""
    return SupabasePhoneAuthService(get_public_supabase_client())


def resolve_authenticated_user(
    authorization_header: Optional[str],
    *,
    verifier: Optional[JwtVerifier] = None,
) -> AuthenticatedUser:
    """Extract and verify the caller's Supabase identity from an Authorization header."""
    token = extract_bearer_token(authorization_header)
    active_verifier = verifier or get_jwt_verifier()
    return active_verifier.verify_token(token)


def get_user_supabase_client_for_token(
    authorization_header: Optional[str],
    *,
    settings: Optional[SupabaseSettings] = None,
) -> Any:
    """Create a per-request RLS-scoped Supabase client from a Bearer token header."""
    token = extract_bearer_token(authorization_header)
    active_settings = settings or get_supabase_settings()
    return create_user_client(active_settings, token)


def clear_dependency_caches() -> None:
    """Reset cached settings and JWT verifier instances (useful in tests)."""
    get_supabase_settings.cache_clear()
    get_jwt_verifier.cache_clear()
