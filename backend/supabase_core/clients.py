"""Supabase Python SDK client factories with strict privilege separation.

Provides:
- ``create_public_client``: stateless anon-key client (Auth OTP flows).
- ``create_user_client``: anon-key client scoped to a user's JWT (RLS enforced).
- ``create_admin_client``: privileged service-role client (server-side ONLY).
"""

from __future__ import annotations

from typing import Any, Optional

from backend.supabase_core.config import SupabaseSettings
from backend.supabase_core.exceptions import ConfigurationError, DatabaseError

_cached_public_client: Optional[tuple[str, Any]] = None
_cached_admin_client: Optional[tuple[str, Any]] = None


def _import_supabase_sdk() -> tuple[Any, Any]:
    """Lazily import ``supabase`` so config/auth tests work even without optional SDK."""
    try:
        from supabase import ClientOptions, create_client
    except ImportError as exc:
        raise ConfigurationError(
            "The 'supabase' Python package is not installed. Run: pip install -r backend/requirements.txt",
            code="missing_dependency",
        ) from exc
    return create_client, ClientOptions


def _build_stateless_options(
    ClientOptions: Any,
    *,
    headers: Optional[dict[str, str]] = None,
) -> Any:
    return ClientOptions(
        auto_refresh_token=False,
        persist_session=False,
        headers=headers or {},
    )


def create_public_client(settings: SupabaseSettings) -> Any:
    """Create a stateless anon-key Supabase client for Auth / public flows."""
    create_client, ClientOptions = _import_supabase_sdk()
    try:
        return create_client(
            settings.public.url,
            settings.public.anon_key,
            options=_build_stateless_options(ClientOptions),
        )
    except Exception as exc:
        raise DatabaseError(
            "Failed to initialize public Supabase client.",
            code="client_init_failed",
        ) from exc


def create_user_client(settings: SupabaseSettings, access_token: str) -> Any:
    """Create a per-request Supabase client carrying the caller's Bearer JWT.

    PostgreSQL Row Level Security (RLS) is strictly enforced using the user's
    identity from ``access_token``.
    """
    if not access_token or not access_token.strip():
        raise ConfigurationError(
            "An access token is required to initialize a user-scoped Supabase client.",
            code="missing_token",
        )
    create_client, ClientOptions = _import_supabase_sdk()
    token = access_token.strip()
    try:
        return create_client(
            settings.public.url,
            settings.public.anon_key,
            options=_build_stateless_options(
                ClientOptions,
                headers={"Authorization": f"Bearer {token}"},
            ),
        )
    except Exception as exc:
        raise DatabaseError(
            "Failed to initialize user-scoped Supabase client.",
            code="client_init_failed",
        ) from exc


def create_admin_client(settings: SupabaseSettings) -> Any:
    """Create a privileged service-role Supabase client (SERVER-SIDE ONLY).

    WARNING: This client bypasses PostgreSQL Row Level Security. Use it only
    for trusted server-side tasks (audit logs, account deletion, migrations,
    or background workers) and never expose its credentials to clients.
    """
    admin_cfg = settings.require_admin()
    create_client, ClientOptions = _import_supabase_sdk()
    try:
        return create_client(
            admin_cfg.url,
            admin_cfg.service_role_key,
            options=_build_stateless_options(ClientOptions),
        )
    except Exception as exc:
        raise DatabaseError(
            "Failed to initialize admin Supabase client.",
            code="client_init_failed",
        ) from exc


def get_cached_public_client(settings: SupabaseSettings) -> Any:
    """Return a cached stateless public client keyed by project URL."""
    global _cached_public_client
    if _cached_public_client is not None and _cached_public_client[0] == settings.public.url:
        return _cached_public_client[1]
    client = create_public_client(settings)
    _cached_public_client = (settings.public.url, client)
    return client


def get_cached_admin_client(settings: SupabaseSettings) -> Any:
    """Return a cached privileged admin client keyed by project URL."""
    global _cached_admin_client
    admin_cfg = settings.require_admin()
    if _cached_admin_client is not None and _cached_admin_client[0] == admin_cfg.url:
        return _cached_admin_client[1]
    client = create_admin_client(settings)
    _cached_admin_client = (admin_cfg.url, client)
    return client


def reset_client_caches() -> None:
    """Clear cached SDK clients (useful in tests and config reloads)."""
    global _cached_public_client, _cached_admin_client
    _cached_public_client = None
    _cached_admin_client = None
