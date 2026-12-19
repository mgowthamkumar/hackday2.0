"""Authentication service reusing Implementation 01's Supabase Auth helpers."""

from __future__ import annotations

from typing import Optional

from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.auth import AuthLogoutResponse, AuthVerifyResponse
from backend.supabase_core import (
    AuthenticatedUser,
    NotFoundError,
    SupabasePhoneAuthService,
)


class AuthService:
    """Handles session verification and honest server-side logout semantics."""

    def verify_session(
        self,
        *,
        user: AuthenticatedUser,
        adapter: SupabaseDataAdapter,
    ) -> AuthVerifyResponse:
        profile_found = True
        display_name: Optional[str] = None
        account_status = "active"
        phone_number = user.phone_number

        try:
            profile = adapter.users.get_profile(user.id)
            display_name = profile.get("display_name")
            account_status = str(profile.get("account_status") or "active")
            phone_number = profile.get("phone_number") or phone_number
        except NotFoundError:
            profile_found = False

        return AuthVerifyResponse(
            authenticated=True,
            user_id=user.id,
            phone_number=phone_number,
            display_name=display_name,
            account_status=account_status,
            role=user.role,
            session_id=user.session_id,
            profile_found=profile_found,
        )

    def logout(
        self,
        *,
        user: AuthenticatedUser,
        access_token: str,
        scope: str,
        adapter: SupabaseDataAdapter,
    ) -> AuthLogoutResponse:
        """Attempt session revocation through Supabase Auth admin API when available.

        IMPORTANT: Stateless JWT access tokens remain cryptographically valid
        until ``exp`` unless callers enforce remote session verification
        (``SUPABASE_AUTH_VERIFY_REMOTE=true``). We report this honestly.
        """
        session_revoked = False
        if adapter.admin_client is not None:
            auth_svc = SupabasePhoneAuthService(adapter.admin_client)
            auth_svc.logout(access_token, scope=scope)
            session_revoked = True
            adapter.try_record_audit(
                user_id=user.id,
                action="auth_logout",
                resource_type="auth_session",
                resource_id=user.session_id,
            )
            note = (
                "Supabase Auth session revoked server-side. "
                "Stateless access tokens remain valid until expiry unless "
                "SUPABASE_AUTH_VERIFY_REMOTE=true is enabled; discard tokens on the client."
            )
        else:
            note = (
                "Server-side session revocation is unavailable because "
                "SUPABASE_SERVICE_ROLE_KEY is not configured. Stateless access tokens "
                "were NOT revoked server-side; call Supabase client signOut() and discard tokens."
            )

        return AuthLogoutResponse(
            logged_out=True,
            session_revoked=session_revoked,
            scope=scope,
            access_token_note=note,
        )
