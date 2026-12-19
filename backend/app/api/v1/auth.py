"""Authentication API routes (Supabase Auth session verify & logout)."""

from __future__ import annotations

from typing import Annotated, Optional

from fastapi import APIRouter, Body, Depends

from backend.app.dependencies import get_bearer_token, get_current_user, get_data_adapter
from backend.app.integrations.supabase import SupabaseDataAdapter
from backend.app.schemas.auth import (
    AuthLogoutRequest,
    AuthLogoutResponse,
    AuthVerifyResponse,
)
from backend.app.services.auth_service import AuthService
from backend.supabase_core import AuthenticatedUser

router = APIRouter(prefix="/auth", tags=["Authentication"])
_service = AuthService()


@router.post("/verify", response_model=AuthVerifyResponse)
def verify_session(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
) -> AuthVerifyResponse:
    """Validate the caller's Supabase Bearer JWT and return basic account info."""
    return _service.verify_session(user=user, adapter=adapter)


@router.post("/logout", response_model=AuthLogoutResponse)
def logout(
    user: Annotated[AuthenticatedUser, Depends(get_current_user)],
    access_token: Annotated[str, Depends(get_bearer_token)],
    adapter: Annotated[SupabaseDataAdapter, Depends(get_data_adapter)],
    payload: Optional[AuthLogoutRequest] = Body(default=None),
) -> AuthLogoutResponse:
    """Sign out the caller's Supabase session honestly reporting token semantics."""
    scope = payload.scope if payload is not None else "global"
    return _service.logout(
        user=user,
        access_token=access_token,
        scope=scope,
        adapter=adapter,
    )
