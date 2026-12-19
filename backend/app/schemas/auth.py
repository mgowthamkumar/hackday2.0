"""Authentication API schemas."""

from __future__ import annotations

from typing import Literal, Optional
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field


class AuthVerifyResponse(BaseModel):
    authenticated: bool = True
    user_id: UUID
    phone_number: Optional[str] = None
    display_name: Optional[str] = None
    account_status: str = "active"
    role: str = "authenticated"
    session_id: Optional[str] = None
    profile_found: bool = True


class AuthLogoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scope: Literal["global", "local", "others"] = Field(default="global")


class AuthLogoutResponse(BaseModel):
    logged_out: bool
    session_revoked: bool
    scope: str
    access_token_note: str
