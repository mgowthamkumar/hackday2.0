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


class OtpSendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    phone: str = Field(
        min_length=9,
        max_length=16,
        pattern=r"^\+[1-9]\d{7,14}$",
        description="Mobile number in E.164 format (e.g. +919876543210).",
    )


class OtpSendResponse(BaseModel):
    otp_requested: bool = True
    request_id: str
    phone: str
    provider: Literal["vonage"] = "vonage"


class OtpVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    request_id: str = Field(min_length=4, max_length=128)
    code: str = Field(min_length=4, max_length=10, pattern=r"^\d{4,10}$")


class OtpVerifyResponse(BaseModel):
    verified: bool = True
    request_id: str
    provider: Literal["vonage"] = "vonage"
    message: str = "Phone number verified via Vonage."


class EmailOtpSendRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=5, max_length=254)
    create_user: bool = True
    redirect_to: Optional[str] = Field(default=None, max_length=300)


class EmailOtpSendResponse(BaseModel):
    otp_requested: bool = True
    email: str
    redirect_to: str
    max_sends: int = 4
    cooldown_seconds: int = 60


class EmailOtpVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: str = Field(min_length=5, max_length=254)
    token: str = Field(min_length=4, max_length=10, pattern=r"^\d{4,10}$")
