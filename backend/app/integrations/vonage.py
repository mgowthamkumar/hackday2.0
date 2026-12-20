"""Vonage Verify API v1 integration for backend-driven phone OTP delivery & verification.

Security guarantees:
  - Reads ``VONAGE_API_KEY`` and ``VONAGE_API_SECRET`` solely from server-side config.
  - Never logs API secrets, OTP codes, or complete phone numbers.
  - Never stores OTP values in our database.
  - Fails honestly with HTTP 503 when credentials are missing (never fabricates OTP success).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

import httpx

from backend.app.core.exceptions import ApiError
from backend.app.core.logging import get_app_logger

logger = get_app_logger("loanshield.api.vonage")

_VONAGE_VERIFY_URL = "https://api.nexmo.com/verify/json"
_VONAGE_CHECK_URL = "https://api.nexmo.com/verify/check/json"
_E164_RE = re.compile(r"^\+[1-9]\d{7,14}$")


@dataclass(frozen=True)
class VonageStartResult:
    request_id: str
    phone_e164: str


@dataclass(frozen=True)
class VonageCheckResult:
    verified: bool
    request_id: str


def _mask_phone(phone_e164: str) -> str:
    if len(phone_e164) <= 4:
        return "***"
    return f"***{phone_e164[-4:]}"


class VonageVerifyClient:
    """Async HTTP client wrapping Vonage Verify API v1 (api_key + api_secret)."""

    def __init__(
        self,
        *,
        api_key: Optional[str],
        api_secret: Optional[str],
        brand: str = "LoanShield",
        timeout_seconds: float = 10.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self._api_key = (api_key or "").strip()
        self._api_secret = (api_secret or "").strip()
        self._brand = (brand or "LoanShield").strip()[:18] or "LoanShield"
        self._timeout = httpx.Timeout(timeout_seconds)
        self._transport = transport

    @property
    def is_configured(self) -> bool:
        return bool(self._api_key and self._api_secret)

    def _require_configured(self) -> None:
        if not self.is_configured:
            raise ApiError(
                "Vonage OTP service is not configured (set VONAGE_API_KEY and VONAGE_API_SECRET).",
                code="otp_provider_unconfigured",
                status_code=503,
            )

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=self._timeout, transport=self._transport)

    async def start_verification(
        self,
        phone_e164: str,
        *,
        code_length: int = 6,
    ) -> VonageStartResult:
        """Send an OTP SMS via Vonage Verify API v1."""
        self._require_configured()
        cleaned = phone_e164.strip()
        if not _E164_RE.match(cleaned):
            raise ApiError(
                "Phone number must be in valid E.164 format (e.g. +919876543210).",
                code="invalid_phone",
                status_code=400,
            )

        # Vonage Verify v1 expects digits without the leading '+'.
        msisdn = cleaned[1:]
        payload = {
            "api_key": self._api_key,
            "api_secret": self._api_secret,
            "number": msisdn,
            "brand": self._brand,
            "code_length": code_length,
        }

        try:
            async with self._client() as client:
                response = await client.post(_VONAGE_VERIFY_URL, data=payload)
        except httpx.TimeoutException as exc:
            logger.warning("Vonage OTP start timed out for %s", _mask_phone(cleaned))
            raise ApiError(
                "OTP provider timed out. Please try again.",
                code="otp_provider_timeout",
                status_code=504,
            ) from exc
        except httpx.RequestError as exc:
            logger.warning("Vonage OTP start network failure: %s", type(exc).__name__)
            raise ApiError(
                "Unable to reach OTP provider right now.",
                code="otp_provider_unavailable",
                status_code=503,
            ) from exc

        try:
            data = response.json()
        except ValueError as exc:
            raise ApiError(
                "Invalid response from OTP provider.",
                code="otp_provider_invalid_response",
                status_code=502,
            ) from exc

        status_code = str(data.get("status", ""))
        if status_code == "0" and data.get("request_id"):
            logger.info("Vonage OTP dispatched for %s", _mask_phone(cleaned))
            return VonageStartResult(
                request_id=str(data["request_id"]),
                phone_e164=cleaned,
            )

        error_text = str(data.get("error_text") or "Failed to send OTP.")
        # Vonage status codes: 1=throttled, 3=invalid params/number, 4=invalid credentials,
        # 10=concurrent verification, 29=Non White-listed Destination (trial account restriction)
        if status_code == "29":
            raise ApiError(
                "Destination number is not whitelisted on this Vonage trial account. Upgrade Vonage to send OTPs to all users.",
                code="otp_destination_not_whitelisted",
                status_code=403,
            )
        if status_code in {"1", "10"}:
            raise ApiError(error_text, code="otp_rate_limited", status_code=429)
        if status_code == "3":
            raise ApiError(error_text, code="invalid_phone", status_code=400)
        if status_code in {"2", "4"}:
            raise ApiError(
                "OTP provider authentication failed. Verify VONAGE_API_KEY and VONAGE_API_SECRET.",
                code="otp_provider_auth_failed",
                status_code=503,
            )
        raise ApiError(error_text, code="otp_provider_error", status_code=502)

    async def check_verification(self, request_id: str, code: str) -> VonageCheckResult:
        """Verify a user-supplied OTP code against Vonage Verify API v1."""
        self._require_configured()
        clean_req = request_id.strip()
        clean_code = code.strip()
        if not clean_req or not clean_code.isdigit() or not (4 <= len(clean_code) <= 10):
            raise ApiError(
                "Valid request_id and numeric OTP code are required.",
                code="invalid_otp_request",
                status_code=400,
            )

        payload = {
            "api_key": self._api_key,
            "api_secret": self._api_secret,
            "request_id": clean_req,
            "code": clean_code,
        }

        try:
            async with self._client() as client:
                response = await client.post(_VONAGE_CHECK_URL, data=payload)
        except httpx.TimeoutException as exc:
            raise ApiError(
                "OTP verification timed out. Please try again.",
                code="otp_provider_timeout",
                status_code=504,
            ) from exc
        except httpx.RequestError as exc:
            logger.warning("Vonage OTP check network failure: %s", type(exc).__name__)
            raise ApiError(
                "Unable to reach OTP provider right now.",
                code="otp_provider_unavailable",
                status_code=503,
            ) from exc

        try:
            data = response.json()
        except ValueError as exc:
            raise ApiError(
                "Invalid response from OTP provider.",
                code="otp_provider_invalid_response",
                status_code=502,
            ) from exc

        status_code = str(data.get("status", ""))
        if status_code == "0":
            return VonageCheckResult(verified=True, request_id=clean_req)

        # Vonage status codes: 6=expired/not found, 16=wrong code, 17=too many wrong attempts
        if status_code == "16":
            raise ApiError("Invalid OTP code.", code="invalid_otp", status_code=401)
        if status_code == "6":
            raise ApiError(
                "OTP request expired or not found. Please request a new code.",
                code="otp_expired",
                status_code=401,
            )
        if status_code == "17":
            raise ApiError(
                "Too many incorrect OTP attempts. Request a new code.",
                code="otp_too_many_attempts",
                status_code=429,
            )
        if status_code in {"2", "4"}:
            raise ApiError(
                "OTP provider authentication failed. Verify VONAGE_API_KEY and VONAGE_API_SECRET.",
                code="otp_provider_auth_failed",
                status_code=503,
            )
        error_text = str(data.get("error_text") or "OTP verification failed.")
        raise ApiError(error_text, code="otp_provider_error", status_code=400)
