"""Privacy-safe asynchronous Redis cache service with deliberate invalidation.

Cache key namespaces:
- ``loanshield:user:{user_id}:profile``
- ``loanshield:user:{user_id}:devices:{scope}``
- ``loanshield:user:{user_id}:analytics:{scope}``
- ``loanshield:user:{user_id}:consent:{consent_type}:{device_scope}``
- ``loanshield:message:{message_id}:analysis``

Privacy guarantees:
- NEVER cache raw SMS bodies, OTP values, access tokens, or privileged secrets.
- Every user-specific key includes the verified ``user_id`` to prevent leakage.
- Cached consent is strictly for read acceleration; authoritative SMS-analysis
  consent checks MUST query Supabase PostgreSQL directly.
- Corrupted entries are automatically evicted and treated as cache misses.
"""

from __future__ import annotations

import json
from typing import Any, Optional
from uuid import UUID

from redis.exceptions import RedisError

from backend.app.config import AppSettings
from backend.app.core.logging import get_app_logger
from backend.app.integrations.redis_manager import RedisConnectionManager

logger = get_app_logger("loanshield.redis.cache")

_KEY_PREFIX = "loanshield"
_FORBIDDEN_KEY_MARKERS = ("otp", "password", "secret", "service_role", "access_token", "raw_sms")


class CacheKeys:
    """Canonical namespaced Redis key builders."""

    @staticmethod
    def user_profile(user_id: UUID | str) -> str:
        return f"{_KEY_PREFIX}:user:{user_id}:profile"

    @staticmethod
    def user_devices_prefix(user_id: UUID | str) -> str:
        return f"{_KEY_PREFIX}:user:{user_id}:devices"

    @staticmethod
    def user_devices(user_id: UUID | str, *, active_only: bool = False) -> str:
        scope = "active" if active_only else "all"
        return f"{_KEY_PREFIX}:user:{user_id}:devices:{scope}"

    @staticmethod
    def user_analytics_prefix(user_id: UUID | str) -> str:
        return f"{_KEY_PREFIX}:user:{user_id}:analytics"

    @staticmethod
    def user_analytics(
        user_id: UUID | str,
        *,
        kind: str,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
    ) -> str:
        return f"{_KEY_PREFIX}:user:{user_id}:analytics:{kind}:{start_date or 'none'}:{end_date or 'none'}"

    @staticmethod
    def user_consent_prefix(user_id: UUID | str) -> str:
        return f"{_KEY_PREFIX}:user:{user_id}:consent"

    @staticmethod
    def user_consent(
        user_id: UUID | str,
        *,
        consent_type: str,
        device_id: Optional[UUID | str] = None,
    ) -> str:
        device_scope = str(device_id) if device_id else "account"
        return f"{_KEY_PREFIX}:user:{user_id}:consent:{consent_type}:{device_scope}"

    @staticmethod
    def message_analysis(message_id: UUID | str) -> str:
        return f"{_KEY_PREFIX}:message:{message_id}:analysis"


class CacheService:
    """Resilient JSON cache service over the shared async Redis client."""

    def __init__(self, manager: RedisConnectionManager, settings: AppSettings) -> None:
        self._manager = manager
        self._settings = settings

    @staticmethod
    def _ensure_safe_key(key: str) -> None:
        lowered = key.lower()
        for marker in _FORBIDDEN_KEY_MARKERS:
            if marker in lowered:
                raise ValueError(f"Refusing to cache forbidden key category: {marker}")

    async def get_json(self, key: str) -> Optional[Any]:
        """Return deserialized cached JSON, or ``None`` on miss, corruption, or outage."""
        client = self._manager.get_client()
        if client is None:
            return None
        try:
            raw = await client.get(key)
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning("Cache GET failed for key prefix %s: %s", key.split(":")[0], type(exc).__name__)
            return None

        if raw is None:
            return None

        try:
            return json.loads(raw)
        except (ValueError, TypeError):
            logger.warning("Corrupted cache entry detected; evicting key.")
            await self.delete(key)
            return None

    async def set_json(self, key: str, value: Any, *, ttl_seconds: Optional[int] = None) -> bool:
        """Serialize and store ``value`` with explicit expiration TTL."""
        self._ensure_safe_key(key)
        client = self._manager.get_client()
        if client is None:
            return False

        ttl = int(ttl_seconds if ttl_seconds is not None else self._settings.redis_cache_default_ttl)
        if ttl <= 0:
            raise ValueError("Cache TTL must be a positive integer.")

        try:
            encoded = json.dumps(value, default=str, separators=(",", ":"))
            await client.set(key, encoded, ex=ttl)
            return True
        except (RedisError, OSError, TimeoutError, TypeError, ValueError) as exc:
            logger.warning("Cache SET failed: %s", type(exc).__name__)
            return False

    async def delete(self, *keys: str) -> int:
        """Delete one or more explicit cache keys."""
        if not keys:
            return 0
        client = self._manager.get_client()
        if client is None:
            return 0
        try:
            return int(await client.delete(*keys))
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning("Cache DELETE failed: %s", type(exc).__name__)
            return 0

    async def invalidate_prefix(self, prefix: str, *, scan_count: int = 100) -> int:
        """Non-blocking SCAN-based prefix invalidation (never calls ``KEYS *``)."""
        client = self._manager.get_client()
        if client is None:
            return 0
        pattern = f"{prefix}*"
        deleted = 0
        try:
            batch: list[str] = []
            async for key in client.scan_iter(match=pattern, count=scan_count):
                batch.append(key)
                if len(batch) >= scan_count:
                    deleted += int(await client.delete(*batch))
                    batch.clear()
            if batch:
                deleted += int(await client.delete(*batch))
            return deleted
        except (RedisError, OSError, TimeoutError) as exc:
            logger.warning("Cache prefix invalidation failed: %s", type(exc).__name__)
            return 0

    # --- Domain-specific invalidation helpers ---

    async def invalidate_user_profile(self, user_id: UUID | str) -> int:
        return await self.delete(CacheKeys.user_profile(user_id))

    async def invalidate_user_devices(self, user_id: UUID | str) -> int:
        return await self.invalidate_prefix(CacheKeys.user_devices_prefix(user_id))

    async def invalidate_user_consent(
        self,
        user_id: UUID | str,
        *,
        consent_type: Optional[str] = None,
        device_id: Optional[UUID | str] = None,
    ) -> int:
        if consent_type is not None:
            return await self.delete(
                CacheKeys.user_consent(user_id, consent_type=consent_type, device_id=device_id)
            )
        return await self.invalidate_prefix(CacheKeys.user_consent_prefix(user_id))

    async def invalidate_user_analytics(self, user_id: UUID | str) -> int:
        return await self.invalidate_prefix(CacheKeys.user_analytics_prefix(user_id))

    async def invalidate_message_analysis(self, message_id: UUID | str) -> int:
        return await self.delete(CacheKeys.message_analysis(message_id))
