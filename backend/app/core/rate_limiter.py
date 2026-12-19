"""Distributed atomic Redis sliding-window rate limiter.

Uses a single Redis Lua script so ``ZREMRANGEBYSCORE``, ``ZCARD``, ``ZADD``,
and ``PEXPIRE`` execute atomically — preventing race conditions across
multiple concurrent FastAPI workers or instances.

Outage policy (configurable via ``RATE_LIMIT_FAIL_CLOSED_SCOPES``):
- Security-sensitive scopes (``auth_verify``, ``sms_analyze``,
  ``device_register``, ``consent_change``, ``reports_spam``) **fail closed**
  with HTTP 503 during a Redis outage when Redis rate limiting is enabled.
- Lower-risk scopes (e.g. ``sms_sync``) fail open with a warning log so
  legitimate Android synchronization degrades gracefully.
- When ``REDIS_ENABLED=false`` or ``REDIS_RATE_LIMIT_ENABLED=false``, rate
  limiting is explicitly bypassed (logged at startup).
"""

from __future__ import annotations

import time
import uuid
from typing import Protocol

from redis.exceptions import RedisError

from backend.app.config import AppSettings
from backend.app.core.exceptions import ApiError
from backend.app.core.logging import get_app_logger
from backend.app.integrations.redis_manager import RedisConnectionManager

logger = get_app_logger("loanshield.redis.ratelimit")

# Atomic sliding-window Lua script:
# KEYS[1] = sorted set key
# ARGV[1] = now_ms
# ARGV[2] = window_ms
# ARGV[3] = limit
# ARGV[4] = unique member (now_ms:uuid)
# Returns {allowed (1|0), retry_after_seconds, current_count}
_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now_ms - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)

if count >= limit then
  local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
  local retry_ms = window_ms
  if #oldest == 2 then
    retry_ms = math.max(1000, (tonumber(oldest[2]) + window_ms) - now_ms)
  end
  redis.call('PEXPIRE', key, window_ms)
  return {0, math.ceil(retry_ms / 1000), count}
end

redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms)
return {1, 0, count + 1}
"""


class RateLimiterUnavailableError(ApiError):
    """Raised when a fail-closed rate-limit scope cannot reach Redis."""

    def __init__(self, scope: str) -> None:
        super().__init__(
            "Rate-limiting service is temporarily unavailable.",
            code="rate_limiter_unavailable",
            status_code=503,
            details={"scope": scope},
        )


class AsyncRateLimiter(Protocol):
    async def check(
        self,
        *,
        scope: str,
        identity: str,
        limit: int,
        window_seconds: int = 60,
    ) -> tuple[bool, int]:
        """Return ``(allowed, retry_after_seconds)``."""


class RedisSlidingWindowRateLimiter:
    """Atomic Redis-backed distributed sliding-window rate limiter."""

    def __init__(self, manager: RedisConnectionManager, settings: AppSettings) -> None:
        self._manager = manager
        self._settings = settings

    @property
    def fail_closed_scopes(self) -> frozenset[str]:
        return self._settings.fail_closed_scope_set

    @staticmethod
    def build_key(scope: str, identity: str) -> str:
        return f"loanshield:rl:{scope}:{identity}"

    async def check(
        self,
        *,
        scope: str,
        identity: str,
        limit: int,
        window_seconds: int = 60,
    ) -> tuple[bool, int]:
        if not self._settings.redis_enabled or not self._settings.redis_rate_limit_enabled:
            return True, 0

        client = self._manager.get_client()
        if client is None:
            return self._handle_outage(scope, "client_unavailable")

        key = self.build_key(scope, identity)
        now_ms = int(time.time() * 1000)
        window_ms = int(window_seconds * 1000)
        member = f"{now_ms}:{uuid.uuid4().hex}"

        try:
            result = await client.eval(
                _SLIDING_WINDOW_LUA,
                1,
                key,
                str(now_ms),
                str(window_ms),
                str(limit),
                member,
            )
            allowed = bool(int(result[0]))
            retry_after = int(result[1])
            return allowed, retry_after
        except (RedisError, OSError, TimeoutError) as exc:
            return self._handle_outage(scope, type(exc).__name__)

    def _handle_outage(self, scope: str, reason: str) -> tuple[bool, int]:
        if scope in self.fail_closed_scopes:
            logger.error(
                "Redis rate limiter unavailable (%s) on fail-closed scope '%s'; rejecting request.",
                reason,
                scope,
            )
            raise RateLimiterUnavailableError(scope)
        logger.warning(
            "Redis rate limiter unavailable (%s) on fail-open scope '%s'; permitting request.",
            reason,
            scope,
        )
        return True, 0
