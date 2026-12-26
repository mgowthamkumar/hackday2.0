"""Server-side AES-256-GCM envelope encryption helper (zero ML dependencies).

Used by both ``RealMessagesService`` and ``GmailService`` so encryption keys
come solely from ``LOANSHIELD_MESSAGE_ENCRYPTION_KEY`` (never stored in DB).
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import threading
from typing import Optional
from uuid import UUID

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from backend.supabase_core.exceptions import ConfigurationError

logger = logging.getLogger("loanshield.api.crypto")


class MessageCryptoBox:
    """Server-side AES-256-GCM envelope encryption for opt-in bodies and OAuth tokens."""

    _ENV_VAR = "LOANSHIELD_MESSAGE_ENCRYPTION_KEY"
    _PREFIX = "enc:v1:"

    def __init__(
        self,
        *,
        raw_key: Optional[bytes] = None,
        key_id: str = "env-v1",
        environment: str = "development",
    ) -> None:
        self._environment = environment.strip().lower()
        self._key_id = key_id
        self._lock = threading.Lock()
        self._ephemeral_key: Optional[bytes] = None
        self._configured_key: Optional[bytes] = raw_key

    def _resolve_key(self) -> bytes:
        if self._configured_key is not None:
            return self._configured_key
        env_secret = os.getenv(self._ENV_VAR, "").strip()
        if env_secret:
            try:
                decoded = base64.urlsafe_b64decode(env_secret.encode("ascii") + b"==")
                if len(decoded) == 32:
                    return decoded
            except Exception:
                pass
            return hashlib.sha256(env_secret.encode("utf-8")).digest()

        if self._environment == "production":
            raise ConfigurationError(
                "Server-side LOANSHIELD_MESSAGE_ENCRYPTION_KEY is required in production before storing encrypted content.",
                code="encryption_key_missing",
            )
        with self._lock:
            if self._ephemeral_key is None:
                self._ephemeral_key = AESGCM.generate_key(bit_length=256)
            return self._ephemeral_key

    @property
    def key_id(self) -> str:
        return self._key_id

    def encrypt(self, plaintext: str, *, user_id: UUID, message_id: UUID) -> str:
        key = self._resolve_key()
        aes = AESGCM(key)
        nonce = os.urandom(12)
        aad = f"{user_id}:{message_id}".encode("utf-8")
        ct = aes.encrypt(nonce, plaintext.encode("utf-8"), aad)
        packed = base64.urlsafe_b64encode(nonce + ct).decode("ascii")
        return f"{self._PREFIX}{packed}"

    def decrypt(self, token: str, *, user_id: UUID, message_id: UUID) -> Optional[str]:
        if not token or not token.startswith(self._PREFIX):
            return None
        try:
            raw = base64.urlsafe_b64decode(token[len(self._PREFIX) :].encode("ascii"))
            if len(raw) <= 13:
                return None
            nonce, ct = raw[:12], raw[12:]
            aes = AESGCM(self._resolve_key())
            aad = f"{user_id}:{message_id}".encode("utf-8")
            plain_bytes = aes.decrypt(nonce, ct, aad)
            return plain_bytes.decode("utf-8")
        except (InvalidTag, ValueError, ConfigurationError):
            logger.warning("Encrypted content could not be decrypted for id=%s.", message_id)
            return None
