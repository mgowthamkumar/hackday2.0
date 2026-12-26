"""Async Google OAuth & Gmail REST API client + MIME/Base64URL parser.

Security & Privacy Guarantees:
  - Uses ONLY read-only scope (``gmail.readonly openid email``).
  - Never logs email bodies, subjects, snippets, sender addresses, or OAuth tokens.
  - Never returns or exposes ``GOOGLE_CLIENT_SECRET`` outside server-side token calls.
  - Pure stdlib MIME, HTML-stripping, RFC 2822 date, and Base64URL decoding.
"""

from __future__ import annotations

import base64
import email.utils
import html
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Optional
from urllib.parse import urlencode, urlparse

import httpx

from backend.app.core.exceptions import ApiError
from backend.app.core.logging import get_app_logger

logger = get_app_logger("loanshield.api.gmail_client")

GOOGLE_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
GMAIL_SCOPES = "https://www.googleapis.com/auth/gmail.readonly openid email"

_URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]]{4,300}", re.IGNORECASE)
_WHITESPACE_RE = re.compile(r"\s+")
_MAX_BODY_CHARS = 12_000
_MAX_URLS = 25


class _TextExtractor(HTMLParser):
    """Strip HTML tags, scripts, and styles safely into readable plain text."""

    _SKIP_TAGS = frozenset({"script", "style", "head", "noscript", "svg"})

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:  # noqa: ARG002
        lower = tag.lower()
        if lower in self._SKIP_TAGS:
            self._skip_depth += 1
        elif lower in {"br", "p", "div", "li", "tr", "h1", "h2", "h3", "h4"}:
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in self._SKIP_TAGS and self._skip_depth > 0:
            self._skip_depth -= 1
        elif lower in {"p", "div", "li", "tr"}:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._parts.append(data)

    def get_text(self) -> str:
        raw = "".join(self._parts)
        lines = [_WHITESPACE_RE.sub(" ", line).strip() for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


@dataclass(frozen=True)
class ParsedGmailMessage:
    gmail_message_id: str
    thread_id: Optional[str]
    sender_name: Optional[str]
    sender_email: Optional[str]
    sender_domain: Optional[str]
    reply_to_domain: Optional[str]
    subject: Optional[str]
    snippet: Optional[str]
    body_text: str
    has_attachments: bool
    received_at: datetime
    urls: list[str] = field(default_factory=list)
    sender_mismatch: bool = False
    auth_results: dict[str, str] = field(default_factory=dict)
    is_unread: bool = False
    attachment_names: list[str] = field(default_factory=list)


def decode_base64url(data: Optional[str]) -> str:
    """Decode Gmail Base64URL payloads into UTF-8 text safely."""
    if not data:
        return ""
    cleaned = data.strip()
    if not cleaned:
        return ""
    padded = cleaned + ("=" * (-len(cleaned) % 4))
    try:
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return ""
    return raw.decode("utf-8", errors="replace")


def strip_html_to_text(raw_html: str) -> str:
    if not raw_html:
        return ""
    parser = _TextExtractor()
    try:
        parser.feed(raw_html)
        parser.close()
        return parser.get_text()
    except Exception:
        return _WHITESPACE_RE.sub(" ", re.sub(r"<[^>]+>", " ", html.unescape(raw_html))).strip()


_AUTH_TOKEN_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.IGNORECASE)


def _parse_auth_results(raw_header: Optional[str]) -> dict[str, str]:
    """Parse SPF, DKIM, and DMARC verdicts from an Authentication-Results header."""
    if not raw_header:
        return {}
    parsed: dict[str, str] = {}
    for mechanism, verdict in _AUTH_TOKEN_RE.findall(raw_header):
        key = mechanism.lower()
        val = verdict.lower()
        if key not in parsed:
            parsed[key] = val
    return parsed


def _extract_body_parts(payload: dict[str, Any]) -> tuple[list[str], list[str], bool, list[str]]:
    """Recursively gather text/plain, text/html fragments, attachment presence and names."""
    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachment_names: list[str] = []
    has_attachments = False

    mime_type = str(payload.get("mimeType") or "").lower()
    filename = str(payload.get("filename") or "").strip()
    body = payload.get("body") or {}
    if filename or body.get("attachmentId"):
        has_attachments = True
        if filename:
            attachment_names.append(filename[:160])

    data = body.get("data")
    if isinstance(data, str) and data.strip() and not filename:
        decoded = decode_base64url(data)
        if decoded:
            if mime_type == "text/plain" or (not mime_type and "<html" not in decoded.lower()):
                plain_parts.append(decoded)
            elif mime_type == "text/html":
                html_parts.append(decoded)

    for child in payload.get("parts") or []:
        if isinstance(child, dict):
            cp, ch, ca, cn = _extract_body_parts(child)
            plain_parts.extend(cp)
            html_parts.extend(ch)
            if ca:
                has_attachments = True
            attachment_names.extend(cn)

    return plain_parts, html_parts, has_attachments, attachment_names[:20]


def _extract_urls(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in _URL_RE.findall(text or ""):
        cleaned = match.rstrip(".,;:!?\"'>")
        lower = cleaned.lower()
        if lower in seen:
            continue
        parsed = urlparse(cleaned)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            seen.add(lower)
            found.append(cleaned[:300])
        if len(found) >= _MAX_URLS:
            break
    return found


def _parse_sender(header_val: Optional[str]) -> tuple[Optional[str], Optional[str], Optional[str]]:
    if not header_val:
        return None, None, None
    name, addr = email.utils.parseaddr(header_val)
    clean_name = name.strip()[:160] or None
    clean_email = addr.strip().lower()[:254] or None
    domain: Optional[str] = None
    if clean_email and "@" in clean_email:
        domain = clean_email.split("@", 1)[1].strip().lower()[:254] or None
    return clean_name, clean_email, domain


def _parse_received_at(raw_msg: dict[str, Any], headers: dict[str, str]) -> datetime:
    internal_ms = raw_msg.get("internalDate")
    if internal_ms is not None:
        try:
            ms_val = int(internal_ms)
            if ms_val > 0:
                return datetime.fromtimestamp(ms_val / 1000.0, tz=timezone.utc)
        except (TypeError, ValueError, OSError):
            pass
    date_hdr = headers.get("date")
    if date_hdr:
        try:
            parsed = email.utils.parsedate_to_datetime(date_hdr)
            if parsed is not None:
                return parsed if parsed.tzinfo is not None else parsed.replace(tzinfo=timezone.utc)
        except (TypeError, ValueError):
            pass
    return datetime.now(timezone.utc)


def parse_gmail_message(raw_msg: dict[str, Any]) -> ParsedGmailMessage:
    """Parse a full Gmail API message JSON payload into normalized metadata & decoded text."""
    msg_id = str(raw_msg.get("id") or "").strip()
    thread_id = str(raw_msg.get("threadId") or "").strip() or None
    payload = raw_msg.get("payload") or {}

    headers: dict[str, str] = {}
    for hdr in payload.get("headers") or []:
        if isinstance(hdr, dict) and hdr.get("name") and hdr.get("value") is not None:
            key = str(hdr["name"]).strip().lower()
            if key not in headers:
                headers[key] = str(hdr["value"]).strip()

    sender_name, sender_email, sender_domain = _parse_sender(headers.get("from"))
    _, _, reply_to_domain = _parse_sender(headers.get("reply-to"))
    subject = headers.get("subject")
    if subject is not None:
        subject = _WHITESPACE_RE.sub(" ", subject).strip()[:300] or None

    raw_snippet = raw_msg.get("snippet")
    snippet = (
        _WHITESPACE_RE.sub(" ", html.unescape(str(raw_snippet))).strip()[:400]
        if raw_snippet
        else None
    )

    plain_parts, html_parts, has_attachments, attachment_names = _extract_body_parts(payload)
    body_text = "\n\n".join(p.strip() for p in plain_parts if p.strip())
    if not body_text and html_parts:
        body_text = strip_html_to_text("\n".join(html_parts))
    if not body_text and snippet:
        body_text = snippet
    body_text = body_text[:_MAX_BODY_CHARS]

    html_urls = _extract_urls(" ".join(html_parts)) if html_parts else []
    text_urls = _extract_urls(f"{subject or ''}\n{body_text}")
    urls: list[str] = []
    seen_urls: set[str] = set()
    for u in [*text_urls, *html_urls]:
        low = u.lower()
        if low not in seen_urls:
            seen_urls.add(low)
            urls.append(u)
        if len(urls) >= _MAX_URLS:
            break

    sender_mismatch = bool(
        sender_domain
        and reply_to_domain
        and sender_domain != reply_to_domain
        and not reply_to_domain.endswith(f".{sender_domain}")
        and not sender_domain.endswith(f".{reply_to_domain}")
    )

    label_ids = raw_msg.get("labelIds") or []
    is_unread = any(str(lbl).upper() == "UNREAD" for lbl in label_ids) if isinstance(label_ids, list) else False
    auth_results = _parse_auth_results(headers.get("authentication-results"))

    return ParsedGmailMessage(
        gmail_message_id=msg_id,
        thread_id=thread_id,
        sender_name=sender_name,
        sender_email=sender_email,
        sender_domain=sender_domain,
        reply_to_domain=reply_to_domain,
        subject=subject,
        snippet=snippet,
        body_text=body_text,
        has_attachments=has_attachments,
        received_at=_parse_received_at(raw_msg, headers),
        urls=urls,
        sender_mismatch=sender_mismatch,
        auth_results=auth_results,
        is_unread=is_unread,
        attachment_names=attachment_names,
    )


class GmailApiClient:
    """Async Google OAuth & Gmail API REST client using backend-only credentials."""

    def __init__(
        self,
        *,
        client_id: Optional[str],
        client_secret: Optional[str],
        timeout_seconds: float = 15.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self._client_id = (client_id or "").strip()
        self._client_secret = (client_secret or "").strip()
        self._timeout = httpx.Timeout(timeout_seconds)
        self._transport = transport

    @property
    def is_configured(self) -> bool:
        return bool(self._client_id and self._client_secret)

    def _require_configured(self) -> None:
        if not self.is_configured:
            raise ApiError(
                "Google OAuth credentials are not configured on the backend (GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET).",
                code="gmail_oauth_unconfigured",
                status_code=503,
            )

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=self._timeout, transport=self._transport)

    def build_authorize_url(
        self,
        *,
        redirect_uri: str,
        state: str,
        code_challenge: str,
    ) -> str:
        self._require_configured()
        params = urlencode(
            {
                "client_id": self._client_id,
                "redirect_uri": redirect_uri,
                "response_type": "code",
                "scope": GMAIL_SCOPES,
                "access_type": "offline",
                "include_granted_scopes": "true",
                "prompt": "consent",
                "state": state,
                "code_challenge": code_challenge,
                "code_challenge_method": "S256",
            }
        )
        return f"{GOOGLE_AUTHORIZE_URL}?{params}"

    async def exchange_code(
        self,
        *,
        code: str,
        code_verifier: str,
        redirect_uri: str,
    ) -> dict[str, Any]:
        self._require_configured()
        try:
            async with self._client() as client:
                res = await client.post(
                    GOOGLE_TOKEN_URL,
                    data={
                        "client_id": self._client_id,
                        "client_secret": self._client_secret,
                        "code": code,
                        "code_verifier": code_verifier,
                        "grant_type": "authorization_code",
                        "redirect_uri": redirect_uri,
                    },
                )
        except httpx.TimeoutException as exc:
            raise ApiError("Google OAuth token exchange timed out.", code="gmail_timeout", status_code=504) from exc
        except httpx.RequestError as exc:
            logger.warning("Google token exchange request error: %s", type(exc).__name__)
            raise ApiError("Could not reach Google OAuth.", code="gmail_unavailable", status_code=503) from exc

        if res.status_code >= 400:
            raise ApiError(
                "Google OAuth authorization failed. Please reconnect Gmail.",
                code="gmail_oauth_failed",
                status_code=401,
            )
        data = res.json()
        if not isinstance(data, dict) or not data.get("access_token"):
            raise ApiError("Google OAuth did not return an access token.", code="gmail_oauth_failed", status_code=401)
        return data

    async def refresh_access_token(self, refresh_token: str) -> dict[str, Any]:
        self._require_configured()
        try:
            async with self._client() as client:
                res = await client.post(
                    GOOGLE_TOKEN_URL,
                    data={
                        "client_id": self._client_id,
                        "client_secret": self._client_secret,
                        "refresh_token": refresh_token,
                        "grant_type": "refresh_token",
                    },
                )
        except httpx.TimeoutException as exc:
            raise ApiError("Gmail token refresh timed out.", code="gmail_timeout", status_code=504) from exc
        except httpx.RequestError as exc:
            logger.warning("Gmail token refresh request error: %s", type(exc).__name__)
            raise ApiError("Could not reach Google OAuth.", code="gmail_unavailable", status_code=503) from exc

        if res.status_code in {400, 401, 403}:
            raise ApiError(
                "Gmail permission expired or was revoked. Please reconnect Gmail.",
                code="gmail_auth_expired",
                status_code=401,
            )
        if res.status_code >= 500:
            raise ApiError("Google OAuth returned a server error.", code="gmail_unavailable", status_code=502)
        data = res.json()
        if not isinstance(data, dict) or not data.get("access_token"):
            raise ApiError("Gmail token refresh returned no access token.", code="gmail_auth_expired", status_code=401)
        return data

    async def revoke_token(self, token: str) -> None:
        if not token:
            return
        try:
            async with self._client() as client:
                await client.post(GOOGLE_REVOKE_URL, params={"token": token})
        except httpx.RequestError:
            # Best-effort revocation; local deletion still proceeds.
            pass

    async def get_profile_email(self, access_token: str) -> Optional[str]:
        try:
            async with self._client() as client:
                res = await client.get(
                    f"{GMAIL_API_BASE}/profile",
                    headers={"Authorization": f"Bearer {access_token}"},
                )
        except httpx.RequestError as exc:
            logger.warning("Gmail profile lookup failed: %s", type(exc).__name__)
            return None
        if res.status_code != 200:
            return None
        data = res.json()
        addr = str(data.get("emailAddress") or "").strip().lower()
        return addr[:254] if addr and "@" in addr else None

    async def list_message_ids(
        self,
        access_token: str,
        *,
        max_results: int = 500,
        page_token: Optional[str] = None,
        label_ids: Optional[tuple[str, ...]] = ("INBOX",),
        q: Optional[str] = None,
    ) -> tuple[list[str], Optional[str]]:
        """List one page of Gmail message IDs (supports Gmail API max page size 500)."""
        params: list[tuple[str, str]] = [("maxResults", str(max(1, min(500, max_results))))]
        if label_ids:
            for lbl in label_ids:
                params.append(("labelIds", lbl))
        if q:
            params.append(("q", q))
        if page_token:
            params.append(("pageToken", page_token))

        try:
            async with self._client() as client:
                res = await client.get(
                    f"{GMAIL_API_BASE}/messages",
                    params=params,
                    headers={"Authorization": f"Bearer {access_token}"},
                )
        except httpx.TimeoutException as exc:
            raise ApiError("Gmail message list request timed out.", code="gmail_timeout", status_code=504) from exc
        except httpx.RequestError as exc:
            logger.warning("Gmail list request error: %s", type(exc).__name__)
            raise ApiError("Unable to reach Gmail API.", code="gmail_unavailable", status_code=503) from exc

        if res.status_code in {401, 403}:
            raise ApiError(
                "Gmail access was denied or expired. Please reconnect Gmail.",
                code="gmail_auth_expired",
                status_code=401,
            )
        if res.status_code == 429:
            raise ApiError(
                "Gmail API rate limit reached. Please wait a moment and try again.",
                code="gmail_rate_limited",
                status_code=429,
            )
        if res.status_code >= 400:
            raise ApiError("Gmail API rejected the request.", code="gmail_api_error", status_code=502)

        data = res.json()
        raw_msgs = data.get("messages") or []
        ids = [str(m["id"]).strip() for m in raw_msgs if isinstance(m, dict) and m.get("id")]
        next_tok = str(data["nextPageToken"]).strip() if data.get("nextPageToken") else None
        return ids, next_tok

    async def list_all_message_ids(
        self,
        access_token: str,
        *,
        page_size: int = 500,
        max_pages: int = 50,
        label_ids: Optional[tuple[str, ...]] = None,
        q: Optional[str] = None,
    ) -> tuple[list[str], int, bool]:
        """Paginate through ALL available Gmail message IDs until nextPageToken is exhausted.

        When ``label_ids`` is ``None`` (default), Gmail returns Inbox, Sent, Archived, and other
        authorized folders/labels (excluding Spam/Trash unless ``includeSpamTrash=true``).
        Returns ``(deduped_ids, pages_fetched, truncated)``.
        """
        collected: list[str] = []
        seen: set[str] = set()
        page_token: Optional[str] = None
        pages_fetched = 0
        truncated = False
        safe_page_size = max(1, min(500, page_size))

        while pages_fetched < max(1, max_pages):
            batch, next_tok = await self.list_message_ids(
                access_token,
                max_results=safe_page_size,
                page_token=page_token,
                label_ids=label_ids,
                q=q,
            )
            pages_fetched += 1
            for gm_id in batch:
                if gm_id not in seen:
                    seen.add(gm_id)
                    collected.append(gm_id)
            if not next_tok or not batch:
                page_token = None
                break
            page_token = next_tok
        else:
            if page_token:
                truncated = True

        return collected, pages_fetched, truncated

    async def get_message_full(self, access_token: str, message_id: str) -> ParsedGmailMessage:
        try:
            async with self._client() as client:
                res = await client.get(
                    f"{GMAIL_API_BASE}/messages/{message_id}",
                    params={"format": "full"},
                    headers={"Authorization": f"Bearer {access_token}"},
                )
        except httpx.TimeoutException as exc:
            raise ApiError("Gmail message fetch timed out.", code="gmail_timeout", status_code=504) from exc
        except httpx.RequestError as exc:
            logger.warning("Gmail fetch request error: %s", type(exc).__name__)
            raise ApiError("Unable to reach Gmail API.", code="gmail_unavailable", status_code=503) from exc

        if res.status_code in {401, 403}:
            raise ApiError(
                "Gmail access was denied or expired. Please reconnect Gmail.",
                code="gmail_auth_expired",
                status_code=401,
            )
        if res.status_code == 404:
            raise ApiError("Gmail message no longer exists.", code="gmail_message_not_found", status_code=404)
        if res.status_code >= 400:
            raise ApiError("Failed to fetch Gmail message.", code="gmail_api_error", status_code=502)

        return parse_gmail_message(res.json())
