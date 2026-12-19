"""Production-ready URL and phishing detection engine for LoanShield AI.

Operates 100% locally via structural parsing, IDN/homograph checks, financial
brand impersonation analysis, shortener detection, keyword heuristics, and
explainable scoring—never visiting, resolving, or executing extracted URLs.
Includes an optional, SSRF-hardened threat-intelligence provider interface.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import os
import re
import threading
import time
import unicodedata
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from typing import Any, Dict, List, Literal, Optional, Protocol, Sequence, Set, Tuple
from urllib.parse import unquote, urlsplit

logger = logging.getLogger("loanshield.url_security")

UrlSeverity = Literal["low", "medium", "high", "critical"]
UrlRiskCategory = Literal["Low", "Medium", "High", "Critical"]

UNSAFE_SCHEMES: Set[str] = {
    "javascript",
    "data",
    "vbscript",
    "file",
    "blob",
    "about",
    "ftp",
    "intent",
}

ALLOWED_WEB_SCHEMES: Set[str] = {"http", "https"}

DEFAULT_URL_SHORTENERS: Set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "rebrand.ly",
    "bl.ink",
    "lnkd.in",
    "short.gy",
    "v.gd",
}

DEFAULT_SUSPICIOUS_TLDS: Set[str] = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "zip",
    "mov",
    "top",
    "xyz",
    "work",
    "cam",
    "loan",
    "click",
    "link",
    "country",
    "kim",
    "host",
    "cyou",
    "sbs",
    "cfd",
    "buzz",
    "icu",
    "rest",
}

DEFAULT_SUSPICIOUS_SUBDOMAINS: Set[str] = {
    "login",
    "signin",
    "secure",
    "verify",
    "verification",
    "account",
    "update",
    "kyc",
    "claim",
    "confirm",
    "auth",
    "banking",
    "reward",
    "support-kyc",
}

REDIRECT_PARAM_NAMES: Set[str] = {
    "redirect",
    "redirect_uri",
    "redirect_url",
    "next",
    "url",
    "return",
    "return_url",
    "returnurl",
    "goto",
    "dest",
    "destination",
    "continue",
    "target",
    "redir",
}

DEFAULT_PROTECTED_BRANDS: Dict[str, Set[str]] = {
    "hdfc": {"hdfcbank.com", "hdfcbank.net", "hdfc.com"},
    "hdfcbank": {"hdfcbank.com", "hdfcbank.net"},
    "sbi": {"sbi.co.in", "onlinesbi.sbi", "statebankofindia.com", "sbi.bank.in"},
    "statebank": {"sbi.co.in", "onlinesbi.sbi", "statebankofindia.com"},
    "icici": {"icicibank.com", "icici.com"},
    "icicibank": {"icicibank.com"},
    "axisbank": {"axisbank.com"},
    "kotak": {"kotak.com", "kotakbank.com"},
    "pnbindia": {"pnbindia.in"},
    "canarabank": {"canarabank.com"},
    "bankofbaroda": {"bankofbaroda.in"},
    "indusind": {"indusind.com"},
    "yesbank": {"yesbank.in"},
    "paytm": {"paytm.com", "paytmbank.com"},
    "phonepe": {"phonepe.com"},
    "googlepay": {"pay.google.com", "google.com"},
    "gpay": {"pay.google.com", "google.com"},
    "bhimupi": {"bhimupi.org.in"},
    "npci": {"npci.org.in"},
    "paypal": {"paypal.com"},
    "razorpay": {"razorpay.com"},
    "rbi": {"rbi.org.in"},
    "uidai": {"uidai.gov.in"},
    "incometax": {"incometax.gov.in", "incometaxindia.gov.in"},
    "digilocker": {"digilocker.gov.in"},
}

DEFAULT_WEIGHTS: Dict[str, int] = {
    "UNSAFE_URL_SCHEME": 95,
    "IP_ADDRESS_HOST": 40,
    "EMBEDDED_CREDENTIALS": 40,
    "UNICODE_HOMOGRAPH": 40,
    "IDNA_PUNYCODE": 25,
    "BRAND_IMPERSONATION": 35,
    "BRAND_TYPOSQUATTING": 35,
    "URL_SHORTENER": 30,
    "SUSPICIOUS_REDIRECT_PARAM": 25,
    "SUSPICIOUS_SUBDOMAIN": 20,
    "SUSPICIOUS_TLD": 20,
    "HTTP_INSECURE": 20,
    "UNUSUAL_PORT": 20,
    "MALFORMED_URL_ENCODING": 20,
    "EXCESSIVE_HYPHENS": 15,
    "EXCESSIVE_URL_LENGTH": 15,
    "EXCESSIVE_DOMAIN_LENGTH": 15,
    "MANY_SUBDOMAINS": 15,
    "EXCESSIVE_SPECIAL_CHARS": 10,
    "SUSPICIOUS_PATH_KEYWORDS": 15,
    "THREAT_INTEL_FLAGGED": 50,
    "PHISHING_URGENCY_CREDENTIAL_COMBO": 25,
    "PHISHING_KEYWORD_SINGLE": 10,
}

# Confusable Latin lookalike substitutions (Cyrillic/Greek/digits)
_CONFUSABLE_CHAR_MAP: Dict[str, str] = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "і": "i", "у": "y", "х": "x", "к": "k",
    "α": "a", "ε": "e", "ο": "o", "ρ": "p", "ι": "i", "ν": "v",
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
}

_SECOND_LEVEL_TLDS: Set[str] = {"co", "com", "org", "net", "gov", "ac", "edu", "in"}

# Matches explicit HTTP/HTTPS, www., explicit IPv4/IPv6 URLs, or domains with known TLDs.
_KNOWN_EXTRACT_TLDS = (
    "com|org|net|edu|gov|in|co\\.in|org\\.in|gov\\.in|ac\\.in|io|co|me|ly|ai|app|dev|"
    "info|biz|online|site|shop|live|club|tk|ml|ga|cf|gq|zip|mov|top|xyz|work|cam|"
    "loan|click|link|country|kim|host|cyou|sbs|cfd|buzz|icu|rest|sbi"
)
_URL_EXTRACT_RE = re.compile(
    rf"(?:"
    rf"(?:https?|javascript|data|vbscript|file|ftp):[^\s<>\"']+"
    rf"|www\.[^\s<>\"']+"
    rf"|(?<![\w.@/])(?:\d{{1,3}}\.){{3}}\d{{1,3}}(?::\d{{1,5}})?(?:/[^\s<>\"']*)?"
    rf"|(?<![\w.@/])(?:[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.)+(?:{_KNOWN_EXTRACT_TLDS})(?::\d{{1,5}})?(?:/[^\s<>\"']*)?"
    rf")",
    re.IGNORECASE,
)

_MALFORMED_PCT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")
_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_INVISIBLE_URL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\u200b-\u200f\ufeff]")

# Bilingual phishing keyword rule groups (English + Tamil + Tanglish)
PHISHING_KEYWORD_GROUPS: Dict[str, List[re.Pattern[str]]] = {
    "urgency_threat": [
        re.compile(r"\b(account\s+(?:blocked|suspended|freeze|frozen|deactivated)|verify\s+immediately|click\s+immediately|urgent\s+action|suspended\s+within|24\s*hours?)\b", re.I),
        re.compile(r"(கணக்கு\s*தடை|கணக்கு\s*முடக்க|உடனே\s*சரிபார்|உடனடியாக)"),
        re.compile(r"\b(account\s*block\s*aagum|udane\s*click|ippove\s*verify)\b", re.I),
    ],
    "kyc_identity": [
        re.compile(r"\b(kyc\s+(?:expired|update|pending|verify|verification)|update\s+(?:pan|aadhaar|aadhar|kyc)|verify\s+your\s+account|verify\s+banking\s+details)\b", re.I),
        re.compile(r"(ஆதார்|பான்\s*கார்டு|வங்கி\s*விவரங்களை\s*உறுதிப்படுத்து|கேஒய்சி)"),
        re.compile(r"\b(kyc\s*pannunga|pan\s*update\s*pannu)\b", re.I),
    ],
    "otp_credentials": [
        re.compile(r"\b(confirm\s+otp|share\s+otp|enter\s+otp|verify\s+otp|upi\s*pin|atm\s*pin|mpin|cvv|banking\s+password|login\s+pin)\b", re.I),
        re.compile(r"(ஓடிபி|பின்\s*எண்|கடவுச்சொல்\s*உள்ளிடு)"),
        re.compile(r"\b(otp\s*share|otp\s*sollunga|otp\s*anuppunga)\b", re.I),
    ],
    "financial_lure": [
        re.compile(r"\b(claim\s+your\s+reward|receive\s+cashback|urgent\s+payment|loan\s+approval\s+fee|processing\s+fee|release\s+charge)\b", re.I),
        re.compile(r"(பரிசு\s*பெற|கேஷ்பேக்|செயல்பாட்டு\s*கட்டணம்|முன்பணம்)"),
    ],
}


class UrlValidationError(ValueError):
    """Base validation error for malformed or disallowed URLs."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class InvalidUrlError(UrlValidationError):
    """Raised when input cannot be parsed as a valid URL."""


class UnsafeUrlSchemeError(UrlValidationError):
    """Raised when a URL uses a dangerous scheme such as javascript:, data:, or file:."""


@dataclass(frozen=True)
class IndicatorReason:
    code: str
    message: str
    severity: UrlSeverity
    category: str
    weight: int


@dataclass(frozen=True)
class ShortenerResult:
    detected: bool
    shortener_domain: Optional[str] = None


@dataclass(frozen=True)
class ReputationResult:
    status: Literal["clean", "malicious", "suspicious", "unavailable"]
    provider: str
    detail: Optional[str] = None
    cached: bool = False


@dataclass(frozen=True)
class NormalizedUrlInfo:
    raw_input: str
    normalized_url: str
    scheme: str
    host: str
    display_host: str
    effective_domain: str
    tld: str
    port: Optional[int]
    path: str
    query: str
    has_credentials: bool
    subdomain_count: int
    subdomains: List[str]
    is_ip_address: bool
    is_punycode: bool
    has_unicode_host: bool
    has_malformed_encoding: bool


@dataclass(frozen=True)
class RiskAssessment:
    risk_score: int
    risk_level: UrlRiskCategory
    score_type: str = "heuristic_indicator_score"


@dataclass
class UrlAnalysisResult:
    raw_url: str
    normalized_url: str
    status: Literal["ok", "invalid_url", "unsafe_scheme"]
    risk_score: int
    risk_level: UrlRiskCategory
    score_type: str
    domain_info: Optional[Dict[str, Any]]
    indicators: List[Dict[str, Any]]
    reputation: Dict[str, Any]
    recommendations: List[str]


class ThreatIntelligenceProvider(Protocol):
    """Optional threat-intelligence lookup interface (core engine works offline without it)."""

    name: str

    def lookup_domain(self, domain: str) -> ReputationResult:
        ...


class NoOpThreatIntelligenceProvider:
    """Default offline reputation provider that never fabricates external reputation."""

    name = "local-offline-only"

    def lookup_domain(self, domain: str) -> ReputationResult:
        return ReputationResult(
            status="unavailable",
            provider=self.name,
            detail="External reputation lookup disabled; local structural analysis active.",
            cached=False,
        )


def _is_blocked_private_host(hostname: str) -> bool:
    """Prevent SSRF to loopback, link-local, or private network addresses."""
    host = hostname.strip("[]").lower()
    if host in {"localhost", "ip6-localhost"} or host.endswith(".local"):
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


class SafeHttpThreatIntelligenceProvider:
    """SSRF-protected, cached, timeout-bounded optional HTTP JSON threat intel adapter."""

    def __init__(
        self,
        *,
        endpoint_url: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout_sec: float = 2.0,
        cache_ttl_sec: int = 300,
        max_response_bytes: int = 65536,
    ) -> None:
        self.name = "configurable-http-threat-intel"
        self.endpoint_url = (endpoint_url or os.getenv("LOANSHIELD_THREAT_INTEL_URL") or "").strip()
        self._api_key = (api_key or os.getenv("LOANSHIELD_THREAT_INTEL_KEY") or "").strip()
        self.timeout_sec = timeout_sec
        self.cache_ttl_sec = cache_ttl_sec
        self.max_response_bytes = max_response_bytes
        self._cache: Dict[str, Tuple[float, ReputationResult]] = {}
        self._lock = threading.Lock()

    def lookup_domain(self, domain: str) -> ReputationResult:
        if not self.endpoint_url:
            return ReputationResult(
                status="unavailable",
                provider=self.name,
                detail="No external threat-intelligence endpoint configured.",
            )

        now = time.monotonic()
        with self._lock:
            cached_entry = self._cache.get(domain)
            if cached_entry and (now - cached_entry[0]) < self.cache_ttl_sec:
                res = cached_entry[1]
                return ReputationResult(
                    status=res.status,
                    provider=res.provider,
                    detail=res.detail,
                    cached=True,
                )

        parsed = urlsplit(self.endpoint_url)
        if parsed.scheme.lower() != "https" or not parsed.hostname or _is_blocked_private_host(parsed.hostname):
            return ReputationResult(
                status="unavailable",
                provider=self.name,
                detail="Threat-intelligence endpoint blocked by SSRF security policy.",
            )

        try:
            import httpx

            headers = {"Accept": "application/json"}
            if self._api_key:
                headers["Authorization"] = f"Bearer {self._api_key}"

            with httpx.Client(
                timeout=self.timeout_sec,
                follow_redirects=False,
            ) as client:
                resp = client.get(self.endpoint_url, params={"domain": domain}, headers=headers)
                if resp.status_code != 200 or len(resp.content) > self.max_response_bytes:
                    return ReputationResult(
                        status="unavailable",
                        provider=self.name,
                        detail="External threat-intelligence service returned an unusable response.",
                    )
                data = resp.json()
        except Exception:
            return ReputationResult(
                status="unavailable",
                provider=self.name,
                detail="External threat-intelligence service unavailable or timed out.",
            )

        raw_verdict = str(data.get("status", "unavailable")).lower()
        verdict: Literal["clean", "malicious", "suspicious", "unavailable"] = (
            raw_verdict if raw_verdict in {"clean", "malicious", "suspicious"} else "unavailable"
        )
        result = ReputationResult(
            status=verdict,
            provider=self.name,
            detail=str(data.get("detail") or f"External reputation status: {verdict}"),
            cached=False,
        )
        with self._lock:
            self._cache[domain] = (now, result)
        return result


def _strip_trailing_url_punctuation(candidate: str) -> str:
    """Trim sentence-ending punctuation without breaking balanced parentheses or queries."""
    s = candidate.strip()
    while s and s[-1] in ".,;:!?\"'<>[]":
        s = s[:-1]
    while s.endswith(")") and s.count("(") < s.count(")"):
        s = s[:-1]
    return s


def extract_urls(text: Optional[str]) -> List[str]:
    """Safely extract unique HTTP/HTTPS/protocol-less/unsafe-scheme URLs from SMS text."""
    if not text or not isinstance(text, str):
        return []
    cleaned = _INVISIBLE_URL_CHARS_RE.sub("", text)
    seen: Set[str] = set()
    extracted: List[str] = []
    for match in _URL_EXTRACT_RE.finditer(cleaned):
        item = _strip_trailing_url_punctuation(match.group(0))
        if not item:
            continue
        if item not in seen:
            seen.add(item)
            extracted.append(item)
    return extracted


def _compute_effective_domain(host: str) -> str:
    clean_host = host.strip("[]").lower().rstrip(".")
    try:
        ipaddress.ip_address(clean_host)
        return clean_host
    except ValueError:
        pass
    labels = [lbl for lbl in clean_host.split(".") if lbl]
    if len(labels) <= 2:
        return ".".join(labels)
    if len(labels) >= 3 and labels[-2] in _SECOND_LEVEL_TLDS:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _detect_unicode_host_tricks(raw_host: str) -> Tuple[bool, bool, str, str]:
    """Detect Punycode labels and non-ASCII Unicode in hostname and return ASCII + decoded display forms."""
    has_unicode = any(ord(ch) > 127 for ch in raw_host)
    ascii_host = raw_host
    display_host = raw_host.lower()
    is_punycode = "xn--" in raw_host.lower()
    if has_unicode:
        try:
            ascii_host = raw_host.encode("idna").decode("ascii").lower()
            if "xn--" in ascii_host:
                is_punycode = True
        except UnicodeError:
            ascii_host = raw_host.lower()
    else:
        ascii_host = raw_host.lower()
        if is_punycode:
            try:
                display_host = ascii_host.encode("ascii").decode("idna").lower()
            except UnicodeError:
                display_host = ascii_host
    return is_punycode, has_unicode, ascii_host, display_host


def _is_ip_hostname(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        pass
    # Detect integer/hex obfuscated IPv4 literals (e.g. 2130706433 or 0x7f000001)
    if re.fullmatch(r"0x[0-9a-f]{8}", clean, re.I) or re.fullmatch(r"\d{8,10}", clean):
        return True
    return False


def normalize_url(raw_url: Optional[str]) -> NormalizedUrlInfo:
    """Validate and safely normalize an untrusted URL without performing any network I/O."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise InvalidUrlError("INVALID_URL", "URL must be a non-empty string.")

    cleaned = _INVISIBLE_URL_CHARS_RE.sub("", raw_url).strip()
    if any(ch.isspace() for ch in cleaned):
        raise InvalidUrlError("INVALID_URL", "URL contains unexpected whitespace.")

    scheme_match = _SCHEME_PREFIX_RE.match(cleaned)
    if scheme_match:
        declared_scheme = scheme_match.group(1).lower()
        if declared_scheme in UNSAFE_SCHEMES:
            raise UnsafeUrlSchemeError(
                "UNSAFE_URL_SCHEME",
                f"Disallowed or dangerous URL scheme '{declared_scheme}:' rejected.",
            )
        if declared_scheme not in ALLOWED_WEB_SCHEMES:
            raise InvalidUrlError(
                "UNSUPPORTED_SCHEME",
                f"Unsupported URL scheme '{declared_scheme}:'.",
            )
        candidate = cleaned
    else:
        candidate = f"http://{cleaned}"

    has_malformed_encoding = bool(_MALFORMED_PCT_RE.search(candidate))
    try:
        parsed = urlsplit(candidate)
        port = parsed.port
    except ValueError as exc:
        raise InvalidUrlError("INVALID_URL", "Malformed URL structure or port.") from exc

    scheme = parsed.scheme.lower()
    raw_host = parsed.hostname
    if not raw_host:
        raise InvalidUrlError("INVALID_URL", "URL does not contain a valid hostname.")

    is_punycode, has_unicode_host, host, display_host = _detect_unicode_host_tricks(raw_host)
    is_ip = _is_ip_hostname(host)

    if not is_ip and "." not in host and host != "localhost":
        raise InvalidUrlError("INVALID_URL", "Hostname must include a domain suffix or valid IP.")

    eff_domain = _compute_effective_domain(host)
    labels = [lbl for lbl in host.split(".") if lbl]
    tld = "" if is_ip else (labels[-1] if labels else "")
    eff_label_count = len(eff_domain.split(".")) if not is_ip else len(labels)
    subdomains = [] if is_ip else labels[: max(0, len(labels) - eff_label_count)]

    has_credentials = bool(parsed.username or parsed.password or "@" in (parsed.netloc or ""))
    path = parsed.path or "/"
    query = parsed.query or ""

    normalized_url = f"{scheme}://{host}{f':{port}' if port else ''}{path}{f'?{query}' if query else ''}"

    return NormalizedUrlInfo(
        raw_input=raw_url.strip(),
        normalized_url=normalized_url,
        scheme=scheme,
        host=host,
        display_host=display_host,
        effective_domain=eff_domain,
        tld=tld,
        port=port,
        path=path,
        query=query,
        has_credentials=has_credentials,
        subdomain_count=len(subdomains),
        subdomains=subdomains,
        is_ip_address=is_ip,
        is_punycode=is_punycode,
        has_unicode_host=has_unicode_host,
        has_malformed_encoding=has_malformed_encoding,
    )


def _skeleton_text(value: str) -> str:
    """Normalize confusable Unicode and digit substitutions into an ASCII skeleton."""
    nfkc = unicodedata.normalize("NFKC", value.lower())
    out_chars: List[str] = []
    for ch in nfkc:
        out_chars.append(_CONFUSABLE_CHAR_MAP.get(ch, ch))
    joined = "".join(out_chars).replace("rn", "m").replace("vv", "w")
    return re.sub(r"[^a-z0-9]", "", joined)


def detect_shortener(
    domain: str,
    *,
    shorteners: Set[str] = DEFAULT_URL_SHORTENERS,
) -> ShortenerResult:
    """Check whether a domain belongs to a known URL shortening service."""
    clean = domain.lower().strip().lstrip("www.")
    for shortener in shorteners:
        if clean == shortener or clean.endswith(f".{shortener}"):
            return ShortenerResult(detected=True, shortener_domain=shortener)
    return ShortenerResult(detected=False, shortener_domain=None)


def detect_brand_impersonation(
    host: str,
    effective_domain: str,
    *,
    display_host: Optional[str] = None,
    protected_brands: Dict[str, Set[str]] = DEFAULT_PROTECTED_BRANDS,
) -> Tuple[bool, List[IndicatorReason]]:
    """Detect brand embedding, subdomain misuse, or typosquatting against protected brands."""
    reasons: List[IndicatorReason] = []
    target_host = (display_host or host).lower().removeprefix("www.")
    clean_eff = _compute_effective_domain(target_host).removeprefix("www.")

    # Check if effective domain is genuinely one of the protected official domains
    for brand, official_domains in protected_brands.items():
        if clean_eff in official_domains:
            return True, []

    host_skeleton = _skeleton_text(target_host)
    eff_primary_label = clean_eff.split(".")[0] if clean_eff else ""
    eff_skeleton = _skeleton_text(eff_primary_label)

    for brand, official_domains in protected_brands.items():
        if brand in target_host:
            reasons.append(
                IndicatorReason(
                    code="BRAND_IMPERSONATION",
                    message=(
                        f"Domain embeds protected financial brand '{brand}', but '{clean_eff}' "
                        f"is not an official domain ({', '.join(sorted(official_domains))})."
                    ),
                    severity="high",
                    category="impersonation",
                    weight=DEFAULT_WEIGHTS["BRAND_IMPERSONATION"],
                )
            )
            return False, reasons

        # Check character substitution / typosquatting on effective label or subdomains
        ratio = SequenceMatcher(None, eff_skeleton, brand).ratio()
        if brand in host_skeleton or (len(brand) >= 4 and ratio >= 0.80 and eff_skeleton != brand):
            reasons.append(
                IndicatorReason(
                    code="BRAND_TYPOSQUATTING",
                    message=(
                        f"Domain resembles protected brand '{brand}' via lookalike characters or "
                        f"spelling variation ('{clean_eff}')."
                    ),
                    severity="high",
                    category="impersonation",
                    weight=DEFAULT_WEIGHTS["BRAND_TYPOSQUATTING"],
                )
            )
            return False, reasons

    return False, reasons


def analyze_domain(
    info: NormalizedUrlInfo,
    *,
    shorteners: Set[str] = DEFAULT_URL_SHORTENERS,
    suspicious_tlds: Set[str] = DEFAULT_SUSPICIOUS_TLDS,
    protected_brands: Dict[str, Set[str]] = DEFAULT_PROTECTED_BRANDS,
) -> Tuple[bool, List[IndicatorReason]]:
    """Inspect hostname, TLD, shorteners, homographs, subdomains, and brand impersonation."""
    reasons: List[IndicatorReason] = []
    shortener = detect_shortener(info.host, shorteners=shorteners)
    if shortener.detected:
        reasons.append(
            IndicatorReason(
                code="URL_SHORTENER",
                message=(
                    f"URL uses a recognized shortening service ({shortener.shortener_domain}), "
                    "which hides the final destination without opening it."
                ),
                severity="medium",
                category="shortener",
                weight=DEFAULT_WEIGHTS["URL_SHORTENER"],
            )
        )

    if info.is_ip_address:
        reasons.append(
            IndicatorReason(
                code="IP_ADDRESS_HOST",
                message="URL contains a raw IP address instead of a recognizable domain name.",
                severity="high",
                category="domain",
                weight=DEFAULT_WEIGHTS["IP_ADDRESS_HOST"],
            )
        )

    if info.has_unicode_host:
        reasons.append(
            IndicatorReason(
                code="UNICODE_HOMOGRAPH",
                message="Domain contains non-ASCII Unicode characters that may indicate a homograph attack.",
                severity="high",
                category="domain",
                weight=DEFAULT_WEIGHTS["UNICODE_HOMOGRAPH"],
            )
        )
    elif info.is_punycode:
        reasons.append(
            IndicatorReason(
                code="IDNA_PUNYCODE",
                message="Domain uses Punycode (xn--) internationalized encoding; inspect carefully.",
                severity="medium",
                category="domain",
                weight=DEFAULT_WEIGHTS["IDNA_PUNYCODE"],
            )
        )

    if not info.is_ip_address and info.tld in suspicious_tlds:
        reasons.append(
            IndicatorReason(
                code="SUSPICIOUS_TLD",
                message=f"Domain uses high-risk or disposable TLD '.{info.tld}'.",
                severity="medium",
                category="domain",
                weight=DEFAULT_WEIGHTS["SUSPICIOUS_TLD"],
            )
        )

    if len(info.host) >= 35:
        reasons.append(
            IndicatorReason(
                code="EXCESSIVE_DOMAIN_LENGTH",
                message="Hostname is unusually long, a common tactic to hide misleading domains.",
                severity="low",
                category="domain",
                weight=DEFAULT_WEIGHTS["EXCESSIVE_DOMAIN_LENGTH"],
            )
        )

    if info.subdomain_count >= 3:
        reasons.append(
            IndicatorReason(
                code="MANY_SUBDOMAINS",
                message=f"URL uses {info.subdomain_count} nested subdomains to obscure the true host.",
                severity="medium",
                category="domain",
                weight=DEFAULT_WEIGHTS["MANY_SUBDOMAINS"],
            )
        )

    if any(lbl in DEFAULT_SUSPICIOUS_SUBDOMAINS for lbl in info.subdomains):
        reasons.append(
            IndicatorReason(
                code="SUSPICIOUS_SUBDOMAIN",
                message="Subdomain includes deceptive verification or login keywords (e.g., kyc, login, verify).",
                severity="medium",
                category="domain",
                weight=DEFAULT_WEIGHTS["SUSPICIOUS_SUBDOMAIN"],
            )
        )

    non_puny_eff = re.sub(r"\bxn--", "", info.effective_domain.lower())
    non_puny_host = re.sub(r"\bxn--", "", info.host.lower())
    if (non_puny_eff.count("-") >= 2) or (non_puny_host.count("-") >= 3):
        reasons.append(
            IndicatorReason(
                code="EXCESSIVE_HYPHENS",
                message="Domain contains multiple hyphens, commonly seen in spoofed financial URLs.",
                severity="low",
                category="domain",
                weight=DEFAULT_WEIGHTS["EXCESSIVE_HYPHENS"],
            )
        )

    is_official, brand_reasons = detect_brand_impersonation(
        info.host,
        info.effective_domain,
        display_host=info.display_host,
        protected_brands=protected_brands,
    )
    reasons.extend(brand_reasons)
    return is_official, reasons


def analyze_message_phishing(message: Optional[str]) -> Dict[str, Any]:
    """Analyze message text for combinations of bilingual phishing keyword signals."""
    if not isinstance(message, str) or not message.strip():
        return {"matched_groups": [], "reasons": [], "indicator_count": 0}

    matched_groups: List[str] = []
    for group_name, patterns in PHISHING_KEYWORD_GROUPS.items():
        if any(p.search(message) for p in patterns):
            matched_groups.append(group_name)

    reasons: List[IndicatorReason] = []
    if len(matched_groups) >= 2:
        reasons.append(
            IndicatorReason(
                code="PHISHING_URGENCY_CREDENTIAL_COMBO",
                message=(
                    "Message combines multiple phishing indicator categories "
                    f"({', '.join(matched_groups)})."
                ),
                severity="high",
                category="keywords",
                weight=DEFAULT_WEIGHTS["PHISHING_URGENCY_CREDENTIAL_COMBO"],
            )
        )
    elif len(matched_groups) == 1:
        reasons.append(
            IndicatorReason(
                code="PHISHING_KEYWORD_SINGLE",
                message=(
                    f"Message contains a single caution signal ({matched_groups[0]}); "
                    "a single keyword alone is not definitive proof of phishing."
                ),
                severity="low",
                category="keywords",
                weight=DEFAULT_WEIGHTS["PHISHING_KEYWORD_SINGLE"],
            )
        )

    return {
        "matched_groups": matched_groups,
        "reasons": reasons,
        "indicator_count": len(matched_groups),
    }


def calculate_url_risk(
    indicators: Sequence[IndicatorReason],
    reputation: Optional[ReputationResult] = None,
    *,
    weights: Optional[Dict[str, int]] = None,
) -> RiskAssessment:
    """Compute a deduplicated, bounded (0–100) heuristic URL risk score."""
    active_weights = weights or DEFAULT_WEIGHTS
    seen_codes: Set[str] = set()
    total = 0

    for item in indicators:
        if item.code in seen_codes:
            continue
        seen_codes.add(item.code)
        total += active_weights.get(item.code, item.weight)

    if reputation and reputation.status in {"malicious", "suspicious"}:
        if "THREAT_INTEL_FLAGGED" not in seen_codes:
            total += active_weights.get("THREAT_INTEL_FLAGGED", 50)

    bounded = max(0, min(100, int(total)))
    if bounded >= 75:
        level: UrlRiskCategory = "Critical"
    elif bounded >= 50:
        level = "High"
    elif bounded >= 25:
        level = "Medium"
    else:
        level = "Low"

    return RiskAssessment(
        risk_score=bounded,
        risk_level=level,
        score_type="heuristic_indicator_score",
    )


def _format_reasons(indicators: Sequence[IndicatorReason]) -> List[Dict[str, Any]]:
    deduped: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for ind in indicators:
        if ind.code in seen:
            continue
        seen.add(ind.code)
        deduped.append(
            {
                "code": ind.code,
                "message": ind.message,
                "severity": ind.severity,
                "category": ind.category,
            }
        )
    return deduped


def _default_recommendations(level: UrlRiskCategory) -> List[str]:
    if level in {"Critical", "High"}:
        return [
            "Do not open or tap this link, and do not download any APK or attachment.",
            "Never enter OTP, UPI PIN, ATM PIN, Aadhaar, or banking credentials.",
            "Verify directly through your bank's official mobile app or branch.",
        ]
    if level == "Medium":
        return [
            "Verify the sender and official website domain before visiting.",
            "Avoid entering personal or payment details on shortened or unencrypted links.",
        ]
    return [
        "No major structural URL warning signs were found, though HTTPS and low score do not prove legitimacy.",
        "Confirm the sender independently before sharing sensitive financial details.",
    ]


def analyze_url(
    raw_url: Optional[str],
    *,
    reputation_provider: Optional[ThreatIntelligenceProvider] = None,
) -> UrlAnalysisResult:
    """Analyze a single URL completely locally without opening or fetching it."""
    provider = reputation_provider or NoOpThreatIntelligenceProvider()

    try:
        info = normalize_url(raw_url)
    except UnsafeUrlSchemeError as exc:
        reason = IndicatorReason(
            code=exc.code,
            message=str(exc),
            severity="critical",
            category="structure",
            weight=DEFAULT_WEIGHTS["UNSAFE_URL_SCHEME"],
        )
        assessment = calculate_url_risk([reason])
        return UrlAnalysisResult(
            raw_url=str(raw_url or ""),
            normalized_url="",
            status="unsafe_scheme",
            risk_score=assessment.risk_score,
            risk_level=assessment.risk_level,
            score_type=assessment.score_type,
            domain_info=None,
            indicators=_format_reasons([reason]),
            reputation={"status": "unavailable", "provider": provider.name, "detail": "Not queried for unsafe scheme.", "cached": False},
            recommendations=_default_recommendations(assessment.risk_level),
        )
    except InvalidUrlError as exc:
        raise exc

    is_official_brand, reasons = analyze_domain(info)

    # Structural URL checks
    if info.scheme != "https":
        reasons.append(
            IndicatorReason(
                code="HTTP_INSECURE",
                message="URL uses unencrypted HTTP instead of HTTPS.",
                severity="medium",
                category="structure",
                weight=DEFAULT_WEIGHTS["HTTP_INSECURE"],
            )
        )

    if info.port is not None and info.port not in {80, 443}:
        reasons.append(
            IndicatorReason(
                code="UNUSUAL_PORT",
                message=f"URL targets an unusual non-standard port (:{info.port}).",
                severity="medium",
                category="structure",
                weight=DEFAULT_WEIGHTS["UNUSUAL_PORT"],
            )
        )

    if info.has_credentials:
        reasons.append(
            IndicatorReason(
                code="EMBEDDED_CREDENTIALS",
                message="URL contains '@' authority credentials syntax, which can disguise the real host.",
                severity="high",
                category="structure",
                weight=DEFAULT_WEIGHTS["EMBEDDED_CREDENTIALS"],
            )
        )

    if info.has_malformed_encoding:
        reasons.append(
            IndicatorReason(
                code="MALFORMED_URL_ENCODING",
                message="URL contains malformed percent-encoding.",
                severity="medium",
                category="structure",
                weight=DEFAULT_WEIGHTS["MALFORMED_URL_ENCODING"],
            )
        )

    if len(info.normalized_url) >= 90:
        reasons.append(
            IndicatorReason(
                code="EXCESSIVE_URL_LENGTH",
                message=f"URL is unusually long ({len(info.normalized_url)} characters).",
                severity="low",
                category="structure",
                weight=DEFAULT_WEIGHTS["EXCESSIVE_URL_LENGTH"],
            )
        )

    # Query & redirect parameter checks
    if info.query:
        decoded_query = unquote(info.query).lower()
        query_keys = {part.split("=")[0].strip().lower() for part in info.query.split("&") if "=" in part}
        if query_keys & REDIRECT_PARAM_NAMES and ("http://" in decoded_query or "https://" in decoded_query or "%2f" in info.query.lower()):
            reasons.append(
                IndicatorReason(
                    code="SUSPICIOUS_REDIRECT_PARAM",
                    message="URL query string contains a redirect parameter pointing to an external destination.",
                    severity="high",
                    category="structure",
                    weight=DEFAULT_WEIGHTS["SUSPICIOUS_REDIRECT_PARAM"],
                )
            )
        special_count = sum(info.normalized_url.count(ch) for ch in ("?", "&", "=", "%", "~"))
        if special_count >= 8 or "%25" in info.raw_input.lower():
            reasons.append(
                IndicatorReason(
                    code="EXCESSIVE_SPECIAL_CHARS",
                    message="URL contains many special or double-encoded characters.",
                    severity="low",
                    category="structure",
                    weight=DEFAULT_WEIGHTS["EXCESSIVE_SPECIAL_CHARS"],
                )
            )

    # Path/query credential keywords on non-official hosts
    if not is_official_brand:
        path_query_low = f"{info.path}?{info.query}".lower()
        if any(tok in path_query_low for tok in ("kyc", "otp", "pan-update", "aadhaar", "claim-loan", "verify-bank", "login.apk", ".apk")):
            reasons.append(
                IndicatorReason(
                    code="SUSPICIOUS_PATH_KEYWORDS",
                    message="URL path requests sensitive KYC, OTP, loan claim, or APK actions on an unverified domain.",
                    severity="medium",
                    category="credentials",
                    weight=DEFAULT_WEIGHTS["SUSPICIOUS_PATH_KEYWORDS"],
                )
            )

    reputation = provider.lookup_domain(info.effective_domain)
    if reputation.status in {"malicious", "suspicious"}:
        reasons.append(
            IndicatorReason(
                code="THREAT_INTEL_FLAGGED",
                message=f"External threat intelligence flagged '{info.effective_domain}' as {reputation.status}.",
                severity="critical",
                category="reputation",
                weight=DEFAULT_WEIGHTS["THREAT_INTEL_FLAGGED"],
            )
        )

    assessment = calculate_url_risk(reasons, reputation=reputation)
    return UrlAnalysisResult(
        raw_url=info.raw_input,
        normalized_url=info.normalized_url,
        status="ok",
        risk_score=assessment.risk_score,
        risk_level=assessment.risk_level,
        score_type=assessment.score_type,
        domain_info={
            "scheme": info.scheme,
            "host": info.host,
            "effective_domain": info.effective_domain,
            "tld": info.tld,
            "port": info.port,
            "subdomain_count": info.subdomain_count,
            "is_ip_address": info.is_ip_address,
            "is_punycode": info.is_punycode,
            "has_unicode_host": info.has_unicode_host,
            "is_official_brand_domain": is_official_brand,
        },
        indicators=_format_reasons(reasons),
        reputation={
            "status": reputation.status,
            "provider": reputation.provider,
            "detail": reputation.detail,
            "cached": reputation.cached,
        },
        recommendations=_default_recommendations(assessment.risk_level),
    )


def analyze_message_urls(
    message: Optional[str],
    *,
    reputation_provider: Optional[ThreatIntelligenceProvider] = None,
) -> Dict[str, Any]:
    """Extract and analyze all URLs inside an SMS alongside bilingual phishing message context."""
    if not isinstance(message, str) or not message.strip():
        raise InvalidUrlError("INVALID_INPUT", "Message must be a non-empty string.")

    urls = extract_urls(message)
    phishing_ctx = analyze_message_phishing(message)
    url_results: List[UrlAnalysisResult] = []
    combined_reasons: List[IndicatorReason] = list(phishing_ctx["reasons"])

    for raw in urls:
        try:
            res = analyze_url(raw, reputation_provider=reputation_provider)
            url_results.append(res)
        except InvalidUrlError:
            # Skip malformed candidate that failed strict parsing
            continue

    max_url_score = max((r.risk_score for r in url_results), default=0)
    msg_bonus = sum(r.weight for r in combined_reasons) if url_results else sum(r.weight for r in combined_reasons) // 2
    overall_score = max(0, min(100, max_url_score + msg_bonus))

    if overall_score >= 75:
        overall_level: UrlRiskCategory = "Critical"
    elif overall_score >= 50:
        overall_level = "High"
    elif overall_score >= 25:
        overall_level = "Medium"
    else:
        overall_level = "Low"

    return {
        "urls_found": len(url_results),
        "url_results": [res.__dict__ for res in url_results],
        "message_phishing_signals": {
            "matched_groups": phishing_ctx["matched_groups"],
            "indicators": _format_reasons(phishing_ctx["reasons"]),
        },
        "overall_risk_score": overall_score,
        "overall_risk_level": overall_level,
        "score_type": "heuristic_indicator_score",
        "recommendations": _default_recommendations(overall_level),
    }


__all__ = [
    "DEFAULT_PROTECTED_BRANDS",
    "DEFAULT_URL_SHORTENERS",
    "IndicatorReason",
    "InvalidUrlError",
    "NoOpThreatIntelligenceProvider",
    "NormalizedUrlInfo",
    "ReputationResult",
    "RiskAssessment",
    "SafeHttpThreatIntelligenceProvider",
    "ShortenerResult",
    "ThreatIntelligenceProvider",
    "UnsafeUrlSchemeError",
    "UrlAnalysisResult",
    "UrlValidationError",
    "analyze_domain",
    "analyze_message_phishing",
    "analyze_message_urls",
    "analyze_url",
    "calculate_url_risk",
    "detect_brand_impersonation",
    "detect_shortener",
    "extract_urls",
    "normalize_url",
]
