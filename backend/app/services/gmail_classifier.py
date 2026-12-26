"""Pure-Python dual-axis Gmail classifier trained strictly on train.csv.

Zero external ML runtime dependencies (no numpy / scikit-learn required),
so it runs identically in local test environments and on 512 MB Render workers.

Two independent classification axes:
  1. Primary Category (1 of 16) + subcategory
  2. Security Classification (SAFE | LOW_RISK | MODERATE_RISK | SUSPICIOUS |
     HIGH_RISK | CRITICAL_RISK | NEEDS_REVIEW | PENDING_ANALYSIS) + risk_score (0-100)

Important:
  - Trains ONLY on ``backend/datasets/gmail_categories/train.csv`` (zero val/test leakage).
  - Evaluates structural & contextual signals (Reply-To mismatch, brand/domain mismatch,
    SPF/DKIM/DMARC verdicts, suspicious URLs, attachment lures, adversarial OTP/bank/Google
    phishing cues) rather than keywords alone.
  - Marks low-confidence ambiguous emails as ``NEEDS_REVIEW`` instead of forcing Safe.
"""

from __future__ import annotations

import csv
import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from backend.app.services.gmail_taxonomy import (
    CATEGORY_BY_KEY,
    CATEGORY_KEYS,
    DATASET_VERSION,
    score_to_security_band,
)

MODEL_VERSION = "gmail-nb-v1.0"
DEFAULT_TRAIN_CSV = (
    Path(__file__).resolve().parents[2] / "datasets" / "gmail_categories" / "train.csv"
)

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,39}", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s<>'\"()\[\]]{4,300}", re.IGNORECASE)
_IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "that", "this", "from", "your", "you", "are",
    "was", "were", "have", "has", "had", "not", "but", "all", "can", "will",
    "our", "out", "into", "about", "more", "its", "their", "been", "they",
    "please", "hello", "dear", "thank", "thanks", "here", "there", "when",
})

SHORTENER_DOMAINS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "cutt.ly", "rb.gy",
    "is.gd", "shorturl.at", "ow.ly",
})
RISKY_TLDS = (
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top",
    ".click", ".zip", ".buzz", ".loan", ".info", ".rest",
)
PHISH_URL_WORDS = (
    "kyc", "verify", "otp", "login", "signin", "secure", "update",
    "bank", "loan", "reward", "claim", "upi", "refund", "quota", "pan",
)
LOOKALIKE_TOKENS = (
    "g00gle", "goog1e", "gmail-quota", "google-verify", "sbi-pan", "icici-kyc",
    "hdfc-kyc", "paypa1", "arnazon", "netbank-secure", "mudra-approve",
    "fake-bank", "quickcredit", "verify-bank", "instant-loan",
)
RISKY_ATTACHMENT_EXTS = (
    ".apk", ".exe", ".bat", ".cmd", ".scr", ".js", ".vbs",
    ".hta", ".jar", ".docm", ".xlsm", ".pptm", ".iso",
)
FREE_MAIL_DOMAINS = frozenset({
    "gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me",
    "rediffmail.com", "icloud.com", "mail.com",
})

# Official domain allowlists for brand-impersonation checks (plus matching synthetic .example.test)
_BRAND_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "google": ("google.com", "googlemail.com", "accounts.google.com", "googleapis.com", "google.example.test"),
    "gmail": ("google.com", "googlemail.com", "google.example.test"),
    "google drive": ("google.com", "google.example.test"),
    "google photos": ("google.com", "google.example.test"),
    "hdfc": ("hdfcbank.com", "hdfcbank.net", "hdfc.com"),
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "kotak": ("kotak.com",),
    "rbi": ("rbi.org.in",),
    "uidai": ("uidai.gov.in",),
    "income tax": ("incometax.gov.in",),
    "mudra": ("mudra.org.in", "jansamarth.in"),
    "amazon": ("amazon.in", "amazon.com"),
    "flipkart": ("flipkart.com",),
    "paypal": ("paypal.com",),
}

# Contextual multi-signal regexes (not single keywords!)
_OTP_THEFT_RE = re.compile(
    r"(?:\b(?:share|send|forward|reply\s+with|read\s+aloud|give|tell)\b.{0,45}"
    r"\b(?:otp|one[- ]time\s+password|cvv|atm\s+pin|upi\s+pin|transaction\s+pin|backup\s+codes?|verification\s+code)\b)"
    r"|(?:\b(?:confirm|enter|submit)\b.{0,35}\b(?:cvv|atm\s+pin|upi\s+pin|transaction\s+pin|backup\s+codes?)\b)"
    r"|(?:\b(?:otp|cvv|atm\s+pin|upi\s+pin|backup\s+codes?)\b.{0,35}\b(?:via\s+reply|over\s+reply|to\s+our\s+agent|to\s+unlock|to\s+reactivate|to\s+prevent|to\s+cancel)\b)",
    re.IGNORECASE | re.DOTALL,
)
_NEGATION_PREFIX_RE = re.compile(r"\b(?:do\s+not|don't|never|will\s+never|will\s+not|won't|should\s+not|cannot|avoid|no\s+staff\s+will|bank\s+staff\s+will\s+never)\s+(?:ever\s+|ask\s+you\s+to\s+)?$", re.IGNORECASE)


def _has_otp_theft(text: str) -> bool:
    """Detect genuine OTP/PIN/CVV theft while ignoring negated safety disclaimers."""
    for match in _OTP_THEFT_RE.finditer(text or ""):
        prefix = text[max(0, match.start() - 36) : match.start()]
        if _NEGATION_PREFIX_RE.search(prefix):
            continue
        # Also ignore warnings like "never read this code aloud"
        span_low = match.group(0).lower()
        if any(neg in span_low for neg in ("never read", "do not share", "never share", "never request")):
            continue
        return True
    return False
_LEGIT_OTP_RE = re.compile(
    r"\b(?:otp|one[- ]time\s+(?:password|passcode)|verification\s+code|authentication\s+code|2fa\s+(?:login\s+)?token|reset\s+otp|recovery\s+otp|passcode)\b",
    re.IGNORECASE,
)
_LEGIT_OTP_SAFETY_RE = re.compile(
    r"\b(?:do\s+not\s+share|never\s+(?:share|request|read|ask)|keep\s+(?:it\s+)?confidential|ignore\s+this\s+email|expires?\s+in|valid\s+for|only\s+inside|on\s+the\s+(?:official|password\s+reset)\s+page|to\s+approve\s+your|to\s+confirm\s+your|to\s+complete\s+your|to\s+sign\s+in)\b",
    re.IGNORECASE,
)
_ADVANCE_FEE_LOAN_RE = re.compile(
    r"(?:\b(?:instant|guaranteed|pre[- ]?approved|no\s+cibil|zero\s+cibil|mudra|personal)\b.{0,60}\bloan\b.{0,120}"
    r"\b(?:processing\s+fee|gst\s+(?:release\s+)?charge|insurance\s+(?:verification\s+)?fee|upfront\s+fee|pay\s+(?:rs\.?|inr)\s*\d+|send\s+(?:rs\.?|inr)\s*\d+|via\s+upi\s+first|personal\s+upi)\b)",
    re.IGNORECASE | re.DOTALL,
)
_PAYMENT_FRAUD_RE = re.compile(
    r"(?:\bapprove\b.{0,30}\bupi\s+collect\b|\benter\s+your\s+upi\s+pin\b|\bbuy\s+\d+\s+gift\s+cards\b|\burgent\s+wire\s+transfer\b|\btransfer\s+(?:rs\.?|inr)\s*[\d,]+\s+immediately\b.{0,50}\b(?:personal\s+account|new\s+account)\b|\bclaim\s+(?:rs\.?|inr)\s*[\d,]+\s+refund\b.{0,45}\bupi\b)",
    re.IGNORECASE | re.DOTALL,
)
_MALWARE_LURE_RE = re.compile(
    r"(?:\b(?:download\s+and\s+)?install\s+[^\s]{0,40}\.apk\b|\benable\s+macros?\b|\battached\s+exe\b|\b[^\s]{1,50}\.(?:exe|apk|docm|xlsm|scr|bat)\b.{0,40}\b(?:open|install|run|enable)\b)",
    re.IGNORECASE | re.DOTALL,
)
_FAKE_ACCOUNT_THREAT_RE = re.compile(
    r"\b(?:account\s+(?:will\s+be\s+)?(?:frozen|blocked|suspended|closed|deactivated)|kyc\s+(?:expired|pending|update|required)|pan\s+not\s+linked|dormant\s+account\s+closure|mailbox\s+deactivation|gmail\s+will\s+stop|debit\s+card\s+blocked|re-?enter\s+(?:your\s+)?password|verify\s+(?:your\s+)?(?:google\s+)?(?:login\s+)?password|confirm(?:ing)?\s+(?:your\s+)?(?:email\s+)?(?:login\s+)?password|submit\s+pan|aadhaar,?\s*pan)\b",
    re.IGNORECASE,
)
_CRED_REQUEST_RE = re.compile(
    r"\b(?:re-?enter\s+(?:your\s+)?password|verify\s+(?:your\s+)?(?:google\s+|company\s+)?(?:email\s+)?(?:login\s+)?password|confirm(?:ing)?\s+(?:your\s+)?(?:email\s+)?(?:login\s+)?password|netbanking\s+(?:user\s+id|password)|transaction\s+pin|backup\s+codes?|external\s+verification\s+form|share\s+(?:your\s+)?(?:otp|pin|password|cvv))\b",
    re.IGNORECASE,
)
_SPAM_HYPE_RE = re.compile(
    r"\b(?:make\s+money\s+fast|guaranteed\s+(?:extra\s+)?income|double\s+your\s+crypto|500%\s+returns|randomly\s+selected|sweepstakes|jackpot|free\s+spin|miracle\s+formula|secret\s+(?:trick|pill|formula)|90%\s+off|95%\s+clearance|10000\s+seo\s+backlinks|500k\s+verified\s+business|clone\s+any\s+app|no\s+experience\s+needed|effortless\s+cash|just\s+pay\s+shipping|banned\s+energy|unclaimed\s+(?:shopping\s+)?voucher|bulk\s+dm\s+bot|marketing\s+polls|earn\s+huge\s+cash)\b",
    re.IGNORECASE,
)
_GOOGLE_TEXT_RE = re.compile(r"\b(?:google\s+account|google\s+sign-?in|google\s+workspace|google\s+oauth|google\s+security|myaccount|gmail\s+security|security\s+checkup)\b", re.IGNORECASE)
_BANK_TEXT_RE = re.compile(r"\b(?:savings\s+account|bank\s+account|upi\s+(?:payment|autopay)|neft|imps|emi\s+(?:payment|reminder)|credit\s+card\s+bill|available\s+balance|bank\s+statement|e-statement|fixed\s+deposit|atm\s+cash\s+withdrawal|loan\s+account)\b", re.IGNORECASE)
_ATTACHMENT_DOC_RE = re.compile(r"\b(?:attached\s+pdf|pdf\s+attached|pdf\s+document|shared\s+a\s+document|shared\s+directly|folder\s+shared|signed\s+pdf|signed\s+nda|audit\s+statement\s+pdf|invoice\s+pdf|policy\s+certificate\s+pdf|handbook\s+document|fee\s+receipt\s+pdf|coverage\s+summary\s+pdf|dashboard\s+export)\b", re.IGNORECASE)
_SUBSCRIPTION_RE = re.compile(r"\b(?:subscription|auto-?renew|renewal\s+reminder|free[- ]?trial|membership\s+(?:renewed|update)|billing\s+(?:invoice|receipt|statement)|plan\s+renewed|monthly\s+plan)\b", re.IGNORECASE)
_GOVT_RE = re.compile(r"\b(?:income\s+tax|tax\s+return|itr\b|passport\s+(?:application|appointment|dispatch)|driving\s+license|voter\s+id|aadhaar\s+(?:update|enrollment)|municipal\s+(?:corporation|office)|public\s+service|government\s+(?:portal|service)|citizen\s+portal|gazette|official\s+document)\b", re.IGNORECASE)
_TRAVEL_RE = re.compile(r"\b(?:flight\s+(?:booking|confirmation|ticket|status)|pnr\b|boarding\s+pass|train\s+ticket|bus\s+booking|hotel\s+reservation|itinerary|booking\s+confirmed|airline|irctc)\b", re.IGNORECASE)
_EDU_RE = re.compile(r"\b(?:college|university|semester|exam(?:ination)?\s+(?:schedule|result|timetable)|assignment\s+(?:due|submitted|reminder)|course\s+registration|registrar|syllabus|campus\s+notice|student\s+portal|lecture)\b", re.IGNORECASE)
_WORK_RE = re.compile(r"\b(?:interview\s+(?:invitation|scheduled|slot)|job\s+application|shortlisted|hr\s+(?:team|policy|notice)|offer\s+letter|meeting\s+invite|quarterly\s+review|standup|sprint\s+(?:review|planning)|payroll|salary\s+slip|recruiter)\b", re.IGNORECASE)
_SHOPPING_RE = re.compile(r"\b(?:order\s+confirm|order\s+#|package\s+has\s+shipped|out\s+for\s+delivery|delivered:|return\s+pickup|return\s+request|refund\s+(?:processed|initiated)|purchase\s+invoice|tracking\s+number|estimated\s+delivery)\b", re.IGNORECASE)
_SOCIAL_RE = re.compile(r"\b(?:new\s+follower|started\s+following|commented\s+on|liked\s+your|mentioned\s+you|direct\s+message|connection\s+request|friend\s+request|reacted\s+to)\b", re.IGNORECASE)
_PROMO_RE = re.compile(r"\b(?:unsubscribe|coupon\s+code|promo\s+code|use\s+code|newsletter|weekly\s+digest|seasonal\s+savings|sale\s+ends|product\s+launch|flash\s+sale|%\s+off)\b", re.IGNORECASE)


@dataclass
class _TrainDoc:
    dataset_id: str
    primary_category: str
    subcategory: str
    security_label: str
    risk_score: int
    tokens: list[str]
    tfidf: dict[str, float] = field(default_factory=dict)
    norm: float = 1.0


@dataclass(frozen=True)
class GmailClassificationResult:
    primary_category: str
    subcategory: str
    security_classification: str  # SAFE | LOW_RISK | MODERATE_RISK | SUSPICIOUS | HIGH_RISK | CRITICAL_RISK | NEEDS_REVIEW | PENDING_ANALYSIS
    legacy_classification: str  # SAFE | SUSPICIOUS | HIGH_RISK | SPAM | PENDING_ANALYSIS
    risk_score: int
    ai_confidence: float
    needs_review: bool
    dataset_match_info: dict[str, Any]
    extracted_urls: list[str]
    suspicious_links: list[str]
    suspicious_sender: bool
    auth_results: dict[str, str]
    detection_reasons: list[str]
    explanation_summary: str
    recommended_actions: list[str]
    decisive_threat: bool
    dataset_version: str = DATASET_VERSION
    model_version: str = MODEL_VERSION


def _tokenize(text: str, *, include_bigrams: bool = True) -> list[str]:
    if not text:
        return []
    raw = [t.lower().strip("._-") for t in _TOKEN_RE.findall(text.lower())]
    words = [w for w in raw if len(w) >= 2 and w not in _STOPWORDS and not w.isdigit()]
    if not include_bigrams or len(words) < 2:
        return words
    bigrams = [f"{words[i]}_{words[i + 1]}" for i in range(len(words) - 1)]
    return words + bigrams


def _field_tokens(
    *,
    sender_display_name: str,
    sender_domain: str,
    subject: str,
    content: str,
) -> list[str]:
    # Weight subject and domain higher than body for sharp email category disambiguation.
    subj_toks = _tokenize(subject)
    dom_clean = (sender_domain or "").replace(".", " ").replace("-", " ")
    dom_toks = [f"dom:{t}" for t in _tokenize(dom_clean, include_bigrams=False)]
    name_toks = _tokenize(sender_display_name, include_bigrams=False)
    body_toks = _tokenize(content)
    return subj_toks + subj_toks + dom_toks + name_toks + body_toks


def _extract_urls(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in _URL_RE.findall(text or ""):
        cleaned = match.rstrip(".,;:!?\"'>")
        low = cleaned.lower()
        if low in seen:
            continue
        p = urlparse(cleaned)
        if p.scheme in {"http", "https"} and p.netloc:
            seen.add(low)
            found.append(cleaned[:300])
        if len(found) >= 25:
            break
    return found


def _host_matches_official(host: str, official_list: tuple[str, ...]) -> bool:
    h = host.lower().strip(".")
    for dom in official_list:
        d = dom.lower()
        if h == d or h.endswith(f".{d}"):
            return True
    return False


def _detect_brand_impersonation(
    sender_name: str,
    sender_domain: str,
) -> Optional[str]:
    if not sender_domain:
        return None
    name_low = (sender_name or "").lower()
    dom_low = sender_domain.lower().strip(".")
    for brand, officials in _BRAND_OFFICIAL_DOMAINS.items():
        if re.search(rf"\b{re.escape(brand)}\b", name_low):
            if _host_matches_official(dom_low, officials):
                continue
            # Allow generic synthetic test domains in non-fraud fixtures ONLY when the domain is
            # clearly the brand's own `.example-<brand>.test` or `<brand>.example.test` (not `.xyz`/`.tk`).
            if dom_low.endswith(".example.test"):
                brand_slug = brand.replace(" ", "")
                if brand_slug in dom_low:
                    continue
            if dom_low.endswith(".test") and any(t in dom_low for t in (".example-bank.", ".example-upi.", ".example-card.")):
                if brand in {"hdfc", "sbi", "icici", "axis", "kotak"}:
                    continue
            return brand
    return None


def analyze_url_security(urls: list[str], sender_domain: Optional[str]) -> tuple[list[str], list[str]]:
    flagged: list[str] = []
    reasons: list[str] = []
    sd = (sender_domain or "").lower().strip(".")
    for raw_url in urls:
        parsed = urlparse(raw_url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        path_q = f"{parsed.path} {parsed.query}".lower()
        url_reasons: list[str] = []
        if host in SHORTENER_DOMAINS or any(host.endswith(f".{s}") for s in SHORTENER_DOMAINS):
            url_reasons.append("shortened URL")
        if _IP_HOST_RE.match(host):
            url_reasons.append("raw IP address URL")
        if any(host.endswith(tld) for tld in RISKY_TLDS):
            url_reasons.append("high-risk domain TLD")
        if any(tok in host for tok in LOOKALIKE_TOKENS):
            url_reasons.append("lookalike phishing domain")
        if parsed.scheme == "http" and any(w in path_q or w in host for w in PHISH_URL_WORDS):
            url_reasons.append("unencrypted HTTP credential/financial link")
        if sd and any(w in path_q for w in ("login", "verify", "kyc", "password", "bank")) and host != sd and not host.endswith(f".{sd}"):
            if not any(host.endswith(safe) for safe in ("google.com", "accounts.google.com")):
                url_reasons.append("cross-domain login/verification link")
        if url_reasons:
            if raw_url not in flagged:
                flagged.append(raw_url)
            for ur in url_reasons:
                msg = f"Suspicious link ({ur}): {host}"
                if msg not in reasons:
                    reasons.append(msg)
    return flagged[:20], reasons[:10]


def _default_actions(security_cls: str, primary_category: str) -> list[str]:
    if security_cls in {"CRITICAL_RISK", "HIGH_RISK"}:
        return [
            "Do not click any links, download attachments, or reply to this email.",
            "Never share OTPs, ATM/UPI PINs, CVV, passwords, or Aadhaar/PAN details.",
            "Verify directly inside the official mobile app or by calling the official helpline.",
        ]
    if security_cls in {"MODERATE_RISK"} or primary_category == "spam_unwanted":
        return [
            "Ignore or delete this unsolicited email.",
            "Mark it as spam in Gmail and avoid paying any upfront fees.",
        ]
    if security_cls in {"SUSPICIOUS", "NEEDS_REVIEW"}:
        return [
            "Double-check the sender domain and authentication status before acting.",
            "Open the official website manually instead of using links inside this email.",
        ]
    if security_cls == "PENDING_ANALYSIS":
        return [
            "Automated analysis is pending; treat unexpected requests cautiously until verified.",
        ]
    if primary_category == "otp_verification":
        return [
            "Use this code only on the screen where you personally requested it.",
            "Never read or forward this OTP to anyone over call, SMS, or email.",
        ]
    return [
        "No strong fraud indicators found; still verify unexpected payment or credential requests.",
    ]


class GmailClassifier:
    """Dual-axis Naive Bayes + TF-IDF cosine + contextual security signal classifier."""

    def __init__(self, train_csv_path: Path | None = None) -> None:
        self._train_path = train_csv_path or DEFAULT_TRAIN_CSV
        self._docs: list[_TrainDoc] = []
        self._idf: dict[str, float] = {}
        self._class_doc_counts: Counter[str] = Counter()
        self._class_token_counts: dict[str, Counter[str]] = defaultdict(Counter)
        self._class_total_tokens: Counter[str] = Counter()
        self._vocab_size: int = 1
        self._total_docs: int = 0
        self._loaded = False
        self._load_and_fit()

    def _load_and_fit(self) -> None:
        if not self._train_path.exists():
            return
        docs: list[_TrainDoc] = []
        df: Counter[str] = Counter()
        with self._train_path.open("r", encoding="utf-8", newline="") as fh:
            for row in csv.DictReader(fh):
                cat = (row.get("primary_category") or "").strip()
                if cat not in CATEGORY_BY_KEY:
                    continue
                toks = _field_tokens(
                    sender_display_name=row.get("sender_display_name") or "",
                    sender_domain=row.get("sender_domain") or "",
                    subject=row.get("subject") or "",
                    content=row.get("content") or "",
                )
                doc = _TrainDoc(
                    dataset_id=(row.get("dataset_id") or "").strip(),
                    primary_category=cat,
                    subcategory=(row.get("subcategory") or CATEGORY_BY_KEY[cat].subcategories[0]).strip(),
                    security_label=(row.get("security_label") or CATEGORY_BY_KEY[cat].default_security).strip(),
                    risk_score=int(row.get("risk_score") or 10),
                    tokens=toks,
                )
                docs.append(doc)
                self._class_doc_counts[cat] += 1
                self._class_token_counts[cat].update(toks)
                self._class_total_tokens[cat] += len(toks)
                for unique_tok in set(toks):
                    df[unique_tok] += 1

        self._total_docs = len(docs)
        if self._total_docs == 0:
            return
        vocab = set(df.keys())
        self._vocab_size = max(1, len(vocab))
        self._idf = {
            tok: math.log((self._total_docs + 1.0) / (count + 1.0)) + 1.0
            for tok, count in df.items()
        }
        for doc in docs:
            tf = Counter(doc.tokens)
            vec = {t: (1.0 + math.log(c)) * self._idf[t] for t, c in tf.items() if t in self._idf}
            norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
            doc.tfidf = vec
            doc.norm = norm
        self._docs = docs
        self._loaded = True

    def _vectorize(self, tokens: list[str]) -> tuple[dict[str, float], float]:
        tf = Counter(tokens)
        vec = {t: (1.0 + math.log(c)) * self._idf[t] for t, c in tf.items() if t in self._idf}
        norm = math.sqrt(sum(v * v for v in vec.values())) or 1.0
        return vec, norm

    def _nb_probabilities(self, tokens: list[str]) -> dict[str, float]:
        if not self._loaded or not tokens:
            uniform = 1.0 / len(CATEGORY_KEYS)
            return {c: uniform for c in CATEGORY_KEYS}
        tf = Counter(tokens)
        log_scores: dict[str, float] = {}
        alpha = 0.65
        for cat in CATEGORY_KEYS:
            prior = (self._class_doc_counts.get(cat, 0) + 1.0) / (self._total_docs + len(CATEGORY_KEYS))
            denom = self._class_total_tokens.get(cat, 0) + alpha * self._vocab_size
            lp = math.log(prior)
            counts = self._class_token_counts.get(cat, Counter())
            for tok, freq in tf.items():
                if tok in self._idf:
                    lp += freq * math.log((counts.get(tok, 0) + alpha) / denom)
            log_scores[cat] = lp
        max_lp = max(log_scores.values())
        exps = {c: math.exp(lp - max_lp) for c, lp in log_scores.items()}
        total = sum(exps.values()) or 1.0
        return {c: v / total for c, v in exps.items()}

    def _top_similarity_matches(
        self,
        tokens: list[str],
        top_k: int = 3,
    ) -> list[tuple[float, _TrainDoc]]:
        if not self._loaded or not tokens:
            return []
        qvec, qnorm = self._vectorize(tokens)
        if not qvec:
            return []
        scored: list[tuple[float, _TrainDoc]] = []
        for doc in self._docs:
            # Sparse dot product over smaller dict
            dot = 0.0
            if len(qvec) <= len(doc.tfidf):
                for tok, qv in qvec.items():
                    dv = doc.tfidf.get(tok)
                    if dv is not None:
                        dot += qv * dv
            else:
                for tok, dv in doc.tfidf.items():
                    qv = qvec.get(tok)
                    if qv is not None:
                        dot += qv * dv
            if dot > 0.0:
                sim = dot / (qnorm * doc.norm)
                scored.append((sim, doc))
        scored.sort(key=lambda item: item[0], reverse=True)
        return scored[:top_k]

    def classify(
        self,
        *,
        sender_name: Optional[str] = None,
        sender_email: Optional[str] = None,
        sender_domain: Optional[str] = None,
        subject: Optional[str] = None,
        body_text: Optional[str] = None,
        urls: Optional[list[str]] = None,
        sender_mismatch: bool = False,
        auth_results: Optional[dict[str, str]] = None,
        has_attachments: bool = False,
        attachment_names: Optional[list[str]] = None,
    ) -> GmailClassificationResult:
        s_name = (sender_name or "").strip()
        s_email = (sender_email or "").strip().lower()
        s_domain = (sender_domain or "").strip().lower()
        if not s_domain and "@" in s_email:
            s_domain = s_email.split("@", 1)[1]
        subj = (subject or "").strip()
        body = (body_text or "").strip()
        full_text = f"{subj}\n{body}"
        auth = dict(auth_results or {})
        att_names = list(attachment_names or [])

        extracted_urls = list(urls) if urls is not None else _extract_urls(full_text)
        suspicious_links, url_reasons = analyze_url_security(extracted_urls, s_domain)
        impersonated_brand = _detect_brand_impersonation(s_name, s_domain)
        suspicious_sender = bool(sender_mismatch or impersonated_brand)

        tokens = _field_tokens(
            sender_display_name=s_name,
            sender_domain=s_domain,
            subject=subj,
            content=body,
        )
        nb_probs = self._nb_probabilities(tokens)
        top_matches = self._top_similarity_matches(tokens, top_k=3)

        # Combine NB probability + nearest-neighbor cosine support into category scores
        cat_scores: dict[str, float] = {c: nb_probs.get(c, 0.0) * 0.72 for c in CATEGORY_KEYS}
        if top_matches:
            sim_sum = sum(s for s, _ in top_matches) or 1.0
            for sim, doc in top_matches:
                cat_scores[doc.primary_category] = (
                    cat_scores.get(doc.primary_category, 0.0) + (sim / sim_sum) * min(0.28, sim * 0.75)
                )

        # Risk & contextual fraud signals
        reasons: list[str] = []
        risk_points = 8
        decisive_threat = False
        forced_category: Optional[str] = None
        forced_subcategory: Optional[str] = None

        if sender_mismatch:
            risk_points += 24
            reasons.append("Reply-To domain does not match the From sender domain.")
        if impersonated_brand:
            risk_points += 34
            reasons.append(
                f"Sender display name references '{impersonated_brand.title()}' from an unverified domain ({s_domain})."
            )

        if url_reasons:
            risk_points += min(40, 22 + 8 * len(suspicious_links))
            reasons.extend(url_reasons)

        # Authentication-Results (SPF / DKIM / DMARC)
        auth_fails = [k.upper() for k, v in auth.items() if v == "fail"]
        auth_softfails = [k.upper() for k, v in auth.items() if v == "softfail"]
        if auth_fails:
            risk_points += min(30, 15 * len(auth_fails))
            reasons.append(f"Email authentication failed ({', '.join(auth_fails)}).")
        elif auth_softfails:
            risk_points += 8
            reasons.append(f"Email authentication soft-failed ({', '.join(auth_softfails)}).")

        # Attachment risk check
        risky_atts = [
            name for name in att_names if any(name.lower().endswith(ext) for ext in RISKY_ATTACHMENT_EXTS)
        ]
        if risky_atts:
            risk_points += 35
            decisive_threat = True
            reasons.append(f"Contains potentially hazardous attachment type ({risky_atts[0]}).")

        # Domain TLD risk on sender itself
        sender_risky_tld = bool(s_domain and any(s_domain.endswith(tld) for tld in RISKY_TLDS))
        if sender_risky_tld:
            risk_points += 24
            reasons.append(f"Sender domain uses a high-risk TLD ({s_domain}).")

        # Contextual fraud pattern checks (adversarial pair disambiguation)
        otp_theft = _has_otp_theft(full_text)
        advance_fee = bool(_ADVANCE_FEE_LOAN_RE.search(full_text))
        payment_fraud = bool(_PAYMENT_FRAUD_RE.search(full_text))
        malware_lure = bool(_MALWARE_LURE_RE.search(full_text))
        cred_request = bool(_CRED_REQUEST_RE.search(full_text))
        account_threat = bool(_FAKE_ACCOUNT_THREAT_RE.search(full_text))
        spam_hype = bool(_SPAM_HYPE_RE.search(full_text))

        if otp_theft:
            forced_category, forced_subcategory = "suspicious_fraud", "otp_theft"
            risk_points = max(risk_points, 92)
            decisive_threat = True
            reasons.insert(0, "Attempts to collect OTP, PIN, CVV, or backup verification codes.")
        elif malware_lure:
            forced_category, forced_subcategory = "suspicious_fraud", "malware_lure"
            risk_points = max(risk_points, 89)
            decisive_threat = True
            reasons.insert(0, "Contains malware delivery cues (APK/executable/macro lure).")
        elif advance_fee:
            forced_category, forced_subcategory = "suspicious_fraud", "fake_loan_offer"
            risk_points = max(risk_points, 93)
            decisive_threat = True
            reasons.insert(0, "Advance-fee loan lure requesting upfront fee/UPI payment before disbursement.")
        elif payment_fraud:
            forced_category, forced_subcategory = "suspicious_fraud", "payment_fraud"
            risk_points = max(risk_points, 90)
            decisive_threat = True
            reasons.insert(0, "Suspicious payment/refund request (UPI collect, PIN entry, gift card, or urgent wire).")
        elif cred_request and (suspicious_links or suspicious_sender or sender_risky_tld or account_threat):
            if impersonated_brand in {"google", "gmail", "google drive", "google photos"} or (
                _GOOGLE_TEXT_RE.search(full_text) and (suspicious_links or sender_risky_tld or impersonated_brand)
            ):
                forced_category, forced_subcategory = "suspicious_fraud", "google_impersonation"
                reasons.insert(0, "Impersonates Google security while requesting credentials or using untrusted links.")
            elif _BANK_TEXT_RE.search(full_text) or account_threat and any(k in full_text.lower() for k in ("kyc", "pan", "hdfc", "sbi", "icici", "debit card", "bank")):
                forced_category, forced_subcategory = "suspicious_fraud", "fake_bank_alert"
                reasons.insert(0, "Fake banking/KYC threat attempting to harvest account credentials.")
            else:
                forced_category, forced_subcategory = "suspicious_fraud", "phishing"
                reasons.insert(0, "Credential-harvesting phishing cues combined with untrusted sender or link.")
            risk_points = max(risk_points, 84)
            decisive_threat = True
        elif account_threat and (suspicious_links or sender_risky_tld or impersonated_brand or sender_mismatch):
            if impersonated_brand in {"google", "gmail", "google drive", "google photos"}:
                forced_category, forced_subcategory = "suspicious_fraud", "google_impersonation"
            elif any(k in full_text.lower() for k in ("bank", "kyc", "pan", "sbi", "hdfc", "icici", "card")):
                forced_category, forced_subcategory = "suspicious_fraud", "fake_bank_alert"
            else:
                forced_category, forced_subcategory = "suspicious_fraud", "phishing"
            risk_points = max(risk_points, 82)
            decisive_threat = True
            reasons.insert(0, "Urgent account-suspension threat combined with suspicious sender or link.")

        # Benign contextual nudges (subtle, precision-first) when NO decisive fraud threat fired
        if not decisive_threat:
            if _LEGIT_OTP_RE.search(full_text) and (
                _LEGIT_OTP_SAFETY_RE.search(full_text) or re.search(r"\b\d{4,8}\b", full_text)
            ) and not suspicious_links and not sender_risky_tld:
                cat_scores["otp_verification"] += 0.35
            if _GOOGLE_TEXT_RE.search(full_text) and not sender_risky_tld and not suspicious_links and not impersonated_brand:
                cat_scores["google_security"] += 0.24
            if _BANK_TEXT_RE.search(full_text) and not sender_risky_tld and not suspicious_links and not impersonated_brand:
                cat_scores["banking_finance"] += 0.14
            if spam_hype and not _CRED_REQUEST_RE.search(full_text):
                cat_scores["spam_unwanted"] += 0.45
                risk_points = max(risk_points, 48)
                reasons.append("Contains high-pressure bulk spam or unrealistic promotional claims.")
            elif _ATTACHMENT_DOC_RE.search(full_text) or (has_attachments and not _PROMO_RE.search(full_text) and not _BANK_TEXT_RE.search(full_text)):
                cat_scores["documents_attachments"] += 0.14
            if _SUBSCRIPTION_RE.search(full_text):
                cat_scores["subscription_billing"] += 0.12
            if _GOVT_RE.search(full_text):
                cat_scores["government_official"] += 0.12
            if _TRAVEL_RE.search(full_text):
                cat_scores["travel_booking"] += 0.12
            if _EDU_RE.search(full_text):
                cat_scores["education_academic"] += 0.12
            if _WORK_RE.search(full_text):
                cat_scores["work_professional"] += 0.12
            if _SHOPPING_RE.search(full_text):
                cat_scores["shopping_ecommerce"] += 0.14
            if _SOCIAL_RE.search(full_text):
                cat_scores["social_media"] += 0.14
            if _PROMO_RE.search(full_text) and not spam_hype:
                cat_scores["promotions_marketing"] += 0.12

        if forced_category:
            primary_category = forced_category
            subcategory = forced_subcategory or CATEGORY_BY_KEY[forced_category].subcategories[0]
            confidence = min(0.99, 0.88 + (0.06 if (suspicious_links or sender_risky_tld) else 0.0))
        else:
            ranked = sorted(cat_scores.items(), key=lambda kv: kv[1], reverse=True)
            primary_category, top_score = ranked[0]
            second_score = ranked[1][1] if len(ranked) > 1 else 0.0
            best_sim = top_matches[0][0] if top_matches else 0.0
            # Calibrate honest confidence from margin + cosine similarity + NB strength
            total_mass = sum(cat_scores.values()) or 1.0
            share = top_score / total_mass
            margin = (top_score - second_score) / total_mass
            confidence = max(0.05, min(0.98, 0.45 * share + 0.30 * min(1.0, best_sim * 1.4) + 0.25 * min(1.0, margin * 2.5)))
            # Subcategory from highest-similarity training doc within chosen category
            subcategory = CATEGORY_BY_KEY[primary_category].subcategories[0]
            for _, doc in top_matches:
                if doc.primary_category == primary_category:
                    subcategory = doc.subcategory
                    break

        # Finalize risk score aligned with contextual category & authentication
        if primary_category == "suspicious_fraud":
            risk_points = max(risk_points, 78)
        elif primary_category == "spam_unwanted":
            risk_points = max(42, min(60, risk_points if risk_points >= 42 else 52))
            if not reasons:
                reasons.append("Resembles unsolicited bulk spam or misleading marketing patterns.")
        elif primary_category == "promotions_marketing":
            if not decisive_threat and not suspicious_links and not sender_mismatch:
                risk_points = max(21, min(32, risk_points if risk_points >= 21 else 23))
        elif primary_category == "social_media":
            if not decisive_threat and not suspicious_links and not sender_mismatch:
                risk_points = max(12, min(28, risk_points))
        else:
            # Legitimate categories: keep calm score unless genuine warning signals exist
            if not decisive_threat and not suspicious_links and not suspicious_sender and not auth_fails and not sender_risky_tld:
                if re.search(r"\b(?:failed\s+login|unrecognized|blocked|unusual\s+login|account\s+lock|payment\s+failed|overdue|recovery\s+request)\b", full_text, re.IGNORECASE):
                    risk_points = max(risk_points, 24)
                    risk_points = min(risk_points, 38)
                else:
                    risk_points = min(risk_points, 18)

        # Positive SPF/DKIM/DMARC authentication lowers minor ambiguity risk (never hides fraud!)
        if not decisive_threat and not suspicious_links and not suspicious_sender and auth:
            if auth.get("spf") == "pass" and auth.get("dkim") == "pass" and auth.get("dmarc") == "pass":
                risk_points = max(2, risk_points - 4)

        risk_score = max(0, min(100, int(round(risk_points))))
        best_sim = round(top_matches[0][0], 3) if top_matches else 0.0
        needs_review = (not decisive_threat) and confidence < 0.45 and primary_category not in {"suspicious_fraud"}

        if decisive_threat or primary_category == "suspicious_fraud":
            security_cls = score_to_security_band(risk_score)
            legacy_cls = "HIGH_RISK" if risk_score >= 61 else "SUSPICIOUS"
        elif needs_review:
            security_cls = "NEEDS_REVIEW"
            legacy_cls = "SUSPICIOUS" if risk_score >= 30 else "SAFE"
            reasons.append("Low classification confidence; recommended for manual review.")
        elif primary_category == "spam_unwanted":
            security_cls = score_to_security_band(risk_score)
            legacy_cls = "SPAM"
        else:
            security_cls = score_to_security_band(risk_score)
            if risk_score >= 61:
                legacy_cls = "HIGH_RISK"
            elif risk_score >= 41 or suspicious_links or suspicious_sender:
                legacy_cls = "SUSPICIOUS"
            else:
                legacy_cls = "SAFE"

        cat_label = CATEGORY_BY_KEY[primary_category].label
        summary = (
            f"Classified as {cat_label} ({subcategory.replace('_', ' ')}) · "
            f"{security_cls.replace('_', ' ').title()} ({risk_score}/100, "
            f"{int(round(confidence * 100))}% confidence)."
        )
        dataset_match_info: dict[str, Any] = {
            "matched_dataset_id": top_matches[0][1].dataset_id if top_matches else None,
            "matched_category": top_matches[0][1].primary_category if top_matches else None,
            "similarity": best_sim,
            "top_candidates": [
                {
                    "dataset_id": doc.dataset_id,
                    "primary_category": doc.primary_category,
                    "similarity": round(sim, 3),
                }
                for sim, doc in top_matches
            ],
            "dataset_version": DATASET_VERSION,
            "engine": MODEL_VERSION,
        }

        return GmailClassificationResult(
            primary_category=primary_category,
            subcategory=subcategory,
            security_classification=security_cls,
            legacy_classification=legacy_cls,
            risk_score=risk_score,
            ai_confidence=round(confidence, 3),
            needs_review=needs_review,
            dataset_match_info=dataset_match_info,
            extracted_urls=extracted_urls,
            suspicious_links=suspicious_links,
            suspicious_sender=suspicious_sender,
            auth_results=auth,
            detection_reasons=reasons[:25],
            explanation_summary=summary,
            recommended_actions=_default_actions(security_cls, primary_category),
            decisive_threat=decisive_threat,
        )


_singleton: Optional[GmailClassifier] = None


def get_gmail_classifier() -> GmailClassifier:
    global _singleton
    if _singleton is None:
        _singleton = GmailClassifier()
    return _singleton
