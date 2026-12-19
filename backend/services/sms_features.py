"""Shared SMS preprocessing, label mapping, and stateless feature extraction.

Shared consistently between training scripts and online Scikit-learn inference
so there is zero preprocessing drift or train/test data leakage.
"""

from __future__ import annotations

import math
import re
import unicodedata
from typing import Dict, List, Optional, Sequence

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin

UNIFIED_CLASSES: List[str] = ["Legitimate", "Spam", "Scam", "Phishing"]

# Deterministic compatibility mapping from existing LoanShield fine-grained labels
# in contracts/fraud-categories.json to the 4 unified SMS safety classes.
PROJECT_TO_UNIFIED_LABEL: Dict[str, str] = {
    "no_clear_indicators": "Legitimate",
    "legitimate": "Legitimate",
    "suspicious_ad": "Spam",
    "spam": "Spam",
    "advance_fee": "Scam",
    "fake_approval": "Scam",
    "otp_harvesting": "Scam",
    "identity_theft": "Scam",
    "impersonation": "Scam",
    "scam": "Scam",
    "phishing_link": "Phishing",
    "phishing": "Phishing",
}

UNIFIED_TO_PROJECT_CATEGORIES: Dict[str, List[str]] = {
    "Legitimate": ["no_clear_indicators"],
    "Spam": ["suspicious_ad"],
    "Scam": [
        "advance_fee",
        "fake_approval",
        "otp_harvesting",
        "identity_theft",
        "impersonation",
    ],
    "Phishing": ["phishing_link"],
}

MAX_SMS_CHARS = 8000

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200d\ufeff]")
_WHITESPACE_RE = re.compile(r"\s+")

_URL_RE = re.compile(
    r"(https?://\S+|www\.\S+|\b[a-z0-9-]+\.(?:tk|ml|ga|cf|gq|xyz|loan|click|top|com|in|org|net)(?:/\S*)?)",
    re.IGNORECASE,
)
_SHORTENER_RE = re.compile(
    r"\b(bit\.ly|tinyurl\.com|cutt\.ly|shorturl\.at|goo\.gl|t\.co|rb\.gy|is\.gd)\b",
    re.IGNORECASE,
)
_FINANCIAL_KW_RE = re.compile(
    r"(?:₹|rs\.?|inr|\$|\b(?:lakh|lakhs|crore|crores|fee|fees|gst|charge|charges|upi|processing|advance|verification|kattanam|katnam|panam)\b|(?:கட்டணம்|முன்பணம்|பணம்|फ़ीस|फीस|शुल्क|पैसे))",
    re.IGNORECASE,
)
_CREDENTIAL_KW_RE = re.compile(
    r"(?:\b(?:otp|pin|mpin|cvv|aadhaar|aadhar|pan|kyc|password|passcode|bank\s*details|account\s*blocked)\b|(?:ஓடிபி|ஆதார்|பான்|கடவுச்சொல்|கணக்கு\s*தடை|ओटीपी|आधार|पैन|केवाईसी|पासवर्ड|खाता\s*बंद))",
    re.IGNORECASE,
)
_LEGIT_KW_RE = re.compile(
    r"(?:\b(?:official\s+branch|visit\s+branch|never\s+asks|no\s+advance\s+fee|customer\s+care|monthly\s+statement|paid\s+successfully)\b|(?:அதிகாரப்பூர்வ|வங்கி\s*கிளை|पहले\s*कोई\s*फ़ीस\s*नहीं|आधिकारिक\s*बैंक))",
    re.IGNORECASE,
)
_SENDER_HEADER_RE = re.compile(
    r"(?:(?:from|sender)\s*:\s*\S+|\b[A-Z]{2}-[A-Z0-9]{3,12}\b|\+?\d[\d\s-]{8,14}\d)",
    re.IGNORECASE,
)
_SPECIAL_CHAR_RE = re.compile(r"[!?₹$%:/@]")


def preprocess_classifier_text(
    text: Optional[str],
    *,
    max_chars: int = MAX_SMS_CHARS,
) -> str:
    """Clean SMS text safely while keeping URLs, currency, OTPs, sender IDs, and Tamil Unicode intact."""
    if text is None:
        raise ValueError("Message text must not be None.")
    if not isinstance(text, str):
        raise ValueError("Message text must be a string.")

    cleaned = unicodedata.normalize("NFC", text)
    cleaned = _CONTROL_CHAR_RE.sub(" ", cleaned)
    cleaned = _WHITESPACE_RE.sub(" ", cleaned).strip()

    if not cleaned:
        raise ValueError("Message text must not be empty or whitespace only.")

    if max_chars > 0 and len(cleaned) > max_chars:
        truncated = cleaned[:max_chars]
        last_space = truncated.rfind(" ")
        if last_space > int(max_chars * 0.75):
            truncated = truncated[:last_space]
        cleaned = truncated.strip()

    return cleaned


def map_to_unified_label(raw_label: Optional[str]) -> Optional[str]:
    """Map an existing dataset/project label or unified label to Legitimate/Spam/Scam/Phishing."""
    if raw_label is None or not isinstance(raw_label, str):
        return None
    key = raw_label.strip().lower().replace("-", "_").replace(" ", "_")
    if key in PROJECT_TO_UNIFIED_LABEL:
        return PROJECT_TO_UNIFIED_LABEL[key]
    for canonical in UNIFIED_CLASSES:
        if canonical.lower() == key:
            return canonical
    return None


def extract_sms_indicator_dict(text: str) -> Dict[str, float]:
    """Compute non-negative SMS structural & fraud-signal features for a single preprocessed message."""
    length = max(1, len(text))
    urls = _URL_RE.findall(text)
    shorteners = _SHORTENER_RE.findall(text)
    financial_hits = _FINANCIAL_KW_RE.findall(text)
    credential_hits = _CREDENTIAL_KW_RE.findall(text)
    legit_hits = _LEGIT_KW_RE.findall(text)
    sender_hits = _SENDER_HEADER_RE.findall(text)
    digits = sum(1 for ch in text if ch.isdigit())
    uppers = sum(1 for ch in text if ch.isalpha() and ch.isupper())
    alphas = max(1, sum(1 for ch in text if ch.isalpha()))
    specials = len(_SPECIAL_CHAR_RE.findall(text))

    return {
        "has_url": 1.0 if urls else 0.0,
        "url_count": float(min(len(urls), 5)),
        "has_shortener": 1.0 if shorteners else 0.0,
        "financial_kw_count": float(min(len(financial_hits), 8)),
        "credential_kw_count": float(min(len(credential_hits), 8)),
        "legit_signal_count": float(min(len(legit_hits), 5)),
        "sender_header_present": 1.0 if sender_hits else 0.0,
        "log_char_length": float(math.log1p(length)),
        "digit_ratio": float(digits / length),
        "uppercase_ratio": float(uppers / alphas),
        "special_char_count": float(min(specials, 20)),
    }


class SmsIndicatorTransformer(BaseEstimator, TransformerMixin):
    """Stateless Scikit-learn transformer producing a non-negative SMS indicator matrix."""

    FEATURE_NAMES: List[str] = [
        "has_url",
        "url_count",
        "has_shortener",
        "financial_kw_count",
        "credential_kw_count",
        "legit_signal_count",
        "sender_header_present",
        "log_char_length",
        "digit_ratio",
        "uppercase_ratio",
        "special_char_count",
    ]

    def fit(self, X: Sequence[str], y: Optional[Sequence[str]] = None) -> "SmsIndicatorTransformer":
        return self

    def transform(self, X: Sequence[str]) -> np.ndarray:
        rows = []
        for item in X:
            feats = extract_sms_indicator_dict(str(item))
            rows.append([feats[name] for name in self.FEATURE_NAMES])
        return np.asarray(rows, dtype=np.float64)
