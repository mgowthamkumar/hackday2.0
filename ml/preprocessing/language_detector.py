"""Multilingual script and lexical language detector for LoanShield AI."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Dict

TAMIL_RE = re.compile(r"[\u0B80-\u0BFF]")
DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
LATIN_RE = re.compile(r"[A-Za-z]")
UNSUPPORTED_SCRIPT_RE = re.compile(r"[\u0400-\u04FF\u4E00-\u9FFF\u3040-\u30FF\u0600-\u06FF]")

TANGLISH_MARKERS = re.compile(
    r"\b(vanakkam|ungal|unga|aagiduchu|pannunga|pannu|anuppunga|sollunga|"
    r"kattanam|katnam|panam|kadan|udane|ippove|seekiram|kattunga|venumna|"
    r"samdiyom|sammadi|evlo|evla|romba|ellarum|enna|yaar|thadai|aagum|irundhu|"
    r"kidaikkum|anuppu|vaanga|unga)\b",
    re.IGNORECASE,
)

HINGLISH_MARKERS = re.compile(
    r"\b(aapka|aapko|turant|abhi|jaldi|paisa|paise|bhejo|bhejein|bharo|bharein|"
    r"khata|band|ho\s+jayega|manzoor|kist|bina|kagaz|batao|batayein|kripya)\b",
    re.IGNORECASE,
)


@dataclass
class LanguageDetectionResult:
    code: str
    label: str
    supported: bool
    confidence: float
    tamil_chars: int
    devanagari_chars: int
    latin_chars: int

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def detect_language(text: str) -> LanguageDetectionResult:
    """Detect whether text is English, Tamil, Tanglish, Hindi, Mixed, or Unsupported."""
    cleaned = (text or "").strip()
    tamil_chars = len(TAMIL_RE.findall(cleaned))
    devanagari_chars = len(DEVANAGARI_RE.findall(cleaned))
    latin_chars = len(LATIN_RE.findall(cleaned))

    has_tamil = tamil_chars > 0
    has_hindi = devanagari_chars > 0
    has_latin = latin_chars > 0

    if UNSUPPORTED_SCRIPT_RE.search(cleaned) and not (has_tamil or has_hindi):
        return LanguageDetectionResult(
            code="unsupported",
            label="Unsupported script",
            supported=False,
            confidence=0.0,
            tamil_chars=tamil_chars,
            devanagari_chars=devanagari_chars,
            latin_chars=latin_chars,
        )

    if (has_tamil and has_latin) or (has_hindi and has_latin) or (has_tamil and has_hindi):
        label = "Mixed Tamil-English" if has_tamil else "Mixed Hindi-English"
        return LanguageDetectionResult(
            code="mixed",
            label=label,
            supported=True,
            confidence=0.94,
            tamil_chars=tamil_chars,
            devanagari_chars=devanagari_chars,
            latin_chars=latin_chars,
        )

    if has_tamil:
        return LanguageDetectionResult(
            code="tamil",
            label="Tamil (தமிழ்)",
            supported=True,
            confidence=0.97,
            tamil_chars=tamil_chars,
            devanagari_chars=devanagari_chars,
            latin_chars=latin_chars,
        )

    if has_hindi:
        return LanguageDetectionResult(
            code="hindi",
            label="Hindi (हिन्दी)",
            supported=True,
            confidence=0.97,
            tamil_chars=tamil_chars,
            devanagari_chars=devanagari_chars,
            latin_chars=latin_chars,
        )

    if has_latin and TANGLISH_MARKERS.search(cleaned):
        return LanguageDetectionResult(
            code="tanglish",
            label="Tanglish (Tamil in English script)",
            supported=True,
            confidence=0.88,
            tamil_chars=tamil_chars,
            devanagari_chars=devanagari_chars,
            latin_chars=latin_chars,
        )

    if has_latin and HINGLISH_MARKERS.search(cleaned):
        return LanguageDetectionResult(
            code="mixed",
            label="Mixed Hindi-English (Hinglish)",
            supported=True,
            confidence=0.85,
            tamil_chars=tamil_chars,
            devanagari_chars=devanagari_chars,
            latin_chars=latin_chars,
        )

    return LanguageDetectionResult(
        code="english",
        label="English",
        supported=True,
        confidence=0.92,
        tamil_chars=tamil_chars,
        devanagari_chars=devanagari_chars,
        latin_chars=latin_chars,
    )
