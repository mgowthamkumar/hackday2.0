"""Multilingual text normalization for on-device LoanShield ML inference."""

from __future__ import annotations

import re
from typing import Dict

TANGLISH_TOKEN_MAP: Dict[str, str] = {
    "ungal": "your",
    "unga": "your",
    "kadan": "loan",
    "aagiduchu": "approved",
    "samdiyom": "approved",
    "sammadi": "approved",
    "udane": "immediately",
    "ippove": "immediately",
    "seekiram": "quickly",
    "pannunga": "do",
    "pannu": "do",
    "anuppunga": "send",
    "anuppu": "send",
    "anup": "send",
    "sollunga": "tell",
    "kattanam": "fee",
    "katnam": "fee",
    "panam": "money",
    "kattunga": "pay",
    "thadai": "blocked",
    "aagum": "will",
    "irundhu": "from",
    "kidaikkum": "available",
    "vanakkam": "hello",
    "venumna": "if needed",
    "mudhal": "advance",
    "pera": "receive",
    "nimishathula": "minutes",
    "paperwork": "documents",
    "illamal": "without",
}

HINGLISH_TOKEN_MAP: Dict[str, str] = {
    "aapka": "your",
    "aapko": "you",
    "turant": "immediately",
    "abhi": "now",
    "jaldi": "quickly",
    "paisa": "money",
    "paise": "money",
    "bhejo": "send",
    "bhejein": "send",
    "bharo": "pay",
    "bharein": "pay",
    "khata": "account",
    "band": "blocked",
    "manzoor": "approved",
    "bina": "without",
    "kagaz": "documents",
    "batao": "tell",
    "batayein": "tell",
}

INDIC_PHRASE_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(प्रोसेसिंग\s*फ़ीस|प्रोसेसिंग\s*फीस|अग्रिम\s*शुल्क|पंजीकरण\s*फ़ीस|वेरिफिकेशन\s*चार्ज|फ़ीस|फीस|शुल्क|चार्ज)"), " processing fee advance "),
    (re.compile(r"(ओटीपी|यूपीआई\s*पिन|एटीएम\s*पिन|पिन|पासवर्ड)"), " otp pin "),
    (re.compile(r"(आधार|पैन\s*कार्ड|पैन\s*नंबर|बैंक\s*विवरण|बैंक\s*स्टेटमेंट|खाता\s*संख्या|केवाईसी\s*दस्तावेज़)"), " aadhaar pan kyc bank details "),
    (re.compile(r"(आरबीआई|बैंक\s*अधिकारी|सरकारी\s*योजना|सरकारी\s*ऋण|आधिकारिक\s*सूचना|खाता\s*बंद)"), " official rbi notice account blocked "),
    (re.compile(r"(बिना\s*दस्तावेज़|बिना\s*कागज़ात|बिना\s*सिबिल|गारंटीड|पक्का\s*लोन|मंज़ूर)"), " guaranteed approved without documents "),
    (re.compile(r"(तुरंत|जल्दी|आखिरी\s*मौका|केवल\s*आज|सीमित\s*समय|शून्य\s*ब्याज)"), " urgent limited offer today only zero interest "),
    (re.compile(r"(लिंक|क्लिक\s*करें|डाउनलोड)"), " link click "),
    (re.compile(r"(आधिकारिक\s*बैंक|बैंक\s*शाखा|नियमित\s*जाँच|पहले\s*कोई\s*फ़ीस\s*नहीं)"), " official branch no advance fee "),
    (re.compile(r"(செயல்பாட்டு\s*கட்டணம்|முன்பணக்\s*கட்டணம்|முன்பணம்|கட்டணம்)"), " processing fee advance "),
    (re.compile(r"(ஓடிபி|பின்\s*எண்|கடவுச்சொல்)"), " otp pin "),
    (re.compile(r"(ஆதார்|பான்\s*கார்டு|வங்கி\s*அறிக்கை|வங்கி\s*விவரம்)"), " aadhaar pan bank details "),
    (re.compile(r"(ஆர்பிஐ|வங்கி\s*அதிகாரி|கணக்கு\s*தடை|கணக்கு\s*முடக்கப்படும்)"), " official rbi notice account blocked "),
]

URL_RE = re.compile(
    r"(https?://\S+|www\.\S+|\b[a-z0-9-]+\.(?:tk|ml|ga|cf|gq|xyz|loan|click|top|com|in|org|net)(?:/\S*)?)",
    re.IGNORECASE,
)
SHORTENER_RE = re.compile(r"\b(bit\.ly|tinyurl\.com|cutt\.ly|shorturl\.at|goo\.gl|t\.co)\b", re.IGNORECASE)
CURRENCY_RE = re.compile(r"(?:₹|rs\.?|inr)\s*[\d,]+(?:\s*(?:lakh|lakhs|crore|crores))?", re.IGNORECASE)


def normalize_tanglish(text: str) -> str:
    """Append canonical English semantic hints for Tanglish tokens without erasing original tokens."""
    tokens = []
    for word in text.split():
        clean = re.sub(r"[^\w]", "", word).lower()
        mapped = TANGLISH_TOKEN_MAP.get(clean)
        if mapped:
            tokens.append(f"{word} {mapped}")
        else:
            tokens.append(word)
    return " ".join(tokens)


def normalize_hinglish(text: str) -> str:
    """Append canonical English semantic hints for Hinglish tokens."""
    tokens = []
    for word in text.split():
        clean = re.sub(r"[^\w]", "", word).lower()
        mapped = HINGLISH_TOKEN_MAP.get(clean)
        if mapped:
            tokens.append(f"{word} {mapped}")
        else:
            tokens.append(word)
    return " ".join(tokens)


def normalize_for_model(text: str) -> str:
    """Normalize whitespace, mask URLs/currency, and enrich Tanglish/Hinglish/Indic terms."""
    collapsed = re.sub(r"\s+", " ", (text or "").strip())
    enriched = normalize_hinglish(normalize_tanglish(collapsed))
    for pattern, hint in INDIC_PHRASE_HINTS:
        if pattern.search(collapsed):
            enriched = f"{enriched} {hint}"
    enriched = SHORTENER_RE.sub(" __SHORTENER_URL__ ", enriched)
    enriched = URL_RE.sub(" __URL__ ", enriched)
    enriched = CURRENCY_RE.sub(" __MONEY__ ", enriched)
    return re.sub(r"\s+", " ", enriched).strip()
