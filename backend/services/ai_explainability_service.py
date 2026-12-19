"""Modular AI Explainability Service for LoanShield AI.

Translates structured outputs from the Unified AI Risk Engine into concise,
non-technical English and Tamil explanations with traceable evidence, source
attribution, deduplication, partial-failure disclosures, and zero fabricated claims.
"""

from __future__ import annotations

import re
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional, Sequence, Set, Tuple

ExplanationLanguage = Literal["en", "ta"]
SeverityLevel = Literal["low", "medium", "high", "critical"]

# Severity ranking used to prioritize and deduplicate indicators
_SEVERITY_RANK: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}

# Canonical source attribution labels (Part A)
_SOURCE_LABELS: Dict[str, str] = {
    "sklearn_classifier": "Classifier",
    "url_security": "URL security engine",
    "rule_engine": "Rule engine",
    "pgvector_semantic_search": "Semantic similarity",
    "ai_risk_engine": "Risk engine",
}

_SOURCE_LABELS_TA: Dict[str, str] = {
    "sklearn_classifier": "உரை வகைப்பாடு மாதிரி (Classifier)",
    "url_security": "இணைப்பு பாதுகாப்பு அமைப்பு (URL security engine)",
    "rule_engine": "விதிமுறை சோதனை (Rule engine)",
    "pgvector_semantic_search": "ஒத்த செய்தி தேடல் (Semantic similarity)",
    "ai_risk_engine": "ஆபத்து மதிப்பீட்டு அமைப்பு (Risk engine)",
}

# Patterns blocked from leaked evidence fields
_SENSITIVE_EVIDENCE_RE = re.compile(
    r"(?:postgres(?:ql)?://|bearer\s+[A-Za-z0-9._-]+|sk-[A-Za-z0-9]{12,}|password\s*=|secret\s*=)",
    re.I,
)


class ExplainabilityError(RuntimeError):
    """Base error raised by the AI Explainability service."""


class ExplainabilityInputError(ValueError):
    """Raised when assessment data or language selection is invalid."""


class TrustedAssessmentNotFoundError(LookupError):
    """Raised when an analysis_id is missing, expired, or unauthorized."""


@dataclass(frozen=True)
class IndicatorCopy:
    """Bilingual non-technical explanation template for an indicator code."""

    category: str
    default_severity: SeverityLevel
    title_en: str
    title_ta: str
    explanation_en: str
    explanation_ta: str
    confidence_label_en: str
    action_en: str
    action_ta: str


_INDICATOR_CATALOG: Dict[str, IndicatorCopy] = {
    "OTP_HARVESTING_REQUEST": IndicatorCopy(
        category="OTP and credential theft",
        default_severity="critical",
        title_en="Asks for secret OTP or PIN",
        title_ta="ரகசிய OTP அல்லது PIN கேட்கப்படுகிறது",
        explanation_en="This message asks you to share a one-time password (OTP), PIN, CVV, or password. Genuine banks and lenders never ask for these codes.",
        explanation_ta="இந்தச் செய்தி உங்கள் OTP, PIN, CVV அல்லது கடவுச்சொல்லைப் பகிரக் கோருகிறது. உண்மையான வங்கிகள் ஒருபோதும் இவற்றைக் கேட்காது.",
        confidence_label_en="Explicit rule pattern match (not a statistical probability)",
        action_en="Do not reply with or share any OTP, PIN, CVV, or password.",
        action_ta="எந்தவொரு OTP, PIN, CVV அல்லது கடவுச்சொல்லையும் பகிராதீர்கள்.",
    ),
    "CREDENTIAL_HARVESTING_REQUEST": IndicatorCopy(
        category="OTP and credential theft",
        default_severity="high",
        title_en="Requests sensitive identity or bank details",
        title_ta="முக்கிய அடையாள அல்லது வங்கி விவரங்கள் கேட்கப்படுகின்றன",
        explanation_en="The message asks you to send Aadhaar, PAN, card details, or bank information over chat or an unverified channel.",
        explanation_ta="ஆதார், பான் கார்டு, அட்டை எண் அல்லது வங்கி விவரங்களைச் செய்தி வழியாக அனுப்பக் கோருகிறது.",
        confidence_label_en="Explicit rule pattern match (not a statistical probability)",
        action_en="Never send Aadhaar, PAN, or card photos to unverified phone numbers or chat links.",
        action_ta="சரிபார்க்கப்படாத எண்களுக்கு ஆதார், பான் அல்லது வங்கி விவரங்களை அனுப்பாதீர்கள்.",
    ),
    "ADVANCE_PAYMENT_REQUEST": IndicatorCopy(
        category="Advance-payment fraud",
        default_severity="high",
        title_en="Asks for an upfront loan fee",
        title_ta="கடன் வழங்குவதற்கு முன் கட்டணம் கேட்கப்படுகிறது",
        explanation_en="The message asks you to pay a processing, release, GST, or verification fee before receiving loan funds—a classic advance-fee scam pattern.",
        explanation_ta="கடன் தொகை கிடைப்பதற்கு முன்பே செயல்பாட்டு அல்லது முன்பணக் கட்டணம் செலுத்தக் கோருகிறது. இது முன்பண மோசடியின் முக்கிய அறிகுறியாகும்.",
        confidence_label_en="Explicit rule pattern match (not a statistical probability)",
        action_en="Never pay any upfront fee via UPI or transfer to unlock or release a loan.",
        action_ta="கடன் பெற முன்பணமாக எந்தக் கட்டணத்தையும் UPI அல்லது வங்கி மூலம் செலுத்தாதீர்கள்.",
    ),
    "URGENT_PAYMENT_REQUEST": IndicatorCopy(
        category="Advance-payment fraud",
        default_severity="medium",
        title_en="Pressures you to act immediately",
        title_ta="உடனடியாகச் செயல்பட அவசரப்படுத்துகிறது",
        explanation_en="The message uses tight deadlines or urgency ('immediately', 'within 1 hour') to rush you before you can verify the offer.",
        explanation_ta="நீங்கள் சரிபார்ப்பதற்கு முன் அவசரமாகப் பணம் அல்லது தகவல் அனுப்ப அழுத்தம் கொடுக்கிறது.",
        confidence_label_en="Explicit urgency keyword match (not a statistical probability)",
        action_en="Pause and verify directly through your bank's official app or branch before taking action.",
        action_ta="அவசரப்படாமல், வங்கியின் அதிகாரப்பூர்வ செயலி அல்லது கிளை மூலம் சரிபார்க்கவும்.",
    ),
    "FAKE_LOAN_APPROVAL_FEE": IndicatorCopy(
        category="Fake loan offers",
        default_severity="high",
        title_en="Unverified instant or zero-document loan claim",
        title_ta="ஆவணம் இல்லாத உடனடி கடன் வாக்குறுதி",
        explanation_en="The message promises guaranteed or instant loan approval without normal credit checks or documentation.",
        explanation_ta="வழக்கமான சரிபார்ப்பு அல்லது ஆவணங்கள் இல்லாமல் உடனடி கடன் உறுதி எனக் கூறுகிறது.",
        confidence_label_en="Explicit rule pattern match (not a statistical probability)",
        action_en="Verify lender registration with RBI before sharing details or accepting unsolicited loan offers.",
        action_ta="அனுமதி பெறாத கடன் சலுகைகளை நம்புவதற்கு முன் RBI பதிவு பெற்ற நிறுவனமா எனச் சரிபார்க்கவும்.",
    ),
    "UNEXPECTED_REWARD_LURE": IndicatorCopy(
        category="Fake loan offers",
        default_severity="medium",
        title_en="Unsolicited cashback or prize lure",
        title_ta="தேவையற்ற பரிசு அல்லது கேஷ்பேக் கவர்ச்சி",
        explanation_en="The message promotes unexpected rewards, refunds, or zero-interest bonuses designed to entice clicks or replies.",
        explanation_ta="எதிர்பாராத பரிசு, பணத் திரும்பப் பெறல் அல்லது போனஸ் ஆசை காட்டி கவனத்தை ஈர்க்கிறது.",
        confidence_label_en="Explicit rule pattern match (not a statistical probability)",
        action_en="Ignore unsolicited prize, refund, or bonus claims unless verified in your official bank app.",
        action_ta="அதிகாரப்பூர்வ செயலியில் உறுதிப்படுத்தாமல் இதுபோன்ற பரிசுச் செய்திகளைத் தவிர்க்கவும்.",
    ),
    "ACCOUNT_SUSPENSION_THREAT": IndicatorCopy(
        category="KYC and account threats",
        default_severity="high",
        title_en="Threatens bank account blocking",
        title_ta="வங்கி கணக்கு முடக்கப்படும் என மிரட்டல்",
        explanation_en="The message warns that your bank account will be blocked or frozen unless you comply quickly.",
        explanation_ta="உடனே பதிலளிக்காவிட்டால் உங்கள் வங்கி கணக்கு முடக்கப்படும் என அச்சுறுத்துகிறது.",
        confidence_label_en="Explicit rule pattern match (not a statistical probability)",
        action_en="Check your account status directly in your bank's official app or customer care helpline.",
        action_ta="உங்கள் வங்கியின் அதிகாரப்பூர்வ செயலி அல்லது வாடிக்கையாளர் சேவை மையத்தைத் தொடர்புகொண்டு சரிபார்க்கவும்.",
    ),
    "KYC_UPDATE_REQUEST": IndicatorCopy(
        category="KYC and account threats",
        default_severity="medium",
        title_en="Urgent KYC, Aadhaar, or PAN update demand",
        title_ta="அவசர KYC, ஆதார் அல்லது பான் புதுப்பிப்பு கோரிக்கை",
        explanation_en="The message claims your KYC is expired or pending and asks for urgent updates outside official banking channels.",
        explanation_ta="உங்கள் KYC காலாவதியாகிவிட்டதாகக் கூறி, அதிகாரப்பூர்வமற்ற முறையில் உடனே புதுப்பிக்கச் சொல்கிறது.",
        confidence_label_en="Explicit rule pattern match (not a statistical probability)",
        action_en="Complete KYC updates only inside an official bank branch or verified banking app.",
        action_ta="KYC புதுப்பிப்புகளை அதிகாரப்பூர்வ வங்கி கிளை அல்லது வங்கி செயலி வழியாக மட்டுமே செய்யவும்.",
    ),
    "PHISHING_URL_DETECTED": IndicatorCopy(
        category="Suspicious URLs",
        default_severity="high",
        title_en="Suspicious web link detected",
        title_ta="சந்தேகத்திற்கிடமான இணைய இணைப்பு கண்டறியப்பட்டது",
        explanation_en="Automated link inspection flagged structural, domain, or phishing patterns on a URL included in this message.",
        explanation_ta="செய்தியில் உள்ள இணைய இணைப்பில் சந்தேகத்திற்கிடமான டொமைன் அல்லது மோசடி அமைப்பு கண்டறியப்பட்டது.",
        confidence_label_en="Heuristic URL risk indicator (not a statistical probability)",
        action_en="Do not tap or open the link. Visit your bank only by typing its official address yourself.",
        action_ta="இந்த இணைப்பைத் திறக்க வேண்டாம். வங்கியின் அதிகாரப்பூர்வ முகவரியை நீங்களே தட்டச்சு செய்து செல்லவும்.",
    ),
    "URL_SHORTENER_DETECTED": IndicatorCopy(
        category="Suspicious URLs",
        default_severity="medium",
        title_en="Shortened web link hides destination",
        title_ta="சுருக்கப்பட்ட இணைப்பு உண்மையான முகவரியை மறைக்கிறது",
        explanation_en="The message uses a URL shortener that conceals the real website destination before you click.",
        explanation_ta="சுருக்கப்பட்ட இணைய இணைப்பு (short link) நீங்கள் செல்லும் உண்மையான தளத்தை மறைக்கிறது.",
        confidence_label_en="Known URL shortener domain match",
        action_en="Avoid clicking shortened links in financial or loan messages.",
        action_ta="கடன் தொடர்பான செய்திகளில் வரும் சுருக்கப்பட்ட இணைப்புகளைக் கிளிக் செய்யாதீர்கள்.",
    ),
    "UNSAFE_URL_SCHEME": IndicatorCopy(
        category="Suspicious URLs",
        default_severity="critical",
        title_en="Unsafe non-web link scheme",
        title_ta="பாதுகாப்பற்ற இணைப்பு வடிவம்",
        explanation_en="The message includes a non-standard link scheme (such as javascript:, data:, or intent:) that can trigger unsafe behavior.",
        explanation_ta="இந்தச் செய்தியில் பாதுகாப்பற்ற இணைப்பு வடிவம் உள்ளது; இது சாதனத்திற்கு ஆபத்தை ஏற்படுத்தக்கூடும்.",
        confidence_label_en="Deterministic URL scheme violation",
        action_en="Never open or copy unsafe script or app-intent links.",
        action_ta="இத்தகைய பாதுகாப்பற்ற இணைப்புகளை ஒருபோதும் திறக்காதீர்கள்.",
    ),
    "URL_IP_ADDRESS_HOST": IndicatorCopy(
        category="Suspicious URLs",
        default_severity="high",
        title_en="Link uses raw IP address instead of a bank domain",
        title_ta="வங்கி பெயருக்குப் பதிலாக எண் IP முகவரி பயன்படுத்தப்பட்டுள்ளது",
        explanation_en="The link points directly to a numeric IP address rather than a verified institution domain name.",
        explanation_ta="இந்த இணைப்பு அதிகாரப்பூர்வ டொமைன் பெயருக்குப் பதிலாக நேரடி IP எண்ணைப் பயன்படுத்துகிறது.",
        confidence_label_en="Deterministic structural URL indicator",
        action_en="Legitimate financial portals use official domains, not raw IP links—do not open this link.",
        action_ta="உண்மையான வங்கிகள் IP முகவரி இணைப்புகளை அனுப்பாது; இதைத் திறக்காதீர்கள்.",
    ),
    "URL_UNICODE_HOMOGRAPH": IndicatorCopy(
        category="Suspicious URLs",
        default_severity="high",
        title_en="Lookalike Unicode characters in domain",
        title_ta="போலி எழுத்துருக்கள் கொண்ட டொமைன் பெயர்",
        explanation_en="The domain mixes non-ASCII lookalike characters or Punycode tricks that can mimic trusted websites.",
        explanation_ta="நம்பகமான தளத்தைப் போலத் தோன்றும் வகையில் மாற்று எழுத்துருக்கள் இதில் பயன்படுத்தப்பட்டுள்ளன.",
        confidence_label_en="Deterministic IDN/homograph heuristic",
        action_en="Do not open lookalike domains or enter login credentials.",
        action_ta="இதுபோன்ற போலித் தோற்ற டொமைன்களில் உள்நுழையாதீர்கள்.",
    ),
    "URL_BRAND_IMPERSONATION": IndicatorCopy(
        category="Brand impersonation",
        default_severity="high",
        title_en="Web address mimics a known financial brand",
        title_ta="பிரபல வங்கி அல்லது நிதி நிறுவனத்தின் பெயரைப் போலியாகப் பயன்படுத்துகிறது",
        explanation_en="The link domain places a financial brand name inside an unofficial or misspelled host.",
        explanation_ta="அதிகாரப்பூர்வமற்ற இணைய முகவரியில் பிரபல வங்கி அல்லது நிதி நிறுவனத்தின் பெயர் சேர்க்கப்பட்டுள்ளது.",
        confidence_label_en="Brand similarity & domain mismatch heuristic",
        action_en="Check the main domain carefully and navigate only to the institution's verified official website.",
        action_ta="முகவரியின் முதன்மை டொமைனைச் சரிபார்த்து அதிகாரப்பூர்வ இணையதளத்தை மட்டும் பயன்படுத்தவும்.",
    ),
    "BANKING_IMPERSONATION": IndicatorCopy(
        category="Brand impersonation",
        default_severity="high",
        title_en="Claims to be RBI or an official authority",
        title_ta="RBI அல்லது அரசு அமைப்பைப் போல ஆள்மாறாட்டம் செய்கிறது",
        explanation_en="The message invokes RBI, government subsidy schemes, or bank loan departments alongside unverified claims.",
        explanation_ta="ரிசர்வ் வங்கி (RBI) அல்லது அரசுத் திட்டம் என்ற பெயரில் சரிபார்க்கப்படாத தகவலை அனுப்புகிறது.",
        confidence_label_en="Explicit impersonation phrase match (not a statistical probability)",
        action_en="Remember that RBI does not sanction personal loans or charge release fees via SMS.",
        action_ta="RBI தனிநபர் கடன்களை SMS மூலம் வழங்குவதில்லை என்பதை நினைவில் கொள்ளுங்கள்.",
    ),
    "SUSPICIOUS_SENDER_PATTERN": IndicatorCopy(
        category="Suspicious sender patterns",
        default_severity="low",
        title_en="Asks to contact a private phone or chat handle",
        title_ta="தனிப்பட்ட தொலைபேசி அல்லது சாட் எண்ணில் தொடர்புகொள்ளக் கோருகிறது",
        explanation_en="The message points to a personal mobile number, WhatsApp, or Telegram handle instead of an official institutional channel.",
        explanation_ta="அதிகாரப்பூர்வ சேவைக்குப் பதிலாக தனிப்பட்ட மொபைல் எண் அல்லது வாட்ஸ்அப் எண்ணில் பேச அழைக்கிறது.",
        confidence_label_en="Sender pattern heuristic",
        action_en="Do not transfer money or share KYC documents with personal chat numbers.",
        action_ta="தனிப்பட்ட சாட் எண்களுக்குப் பணம் அல்லது ஆவணங்களை அனுப்பாதீர்கள்.",
    ),
    "SEMANTIC_SIMILARITY_MATCH": IndicatorCopy(
        category="Similar historical scam patterns",
        default_severity="medium",
        title_en="Matches previously indexed scam patterns",
        title_ta="முன்னர் பதிவான மோசடி செய்தி வடிவத்துடன் ஒத்துப்போகிறது",
        explanation_en="Vector search found strong semantic similarity between this message and previously flagged scam/phishing records in your scoped index.",
        explanation_ta="இந்தச் செய்தி முன்னர் அடையாளம் காணப்பட்ட மோசடி செய்திகளின் பொருள் அமைப்புடன் ஒத்துப்போகிறது.",
        confidence_label_en="Cosine vector similarity (heuristic match, not fraud probability)",
        action_en="Treat the offer cautiously and independently verify the sender before responding.",
        action_ta="இச்செய்தியை எச்சரிக்கையுடன் அணுகி, அனுப்பியவரைத் தனியாகச் சரிபார்க்கவும்.",
    ),
    "CLASSIFIER_SCAM_PREDICTION": IndicatorCopy(
        category="Automated message classification",
        default_severity="high",
        title_en="Text classifier matched scam language",
        title_ta="உரை வகைப்பாடு மாதிரி மோசடி மொழி வடிவத்தைக் கண்டறிந்தது",
        explanation_en="The local Scikit-learn classifier identified wording and SMS structure closely matching financial scam examples.",
        explanation_ta="உள்ளூர் இயந்திர கற்றல் மாதிரி இந்தச் செய்தியின் சொற்கள் நிதி மோசடி வடிவத்துடன் பொருந்துவதாகக் கண்டறிந்தது.",
        confidence_label_en="Classifier score on synthetic benchmark (real-world calibration unverified)",
        action_en="Do not send upfront payments, PINs, or personal documents based on this message.",
        action_ta="இந்தச் செய்தியை நம்பி பணம், PIN அல்லது ஆவணங்களை அனுப்பாதீர்கள்.",
    ),
    "CLASSIFIER_PHISHING_PREDICTION": IndicatorCopy(
        category="Automated message classification",
        default_severity="high",
        title_en="Text classifier matched phishing language",
        title_ta="உரை வகைப்பாடு மாதிரி ஃபிஷிங் வடிவத்தைக் கண்டறிந்தது",
        explanation_en="The local Scikit-learn classifier identified link-lure or credential-phishing patterns in the text.",
        explanation_ta="தனிப்பட்ட விவரங்களைத் திருடும் ஃபிஷிங் இணைப்பு வடிவத்தை வகைப்பாடு மாதிரி கண்டறிந்தது.",
        confidence_label_en="Classifier score on synthetic benchmark (real-world calibration unverified)",
        action_en="Avoid clicking embedded links or entering bank/OTP details on linked pages.",
        action_ta="செய்தியில் உள்ள இணைப்புகளைத் திறந்து வங்கி/OTP விவரங்களை உள்ளிடாதீர்கள்.",
    ),
    "CLASSIFIER_SPAM_PREDICTION": IndicatorCopy(
        category="Automated message classification",
        default_severity="medium",
        title_en="Text classifier flagged promotional spam cues",
        title_ta="விளம்பர அல்லது ஸ்பேம் அறிகுறிகள் கண்டறியப்பட்டன",
        explanation_en="The message resembles unsolicited promotional or high-pressure loan advertising.",
        explanation_ta="இந்தச் செய்தி தேவையற்ற விளம்பரக் கடன் செய்தியைப் போலத் தெரிகிறது.",
        confidence_label_en="Classifier score on synthetic benchmark (real-world calibration unverified)",
        action_en="Verify whether the lender is RBI-registered before engaging with unsolicited loan ads.",
        action_ta="தேவையற்ற கடன் விளம்பரங்களைப் பின்பற்றும் முன் நிறுவனம் முறையானதா எனச் சரிபார்க்கவும்.",
    ),
    "PARTIAL_COMPONENT_UNAVAILABLE": IndicatorCopy(
        category="System and coverage notices",
        default_severity="medium",
        title_en="One or more detection components were unavailable",
        title_ta="சில பகுப்பாய்வு கூறுகள் கிடைக்கவில்லை",
        explanation_en="Not every detection component ran during this check, so hidden warning signs could remain undetected.",
        explanation_ta="இந்தச் சோதனையின்போது அனைத்துப் பாதுகாப்பு கூறுகளும் இயங்கவில்லை; எனவே முழுமையான உறுதி இல்லை.",
        confidence_label_en="System telemetry disclosure",
        action_en="Verify the lender independently before trusting this message because coverage was incomplete.",
        action_ta="பகுப்பாய்வு முழுமையடையாததால், செய்தியை நம்புவதற்கு முன் தனியாகச் சரிபார்க்கவும்.",
    ),
}

# Fallback prefix/code mapping for granular URL security indicators
_URL_SUBINDICATOR_DEFAULT = IndicatorCopy(
    category="Suspicious URLs",
    default_severity="medium",
    title_en="Suspicious link structure indicator",
    title_ta="சந்தேகத்திற்கிடமான இணைப்பு அமைப்பு",
    explanation_en="Link inspection detected structural anomalies (such as unusual TLD, subdomain spoofing, redirects, or encoding) in a URL.",
    explanation_ta="இணைய இணைப்பின் முகவரி அமைப்பில் சந்தேகத்திற்கிடமான கூறுகள் கண்டறியப்பட்டன.",
    confidence_label_en="Heuristic URL structural check (not a statistical probability)",
    action_en="Inspect the website domain carefully and avoid opening unverified loan links.",
    action_ta="சரிபார்க்கப்படாத கடன் இணைப்புகளைத் திறப்பதைத் தவிர்க்கவும்.",
)


def sanitize_evidence_reference(raw_evidence: Optional[str]) -> Optional[str]:
    """Ensure evidence strings never expose secrets, vectors, or oversized raw dumps."""
    if raw_evidence is None:
        return None
    cleaned = str(raw_evidence).strip()
    if not cleaned:
        return None
    if _SENSITIVE_EVIDENCE_RE.search(cleaned):
        return "[redacted sensitive pattern]"
    # Strip control chars / newlines
    cleaned = re.sub(r"[\r\n\t]+", " ", cleaned)
    if len(cleaned) > 120:
        cleaned = cleaned[:117] + "..."
    return cleaned


def _format_component_names(components: Sequence[str], lang: ExplanationLanguage) -> str:
    labels_en = {
        "bge_embeddings": "semantic embedding generator (BGE)",
        "sklearn_classifier": "text classifier",
        "pgvector_semantic_search": "historical scam similarity search (pgvector)",
        "url_security": "URL security scanner",
        "rule_engine": "fraud keyword & pattern rules",
    }
    labels_ta = {
        "bge_embeddings": "பொருள் வெக்டர் அமைப்பு (BGE)",
        "sklearn_classifier": "உரை வகைப்பாடு மாதிரி",
        "pgvector_semantic_search": "ஒத்த மோசடி செய்தி தேடல் (pgvector)",
        "url_security": "இணைப்பு பாதுகாப்பு சோதனை",
        "rule_engine": "விதிமுறை சோதனை",
    }
    mapping = labels_ta if lang == "ta" else labels_en
    return ", ".join(mapping.get(c, c) for c in components)


class TrustedAssessmentStore:
    """Ephemeral, bounded, privacy-preserving cache of server-computed risk results.

    Stores ONLY structured risk assessment metadata (never raw SMS messages or raw vectors),
    scoped strictly by authenticated/validated owner identifier to prevent cross-user leaks
    or client-side risk spoofing.
    """

    def __init__(self, max_entries: int = 256, ttl_seconds: int = 900) -> None:
        self._max_entries = max_entries
        self._ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._items: OrderedDict[str, Tuple[float, str, Dict[str, Any]]] = OrderedDict()

    def _evict_expired(self, now: float) -> None:
        expired = [k for k, (ts, _, _) in self._items.items() if (now - ts) > self._ttl_seconds]
        for k in expired:
            self._items.pop(k, None)

    def put(self, assessment: Dict[str, Any], *, owner_id: Optional[str]) -> None:
        analysis_id = str(assessment.get("analysis_id") or "").strip()
        if not analysis_id:
            return
        owner_key = owner_id or "__anonymous__"
        now = time.monotonic()
        # Keep a shallow defensive copy without allowing raw SMS injection
        sanitized_copy = {k: v for k, v in assessment.items() if k not in {"message", "raw_text", "embedding"}}
        with self._lock:
            self._evict_expired(now)
            self._items[analysis_id] = (now, owner_key, sanitized_copy)
            self._items.move_to_end(analysis_id)
            while len(self._items) > self._max_entries:
                self._items.popitem(last=False)

    def get(self, analysis_id: str, *, owner_id: Optional[str]) -> Dict[str, Any]:
        key = str(analysis_id or "").strip()
        if not key:
            raise TrustedAssessmentNotFoundError("analysis_id must not be empty.")
        requester_key = owner_id or "__anonymous__"
        now = time.monotonic()
        with self._lock:
            self._evict_expired(now)
            entry = self._items.get(key)
            if entry is None:
                raise TrustedAssessmentNotFoundError(
                    "Analysis record was not found or has expired. Submit the message text directly for fresh analysis."
                )
            _, record_owner, data = entry
            if record_owner != requester_key:
                raise TrustedAssessmentNotFoundError(
                    "Analysis record is not accessible for the current user context."
                )
            return dict(data)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


_trusted_store = TrustedAssessmentStore()


def store_trusted_assessment(assessment: Dict[str, Any], *, owner_id: Optional[str]) -> None:
    """Record a sanitized server-generated risk assessment in ephemeral cache."""
    _trusted_store.put(assessment, owner_id=owner_id)


def get_trusted_assessment(analysis_id: str, *, owner_id: Optional[str]) -> Dict[str, Any]:
    """Retrieve a server-generated risk assessment only for the owning user scope."""
    return _trusted_store.get(analysis_id, owner_id=owner_id)


def clear_trusted_assessments() -> None:
    """Reset ephemeral trusted assessment cache (intended for tests)."""
    _trusted_store.clear()


class AiExplainabilityService:
    """Converts AiRiskEngine structured outputs into end-user explanations."""

    def _map_source_label(self, source_component: str, lang: ExplanationLanguage) -> str:
        if lang == "ta":
            return _SOURCE_LABELS_TA.get(source_component, source_component)
        return _SOURCE_LABELS.get(source_component, source_component)

    def _build_reason_explanation(
        self,
        reason: Dict[str, Any],
        *,
        lang: ExplanationLanguage,
        predicted_category: Optional[str],
        classifier_confidence: Optional[float],
        semantic_similarity: Optional[float],
        similar_message_count: int,
    ) -> Optional[Dict[str, Any]]:
        code = str(reason.get("indicator_code") or "").strip()
        if not code:
            return None

        source_component = str(reason.get("source_component") or "ai_risk_engine").strip()

        # Critical anti-fabrication guard: never explain a semantic match if none occurred
        if code == "SEMANTIC_SIMILARITY_MATCH" and (similar_message_count <= 0 or semantic_similarity is None):
            return None

        catalog_entry = _INDICATOR_CATALOG.get(code)
        if catalog_entry is None and source_component == "url_security":
            catalog_entry = _URL_SUBINDICATOR_DEFAULT

        severity_raw = str(reason.get("severity") or (catalog_entry.default_severity if catalog_entry else "medium")).lower()
        severity: SeverityLevel = (
            severity_raw if severity_raw in _SEVERITY_RANK else "medium"  # type: ignore[assignment]
        )

        raw_evidence = reason.get("evidence_reference")
        safe_evidence = sanitize_evidence_reference(
            str(raw_evidence) if raw_evidence is not None else None
        )

        if catalog_entry is not None:
            category = catalog_entry.category
            title = catalog_entry.title_ta if lang == "ta" else catalog_entry.title_en
            base_explanation = catalog_entry.explanation_ta if lang == "ta" else catalog_entry.explanation_en
            confidence_label = catalog_entry.confidence_label_en
            recommended_action = catalog_entry.action_ta if lang == "ta" else catalog_entry.action_en
        else:
            category = str(reason.get("category") or "General warning")
            title = code.replace("_", " ").title()
            base_explanation = str(
                reason.get("explanation")
                or ("Automated detection rule flagged a potential risk indicator." if lang == "en" else "தானியங்கி சோதனை ஒரு எச்சரிக்கை அறிகுறியைக் கண்டறிந்துள்ளது.")
            )
            confidence_label = "Heuristic indicator"
            recommended_action = (
                "Verify the sender through official institutional channels before taking action."
                if lang == "en"
                else "எந்த நடவடிக்கையும் எடுப்பதற்கு முன் வங்கியின் அதிகாரப்பூர்வ சேனல்கள் மூலம் சரிபார்க்கவும்."
            )

        # Enrich classifier / semantic descriptions truthfully without fabricating numbers
        if code in {
            "CLASSIFIER_SCAM_PREDICTION",
            "CLASSIFIER_PHISHING_PREDICTION",
            "CLASSIFIER_SPAM_PREDICTION",
        } and classifier_confidence is not None:
            pct = round(float(classifier_confidence) * 100.0, 1)
            if lang == "en":
                confidence_label = (
                    f"Classifier model score {pct}% for '{predicted_category}' "
                    "(synthetic benchmark; real-world calibration unverified)"
                )
            else:
                confidence_label = (
                    f"வகைப்பாடு மதிப்பெண் {pct}% ('{predicted_category}') "
                    "(செயற்கை தரவுத்தள மதிப்பீடு)"
                )
        elif code == "SEMANTIC_SIMILARITY_MATCH" and semantic_similarity is not None:
            sim_val = round(float(semantic_similarity), 3)
            if lang == "en":
                base_explanation = (
                    f"Vector search matched {similar_message_count} prior flagged record(s) "
                    f"with cosine similarity {sim_val} (best reference shown without exposing user text)."
                )
                confidence_label = f"BGE cosine similarity {sim_val} (similarity score, not fraud probability)"
            else:
                base_explanation = (
                    f"முன்னர் பதிவான {similar_message_count} எச்சரிக்கை பதிவுகளுடன் {sim_val} அளவு பொருள் ஒற்றுமை கண்டறியப்பட்டது."
                )
                confidence_label = f"BGE ஒற்றுமை மதிப்பு {sim_val}"

        return {
            "indicator_code": code,
            "category": category,
            "severity": severity,
            "title": title,
            "explanation": base_explanation,
            "source": self._map_source_label(source_component, lang),
            "evidence_reference": safe_evidence,
            "confidence_label": confidence_label,
            "recommended_action": recommended_action,
        }

    def explain_assessment(
        self,
        assessment: Dict[str, Any],
        *,
        language: ExplanationLanguage = "en",
    ) -> Dict[str, Any]:
        """Generate structured, deduplicated, privacy-safe explanations for a risk assessment."""
        if not isinstance(assessment, dict):
            raise ExplainabilityInputError("assessment must be a structured dictionary.")
        if language not in {"en", "ta"}:
            raise ExplainabilityInputError("language must be 'en' or 'ta'.")

        required_fields = {"risk_score", "risk_category", "analysis_status"}
        missing = [f for f in required_fields if f not in assessment]
        if missing:
            raise ExplainabilityInputError(f"Missing required risk assessment fields: {', '.join(missing)}.")

        analysis_id = str(assessment.get("analysis_id") or "AIR-UNTRACKED")
        risk_category = str(assessment.get("risk_category"))
        risk_score = float(assessment.get("risk_score", 0.0))
        predicted_category = (
            str(assessment["predicted_category"])
            if assessment.get("predicted_category") is not None
            else None
        )
        classifier_confidence = (
            float(assessment["classifier_confidence"])
            if assessment.get("classifier_confidence") is not None
            else None
        )
        semantic_similarity = (
            float(assessment["semantic_similarity"])
            if assessment.get("semantic_similarity") is not None
            else None
        )
        similar_message_count = int(assessment.get("similar_message_count") or 0)
        analysis_status = str(assessment.get("analysis_status"))
        available_components = [str(c) for c in (assessment.get("available_components") or [])]
        unavailable_components = [str(c) for c in (assessment.get("unavailable_components") or [])]
        raw_reasons = assessment.get("detection_reasons") or []

        # Build and deduplicate indicator explanations cleanly
        deduped_by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for raw_reason in raw_reasons:
            if not isinstance(raw_reason, dict):
                continue
            item = self._build_reason_explanation(
                raw_reason,
                lang=language,
                predicted_category=predicted_category,
                classifier_confidence=classifier_confidence,
                semantic_similarity=semantic_similarity,
                similar_message_count=similar_message_count,
            )
            if item is None:
                continue
            # Deduplicate by (indicator_code, evidence_reference or "") while keeping highest severity
            dedup_key = (item["indicator_code"], item.get("evidence_reference") or "")
            existing = deduped_by_key.get(dedup_key)
            if existing is None or _SEVERITY_RANK[item["severity"]] > _SEVERITY_RANK[existing["severity"]]:
                deduped_by_key[dedup_key] = item

        # Collapse multiple identical indicator codes when differing only on missing/duplicate evidence
        final_indicators_map: Dict[str, Dict[str, Any]] = {}
        for item in deduped_by_key.values():
            code = item["indicator_code"]
            prev = final_indicators_map.get(code)
            if prev is None:
                final_indicators_map[code] = item
            else:
                prev_rank = _SEVERITY_RANK[prev["severity"]]
                cur_rank = _SEVERITY_RANK[item["severity"]]
                if cur_rank > prev_rank or (not prev.get("evidence_reference") and item.get("evidence_reference")):
                    final_indicators_map[code] = item

        detected_indicators = sorted(
            final_indicators_map.values(),
            key=lambda x: (-_SEVERITY_RANK.get(x["severity"], 0), x["indicator_code"]),
        )

        # Main substantive fraud/phishing reasons exclude system coverage notices
        main_reasons = [
            item
            for item in detected_indicators
            if item["indicator_code"] != "PARTIAL_COMPONENT_UNAVAILABLE"
        ]

        # Group findings into PART A human categories
        category_groups: Dict[str, List[Dict[str, Any]]] = {}
        for item in detected_indicators:
            category_groups.setdefault(item["category"], []).append(item)

        # Recommended actions (deduplicated, ordered by severity)
        actions: List[str] = []
        seen_actions: Set[str] = set()
        for item in detected_indicators:
            act = item["recommended_action"]
            if act not in seen_actions:
                seen_actions.add(act)
                actions.append(act)

        if not actions:
            if risk_category in {"Safe", "Low Risk"}:
                default_act = (
                    "Even though no automated scam indicators fired, still confirm the sender via official banking channels before sharing information or paying money."
                    if language == "en"
                    else "தானியங்கி எச்சரிக்கைகள் எதுவும் இல்லாவிட்டாலும், தகவல் பகிர்வதற்கு முன் வங்கியின் அதிகாரப்பூர்வ சேனல் மூலம் உறுதிப்படுத்தவும்."
                )
            else:
                default_act = (
                    "Do not share OTPs, pay upfront fees, or open unverified links. Verify directly with your bank."
                    if language == "en"
                    else "OTP பகிராதீர்கள், முன்பணம் செலுத்தாதீர்கள், சரிபார்க்காத இணைப்புகளைத் திறக்காதீர்கள்."
                )
            actions.append(default_act)

        # Limitation statement whenever partial/unavailable OR non-empty unavailable_components
        limitation_statement: Optional[str] = None
        is_partial = analysis_status in {"partial", "unavailable", "failed"} or bool(unavailable_components)
        if is_partial:
            unavail_desc = _format_component_names(unavailable_components, language)
            if analysis_status in {"unavailable", "failed"}:
                limitation_statement = (
                    f"Core automated detection failed or was unavailable ({unavail_desc}). This assessment cannot verify message safety."
                    if language == "en"
                    else f"முதன்மை பாதுகாப்பு சோதனைகள் இயங்கவில்லை ({unavail_desc}). இந்தச் செய்தி பாதுகாப்பானதா என உறுதிப்படுத்த முடியாது."
                )
            else:
                limitation_statement = (
                    f"Partial analysis only: {unavail_desc} did not run. The 0–100 risk score is a heuristic composite, and missing checks could miss additional warning signs."
                    if language == "en"
                    else f"பகுதியளவு பகுப்பாய்வு மட்டுமே: {unavail_desc} இயங்கவில்லை. விடுபட்ட சோதனைகள் கூடுதல் அபாயங்களைக் கண்டறியக்கூடும்."
                )

        # Overall human-readable summary (EN / TA)
        summary = self._build_summary(
            language=language,
            risk_category=risk_category,
            risk_score=risk_score,
            main_reasons=main_reasons,
            similar_message_count=similar_message_count,
            semantic_similarity=semantic_similarity,
            is_partial=is_partial,
            analysis_status=analysis_status,
        )

        return {
            "analysis_id": analysis_id,
            "language": language,
            "risk_category": risk_category,
            "risk_score": round(risk_score, 2),
            "predicted_category": predicted_category,
            "analysis_status": analysis_status,
            "summary": summary,
            "main_reasons": main_reasons,
            "detected_indicators": detected_indicators,
            "category_groups": category_groups,
            "recommended_actions": actions,
            "available_components": available_components,
            "unavailable_components": unavailable_components,
            "limitation_statement": limitation_statement,
            "generated_at": datetime.now(timezone.utc).isoformat(),
        }

    def _build_summary(
        self,
        *,
        language: ExplanationLanguage,
        risk_category: str,
        risk_score: float,
        main_reasons: List[Dict[str, Any]],
        similar_message_count: int,
        semantic_similarity: Optional[float],
        is_partial: bool,
        analysis_status: str,
    ) -> str:
        top_titles = ", ".join(r["title"].lower() for r in main_reasons[:3])
        if language == "ta":
            if analysis_status in {"unavailable", "failed"}:
                return "தானியங்கி ஆய்வுக் கூறுகள் கிடைக்காததால் முழுமையான ஆபத்து விளக்கத்தை வழங்க முடியவில்லை. வங்கியின் அதிகாரப்பூர்வ சேனல் மூலம் சரிபார்க்கவும்."
            if not main_reasons:
                base = (
                    f"ஆய்வு முடிவு: {risk_category} (மதிப்பீட்டு அளவு {round(risk_score, 1)}/100). "
                    "தற்போதைய தானியங்கி சோதனைகளில் வெளிப்படையான மோசடி அறிகுறிகள் எதுவும் கண்டறியப்படவில்லை; இருப்பினும் இது முழுமையான சட்டபூர்வ உத்தரவாதம் அல்ல."
                )
            else:
                base = (
                    f"ஆய்வு முடிவு: {risk_category} (மதிப்பீட்டு அளவு {round(risk_score, 1)}/100). "
                    f"முக்கிய காரணங்கள் ({len(main_reasons)}): {top_titles}."
                )
            if similar_message_count == 0 or semantic_similarity is None:
                base += " ஒத்த வரலாற்று மோசடி பதிவுகள் எதுவும் இணைக்கப்படவில்லை."
            if is_partial:
                base += " (குறிப்பு: பகுதியளவு சோதனை மட்டுமே முடிந்தது.)"
            return base

        # English summary
        if analysis_status in {"unavailable", "failed"}:
            return (
                "Core automated detection engines were unavailable during this request, "
                "so safety cannot be verified automatically. Treat this message cautiously."
            )

        if not main_reasons:
            base = (
                f"Assessment: {risk_category} (heuristic risk score {round(risk_score, 1)}/100). "
                "Automated checks found no clear fraud indicators, though a low score does not guarantee that a sender is legitimate."
            )
        else:
            base = (
                f"Assessment: {risk_category} (heuristic risk score {round(risk_score, 1)}/100). "
                f"Triggered by {len(main_reasons)} indicator(s), led by: {top_titles}."
            )

        if similar_message_count == 0 or semantic_similarity is None:
            base += " No matching historical scam vectors were retrieved."
        if is_partial:
            base += " Note: coverage was partial because one or more optional or core components were unavailable."
        return base


_explain_lock = threading.Lock()
_singleton_explain_service: Optional[AiExplainabilityService] = None


def get_ai_explainability_service() -> AiExplainabilityService:
    global _singleton_explain_service
    if _singleton_explain_service is not None:
        return _singleton_explain_service
    with _explain_lock:
        if _singleton_explain_service is None:
            _singleton_explain_service = AiExplainabilityService()
        return _singleton_explain_service


def reset_ai_explainability_service() -> None:
    global _singleton_explain_service
    with _explain_lock:
        _singleton_explain_service = None
