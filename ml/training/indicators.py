"""Bilingual/trilingual warning indicator extraction and transparent risk scoring."""

from __future__ import annotations

import re
from typing import Dict, List, Set, Tuple

INDICATOR_RULES: List[Dict[str, object]] = [
    {
        "key": "upfront",
        "label": "Upfront payment request",
        "label_ta": "முன்பணம் செலுத்தக் கோரிக்கை",
        "label_hi": "पहले पैसे देने की माँग",
        "severity": "high",
        "weight": 38,
        "patterns": [
            re.compile(
                r"\b(?<!no\s)(?<!without\s)(?<!zero\s)"
                r"(processing\s*fees?|registration\s*fees?|advance\s*fees?|release\s*fees?|"
                r"guarantee\s*fees?|verification\s*fees?|service\s*charges?|charges?|"
                r"upfront\s*fees?|pay\s*now|pay\s*first|pay\s*₹?\s*\d+|send\s*₹?\s*\d+)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(kattanam|katnam|panam\s*anup|pay\s*pannunga|pay\s*pannu|fees?\s*kattunga|"
                r"mudhal\s*kattanam|paisa\s*bhejo|fees?\s*bharo)\b",
                re.IGNORECASE,
            ),
            re.compile(r"(கட்டணம்|செயல்பாட்டு\s*கட்டணம்|பணம்\s*செலுத்த|முன்பணம்)"),
            re.compile(r"(प्रोसेसिंग\s*फ़ीस|प्रोसेसिंग\s*फीस|फ़ीस|फीस|अग्रिम\s*शुल्क|पंजीकरण\s*फ़ीस|वेरिफिकेशन\s*चार्ज|पैसे\s*भेजें)"),
        ],
        "what_en": "This message asks you to pay money before receiving a loan.",
        "why_en": "Real banks do not ask you to pay a fee upfront to release a loan.",
        "what_ta": "கடன் கொடுப்பதற்கு முன் பணம் அல்லது கட்டணம் செலுத்தக் கேட்கிறது.",
        "why_ta": "உண்மையான வங்கிகள் கடன் வழங்கும் முன் கட்டணம் செலுத்தக் கேட்காது.",
        "what_hi": "यह संदेश लोन देने से पहले आपसे पैसे या फ़ीस जमा करने को कहता है।",
        "why_hi": "असली बैंक लोन देने से पहले अलग से कोई प्रोसेसिंग फ़ीस नहीं माँगते।",
    },
    {
        "key": "otp",
        "label": "OTP, PIN, or password request",
        "label_ta": "OTP அல்லது PIN கோரிக்கை",
        "label_hi": "OTP या PIN माँगने का संकेत",
        "severity": "high",
        "weight": 45,
        "patterns": [
            re.compile(r"\b(otp|pin|mpin|upi\s*pin|atm\s*pin|cvv|password|passcode|verification\s*code)\b", re.IGNORECASE),
            re.compile(r"\b(otp\s*share|otp\s*sollunga|otp\s*anuppunga|otp\s*batao|otp\s*bhejo|pin\s*share|share\s*pannunga|send\s*otp)\b", re.IGNORECASE),
            re.compile(r"(ஓடிபி|கடவுச்சொல்|பாஸ்வேர்ட்|பின்\s*எண்)"),
            re.compile(r"(ओटीपी|पिन|पासवर्ड|सीवीवी)"),
        ],
        "what_en": "This message asks you to share an OTP, PIN, or password.",
        "why_en": "Sharing an OTP or PIN lets someone take money from your bank account.",
        "what_ta": "உங்கள் OTP, PIN அல்லது கடவுச்சொல்லைப் பகிரக் கேட்கிறது.",
        "why_ta": "OTP அல்லது PIN பகிர்ந்தால் உங்கள் வங்கி கணக்கிலிருந்து பணம் எடுக்கப்படலாம்.",
        "what_hi": "यह संदेश आपसे आपका OTP, PIN या पासवर्ड माँग रहा है।",
        "why_hi": "OTP या PIN बताने से कोई भी आपके बैंक खाते से पैसे निकाल सकता है।",
    },
    {
        "key": "personal",
        "label": "Identity or bank document request",
        "label_ta": "அடையாளம் அல்லது வங்கி ஆவணக் கோரிக்கை",
        "label_hi": "पहचान या बैंक दस्तावेज़ की माँग",
        "severity": "high",
        "weight": 30,
        "patterns": [
            re.compile(
                r"\b(aadhaar|aadhar|pan\s*card|pan\s*number|card\s*number|bank\s*details|"
                r"account\s*details|banking\s*credentials|kyc\s*document|kyc\s*update|selfie|bank\s*statement)\b",
                re.IGNORECASE,
            ),
            re.compile(r"\b(aadhaar\s*anup|pan\s*anup|kyc\s*pannunga|details\s*anuppunga|account\s*number\s*sollunga)\b", re.IGNORECASE),
            re.compile(r"(ஆதார்|பான்\s*கார்டு|வங்கி\s*விவரம்|கணக்கு\s*எண்|ஆவணம்)"),
            re.compile(r"(आधार|पैन\s*कार्ड|बैंक\s*विवरण|खाता\s*संख्या|केवाईसी|बैंक\s*स्टेटमेंट)"),
        ],
        "what_en": "This message asks for Aadhaar, PAN, card numbers, or bank details over chat.",
        "why_en": "Sending ID photos to unknown numbers can lead to identity theft.",
        "what_ta": "ஆதார், PAN, கார்டு எண் அல்லது வங்கி விவரங்களைப் பகிரக் கேட்கிறது.",
        "why_ta": "தெரியாத எண்களுக்கு ஆவணங்களை அனுப்பினால் அடையாளத் திருட்டு நடக்கலாம்.",
        "what_hi": "यह संदेश चैट पर आधार, पैन कार्ड या बैंक की जानकारी माँग रहा है।",
        "why_hi": "अनजान नंबर पर पहचान पत्र भेजने से आपके नाम पर धोखाधड़ी हो सकती है।",
    },
    {
        "key": "url",
        "label": "Suspicious or unverified link",
        "label_ta": "சந்தேகத்திற்குரிய இணைய இணைப்பு",
        "label_hi": "संदिग्ध वेब लिंक",
        "severity": "high",
        "weight": 28,
        "patterns": [
            re.compile(
                r"(https?://\S+|www\.\S+|\bbit\.ly\b|\btinyurl\.com\b|\bcutt\.ly\b|"
                r"\b[a-z0-9-]+\.(?:tk|ml|ga|cf|gq|xyz|loan|click|top)\b)",
                re.IGNORECASE,
            ),
            re.compile(r"\b(click\s*here|tap\s*here|open\s*link|download\s*app|install\s*apk|link\s*click)\b", re.IGNORECASE),
            re.compile(r"(லிங்க்|இணைப்பு|கிளிக்\s*செய்யவும்|ஆப்\s*நிறுவ)"),
            re.compile(r"(लिंक|क्लिक\s*करें|ऐप\s*डाउनलोड)"),
        ],
        "what_en": "This message includes an external link or asks you to install an app.",
        "why_en": "Unknown links can open fake login pages or harmful apps.",
        "what_ta": "தெரியாத இணைய இணைப்பு அல்லது ஆப்பைப் பதிவிறக்கச் சொல்கிறது.",
        "why_ta": "இத்தகைய இணைப்புகள் போலி பக்கங்களுக்கும் தரவுத் திருட்டுக்கும் வழிவகுக்கும்.",
        "what_hi": "इस संदेश में एक अनजान लिंक है या ऐप डाउनलोड करने को कहा गया है।",
        "why_hi": "अनजान लिंक नकली वेबसाइट खोल सकते हैं या पासवर्ड चुरा सकते हैं।",
    },
    {
        "key": "impersonation",
        "label": "Pretends to be a bank or government body",
        "label_ta": "வங்கி அல்லது அரசு போல நடித்தல்",
        "label_hi": "बैंक या सरकारी संस्था बनने का दिखावा",
        "severity": "high",
        "weight": 28,
        "patterns": [
            re.compile(
                r"\b(account\s*will\s*be\s*blocked|account\s*suspended|bank\s*will\s*suspend|"
                r"official\s*(?:notice|department|alert)|reserve\s*bank|rbi\s*approved|govt\s*scheme|on\s*behalf\s*of)\b",
                re.IGNORECASE,
            ),
            re.compile(r"\b(account\s*block\s*aagum|bank\s*la\s*irundhu|rbi\s*la\s*irundhu|khata\s*band)\b", re.IGNORECASE),
            re.compile(r"(உங்கள்\s*கணக்கு\s*தடை|வங்கி\s*அதிகாரி|அரசு\s*திட்டம்|ஆர்பிஐ)"),
            re.compile(r"(खाता\s*बंद|बैंक\s*अधिकारी|सरकारी\s*योजना|आरबीआई)"),
        ],
        "what_en": "This message claims to be from a bank, RBI, or government office.",
        "why_en": "Scammers often use trusted names and account-block threats to scare people.",
        "what_ta": "வங்கி, RBI அல்லது அரசு அமைப்பு போலக் காட்டிக்கொண்டு பயமுறுத்துகிறது.",
        "why_ta": "நம்பிக்கையைப் பெறவும் பயமுறுத்தவும் பெரிய நிறுவனங்களின் பெயரைப் பயன்படுத்துவார்கள்.",
        "what_hi": "यह संदेश बैंक, RBI या सरकारी विभाग के नाम का इस्तेमाल कर रहा है।",
        "why_hi": "ठग लोगों को डराने या जल्दी भरोसा दिलाने के लिए बड़े नामों का सहारा लेते हैं।",
    },
    {
        "key": "unrealistic",
        "label": "Guaranteed or instant big loan promise",
        "label_ta": "உடனடி மற்றும் உறுதியான பெரிய கடன் வாக்குறுதி",
        "label_hi": "तुरंत और पक्के बड़े लोन का लालच",
        "severity": "medium",
        "weight": 22,
        "patterns": [
            re.compile(
                r"\b(guaranteed\s*approval|100%\s*approval|instant\s*loan|pre-?approved|no\s*cibil|"
                r"without\s*documents|no\s*documents|zero\s*interest|within\s*\d+\s*minutes?|"
                r"₹?\s*\d[\d,]*\s*(?:lakh|lakhs|crore|crores)|5,00,000|500000)\b",
                re.IGNORECASE,
            ),
            re.compile(r"\b(loan\s*approve\s*aagiduchu|loan\s*sanction\s*aagiduchu|udane\s*loan|confirm\s*loan|samdiyom)\b", re.IGNORECASE),
            re.compile(r"(உடனடி\s*கடன்|உறுதியான\s*அனுமதி|ஆவணம்\s*இல்லாமல்|லட்சம்\s*கடன்)"),
            re.compile(r"(तुरंत\s*लोन|गारंटीड|बिना\s*दस्तावेज़|बिना\s*कागज़ात|लाख\s*का|पक्का\s*लोन)"),
        ],
        "what_en": "This message promises an instant, guaranteed loan with little or no checks.",
        "why_en": "Genuine banks always verify your details before approving a loan.",
        "what_ta": "சரிபார்ப்பு இல்லாமல் உடனடியாக பெரிய கடன் கிடைக்கும் என வாக்குறுதி தருகிறது.",
        "why_ta": "உண்மையான கடன்களுக்கு வருமானம் மற்றும் அடையாளச் சரிபார்ப்பு கட்டாயம்.",
        "what_hi": "यह संदेश बिना जाँच के तुरंत और पक्के लोन मिलने का वादा कर रहा है।",
        "why_hi": "असली बैंक लोन पास करने से पहले हमेशा आपकी जानकारी और कागज़ात जाँचते हैं।",
    },
    {
        "key": "urgency",
        "label": "Pressure to act immediately",
        "label_ta": "உடனே செயல்பட அழுத்தம்",
        "label_hi": "जल्दबाज़ी करने का दबाव",
        "severity": "medium",
        "weight": 18,
        "patterns": [
            re.compile(r"\b(urgent|immediately|today\s*only|last\s*chance|act\s*now|hurry|limited\s*offer|blocked)\b", re.IGNORECASE),
            re.compile(r"\b(udane|ippove|seekiram|last\s*chance|time\s*illa|turant|abhi|jaldi)\b", re.IGNORECASE),
            re.compile(r"(உடனே|அவசரம்|இன்று\s*மட்டுமே|கடைசி\s*வாய்ப்பு)"),
            re.compile(r"(तुरंत|अति\s*आवश्यक|आज\s*ही|आखिरी\s*मौका|जल्दी)"),
        ],
        "what_en": "This message pushes you to act fast so you do not have time to verify.",
        "why_en": "Urgency is a common trick to stop you from checking with your family or bank.",
        "what_ta": "உங்களை சிந்திக்க விடாமல் உடனே செயல்பட அழுத்தம் கொடுக்கிறது.",
        "why_ta": "நீங்கள் விசாரித்துத் தெரிந்து கொள்வதைத் தடுக்க நேர அழுத்தம் தருவார்கள்.",
        "what_hi": "यह संदेश आपको सोचने का मौका दिए बिना तुरंत कदम उठाने का दबाव डालता है।",
        "why_hi": "ठग जल्दबाज़ी का माहौल बनाते हैं ताकि आप बैंक से पूछ न सकें।",
    },
]


def extract_indicators(text: str) -> Tuple[List[Dict[str, object]], List[str], int]:
    """Extract matched indicators, highlighted phrases, and transparent indicator score."""
    detected: List[Dict[str, object]] = []
    highlighted: Set[str] = set()
    score = 0

    for rule in INDICATOR_RULES:
        matched_phrases: List[str] = []
        patterns = rule["patterns"]
        for pat in patterns:  # type: ignore[attr-defined]
            for m in pat.finditer(text):
                phrase = m.group(0)
                if not phrase:
                    continue
                if rule["key"] == "upfront":
                    prefix = text[max(0, m.start() - 24) : m.start()].lower()
                    if re.search(r"\b(no|without|zero)\s+(?:any\s+|upfront\s+|advance\s+)?$", prefix):
                        continue
                matched_phrases.append(phrase)
                highlighted.add(phrase)

        if matched_phrases:
            score += int(rule["weight"])  # type: ignore[arg-type]
            detected.append(
                {
                    "key": rule["key"],
                    "label": rule["label"],
                    "label_ta": rule["label_ta"],
                    "label_hi": rule["label_hi"],
                    "severity": rule["severity"],
                    "matched_phrases": list(dict.fromkeys(matched_phrases)),
                    "what_en": rule["what_en"],
                    "why_en": rule["why_en"],
                    "what_ta": rule["what_ta"],
                    "why_ta": rule["why_ta"],
                    "what_hi": rule["what_hi"],
                    "why_hi": rule["why_hi"],
                }
            )

    return detected, list(dict.fromkeys(highlighted)), min(100, score)


def compute_risk_assessment(
    category_key: str,
    model_confidence: float,
    indicator_score: int,
) -> Tuple[str, int]:
    """Combine indicator severity and model probability transparently into (risk_level, risk_score)."""
    if category_key == "no_clear_indicators" and indicator_score == 0:
        score = max(0, min(20, int((1.0 - model_confidence) * 25)))
        return "low", score

    ml_component = int(round(model_confidence * 40)) if category_key != "no_clear_indicators" else 0
    combined = min(100, max(indicator_score, int(round(0.75 * indicator_score + 0.65 * ml_component))))
    if combined >= 65:
        return "high", combined
    if combined >= 30:
        return "medium", combined
    return "low", combined
