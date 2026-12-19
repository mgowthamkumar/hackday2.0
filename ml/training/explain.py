"""Simple-language EN/TA/HI explanation and safe-action generators."""

from __future__ import annotations

from typing import Dict, List

CATEGORY_LABELS: Dict[str, str] = {
    "advance_fee": "Advance Fee Loan Scam",
    "fake_approval": "Fake Loan Approval",
    "otp_harvesting": "OTP Harvesting",
    "identity_theft": "Identity Theft Attempt",
    "phishing_link": "Phishing Link",
    "impersonation": "Impersonation",
    "suspicious_ad": "Suspicious Loan Advertisement",
    "no_clear_indicators": "No Clear Fraud Indicators",
    "unclassified": "Unknown / Unclassified",
}


def generate_explanations(category_key: str, risk_level: str) -> Dict[str, str]:
    if category_key == "no_clear_indicators":
        return {
            "en": "No common warning signs were found in this message. Still, always check the lender on their official app or website before acting.",
            "ta": "இந்தச் செய்தியில் பொதுவான மோசடி அறிகுறிகள் எதுவும் தெரியவில்லை. ஆனாலும் வங்கியின் அதிகாரப்பூர்வ ஆப் அல்லது தளத்தில் உறுதிப்படுத்தவும்.",
            "hi": "इस संदेश में ठगी के आम संकेत नहीं मिले हैं। फिर भी, किसी भी कदम से पहले बैंक की आधिकारिक ऐप या वेबसाइट पर ज़रूर जाँच लें।",
        }
    if category_key == "advance_fee":
        return {
            "en": "This message asks you to pay money before receiving a loan. This is a strong warning sign of an advance-fee scam.",
            "ta": "கடன் பணம் கிடைக்கும் முன் கட்டணம் செலுத்தக் கேட்கிறது. இது முன்பணக் கடன் மோசடியின் முக்கிய எச்சரிக்கையாகும்.",
            "hi": "यह संदेश लोन मिलने से पहले पैसे देने को कह रहा है। यह एडवांस फ़ीस ठगी का एक बड़ा संकेत है।",
        }
    if category_key == "otp_harvesting":
        return {
            "en": "This message asks for an OTP, PIN, or secret code. Real banks never ask you to share these codes.",
            "ta": "உங்கள் OTP அல்லது PIN எண்ணைப் பகிரக் கேட்கிறது. உண்மையான வங்கிகள் இதை ஒருபோதும் கேட்காது.",
            "hi": "यह संदेश आपसे OTP या PIN माँग रहा है। असली बैंक कभी भी आपका OTP या PIN नहीं पूछते।",
        }
    if category_key == "unclassified":
        return {
            "en": "The model could not classify this message with high confidence. Please verify the sender independently before acting.",
            "ta": "இந்தச் செய்தியை உறுதியாக வகைப்படுத்த முடியவில்லை. செயல்படும் முன் வங்கியில் நேரடியாகச் சரிபார்க்கவும்.",
            "hi": "मॉडल इस संदेश की पूरी पुष्टि नहीं कर सका। आगे बढ़ने से पहले सीधे बैंक से जाँच करें।",
        }
    if risk_level == "high":
        return {
            "en": "Multiple strong warning signs were found in this message. Do not pay money, share personal documents, or tap any links.",
            "ta": "இந்தச் செய்தியில் பல முக்கிய எச்சரிக்கை அறிகுறிகள் உள்ளன. பணம் அனுப்பவோ, ஆவணங்களைப் பகிரவோ, இணைப்புகளைத் திறக்கவோ வேண்டாம்.",
            "hi": "इस संदेश में ख़तरे के कई बड़े संकेत मिले हैं। पैसे न भेजें, दस्तावेज़ साझा न करें और किसी लिंक पर क्लिक न करें।",
        }
    return {
        "en": "Some warning signs were found in this message. Slow down and verify directly with your bank before replying.",
        "ta": "இந்தச் செய்தியில் சில எச்சரிக்கை அறிகுறிகள் உள்ளன. பதிலளிப்பதற்கு முன் வங்கியில் நேரடியாகச் சரிபார்க்கவும்.",
        "hi": "इस संदेश में कुछ सावधानी वाले संकेत मिले हैं। जवाब देने से पहले सीधे अपने बैंक से पुष्टि करें।",
    }


def generate_recommended_actions(category_key: str, risk_level: str) -> Dict[str, List[str]]:
    if category_key == "otp_harvesting":
        return {
            "en": [
                "Never share your OTP, UPI PIN, or ATM PIN with anyone.",
                "If you already shared a code, call your bank immediately.",
                "Verify any loan message on your bank's official app.",
            ],
            "ta": [
                "OTP, UPI PIN அல்லது ATM PIN-ஐ யாரிடமும் பகிராதீர்கள்.",
                "ஏற்கனவே பகிர்ந்திருந்தால் உடனே வங்கியைத் தொடர்பு கொள்ளுங்கள்.",
                "வங்கியின் அதிகாரப்பூர்வ ஆப்பில் செய்தியைச் சரிபாருங்கள்.",
            ],
            "hi": [
                "अपना OTP, UPI PIN या ATM PIN किसी के साथ साझा न करें।",
                "यदि आपने कोड बता दिया है, तो तुरंत अपने बैंक को कॉल करें।",
                "लोन की जानकारी बैंक की आधिकारिक ऐप पर जाँचें।",
            ],
        }
    if category_key == "advance_fee":
        return {
            "en": [
                "Do not pay any processing, GST, or release fee before receiving the loan.",
                "Block and report the sender if they pressure you to pay via UPI.",
                "Check official RBI-registered lenders before applying.",
            ],
            "ta": [
                "கடன் பணம் வரும் முன் எந்தக் கட்டணமும் செலுத்தாதீர்கள்.",
                "UPI மூலம் பணம் செலுத்த அழுத்தம் கொடுத்தால் அந்த எண்ணைத் தடுக்கவும்.",
                "அதிகாரப்பூர்வ வங்கி அல்லது RBI பதிவு பெற்ற நிறுவனமா எனச் சரிபார்க்கவும்.",
            ],
            "hi": [
                "लोन मिलने से पहले कोई भी प्रोसेसिंग फ़ीस या चार्ज न भरें।",
                "अगर कोई UPI से पैसे भेजने का दबाव डाले, तो नंबर ब्लॉक करें।",
                "आवेदन करने से पहले RBI द्वारा मान्यता प्राप्त बैंक की पुष्टि करें।",
            ],
        }
    if risk_level in ("high", "medium"):
        return {
            "en": [
                "Do not click links or install apps sent in this message.",
                "Do not send Aadhaar, PAN, or bank card details over chat.",
                "Verify the offer directly through the bank's official number or branch.",
            ],
            "ta": [
                "செய்தியில் உள்ள இணைப்புகளைத் தொடாதீர்கள்; செயலிகளை நிறுவாதீர்கள்.",
                "ஆதார், PAN அல்லது வங்கி விவரங்களை வாட்ஸ்அப்பில் அனுப்பாதீர்கள்.",
                "வங்கியின் அதிகாரப்பூர்வ எண் அல்லது கிளை வழியாக உறுதிப்படுத்தவும்.",
            ],
            "hi": [
                "संदेश में दिए गए लिंक पर क्लिक न करें और न ही कोई ऐप डाउनलोड करें।",
                "चैट पर आधार, पैन कार्ड या बैंक कार्ड की जानकारी न भेजें।",
                "बैंक के आधिकारिक नंबर या शाखा से सीधे जानकारी की पुष्टि करें।",
            ],
        }
    return {
        "en": [
            "Even with low risk, verify the lender on their official app or website.",
            "Never pay upfront fees or share OTPs for any loan offer.",
        ],
        "ta": [
            "குறைந்த ஆபத்து என்றாலும் வங்கியின் அதிகாரப்பூர்வ ஆப்பில் சரிபார்க்கவும்.",
            "எந்தக் கடன் சலுகைக்கும் முன்பணம் அல்லது OTP கொடுக்காதீர்கள்.",
        ],
        "hi": [
            "कम ख़तरा होने पर भी बैंक की आधिकारिक ऐप या वेबसाइट पर जाँच करें।",
            "किसी भी लोन ऑफ़र के लिए कभी पहले फ़ीस या OTP न दें।",
        ],
    }
