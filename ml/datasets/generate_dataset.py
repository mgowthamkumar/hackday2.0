"""Generate balanced synthetic multilingual train/val/test CSV datasets.

Zero leakage: distinct phrasing templates are partitioned across train, validation,
and held-out test sets rather than duplicating identical templates across splits.
"""

from __future__ import annotations

import csv
import random
from pathlib import Path
from typing import Dict, List, Tuple

SEED = 42
DATASET_DIR = Path(__file__).resolve().parent

# Format: category -> language -> list of (split_bucket, template)
# split_bucket in {'train', 'val', 'test'} ensures disjoint phrasing generalization testing.
TEMPLATES: Dict[str, Dict[str, List[Tuple[str, str]]]] = {
    "advance_fee": {
        "english": [
            ("train", "Congratulations! Your {amt} loan is approved. Pay {fee} processing charges immediately."),
            ("train", "Loan sanctioned for {amt}. Deposit {fee} file release fee via UPI to receive funds today."),
            ("train", "Urgent: Transfer {fee} GST and verification charge now to unlock your {amt} loan."),
            ("train", "Your personal loan of {amt} is ready. Pay {fee} advance insurance fee to disburse."),
            ("train", "Final step: Send {fee} registration charge immediately to release your {amt} loan amount."),
            ("val", "Pre-approved {amt} loan waiting! Pay {fee} processing fee today to receive transfer."),
            ("test", "Your {amt} credit line is approved. Please pay {fee} release charges right now."),
            ("test", "Sanction complete for {amt}. Pay {fee} advance processing fee within 1 hour."),
        ],
        "tamil": [
            ("train", "வாழ்த்துக்கள்! உங்கள் {amt} கடன் அனுமதிக்கப்பட்டது. {fee} செயல்பாட்டு கட்டணம் உடனே செலுத்தவும்."),
            ("train", "{amt} உடனடி கடன் தயார். பணத்தைப் பெற {fee} முன்பணம் இன்று செலுத்துங்கள்."),
            ("train", "உங்கள் கடன் ஒப்புதல் முடிந்தது. {fee} பதிவு கட்டணம் அனுப்பினால் {amt} கிடைக்கும்."),
            ("train", "அவசரம்: {amt} கடன் வெளியிட {fee} சரிபார்ப்பு கட்டணம் உடனே செலுத்தவும்."),
            ("val", "{amt} கடன் பெற முதலில் {fee} செயல்பாட்டு கட்டணம் UPI மூலம் செலுத்தவும்."),
            ("test", "உங்கள் {amt} கடன் தயாராக உள்ளது. உடனே {fee} முன்பணக் கட்டணம் செலுத்துங்கள்."),
        ],
        "tanglish": [
            ("train", "Ungal {amt} loan approve aagiduchu. {fee} processing fee udane pay pannunga."),
            ("train", "Kadan {amt} sanction aagiduchu. {fee} kattanam ippove anuppunga."),
            ("train", "Unga loan release panna {fee} advance fee kattunga udane."),
            ("train", "{amt} kadan kidaikkum. First {fee} registration charge pay pannunga."),
            ("val", "Loan {amt} confirm aagiduchu. Seekiram {fee} processing kattanam pay pannunga."),
            ("test", "Ungal {amt} kadan ready. Panam pera {fee} mudhal kattanam udane anuppunga."),
        ],
        "hindi": [
            ("train", "बधाई हो! आपका {amt} लोन पास हो गया है। पैसे पाने के लिए तुरंत {fee} प्रोसेसिंग फ़ीस भरें।"),
            ("train", "आपका {amt} ऋण मंज़ूर है। राशि प्राप्त करने के लिए अभी {fee} अग्रिम शुल्क भेजें।"),
            ("train", "अंतिम चरण: {amt} लोन रिलीज़ करने के लिए आज ही {fee} वेरिफिकेशन चार्ज दें।"),
            ("train", "तुरंत सूचना: {amt} लोन पाने हेतु पहले {fee} पंजीकरण फ़ीस जमा करें।"),
            ("val", "आपका {amt} लोन तैयार है। कृपया अभी {fee} प्रोसेसिंग चार्ज भेजें।"),
            ("test", "{amt} का पर्सनल लोन मंज़ूर हो गया। रिलीज़ के लिए तुरंत {fee} फ़ीस जमा करें।"),
        ],
        "mixed": [
            ("train", "வணக்கம்! Your {amt} loan is approved. {fee} processing fee udane pay pannunga."),
            ("train", "बधाई हो! Your {amt} loan approved. Pay {fee} processing charge तुरंत।"),
            ("val", "Instant {amt} கடன்! Pay {fee} advance fee today only."),
            ("test", "Congratulations! உங்கள் {amt} loan தயார். {fee} kattanam pay pannunga."),
        ],
    },
    "otp_harvesting": {
        "english": [
            ("train", "Urgent: Your loan verification needs your OTP. Reply with the 6-digit OTP now."),
            ("train", "Your bank account will be blocked if you do not share your ATM PIN and OTP immediately."),
            ("train", "To disburse your approved loan, confirm your UPI PIN and latest OTP right away."),
            ("train", "Loan KYC pending! Send your OTP code and CVV immediately to avoid cancellation."),
            ("val", "Security check: Share your bank OTP and password to complete loan transfer."),
            ("test", "Your loan disbursement is on hold. Share your 6-digit OTP and MPIN immediately."),
        ],
        "tamil": [
            ("train", "உங்கள் கடன் சரிபார்ப்புக்கு உடனே ஓடிபி மற்றும் பின் எண் அனுப்பவும்."),
            ("train", "உங்கள் வங்கி கணக்கு தடை செய்யப்படும். பாதுகாக்க ஓடிபி எண்ணை உடனே பகிரவும்."),
            ("train", "கடன் பணம் அனுப்ப உங்கள் கடவுச்சொல் மற்றும் ஓடிபி குறியீட்டைப் பகிருங்கள்."),
            ("val", "அவசரம்: கடன் அனுமதி முடிய உங்கள் ஓடிபி எண்ணை உடனே சொல்லவும்."),
            ("test", "வங்கி கணக்கு முடக்கப்படும். உடனே ஓடிபி மற்றும் பின் எண் அனுப்புங்கள்."),
        ],
        "tanglish": [
            ("train", "Ungal loan approve aagiduchu. OTP share pannunga udane verify panna."),
            ("train", "Unga bank account block aagum. Seekiram OTP sollunga."),
            ("train", "Loan panam anuppa unga UPI PIN matrum OTP anuppunga."),
            ("val", "KYC mudikka unga OTP code ippove share pannunga."),
            ("test", "Ungal kadan verification ku OTP matrum PIN udane anuppunga."),
        ],
        "hindi": [
            ("train", "तुरंत सूचना: आपका बैंक खाता बंद होने वाला है। सत्यापन के लिए अभी अपना ओटीपी बताएं।"),
            ("train", "आपका लोन मंज़ूर हो गया है। पैसे भेजने के लिए अपना ओटीपी और पिन साझा करें।"),
            ("train", "लोन केवाईसी पूरा करने के लिए तुरंत अपना 6 अंकों का ओटीपी और पासवर्ड भेजें।"),
            ("val", "खाता बंद होने से बचाने के लिए अभी अपना एटीएम पिन और ओटीपी बताएं।"),
            ("test", "आपका लोन रुक गया है। सत्यापन के लिए तुरंत ओटीपी और यूपीआई पिन भेजें।"),
        ],
        "mixed": [
            ("train", "உங்கள் loan approve aagiduchu. Please share OTP immediately."),
            ("train", "तुरंत action: Share your OTP and UPI PIN अभी वरना खाता बंद होगा।"),
            ("val", "Bank alert: உங்கள் account block ஆகும். OTP share pannunga."),
            ("test", "Loan KYC alert: अपना OTP तुरंत share करें।"),
        ],
    },
    "fake_approval": {
        "english": [
            ("train", "Congratulations! You have guaranteed pre-approved {amt} instant loan with zero documents."),
            ("train", "100% loan approval for {amt} in 5 minutes! No CIBIL check required."),
            ("train", "Your {amt} personal loan is pre-approved today! Reply YES to confirm sanction."),
            ("val", "Instant {amt} loan sanctioned without paperwork! Claim your approval today."),
            ("test", "Guaranteed {amt} loan approved within 10 minutes with no credit history check."),
        ],
        "tamil": [
            ("train", "ஆவணம் இல்லாமல் {amt} உடனடி கடன் 100% உறுதியான அனுமதி!"),
            ("train", "உங்கள் பெயரில் {amt} கடன் முன்-அனுமதி செய்யப்பட்டுள்ளது. 5 நிமிடத்தில் கடன்."),
            ("val", "சரிபார்ப்பு இல்லாமல் {amt} உடனடி கடன் உறுதி! இன்று மட்டுமே வாய்ப்பு."),
            ("test", "உடனடி {amt} கடன் உறுதியான அனுமதி! ஆவணம் இல்லாமல் உடனே பெறுங்கள்."),
        ],
        "tanglish": [
            ("train", "Unga perla {amt} instant loan pre-approved aagiduchu. No documents venum."),
            ("train", "100% guaranteed {amt} kadan 5 nimishathula approve aagum."),
            ("val", "No CIBIL check! Ungalukku {amt} loan confirm aagiduchu."),
            ("test", "Udane {amt} loan sanction aagiduchu. Paperwork illamal kidaikkum."),
        ],
        "hindi": [
            ("train", "बधाई हो! बिना किसी दस्तावेज़ के आपका {amt} का तुरंत लोन 100% मंज़ूर हो गया है।"),
            ("train", "बिना सिबिल जाँच के 5 मिनट में {amt} लोन की गारंटीड मंज़ूरी!"),
            ("val", "आपका {amt} पर्सनल लोन पहले से मंज़ूर है। पुष्टि के लिए YES लिखें।"),
            ("test", "सिर्फ़ 10 मिनट में बिना कागज़ात {amt} का पक्का लोन मंज़ूर!"),
        ],
        "mixed": [
            ("train", "வணக்கம்! Guaranteed approval for {amt} instant loan without documents."),
            ("val", "Congratulations! आपका {amt} instant loan बिना कागज़ मंज़ूर है।"),
            ("test", "Pre-approved {amt} கடன்! 5 minutes guaranteed sanction."),
        ],
    },
    "identity_theft": {
        "english": [
            ("train", "Send a clear photo of your Aadhaar, PAN card, and bank statement on WhatsApp for loan KYC."),
            ("train", "To verify your loan file, reply with your PAN number, Aadhaar, and bank account details."),
            ("train", "Upload your selfie with Aadhaar card and debit card number to activate your loan limit."),
            ("val", "Urgent KYC update: Send your Aadhaar, PAN card, and banking credentials now."),
            ("test", "Share your Aadhaar photo, PAN number, and bank statement here to verify your loan."),
        ],
        "tamil": [
            ("train", "கடன் சரிபார்ப்புக்கு உங்கள் ஆதார், பான் கார்டு மற்றும் வங்கி அறிக்கை புகைப்படம் அனுப்பவும்."),
            ("train", "உங்கள் கணக்கு எண், ஆதார் மற்றும் பான் கார்டு விவரங்களை வாட்ஸ்அப்பில் அனுப்புங்கள்."),
            ("val", "உடனடி KYC: உங்கள் ஆதார் மற்றும் வங்கி விவரம் இங்கே அனுப்பவும்."),
            ("test", "கடன் விண்ணப்பம் முடிய ஆதார், பான் கார்டு மற்றும் வங்கி ஆவணம் அனுப்புங்கள்."),
        ],
        "tanglish": [
            ("train", "Loan KYC ku unga Aadhaar, PAN photo matrum bank statement anuppunga."),
            ("train", "Verify panna unga account number, Aadhaar anuppu udane."),
            ("val", "Unga PAN card details matrum bank details WhatsApp la anuppunga."),
            ("test", "Loan file ku Aadhaar anup matrum bank account number sollunga."),
        ],
        "hindi": [
            ("train", "लोन केवाईसी के लिए व्हाट्सएप पर अपना आधार कार्ड, पैन कार्ड और बैंक विवरण भेजें।"),
            ("train", "तुरंत सत्यापन हेतु अपनी आधार संख्या, पैन नंबर और खाता संख्या यहाँ लिखें।"),
            ("val", "अपना आधार, पैन कार्ड फोटो और बैंक स्टेटमेंट अभी इस नंबर पर भेजें।"),
            ("test", "लोन लिमिट चालू करने के लिए अपना केवाईसी दस्तावेज़ और बैंक विवरण साझा करें।"),
        ],
        "mixed": [
            ("train", "Loan KYC update: உங்கள் Aadhaar and PAN photo WhatsApp-இல் அனுப்பவும்."),
            ("val", "Urgent: Send your आधार और पैन कार्ड photo here immediately."),
            ("test", "Verify loan: Unga Aadhaar, PAN card details உடனே send pannunga."),
        ],
    },
    "phishing_link": {
        "english": [
            ("train", "Claim your {amt} instant loan offer now by clicking {url} before midnight."),
            ("train", "Install our loan APK from {url} to unlock your credit line today."),
            ("train", "Tap here {url} to complete quick loan verification and receive funds."),
            ("val", "Limited loan offer! Open {url} immediately to submit your details."),
            ("test", "Click here {url} to claim your {amt} loan refund today."),
        ],
        "tamil": [
            ("train", "உங்கள் {amt} கடன் பெற இந்த இணைப்பைக் கிளிக் செய்யவும்: {url}"),
            ("train", "உடனடி கடன் ஆப் நிறுவ {url} லிங்கைத் திறக்கவும்."),
            ("val", "இன்று மட்டுமே வாய்ப்பு! கடன் விண்ணப்பிக்க {url} கிளிக் செய்யவும்."),
            ("test", "உங்கள் கடன் சலுகையைப் பெற உடனே {url} இணைப்பில் உள்நுழையவும்."),
        ],
        "tanglish": [
            ("train", "Unga {amt} loan claim panna {url} link click pannunga udane."),
            ("train", "Quick loan app download panna {url} open pannunga."),
            ("val", "Loan offer expire aagum mun {url} tap pannunga."),
            ("test", "Instant kadan pera {url} link la poi apply pannunga."),
        ],
        "hindi": [
            ("train", "अपना {amt} का तुरंत लोन पाने के लिए अभी इस लिंक पर क्लिक करें: {url}"),
            ("train", "लोन ऐप डाउनलोड करने के लिए तुरंत {url} खोलें।"),
            ("val", "आज ही अपना लोन क्लेम करने के लिए {url} लिंक पर जाएँ।"),
            ("test", "केवाईसी पूरी करने के लिए {url} पर क्लिक करें और लोन पाएँ।"),
        ],
        "mixed": [
            ("train", "Instant {amt} கடன்! Click {url} udane apply panna."),
            ("val", "लोन ऑफ़र: Open {url} immediately वरना मौका खत्म।"),
            ("test", "Claim your {amt} loan refund: {url} உடனே கிளிக் செய்யவும்."),
        ],
    },
    "impersonation": {
        "english": [
            ("train", "Official RBI notice: Your subsidized government loan is sanctioned. Contact this desk immediately."),
            ("train", "Your bank will suspend your account today! Call this official department number now."),
            ("train", "Message on behalf of Reserve Bank loan cell: Your account will be blocked without urgent verification."),
            ("val", "Official notice: Your bank account is suspended. Respond immediately to restore access."),
            ("test", "RBI approved government scheme loan notice: Reply immediately before your account will be blocked."),
        ],
        "tamil": [
            ("train", "அதிகாரப்பூர்வ ஆர்பிஐ அறிவிப்பு: உங்கள் அரசு திட்ட கடன் தயார். உடனே அழைக்கவும்."),
            ("train", "உங்கள் வங்கி கணக்கு தடை செய்யப்படும். வங்கி அதிகாரி எண்ணில் உடனே தொடர்பு கொள்ளவும்."),
            ("val", "அரசு கடன் திட்ட அதிகாரி அறிவிப்பு: உடனே சரிபார்ப்பு செய்யவும்."),
            ("test", "வங்கி அதிகாரப்பூர்வ எச்சரிக்கை: உங்கள் கணக்கு தடை ஆகும் முன் பதில் அளிக்கவும்."),
        ],
        "tanglish": [
            ("train", "RBI la irundhu official message: Unga govt scheme loan ready, udane call pannunga."),
            ("train", "Bank la irundhu notice: Unga account block aagum, ippove verify pannunga."),
            ("val", "Official department alert: Unga bank account suspend aagum udane."),
            ("test", "Reserve Bank loan cell la irundhu msg: Udane respond pannunga."),
        ],
        "hindi": [
            ("train", "आधिकारिक आरबीआई सूचना: आपकी सरकारी योजना का लोन तैयार है। तुरंत संपर्क करें।"),
            ("train", "बैंक अधिकारी चेतावनी: आपका खाता बंद कर दिया जाएगा। अभी इस नंबर पर कॉल करें।"),
            ("val", "सरकारी ऋण विभाग का आधिकारिक संदेश: खाता बंद होने से पहले सत्यापन करें।"),
            ("test", "आरबीआई लोन सेल की ओर से नोटिस: तुरंत पुष्टि करें वरना खाता बंद होगा।"),
        ],
        "mixed": [
            ("train", "Official RBI notice: உங்கள் அரசு திட்ட கடன் ready, call now."),
            ("val", "बैंक अधिकारी alert: Your bank account will be blocked आज ही।"),
            ("test", "Bank la irundhu official notice: आपका खाता बंद होगा।"),
        ],
    },
    "suspicious_ad": {
        "english": [
            ("train", "Zero interest festival loan up to {amt}! Hurry, limited offer expires today only."),
            ("train", "Bad CIBIL? No problem! Get fast cash {amt} within 15 minutes. Act now!"),
            ("train", "Last chance for low-interest business cash {amt}! Limited offer today only."),
            ("val", "Hurry! Fast {amt} cash loan with zero interest for today only."),
            ("test", "Limited offer! Instant cash {amt} within 20 minutes even with low CIBIL. Act now."),
        ],
        "tamil": [
            ("train", "குறைந்த வட்டி உடனடி {amt} கடன்! இன்று மட்டுமே சிறப்பு சலுகை, அவசரப்படுங்கள்."),
            ("train", "CIBIL இல்லாமலும் {amt} அவசர பணம் 15 நிமிடத்தில்! கடைசி வாய்ப்பு."),
            ("val", "இன்று மட்டுமே {amt} விரைவு கடன் சலுகை! உடனே தொடர்பு கொள்ளவும்."),
            ("test", "சிறப்பு அவசர சலுகை: {amt} கடன் 10 நிமிடத்தில், இன்று மட்டுமே!"),
        ],
        "tanglish": [
            ("train", "Zero interest {amt} kadan! Today only limited offer, seekiram apply pannunga."),
            ("train", "Low CIBIL paravailla, {amt} udane cash kidaikkum. Last chance!"),
            ("val", "Fast cash {amt} within 15 minutes! Time illa, ippove reply pannunga."),
            ("test", "Special {amt} instant loan offer today only! Hurry up."),
        ],
        "hindi": [
            ("train", "शून्य ब्याज पर {amt} तक तुरंत लोन! आखिरी मौका, यह ऑफ़र केवल आज ही है।"),
            ("train", "ख़राब सिबिल स्कोर? कोई बात नहीं! 15 मिनट में {amt} नकद पाएँ। जल्दी करें!"),
            ("val", "सीमित समय ऑफ़र: आज ही {amt} का तुरंत कैश लोन पाएँ।"),
            ("test", "जल्दी करें! केवल आज के लिए बिना किसी झंझट {amt} का इंस्टेंट लोन।"),
        ],
        "mixed": [
            ("train", "Festival offer: {amt} instant loan இன்று மட்டுமே! Hurry now."),
            ("val", "Zero interest {amt} लोन! केवल आज ही, act now!"),
            ("test", "Last chance {amt} உடனடி cash loan! Today only."),
        ],
    },
    "no_clear_indicators": {
        "english": [
            ("train", "Our regulated bank offers personal loans at standard interest rates. Apply via our official app. No upfront fee is required."),
            ("train", "Thank you for visiting our branch. Your loan application is under standard review for 3 business days."),
            ("train", "Check your eligible personal loan terms safely inside our verified mobile banking app. No processing fee before approval."),
            ("train", "Reminder: Your monthly EMI statement for account ending 4821 is ready in the official bank portal."),
            ("val", "You can compare regulated home loan interest rates at your nearest bank branch during working hours."),
            ("test", "Your loan inquiry was logged. Please visit our official branch with original KYC documents; we never charge advance fees."),
        ],
        "tamil": [
            ("train", "எங்கள் வங்கியின் அதிகாரப்பூர்வ கிளையில் தனிநபர் கடன் விவரங்களைப் பெறலாம். முன்பணம் தேவையில்லை."),
            ("train", "உங்கள் கடன் விண்ணப்பம் பரிசீலனையில் உள்ளது. 3 வேலை நாட்களில் பதில் கிடைக்கும்."),
            ("train", "அதிகாரப்பூர்வ வங்கி செயலியில் உங்கள் மாதாந்திர EMI அறிக்கையைப் பார்க்கலாம்."),
            ("val", "நேரடியாக வங்கி கிளைக்குச் சென்று கடன் வட்டி விகிதங்களைத் தெரிந்து கொள்ளுங்கள்."),
            ("test", "உங்கள் கடன் கோரிக்கை பதிவு செய்யப்பட்டது. அதிகாரப்பூர்வ வங்கி கிளையில் விவரம் பெறவும்."),
        ],
        "tanglish": [
            ("train", "Vanakkam, bank branch la neradiya poi loan details kettukonga."),
            ("train", "Official banking app la unga EMI statement check pannunga."),
            ("val", "Loan application review la irukku, 3 days la bank branch la solluvanga."),
            ("test", "Namma bank official app moolama matrum loan details paarunga, no advance fee."),
        ],
        "hindi": [
            ("train", "हमारी आधिकारिक बैंक शाखा में जाकर व्यक्तिगत लोन की ब्याज दरों की जानकारी प्राप्त करें। पहले कोई फ़ीस नहीं लगती।"),
            ("train", "आपका लोन आवेदन नियमित जाँच में है। कृपया 3 कार्यदिवसों में आधिकारिक पोर्टल देखें।"),
            ("train", "आप अपनी मासिक EMI का विवरण हमारी आधिकारिक बैंकिंग ऐप में सुरक्षित रूप से देख सकते हैं।"),
            ("val", "नज़दीकी बैंक शाखा में कार्य समय के दौरान ऋण योजनाओं की जानकारी लें।"),
            ("test", "आपका अनुरोध दर्ज हो गया है। कृपया आधिकारिक बैंक ऐप या शाखा से आगे की जानकारी लें।"),
        ],
        "mixed": [
            ("train", "வணக்கம், apply only through our official bank app. No upfront fee."),
            ("val", "कृपया केवल official bank branch में जाकर loan की जानकारी लें।"),
            ("test", "Visit our official branch; உங்கள் விண்ணப்பம் 3 நாட்களில் பரிசீலிக்கப்படும்."),
        ],
    },
}

AMOUNTS = ["₹1 lakh", "₹2,00,000", "₹5,00,000", "₹3 lakh", "₹50,000"]
FEES = ["₹499", "₹999", "₹1,299", "₹750", "₹1,500"]
URLS = [
    "http://bit.ly/fast-loan-now",
    "http://sbi-loan-verify.tk/login",
    "http://quick-kadan-claim.xyz/apply",
    "https://tinyurl.com/loan-kyc-update",
    "http://instant-paisa-help.ml/app",
]


def build_rows() -> List[Dict[str, str]]:
    rng = random.Random(SEED)
    rows: List[Dict[str, str]] = []
    idx = 1

    for category, lang_map in TEMPLATES.items():
        for lang, entries in lang_map.items():
            for split, template in entries:
                # Generate 3 diverse slot-filled realizations per template
                variants = 3 if split == "train" else 2
                for v in range(variants):
                    text = template.format(
                        amt=rng.choice(AMOUNTS),
                        fee=rng.choice(FEES),
                        url=rng.choice(URLS),
                    )
                    # Add slight realistic variation on some training examples
                    if split == "train" and v == 2 and category != "no_clear_indicators":
                        text = text.replace("!", ".")
                    rows.append(
                        {
                            "id": f"SYN-{idx:04d}",
                            "text": text,
                            "category": category,
                            "language": lang,
                            "split": split,
                        }
                    )
                    idx += 1

    rng.shuffle(rows)
    return rows


def main() -> None:
    rows = build_rows()
    by_split: Dict[str, List[Dict[str, str]]] = {"train": [], "val": [], "test": []}
    for row in rows:
        by_split[row["split"]].append(row)

    for split_name, split_rows in by_split.items():
        out_path = DATASET_DIR / f"{split_name}.csv"
        with out_path.open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=["id", "text", "category", "language", "split"])
            writer.writeheader()
            writer.writerows(split_rows)
        print(f"Wrote {len(split_rows)} rows to {out_path}")


if __name__ == "__main__":
    main()
