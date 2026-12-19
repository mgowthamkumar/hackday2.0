package ai.loanshield.app.sms;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Lightweight on-device pre-screening analyzer supporting English, Tamil, Hindi, and Tanglish
 * loan-fraud indicators without network dependencies.
 *
 * Honesty guarantee:
 * - Never declares a message SAFE locally alone; when no heuristic fraud signals match, it
 *   keeps Classification.PENDING_ANALYSIS so full AI evaluation decides rather than assuming safety.
 */
public final class LocalHeuristicSmsAnalyzer {

    public static final String LOCAL_HEURISTIC_VERSION = "android-local-heuristic-v1";

    public static final class LocalAnalysisResult {
        public final IncomingSmsRecord.Classification classification;
        public final int riskScore;
        public final List<String> reasons;
        public final String summaryReason;

        public LocalAnalysisResult(
            IncomingSmsRecord.Classification classification,
            int riskScore,
            List<String> reasons
        ) {
            this.classification = classification;
            this.riskScore = Math.max(0, Math.min(100, riskScore));
            this.reasons = reasons == null ? Collections.emptyList() : Collections.unmodifiableList(reasons);
            this.summaryReason = this.reasons.isEmpty()
                ? "Queued for LoanShield AI verification."
                : joinReasons(this.reasons);
        }

        private static String joinReasons(List<String> items) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < items.size(); i++) {
                if (i > 0) {
                    sb.append("; ");
                }
                sb.append(items.get(i));
            }
            return sb.toString();
        }
    }

    private static final Pattern SHORTENER_OR_RISKY_URL = Pattern.compile(
        "(?i)(https?://[^\\s]+|\\b(?:bit\\.ly|tinyurl\\.com|t\\.co|cutt\\.ly|rb\\.gy|shorturl\\.at|[^\\s]+\\.(?:tk|ml|ga|cf|gq|xyz|top|buzz))\\b)"
    );

    private static final Pattern ADVANCE_FEE_PATTERN = Pattern.compile(
        "(?i)(?:processing\\s*fee|registration\\s*fee|upfront\\s*fee|advance\\s*payment|"
            + "(?:pay\\s*)?(?:rs\\.?|inr|₹)\\s*\\d{2,5}\\s*(?:fee|charges|deposit)?|"
            + "செயல்பாட்டு\\s*கட்டணம்|முன்பணம்|कमीशन|प्रोसेसिंग\\s*फीस)"
    );

    private static final Pattern FAKE_LOAN_OFFER_PATTERN = Pattern.compile(
        "(?i)(?:instant\\s*loan|pre[-\\s]?approved\\s*loan|zero\\s*cibil|no\\s*cibil|guaranteed\\s*loan|"
            + "உடனடி\\s*கடன்|கடன்\\s*தயார்|udanadi\\s*kadan|turant\\s*loan|तुरंत\\s*लोन)"
    );

    private static final Pattern KYC_OR_CREDENTIAL_TRAP = Pattern.compile(
        "(?i)(?:kyc\\s*(?:expired|pending|update|suspended)|account\\s*(?:blocked|suspended)|share\\s*otp|confirm\\s*otp|"
            + "update\\s*pan|केवाईसी\\s*अपडेट|உங்கள்\\s*கணக்கு)"
    );

    private static final Pattern URGENCY_PATTERN = Pattern.compile(
        "(?i)(?:urgent|act\\s*now|within\\s*\\d+\\s*(?:min|hour)|last\\s*chance|immediately|உடனே|तुरंत)"
    );

    private LocalHeuristicSmsAnalyzer() {}

    public static LocalAnalysisResult analyze(IncomingSmsRecord record) {
        if (record == null || record.messageBody == null || record.messageBody.trim().isEmpty()) {
            return new LocalAnalysisResult(IncomingSmsRecord.Classification.PENDING_ANALYSIS, 0, null);
        }

        String text = record.messageBody;
        List<String> reasons = new ArrayList<>();
        int score = 0;

        boolean hasUrl = SHORTENER_OR_RISKY_URL.matcher(text).find();
        boolean hasAdvanceFee = ADVANCE_FEE_PATTERN.matcher(text).find();
        boolean hasLoanHook = FAKE_LOAN_OFFER_PATTERN.matcher(text).find();
        boolean hasKycTrap = KYC_OR_CREDENTIAL_TRAP.matcher(text).find();
        boolean hasUrgency = URGENCY_PATTERN.matcher(text).find();

        if (hasAdvanceFee) {
            score += 40;
            reasons.add("Requests upfront/processing fee before loan disbursement");
        }
        if (hasUrl) {
            score += 28;
            reasons.add("Contains external/suspicious link requiring inspection");
        }
        if (hasKycTrap) {
            score += 32;
            reasons.add("Mentions urgent KYC/account suspension or credential sharing");
        }
        if (hasLoanHook) {
            score += 22;
            reasons.add("Unsolicited instant or guaranteed loan promotion");
        }
        if (hasUrgency && !reasons.isEmpty()) {
            score += 10;
            reasons.add("Uses artificial urgency pressure");
        }

        int bounded = Math.min(100, score);
        if (bounded >= 70 || (hasAdvanceFee && hasUrl) || (hasKycTrap && hasUrl)) {
            return new LocalAnalysisResult(IncomingSmsRecord.Classification.SPAM, Math.max(75, bounded), reasons);
        }
        if (bounded >= 30 || !reasons.isEmpty()) {
            return new LocalAnalysisResult(IncomingSmsRecord.Classification.SUSPICIOUS, Math.max(35, bounded), reasons);
        }

        // Never mark SAFE solely on absent heuristic rules — wait for ML backend or explicit user review.
        return new LocalAnalysisResult(IncomingSmsRecord.Classification.PENDING_ANALYSIS, 0, null);
    }
}
