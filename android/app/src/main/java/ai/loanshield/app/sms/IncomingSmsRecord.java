package ai.loanshield.app.sms;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Immutable incoming SMS record preserving original content strictly on-device while
 * deriving SHA-256 sender identifiers and redacted/OTP-safe previews for optional sync.
 */
public final class IncomingSmsRecord {

    public enum Classification {
        SAFE,
        SUSPICIOUS,
        SPAM,
        PENDING_ANALYSIS
    }

    public enum FilteringStatus {
        PENDING_ANALYSIS,
        ALLOWED,
        FLAGGED_SUSPICIOUS,
        FLAGGED_SPAM,
        QUARANTINED,
        RELEASED_BY_USER
    }

    public static final int MAX_PREVIEW_CHARS = 280;
    private static final Pattern OTP_CONTENT_PATTERN = Pattern.compile(
        "(?i)\\b(?:otp|one[-\\s]?time\\s+password|mpin|upi\\s*pin|cvv|passcode|verification\\s+code)\\b"
    );

    public final String clientMessageId;
    public final String userId;
    public final String deviceId;
    public final String senderRaw;
    public final String senderHash;
    public final boolean unknownSender;
    public final String messageBody;
    public final long receivedAtMs;
    public final int partCount;
    public final Classification classification;
    public final int riskScore;
    public final String detectionReason;
    public final String modelVersion;
    public final FilteringStatus filteringStatus;
    public final boolean actuallyBlockedOnDevice;

    public IncomingSmsRecord(
        String clientMessageId,
        String userId,
        String deviceId,
        String senderRaw,
        String senderHash,
        boolean unknownSender,
        String messageBody,
        long receivedAtMs,
        int partCount,
        Classification classification,
        int riskScore,
        String detectionReason,
        String modelVersion,
        FilteringStatus filteringStatus,
        boolean actuallyBlockedOnDevice
    ) {
        this.clientMessageId = clientMessageId;
        this.userId = userId;
        this.deviceId = deviceId;
        this.senderRaw = senderRaw;
        this.senderHash = senderHash;
        this.unknownSender = unknownSender;
        this.messageBody = messageBody;
        this.receivedAtMs = receivedAtMs;
        this.partCount = Math.max(1, partCount);
        this.classification = classification == null ? Classification.PENDING_ANALYSIS : classification;
        this.riskScore = Math.max(0, Math.min(100, riskScore));
        this.detectionReason = detectionReason == null ? "" : detectionReason;
        this.modelVersion = modelVersion == null ? "pending" : modelVersion;
        this.filteringStatus = filteringStatus == null ? FilteringStatus.PENDING_ANALYSIS : filteringStatus;
        // Never report blocked unless genuinely quarantined on device by Default SMS Role
        this.actuallyBlockedOnDevice =
            actuallyBlockedOnDevice && this.filteringStatus == FilteringStatus.QUARANTINED;
    }

    public IncomingSmsRecord withClassificationResult(
        Classification newClassification,
        int newRiskScore,
        String newReason,
        String newModelVersion,
        FilteringStatus newStatus,
        boolean quarantinedOnDevice
    ) {
        return new IncomingSmsRecord(
            this.clientMessageId,
            this.userId,
            this.deviceId,
            this.senderRaw,
            this.senderHash,
            this.unknownSender,
            this.messageBody,
            this.receivedAtMs,
            this.partCount,
            newClassification,
            newRiskScore,
            newReason,
            newModelVersion,
            newStatus,
            quarantinedOnDevice
        );
    }

    /**
     * Returns an OTP-safe, bounded preview ONLY when user has explicitly consented to preview/body storage.
     * Never leaks OTPs or returns raw SMS body when retention consent is false.
     */
    public String buildSafePreview(boolean retainBodyConsented) {
        if (!retainBodyConsented || messageBody == null || messageBody.isEmpty()) {
            return null;
        }
        if (OTP_CONTENT_PATTERN.matcher(messageBody).find()) {
            return "[OTP/verification code message hidden for security]";
        }
        String compact = messageBody.replaceAll("\\s+", " ").trim();
        if (compact.length() <= MAX_PREVIEW_CHARS) {
            return compact;
        }
        return compact.substring(0, MAX_PREVIEW_CHARS - 3) + "...";
    }

    public boolean containsOtpOrSecretPattern() {
        return messageBody != null && OTP_CONTENT_PATTERN.matcher(messageBody).find();
    }

    /**
     * Privacy-safe summary for diagnostics: never prints messageBody, senderRaw, or OTP codes.
     */
    public String toRedactedLogSummary() {
        String shortHash = senderHash != null && senderHash.length() >= 8 ? senderHash.substring(0, 8) : "unknown";
        return String.format(
            Locale.US,
            "SmsRecord{id=%s, senderHash=%s..., parts=%d, class=%s, risk=%d, status=%s, blocked=%s}",
            clientMessageId,
            shortHash,
            partCount,
            classification.name(),
            riskScore,
            filteringStatus.name(),
            actuallyBlockedOnDevice
        );
    }

    @Override
    public String toString() {
        return toRedactedLogSummary();
    }

    public static String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest((value == null ? "" : value).getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            return Integer.toHexString((value == null ? "" : value).hashCode());
        }
    }
}
