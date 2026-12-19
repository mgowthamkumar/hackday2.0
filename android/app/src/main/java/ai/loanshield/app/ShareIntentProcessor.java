package ai.loanshield.app;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Pure Java validator, sanitizer, and deduplicator for Android ACTION_SEND text intents.
 * Preserves exact message text without altering punctuation or Unicode characters and never logs PII.
 */
public final class ShareIntentProcessor {

    public static final int MAX_MESSAGE_CHARS = 2000;
    public static final long DUPLICATE_WINDOW_MS = 3000L;
    public static final String ACTION_SEND = "android.intent.action.SEND";

    private static final Set<String> GENERIC_TITLES;
    private static final Pattern HEADER_SENDER_PATTERN = Pattern.compile(
        "(?:^|\\r?\\n)\\s*(?:from|sender|address)\\s*:\\s*([^\\r\\n]{2,48})",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern DLT_SENDER_PATTERN = Pattern.compile(
        "^\\s*([A-Z]{2}-[A-Z0-9]{3,12})(?=\\s*[:\\-|\\n])"
    );

    static {
        Set<String> defaults = new HashSet<>();
        defaults.add("messages");
        defaults.add("sms");
        defaults.add("text message");
        defaults.add("shared message");
        defaults.add("whatsapp");
        defaults.add("forward");
        defaults.add("message");
        defaults.add("share");
        GENERIC_TITLES = Collections.unmodifiableSet(defaults);
    }

    public static final class ParsedSharePayload {
        public final String originalMessage;
        public final String sender;
        public final String fingerprint;
        public final long receivedAtMs;

        public ParsedSharePayload(String originalMessage, String sender, String fingerprint, long receivedAtMs) {
            this.originalMessage = originalMessage;
            this.sender = sender;
            this.fingerprint = fingerprint;
            this.receivedAtMs = receivedAtMs;
        }
    }

    private final Map<String, Long> recentFingerprints = new HashMap<>();
    private final long duplicateWindowMs;

    public ShareIntentProcessor() {
        this(DUPLICATE_WINDOW_MS);
    }

    public ShareIntentProcessor(long duplicateWindowMs) {
        this.duplicateWindowMs = duplicateWindowMs;
    }

    /**
     * Validates an incoming Android share payload and enforces duplicate-delivery suppression.
     *
     * @return ParsedSharePayload when valid and non-duplicate; null when empty, unsupported, malformed,
     *         launched from history, or a duplicate share within the suppression window.
     */
    public synchronized ParsedSharePayload processShare(
        String action,
        String mimeType,
        String rawText,
        String rawSubject,
        boolean launchedFromHistory,
        long nowMs
    ) {
        if (launchedFromHistory) {
            return null;
        }
        if (!ACTION_SEND.equals(action)) {
            return null;
        }
        if (mimeType != null && !mimeType.trim().isEmpty()) {
            String normalizedMime = mimeType.trim().toLowerCase();
            if (!"text/plain".equals(normalizedMime) && !normalizedMime.startsWith("text/")) {
                return null;
            }
        }
        if (rawText == null) {
            return null;
        }

        // Remove only null bytes; preserve original wording, numbers, URLs, Tamil, Hindi, Tanglish.
        String sanitized = rawText.replace("\u0000", "");
        if (sanitized.trim().isEmpty()) {
            return null;
        }
        if (sanitized.length() > MAX_MESSAGE_CHARS) {
            sanitized = sanitized.substring(0, MAX_MESSAGE_CHARS);
        }

        String sender = extractSender(sanitized, rawSubject);
        String fingerprint = sha256Hex(sanitized + "|" + (sender == null ? "" : sender));

        // Evict expired fingerprints cleanly
        recentFingerprints.entrySet().removeIf(e -> (nowMs - e.getValue()) > duplicateWindowMs);
        Long previousTs = recentFingerprints.get(fingerprint);
        if (previousTs != null && (nowMs - previousTs) <= duplicateWindowMs) {
            return null;
        }
        recentFingerprints.put(fingerprint, nowMs);

        return new ParsedSharePayload(sanitized, sender, fingerprint, nowMs);
    }

    public static String extractSender(String message, String subject) {
        if (subject != null && !subject.trim().isEmpty()) {
            String cleaned = subject
                .trim()
                .replaceFirst("^(?i)(?:sms|message|text)\\s+from\\s*[:\\-]?\\s*", "")
                .replaceAll("^[\"'<(\\[]+|[\"'\\)>\\]]+$", "")
                .trim();
            if (!cleaned.isEmpty() && cleaned.length() <= 48 && !GENERIC_TITLES.contains(cleaned.toLowerCase())) {
                return cleaned;
            }
        }

        Matcher explicit = HEADER_SENDER_PATTERN.matcher(message);
        if (explicit.find()) {
            String cand = explicit.group(1).trim().replaceAll("^[\"'<(\\[]+|[\"'\\)>\\]]+$", "").trim();
            if (!cand.isEmpty() && cand.length() <= 48 && !GENERIC_TITLES.contains(cand.toLowerCase())) {
                return cand;
            }
        }

        Matcher dlt = DLT_SENDER_PATTERN.matcher(message);
        if (dlt.find()) {
            return dlt.group(1);
        }
        return null;
    }

    public static String sha256Hex(String value) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            return Integer.toHexString(value.hashCode());
        }
    }
}
