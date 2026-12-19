package ai.loanshield.app.sms;

import android.content.Intent;
import android.provider.Telephony;
import android.telephony.SmsMessage;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Pure Java multipart SMS assembler, sanitizer, and idempotent duplicate filter.
 * Handles multipart PDUs, unknown senders, empty/malformed text, Unicode (Tamil/Hindi),
 * and duplicate broadcast deliveries without altering original message content.
 */
public final class SmsMultipartAssembler {

    public static final int MAX_SMS_CHARS = 2000;
    public static final long DEFAULT_DUPLICATE_WINDOW_MS = 5000L;
    public static final String UNKNOWN_SENDER_LABEL = "UNKNOWN_SENDER";

    private final Map<String, Long> recentMessageKeys = new HashMap<>();
    private final long duplicateWindowMs;

    public SmsMultipartAssembler() {
        this(DEFAULT_DUPLICATE_WINDOW_MS);
    }

    public SmsMultipartAssembler(long duplicateWindowMs) {
        this.duplicateWindowMs = Math.max(0L, duplicateWindowMs);
    }

    /**
     * Extracts and assembles multipart PDUs from a live Android SMS broadcast Intent safely.
     *
     * @return Assembled IncomingSmsRecord or null if malformed/empty/duplicate/unauthorized.
     */
    public IncomingSmsRecord assembleFromIntent(Intent intent, SmsConsentConfig consent) {
        if (intent == null || consent == null || !consent.canProcessIncomingSms()) {
            return null;
        }
        SmsMessage[] segments;
        try {
            segments = Telephony.Sms.Intents.getMessagesFromIntent(intent);
        } catch (RuntimeException ignored) {
            return null;
        }
        if (segments == null || segments.length == 0) {
            return null;
        }

        String sender = null;
        long receivedAtMs = 0L;
        StringBuilder bodyBuilder = new StringBuilder();
        int validParts = 0;

        for (SmsMessage part : segments) {
            if (part == null) {
                continue;
            }
            if (sender == null || sender.trim().isEmpty()) {
                String orig = part.getDisplayOriginatingAddress();
                if (orig == null || orig.trim().isEmpty()) {
                    orig = part.getOriginatingAddress();
                }
                if (orig != null && !orig.trim().isEmpty()) {
                    sender = orig.trim();
                }
            }
            if (receivedAtMs <= 0L && part.getTimestampMillis() > 0L) {
                receivedAtMs = part.getTimestampMillis();
            }
            String piece = part.getDisplayMessageBody();
            if (piece == null) {
                piece = part.getMessageBody();
            }
            if (piece != null) {
                bodyBuilder.append(piece);
                validParts++;
            }
        }

        if (validParts == 0) {
            return null;
        }
        if (receivedAtMs <= 0L) {
            receivedAtMs = System.currentTimeMillis();
        }
        return assembleParts(
            consent.userId,
            consent.deviceId,
            sender,
            new String[] { bodyBuilder.toString() },
            receivedAtMs,
            validParts,
            System.currentTimeMillis()
        );
    }

    /**
     * Assembles raw SMS string segments into a validated, deduplicated IncomingSmsRecord.
     * Supports multipart PDUs while preserving original text verbatim.
     */
    public synchronized IncomingSmsRecord assembleParts(
        String userId,
        String deviceId,
        String senderRaw,
        List<String> messageParts,
        long receivedAtMs,
        long nowMs
    ) {
        if (messageParts == null || messageParts.isEmpty()) {
            return null;
        }
        return assembleParts(
            userId,
            deviceId,
            senderRaw,
            messageParts.toArray(new String[0]),
            receivedAtMs,
            messageParts.size(),
            nowMs
        );
    }

    private synchronized IncomingSmsRecord assembleParts(
        String userId,
        String deviceId,
        String senderRaw,
        String[] rawParts,
        long receivedAtMs,
        int reportedPartCount,
        long nowMs
    ) {
        if (userId == null || userId.trim().isEmpty() || deviceId == null || deviceId.trim().isEmpty()) {
            return null;
        }
        if (rawParts == null || rawParts.length == 0) {
            return null;
        }

        StringBuilder joined = new StringBuilder();
        int nonNullParts = 0;
        for (String p : rawParts) {
            if (p != null) {
                joined.append(p.replace("\u0000", ""));
                nonNullParts++;
            }
        }
        if (nonNullParts == 0) {
            return null;
        }

        String body = joined.toString();
        if (body.trim().isEmpty()) {
            return null;
        }
        if (body.length() > MAX_SMS_CHARS) {
            body = body.substring(0, MAX_SMS_CHARS);
        }

        String cleanedSender = senderRaw == null ? "" : senderRaw.replaceAll("[\\r\\n\\u0000]+", "").trim();
        boolean isUnknown = cleanedSender.isEmpty();
        if (isUnknown) {
            cleanedSender = UNKNOWN_SENDER_LABEL;
        }
        if (cleanedSender.length() > 120) {
            cleanedSender = cleanedSender.substring(0, 120);
        }

        String normalizedSenderForHash = cleanedSender.toLowerCase(Locale.US);
        String senderHash = IncomingSmsRecord.sha256Hex(normalizedSenderForHash);
        String bodyHash = IncomingSmsRecord.sha256Hex(body);
        long safeTs = receivedAtMs > 0L ? receivedAtMs : nowMs;

        // Deterministic per-device clientMessageId supports backend sync idempotency
        String dedupBasis = deviceId.trim() + "|" + senderHash + "|" + (safeTs / 1000L) + "|" + bodyHash;
        String clientMessageId = "sms-" + IncomingSmsRecord.sha256Hex(dedupBasis).substring(0, 32);

        // Suppress exact duplicate delivery within duplicateWindowMs (API 23 compatible)
        Iterator<Map.Entry<String, Long>> it = recentMessageKeys.entrySet().iterator();
        while (it.hasNext()) {
            if ((nowMs - it.next().getValue()) > duplicateWindowMs) {
                it.remove();
            }
        }
        String slidingKey = userId.trim() + "|" + senderHash + "|" + bodyHash;
        Long prev = recentMessageKeys.get(slidingKey);
        if (prev != null && (nowMs - prev) <= duplicateWindowMs) {
            return null;
        }
        recentMessageKeys.put(slidingKey, nowMs);

        return new IncomingSmsRecord(
            clientMessageId,
            userId.trim(),
            deviceId.trim(),
            cleanedSender,
            senderHash,
            isUnknown,
            body,
            safeTs,
            Math.max(1, reportedPartCount),
            IncomingSmsRecord.Classification.PENDING_ANALYSIS,
            0,
            "Pending AI inspection",
            "pending",
            IncomingSmsRecord.FilteringStatus.PENDING_ANALYSIS,
            false
        );
    }
}
