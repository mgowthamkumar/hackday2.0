package ai.loanshield.app.sms;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Local filtering & spam quarantine coordinator obeying Android Default SMS Role rules.
 * - Preserves legitimate messages untouched on device.
 * - Never deletes SMS messages when classifying as SPAM.
 * - Never falsely sets actuallyBlockedOnDevice=true unless Default SMS Role quarantined it.
 * - Treats AI failures honestly as PENDING_ANALYSIS (never defaults to SAFE).
 */
public final class LocalSmsFilterStore {

    public static final int DEFAULT_MEDIUM_THRESHOLD = 30;
    public static final int DEFAULT_HIGH_THRESHOLD = 70;

    private final Map<String, IncomingSmsRecord> recordsById = new LinkedHashMap<>();

    public synchronized IncomingSmsRecord applyAiDecision(
        IncomingSmsRecord record,
        IncomingSmsRecord.Classification classification,
        int riskScore,
        String reason,
        String modelVersion,
        SmsConsentConfig.FilteringCapability capability
    ) {
        if (record == null) {
            return null;
        }
        IncomingSmsRecord.Classification effectiveClass =
            classification == null ? IncomingSmsRecord.Classification.PENDING_ANALYSIS : classification;
        IncomingSmsRecord.FilteringStatus nextStatus;
        boolean quarantinedOnDevice = false;

        switch (effectiveClass) {
            case SAFE:
                nextStatus = IncomingSmsRecord.FilteringStatus.ALLOWED;
                break;
            case SUSPICIOUS:
                if (capability == SmsConsentConfig.FilteringCapability.FULL_ROLE_FILTERING && riskScore >= DEFAULT_HIGH_THRESHOLD) {
                    nextStatus = IncomingSmsRecord.FilteringStatus.QUARANTINED;
                    quarantinedOnDevice = true;
                } else {
                    nextStatus = IncomingSmsRecord.FilteringStatus.FLAGGED_SUSPICIOUS;
                }
                break;
            case SPAM:
                if (capability == SmsConsentConfig.FilteringCapability.FULL_ROLE_FILTERING) {
                    nextStatus = IncomingSmsRecord.FilteringStatus.QUARANTINED;
                    quarantinedOnDevice = true;
                } else {
                    // Detection & warning only when user has NOT granted Default SMS Role
                    nextStatus = IncomingSmsRecord.FilteringStatus.FLAGGED_SPAM;
                    quarantinedOnDevice = false;
                }
                break;
            case PENDING_ANALYSIS:
            default:
                nextStatus = IncomingSmsRecord.FilteringStatus.PENDING_ANALYSIS;
                quarantinedOnDevice = false;
                break;
        }

        IncomingSmsRecord updated = record.withClassificationResult(
            effectiveClass,
            riskScore,
            reason,
            modelVersion,
            nextStatus,
            quarantinedOnDevice
        );
        recordsById.put(keyFor(updated.userId, updated.clientMessageId), updated);
        return updated;
    }

    /**
     * Records an AI service outage or timeout cleanly as PENDING_ANALYSIS (never marks Safe).
     */
    public synchronized IncomingSmsRecord markPendingOnAiFailure(IncomingSmsRecord record, String failureDetail) {
        return applyAiDecision(
            record,
            IncomingSmsRecord.Classification.PENDING_ANALYSIS,
            0,
            failureDetail == null || failureDetail.trim().isEmpty()
                ? "AI inspection pending due to offline/unavailable service."
                : failureDetail.trim(),
            "pending",
            SmsConsentConfig.FilteringCapability.DETECTION_ALERT_ONLY
        );
    }

    /**
     * User undo / quarantine release mechanism strictly enforced by owning userId.
     */
    public synchronized IncomingSmsRecord releaseMessage(String userId, String clientMessageId) {
        String key = keyFor(userId, clientMessageId);
        IncomingSmsRecord current = recordsById.get(key);
        if (current == null) {
            return null;
        }
        IncomingSmsRecord released = current.withClassificationResult(
            IncomingSmsRecord.Classification.SAFE,
            current.riskScore,
            "Released from spam/quarantine filter by user review.",
            current.modelVersion,
            IncomingSmsRecord.FilteringStatus.RELEASED_BY_USER,
            false
        );
        recordsById.put(key, released);
        return released;
    }

    public synchronized List<IncomingSmsRecord> listForUser(String userId) {
        if (userId == null || userId.trim().isEmpty()) {
            return Collections.emptyList();
        }
        String prefix = userId.trim() + "::";
        List<IncomingSmsRecord> out = new ArrayList<>();
        for (Map.Entry<String, IncomingSmsRecord> entry : recordsById.entrySet()) {
            if (entry.getKey().startsWith(prefix)) {
                out.add(entry.getValue());
            }
        }
        return out;
    }

    public synchronized void clearForUser(String userId) {
        if (userId == null || userId.trim().isEmpty()) {
            return;
        }
        String prefix = userId.trim() + "::";
        Iterator<Map.Entry<String, IncomingSmsRecord>> it = recordsById.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getKey().startsWith(prefix)) {
                it.remove();
            }
        }
    }

    private static String keyFor(String userId, String clientMessageId) {
        return (userId == null ? "" : userId.trim()) + "::" + (clientMessageId == null ? "" : clientMessageId.trim());
    }
}
