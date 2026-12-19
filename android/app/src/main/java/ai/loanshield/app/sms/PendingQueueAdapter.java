package ai.loanshield.app.sms;

import java.util.List;

/**
 * Storage abstraction over PendingSmsSyncStore so real Android runtime persists to SQLite
 * while JVM unit tests can validate offline queuing, retry exhaustion, and user wiping cleanly.
 */
public interface PendingQueueAdapter {

    boolean enqueue(IncomingSmsRecord record, SmsConsentConfig consent);

    List<PendingSmsSyncStore.QueuedSyncEntry> listDue(String userId, long nowMs, int limit);

    PendingSmsSyncStore.QueuedSyncEntry getEntry(String userId, String clientMessageId);

    void updateClassification(
        String userId,
        String clientMessageId,
        IncomingSmsRecord.Classification classification,
        int riskScore,
        String detectionReason,
        String modelVersion,
        IncomingSmsRecord.FilteringStatus filteringStatus,
        boolean actuallyBlockedOnDevice
    );

    void markSynced(String userId, String clientMessageId);

    void scheduleRetry(String userId, String clientMessageId, long nowMs, int nextAttempt);

    void markRetryExhausted(String userId, String clientMessageId);

    void wipeUser(String userId);
}
