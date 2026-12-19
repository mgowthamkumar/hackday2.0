package ai.loanshield.app.sms;

import android.app.job.JobInfo;
import android.app.job.JobScheduler;
import android.content.ComponentName;
import android.content.Context;
import java.util.Collections;
import java.util.List;

/**
 * Offline pending-SMS synchronization worker built over PendingSmsSyncStore and Android's
 * built-in JobScheduler (API 23+, persisted across reboots without external WorkManager dependency).
 *
 * Handles:
 * - Offline / Render downtime / AI timeouts -> exponential backoff retry up to MAX_SYNC_ATTEMPTS
 * - User logout / consent revocation / account mismatch -> safe stop or user queue wipe
 * - Duplicate synchronization -> idempotent client_message_id reconciliation
 * - Strict privacy guard -> never calls /api/v1/sms/analyze unless fullBodyStorageConsented == true
 */
public final class PendingSmsSyncWorker {

    public static final int JOB_ID_SYNC = 41007;
    public static final int DEFAULT_MAX_RETRY_ATTEMPTS = 5;
    public static final int DEFAULT_BATCH_LIMIT = 50;

    public enum RunStatus {
        COMPLETED,
        OFFLINE_DEFERRED,
        AUTH_REQUIRED,
        CONSENT_REVOKED_WIPED,
        USER_OR_DEVICE_MISMATCH,
        PARTIAL_WITH_RETRIES
    }

    public static final class SyncRunSummary {
        public final RunStatus status;
        public final int syncedCount;
        public final int duplicateSkippedCount;
        public final int rescheduledCount;
        public final int exhaustedCount;
        public final boolean authExpired;

        public SyncRunSummary(
            RunStatus status,
            int syncedCount,
            int duplicateSkippedCount,
            int rescheduledCount,
            int exhaustedCount,
            boolean authExpired
        ) {
            this.status = status;
            this.syncedCount = syncedCount;
            this.duplicateSkippedCount = duplicateSkippedCount;
            this.rescheduledCount = rescheduledCount;
            this.exhaustedCount = exhaustedCount;
            this.authExpired = authExpired;
        }
    }

    private final PendingQueueAdapter queueAdapter;
    private final SmsBackendSyncClient backendClient;
    private final LocalSmsFilterStore filterStore;
    private final int maxRetryAttempts;

    public PendingSmsSyncWorker(Context context) {
        this(
            new SqlPendingQueueAdapter(context),
            new SmsBackendSyncClient(),
            new LocalSmsFilterStore(),
            DEFAULT_MAX_RETRY_ATTEMPTS
        );
    }

    public PendingSmsSyncWorker(
        PendingQueueAdapter queueAdapter,
        SmsBackendSyncClient backendClient,
        LocalSmsFilterStore filterStore,
        int maxRetryAttempts
    ) {
        this.queueAdapter = queueAdapter;
        this.backendClient = backendClient;
        this.filterStore = filterStore;
        this.maxRetryAttempts = Math.max(1, maxRetryAttempts);
    }

    /**
     * Schedules a network-constrained, reboot-persisted background sync via Android JobScheduler.
     */
    public static boolean scheduleBackgroundSync(Context context) {
        if (context == null) {
            return false;
        }
        JobScheduler scheduler = (JobScheduler) context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler == null) {
            return false;
        }
        ComponentName serviceName = new ComponentName(context, PendingSmsSyncJobService.class);
        JobInfo job = new JobInfo.Builder(JOB_ID_SYNC, serviceName)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .setPersisted(true)
            .setBackoffCriteria(PendingSmsSyncStore.BASE_RETRY_BACKOFF_MS, JobInfo.BACKOFF_POLICY_EXPONENTIAL)
            .build();
        return scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS;
    }

    public static void cancelScheduledSync(Context context) {
        if (context == null) {
            return;
        }
        JobScheduler scheduler = (JobScheduler) context.getSystemService(Context.JOB_SCHEDULER_SERVICE);
        if (scheduler != null) {
            scheduler.cancel(JOB_ID_SYNC);
        }
    }

    /**
     * Executes one bounded drain pass over due queued items for the verified active user.
     */
    public SyncRunSummary drainPendingQueue(
        String activeStateUserId,
        String activeStateDeviceId,
        SmsConsentConfig consent,
        String apiBaseUrl,
        String bearerToken,
        boolean networkAvailable,
        long nowMs
    ) {
        String cleanUser = activeStateUserId == null ? "" : activeStateUserId.trim();
        String cleanDevice = activeStateDeviceId == null ? "" : activeStateDeviceId.trim();

        // 1. Account switch / logout guard: reject if active user/device is missing or mismatched.
        if (cleanUser.isEmpty() || cleanDevice.isEmpty() || consent == null || !cleanUser.equals(consent.userId)) {
            if (consent != null && consent.userId != null && !consent.userId.isEmpty() && !consent.userId.equals(cleanUser)) {
                queueAdapter.wipeUser(consent.userId);
            }
            return new SyncRunSummary(RunStatus.USER_OR_DEVICE_MISMATCH, 0, 0, 0, 0, false);
        }

        // 2. Consent revocation guard: wipe unconsented user queue immediately.
        if (!consent.smsProcessingConsented) {
            queueAdapter.wipeUser(cleanUser);
            return new SyncRunSummary(RunStatus.CONSENT_REVOKED_WIPED, 0, 0, 0, 0, false);
        }

        if (!consent.canUploadToBackend()) {
            return new SyncRunSummary(RunStatus.OFFLINE_DEFERRED, 0, 0, 0, 0, false);
        }

        if (!networkAvailable) {
            return new SyncRunSummary(RunStatus.OFFLINE_DEFERRED, 0, 0, 0, 0, false);
        }

        if (bearerToken == null || bearerToken.trim().isEmpty() || apiBaseUrl == null || apiBaseUrl.trim().isEmpty()) {
            return new SyncRunSummary(RunStatus.AUTH_REQUIRED, 0, 0, 0, 0, true);
        }

        List<PendingSmsSyncStore.QueuedSyncEntry> due = queueAdapter.listDue(cleanUser, nowMs, DEFAULT_BATCH_LIMIT);
        if (due.isEmpty()) {
            return new SyncRunSummary(RunStatus.COMPLETED, 0, 0, 0, 0, false);
        }

        int synced = 0;
        int dupes = 0;
        int rescheduled = 0;
        int exhausted = 0;

        for (PendingSmsSyncStore.QueuedSyncEntry entry : due) {
            if (entry.retryCount >= maxRetryAttempts) {
                queueAdapter.markRetryExhausted(cleanUser, entry.clientMessageId);
                exhausted++;
                continue;
            }

            // Full AI analysis path ONLY when explicitly consented AND optionalBody exists;
            // otherwise falls back strictly to metadata-only idempotent /api/v1/sms/sync.
            boolean canSendFullAnalyze = consent.fullBodyStorageConsented
                && entry.optionalBody != null
                && !entry.optionalBody.trim().isEmpty()
                && IncomingSmsRecord.Classification.PENDING_ANALYSIS.name().equals(entry.classification);

            try {
                if (canSendFullAnalyze) {
                    IncomingSmsRecord tempRecord = new IncomingSmsRecord(
                        entry.clientMessageId,
                        entry.userId,
                        entry.deviceId,
                        entry.senderHash,
                        entry.senderHash,
                        false,
                        entry.optionalBody,
                        entry.receivedAtMs,
                        entry.partCount,
                        IncomingSmsRecord.Classification.PENDING_ANALYSIS,
                        entry.riskScore,
                        entry.detectionReason,
                        entry.modelVersion,
                        IncomingSmsRecord.FilteringStatus.PENDING_ANALYSIS,
                        entry.actuallyBlockedOnDevice
                    );
                    SmsBackendSyncClient.SmsAnalyzeResult aiRes =
                        backendClient.analyzeSms(apiBaseUrl, bearerToken, tempRecord, consent);

                    String reason = aiRes.reasons.isEmpty() ? entry.detectionReason : joinReasons(aiRes.reasons);
                    IncomingSmsRecord updated = filterStore.applyAiDecision(
                        tempRecord,
                        aiRes.classification,
                        aiRes.riskScore,
                        reason,
                        aiRes.modelVersion,
                        consent.computeFilteringCapability()
                    );
                    queueAdapter.updateClassification(
                        cleanUser,
                        entry.clientMessageId,
                        updated.classification,
                        updated.riskScore,
                        updated.detectionReason,
                        updated.modelVersion,
                        updated.filteringStatus,
                        updated.actuallyBlockedOnDevice
                    );
                    queueAdapter.markSynced(cleanUser, entry.clientMessageId);
                    synced++;
                } else {
                    SmsBackendSyncClient.SmsSyncBatchResult batchRes = backendClient.syncQueuedBatch(
                        apiBaseUrl,
                        bearerToken,
                        Collections.singletonList(entry),
                        consent
                    );
                    queueAdapter.markSynced(cleanUser, entry.clientMessageId);
                    String st = batchRes.statusByClientId.get(entry.clientMessageId);
                    if ("duplicate_skipped".equals(st) || batchRes.duplicateCount > 0) {
                        dupes++;
                    } else {
                        synced++;
                    }
                }
            } catch (DeviceSyncApiClient.ApiException ex) {
                if (ex.authExpired) {
                    return new SyncRunSummary(RunStatus.AUTH_REQUIRED, synced, dupes, rescheduled, exhausted, true);
                }
                int nextAttempt = entry.retryCount + 1;
                if (nextAttempt >= maxRetryAttempts) {
                    queueAdapter.markRetryExhausted(cleanUser, entry.clientMessageId);
                    exhausted++;
                } else {
                    queueAdapter.scheduleRetry(cleanUser, entry.clientMessageId, nowMs, nextAttempt);
                    rescheduled++;
                }
            }
        }

        RunStatus status = (rescheduled > 0 || exhausted > 0)
            ? RunStatus.PARTIAL_WITH_RETRIES
            : RunStatus.COMPLETED;
        return new SyncRunSummary(status, synced, dupes, rescheduled, exhausted, false);
    }

    /**
     * Drains queued entries directly to Phase 5 `POST /api/v1/real-messages/sync` while
     * enforcing 3-level separated consent and reconciling backend filtering verdicts locally.
     */
    public SyncRunSummary drainPendingQueueToRealMessages(
        String activeStateUserId,
        String activeStateDeviceId,
        SmsConsentConfig consent,
        boolean serverAiAnalysisConsented,
        RealMessagesSyncClient realClient,
        String apiBaseUrl,
        String bearerToken,
        boolean networkAvailable,
        String language,
        long nowMs
    ) {
        String cleanUser = activeStateUserId == null ? "" : activeStateUserId.trim();
        String cleanDevice = activeStateDeviceId == null ? "" : activeStateDeviceId.trim();

        if (cleanUser.isEmpty() || cleanDevice.isEmpty() || consent == null || !cleanUser.equals(consent.userId)) {
            if (consent != null && consent.userId != null && !consent.userId.isEmpty() && !consent.userId.equals(cleanUser)) {
                queueAdapter.wipeUser(consent.userId);
            }
            return new SyncRunSummary(RunStatus.USER_OR_DEVICE_MISMATCH, 0, 0, 0, 0, false);
        }

        if (!consent.smsProcessingConsented) {
            queueAdapter.wipeUser(cleanUser);
            return new SyncRunSummary(RunStatus.CONSENT_REVOKED_WIPED, 0, 0, 0, 0, false);
        }

        if (!consent.canUploadToBackend() || !networkAvailable) {
            return new SyncRunSummary(RunStatus.OFFLINE_DEFERRED, 0, 0, 0, 0, false);
        }

        if (bearerToken == null || bearerToken.trim().isEmpty() || apiBaseUrl == null || apiBaseUrl.trim().isEmpty()) {
            return new SyncRunSummary(RunStatus.AUTH_REQUIRED, 0, 0, 0, 0, true);
        }

        List<PendingSmsSyncStore.QueuedSyncEntry> due = queueAdapter.listDue(cleanUser, nowMs, DEFAULT_BATCH_LIMIT);
        if (due.isEmpty()) {
            return new SyncRunSummary(RunStatus.COMPLETED, 0, 0, 0, 0, false);
        }

        int synced = 0;
        int dupes = 0;
        int rescheduled = 0;
        int exhausted = 0;

        for (PendingSmsSyncStore.QueuedSyncEntry entry : due) {
            if (entry.retryCount >= maxRetryAttempts) {
                queueAdapter.markRetryExhausted(cleanUser, entry.clientMessageId);
                exhausted++;
                continue;
            }
            try {
                RealMessagesSyncClient.RealSyncBatchOutcome batchRes = realClient.syncPendingEntries(
                    apiBaseUrl,
                    bearerToken,
                    Collections.singletonList(entry),
                    consent,
                    serverAiAnalysisConsented,
                    language
                );
                if (!batchRes.results.isEmpty()) {
                    RealMessagesSyncClient.RealSyncItemOutcome itemOut = batchRes.results.get(0);
                    // Keep local verdict consistent with backend filtering state (never override SAFE on AI error)
                    queueAdapter.updateClassification(
                        cleanUser,
                        entry.clientMessageId,
                        itemOut.classification,
                        itemOut.riskScore,
                        entry.detectionReason,
                        entry.modelVersion,
                        itemOut.filteringStatus,
                        itemOut.actuallyQuarantinedOnDevice
                    );
                    if ("duplicate_skipped".equals(itemOut.status)) {
                        dupes++;
                    } else {
                        synced++;
                    }
                } else if (batchRes.duplicateCount > 0) {
                    dupes++;
                } else {
                    synced++;
                }
                queueAdapter.markSynced(cleanUser, entry.clientMessageId);
            } catch (DeviceSyncApiClient.ApiException ex) {
                if (ex.authExpired) {
                    return new SyncRunSummary(RunStatus.AUTH_REQUIRED, synced, dupes, rescheduled, exhausted, true);
                }
                if (ex.httpStatus == 403 && "consent_required".equals(ex.errorCode)) {
                    queueAdapter.wipeUser(cleanUser);
                    return new SyncRunSummary(RunStatus.CONSENT_REVOKED_WIPED, synced, dupes, rescheduled, exhausted, false);
                }
                int nextAttempt = entry.retryCount + 1;
                if (nextAttempt >= maxRetryAttempts) {
                    queueAdapter.markRetryExhausted(cleanUser, entry.clientMessageId);
                    exhausted++;
                } else {
                    queueAdapter.scheduleRetry(cleanUser, entry.clientMessageId, nowMs, nextAttempt);
                    rescheduled++;
                }
            }
        }

        RunStatus status = (rescheduled > 0 || exhausted > 0)
            ? RunStatus.PARTIAL_WITH_RETRIES
            : RunStatus.COMPLETED;
        return new SyncRunSummary(status, synced, dupes, rescheduled, exhausted, false);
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
