package ai.loanshield.app.sms;

import static org.junit.Assert.*;

import android.content.Context;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;

/**
 * Phase 4 isolated unit tests validating:
 * - IncomingSmsReceiver SMS_DELIVER acceptance and SMS_RECEIVED rejection
 * - Multipart SMS & Tamil/Hindi/English Unicode preservation
 * - Duplicate suppression across short window and persistent client_message_id
 * - Explicit consent & permission/role gating (never classifying AI failure as SAFE)
 * - Automatic filtering, quarantine & user release recovery (never deleting carrier SMS)
 * - Offline SQLite/queue synchronization, 503 retries, retry exhaustion, 401 expiry,
 *   account switching, consent revocation, and BootCompletedSyncReceiver recovery
 */
public class Phase4IncomingSmsTest {

    private static final class InMemoryPendingQueue implements PendingQueueAdapter {
        private final Map<String, PendingSmsSyncStore.QueuedSyncEntry> byKey = new LinkedHashMap<>();

        @Override
        public synchronized boolean enqueue(IncomingSmsRecord record, SmsConsentConfig consent) {
            if (record == null || consent == null || !consent.canProcessIncomingSms()) {
                return false;
            }
            String key = record.userId + "::" + record.clientMessageId;
            if (byKey.containsKey(key)) {
                return false;
            }
            byKey.put(
                key,
                new PendingSmsSyncStore.QueuedSyncEntry(
                    record.clientMessageId,
                    record.userId,
                    record.deviceId,
                    record.senderHash,
                    consent.fullBodyStorageConsented ? record.messageBody : null,
                    record.buildSafePreview(consent.fullBodyStorageConsented),
                    record.receivedAtMs,
                    record.partCount,
                    record.classification.name(),
                    record.riskScore,
                    record.detectionReason,
                    record.modelVersion,
                    record.filteringStatus.name(),
                    record.actuallyBlockedOnDevice,
                    "QUEUED",
                    0,
                    0L
                )
            );
            return true;
        }

        @Override
        public synchronized List<PendingSmsSyncStore.QueuedSyncEntry> listDue(String userId, long nowMs, int limit) {
            List<PendingSmsSyncStore.QueuedSyncEntry> out = new ArrayList<>();
            for (PendingSmsSyncStore.QueuedSyncEntry e : byKey.values()) {
                if (e.userId.equals(userId)
                    && ("QUEUED".equals(e.syncState) || "RETRY".equals(e.syncState))
                    && e.nextRetryAtMs <= nowMs) {
                    out.add(e);
                    if (out.size() >= limit) {
                        break;
                    }
                }
            }
            return out;
        }

        @Override
        public synchronized PendingSmsSyncStore.QueuedSyncEntry getEntry(String userId, String clientMessageId) {
            return byKey.get(userId + "::" + clientMessageId);
        }

        @Override
        public synchronized void updateClassification(
            String userId,
            String clientMessageId,
            IncomingSmsRecord.Classification classification,
            int riskScore,
            String detectionReason,
            String modelVersion,
            IncomingSmsRecord.FilteringStatus filteringStatus,
            boolean actuallyBlockedOnDevice
        ) {
            String key = userId + "::" + clientMessageId;
            PendingSmsSyncStore.QueuedSyncEntry cur = byKey.get(key);
            if (cur == null) {
                return;
            }
            byKey.put(
                key,
                new PendingSmsSyncStore.QueuedSyncEntry(
                    cur.clientMessageId,
                    cur.userId,
                    cur.deviceId,
                    cur.senderHash,
                    cur.optionalBody,
                    cur.safePreview,
                    cur.receivedAtMs,
                    cur.partCount,
                    classification.name(),
                    riskScore,
                    detectionReason,
                    modelVersion,
                    filteringStatus.name(),
                    actuallyBlockedOnDevice,
                    cur.syncState,
                    cur.retryCount,
                    cur.nextRetryAtMs
                )
            );
        }

        @Override
        public synchronized void markSynced(String userId, String clientMessageId) {
            String key = userId + "::" + clientMessageId;
            PendingSmsSyncStore.QueuedSyncEntry cur = byKey.get(key);
            if (cur == null) {
                return;
            }
            byKey.put(
                key,
                new PendingSmsSyncStore.QueuedSyncEntry(
                    cur.clientMessageId,
                    cur.userId,
                    cur.deviceId,
                    cur.senderHash,
                    null,
                    cur.safePreview,
                    cur.receivedAtMs,
                    cur.partCount,
                    cur.classification,
                    cur.riskScore,
                    cur.detectionReason,
                    cur.modelVersion,
                    cur.filteringStatus,
                    cur.actuallyBlockedOnDevice,
                    "SYNCED",
                    cur.retryCount,
                    cur.nextRetryAtMs
                )
            );
        }

        @Override
        public synchronized void scheduleRetry(String userId, String clientMessageId, long nowMs, int nextAttempt) {
            String key = userId + "::" + clientMessageId;
            PendingSmsSyncStore.QueuedSyncEntry cur = byKey.get(key);
            if (cur == null) {
                return;
            }
            long delayMs = PendingSmsSyncStore.BASE_RETRY_BACKOFF_MS * Math.min(32L, 1L << Math.min(5, Math.max(0, nextAttempt - 1)));
            byKey.put(
                key,
                new PendingSmsSyncStore.QueuedSyncEntry(
                    cur.clientMessageId,
                    cur.userId,
                    cur.deviceId,
                    cur.senderHash,
                    cur.optionalBody,
                    cur.safePreview,
                    cur.receivedAtMs,
                    cur.partCount,
                    cur.classification,
                    cur.riskScore,
                    cur.detectionReason,
                    cur.modelVersion,
                    cur.filteringStatus,
                    cur.actuallyBlockedOnDevice,
                    "RETRY",
                    nextAttempt,
                    nowMs + delayMs
                )
            );
        }

        @Override
        public synchronized void markRetryExhausted(String userId, String clientMessageId) {
            String key = userId + "::" + clientMessageId;
            PendingSmsSyncStore.QueuedSyncEntry cur = byKey.get(key);
            if (cur == null) {
                return;
            }
            byKey.put(
                key,
                new PendingSmsSyncStore.QueuedSyncEntry(
                    cur.clientMessageId,
                    cur.userId,
                    cur.deviceId,
                    cur.senderHash,
                    cur.optionalBody,
                    cur.safePreview,
                    cur.receivedAtMs,
                    cur.partCount,
                    cur.classification,
                    cur.riskScore,
                    cur.detectionReason,
                    cur.modelVersion,
                    cur.filteringStatus,
                    cur.actuallyBlockedOnDevice,
                    "RETRY_EXHAUSTED",
                    cur.retryCount,
                    cur.nextRetryAtMs
                )
            );
        }

        @Override
        public synchronized void wipeUser(String userId) {
            List<String> toRemove = new ArrayList<>();
            for (Map.Entry<String, PendingSmsSyncStore.QueuedSyncEntry> e : byKey.entrySet()) {
                if (e.getValue().userId.equals(userId)) {
                    toRemove.add(e.getKey());
                }
            }
            for (String k : toRemove) {
                byKey.remove(k);
            }
        }
    }

    private static SmsConsentConfig consentedAlertOnly(boolean fullBodyOptIn, boolean autoSync) {
        return new SmsConsentConfig(
            "user-p4-1",
            "11111111-1111-1111-1111-111111111111",
            true,
            fullBodyOptIn,
            autoSync,
            true,
            false
        );
    }

    @Test
    public void testReceiverAcceptsSmsDeliverOnlyAndRejectsSmsReceivedAndUnconsented() {
        InMemoryPendingQueue queue = new InMemoryPendingQueue();
        AtomicInteger scheduledCount = new AtomicInteger(0);
        SmsDeliveryCoordinator coordinator = new SmsDeliveryCoordinator(
            new SmsMultipartAssembler(),
            new LocalSmsFilterStore(),
            queue,
            new SmsBackendSyncClient((m, u, h, b, t) -> new DeviceSyncApiClient.HttpResponseData(503, "{}"), 5000)
        );
        IncomingSmsReceiver receiver = new IncomingSmsReceiver(ctx -> coordinator, ctx -> {
            scheduledCount.incrementAndGet();
            return true;
        });

        assertFalse(IncomingSmsReceiver.isAcceptedDeliverAction(SmsDeliveryCoordinator.ACTION_SMS_RECEIVED_WORKAROUND));
        assertTrue(IncomingSmsReceiver.isAcceptedDeliverAction(SmsDeliveryCoordinator.ACTION_SMS_DELIVER));

        SmsConsentConfig consent = consentedAlertOnly(false, true);
        SmsDeliveryCoordinator.ProcessingOutcome rejectedWorkaround = receiver.handleDeliverActionWithSegments(
            null,
            SmsDeliveryCoordinator.ACTION_SMS_RECEIVED_WORKAROUND,
            Collections.singletonList("Pay Rs 999 processing fee bit.ly/scam"),
            "VK-LOAN",
            1700001000000L,
            consent,
            "https://api.loanshield.test",
            "tok",
            false,
            1700001000100L
        );
        assertEquals(SmsDeliveryCoordinator.OutcomeStatus.REJECTED_INVALID_ACTION, rejectedWorkaround.status);
        assertFalse(rejectedWorkaround.queuedInStore);
        assertEquals(0, scheduledCount.get());

        SmsConsentConfig noConsent = new SmsConsentConfig("user-p4-1", "dev-1", false, false, false, true, false);
        SmsDeliveryCoordinator.ProcessingOutcome noConsentOutcome = receiver.handleDeliverActionWithSegments(
            null,
            SmsDeliveryCoordinator.ACTION_SMS_DELIVER,
            Collections.singletonList("Instant loan ready"),
            "VK-LOAN",
            1700001000000L,
            noConsent,
            "https://api.loanshield.test",
            "tok",
            true,
            1700001000100L
        );
        assertEquals(SmsDeliveryCoordinator.OutcomeStatus.REJECTED_NO_CONSENT, noConsentOutcome.status);
        assertFalse(noConsentOutcome.queuedInStore);
    }

    @Test
    public void testMultipartUnicodePreservationDuplicateSuppressionAndMetadataPrivacy() {
        InMemoryPendingQueue queue = new InMemoryPendingQueue();
        List<String> requestedPaths = new ArrayList<>();
        List<String> capturedPayloads = new ArrayList<>();

        SmsBackendSyncClient client = new SmsBackendSyncClient(
            (method, url, headers, jsonBody, timeoutMs) -> {
                requestedPaths.add(url);
                capturedPayloads.add(jsonBody == null ? "" : jsonBody);
                if (url.endsWith("/api/v1/sms/sync")) {
                    return new DeviceSyncApiClient.HttpResponseData(
                        200,
                        "{\"synced_count\":1,\"duplicate_count\":0,\"results\":[{\"client_message_id\":\"cid\",\"message_id\":\"22222222-2222-2222-2222-222222222222\",\"status\":\"synced\"}]}"
                    );
                }
                return new DeviceSyncApiClient.HttpResponseData(500, "{}");
            },
            5000
        );

        SmsDeliveryCoordinator coordinator = new SmsDeliveryCoordinator(
            new SmsMultipartAssembler(5000L),
            new LocalSmsFilterStore(),
            queue,
            client
        );

        // Privacy default: fullBodyStorageConsented = false -> MUST NOT upload raw SMS body or call /analyze
        SmsConsentConfig metadataOnlyConsent = consentedAlertOnly(false, true);
        SmsDeliveryCoordinator.ProcessingOutcome outcome = coordinator.processDeliverActionWithSegments(
            SmsDeliveryCoordinator.ACTION_SMS_DELIVER,
            Arrays.asList(
                "உங்கள் ₹2 lakh உடனடி கடன் ",
                "तुरंत लोन Rs 999 fee bit.ly/fast-kyc"
            ),
            "+919876500000",
            1700002000000L,
            metadataOnlyConsent,
            "https://api.loanshield.test",
            "valid-jwt",
            true,
            1700002000100L
        );

        assertEquals(SmsDeliveryCoordinator.OutcomeStatus.PROCESSED_METADATA_SYNCED, outcome.status);
        assertTrue(outcome.queuedInStore);
        assertTrue(outcome.syncedWithBackend);
        assertFalse("Raw SMS body MUST NOT upload when fullBodyStorageConsented=false", outcome.rawBodyUploaded);
        assertEquals(2, outcome.record.partCount);
        assertTrue(outcome.record.messageBody.contains("உங்கள் ₹2 lakh உடனடி கடன்"));
        assertTrue(outcome.record.messageBody.contains("तुरंत लोन"));
        assertEquals(IncomingSmsRecord.Classification.SPAM, outcome.record.classification);
        assertEquals(IncomingSmsRecord.FilteringStatus.FLAGGED_SPAM, outcome.record.filteringStatus);
        assertFalse("Must NOT claim blocked unless Default SMS Role quarantined", outcome.record.actuallyBlockedOnDevice);

        assertEquals(1, requestedPaths.size());
        assertTrue(requestedPaths.get(0).endsWith("/api/v1/sms/sync"));
        assertFalse(capturedPayloads.get(0).contains("fast-kyc"));
        assertTrue(capturedPayloads.get(0).contains("\"store_preview\":false"));

        // Duplicate delivery inside 5s window must be suppressed
        SmsDeliveryCoordinator.ProcessingOutcome dupOutcome = coordinator.processDeliverActionWithSegments(
            SmsDeliveryCoordinator.ACTION_SMS_DELIVER,
            Arrays.asList(
                "உங்கள் ₹2 lakh உடனடி கடன் ",
                "तुरंत लोन Rs 999 fee bit.ly/fast-kyc"
            ),
            "+919876500000",
            1700002000000L,
            metadataOnlyConsent,
            "https://api.loanshield.test",
            "valid-jwt",
            true,
            1700002002000L
        );
        assertEquals(SmsDeliveryCoordinator.OutcomeStatus.IGNORED_EMPTY_OR_DUPLICATE, dupOutcome.status);
    }

    @Test
    public void testFullConsentAiQuarantineReleaseAndAiFailureNeverMarksSafe() {
        InMemoryPendingQueue queue = new InMemoryPendingQueue();
        AtomicBoolean failAi = new AtomicBoolean(false);
        SmsBackendSyncClient client = new SmsBackendSyncClient(
            (method, url, headers, jsonBody, timeoutMs) -> {
                if (failAi.get()) {
                    return new DeviceSyncApiClient.HttpResponseData(503, "{\"detail\":\"AI service unavailable\"}");
                }
                return new DeviceSyncApiClient.HttpResponseData(
                    200,
                    "{\"message_id\":\"33333333-3333-3333-3333-333333333333\","
                        + "\"scan_result_id\":\"44444444-4444-4444-4444-444444444444\","
                        + "\"classification\":\"scam\",\"confidence\":0.94,\"risk_score\":91,"
                        + "\"decision\":\"quarantine\",\"reasons\":[\"Advance fee loan demand\"],"
                        + "\"model_version\":\"loanshield-onnx-v2\",\"preview_stored\":true}"
                );
            },
            5000
        );

        SmsDeliveryCoordinator coordinator = new SmsDeliveryCoordinator(
            new SmsMultipartAssembler(0L),
            new LocalSmsFilterStore(),
            queue,
            client
        );

        // Full Default SMS role + full body opt-in
        SmsConsentConfig fullRoleConsent = new SmsConsentConfig(
            "user-p4-1",
            "11111111-1111-1111-1111-111111111111",
            true,
            true,
            true,
            true,
            true
        );

        SmsDeliveryCoordinator.ProcessingOutcome scamRes = coordinator.processDeliverActionWithSegments(
            SmsDeliveryCoordinator.ACTION_SMS_DELIVER,
            Collections.singletonList("Pay Rs 1500 registration fee for instant loan"),
            "JD-FAKEBNK",
            1700003000000L,
            fullRoleConsent,
            "https://api.loanshield.test",
            "valid-jwt",
            true,
            1700003000100L
        );
        assertEquals(SmsDeliveryCoordinator.OutcomeStatus.PROCESSED_AI_VERIFIED, scamRes.status);
        assertEquals(IncomingSmsRecord.Classification.SPAM, scamRes.record.classification);
        assertEquals(IncomingSmsRecord.FilteringStatus.QUARANTINED, scamRes.record.filteringStatus);
        assertTrue(scamRes.record.actuallyBlockedOnDevice);
        assertEquals(91, scamRes.record.riskScore);

        // Quarantine release recovery
        IncomingSmsRecord released = coordinator.releaseQuarantinedMessage("user-p4-1", scamRes.record.clientMessageId);
        assertNotNull(released);
        assertEquals(IncomingSmsRecord.FilteringStatus.RELEASED_BY_USER, released.filteringStatus);
        assertFalse(released.actuallyBlockedOnDevice);

        // AI failure on neutral message MUST stay PENDING_ANALYSIS (NEVER SAFE)
        failAi.set(true);
        SmsDeliveryCoordinator.ProcessingOutcome aiDown = coordinator.processDeliverActionWithSegments(
            SmsDeliveryCoordinator.ACTION_SMS_DELIVER,
            Collections.singletonList("Your EMI reminder for account ending 4412 is due tomorrow."),
            "VK-BANK",
            1700003005000L,
            fullRoleConsent,
            "https://api.loanshield.test",
            "valid-jwt",
            true,
            1700003005100L
        );
        assertEquals(SmsDeliveryCoordinator.OutcomeStatus.QUEUED_OFFLINE_OR_PENDING_AI, aiDown.status);
        assertEquals(IncomingSmsRecord.Classification.PENDING_ANALYSIS, aiDown.record.classification);
        assertEquals(IncomingSmsRecord.FilteringStatus.PENDING_ANALYSIS, aiDown.record.filteringStatus);
    }

    @Test
    public void testOfflineSyncWorkerRetriesExhaustionAuthExpiryAndBootRecovery() {
        InMemoryPendingQueue queue = new InMemoryPendingQueue();
        SmsConsentConfig consent = consentedAlertOnly(true, true);

        // Queue offline message first (never lost when network unavailable)
        SmsDeliveryCoordinator coordinator = new SmsDeliveryCoordinator(
            new SmsMultipartAssembler(0L),
            new LocalSmsFilterStore(),
            queue,
            new SmsBackendSyncClient((m, u, h, b, t) -> new DeviceSyncApiClient.HttpResponseData(503, "{}"), 5000)
        );
        SmsDeliveryCoordinator.ProcessingOutcome offlineOutcome = coordinator.processDeliverActionWithSegments(
            SmsDeliveryCoordinator.ACTION_SMS_DELIVER,
            Collections.singletonList("Monthly statement update without suspicious links"),
            "VK-HDFC",
            1700004000000L,
            consent,
            "https://api.loanshield.test",
            "jwt-1",
            false,
            1700004000100L
        );
        assertEquals(SmsDeliveryCoordinator.OutcomeStatus.QUEUED_OFFLINE_OR_PENDING_AI, offlineOutcome.status);
        String cid = offlineOutcome.record.clientMessageId;

        // Boot recovery schedules only when consented + pending exist
        AtomicInteger bootScheduled = new AtomicInteger(0);
        AtomicInteger bootCancelled = new AtomicInteger(0);
        BootCompletedSyncReceiver bootReceiver = new BootCompletedSyncReceiver(
            new BootCompletedSyncReceiver.BootScheduler() {
                @Override
                public boolean schedule(Context context) {
                    bootScheduled.incrementAndGet();
                    return true;
                }

                @Override
                public void cancel(Context context) {
                    bootCancelled.incrementAndGet();
                }
            }
        );
        assertTrue(BootCompletedSyncReceiver.isSupportedBootAction("android.intent.action.BOOT_COMPLETED"));
        assertTrue(bootReceiver.evaluateBootRecovery(null, "user-p4-1", consent.deviceId, true, queue));
        assertEquals(1, bootScheduled.get());

        // Offline worker run does not burn retries
        PendingSmsSyncWorker offlineWorker = new PendingSmsSyncWorker(
            queue,
            new SmsBackendSyncClient((m, u, h, b, t) -> new DeviceSyncApiClient.HttpResponseData(503, "{}"), 5000),
            new LocalSmsFilterStore(),
            2
        );
        PendingSmsSyncWorker.SyncRunSummary offSummary = offlineWorker.drainPendingQueue(
            "user-p4-1", consent.deviceId, consent, "https://api.loanshield.test", "jwt-1", false, 1700004020000L
        );
        assertEquals(PendingSmsSyncWorker.RunStatus.OFFLINE_DEFERRED, offSummary.status);

        // 401 expiry halts sync safely without wiping queue
        PendingSmsSyncWorker expiredWorker = new PendingSmsSyncWorker(
            queue,
            new SmsBackendSyncClient((m, u, h, b, t) -> new DeviceSyncApiClient.HttpResponseData(401, "{\"error_code\":\"token_expired\"}"), 5000),
            new LocalSmsFilterStore(),
            2
        );
        PendingSmsSyncWorker.SyncRunSummary authSummary = expiredWorker.drainPendingQueue(
            "user-p4-1", consent.deviceId, consent, "https://api.loanshield.test", "bad-jwt", true, 1700004030000L
        );
        assertEquals(PendingSmsSyncWorker.RunStatus.AUTH_REQUIRED, authSummary.status);
        assertTrue(authSummary.authExpired);
        assertNotNull(queue.getEntry("user-p4-1", cid));

        // Repeated 503 hits retry exhaustion cleanly after maxRetryAttempts=2 (entry started at retryCount=1)
        PendingSmsSyncWorker.SyncRunSummary retryExhausted = offlineWorker.drainPendingQueue(
            "user-p4-1", consent.deviceId, consent, "https://api.loanshield.test", "jwt-1", true, 1700004040000L
        );
        assertEquals(PendingSmsSyncWorker.RunStatus.PARTIAL_WITH_RETRIES, retryExhausted.status);
        assertEquals(1, retryExhausted.exhaustedCount);
        assertEquals("RETRY_EXHAUSTED", queue.getEntry("user-p4-1", cid).syncState);

        // Consent revocation wipes queue and cancels boot scheduling
        assertFalse(bootReceiver.evaluateBootRecovery(null, "user-p4-1", consent.deviceId, false, queue));
        assertEquals(1, bootCancelled.get());
        assertNull(queue.getEntry("user-p4-1", cid));

        // Account switching wipes prior user's queue cleanly
        queue.enqueue(offlineOutcome.record, consent);
        assertNotNull(queue.getEntry("user-p4-1", cid));
        PendingSmsSyncWorker.SyncRunSummary switchSummary = offlineWorker.drainPendingQueue(
            "other-user-2", consent.deviceId, consent, "https://api.loanshield.test", "jwt-2", true, 1700004050000L
        );
        assertEquals(PendingSmsSyncWorker.RunStatus.USER_OR_DEVICE_MISMATCH, switchSummary.status);
        assertNull("Account switch must wipe prior user's queue", queue.getEntry("user-p4-1", cid));
    }

    @Test
    public void testRoleEligibilityDefersWithoutMmsAndSyncReconcilesDuplicateSkippedAndConsentRevocation() {
        SmsDeliveryCoordinator.RoleEligibilityReport partialReport = new SmsDeliveryCoordinator.RoleEligibilityReport(
            true,
            true,
            false,
            true,
            true,
            false,
            false,
            false,
            "MMS not implemented."
        );
        assertFalse(partialReport.eligibleForCompleteDefaultSmsRole);
        assertTrue(partialReport.defaultRoleRequestDeferred);

        InMemoryPendingQueue queue = new InMemoryPendingQueue();
        SmsConsentConfig consent = consentedAlertOnly(false, true);
        SmsMultipartAssembler assembler = new SmsMultipartAssembler(0L);
        IncomingSmsRecord rec = assembler.assembleParts(
            "user-p4-1",
            consent.deviceId,
            "VK-BANK",
            Collections.singletonList("Payment due reminder"),
            1700005000000L,
            1700005000100L
        );
        assertTrue(queue.enqueue(rec, consent));

        // Server reports duplicate_skipped idempotently -> worker marks SYNCED without error
        PendingSmsSyncWorker dupWorker = new PendingSmsSyncWorker(
            queue,
            new SmsBackendSyncClient(
                (m, u, h, b, t) -> new DeviceSyncApiClient.HttpResponseData(
                    200,
                    "{\"synced_count\":0,\"duplicate_count\":1,\"results\":[{\"client_message_id\":\""
                        + rec.clientMessageId
                        + "\",\"message_id\":\"55555555-5555-5555-5555-555555555555\",\"status\":\"duplicate_skipped\"}]}"
                ),
                5000
            ),
            new LocalSmsFilterStore(),
            3
        );
        PendingSmsSyncWorker.SyncRunSummary dupRes = dupWorker.drainPendingQueue(
            "user-p4-1", consent.deviceId, consent, "https://api.loanshield.test", "jwt-1", true, 1700005001000L
        );
        assertEquals(PendingSmsSyncWorker.RunStatus.COMPLETED, dupRes.status);
        assertEquals(1, dupRes.duplicateSkippedCount);
        assertEquals("SYNCED", queue.getEntry("user-p4-1", rec.clientMessageId).syncState);

        // Consent revocation during worker run wipes queued items cleanly
        IncomingSmsRecord rec2 = assembler.assembleParts(
            "user-p4-1",
            consent.deviceId,
            "VK-BANK",
            Collections.singletonList("Second reminder"),
            1700005002000L,
            1700005002100L
        );
        assertTrue(queue.enqueue(rec2, consent));
        SmsConsentConfig revoked = new SmsConsentConfig("user-p4-1", consent.deviceId, false, false, false, true, false);
        PendingSmsSyncWorker.SyncRunSummary revokedRes = dupWorker.drainPendingQueue(
            "user-p4-1", consent.deviceId, revoked, "https://api.loanshield.test", "jwt-1", true, 1700005003000L
        );
        assertEquals(PendingSmsSyncWorker.RunStatus.CONSENT_REVOKED_WIPED, revokedRes.status);
        assertNull(queue.getEntry("user-p4-1", rec2.clientMessageId));
    }
}
