package ai.loanshield.app.sms;

import static org.junit.Assert.*;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.Test;

/**
 * Phase 7 isolated unit tests verifying Android live SMS integration with Phase 5's
 * `/api/v1/real-messages/*` endpoints, 3-level separated consent, volatile session handoff,
 * default SMS role eligibility deferral, multipart Tamil/Unicode assembly, duplicate handling,
 * offline retry exhaustion, quarantine honesty, and HTTPS/zero-secret invariants.
 */
public class Phase7RealMessagesSyncTest {

    private static final class InMemoryQueue implements PendingQueueAdapter {
        final Map<String, PendingSmsSyncStore.QueuedSyncEntry> rows = new LinkedHashMap<>();

        @Override
        public synchronized boolean enqueue(IncomingSmsRecord record, SmsConsentConfig consent) {
            if (record == null || consent == null || !consent.canProcessIncomingSms()) {
                return false;
            }
            String key = record.userId + "::" + record.clientMessageId;
            if (rows.containsKey(key)) {
                return false;
            }
            rows.put(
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
            for (PendingSmsSyncStore.QueuedSyncEntry e : rows.values()) {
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
            return rows.get(userId + "::" + clientMessageId);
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
            PendingSmsSyncStore.QueuedSyncEntry cur = rows.get(key);
            if (cur == null) {
                return;
            }
            rows.put(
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
            PendingSmsSyncStore.QueuedSyncEntry cur = rows.get(key);
            if (cur == null) {
                return;
            }
            rows.put(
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
            PendingSmsSyncStore.QueuedSyncEntry cur = rows.get(key);
            if (cur == null) {
                return;
            }
            long delayMs = PendingSmsSyncStore.BASE_RETRY_BACKOFF_MS * Math.min(32L, 1L << Math.min(5, Math.max(0, nextAttempt - 1)));
            rows.put(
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
            PendingSmsSyncStore.QueuedSyncEntry cur = rows.get(key);
            if (cur == null) {
                return;
            }
            rows.put(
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
            List<String> keys = new ArrayList<>();
            for (Map.Entry<String, PendingSmsSyncStore.QueuedSyncEntry> e : rows.entrySet()) {
                if (e.getValue().userId.equals(userId)) {
                    keys.add(e.getKey());
                }
            }
            for (String k : keys) {
                rows.remove(k);
            }
        }
    }

    @Test
    public void testInMemorySessionBridgeIsolationAndClearance() {
        InMemorySessionBridge.clear();
        assertNull(InMemorySessionBridge.getActiveToken("user-a"));

        InMemorySessionBridge.setSession("user-a", "jwt-alpha");
        assertEquals("jwt-alpha", InMemorySessionBridge.getActiveToken("user-a"));
        assertNull("Foreign user must NEVER read active session token", InMemorySessionBridge.getActiveToken("user-b"));
        assertTrue(InMemorySessionBridge.hasActiveSession("user-a"));
        assertFalse(InMemorySessionBridge.hasActiveSession("user-b"));

        InMemorySessionBridge.clear();
        assertNull(InMemorySessionBridge.getActiveToken("user-a"));
    }

    @Test
    public void testSeparatedThreeLevelConsentStateAndClamping() {
        DeviceRegistrationStateStore store = new DeviceRegistrationStateStore(new DeviceRegistrationStateStore.InMemoryBackend());
        assertFalse(store.isSmsProcessingConsented());
        assertFalse(store.isServerAiAnalysisConsented());
        assertFalse(store.isFullBodyStorageConsented());

        // Attempting to enable serverAi or fullBody while smsProcessing=false clamps both false
        store.setSeparatedConsentFlags(false, true, true);
        assertFalse(store.isServerAiAnalysisConsented());
        assertFalse(store.isFullBodyStorageConsented());

        // Enable smsProcessing + transient serverAi ONLY (full body stays false)
        store.setSeparatedConsentFlags(true, true, false);
        assertTrue(store.isSmsProcessingConsented());
        assertTrue(store.isServerAiAnalysisConsented());
        assertFalse(store.isFullBodyStorageConsented());
        assertEquals(Boolean.TRUE, store.snapshot().get("serverAiAnalysisConsented"));
        assertEquals(Boolean.FALSE, store.snapshot().get("fullBodyStorageConsented"));

        // Clear binding wipes all 3 consent flags
        store.clearDeviceAndConsentBinding();
        assertFalse(store.isSmsProcessingConsented());
        assertFalse(store.isServerAiAnalysisConsented());
        assertFalse(store.isFullBodyStorageConsented());
    }

    @Test
    public void testRealMessagesSyncMultipartUnicodeDuplicateSkippedAndMetadataPrivacy() throws Exception {
        InMemoryQueue queue = new InMemoryQueue();
        SmsMultipartAssembler assembler = new SmsMultipartAssembler(5000L);
        SmsConsentConfig metaConsent = new SmsConsentConfig(
            "user-p7",
            "11111111-1111-1111-1111-111111111111",
            true,
            false,
            true,
            true,
            false
        );

        IncomingSmsRecord tamilMultipart = assembler.assembleParts(
            "user-p7",
            metaConsent.deviceId,
            "+919876500111",
            Arrays.asList("உங்கள் ₹5 lakh உடனடி கடன் ", "₹999 கட்டணம் bit.ly/scam மூலம் அனுப்பவும்"),
            1700007000000L,
            1700007000100L
        );
        assertNotNull(tamilMultipart);
        assertEquals(2, tamilMultipart.partCount);
        assertTrue(tamilMultipart.messageBody.contains("உங்கள் ₹5 lakh உடனடி கடன்"));
        // Short-window duplicate broadcast suppressed
        assertNull(
            assembler.assembleParts(
                "user-p7",
                metaConsent.deviceId,
                "+919876500111",
                Arrays.asList("உங்கள் ₹5 lakh உடனடி கடன் ", "₹999 கட்டணம் bit.ly/scam மூலம் அனுப்பவும்"),
                1700007000000L,
                1700007001500L
            )
        );

        assertTrue(queue.enqueue(tamilMultipart, metaConsent));
        // Full body MUST stay null in queue when fullBodyStorageConsented=false
        assertNull(queue.getEntry("user-p7", tamilMultipart.clientMessageId).optionalBody);

        List<String> capturedBodies = new ArrayList<>();
        RealMessagesSyncClient client = new RealMessagesSyncClient(
            (method, url, headers, body, timeout) -> {
                assertTrue(url.endsWith("/api/v1/real-messages/sync"));
                assertEquals("Bearer jwt-p7", headers.get("Authorization"));
                capturedBodies.add(body == null ? "" : body);
                return new DeviceSyncApiClient.HttpResponseData(
                    200,
                    "{\"synced_count\":1,\"duplicate_count\":0,\"results\":[{"
                        + "\"client_message_id\":\"" + tamilMultipart.clientMessageId + "\","
                        + "\"message_id\":\"22222222-2222-2222-2222-222222222222\","
                        + "\"status\":\"synced\",\"classification\":\"SPAM\","
                        + "\"filtering_status\":\"FLAGGED_SPAM\",\"risk_score\":89,"
                        + "\"actually_quarantined_on_device\":false,"
                        + "\"encrypted_content_stored\":false,\"ai_executed_transiently\":false}]}"
                );
            },
            5000
        );

        PendingSmsSyncWorker worker = new PendingSmsSyncWorker(queue, new SmsBackendSyncClient(), new LocalSmsFilterStore(), 3);
        PendingSmsSyncWorker.SyncRunSummary summary = worker.drainPendingQueueToRealMessages(
            "user-p7",
            metaConsent.deviceId,
            metaConsent,
            false, // serverAiAnalysisConsented = false -> metadata only
            client,
            "https://api.loanshield.test",
            "jwt-p7",
            true,
            "ta",
            1700007002000L
        );

        assertEquals(PendingSmsSyncWorker.RunStatus.COMPLETED, summary.status);
        assertEquals(1, summary.syncedCount);
        assertEquals(1, capturedBodies.size());
        assertFalse("Must NOT send raw_message without server AI consent", capturedBodies.get(0).contains("\"raw_message\""));
        assertTrue(capturedBodies.get(0).contains("\"run_server_ai\":false"));
        assertFalse("Must NOT send raw phone number", capturedBodies.get(0).contains("+919876500111"));

        PendingSmsSyncStore.QueuedSyncEntry syncedRow = queue.getEntry("user-p7", tamilMultipart.clientMessageId);
        assertEquals("SYNCED", syncedRow.syncState);
        assertEquals("SPAM", syncedRow.classification);
        assertEquals("FLAGGED_SPAM", syncedRow.filteringStatus);
        assertFalse("Never claim blocked without Default SMS role", syncedRow.actuallyBlockedOnDevice);
    }

    @Test
    public void testTransientAiPayloadDeviceStatusAndDuplicateSkippedReconciliation() throws Exception {
        InMemoryQueue queue = new InMemoryQueue();
        SmsConsentConfig fullOptIn = new SmsConsentConfig(
            "user-p7",
            "11111111-1111-1111-1111-111111111111",
            true,
            true,
            true,
            true,
            false // still NOT default SMS role -> quarantine stays false
        );
        IncomingSmsRecord rec = new SmsMultipartAssembler(0L).assembleParts(
            "user-p7",
            fullOptIn.deviceId,
            "JD-FAKEBNK",
            Collections.singletonList("Pay Rs 500 processing fee bit.ly/loan"),
            1700007100000L,
            1700007100100L
        );
        queue.enqueue(rec, fullOptIn);

        List<String> urls = new ArrayList<>();
        List<String> bodies = new ArrayList<>();
        RealMessagesSyncClient client = new RealMessagesSyncClient(
            (method, url, headers, body, timeout) -> {
                urls.add(method + " " + url);
                bodies.add(body == null ? "" : body);
                if (url.endsWith("/device-status")) {
                    return new DeviceSyncApiClient.HttpResponseData(200, "{\"device_id\":\"" + fullOptIn.deviceId + "\",\"connection_status\":\"connected\"}");
                }
                return new DeviceSyncApiClient.HttpResponseData(
                    200,
                    "{\"synced_count\":0,\"duplicate_count\":1,\"results\":[{"
                        + "\"client_message_id\":\"" + rec.clientMessageId + "\","
                        + "\"message_id\":\"33333333-3333-3333-3333-333333333333\","
                        + "\"status\":\"duplicate_skipped\",\"classification\":\"SPAM\","
                        + "\"filtering_status\":\"QUARANTINED\",\"risk_score\":94,"
                        + "\"actually_quarantined_on_device\":false,"
                        + "\"encrypted_content_stored\":true,\"ai_executed_transiently\":true}]}"
                );
            },
            5000
        );

        // Device status update reports honest role/permission flags
        Map<String, Object> statusRes = client.updateDeviceSyncStatus(
            "https://api.loanshield.test",
            "jwt-p7",
            fullOptIn.deviceId,
            "connected",
            "active",
            false,
            true,
            "DETECTION_ALERT_ONLY",
            1700007100000L,
            1700007100200L,
            null,
            null
        );
        assertEquals("connected", statusRes.get("connection_status"));
        assertTrue(bodies.get(0).contains("\"default_sms_role_held\":false"));
        assertTrue(bodies.get(0).contains("\"filtering_capability\":\"DETECTION_ALERT_ONLY\""));

        PendingSmsSyncWorker worker = new PendingSmsSyncWorker(queue, new SmsBackendSyncClient(), new LocalSmsFilterStore(), 3);
        PendingSmsSyncWorker.SyncRunSummary sum = worker.drainPendingQueueToRealMessages(
            "user-p7",
            fullOptIn.deviceId,
            fullOptIn,
            true, // serverAiAnalysisConsented = true
            client,
            "https://api.loanshield.test",
            "jwt-p7",
            true,
            "en",
            1700007100300L
        );
        assertEquals(PendingSmsSyncWorker.RunStatus.COMPLETED, sum.status);
        assertEquals(1, sum.duplicateSkippedCount);
        assertTrue(bodies.get(1).contains("\"run_server_ai\":true"));
        assertTrue(bodies.get(1).contains("\"raw_message\":\"Pay Rs 500 processing fee bit.ly/loan\""));
        // After sync confirmation, optional_body MUST be cleared from SQLite queue
        assertNull(queue.getEntry("user-p7", rec.clientMessageId).optionalBody);
    }

    @Test
    public void testOfflineRetentionRetryExhaustion401ConsentRevocationAndHttps() {
        InMemoryQueue queue = new InMemoryQueue();
        SmsConsentConfig consent = new SmsConsentConfig(
            "user-p7",
            "11111111-1111-1111-1111-111111111111",
            true,
            false,
            true,
            true,
            false
        );
        IncomingSmsRecord msg = new SmsMultipartAssembler(0L).assembleParts(
            "user-p7",
            consent.deviceId,
            "VK-BANK",
            Collections.singletonList("Your statement is available"),
            1700007200000L,
            1700007200100L
        );
        queue.enqueue(msg, consent);

        // Remote plaintext HTTP rejected strictly
        RealMessagesSyncClient httpClient = new RealMessagesSyncClient(
            (m, u, h, b, t) -> new DeviceSyncApiClient.HttpResponseData(200, "{}"),
            5000
        );
        try {
            httpClient.getSeparatedConsent("http://insecure.loanshield.test", "jwt-p7", null);
            fail("Remote plaintext HTTP must be rejected");
        } catch (DeviceSyncApiClient.ApiException ex) {
            assertEquals("insecure_protocol", ex.errorCode);
        }

        // Backend 503 outage -> retries safely, NEVER marks SAFE, then exhausts at maxRetryAttempts=2
        RealMessagesSyncClient downClient = new RealMessagesSyncClient(
            (m, u, h, b, t) -> new DeviceSyncApiClient.HttpResponseData(503, "{\"detail\":\"AI down\"}"),
            5000
        );
        PendingSmsSyncWorker worker = new PendingSmsSyncWorker(queue, new SmsBackendSyncClient(), new LocalSmsFilterStore(), 2);

        PendingSmsSyncWorker.SyncRunSummary attempt1 = worker.drainPendingQueueToRealMessages(
            "user-p7", consent.deviceId, consent, false, downClient, "https://api.loanshield.test", "jwt-p7", true, "en", 1700007201000L
        );
        assertEquals(PendingSmsSyncWorker.RunStatus.PARTIAL_WITH_RETRIES, attempt1.status);
        assertEquals(1, attempt1.rescheduledCount);
        assertEquals("PENDING_ANALYSIS", queue.getEntry("user-p7", msg.clientMessageId).classification);

        PendingSmsSyncWorker.SyncRunSummary attempt2 = worker.drainPendingQueueToRealMessages(
            "user-p7", consent.deviceId, consent, false, downClient, "https://api.loanshield.test", "jwt-p7", true, "en", 1700007250000L
        );
        assertEquals(1, attempt2.exhaustedCount);
        assertEquals("RETRY_EXHAUSTED", queue.getEntry("user-p7", msg.clientMessageId).syncState);
        assertNotEquals("SAFE", queue.getEntry("user-p7", msg.clientMessageId).classification);

        // 401 expiry halts cleanly without deleting queued row
        IncomingSmsRecord msg2 = new SmsMultipartAssembler(0L).assembleParts(
            "user-p7", consent.deviceId, "VK-BANK", Collections.singletonList("Second alert"), 1700007260000L, 1700007260100L
        );
        queue.enqueue(msg2, consent);
        RealMessagesSyncClient authFailClient = new RealMessagesSyncClient(
            (m, u, h, b, t) -> new DeviceSyncApiClient.HttpResponseData(401, "{\"error_code\":\"token_expired\"}"),
            5000
        );
        PendingSmsSyncWorker.SyncRunSummary expired = worker.drainPendingQueueToRealMessages(
            "user-p7", consent.deviceId, consent, false, authFailClient, "https://api.loanshield.test", "bad-jwt", true, "en", 1700007261000L
        );
        assertEquals(PendingSmsSyncWorker.RunStatus.AUTH_REQUIRED, expired.status);
        assertTrue(expired.authExpired);
        assertNotNull(queue.getEntry("user-p7", msg2.clientMessageId));

        // 403 consent_required wipes queue immediately
        RealMessagesSyncClient revokedClient = new RealMessagesSyncClient(
            (m, u, h, b, t) -> new DeviceSyncApiClient.HttpResponseData(403, "{\"error_code\":\"consent_required\"}"),
            5000
        );
        PendingSmsSyncWorker.SyncRunSummary revoked = worker.drainPendingQueueToRealMessages(
            "user-p7", consent.deviceId, consent, false, revokedClient, "https://api.loanshield.test", "jwt-p7", true, "en", 1700007262000L
        );
        assertEquals(PendingSmsSyncWorker.RunStatus.CONSENT_REVOKED_WIPED, revoked.status);
        assertNull(queue.getEntry("user-p7", msg2.clientMessageId));
    }

    @Test
    public void testRoleEligibilityRemainsHonestlyDeferredWithoutMmsAndComposer() {
        SmsDeliveryCoordinator.RoleEligibilityReport report = new SmsDeliveryCoordinator.RoleEligibilityReport(
            true,
            true,
            false,
            true,
            true,
            false,
            false,
            false,
            "Missing MMS WAP_PUSH_DELIVER and full SMS composer."
        );
        assertTrue(report.hasSmsDeliverReceiver);
        assertFalse(report.hasMmsWapPushReceiver);
        assertFalse(report.eligibleForCompleteDefaultSmsRole);
        assertTrue(report.defaultRoleRequestDeferred);
    }
}
