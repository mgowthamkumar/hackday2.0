package ai.loanshield.app.sms;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Isolated HTTPS REST client connecting Android SMS processing directly to Phase 5's
 * mounted FastAPI `/api/v1/real-messages/*` endpoints:
 * - GET  /api/v1/real-messages/consent
 * - POST /api/v1/real-messages/consent
 * - POST /api/v1/real-messages/device-status
 * - POST /api/v1/real-messages/sync
 *
 * Reuses `DeviceSyncApiClient.HttpTransport`, `DeviceSyncApiClient.validateAndNormalizeBaseUrl`,
 * `SimpleJsonCodec`, and `SmsBackendSyncClient.formatUtcIso8601`.
 *
 * Privacy & honesty invariants:
 * - Never sends `raw_message` unless `serverAiAnalysisConsented` is explicitly true.
 * - Never sends `message_preview` unless `fullSmsStorageConsented` is explicitly true.
 * - Never sets `actually_quarantined_on_device` true unless status is QUARANTINED and role held.
 * - Never logs Bearer tokens, senders, OTPs, or SMS bodies.
 */
public final class RealMessagesSyncClient {

    public static final int DEFAULT_TIMEOUT_MS = 10_000;

    public static final class SeparatedConsentState {
        public final String deviceId;
        public final boolean smsProcessingConsented;
        public final boolean serverAiAnalysisConsented;
        public final boolean fullSmsStorageConsented;
        public final int retentionDays;
        public final String consentVersion;
        public final int purgedEncryptedCount;

        public SeparatedConsentState(
            String deviceId,
            boolean smsProcessingConsented,
            boolean serverAiAnalysisConsented,
            boolean fullSmsStorageConsented,
            int retentionDays,
            String consentVersion,
            int purgedEncryptedCount
        ) {
            this.deviceId = deviceId;
            this.smsProcessingConsented = smsProcessingConsented;
            this.serverAiAnalysisConsented = smsProcessingConsented && serverAiAnalysisConsented;
            this.fullSmsStorageConsented = smsProcessingConsented && fullSmsStorageConsented;
            this.retentionDays = Math.max(1, Math.min(365, retentionDays));
            this.consentVersion = (consentVersion == null || consentVersion.trim().isEmpty())
                ? "v1.0"
                : consentVersion.trim();
            this.purgedEncryptedCount = Math.max(0, purgedEncryptedCount);
        }
    }

    public static final class RealSyncItemOutcome {
        public final String clientMessageId;
        public final String messageId;
        public final String status; // synced | duplicate_skipped
        public final IncomingSmsRecord.Classification classification;
        public final IncomingSmsRecord.FilteringStatus filteringStatus;
        public final int riskScore;
        public final boolean actuallyQuarantinedOnDevice;
        public final boolean encryptedContentStored;
        public final boolean aiExecutedTransiently;

        public RealSyncItemOutcome(
            String clientMessageId,
            String messageId,
            String status,
            IncomingSmsRecord.Classification classification,
            IncomingSmsRecord.FilteringStatus filteringStatus,
            int riskScore,
            boolean actuallyQuarantinedOnDevice,
            boolean encryptedContentStored,
            boolean aiExecutedTransiently
        ) {
            this.clientMessageId = clientMessageId;
            this.messageId = messageId;
            this.status = status;
            this.classification = classification;
            this.filteringStatus = filteringStatus;
            this.riskScore = Math.max(0, Math.min(100, riskScore));
            this.actuallyQuarantinedOnDevice =
                actuallyQuarantinedOnDevice && filteringStatus == IncomingSmsRecord.FilteringStatus.QUARANTINED;
            this.encryptedContentStored = encryptedContentStored;
            this.aiExecutedTransiently = aiExecutedTransiently;
        }
    }

    public static final class RealSyncBatchOutcome {
        public final int syncedCount;
        public final int duplicateCount;
        public final List<RealSyncItemOutcome> results;

        public RealSyncBatchOutcome(
            int syncedCount,
            int duplicateCount,
            List<RealSyncItemOutcome> results
        ) {
            this.syncedCount = syncedCount;
            this.duplicateCount = duplicateCount;
            this.results = results == null ? Collections.emptyList() : Collections.unmodifiableList(results);
        }
    }

    private final DeviceSyncApiClient.HttpTransport transport;
    private final int timeoutMs;

    public RealMessagesSyncClient() {
        this(new DeviceSyncApiClient.DefaultHttpTransport(), DEFAULT_TIMEOUT_MS);
    }

    public RealMessagesSyncClient(DeviceSyncApiClient.HttpTransport transport, int timeoutMs) {
        this.transport = transport;
        this.timeoutMs = Math.max(2000, timeoutMs);
    }

    public SeparatedConsentState getSeparatedConsent(
        String apiBaseUrl,
        String bearerToken,
        String deviceId
    ) throws DeviceSyncApiClient.ApiException {
        String path = "/api/v1/real-messages/consent";
        if (deviceId != null && !deviceId.trim().isEmpty()) {
            path += "?device_id=" + deviceId.trim();
        }
        Map<String, Object> json = execute("GET", apiBaseUrl, path, bearerToken, null);
        return parseConsentResponse(json);
    }

    public SeparatedConsentState updateSeparatedConsent(
        String apiBaseUrl,
        String bearerToken,
        String deviceId,
        boolean smsProcessingConsented,
        boolean serverAiAnalysisConsented,
        boolean fullSmsStorageConsented,
        int retentionDays,
        boolean purgeStoredBodiesOnRevoke
    ) throws DeviceSyncApiClient.ApiException {
        Map<String, Object> body = new LinkedHashMap<>();
        if (deviceId != null && !deviceId.trim().isEmpty()) {
            body.put("device_id", deviceId.trim());
        }
        body.put("sms_processing_consented", smsProcessingConsented);
        body.put("server_ai_analysis_consented", smsProcessingConsented && serverAiAnalysisConsented);
        body.put("full_sms_storage_consented", smsProcessingConsented && fullSmsStorageConsented);
        body.put("retention_days", Math.max(1, Math.min(365, retentionDays)));
        body.put("consent_version", "v1.0");
        body.put("purge_stored_bodies_on_revoke", purgeStoredBodiesOnRevoke);

        Map<String, Object> json = execute("POST", apiBaseUrl, "/api/v1/real-messages/consent", bearerToken, body);
        return parseConsentResponse(json);
    }

    public Map<String, Object> updateDeviceSyncStatus(
        String apiBaseUrl,
        String bearerToken,
        String deviceId,
        String connectionStatus,
        String registrationStatus,
        boolean defaultSmsRoleHeld,
        boolean receiveSmsPermissionGranted,
        String filteringCapability,
        long lastSyncedAtMs,
        long lastHeartbeatAtMs,
        String lastSyncError,
        String lastSyncErrorCode
    ) throws DeviceSyncApiClient.ApiException {
        if (deviceId == null || deviceId.trim().isEmpty()) {
            throw new DeviceSyncApiClient.ApiException(422, "missing_device_id", "Registered device_id is required.", false);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("device_id", deviceId.trim());
        body.put("connection_status", (connectionStatus == null || connectionStatus.trim().isEmpty()) ? "connected" : connectionStatus.trim());
        body.put("registration_status", (registrationStatus == null || registrationStatus.trim().isEmpty()) ? "active" : registrationStatus.trim());
        body.put("default_sms_role_held", defaultSmsRoleHeld);
        body.put("receive_sms_permission_granted", receiveSmsPermissionGranted);
        body.put("filtering_capability", (filteringCapability == null || filteringCapability.trim().isEmpty()) ? "DISABLED" : filteringCapability.trim());
        if (lastSyncedAtMs > 0L) {
            body.put("last_synced_at", SmsBackendSyncClient.formatUtcIso8601(lastSyncedAtMs));
        }
        if (lastHeartbeatAtMs > 0L) {
            body.put("last_heartbeat_at", SmsBackendSyncClient.formatUtcIso8601(lastHeartbeatAtMs));
        }
        if (lastSyncError != null && !lastSyncError.trim().isEmpty()) {
            String trimmedErr = lastSyncError.trim();
            body.put("last_sync_error", trimmedErr.length() > 400 ? trimmedErr.substring(0, 400) : trimmedErr);
        }
        if (lastSyncErrorCode != null && !lastSyncErrorCode.trim().isEmpty()) {
            String trimmedCode = lastSyncErrorCode.trim();
            body.put("last_sync_error_code", trimmedCode.length() > 64 ? trimmedCode.substring(0, 64) : trimmedCode);
        }
        return execute("POST", apiBaseUrl, "/api/v1/real-messages/device-status", bearerToken, body);
    }

    /**
     * Synchronizes queued SMS entries cleanly to Phase 5 `POST /api/v1/real-messages/sync`.
     */
    @SuppressWarnings("unchecked")
    public RealSyncBatchOutcome syncPendingEntries(
        String apiBaseUrl,
        String bearerToken,
        List<PendingSmsSyncStore.QueuedSyncEntry> entries,
        SmsConsentConfig consent,
        boolean serverAiAnalysisConsented,
        String language
    ) throws DeviceSyncApiClient.ApiException {
        if (consent == null || !consent.canUploadToBackend()) {
            throw new DeviceSyncApiClient.ApiException(
                403,
                "consent_required",
                "Cannot sync real messages without active SMS processing and sync consent.",
                false
            );
        }
        if (entries == null || entries.isEmpty()) {
            return new RealSyncBatchOutcome(0, 0, Collections.emptyList());
        }

        boolean allowServerAi = consent.smsProcessingConsented && serverAiAnalysisConsented;
        boolean allowFullStorage = consent.fullBodyStorageConsented;
        boolean hasDefaultRole = consent.isDefaultSmsRoleHolder;
        String safeLang = "ta".equalsIgnoreCase(language) ? "ta" : "en";

        List<Map<String, Object>> payloadItems = new ArrayList<>();
        for (PendingSmsSyncStore.QueuedSyncEntry entry : entries) {
            if (entry == null || entry.clientMessageId == null || entry.deviceId == null) {
                continue;
            }
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("client_message_id", entry.clientMessageId);
            item.put("device_id", entry.deviceId);
            // Transmit cryptographic senderHash rather than raw phone number
            item.put(
                "sender",
                (entry.senderHash != null && !entry.senderHash.isEmpty())
                    ? entry.senderHash
                    : SmsMultipartAssembler.UNKNOWN_SENDER_LABEL
            );
            item.put("received_at", SmsBackendSyncClient.formatUtcIso8601(entry.receivedAtMs));
            item.put("part_count", Math.max(1, entry.partCount));
            item.put("local_classification", sanitizeClassificationName(entry.classification));
            item.put("local_risk_score", Math.max(0, Math.min(100, entry.riskScore)));

            List<String> localReasons = new ArrayList<>();
            if (entry.detectionReason != null && !entry.detectionReason.trim().isEmpty()) {
                localReasons.add(entry.detectionReason.trim());
            }
            item.put("local_reasons", localReasons);

            String localStatus = sanitizeFilteringStatusName(entry.filteringStatus);
            boolean genuinelyQuarantined = hasDefaultRole
                && entry.actuallyBlockedOnDevice
                && "QUARANTINED".equals(localStatus);
            if (!genuinelyQuarantined && "QUARANTINED".equals(localStatus)) {
                localStatus = "FLAGGED_SPAM";
            }
            item.put("local_filtering_status", localStatus);
            item.put("actually_quarantined_on_device", genuinelyQuarantined);
            item.put("model_version", (entry.modelVersion == null || entry.modelVersion.trim().isEmpty())
                ? "pending"
                : entry.modelVersion.trim());
            item.put("language", safeLang);

            // Strict separated consent gating for raw message content & previews
            if (allowServerAi && entry.optionalBody != null && !entry.optionalBody.trim().isEmpty()) {
                item.put("raw_message", entry.optionalBody);
                item.put("run_server_ai", true);
            } else {
                item.put("run_server_ai", false);
            }

            if (allowFullStorage && entry.safePreview != null && !entry.safePreview.trim().isEmpty()) {
                item.put("message_preview", entry.safePreview);
            }
            payloadItems.add(item);
        }

        if (payloadItems.isEmpty()) {
            return new RealSyncBatchOutcome(0, 0, Collections.emptyList());
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("items", payloadItems);

        Map<String, Object> json = execute("POST", apiBaseUrl, "/api/v1/real-messages/sync", bearerToken, body);
        int synced = json.get("synced_count") instanceof Number ? ((Number) json.get("synced_count")).intValue() : 0;
        int dupes = json.get("duplicate_count") instanceof Number ? ((Number) json.get("duplicate_count")).intValue() : 0;

        List<RealSyncItemOutcome> outcomes = new ArrayList<>();
        Object listObj = json.get("results");
        if (listObj instanceof List) {
            for (Object rowObj : (List<?>) listObj) {
                if (!(rowObj instanceof Map)) {
                    continue;
                }
                Map<String, Object> row = (Map<String, Object>) rowObj;
                String cid = SimpleJsonCodec.optString(row, "client_message_id", "");
                String mid = SimpleJsonCodec.optString(row, "message_id", "");
                String status = SimpleJsonCodec.optString(row, "status", "synced");
                IncomingSmsRecord.Classification cls = parseClassification(
                    SimpleJsonCodec.optString(row, "classification", "PENDING_ANALYSIS")
                );
                IncomingSmsRecord.FilteringStatus fst = parseFilteringStatus(
                    SimpleJsonCodec.optString(row, "filtering_status", "PENDING_ANALYSIS")
                );
                int risk = row.get("risk_score") instanceof Number
                    ? ((Number) row.get("risk_score")).intValue()
                    : 0;
                boolean quarantined = SimpleJsonCodec.optBoolean(row, "actually_quarantined_on_device", false);
                boolean encStored = SimpleJsonCodec.optBoolean(row, "encrypted_content_stored", false);
                boolean aiRan = SimpleJsonCodec.optBoolean(row, "ai_executed_transiently", false);
                outcomes.add(
                    new RealSyncItemOutcome(cid, mid, status, cls, fst, risk, quarantined, encStored, aiRan)
                );
            }
        }
        return new RealSyncBatchOutcome(synced, dupes, outcomes);
    }

    private static SeparatedConsentState parseConsentResponse(Map<String, Object> json) {
        int retention = json.get("retention_days") instanceof Number
            ? ((Number) json.get("retention_days")).intValue()
            : 30;
        int purged = json.get("purged_encrypted_count") instanceof Number
            ? ((Number) json.get("purged_encrypted_count")).intValue()
            : 0;
        return new SeparatedConsentState(
            SimpleJsonCodec.optString(json, "device_id", null),
            SimpleJsonCodec.optBoolean(json, "sms_processing_consented", false),
            SimpleJsonCodec.optBoolean(json, "server_ai_analysis_consented", false),
            SimpleJsonCodec.optBoolean(json, "full_sms_storage_consented", false),
            retention,
            SimpleJsonCodec.optString(json, "consent_version", "v1.0"),
            purged
        );
    }

    private static String sanitizeClassificationName(String raw) {
        return parseClassification(raw).name();
    }

    private static String sanitizeFilteringStatusName(String raw) {
        return parseFilteringStatus(raw).name();
    }

    private static IncomingSmsRecord.Classification parseClassification(String raw) {
        if ("SAFE".equals(raw)) {
            return IncomingSmsRecord.Classification.SAFE;
        }
        if ("SUSPICIOUS".equals(raw)) {
            return IncomingSmsRecord.Classification.SUSPICIOUS;
        }
        if ("SPAM".equals(raw)) {
            return IncomingSmsRecord.Classification.SPAM;
        }
        return IncomingSmsRecord.Classification.PENDING_ANALYSIS;
    }

    private static IncomingSmsRecord.FilteringStatus parseFilteringStatus(String raw) {
        if ("ALLOWED".equals(raw)) {
            return IncomingSmsRecord.FilteringStatus.ALLOWED;
        }
        if ("FLAGGED_SUSPICIOUS".equals(raw)) {
            return IncomingSmsRecord.FilteringStatus.FLAGGED_SUSPICIOUS;
        }
        if ("FLAGGED_SPAM".equals(raw)) {
            return IncomingSmsRecord.FilteringStatus.FLAGGED_SPAM;
        }
        if ("QUARANTINED".equals(raw)) {
            return IncomingSmsRecord.FilteringStatus.QUARANTINED;
        }
        if ("RELEASED_BY_USER".equals(raw)) {
            return IncomingSmsRecord.FilteringStatus.RELEASED_BY_USER;
        }
        return IncomingSmsRecord.FilteringStatus.PENDING_ANALYSIS;
    }

    private Map<String, Object> execute(
        String method,
        String apiBaseUrl,
        String path,
        String bearerToken,
        Map<String, Object> body
    ) throws DeviceSyncApiClient.ApiException {
        if (bearerToken == null || bearerToken.trim().isEmpty()) {
            throw new DeviceSyncApiClient.ApiException(401, "missing_token", "Active Bearer token is required.", false);
        }
        String base = DeviceSyncApiClient.validateAndNormalizeBaseUrl(apiBaseUrl);
        String targetUrl = base + path;

        Map<String, String> headers = new HashMap<>();
        headers.put("Authorization", "Bearer " + bearerToken.trim());
        headers.put("Accept", "application/json");
        String rawBody = null;
        if (body != null) {
            headers.put("Content-Type", "application/json; charset=utf-8");
            rawBody = SimpleJsonCodec.encodeObject(body);
        }

        try {
            DeviceSyncApiClient.HttpResponseData response = transport.execute(method, targetUrl, headers, rawBody, timeoutMs);
            if (response.statusCode >= 200 && response.statusCode < 300) {
                if (response.body == null || response.body.trim().isEmpty()) {
                    return new LinkedHashMap<>();
                }
                try {
                    return SimpleJsonCodec.parseObject(response.body);
                } catch (IllegalArgumentException ex) {
                    throw new DeviceSyncApiClient.ApiException(502, "invalid_json", "Invalid JSON from backend.", true);
                }
            }

            String errCode = "http_" + response.statusCode;
            String detail = "Backend HTTP " + response.statusCode;
            try {
                Map<String, Object> errJson = SimpleJsonCodec.parseObject(response.body);
                errCode = SimpleJsonCodec.optString(errJson, "error_code", errCode);
                String msg = SimpleJsonCodec.optString(errJson, "message", SimpleJsonCodec.optString(errJson, "detail", ""));
                if (msg != null && !msg.trim().isEmpty()) {
                    detail = msg;
                }
            } catch (IllegalArgumentException ignored) {
                // Non-JSON error body
            }
            boolean retryable = response.statusCode == 429 || response.statusCode >= 500;
            throw new DeviceSyncApiClient.ApiException(response.statusCode, errCode, detail, retryable);
        } catch (IOException ioEx) {
            throw new DeviceSyncApiClient.ApiException(
                0,
                "network_error",
                "Network failure communicating with Real Messages backend (" + ioEx.getClass().getSimpleName() + ").",
                true
            );
        }
    }
}
