package ai.loanshield.app.sms;

import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;

/**
 * Isolated HTTPS REST client integrating existing Member 1 FastAPI SMS endpoints:
 * - POST /api/v1/sms/analyze (invoked ONLY when fullBodyStorageConsented is true)
 * - POST /api/v1/sms/sync    (idempotent metadata sync honoring client_message_id)
 */
public final class SmsBackendSyncClient {

    public static final int DEFAULT_TIMEOUT_MS = 10_000;

    public static final class SmsAnalyzeResult {
        public final String messageId;
        public final String scanResultId;
        public final IncomingSmsRecord.Classification classification;
        public final double confidence;
        public final int riskScore;
        public final String decision;
        public final List<String> reasons;
        public final String modelVersion;
        public final boolean previewStored;

        public SmsAnalyzeResult(
            String messageId,
            String scanResultId,
            IncomingSmsRecord.Classification classification,
            double confidence,
            int riskScore,
            String decision,
            List<String> reasons,
            String modelVersion,
            boolean previewStored
        ) {
            this.messageId = messageId;
            this.scanResultId = scanResultId;
            this.classification = classification;
            this.confidence = confidence;
            this.riskScore = riskScore;
            this.decision = decision;
            this.reasons = reasons == null ? Collections.emptyList() : Collections.unmodifiableList(reasons);
            this.modelVersion = modelVersion == null ? "unknown" : modelVersion;
            this.previewStored = previewStored;
        }
    }

    public static final class SmsSyncBatchResult {
        public final int syncedCount;
        public final int duplicateCount;
        public final Map<String, String> statusByClientId;

        public SmsSyncBatchResult(int syncedCount, int duplicateCount, Map<String, String> statusByClientId) {
            this.syncedCount = syncedCount;
            this.duplicateCount = duplicateCount;
            this.statusByClientId = statusByClientId == null
                ? Collections.emptyMap()
                : Collections.unmodifiableMap(statusByClientId);
        }
    }

    private final DeviceSyncApiClient.HttpTransport transport;
    private final int timeoutMs;

    public SmsBackendSyncClient() {
        this(new DeviceSyncApiClient.DefaultHttpTransport(), DEFAULT_TIMEOUT_MS);
    }

    public SmsBackendSyncClient(DeviceSyncApiClient.HttpTransport transport, int timeoutMs) {
        this.transport = transport;
        this.timeoutMs = Math.max(2000, timeoutMs);
    }

    /**
     * Submits a message to FastAPI POST /api/v1/sms/analyze.
     * Enforces explicit opt-in: throws ApiException if consent.fullBodyStorageConsented is false.
     */
    @SuppressWarnings("unchecked")
    public SmsAnalyzeResult analyzeSms(
        String apiBaseUrl,
        String bearerToken,
        IncomingSmsRecord record,
        SmsConsentConfig consent
    ) throws DeviceSyncApiClient.ApiException {
        if (consent == null || !consent.canUploadToBackend() || !consent.fullBodyStorageConsented) {
            throw new DeviceSyncApiClient.ApiException(
                403,
                "full_body_consent_required",
                "Cannot upload raw SMS body unless full-content synchronization is explicitly consented.",
                false
            );
        }
        if (record == null || record.messageBody == null || record.messageBody.trim().isEmpty()) {
            throw new DeviceSyncApiClient.ApiException(422, "empty_message", "SMS message body is empty.", false);
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("message", record.messageBody);
        body.put("sender", record.senderRaw);
        body.put("device_id", record.deviceId);
        body.put("received_at", formatUtcIso8601(record.receivedAtMs));
        body.put("store_preview", true);

        Map<String, Object> res = executeOnce("POST", apiBaseUrl, "/api/v1/sms/analyze", bearerToken, body);

        String rawClass = SimpleJsonCodec.optString(res, "classification", "").trim().toLowerCase(Locale.ROOT);
        String decision = SimpleJsonCodec.optString(res, "decision", "review").trim().toLowerCase(Locale.ROOT);
        IncomingSmsRecord.Classification mappedClass = mapBackendClassification(rawClass, decision);

        int riskScore = 50;
        Object riskObj = res.get("risk_score");
        if (riskObj instanceof Number) {
            riskScore = Math.max(0, Math.min(100, ((Number) riskObj).intValue()));
        }

        double confidence = 0.0;
        Object confObj = res.get("confidence");
        if (confObj instanceof Number) {
            confidence = ((Number) confObj).doubleValue();
        }

        List<String> reasons = new ArrayList<>();
        Object reasonsObj = res.get("reasons");
        if (reasonsObj instanceof List) {
            for (Object r : (List<?>) reasonsObj) {
                if (r != null) {
                    String s = String.valueOf(r).trim();
                    if (!s.isEmpty()) {
                        reasons.add(s);
                    }
                }
            }
        }

        return new SmsAnalyzeResult(
            SimpleJsonCodec.optString(res, "message_id", ""),
            SimpleJsonCodec.optString(res, "scan_result_id", ""),
            mappedClass,
            confidence,
            riskScore,
            decision,
            reasons,
            SimpleJsonCodec.optString(res, "model_version", "unknown"),
            SimpleJsonCodec.optBoolean(res, "preview_stored", false)
        );
    }

    /**
     * Synchronizes queued entries idempotently using POST /api/v1/sms/sync.
     * Privacy guard: never transmits raw/preview text unless consent.fullBodyStorageConsented is true.
     */
    @SuppressWarnings("unchecked")
    public SmsSyncBatchResult syncQueuedBatch(
        String apiBaseUrl,
        String bearerToken,
        List<PendingSmsSyncStore.QueuedSyncEntry> entries,
        SmsConsentConfig consent
    ) throws DeviceSyncApiClient.ApiException {
        if (consent == null || !consent.canUploadToBackend()) {
            throw new DeviceSyncApiClient.ApiException(
                403,
                "consent_required",
                "Cannot sync SMS metadata without active consent.",
                false
            );
        }
        if (entries == null || entries.isEmpty()) {
            return new SmsSyncBatchResult(0, 0, Collections.emptyMap());
        }

        boolean allowPreview = consent.fullBodyStorageConsented;
        List<Map<String, Object>> payloadItems = new ArrayList<>();
        for (PendingSmsSyncStore.QueuedSyncEntry entry : entries) {
            if (entry == null || entry.clientMessageId == null || entry.deviceId == null) {
                continue;
            }
            Map<String, Object> item = new LinkedHashMap<>();
            item.put("client_message_id", entry.clientMessageId);
            // Send cryptographic sender hash rather than raw phone number when syncing metadata
            item.put("sender", entry.senderHash != null && !entry.senderHash.isEmpty()
                ? entry.senderHash
                : SmsMultipartAssembler.UNKNOWN_SENDER_LABEL);
            if (allowPreview && entry.safePreview != null && !entry.safePreview.isEmpty()) {
                item.put("message_preview", entry.safePreview);
                item.put("store_preview", true);
            } else {
                item.put("message_preview", null);
                item.put("store_preview", false);
            }
            item.put("device_id", entry.deviceId);
            item.put("received_at", formatUtcIso8601(entry.receivedAtMs));
            payloadItems.add(item);
        }

        if (payloadItems.isEmpty()) {
            return new SmsSyncBatchResult(0, 0, Collections.emptyMap());
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("items", payloadItems);

        Map<String, Object> res = executeOnce("POST", apiBaseUrl, "/api/v1/sms/sync", bearerToken, body);
        int synced = 0;
        int dupes = 0;
        if (res.get("synced_count") instanceof Number) {
            synced = ((Number) res.get("synced_count")).intValue();
        }
        if (res.get("duplicate_count") instanceof Number) {
            dupes = ((Number) res.get("duplicate_count")).intValue();
        }

        Map<String, String> statuses = new LinkedHashMap<>();
        Object resListObj = res.get("results");
        if (resListObj instanceof List) {
            for (Object itemObj : (List<?>) resListObj) {
                if (itemObj instanceof Map) {
                    Map<String, Object> row = (Map<String, Object>) itemObj;
                    String cid = SimpleJsonCodec.optString(row, "client_message_id", "");
                    String status = SimpleJsonCodec.optString(row, "status", "synced");
                    if (!cid.isEmpty()) {
                        statuses.put(cid, status);
                    }
                }
            }
        }
        return new SmsSyncBatchResult(synced, dupes, statuses);
    }

    public static IncomingSmsRecord.Classification mapBackendClassification(String rawClass, String decision) {
        if ("spam".equals(rawClass) || "scam".equals(rawClass)) {
            return IncomingSmsRecord.Classification.SPAM;
        }
        if ("suspicious".equals(rawClass) || "review".equals(decision)) {
            return IncomingSmsRecord.Classification.SUSPICIOUS;
        }
        if ("legitimate".equals(rawClass) && "allow".equals(decision)) {
            return IncomingSmsRecord.Classification.SAFE;
        }
        if ("quarantine".equals(decision)) {
            return IncomingSmsRecord.Classification.SPAM;
        }
        return IncomingSmsRecord.Classification.PENDING_ANALYSIS;
    }

    public static String formatUtcIso8601(long epochMs) {
        SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss'Z'", Locale.ROOT);
        fmt.setTimeZone(TimeZone.getTimeZone("UTC"));
        return fmt.format(new Date(epochMs));
    }

    private Map<String, Object> executeOnce(
        String method,
        String apiBaseUrl,
        String path,
        String bearerToken,
        Map<String, Object> body
    ) throws DeviceSyncApiClient.ApiException {
        if (bearerToken == null || bearerToken.trim().isEmpty()) {
            throw new DeviceSyncApiClient.ApiException(401, "missing_token", "Session token expired or missing.", false);
        }
        String base = DeviceSyncApiClient.validateAndNormalizeBaseUrl(apiBaseUrl);
        String targetUrl = base + path;

        Map<String, String> headers = new HashMap<>();
        headers.put("Authorization", "Bearer " + bearerToken.trim());
        headers.put("Accept", "application/json");
        headers.put("Content-Type", "application/json; charset=utf-8");

        String rawBody = SimpleJsonCodec.encodeObject(body);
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
                // Non-JSON response
            }
            boolean retryable = response.statusCode == 429 || response.statusCode >= 500;
            throw new DeviceSyncApiClient.ApiException(response.statusCode, errCode, detail, retryable);
        } catch (IOException ioEx) {
            throw new DeviceSyncApiClient.ApiException(
                0,
                "network_error",
                "Network failure communicating with LoanShield backend (" + ioEx.getClass().getSimpleName() + ").",
                true
            );
        }
    }
}
