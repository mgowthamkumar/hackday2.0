package ai.loanshield.app.sms;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Isolated Android HTTPS client integrating existing LoanShield FastAPI endpoints:
 * - POST /api/v1/auth/verify & /logout
 * - POST /api/v1/devices/register, GET /api/v1/devices, GET/DELETE /api/v1/devices/{id}
 * - POST /api/v1/consent/grant, /revoke & GET /api/v1/consent/status
 *
 * Security invariants:
 * - Enforces HTTPS for all non-local servers (HTTP allowed only for localhost/10.0.2.2 dev testing).
 * - Never sends spoofed user headers or embeds service-role keys.
 * - Never logs Bearer tokens or sensitive message content.
 */
public final class DeviceSyncApiClient {

    public static final int DEFAULT_TIMEOUT_MS = 10_000;
    public static final int MAX_RETRIES = 2;

    public interface HttpTransport {
        HttpResponseData execute(
            String method,
            String url,
            Map<String, String> headers,
            String jsonBody,
            int timeoutMs
        ) throws IOException;
    }

    public static final class HttpResponseData {
        public final int statusCode;
        public final String body;

        public HttpResponseData(int statusCode, String body) {
            this.statusCode = statusCode;
            this.body = body == null ? "" : body;
        }
    }

    public static final class ApiException extends Exception {
        public final int httpStatus;
        public final String errorCode;
        public final boolean authExpired;
        public final boolean retryable;

        public ApiException(int httpStatus, String errorCode, String message, boolean retryable) {
            super(message);
            this.httpStatus = httpStatus;
            this.errorCode = errorCode == null ? "api_error" : errorCode;
            this.authExpired = (httpStatus == 401 || (httpStatus == 403 && "invalid_token".equals(errorCode)));
            this.retryable = retryable;
        }
    }

    public static final class VerifiedUserSession {
        public final String userId;
        public final String phoneNumber;
        public final String accountStatus;

        public VerifiedUserSession(String userId, String phoneNumber, String accountStatus) {
            this.userId = userId;
            this.phoneNumber = phoneNumber;
            this.accountStatus = accountStatus;
        }
    }

    public static final class RegisteredDeviceInfo {
        public final String deviceId;
        public final String deviceName;
        public final String platform;
        public final boolean isActive;
        public final String lastSeenAt;

        public RegisteredDeviceInfo(
            String deviceId,
            String deviceName,
            String platform,
            boolean isActive,
            String lastSeenAt
        ) {
            this.deviceId = deviceId;
            this.deviceName = deviceName;
            this.platform = platform;
            this.isActive = isActive;
            this.lastSeenAt = lastSeenAt;
        }
    }

    public static final class ConsentStatusInfo {
        public final String consentType;
        public final boolean granted;
        public final String consentVersion;
        public final String deviceId;

        public ConsentStatusInfo(String consentType, boolean granted, String consentVersion, String deviceId) {
            this.consentType = consentType;
            this.granted = granted;
            this.consentVersion = consentVersion;
            this.deviceId = deviceId;
        }
    }

    private final HttpTransport transport;
    private final int timeoutMs;

    public DeviceSyncApiClient() {
        this(new DefaultHttpTransport(), DEFAULT_TIMEOUT_MS);
    }

    public DeviceSyncApiClient(HttpTransport transport, int timeoutMs) {
        this.transport = transport;
        this.timeoutMs = timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;
    }

    public static String validateAndNormalizeBaseUrl(String rawUrl) throws ApiException {
        if (rawUrl == null || rawUrl.trim().isEmpty()) {
            throw new ApiException(0, "invalid_url", "Backend API URL is required.", false);
        }
        String trimmed = rawUrl.trim().replaceAll("/+$", "");
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException e) {
            throw new ApiException(0, "invalid_url", "Backend API URL is malformed.", false);
        }
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        if (host.isEmpty()) {
            throw new ApiException(0, "invalid_url", "Backend API URL must include a valid host.", false);
        }
        boolean isLocal = "127.0.0.1".equals(host) || "localhost".equals(host) || "10.0.2.2".equals(host);
        if ("https".equals(scheme) || ("http".equals(scheme) && isLocal)) {
            return trimmed;
        }
        throw new ApiException(
            0,
            "insecure_protocol",
            "Remote Android API connections require HTTPS. HTTP is allowed only for local loopback development.",
            false
        );
    }

    public VerifiedUserSession verifySession(String apiBaseUrl, String bearerToken) throws ApiException {
        Map<String, Object> json = executeJson("POST", apiBaseUrl, "/api/v1/auth/verify", bearerToken, null);
        String userId = SimpleJsonCodec.optString(json, "user_id", "").trim();
        if (userId.isEmpty()) {
            throw new ApiException(502, "invalid_response", "Auth verify response missing user_id.", false);
        }
        return new VerifiedUserSession(
            userId,
            SimpleJsonCodec.optString(json, "phone_number", null),
            SimpleJsonCodec.optString(json, "account_status", "active")
        );
    }

    public boolean logoutSession(String apiBaseUrl, String bearerToken, String scope) throws ApiException {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("scope", (scope == null || scope.trim().isEmpty()) ? "global" : scope.trim());
        Map<String, Object> json = executeJson("POST", apiBaseUrl, "/api/v1/auth/logout", bearerToken, body);
        return SimpleJsonCodec.optBoolean(json, "logged_out", false);
    }

    @SuppressWarnings("unchecked")
    public RegisteredDeviceInfo registerOrResolveDevice(
        String apiBaseUrl,
        String bearerToken,
        String deviceName,
        String deviceIdentifierHash,
        String appVersion
    ) throws ApiException {
        if (deviceName == null || deviceName.trim().isEmpty()) {
            throw new ApiException(422, "invalid_device_name", "Device name cannot be blank.", false);
        }
        if (deviceIdentifierHash == null || !deviceIdentifierHash.matches("^[a-f0-9]{64}$")) {
            throw new ApiException(422, "invalid_device_hash", "Invalid device SHA-256 identifier hash.", false);
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("device_name", deviceName.trim());
        body.put("platform", "android");
        body.put("device_identifier_hash", deviceIdentifierHash);
        if (appVersion != null && !appVersion.trim().isEmpty()) {
            body.put("app_version", appVersion.trim());
        }

        try {
            Map<String, Object> created = executeJson("POST", apiBaseUrl, "/api/v1/devices/register", bearerToken, body);
            return parseDeviceJson(created);
        } catch (ApiException ex) {
            if (ex.httpStatus != 409) {
                throw ex;
            }
            Map<String, Object> list = executeJson("GET", apiBaseUrl, "/api/v1/devices?active_only=true", bearerToken, null);
            Object devicesObj = list.get("devices");
            if (devicesObj instanceof List) {
                List<?> devices = (List<?>) devicesObj;
                for (Object itemObj : devices) {
                    if (itemObj instanceof Map) {
                        Map<String, Object> item = (Map<String, Object>) itemObj;
                        if ("android".equalsIgnoreCase(SimpleJsonCodec.optString(item, "platform", ""))) {
                            if (deviceName.trim().equals(SimpleJsonCodec.optString(item, "device_name", ""))) {
                                return parseDeviceJson(item);
                            }
                        }
                    }
                }
                if (!devices.isEmpty() && devices.get(0) instanceof Map) {
                    return parseDeviceJson((Map<String, Object>) devices.get(0));
                }
            }
            throw ex;
        }
    }

    public RegisteredDeviceInfo sendHeartbeat(
        String apiBaseUrl,
        String bearerToken,
        String deviceId
    ) throws ApiException {
        if (deviceId == null || deviceId.trim().isEmpty()) {
            throw new ApiException(422, "missing_device_id", "Registered device_id is required.", false);
        }
        Map<String, Object> json = executeJson("GET", apiBaseUrl, "/api/v1/devices/" + deviceId.trim(), bearerToken, null);
        return parseDeviceJson(json);
    }

    public boolean revokeDevice(String apiBaseUrl, String bearerToken, String deviceId) throws ApiException {
        if (deviceId == null || deviceId.trim().isEmpty()) {
            return false;
        }
        Map<String, Object> json = executeJson("DELETE", apiBaseUrl, "/api/v1/devices/" + deviceId.trim(), bearerToken, null);
        return SimpleJsonCodec.optBoolean(json, "deleted", false);
    }

    public ConsentStatusInfo grantConsent(
        String apiBaseUrl,
        String bearerToken,
        String consentType,
        String consentVersion,
        String deviceId,
        boolean fullBodyStorageConsented,
        boolean defaultSmsRoleGranted,
        boolean receiveSmsGranted
    ) throws ApiException {
        return sendConsentMutation(
            "/api/v1/consent/grant",
            apiBaseUrl,
            bearerToken,
            consentType,
            consentVersion,
            deviceId,
            fullBodyStorageConsented,
            defaultSmsRoleGranted,
            receiveSmsGranted
        );
    }

    public ConsentStatusInfo revokeConsent(
        String apiBaseUrl,
        String bearerToken,
        String consentType,
        String consentVersion,
        String deviceId
    ) throws ApiException {
        return sendConsentMutation(
            "/api/v1/consent/revoke",
            apiBaseUrl,
            bearerToken,
            consentType,
            consentVersion,
            deviceId,
            false,
            false,
            false
        );
    }

    public ConsentStatusInfo getConsentStatus(
        String apiBaseUrl,
        String bearerToken,
        String consentType,
        String deviceId
    ) throws ApiException {
        String cType = (consentType == null || consentType.trim().isEmpty()) ? "sms_processing" : consentType.trim();
        String path = "/api/v1/consent/status?consent_type=" + cType;
        if (deviceId != null && !deviceId.trim().isEmpty()) {
            path += "&device_id=" + deviceId.trim();
        }
        Map<String, Object> json = executeJson("GET", apiBaseUrl, path, bearerToken, null);
        return new ConsentStatusInfo(
            SimpleJsonCodec.optString(json, "consent_type", cType),
            SimpleJsonCodec.optBoolean(json, "granted", false),
            SimpleJsonCodec.optString(json, "consent_version", null),
            SimpleJsonCodec.optString(json, "device_id", null)
        );
    }

    private ConsentStatusInfo sendConsentMutation(
        String path,
        String apiBaseUrl,
        String bearerToken,
        String consentType,
        String consentVersion,
        String deviceId,
        boolean fullBodyStorageConsented,
        boolean defaultSmsRoleGranted,
        boolean receiveSmsGranted
    ) throws ApiException {
        String cType = (consentType == null || consentType.trim().isEmpty()) ? "sms_processing" : consentType.trim();
        String cVer = (consentVersion == null || consentVersion.trim().isEmpty()) ? "v1.0" : consentVersion.trim();

        Map<String, Object> meta = new LinkedHashMap<>();
        meta.put("source", "android_app");
        meta.put("full_body_storage_opted_in", fullBodyStorageConsented);
        meta.put("default_sms_role_granted", defaultSmsRoleGranted);
        meta.put("receive_sms_granted", receiveSmsGranted);

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("consent_type", cType);
        body.put("consent_version", cVer);
        if (deviceId != null && !deviceId.trim().isEmpty()) {
            body.put("device_id", deviceId.trim());
        }
        body.put("metadata", meta);

        Map<String, Object> res = executeJson("POST", apiBaseUrl, path, bearerToken, body);
        return new ConsentStatusInfo(
            SimpleJsonCodec.optString(res, "consent_type", cType),
            SimpleJsonCodec.optBoolean(res, "granted", false),
            SimpleJsonCodec.optString(res, "consent_version", cVer),
            SimpleJsonCodec.optString(res, "device_id", null)
        );
    }

    private static RegisteredDeviceInfo parseDeviceJson(Map<String, Object> obj) throws ApiException {
        String id = SimpleJsonCodec.optString(obj, "id", "").trim();
        if (id.isEmpty()) {
            throw new ApiException(502, "invalid_response", "Device payload missing id.", false);
        }
        return new RegisteredDeviceInfo(
            id,
            SimpleJsonCodec.optString(obj, "device_name", "Android Device"),
            SimpleJsonCodec.optString(obj, "platform", "android"),
            SimpleJsonCodec.optBoolean(obj, "is_active", false),
            SimpleJsonCodec.optString(obj, "last_seen_at", null)
        );
    }

    private Map<String, Object> executeJson(
        String method,
        String apiBaseUrl,
        String path,
        String bearerToken,
        Map<String, Object> body
    ) throws ApiException {
        if (bearerToken == null || bearerToken.trim().isEmpty()) {
            throw new ApiException(401, "missing_token", "Authenticated session token is required.", false);
        }
        String base = validateAndNormalizeBaseUrl(apiBaseUrl);
        String targetUrl = base + path;

        Map<String, String> headers = new HashMap<>();
        headers.put("Authorization", "Bearer " + bearerToken.trim());
        headers.put("Accept", "application/json");
        if (body != null) {
            headers.put("Content-Type", "application/json; charset=utf-8");
        }

        String rawBody = body == null ? null : SimpleJsonCodec.encodeObject(body);
        ApiException lastRetryable = null;

        for (int attempt = 0; attempt <= MAX_RETRIES; attempt++) {
            try {
                HttpResponseData response = transport.execute(method, targetUrl, headers, rawBody, timeoutMs);
                if (response.statusCode >= 200 && response.statusCode < 300) {
                    if (response.body.trim().isEmpty()) {
                        return new LinkedHashMap<>();
                    }
                    try {
                        return SimpleJsonCodec.parseObject(response.body);
                    } catch (IllegalArgumentException parseEx) {
                        throw new ApiException(502, "invalid_json", "Invalid JSON returned by server.", false);
                    }
                }

                String errorCode = "http_" + response.statusCode;
                String detail = "Server returned HTTP " + response.statusCode;
                try {
                    Map<String, Object> errJson = SimpleJsonCodec.parseObject(response.body);
                    errorCode = SimpleJsonCodec.optString(errJson, "error_code", errorCode);
                    String parsedMsg = SimpleJsonCodec.optString(
                        errJson,
                        "message",
                        SimpleJsonCodec.optString(errJson, "detail", "")
                    );
                    if (parsedMsg != null && !parsedMsg.trim().isEmpty()) {
                        detail = parsedMsg;
                    }
                } catch (IllegalArgumentException ignored) {
                    // Non-JSON error body
                }

                boolean isAuthError = response.statusCode == 401;
                boolean retryable = response.statusCode == 429 || response.statusCode >= 500;
                ApiException apiEx = new ApiException(response.statusCode, errorCode, detail, retryable);
                if (isAuthError || !retryable || attempt == MAX_RETRIES) {
                    throw apiEx;
                }
                lastRetryable = apiEx;
            } catch (IOException ioEx) {
                lastRetryable = new ApiException(
                    0,
                    "network_error",
                    "Unable to reach LoanShield backend (" + ioEx.getClass().getSimpleName() + ").",
                    true
                );
                if (attempt == MAX_RETRIES) {
                    throw lastRetryable;
                }
            }
        }
        throw lastRetryable != null
            ? lastRetryable
            : new ApiException(0, "network_error", "Network request failed.", true);
    }

    public static final class DefaultHttpTransport implements HttpTransport {
        @Override
        public HttpResponseData execute(
            String method,
            String urlStr,
            Map<String, String> headers,
            String jsonBody,
            int timeoutMs
        ) throws IOException {
            URL url = URI.create(urlStr).toURL();
            HttpURLConnection conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod(method);
            conn.setConnectTimeout(timeoutMs);
            conn.setReadTimeout(timeoutMs);
            conn.setInstanceFollowRedirects(false);

            for (Map.Entry<String, String> entry : headers.entrySet()) {
                conn.setRequestProperty(entry.getKey(), entry.getValue());
            }

            if (jsonBody != null) {
                conn.setDoOutput(true);
                byte[] bytes = jsonBody.getBytes(StandardCharsets.UTF_8);
                try (OutputStream os = conn.getOutputStream()) {
                    os.write(bytes);
                }
            }

            int code = conn.getResponseCode();
            InputStream stream = code >= 400 ? conn.getErrorStream() : conn.getInputStream();
            String bodyText = "";
            if (stream != null) {
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                    StringBuilder sb = new StringBuilder();
                    String line;
                    while ((line = reader.readLine()) != null) {
                        sb.append(line);
                    }
                    bodyText = sb.toString();
                }
            }
            conn.disconnect();
            return new HttpResponseData(code, bodyText);
        }
    }
}
