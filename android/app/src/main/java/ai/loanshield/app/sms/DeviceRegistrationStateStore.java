package ai.loanshield.app.sms;

import android.content.Context;
import android.content.SharedPreferences;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;

/**
 * Manages non-secret Android device registration, consent flags, and synchronization status.
 *
 * Security invariants:
 * - Bearer JWT tokens are NEVER persisted in plaintext SharedPreferences.
 * - Uses an app-install UUID hashed locally with SHA-256 (never hardware IMEI).
 * - Enforces user isolation: logging in as a different user wipes the prior user's device binding.
 */
public final class DeviceRegistrationStateStore {

    public enum ConnectionStatus {
        DISCONNECTED,
        CONNECTED,
        AUTH_EXPIRED,
        SYNC_ERROR
    }

    public interface KeyValueBackend {
        String getString(String key, String defaultVal);
        boolean getBoolean(String key, boolean defaultVal);
        long getLong(String key, long defaultVal);
        void putString(String key, String val);
        void putBoolean(String key, boolean val);
        void putLong(String key, long val);
        void remove(String key);
    }

    private static final String PREFS_NAME = "loanshield_device_sync_state";
    private static final String KEY_INSTALL_ID = "install_id";
    private static final String KEY_USER_ID = "user_id";
    private static final String KEY_DEVICE_ID = "device_id";
    private static final String KEY_DEVICE_NAME = "device_name";
    private static final String KEY_API_BASE_URL = "api_base_url";
    private static final String KEY_CONSENT_SMS_PROC = "consent_sms_processing";
    private static final String KEY_CONSENT_SERVER_AI = "consent_server_ai_analysis";
    private static final String KEY_CONSENT_FULL_BODY = "consent_full_body";
    private static final String KEY_CONN_STATUS = "connection_status";
    private static final String KEY_LAST_HEARTBEAT_MS = "last_heartbeat_ms";
    private static final String KEY_LAST_SYNC_MS = "last_sync_ms";
    private static final String KEY_LAST_ERROR = "last_sync_error";

    private final KeyValueBackend backend;

    public DeviceRegistrationStateStore(Context context) {
        this(createPrefsBackend(context));
    }

    private static KeyValueBackend createPrefsBackend(Context context) {
        final SharedPreferences prefs =
            context.getApplicationContext().getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
        return new KeyValueBackend() {
            @Override
            public String getString(String key, String defaultVal) {
                return prefs.getString(key, defaultVal);
            }

            @Override
            public boolean getBoolean(String key, boolean defaultVal) {
                return prefs.getBoolean(key, defaultVal);
            }

            @Override
            public long getLong(String key, long defaultVal) {
                return prefs.getLong(key, defaultVal);
            }

            @Override
            public void putString(String key, String val) {
                prefs.edit().putString(key, val).apply();
            }

            @Override
            public void putBoolean(String key, boolean val) {
                prefs.edit().putBoolean(key, val).apply();
            }

            @Override
            public void putLong(String key, long val) {
                prefs.edit().putLong(key, val).apply();
            }

            @Override
            public void remove(String key) {
                prefs.edit().remove(key).apply();
            }
        };
    }

    public DeviceRegistrationStateStore(KeyValueBackend backend) {
        this.backend = backend;
    }

    public synchronized String getOrCreateInstallIdentifierHash() {
        String rawId = backend.getString(KEY_INSTALL_ID, null);
        if (rawId == null || rawId.trim().isEmpty()) {
            rawId = UUID.randomUUID().toString();
            backend.putString(KEY_INSTALL_ID, rawId);
        }
        return IncomingSmsRecord.sha256Hex("loanshield-install:" + rawId);
    }

    /**
     * Binds verified user identity cleanly. If a different user logs in, wipes previous
     * user's registered device_id, consent flags, and sync status.
     */
    public synchronized boolean bindVerifiedUser(String userId) {
        String cleanUser = userId == null ? "" : userId.trim();
        String existingUser = backend.getString(KEY_USER_ID, "");
        boolean switched = !existingUser.isEmpty() && !existingUser.equals(cleanUser);
        if (switched) {
            clearDeviceAndConsentBinding();
        }
        backend.putString(KEY_USER_ID, cleanUser);
        return switched;
    }

    public synchronized void saveRegisteredDevice(String deviceId, String deviceName, long nowMs) {
        backend.putString(KEY_DEVICE_ID, deviceId == null ? "" : deviceId.trim());
        backend.putString(KEY_DEVICE_NAME, deviceName == null ? "" : deviceName.trim());
        backend.putString(KEY_CONN_STATUS, ConnectionStatus.CONNECTED.name());
        backend.putLong(KEY_LAST_HEARTBEAT_MS, nowMs);
        backend.remove(KEY_LAST_ERROR);
    }

    public synchronized void saveApiBaseUrl(String baseUrl) {
        if (baseUrl == null || baseUrl.trim().isEmpty()) {
            backend.remove(KEY_API_BASE_URL);
        } else {
            backend.putString(KEY_API_BASE_URL, baseUrl.trim());
        }
    }

    public synchronized String getApiBaseUrl() {
        return backend.getString(KEY_API_BASE_URL, "");
    }

    public synchronized void setConsentFlags(boolean smsProcessing, boolean fullBodyStorage) {
        backend.putBoolean(KEY_CONSENT_SMS_PROC, smsProcessing);
        backend.putBoolean(KEY_CONSENT_FULL_BODY, smsProcessing && fullBodyStorage);
        if (!smsProcessing) {
            backend.putBoolean(KEY_CONSENT_SERVER_AI, false);
        }
    }

    public synchronized void setSeparatedConsentFlags(
        boolean smsProcessing,
        boolean serverAiAnalysis,
        boolean fullBodyStorage
    ) {
        backend.putBoolean(KEY_CONSENT_SMS_PROC, smsProcessing);
        backend.putBoolean(KEY_CONSENT_SERVER_AI, smsProcessing && serverAiAnalysis);
        backend.putBoolean(KEY_CONSENT_FULL_BODY, smsProcessing && fullBodyStorage);
    }

    public synchronized void recordHeartbeatSuccess(long nowMs) {
        backend.putString(KEY_CONN_STATUS, ConnectionStatus.CONNECTED.name());
        backend.putLong(KEY_LAST_HEARTBEAT_MS, nowMs);
        backend.remove(KEY_LAST_ERROR);
    }

    public synchronized void recordSyncSuccess(long nowMs) {
        backend.putString(KEY_CONN_STATUS, ConnectionStatus.CONNECTED.name());
        backend.putLong(KEY_LAST_SYNC_MS, nowMs);
        backend.putLong(KEY_LAST_HEARTBEAT_MS, nowMs);
        backend.remove(KEY_LAST_ERROR);
    }

    public synchronized void recordErrorStatus(ConnectionStatus status, String detail) {
        ConnectionStatus safe = status == null ? ConnectionStatus.SYNC_ERROR : status;
        backend.putString(KEY_CONN_STATUS, safe.name());
        backend.putString(KEY_LAST_ERROR, detail == null ? "" : detail.trim());
    }

    public synchronized void clearDeviceAndConsentBinding() {
        backend.remove(KEY_DEVICE_ID);
        backend.remove(KEY_DEVICE_NAME);
        backend.remove(KEY_CONSENT_SMS_PROC);
        backend.remove(KEY_CONSENT_SERVER_AI);
        backend.remove(KEY_CONSENT_FULL_BODY);
        backend.putString(KEY_CONN_STATUS, ConnectionStatus.DISCONNECTED.name());
        backend.putLong(KEY_LAST_HEARTBEAT_MS, 0L);
        backend.putLong(KEY_LAST_SYNC_MS, 0L);
        backend.remove(KEY_LAST_ERROR);
    }

    public synchronized void clearSessionOnLogout() {
        backend.remove(KEY_USER_ID);
        backend.putString(KEY_CONN_STATUS, ConnectionStatus.DISCONNECTED.name());
        backend.remove(KEY_LAST_ERROR);
    }

    public synchronized String getUserId() {
        return backend.getString(KEY_USER_ID, "");
    }

    public synchronized String getDeviceId() {
        return backend.getString(KEY_DEVICE_ID, "");
    }

    public synchronized String getDeviceName() {
        return backend.getString(KEY_DEVICE_NAME, "");
    }

    public synchronized boolean isSmsProcessingConsented() {
        return backend.getBoolean(KEY_CONSENT_SMS_PROC, false);
    }

    public synchronized boolean isServerAiAnalysisConsented() {
        return isSmsProcessingConsented() && backend.getBoolean(KEY_CONSENT_SERVER_AI, false);
    }

    public synchronized boolean isFullBodyStorageConsented() {
        return isSmsProcessingConsented() && backend.getBoolean(KEY_CONSENT_FULL_BODY, false);
    }

    public synchronized ConnectionStatus getConnectionStatus() {
        String raw = backend.getString(KEY_CONN_STATUS, ConnectionStatus.DISCONNECTED.name());
        try {
            return ConnectionStatus.valueOf(raw);
        } catch (IllegalArgumentException e) {
            return ConnectionStatus.DISCONNECTED;
        }
    }

    public synchronized Map<String, Object> snapshot() {
        Map<String, Object> out = new HashMap<>();
        String deviceId = getDeviceId();
        ConnectionStatus status = getConnectionStatus();
        // Never report CONNECTED unless a device is actually registered
        if (deviceId.isEmpty() && status == ConnectionStatus.CONNECTED) {
            status = ConnectionStatus.DISCONNECTED;
        }
        out.put("userId", getUserId());
        out.put("deviceId", deviceId);
        out.put("deviceName", getDeviceName());
        out.put("apiBaseUrl", getApiBaseUrl());
        out.put("smsProcessingConsented", isSmsProcessingConsented());
        out.put("serverAiAnalysisConsented", isServerAiAnalysisConsented());
        out.put("fullBodyStorageConsented", isFullBodyStorageConsented());
        out.put("connectionStatus", status.name());
        out.put("lastHeartbeatAtMs", backend.getLong(KEY_LAST_HEARTBEAT_MS, 0L));
        out.put("lastSyncAtMs", backend.getLong(KEY_LAST_SYNC_MS, 0L));
        out.put("lastSyncError", backend.getString(KEY_LAST_ERROR, ""));
        return out;
    }

    public static final class InMemoryBackend implements KeyValueBackend {
        private final Map<String, Object> map = new HashMap<>();

        @Override
        public String getString(String key, String defaultVal) {
            Object v = map.get(key);
            return v instanceof String ? (String) v : defaultVal;
        }

        @Override
        public boolean getBoolean(String key, boolean defaultVal) {
            Object v = map.get(key);
            return v instanceof Boolean ? (Boolean) v : defaultVal;
        }

        @Override
        public long getLong(String key, long defaultVal) {
            Object v = map.get(key);
            return v instanceof Long ? (Long) v : defaultVal;
        }

        @Override
        public void putString(String key, String val) {
            map.put(key, val);
        }

        @Override
        public void putBoolean(String key, boolean val) {
            map.put(key, val);
        }

        @Override
        public void putLong(String key, long val) {
            map.put(key, val);
        }

        @Override
        public void remove(String key) {
            map.remove(key);
        }
    }
}
