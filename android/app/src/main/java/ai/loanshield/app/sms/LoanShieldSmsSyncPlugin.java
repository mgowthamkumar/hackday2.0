package ai.loanshield.app.sms;

import android.Manifest;
import android.content.Intent;
import android.os.Build;
import androidx.activity.result.ActivityResult;
import com.getcapacitor.JSObject;
import com.getcapacitor.PermissionState;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.ActivityCallback;
import com.getcapacitor.annotation.CapacitorPlugin;
import com.getcapacitor.annotation.Permission;
import com.getcapacitor.annotation.PermissionCallback;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Capacitor plugin providing authenticated Android device registration, consent synchronization,
 * heartbeat probing, and runtime permission/Default SMS Role status inspection.
 *
 * Security invariants:
 * - Bearer JWT tokens reside strictly in volatile memory (never written to disk or Logcat).
 * - Automatic 401 token expiry wipes active session credentials cleanly.
 * - Cross-user switches wipe previous user's offline SMS queue and device binding.
 */
@CapacitorPlugin(
    name = "LoanShieldSmsSync",
    permissions = {
        @Permission(strings = { Manifest.permission.RECEIVE_SMS }, alias = "sms"),
        @Permission(strings = { Manifest.permission.READ_SMS }, alias = "read_sms")
    }
)
public class LoanShieldSmsSyncPlugin extends Plugin {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final DeviceSyncApiClient apiClient = new DeviceSyncApiClient();
    private final RealMessagesSyncClient realMessagesClient = new RealMessagesSyncClient();
    private DeviceRegistrationStateStore stateStore;
    private PendingSmsSyncStore pendingStore;
    private HistoricalSmsSyncManager historicalSyncManager;

    // Volatile in-memory JWT Bearer token only — never written to SharedPreferences or logs.
    private volatile String activeBearerToken = null;

    @Override
    public void load() {
        super.load();
        stateStore = new DeviceRegistrationStateStore(getContext());
        pendingStore = new PendingSmsSyncStore(getContext());
        historicalSyncManager = new HistoricalSmsSyncManager(getContext());
    }

    @Override
    protected void handleOnDestroy() {
        activeBearerToken = null;
        InMemorySessionBridge.clear();
        executor.shutdownNow();
        if (pendingStore != null) {
            pendingStore.close();
        }
        super.handleOnDestroy();
    }

    @PluginMethod
    public void setSessionCredentials(PluginCall call) {
        String apiBaseUrl = call.getString("apiBaseUrl", "");
        String bearerToken = call.getString("bearerToken", "");

        if (bearerToken == null || bearerToken.trim().isEmpty()) {
            call.reject("Authenticated Bearer token is required.", "missing_token");
            return;
        }
        try {
            String normalizedBase = DeviceSyncApiClient.validateAndNormalizeBaseUrl(apiBaseUrl);
            final String cleanToken = bearerToken.trim();
            executor.execute(() -> {
                try {
                    DeviceSyncApiClient.VerifiedUserSession verified =
                        apiClient.verifySession(normalizedBase, cleanToken);
                    activeBearerToken = cleanToken;
                    InMemorySessionBridge.setSession(verified.userId, cleanToken);
                    stateStore.saveApiBaseUrl(normalizedBase);
                    String previousUser = stateStore.getUserId();
                    boolean switched = stateStore.bindVerifiedUser(verified.userId);
                    if (switched && !previousUser.isEmpty() && pendingStore != null) {
                        pendingStore.wipeUserQueue(previousUser);
                    }
                    if (switched && historicalSyncManager != null) {
                        historicalSyncManager.clearCheckpoint();
                    }

                    JSObject res = new JSObject();
                    res.put("authenticated", true);
                    res.put("userId", verified.userId);
                    if (verified.phoneNumber != null) {
                        res.put("phoneNumber", verified.phoneNumber);
                    }
                    res.put("accountStatus", verified.accountStatus);
                    res.put("userSwitched", switched);
                    call.resolve(res);
                } catch (DeviceSyncApiClient.ApiException ex) {
                    handleApiError(call, ex);
                }
            });
        } catch (DeviceSyncApiClient.ApiException ex) {
            call.reject(ex.getMessage(), ex.errorCode);
        }
    }

    @PluginMethod
    public void clearSession(PluginCall call) {
        boolean logoutRemote = call.getBoolean("logoutRemote", true);
        boolean wipeQueue = call.getBoolean("wipePendingQueue", true);
        String scope = call.getString("scope", "global");

        final String tokenSnapshot = activeBearerToken;
        final String apiUrl = stateStore.getApiBaseUrl();
        final String userId = stateStore.getUserId();

        // Always wipe in-memory token and local session immediately
        activeBearerToken = null;
        InMemorySessionBridge.clear();
        if (wipeQueue && userId != null && !userId.isEmpty() && pendingStore != null) {
            pendingStore.wipeUserQueue(userId);
        }
        if (historicalSyncManager != null) {
            historicalSyncManager.clearCheckpoint();
        }
        stateStore.clearSessionOnLogout();

        if (!logoutRemote || tokenSnapshot == null || apiUrl == null || apiUrl.isEmpty()) {
            JSObject res = new JSObject();
            res.put("loggedOut", true);
            res.put("remoteRevoked", false);
            call.resolve(res);
            return;
        }

        executor.execute(() -> {
            boolean remoteRevoked = false;
            try {
                remoteRevoked = apiClient.logoutSession(apiUrl, tokenSnapshot, scope);
            } catch (DeviceSyncApiClient.ApiException ignored) {
                // Local credentials and queues remain cleared even if offline
            }
            JSObject res = new JSObject();
            res.put("loggedOut", true);
            res.put("remoteRevoked", remoteRevoked);
            call.resolve(res);
        });
    }

    @PluginMethod
    public void registerDevice(PluginCall call) {
        final String token = activeBearerToken;
        final String apiUrl = stateStore.getApiBaseUrl();
        if (token == null || token.isEmpty() || apiUrl.isEmpty()) {
            call.reject("Sign in and configure backend URL before registering device.", "auth_expired");
            return;
        }

        String requestedName = call.getString("deviceName", "");
        String defaultName = Build.MANUFACTURER + " " + Build.MODEL;
        final String deviceName = (requestedName == null || requestedName.trim().isEmpty())
            ? defaultName.trim()
            : requestedName.trim();
        final String appVersion = call.getString("appVersion", "2.0.0");
        final String idHash = stateStore.getOrCreateInstallIdentifierHash();

        executor.execute(() -> {
            try {
                DeviceSyncApiClient.RegisteredDeviceInfo info = apiClient.registerOrResolveDevice(
                    apiUrl,
                    token,
                    deviceName,
                    idHash,
                    appVersion
                );
                stateStore.saveRegisteredDevice(info.deviceId, info.deviceName, System.currentTimeMillis());

                JSObject res = new JSObject();
                res.put("deviceId", info.deviceId);
                res.put("deviceName", info.deviceName);
                res.put("platform", info.platform);
                res.put("isActive", info.isActive);
                res.put("connectionStatus", DeviceRegistrationStateStore.ConnectionStatus.CONNECTED.name());
                call.resolve(res);
            } catch (DeviceSyncApiClient.ApiException ex) {
                handleApiError(call, ex);
            }
        });
    }

    @PluginMethod
    public void sendHeartbeat(PluginCall call) {
        final String token = activeBearerToken;
        final String apiUrl = stateStore.getApiBaseUrl();
        final String deviceId = stateStore.getDeviceId();
        if (token == null || token.isEmpty()) {
            stateStore.recordErrorStatus(DeviceRegistrationStateStore.ConnectionStatus.AUTH_EXPIRED, "Session expired.");
            call.reject("Authentication session required.", "auth_expired");
            return;
        }
        if (deviceId == null || deviceId.isEmpty()) {
            call.reject("Device is not registered.", "device_not_registered");
            return;
        }

        executor.execute(() -> {
            try {
                DeviceSyncApiClient.RegisteredDeviceInfo info = apiClient.sendHeartbeat(apiUrl, token, deviceId);
                if (!info.isActive) {
                    stateStore.clearDeviceAndConsentBinding();
                    call.reject("Device has been deactivated.", "device_revoked");
                    return;
                }
                stateStore.recordHeartbeatSuccess(System.currentTimeMillis());
                JSObject res = toJsObject(stateStore.snapshot());
                call.resolve(res);
            } catch (DeviceSyncApiClient.ApiException ex) {
                handleApiError(call, ex);
            }
        });
    }

    @PluginMethod
    public void revokeDevice(PluginCall call) {
        final String token = activeBearerToken;
        final String apiUrl = stateStore.getApiBaseUrl();
        final String deviceId = stateStore.getDeviceId();
        final String userId = stateStore.getUserId();

        if (token == null || token.isEmpty() || deviceId == null || deviceId.isEmpty()) {
            stateStore.clearDeviceAndConsentBinding();
            JSObject res = new JSObject();
            res.put("revoked", true);
            call.resolve(res);
            return;
        }

        executor.execute(() -> {
            try {
                apiClient.revokeDevice(apiUrl, token, deviceId);
                stateStore.clearDeviceAndConsentBinding();
                if (userId != null && !userId.isEmpty() && pendingStore != null) {
                    pendingStore.wipeUserQueue(userId);
                }
                JSObject res = new JSObject();
                res.put("revoked", true);
                call.resolve(res);
            } catch (DeviceSyncApiClient.ApiException ex) {
                handleApiError(call, ex);
            }
        });
    }

    @PluginMethod
    public void grantConsent(PluginCall call) {
        mutateConsent(call, true);
    }

    @PluginMethod
    public void revokeConsent(PluginCall call) {
        mutateConsent(call, false);
    }

    @PluginMethod
    public void getConsentStatus(PluginCall call) {
        final String token = activeBearerToken;
        final String apiUrl = stateStore.getApiBaseUrl();
        final String consentType = call.getString("consentType", "sms_processing");
        final String deviceId = stateStore.getDeviceId();
        if (token == null || token.isEmpty() || apiUrl.isEmpty()) {
            call.reject("Authentication session required.", "auth_expired");
            return;
        }

        executor.execute(() -> {
            try {
                DeviceSyncApiClient.ConsentStatusInfo status =
                    apiClient.getConsentStatus(apiUrl, token, consentType, deviceId);
                if ("sms_processing".equals(consentType)) {
                    stateStore.setConsentFlags(status.granted, stateStore.isFullBodyStorageConsented());
                }
                JSObject res = new JSObject();
                res.put("consentType", status.consentType);
                res.put("granted", status.granted);
                if (status.consentVersion != null) {
                    res.put("consentVersion", status.consentVersion);
                }
                if (status.deviceId != null) {
                    res.put("deviceId", status.deviceId);
                }
                call.resolve(res);
            } catch (DeviceSyncApiClient.ApiException ex) {
                handleApiError(call, ex);
            }
        });
    }

    @PluginMethod
    public void getPermissionAndRoleStatus(PluginCall call) {
        SmsConsentConfig config = SmsPermissionAndRoleHelper.buildRuntimeConfig(
            getContext(),
            stateStore.getUserId(),
            stateStore.getDeviceId(),
            stateStore.isSmsProcessingConsented(),
            stateStore.isFullBodyStorageConsented(),
            true
        );
        call.resolve(toJsObject(SmsPermissionAndRoleHelper.describePermissionAndRoleStatus(config)));
    }

    @PluginMethod
    public void getSyncStatus(PluginCall call) {
        Map<String, Object> snap = stateStore.snapshot();
        String userId = stateStore.getUserId();
        int pendingCount = (pendingStore != null && userId != null && !userId.isEmpty())
            ? pendingStore.listDuePendingForUser(userId, Long.MAX_VALUE, 500).size()
            : 0;
        snap.put("pendingQueueCount", pendingCount);
        snap.put("hasActiveToken", activeBearerToken != null && !activeBearerToken.isEmpty());
        call.resolve(toJsObject(snap));
    }

    @PluginMethod
    public void requestReceiveSmsPermission(PluginCall call) {
        if (getPermissionState("sms") == PermissionState.GRANTED) {
            getPermissionAndRoleStatus(call);
            return;
        }
        requestPermissionForAlias("sms", call, "receiveSmsPermissionCallback");
    }

    @PermissionCallback
    private void receiveSmsPermissionCallback(PluginCall call) {
        getPermissionAndRoleStatus(call);
    }

    @PluginMethod
    public void requestReadSmsPermission(PluginCall call) {
        if (getPermissionState("read_sms") == PermissionState.GRANTED) {
            call.resolve(toJsObject(historicalSyncManager.snapshot(stateStore.getUserId())));
            return;
        }
        requestPermissionForAlias("read_sms", call, "readSmsPermissionCallback");
    }

    @PermissionCallback
    private void readSmsPermissionCallback(PluginCall call) {
        call.resolve(toJsObject(historicalSyncManager.snapshot(stateStore.getUserId())));
    }

    @PluginMethod
    public void getHistoricalSyncStatus(PluginCall call) {
        String userId = stateStore.getUserId();
        Map<String, Object> snap = historicalSyncManager.snapshot(userId);
        int pendingCount = (pendingStore != null && userId != null && !userId.isEmpty())
            ? pendingStore.listDuePendingForUser(userId, Long.MAX_VALUE, 500).size()
            : 0;
        snap.put("pendingQueueCount", pendingCount);
        snap.put("smsProcessingConsented", stateStore.isSmsProcessingConsented());
        snap.put("serverAiAnalysisConsented", stateStore.isServerAiAnalysisConsented());
        call.resolve(toJsObject(snap));
    }

    @PluginMethod
    public void resetHistoricalSyncCheckpoint(PluginCall call) {
        historicalSyncManager.clearCheckpoint();
        JSObject out = new JSObject();
        out.put("reset", true);
        call.resolve(out);
    }

    @PluginMethod
    public void startHistoricalSmsSync(PluginCall call) {
        final String token = activeBearerToken;
        final String apiUrl = stateStore.getApiBaseUrl();
        final String userId = stateStore.getUserId();
        final String deviceId = stateStore.getDeviceId();
        final int batchSize = call.getInt("batchSize", HistoricalSmsSyncManager.DEFAULT_BATCH_SIZE);
        final String lang = call.getString("language", "en");

        if (token == null || token.isEmpty() || apiUrl.isEmpty()) {
            call.reject("Authentication session required.", "auth_expired");
            return;
        }
        if (deviceId == null || deviceId.isEmpty()) {
            call.reject("Device is not registered.", "device_not_registered");
            return;
        }
        if (!stateStore.isSmsProcessingConsented()) {
            call.reject("Enable SMS processing consent before starting historical sync.", "consent_required");
            return;
        }
        if (!HistoricalSmsSyncManager.hasReadSmsPermission(getContext())) {
            call.reject("READ_SMS permission is required for historical inbox sync.", "permission_required");
            return;
        }

        executor.execute(() -> {
            SmsConsentConfig consent = SmsPermissionAndRoleHelper.buildRuntimeConfig(
                getContext(),
                userId,
                deviceId,
                stateStore.isSmsProcessingConsented(),
                stateStore.isFullBodyStorageConsented(),
                true
            );
            boolean serverAi = stateStore.isServerAiAnalysisConsented();
            HistoricalSmsSyncManager.HistoricalSyncBatchResult readRes =
                historicalSyncManager.enqueueNextBatch(consent, serverAi, pendingStore, batchSize);

            long nowMs = System.currentTimeMillis();
            boolean online = SmsDeliveryCoordinator.isNetworkConnected(getContext());
            PendingSmsSyncWorker worker = new PendingSmsSyncWorker(getContext());
            PendingSmsSyncWorker.SyncRunSummary syncSummary = worker.drainPendingQueueToRealMessages(
                userId,
                deviceId,
                consent,
                serverAi,
                realMessagesClient,
                apiUrl,
                token,
                online,
                lang,
                nowMs
            );

            if (syncSummary.authExpired) {
                activeBearerToken = null;
                InMemorySessionBridge.clear();
                stateStore.recordErrorStatus(
                    DeviceRegistrationStateStore.ConnectionStatus.AUTH_EXPIRED,
                    "Session expired during historical SMS sync."
                );
            } else if (syncSummary.status == PendingSmsSyncWorker.RunStatus.COMPLETED
                && (syncSummary.syncedCount > 0 || syncSummary.duplicateSkippedCount > 0)) {
                stateStore.recordSyncSuccess(nowMs);
            } else if (!online || syncSummary.rescheduledCount > 0) {
                PendingSmsSyncWorker.scheduleBackgroundSync(getContext());
            }

            JSObject out = new JSObject();
            out.put("scannedCount", readRes.scannedCount);
            out.put("enqueuedCount", readRes.enqueuedCount);
            out.put("duplicateSkippedCount", readRes.duplicateSkippedCount + syncSummary.duplicateSkippedCount);
            out.put("syncedCount", syncSummary.syncedCount);
            out.put("rescheduledCount", syncSummary.rescheduledCount);
            out.put("hasMore", readRes.hasMore);
            out.put("lastSyncedTimestampMs", readRes.lastSyncedTimestampMs);
            out.put("totalHistoricalEnqueued", readRes.totalHistoricalEnqueued);
            out.put("syncStatus", syncSummary.status.name());
            out.put("authExpired", syncSummary.authExpired);
            if (readRes.error != null) {
                out.put("error", readRes.error);
            }
            call.resolve(out);
        });
    }

    @PluginMethod
    public void requestDefaultSmsRole(PluginCall call) {
        if (SmsPermissionAndRoleHelper.isDefaultSmsApp(getContext())) {
            getPermissionAndRoleStatus(call);
            return;
        }
        SmsDeliveryCoordinator.RoleEligibilityReport eligibility =
            SmsDeliveryCoordinator.verifyDefaultSmsRoleEligibility(getContext());
        if (!eligibility.eligibleForCompleteDefaultSmsRole) {
            call.reject(eligibility.reason, "role_deferred_incomplete_requirements");
            return;
        }
        Intent roleIntent = SmsPermissionAndRoleHelper.createRequestDefaultSmsRoleIntent(getContext());
        if (roleIntent == null) {
            call.reject("Default SMS role request is unavailable on this Android device.", "role_unavailable");
            return;
        }
        startActivityForResult(call, roleIntent, "defaultSmsRoleCallback");
    }

    @PluginMethod
    public void getDefaultSmsRoleEligibility(PluginCall call) {
        SmsDeliveryCoordinator.RoleEligibilityReport report =
            SmsDeliveryCoordinator.verifyDefaultSmsRoleEligibility(getContext());
        JSObject out = new JSObject();
        out.put("receiveSmsPermissionGranted", report.receiveSmsPermissionDeclaredOrGranted);
        out.put("hasSmsDeliverReceiver", report.hasSmsDeliverReceiver);
        out.put("hasMmsWapPushReceiver", report.hasMmsWapPushReceiver);
        out.put("hasSendToHandler", report.hasSendToHandler);
        out.put("hasRespondViaMessageService", report.hasRespondViaMessageService);
        out.put("mmsSupported", report.mmsSupported);
        out.put("smsComposerComplete", report.smsComposerComplete);
        out.put("eligibleForCompleteDefaultSmsRole", report.eligibleForCompleteDefaultSmsRole);
        out.put("currentlyDefaultSmsApp", report.currentlyDefaultSmsApp);
        out.put("defaultRoleRequestDeferred", report.defaultRoleRequestDeferred);
        out.put("reason", report.reason);
        call.resolve(out);
    }

    @PluginMethod
    public void getSeparatedConsent(PluginCall call) {
        final String token = activeBearerToken;
        final String apiUrl = stateStore.getApiBaseUrl();
        final String deviceId = stateStore.getDeviceId();
        if (token == null || token.isEmpty() || apiUrl.isEmpty()) {
            call.reject("Authentication session required.", "auth_expired");
            return;
        }
        executor.execute(() -> {
            try {
                RealMessagesSyncClient.SeparatedConsentState state = realMessagesClient.getSeparatedConsent(
                    apiUrl,
                    token,
                    deviceId.isEmpty() ? null : deviceId
                );
                stateStore.setSeparatedConsentFlags(
                    state.smsProcessingConsented,
                    state.serverAiAnalysisConsented,
                    state.fullSmsStorageConsented
                );
                if (!state.smsProcessingConsented) {
                    String uid = stateStore.getUserId();
                    if (uid != null && !uid.isEmpty() && pendingStore != null) {
                        pendingStore.wipeUserQueue(uid);
                    }
                }
                JSObject out = new JSObject();
                out.put("smsProcessingConsented", state.smsProcessingConsented);
                out.put("serverAiAnalysisConsented", state.serverAiAnalysisConsented);
                out.put("fullSmsStorageConsented", state.fullSmsStorageConsented);
                out.put("retentionDays", state.retentionDays);
                out.put("consentVersion", state.consentVersion);
                call.resolve(out);
            } catch (DeviceSyncApiClient.ApiException ex) {
                handleApiError(call, ex);
            }
        });
    }

    @PluginMethod
    public void updateSeparatedConsent(PluginCall call) {
        final String token = activeBearerToken;
        final String apiUrl = stateStore.getApiBaseUrl();
        final String deviceId = stateStore.getDeviceId();
        if (token == null || token.isEmpty() || apiUrl.isEmpty()) {
            call.reject("Authentication session required.", "auth_expired");
            return;
        }
        final boolean smsProc = Boolean.TRUE.equals(call.getBoolean("smsProcessingConsented", false));
        final boolean serverAi = smsProc && Boolean.TRUE.equals(call.getBoolean("serverAiAnalysisConsented", false));
        final boolean fullBody = smsProc && Boolean.TRUE.equals(call.getBoolean("fullSmsStorageConsented", false));
        final int retentionDays = call.getInt("retentionDays", 30);
        final boolean purgeOnRevoke = Boolean.TRUE.equals(call.getBoolean("purgeStoredBodiesOnRevoke", true));

        executor.execute(() -> {
            try {
                RealMessagesSyncClient.SeparatedConsentState state = realMessagesClient.updateSeparatedConsent(
                    apiUrl,
                    token,
                    deviceId.isEmpty() ? null : deviceId,
                    smsProc,
                    serverAi,
                    fullBody,
                    retentionDays,
                    purgeOnRevoke
                );
                stateStore.setSeparatedConsentFlags(
                    state.smsProcessingConsented,
                    state.serverAiAnalysisConsented,
                    state.fullSmsStorageConsented
                );
                if (!state.smsProcessingConsented) {
                    String uid = stateStore.getUserId();
                    if (uid != null && !uid.isEmpty() && pendingStore != null) {
                        pendingStore.wipeUserQueue(uid);
                    }
                    if (historicalSyncManager != null) {
                        historicalSyncManager.clearCheckpoint();
                    }
                    PendingSmsSyncWorker.cancelScheduledSync(getContext());
                }
                JSObject out = new JSObject();
                out.put("smsProcessingConsented", state.smsProcessingConsented);
                out.put("serverAiAnalysisConsented", state.serverAiAnalysisConsented);
                out.put("fullSmsStorageConsented", state.fullSmsStorageConsented);
                out.put("retentionDays", state.retentionDays);
                out.put("purgedEncryptedCount", state.purgedEncryptedCount);
                call.resolve(out);
            } catch (DeviceSyncApiClient.ApiException ex) {
                handleApiError(call, ex);
            }
        });
    }

    @PluginMethod
    public void syncRealMessageStatus(PluginCall call) {
        final String token = activeBearerToken;
        final String apiUrl = stateStore.getApiBaseUrl();
        final String deviceId = stateStore.getDeviceId();
        if (token == null || token.isEmpty() || apiUrl.isEmpty()) {
            call.reject("Authentication session required.", "auth_expired");
            return;
        }
        if (deviceId == null || deviceId.isEmpty()) {
            call.reject("Device is not registered.", "device_not_registered");
            return;
        }
        executor.execute(() -> {
            try {
                SmsConsentConfig config = SmsPermissionAndRoleHelper.buildRuntimeConfig(
                    getContext(),
                    stateStore.getUserId(),
                    deviceId,
                    stateStore.isSmsProcessingConsented(),
                    stateStore.isFullBodyStorageConsented(),
                    true
                );
                long nowMs = System.currentTimeMillis();
                Map<String, Object> snap = stateStore.snapshot();
                long lastSync = snap.get("lastSyncAtMs") instanceof Long ? (Long) snap.get("lastSyncAtMs") : 0L;
                String lastErr = call.getString("lastSyncError", null);
                String lastErrCode = call.getString("lastSyncErrorCode", null);
                String conn = (lastErr != null && !lastErr.isEmpty()) ? "sync_error" : "connected";

                Map<String, Object> result = realMessagesClient.updateDeviceSyncStatus(
                    apiUrl,
                    token,
                    deviceId,
                    conn,
                    "active",
                    config.isDefaultSmsRoleHolder,
                    config.hasReceiveSmsPermission,
                    config.computeFilteringCapability().name(),
                    lastSync,
                    nowMs,
                    lastErr,
                    lastErrCode
                );
                stateStore.recordHeartbeatSuccess(nowMs);
                call.resolve(toJsObject(result));
            } catch (DeviceSyncApiClient.ApiException ex) {
                handleApiError(call, ex);
            }
        });
    }

    @PluginMethod
    public void syncPendingMessagesNow(PluginCall call) {
        final String token = activeBearerToken;
        final String apiUrl = stateStore.getApiBaseUrl();
        final String userId = stateStore.getUserId();
        final String deviceId = stateStore.getDeviceId();
        final String lang = call.getString("language", "en");

        if (token == null || token.isEmpty() || apiUrl.isEmpty()) {
            call.reject("Authentication session required.", "auth_expired");
            return;
        }
        if (deviceId == null || deviceId.isEmpty()) {
            call.reject("Device is not registered.", "device_not_registered");
            return;
        }
        executor.execute(() -> {
            SmsConsentConfig consent = SmsPermissionAndRoleHelper.buildRuntimeConfig(
                getContext(),
                userId,
                deviceId,
                stateStore.isSmsProcessingConsented(),
                stateStore.isFullBodyStorageConsented(),
                true
            );
            long nowMs = System.currentTimeMillis();
            PendingSmsSyncWorker worker = new PendingSmsSyncWorker(getContext());
            PendingSmsSyncWorker.SyncRunSummary summary = worker.drainPendingQueueToRealMessages(
                userId,
                deviceId,
                consent,
                stateStore.isServerAiAnalysisConsented(),
                realMessagesClient,
                apiUrl,
                token,
                SmsDeliveryCoordinator.isNetworkConnected(getContext()),
                lang,
                nowMs
            );
            if (summary.authExpired) {
                activeBearerToken = null;
                InMemorySessionBridge.clear();
                stateStore.recordErrorStatus(
                    DeviceRegistrationStateStore.ConnectionStatus.AUTH_EXPIRED,
                    "Session expired during Real Messages sync."
                );
            } else if (summary.status == PendingSmsSyncWorker.RunStatus.COMPLETED
                && (summary.syncedCount > 0 || summary.duplicateSkippedCount > 0)) {
                stateStore.recordSyncSuccess(nowMs);
            }
            JSObject out = new JSObject();
            out.put("status", summary.status.name());
            out.put("syncedCount", summary.syncedCount);
            out.put("duplicateSkippedCount", summary.duplicateSkippedCount);
            out.put("rescheduledCount", summary.rescheduledCount);
            out.put("exhaustedCount", summary.exhaustedCount);
            out.put("authExpired", summary.authExpired);
            call.resolve(out);
        });
    }

    @ActivityCallback
    private void defaultSmsRoleCallback(PluginCall call, ActivityResult ignoredResult) {
        getPermissionAndRoleStatus(call);
    }

    private void mutateConsent(PluginCall call, boolean grant) {
        final String token = activeBearerToken;
        final String apiUrl = stateStore.getApiBaseUrl();
        final String deviceId = stateStore.getDeviceId();
        if (token == null || token.isEmpty() || apiUrl.isEmpty()) {
            call.reject("Authentication session required.", "auth_expired");
            return;
        }
        final String consentType = call.getString("consentType", "sms_processing");
        final String consentVersion = call.getString("consentVersion", "v1.0");
        final boolean fullBodyOptIn = Boolean.TRUE.equals(call.getBoolean("fullBodyStorageConsented", false));

        executor.execute(() -> {
            try {
                DeviceSyncApiClient.ConsentStatusInfo resStatus;
                if (grant) {
                    resStatus = apiClient.grantConsent(
                        apiUrl,
                        token,
                        consentType,
                        consentVersion,
                        deviceId.isEmpty() ? null : deviceId,
                        fullBodyOptIn,
                        SmsPermissionAndRoleHelper.isDefaultSmsApp(getContext()),
                        SmsPermissionAndRoleHelper.hasReceiveSmsPermission(getContext())
                    );
                } else {
                    resStatus = apiClient.revokeConsent(
                        apiUrl,
                        token,
                        consentType,
                        consentVersion,
                        deviceId.isEmpty() ? null : deviceId
                    );
                    String userId = stateStore.getUserId();
                    if ("sms_processing".equals(consentType) && userId != null && !userId.isEmpty() && pendingStore != null) {
                        pendingStore.wipeUserQueue(userId);
                    }
                }
                if ("sms_processing".equals(consentType)) {
                    stateStore.setConsentFlags(resStatus.granted, grant && fullBodyOptIn);
                }
                JSObject out = new JSObject();
                out.put("consentType", resStatus.consentType);
                out.put("granted", resStatus.granted);
                out.put("consentVersion", resStatus.consentVersion);
                out.put("fullBodyStorageConsented", grant && fullBodyOptIn);
                call.resolve(out);
            } catch (DeviceSyncApiClient.ApiException ex) {
                handleApiError(call, ex);
            }
        });
    }

    private void handleApiError(PluginCall call, DeviceSyncApiClient.ApiException ex) {
        if (ex.authExpired) {
            activeBearerToken = null;
            InMemorySessionBridge.clear();
            stateStore.recordErrorStatus(DeviceRegistrationStateStore.ConnectionStatus.AUTH_EXPIRED, ex.getMessage());
        } else if (ex.httpStatus == 404 && "device_not_found".equals(ex.errorCode)) {
            stateStore.clearDeviceAndConsentBinding();
        } else {
            stateStore.recordErrorStatus(DeviceRegistrationStateStore.ConnectionStatus.SYNC_ERROR, ex.getMessage());
        }
        call.reject(ex.getMessage(), ex.errorCode);
    }

    private static JSObject toJsObject(Map<String, Object> source) {
        JSObject obj = new JSObject();
        for (Map.Entry<String, Object> entry : source.entrySet()) {
            obj.put(entry.getKey(), entry.getValue());
        }
        return obj;
    }
}
