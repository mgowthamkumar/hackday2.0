package ai.loanshield.app.sms;

import static org.junit.Assert.*;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.Test;

/**
 * Phase 3 isolated unit tests for DeviceSyncApiClient and DeviceRegistrationStateStore:
 * session verification, 401 expiry, logout, device registration (201 + 409 fallback),
 * heartbeat & revocation, consent grant/revoke/status, retry behavior, HTTPS enforcement,
 * and cross-user state isolation.
 */
public class Phase3DeviceSyncTest {

    private static final class RecordedRequest {
        final String method;
        final String url;
        final Map<String, String> headers;
        final String body;

        RecordedRequest(String method, String url, Map<String, String> headers, String body) {
            this.method = method;
            this.url = url;
            this.headers = headers;
            this.body = body;
        }
    }

    @Test
    public void testHttpsEnforcementRejectsRemotePlaintextHttp() throws Exception {
        assertEquals(
            "https://api.loanshield.app",
            DeviceSyncApiClient.validateAndNormalizeBaseUrl("https://api.loanshield.app/")
        );
        assertEquals(
            "http://10.0.2.2:8000",
            DeviceSyncApiClient.validateAndNormalizeBaseUrl("http://10.0.2.2:8000")
        );
        try {
            DeviceSyncApiClient.validateAndNormalizeBaseUrl("http://api.loanshield.app");
            fail("Expected remote HTTP URL to be rejected");
        } catch (DeviceSyncApiClient.ApiException ex) {
            assertEquals("insecure_protocol", ex.errorCode);
        }
    }

    @Test
    public void testAuthVerifyRegisterDeviceHeartbeatConsentAndLogoutFlow() throws Exception {
        List<RecordedRequest> log = new ArrayList<>();
        DeviceSyncApiClient.HttpTransport mockTransport = (method, url, headers, body, timeoutMs) -> {
            log.add(new RecordedRequest(method, url, headers, body));
            if (url.endsWith("/api/v1/auth/verify")) {
                return new DeviceSyncApiClient.HttpResponseData(
                    200,
                    "{\"authenticated\":true,\"user_id\":\"11111111-1111-1111-1111-111111111111\",\"phone_number\":\"+919876543210\",\"account_status\":\"active\"}"
                );
            }
            if (url.endsWith("/api/v1/devices/register")) {
                return new DeviceSyncApiClient.HttpResponseData(
                    201,
                    "{\"id\":\"dev-uuid-1\",\"device_name\":\"Pixel 8\",\"platform\":\"android\",\"is_active\":true,\"last_seen_at\":\"2026-12-20T00:00:00Z\"}"
                );
            }
            if (url.endsWith("/api/v1/devices/dev-uuid-1") && "GET".equals(method)) {
                return new DeviceSyncApiClient.HttpResponseData(
                    200,
                    "{\"id\":\"dev-uuid-1\",\"device_name\":\"Pixel 8\",\"platform\":\"android\",\"is_active\":true,\"last_seen_at\":\"2026-12-20T00:01:00Z\"}"
                );
            }
            if (url.endsWith("/api/v1/consent/grant")) {
                return new DeviceSyncApiClient.HttpResponseData(
                    201,
                    "{\"id\":\"con-1\",\"consent_type\":\"sms_processing\",\"consent_version\":\"v1.0\",\"granted\":true,\"device_id\":\"dev-uuid-1\"}"
                );
            }
            if (url.endsWith("/api/v1/consent/revoke")) {
                return new DeviceSyncApiClient.HttpResponseData(
                    201,
                    "{\"id\":\"con-2\",\"consent_type\":\"sms_processing\",\"consent_version\":\"v1.0\",\"granted\":false,\"device_id\":\"dev-uuid-1\"}"
                );
            }
            if (url.contains("/api/v1/consent/status")) {
                return new DeviceSyncApiClient.HttpResponseData(
                    200,
                    "{\"consent_type\":\"sms_processing\",\"granted\":false,\"device_id\":\"dev-uuid-1\"}"
                );
            }
            if (url.endsWith("/api/v1/devices/dev-uuid-1") && "DELETE".equals(method)) {
                return new DeviceSyncApiClient.HttpResponseData(200, "{\"deleted\":true,\"device_id\":\"dev-uuid-1\"}");
            }
            if (url.endsWith("/api/v1/auth/logout")) {
                return new DeviceSyncApiClient.HttpResponseData(200, "{\"logged_out\":true,\"session_revoked\":true}");
            }
            return new DeviceSyncApiClient.HttpResponseData(404, "{\"detail\":\"not found\"}");
        };

        DeviceSyncApiClient client = new DeviceSyncApiClient(mockTransport, 5000);
        DeviceRegistrationStateStore state = new DeviceRegistrationStateStore(new DeviceRegistrationStateStore.InMemoryBackend());

        // 1. Auth verify & user binding
        DeviceSyncApiClient.VerifiedUserSession session =
            client.verifySession("https://api.loanshield.app", "supabase-jwt-token");
        assertEquals("11111111-1111-1111-1111-111111111111", session.userId);
        state.saveApiBaseUrl("https://api.loanshield.app");
        assertFalse(state.bindVerifiedUser(session.userId));

        // Never report connected prior to device registration
        assertEquals(DeviceRegistrationStateStore.ConnectionStatus.DISCONNECTED.name(), state.snapshot().get("connectionStatus"));

        // 2. Register device with SHA-256 install hash (no raw hardware ID or client user_id)
        String idHash = state.getOrCreateInstallIdentifierHash();
        assertTrue(idHash.matches("^[a-f0-9]{64}$"));
        DeviceSyncApiClient.RegisteredDeviceInfo dev =
            client.registerOrResolveDevice("https://api.loanshield.app", "supabase-jwt-token", "Pixel 8", idHash, "2.0.0");
        assertEquals("dev-uuid-1", dev.deviceId);
        state.saveRegisteredDevice(dev.deviceId, dev.deviceName, 1000L);

        // Verify device registration request never sends client user_id
        Map<String, Object> regPayload = SimpleJsonCodec.parseObject(log.get(1).body);
        assertFalse(regPayload.containsKey("user_id"));
        assertEquals("Bearer supabase-jwt-token", log.get(1).headers.get("Authorization"));

        // 3. Heartbeat & Grant/Revoke Consent
        DeviceSyncApiClient.RegisteredDeviceInfo hb =
            client.sendHeartbeat("https://api.loanshield.app", "supabase-jwt-token", dev.deviceId);
        assertTrue(hb.isActive);
        state.recordHeartbeatSuccess(2000L);

        DeviceSyncApiClient.ConsentStatusInfo granted =
            client.grantConsent("https://api.loanshield.app", "supabase-jwt-token", "sms_processing", "v1.0", dev.deviceId, false, false, true);
        assertTrue(granted.granted);
        state.setConsentFlags(true, false);
        assertFalse(state.isFullBodyStorageConsented());

        DeviceSyncApiClient.ConsentStatusInfo revoked =
            client.revokeConsent("https://api.loanshield.app", "supabase-jwt-token", "sms_processing", "v1.0", dev.deviceId);
        assertFalse(revoked.granted);
        state.setConsentFlags(false, false);

        DeviceSyncApiClient.ConsentStatusInfo fetchedStatus =
            client.getConsentStatus("https://api.loanshield.app", "supabase-jwt-token", "sms_processing", dev.deviceId);
        assertFalse(fetchedStatus.granted);

        // 4. Revoke device & Logout
        assertTrue(client.revokeDevice("https://api.loanshield.app", "supabase-jwt-token", dev.deviceId));
        assertTrue(client.logoutSession("https://api.loanshield.app", "supabase-jwt-token", "global"));
        state.clearDeviceAndConsentBinding();
        state.clearSessionOnLogout();
        assertEquals("", state.getUserId());
        assertEquals("", state.getDeviceId());
    }

    @Test
    public void test409DeviceConflictResolvesExistingAnd401DoesNotRetry() throws Exception {
        AtomicInteger callCount = new AtomicInteger(0);
        DeviceSyncApiClient.HttpTransport transport = (method, url, headers, body, timeoutMs) -> {
            callCount.incrementAndGet();
            if (url.endsWith("/api/v1/devices/register")) {
                return new DeviceSyncApiClient.HttpResponseData(409, "{\"error_code\":\"conflict\",\"message\":\"already exists\"}");
            }
            if (url.endsWith("/api/v1/devices?active_only=true")) {
                return new DeviceSyncApiClient.HttpResponseData(
                    200,
                    "{\"devices\":[{\"id\":\"existing-dev-9\",\"device_name\":\"Pixel 8\",\"platform\":\"android\",\"is_active\":true}],\"total\":1}"
                );
            }
            if (url.endsWith("/api/v1/auth/verify")) {
                return new DeviceSyncApiClient.HttpResponseData(401, "{\"error_code\":\"invalid_token\",\"message\":\"expired\"}");
            }
            return new DeviceSyncApiClient.HttpResponseData(500, "{\"detail\":\"err\"}");
        };

        DeviceSyncApiClient client = new DeviceSyncApiClient(transport, 5000);
        String hash = IncomingSmsRecord.sha256Hex("install-1");
        DeviceSyncApiClient.RegisteredDeviceInfo resolved =
            client.registerOrResolveDevice("https://api.loanshield.app", "tok", "Pixel 8", hash, "2.0.0");
        assertEquals("existing-dev-9", resolved.deviceId);

        int before401 = callCount.get();
        try {
            client.verifySession("https://api.loanshield.app", "expired-tok");
            fail("Expected 401 ApiException");
        } catch (DeviceSyncApiClient.ApiException ex) {
            assertTrue(ex.authExpired);
            assertEquals(401, ex.httpStatus);
        }
        assertEquals("401 must fail immediately without retries", before401 + 1, callCount.get());
    }

    @Test
    public void testTransientNetworkFailureRetriesAndCrossUserSwitchWipesOldBinding() throws Exception {
        AtomicInteger attempts = new AtomicInteger(0);
        DeviceSyncApiClient.HttpTransport flakyTransport = (method, url, headers, body, timeoutMs) -> {
            int n = attempts.incrementAndGet();
            if (n < 3) {
                throw new IOException("Simulated temporary socket reset");
            }
            return new DeviceSyncApiClient.HttpResponseData(
                200,
                "{\"id\":\"dev-1\",\"device_name\":\"Moto\",\"platform\":\"android\",\"is_active\":true}"
            );
        };

        DeviceSyncApiClient client = new DeviceSyncApiClient(flakyTransport, 2000);
        DeviceSyncApiClient.RegisteredDeviceInfo hb =
            client.sendHeartbeat("https://api.loanshield.app", "tok", "dev-1");
        assertEquals("dev-1", hb.deviceId);
        assertEquals(3, attempts.get());

        // Cross-user isolation check on state store
        DeviceRegistrationStateStore state = new DeviceRegistrationStateStore(new DeviceRegistrationStateStore.InMemoryBackend());
        state.bindVerifiedUser("user-A");
        state.saveRegisteredDevice("dev-A", "Pixel A", 100L);
        state.setConsentFlags(true, true);

        boolean switched = state.bindVerifiedUser("user-B");
        assertTrue(switched);
        assertEquals("user-B", state.getUserId());
        assertEquals("", state.getDeviceId());
        assertFalse(state.isSmsProcessingConsented());
        assertFalse(state.isFullBodyStorageConsented());
        assertEquals(DeviceRegistrationStateStore.ConnectionStatus.DISCONNECTED, state.getConnectionStatus());
    }
}
