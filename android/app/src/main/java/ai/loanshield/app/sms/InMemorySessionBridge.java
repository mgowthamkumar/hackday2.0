package ai.loanshield.app.sms;

/**
 * Volatile process-memory holder for the authenticated user's Bearer JWT token.
 *
 * Security invariants:
 * - Never writes tokens to SharedPreferences, SQLite, files, or Logcat.
 * - Cleared immediately on logout, user switch, HTTP 401 expiry, or plugin destruction.
 * - On cold boot (process restart before sign-in), getActiveToken() returns null so
 *   background receivers retain queued SMS locally rather than persisting secrets on disk.
 */
public final class InMemorySessionBridge {

    private static volatile String activeToken = null;
    private static volatile String activeUserId = null;

    private InMemorySessionBridge() {}

    public static synchronized void setSession(String userId, String bearerToken) {
        String cleanToken = bearerToken == null ? "" : bearerToken.trim();
        String cleanUser = userId == null ? "" : userId.trim();
        if (cleanToken.isEmpty() || cleanUser.isEmpty()) {
            clear();
            return;
        }
        activeUserId = cleanUser;
        activeToken = cleanToken;
    }

    public static synchronized String getActiveToken(String expectedUserId) {
        if (activeToken == null || activeToken.isEmpty() || activeUserId == null) {
            return null;
        }
        String cleanExpected = expectedUserId == null ? "" : expectedUserId.trim();
        if (cleanExpected.isEmpty() || !activeUserId.equals(cleanExpected)) {
            return null;
        }
        return activeToken;
    }

    public static synchronized boolean hasActiveSession(String expectedUserId) {
        return getActiveToken(expectedUserId) != null;
    }

    public static synchronized void clear() {
        activeToken = null;
        activeUserId = null;
    }
}
