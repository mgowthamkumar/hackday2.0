package ai.loanshield.app.sms;

import android.Manifest;
import android.content.ContentResolver;
import android.content.Context;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.provider.Telephony;
import androidx.core.content.ContextCompat;
import java.util.HashMap;
import java.util.Map;

/**
 * Consent-gated, paginated historical SMS inbox synchronizer using Android's official
 * {@link Telephony.Sms.Inbox#CONTENT_URI} content provider.
 *
 * Compatibility & privacy invariants:
 * - Reads only SMS records present in the Android system SMS database (Google Messages'
 *   private RCS/app database is NOT directly accessible and is never claimed to be).
 * - Requires BOTH runtime READ_SMS permission AND explicit smsProcessingConsented == true.
 * - Never deletes, blocks, or modifies any SMS on the user's device.
 * - Never logs raw SMS bodies, sender phone numbers, or OTP codes.
 * - Uses deterministic client_message_id + persistent per-user checkpoint cursor so
 *   re-runs and interrupted syncs resume chronologically without duplicate uploads.
 */
public final class HistoricalSmsSyncManager {

    public static final String READ_SMS_RATIONALE =
        "LoanShield AI requests read-only access to your SMS inbox strictly after you enable "
            + "Historical SMS Sync, so existing messages can be checked for loan scams and spam. "
            + "Messages are never deleted or modified on your phone.";

    private static final String PREFS_NAME = "loanshield_historical_sms_cursor_v1";
    private static final String KEY_USER_ID = "user_id";
    private static final String KEY_LAST_TS_MS = "last_ts_ms";
    private static final String KEY_LAST_SMS_ID = "last_sms_id";
    private static final String KEY_TOTAL_ENQUEUED = "total_enqueued";
    private static final String KEY_TOTAL_SKIPPED = "total_skipped";
    private static final String KEY_LAST_RUN_AT_MS = "last_run_at_ms";
    private static final String KEY_LAST_ERROR = "last_error";

    public static final int DEFAULT_BATCH_SIZE = 50;
    public static final int MAX_BATCH_SIZE = 100;

    public static final class HistoricalSyncBatchResult {
        public final boolean permissionGranted;
        public final boolean consentGranted;
        public final int scannedCount;
        public final int enqueuedCount;
        public final int duplicateSkippedCount;
        public final boolean hasMore;
        public final long lastSyncedTimestampMs;
        public final long lastSyncedSmsId;
        public final int totalHistoricalEnqueued;
        public final String error;

        public HistoricalSyncBatchResult(
            boolean permissionGranted,
            boolean consentGranted,
            int scannedCount,
            int enqueuedCount,
            int duplicateSkippedCount,
            boolean hasMore,
            long lastSyncedTimestampMs,
            long lastSyncedSmsId,
            int totalHistoricalEnqueued,
            String error
        ) {
            this.permissionGranted = permissionGranted;
            this.consentGranted = consentGranted;
            this.scannedCount = scannedCount;
            this.enqueuedCount = enqueuedCount;
            this.duplicateSkippedCount = duplicateSkippedCount;
            this.hasMore = hasMore;
            this.lastSyncedTimestampMs = lastSyncedTimestampMs;
            this.lastSyncedSmsId = lastSyncedSmsId;
            this.totalHistoricalEnqueued = totalHistoricalEnqueued;
            this.error = error;
        }
    }

    private final Context appContext;
    private final SharedPreferences prefs;

    public HistoricalSmsSyncManager(Context context) {
        this.appContext = context.getApplicationContext();
        this.prefs = this.appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE);
    }

    public static boolean hasReadSmsPermission(Context context) {
        if (context == null) {
            return false;
        }
        return ContextCompat.checkSelfPermission(context, Manifest.permission.READ_SMS)
            == PackageManager.PERMISSION_GRANTED;
    }

    public synchronized void clearCheckpoint() {
        prefs.edit().clear().apply();
    }

    public synchronized void ensureUserScope(String userId) {
        String cleanUser = userId == null ? "" : userId.trim();
        String boundUser = prefs.getString(KEY_USER_ID, "");
        if (!cleanUser.equals(boundUser)) {
            prefs.edit().clear().putString(KEY_USER_ID, cleanUser).apply();
        }
    }

    public synchronized Map<String, Object> snapshot(String userId) {
        ensureUserScope(userId);
        Map<String, Object> out = new HashMap<>();
        out.put("hasReadSmsPermission", hasReadSmsPermission(appContext));
        out.put("lastSyncedTimestampMs", prefs.getLong(KEY_LAST_TS_MS, 0L));
        out.put("lastSyncedSmsId", prefs.getLong(KEY_LAST_SMS_ID, 0L));
        out.put("totalHistoricalEnqueued", prefs.getInt(KEY_TOTAL_ENQUEUED, 0));
        out.put("totalHistoricalSkipped", prefs.getInt(KEY_TOTAL_SKIPPED, 0));
        out.put("lastRunAtMs", prefs.getLong(KEY_LAST_RUN_AT_MS, 0L));
        out.put("lastSyncError", prefs.getString(KEY_LAST_ERROR, null));
        out.put("readSmsRationale", READ_SMS_RATIONALE);
        return out;
    }

    /**
     * Reads up to {@code batchSize} chronological inbox SMS rows after the saved checkpoint
     * and enqueues them idempotently into {@link PendingSmsSyncStore}.
     */
    public synchronized HistoricalSyncBatchResult enqueueNextBatch(
        SmsConsentConfig consent,
        boolean serverAiAnalysisConsented,
        PendingSmsSyncStore pendingStore,
        int batchSize
    ) {
        if (consent == null || !consent.canProcessIncomingSms() || consent.userId == null || consent.userId.isEmpty()) {
            return new HistoricalSyncBatchResult(
                hasReadSmsPermission(appContext),
                false,
                0,
                0,
                0,
                false,
                0L,
                0L,
                0,
                "Explicit SMS processing consent is required before reading inbox history."
            );
        }

        ensureUserScope(consent.userId);
        boolean permGranted = hasReadSmsPermission(appContext);
        if (!permGranted) {
            recordError("READ_SMS permission has not been granted.");
            return new HistoricalSyncBatchResult(
                false,
                true,
                0,
                0,
                0,
                false,
                prefs.getLong(KEY_LAST_TS_MS, 0L),
                prefs.getLong(KEY_LAST_SMS_ID, 0L),
                prefs.getInt(KEY_TOTAL_ENQUEUED, 0),
                "READ_SMS permission has not been granted."
            );
        }

        int safeLimit = Math.max(1, Math.min(MAX_BATCH_SIZE, batchSize <= 0 ? DEFAULT_BATCH_SIZE : batchSize));
        long cursorTs = prefs.getLong(KEY_LAST_TS_MS, 0L);
        long cursorId = prefs.getLong(KEY_LAST_SMS_ID, 0L);
        int totalEnqueued = prefs.getInt(KEY_TOTAL_ENQUEUED, 0);
        int totalSkipped = prefs.getInt(KEY_TOTAL_SKIPPED, 0);

        String[] projection = new String[] {
            Telephony.Sms.Inbox._ID,
            Telephony.Sms.Inbox.ADDRESS,
            Telephony.Sms.Inbox.BODY,
            Telephony.Sms.Inbox.DATE,
        };
        String selection = "(" + Telephony.Sms.Inbox.DATE + " > ?) OR ("
            + Telephony.Sms.Inbox.DATE + " = ? AND " + Telephony.Sms.Inbox._ID + " > ?)";
        String[] selectionArgs = new String[] {
            String.valueOf(cursorTs),
            String.valueOf(cursorTs),
            String.valueOf(cursorId),
        };
        String sortOrder = Telephony.Sms.Inbox.DATE + " ASC, " + Telephony.Sms.Inbox._ID + " ASC";

        int scanned = 0;
        int enqueued = 0;
        int skipped = 0;
        boolean hasMore = false;
        long maxTs = cursorTs;
        long maxId = cursorId;

        boolean retainBodyTemporarily = serverAiAnalysisConsented || consent.fullBodyStorageConsented;
        ContentResolver resolver = appContext.getContentResolver();

        try (Cursor cursor = resolver.query(
            Telephony.Sms.Inbox.CONTENT_URI,
            projection,
            selection,
            selectionArgs,
            sortOrder
        )) {
            if (cursor == null) {
                recordError("Android SMS content provider returned null cursor.");
                return new HistoricalSyncBatchResult(
                    true,
                    true,
                    0,
                    0,
                    0,
                    false,
                    cursorTs,
                    cursorId,
                    totalEnqueued,
                    "Unable to query Android SMS inbox."
                );
            }

            while (cursor.moveToNext()) {
                if (scanned >= safeLimit) {
                    hasMore = true;
                    break;
                }
                scanned++;

                long smsId = cursor.getLong(0);
                String rawSender = cursor.getString(1);
                String rawBody = cursor.getString(2);
                long dateMs = cursor.getLong(3);

                maxTs = dateMs;
                maxId = smsId;

                String safeBody = rawBody == null ? "" : rawBody.trim();
                if (safeBody.isEmpty()) {
                    skipped++;
                    continue;
                }
                if (safeBody.length() > SmsMultipartAssembler.MAX_SMS_CHARS) {
                    safeBody = safeBody.substring(0, SmsMultipartAssembler.MAX_SMS_CHARS);
                }

                boolean unknownSender = rawSender == null || rawSender.trim().isEmpty();
                String normalizedSender = unknownSender
                    ? SmsMultipartAssembler.UNKNOWN_SENDER_LABEL
                    : rawSender.trim();
                String senderHash = IncomingSmsRecord.sha256Hex(normalizedSender.toLowerCase());
                String clientMessageId = "hist-" + IncomingSmsRecord.sha256Hex(
                    consent.userId + "|" + smsId + "|" + dateMs + "|" + senderHash
                ).substring(0, 24);

                IncomingSmsRecord record = new IncomingSmsRecord(
                    clientMessageId,
                    consent.userId,
                    consent.deviceId,
                    normalizedSender,
                    senderHash,
                    unknownSender,
                    safeBody,
                    dateMs > 0L ? dateMs : System.currentTimeMillis(),
                    1,
                    IncomingSmsRecord.Classification.PENDING_ANALYSIS,
                    0,
                    "",
                    "pending",
                    IncomingSmsRecord.FilteringStatus.PENDING_ANALYSIS,
                    false
                );

                boolean added = pendingStore.enqueueIfConsented(record, consent, retainBodyTemporarily);
                if (added) {
                    enqueued++;
                } else {
                    skipped++;
                }
            }
        } catch (SecurityException secEx) {
            recordError("READ_SMS access denied by Android OS.");
            return new HistoricalSyncBatchResult(
                false,
                true,
                scanned,
                enqueued,
                skipped,
                false,
                maxTs,
                maxId,
                totalEnqueued + enqueued,
                "READ_SMS access denied by Android OS."
            );
        } catch (RuntimeException ex) {
            recordError("Historical SMS read failed (" + ex.getClass().getSimpleName() + ").");
            return new HistoricalSyncBatchResult(
                true,
                true,
                scanned,
                enqueued,
                skipped,
                false,
                maxTs,
                maxId,
                totalEnqueued + enqueued,
                "Historical SMS read failed (" + ex.getClass().getSimpleName() + ")."
            );
        }

        int newTotalEnqueued = totalEnqueued + enqueued;
        int newTotalSkipped = totalSkipped + skipped;
        prefs.edit()
            .putString(KEY_USER_ID, consent.userId)
            .putLong(KEY_LAST_TS_MS, maxTs)
            .putLong(KEY_LAST_SMS_ID, maxId)
            .putInt(KEY_TOTAL_ENQUEUED, newTotalEnqueued)
            .putInt(KEY_TOTAL_SKIPPED, newTotalSkipped)
            .putLong(KEY_LAST_RUN_AT_MS, System.currentTimeMillis())
            .remove(KEY_LAST_ERROR)
            .apply();

        return new HistoricalSyncBatchResult(
            true,
            true,
            scanned,
            enqueued,
            skipped,
            hasMore,
            maxTs,
            maxId,
            newTotalEnqueued,
            null
        );
    }

    private void recordError(String message) {
        prefs.edit()
            .putString(KEY_LAST_ERROR, message)
            .putLong(KEY_LAST_RUN_AT_MS, System.currentTimeMillis())
            .apply();
    }
}
