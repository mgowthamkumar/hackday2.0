package ai.loanshield.app.sms;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteOpenHelper;
import java.util.ArrayList;
import java.util.List;

/**
 * Durable offline SQLite queue for pending SMS sync and local triage across network outages
 * and Android device restarts. Enforces strict per-user isolation and consent defaults.
 */
public final class PendingSmsSyncStore extends SQLiteOpenHelper {

    private static final String DATABASE_NAME = "loanshield_pending_sms_sync.db";
    private static final int DATABASE_VERSION = 1;
    private static final String TABLE_QUEUE = "pending_sms_queue";
    public static final long BASE_RETRY_BACKOFF_MS = 15_000L;

    public static final class QueuedSyncEntry {
        public final String clientMessageId;
        public final String userId;
        public final String deviceId;
        public final String senderHash;
        public final String optionalBody;
        public final String safePreview;
        public final long receivedAtMs;
        public final int partCount;
        public final String classification;
        public final int riskScore;
        public final String detectionReason;
        public final String modelVersion;
        public final String filteringStatus;
        public final boolean actuallyBlockedOnDevice;
        public final String syncState;
        public final int retryCount;
        public final long nextRetryAtMs;

        public QueuedSyncEntry(
            String clientMessageId,
            String userId,
            String deviceId,
            String senderHash,
            String optionalBody,
            String safePreview,
            long receivedAtMs,
            int partCount,
            String classification,
            int riskScore,
            String detectionReason,
            String modelVersion,
            String filteringStatus,
            boolean actuallyBlockedOnDevice,
            String syncState,
            int retryCount,
            long nextRetryAtMs
        ) {
            this.clientMessageId = clientMessageId;
            this.userId = userId;
            this.deviceId = deviceId;
            this.senderHash = senderHash;
            this.optionalBody = optionalBody;
            this.safePreview = safePreview;
            this.receivedAtMs = receivedAtMs;
            this.partCount = partCount;
            this.classification = classification;
            this.riskScore = riskScore;
            this.detectionReason = detectionReason;
            this.modelVersion = modelVersion;
            this.filteringStatus = filteringStatus;
            this.actuallyBlockedOnDevice = actuallyBlockedOnDevice;
            this.syncState = syncState;
            this.retryCount = retryCount;
            this.nextRetryAtMs = nextRetryAtMs;
        }
    }

    public PendingSmsSyncStore(Context context) {
        super(context.getApplicationContext(), DATABASE_NAME, null, DATABASE_VERSION);
    }

    @Override
    public void onCreate(SQLiteDatabase db) {
        db.execSQL(
            "CREATE TABLE IF NOT EXISTS " + TABLE_QUEUE + " ("
                + "client_message_id TEXT PRIMARY KEY, "
                + "user_id TEXT NOT NULL, "
                + "device_id TEXT NOT NULL, "
                + "sender_hash TEXT NOT NULL, "
                + "optional_body TEXT, "
                + "safe_preview TEXT, "
                + "received_at_ms INTEGER NOT NULL, "
                + "part_count INTEGER NOT NULL DEFAULT 1, "
                + "classification TEXT NOT NULL, "
                + "risk_score INTEGER NOT NULL DEFAULT 0, "
                + "detection_reason TEXT NOT NULL DEFAULT '', "
                + "model_version TEXT NOT NULL DEFAULT 'pending', "
                + "filtering_status TEXT NOT NULL, "
                + "actually_blocked INTEGER NOT NULL DEFAULT 0, "
                + "sync_state TEXT NOT NULL DEFAULT 'QUEUED', "
                + "retry_count INTEGER NOT NULL DEFAULT 0, "
                + "next_retry_at_ms INTEGER NOT NULL DEFAULT 0"
                + ")"
        );
        db.execSQL(
            "CREATE INDEX IF NOT EXISTS idx_pending_sms_user_state ON "
                + TABLE_QUEUE + " (user_id, sync_state, next_retry_at_ms)"
        );
    }

    @Override
    public void onUpgrade(SQLiteDatabase db, int oldVersion, int newVersion) {
        // Additive future migrations preserve user queue safely
    }

    /**
     * Enqueues a processed SMS idempotently. Never stores full body unless explicitly consented.
     *
     * @return true if newly queued; false if rejected (no consent) or already present (dedup).
     */
    public synchronized boolean enqueueIfConsented(IncomingSmsRecord record, SmsConsentConfig consent) {
        return enqueueIfConsented(record, consent, false);
    }

    /**
     * Enqueues a processed SMS idempotently. When {@code retainBodyUntilSynced} is true (e.g.,
     * user explicitly consented to transient server AI analysis without full permanent storage),
     * {@code optional_body} is held strictly until {@link #markSynced(String, String)} wipes it.
     */
    public synchronized boolean enqueueIfConsented(
        IncomingSmsRecord record,
        SmsConsentConfig consent,
        boolean retainBodyUntilSynced
    ) {
        if (record == null || consent == null || !consent.canProcessIncomingSms()) {
            return false;
        }
        if (!consent.userId.equals(record.userId)) {
            return false;
        }

        boolean keepBody = consent.fullBodyStorageConsented || retainBodyUntilSynced;
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put("client_message_id", record.clientMessageId);
        values.put("user_id", record.userId);
        values.put("device_id", record.deviceId);
        values.put("sender_hash", record.senderHash);
        // Full SMS content stays off persistent sync queue unless explicitly consented for storage or transient AI.
        values.put("optional_body", keepBody ? record.messageBody : null);
        values.put("safe_preview", record.buildSafePreview(consent.fullBodyStorageConsented));
        values.put("received_at_ms", record.receivedAtMs);
        values.put("part_count", record.partCount);
        values.put("classification", record.classification.name());
        values.put("risk_score", record.riskScore);
        values.put("detection_reason", record.detectionReason);
        values.put("model_version", record.modelVersion);
        values.put("filtering_status", record.filteringStatus.name());
        values.put("actually_blocked", record.actuallyBlockedOnDevice ? 1 : 0);
        values.put("sync_state", "QUEUED");
        values.put("retry_count", 0);
        values.put("next_retry_at_ms", 0L);

        long rowId = db.insertWithOnConflict(TABLE_QUEUE, null, values, SQLiteDatabase.CONFLICT_IGNORE);
        return rowId != -1L;
    }

    public synchronized List<QueuedSyncEntry> listDuePendingForUser(String userId, long nowMs, int limit) {
        List<QueuedSyncEntry> entries = new ArrayList<>();
        if (userId == null || userId.trim().isEmpty()) {
            return entries;
        }
        SQLiteDatabase db = getReadableDatabase();
        String sql = "SELECT client_message_id, user_id, device_id, sender_hash, optional_body, safe_preview, "
            + "received_at_ms, part_count, classification, risk_score, detection_reason, model_version, "
            + "filtering_status, actually_blocked, sync_state, retry_count, next_retry_at_ms "
            + "FROM " + TABLE_QUEUE + " "
            + "WHERE user_id = ? AND sync_state IN ('QUEUED', 'RETRY') AND next_retry_at_ms <= ? "
            + "ORDER BY received_at_ms ASC LIMIT ?";
        try (Cursor c = db.rawQuery(sql, new String[] { userId.trim(), String.valueOf(nowMs), String.valueOf(Math.max(1, limit)) })) {
            while (c.moveToNext()) {
                entries.add(
                    new QueuedSyncEntry(
                        c.getString(0),
                        c.getString(1),
                        c.getString(2),
                        c.getString(3),
                        c.isNull(4) ? null : c.getString(4),
                        c.isNull(5) ? null : c.getString(5),
                        c.getLong(6),
                        c.getInt(7),
                        c.getString(8),
                        c.getInt(9),
                        c.getString(10),
                        c.getString(11),
                        c.getString(12),
                        c.getInt(13) == 1,
                        c.getString(14),
                        c.getInt(15),
                        c.getLong(16)
                    )
                );
            }
        }
        return entries;
    }

    public synchronized void markSynced(String userId, String clientMessageId) {
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put("sync_state", "SYNCED");
        values.putNull("optional_body");
        db.update(
            TABLE_QUEUE,
            values,
            "user_id = ? AND client_message_id = ?",
            new String[] { userId, clientMessageId }
        );
    }

    public synchronized void scheduleRetry(String userId, String clientMessageId, long nowMs, int nextAttempt) {
        long delayMs = BASE_RETRY_BACKOFF_MS * Math.min(32L, 1L << Math.min(5, Math.max(0, nextAttempt - 1)));
        SQLiteDatabase db = getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put("sync_state", "RETRY");
        values.put("retry_count", nextAttempt);
        values.put("next_retry_at_ms", nowMs + delayMs);
        db.update(
            TABLE_QUEUE,
            values,
            "user_id = ? AND client_message_id = ?",
            new String[] { userId, clientMessageId }
        );
    }

    public synchronized void wipeUserQueue(String userId) {
        if (userId == null || userId.trim().isEmpty()) {
            return;
        }
        SQLiteDatabase db = getWritableDatabase();
        db.delete(TABLE_QUEUE, "user_id = ?", new String[] { userId.trim() });
    }
}
