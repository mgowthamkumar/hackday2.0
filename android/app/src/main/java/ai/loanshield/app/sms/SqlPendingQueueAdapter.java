package ai.loanshield.app.sms;

import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import java.util.List;

/**
 * SQLite-backed adapter delegating directly to PendingSmsSyncStore while supporting
 * AI verdict persistence and terminal retry-exhaustion transitions without duplicating schema.
 */
public final class SqlPendingQueueAdapter implements PendingQueueAdapter {

    private static final String TABLE_QUEUE = "pending_sms_queue";
    private final PendingSmsSyncStore store;

    public SqlPendingQueueAdapter(Context context) {
        this(new PendingSmsSyncStore(context));
    }

    public SqlPendingQueueAdapter(PendingSmsSyncStore store) {
        this.store = store;
    }

    @Override
    public boolean enqueue(IncomingSmsRecord record, SmsConsentConfig consent) {
        return store.enqueueIfConsented(record, consent);
    }

    @Override
    public List<PendingSmsSyncStore.QueuedSyncEntry> listDue(String userId, long nowMs, int limit) {
        return store.listDuePendingForUser(userId, nowMs, limit);
    }

    @Override
    public PendingSmsSyncStore.QueuedSyncEntry getEntry(String userId, String clientMessageId) {
        if (userId == null || userId.trim().isEmpty() || clientMessageId == null || clientMessageId.trim().isEmpty()) {
            return null;
        }
        SQLiteDatabase db = store.getReadableDatabase();
        String sql = "SELECT client_message_id, user_id, device_id, sender_hash, optional_body, safe_preview, "
            + "received_at_ms, part_count, classification, risk_score, detection_reason, model_version, "
            + "filtering_status, actually_blocked, sync_state, retry_count, next_retry_at_ms "
            + "FROM " + TABLE_QUEUE + " WHERE user_id = ? AND client_message_id = ? LIMIT 1";
        try (Cursor c = db.rawQuery(sql, new String[] { userId.trim(), clientMessageId.trim() })) {
            if (!c.moveToFirst()) {
                return null;
            }
            return new PendingSmsSyncStore.QueuedSyncEntry(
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
            );
        }
    }

    @Override
    public void updateClassification(
        String userId,
        String clientMessageId,
        IncomingSmsRecord.Classification classification,
        int riskScore,
        String detectionReason,
        String modelVersion,
        IncomingSmsRecord.FilteringStatus filteringStatus,
        boolean actuallyBlockedOnDevice
    ) {
        if (userId == null || clientMessageId == null) {
            return;
        }
        SQLiteDatabase db = store.getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put("classification", classification == null ? "PENDING_ANALYSIS" : classification.name());
        values.put("risk_score", Math.max(0, Math.min(100, riskScore)));
        values.put("detection_reason", detectionReason == null ? "" : detectionReason);
        values.put("model_version", modelVersion == null ? "pending" : modelVersion);
        values.put("filtering_status", filteringStatus == null ? "PENDING_ANALYSIS" : filteringStatus.name());
        values.put("actually_blocked", actuallyBlockedOnDevice ? 1 : 0);
        db.update(
            TABLE_QUEUE,
            values,
            "user_id = ? AND client_message_id = ?",
            new String[] { userId.trim(), clientMessageId.trim() }
        );
    }

    @Override
    public void markSynced(String userId, String clientMessageId) {
        store.markSynced(userId, clientMessageId);
    }

    @Override
    public void scheduleRetry(String userId, String clientMessageId, long nowMs, int nextAttempt) {
        store.scheduleRetry(userId, clientMessageId, nowMs, nextAttempt);
    }

    @Override
    public void markRetryExhausted(String userId, String clientMessageId) {
        if (userId == null || clientMessageId == null) {
            return;
        }
        SQLiteDatabase db = store.getWritableDatabase();
        ContentValues values = new ContentValues();
        values.put("sync_state", "RETRY_EXHAUSTED");
        db.update(
            TABLE_QUEUE,
            values,
            "user_id = ? AND client_message_id = ?",
            new String[] { userId.trim(), clientMessageId.trim() }
        );
    }

    @Override
    public void wipeUser(String userId) {
        store.wipeUserQueue(userId);
    }

    public void close() {
        store.close();
    }
}
