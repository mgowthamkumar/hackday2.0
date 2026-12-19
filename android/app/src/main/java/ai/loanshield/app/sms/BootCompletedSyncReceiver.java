package ai.loanshield.app.sms;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Restores pending SMS synchronization after Android reboot or app upgrade when consent
 * and device binding remain active; wipes stale unconsented entries safely.
 */
public final class BootCompletedSyncReceiver extends BroadcastReceiver {

    public interface BootScheduler {
        boolean schedule(Context context);
        void cancel(Context context);
    }

    private static final ExecutorService BOOT_EXECUTOR = Executors.newSingleThreadExecutor();
    private final BootScheduler scheduler;

    public BootCompletedSyncReceiver() {
        this(new BootScheduler() {
            @Override
            public boolean schedule(Context context) {
                return PendingSmsSyncWorker.scheduleBackgroundSync(context);
            }

            @Override
            public void cancel(Context context) {
                PendingSmsSyncWorker.cancelScheduledSync(context);
            }
        });
    }

    public BootCompletedSyncReceiver(BootScheduler scheduler) {
        this.scheduler = scheduler;
    }

    public static boolean isSupportedBootAction(String action) {
        return "android.intent.action.BOOT_COMPLETED".equals(action)
            || "android.intent.action.MY_PACKAGE_REPLACED".equals(action);
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) {
            return;
        }
        if (!isSupportedBootAction(intent.getAction())) {
            return;
        }

        final Context appContext = context.getApplicationContext();
        final PendingResult pendingResult = goAsync();
        BOOT_EXECUTOR.execute(() -> {
            try {
                handleBootRecovery(appContext);
            } finally {
                if (pendingResult != null) {
                    pendingResult.finish();
                }
            }
        });
    }

    public boolean handleBootRecovery(Context context) {
        DeviceRegistrationStateStore stateStore = new DeviceRegistrationStateStore(context);
        PendingQueueAdapter queueAdapter = new SqlPendingQueueAdapter(context);
        return evaluateBootRecovery(
            context,
            stateStore.getUserId(),
            stateStore.getDeviceId(),
            stateStore.isSmsProcessingConsented(),
            queueAdapter
        );
    }

    public boolean evaluateBootRecovery(
        Context context,
        String userId,
        String deviceId,
        boolean smsProcessingConsented,
        PendingQueueAdapter queueAdapter
    ) {
        String cleanUser = userId == null ? "" : userId.trim();
        String cleanDevice = deviceId == null ? "" : deviceId.trim();
        if (cleanUser.isEmpty() || cleanDevice.isEmpty() || !smsProcessingConsented) {
            if (!cleanUser.isEmpty() && !smsProcessingConsented && queueAdapter != null) {
                queueAdapter.wipeUser(cleanUser);
            }
            scheduler.cancel(context);
            return false;
        }
        List<PendingSmsSyncStore.QueuedSyncEntry> pending = queueAdapter.listDue(cleanUser, Long.MAX_VALUE, 1);
        if (pending.isEmpty()) {
            return false;
        }
        return scheduler.schedule(context);
    }
}
