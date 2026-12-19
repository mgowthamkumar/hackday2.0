package ai.loanshield.app.sms;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.provider.Telephony;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Android Default SMS delivery receiver (Telephony.Sms.Intents.SMS_DELIVER_ACTION).
 *
 * Security & privacy invariants:
 * - Protected in AndroidManifest with android.permission.BROADCAST_SMS.
 * - Rejects non-SMS_DELIVER actions (never relies on SMS_RECEIVED workarounds).
 * - Requires active user consent + RECEIVE_SMS runtime permission before processing.
 * - Never writes raw SMS bodies, senders, or OTPs to Logcat.
 * - Persists into local SQLite PendingSmsSyncStore immediately so network loss never drops SMS.
 */
public final class IncomingSmsReceiver extends BroadcastReceiver {

    public interface CoordinatorProvider {
        SmsDeliveryCoordinator create(Context context);
    }

    public interface SyncScheduler {
        boolean schedule(Context context);
    }

    private static final ExecutorService RECEIVER_EXECUTOR = Executors.newSingleThreadExecutor();
    private final CoordinatorProvider coordinatorProvider;
    private final SyncScheduler syncScheduler;

    public IncomingSmsReceiver() {
        this(SmsDeliveryCoordinator::new, PendingSmsSyncWorker::scheduleBackgroundSync);
    }

    public IncomingSmsReceiver(CoordinatorProvider coordinatorProvider) {
        this(coordinatorProvider, PendingSmsSyncWorker::scheduleBackgroundSync);
    }

    public IncomingSmsReceiver(CoordinatorProvider coordinatorProvider, SyncScheduler syncScheduler) {
        this.coordinatorProvider = coordinatorProvider;
        this.syncScheduler = syncScheduler;
    }

    public static boolean isAcceptedDeliverAction(String action) {
        return SmsDeliveryCoordinator.ACTION_SMS_DELIVER.equals(action);
    }

    @Override
    public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) {
            return;
        }
        if (!Telephony.Sms.Intents.SMS_DELIVER_ACTION.equals(intent.getAction())) {
            return;
        }

        final Context appContext = context.getApplicationContext();
        final PendingResult pendingResult = goAsync();
        RECEIVER_EXECUTOR.execute(() -> {
            try {
                handleDeliverIntent(appContext, intent);
            } finally {
                if (pendingResult != null) {
                    pendingResult.finish();
                }
            }
        });
    }

    /**
     * Synchronous processing entrypoint for goAsync() background execution and unit testing.
     */
    public SmsDeliveryCoordinator.ProcessingOutcome handleDeliverIntent(Context context, Intent intent) {
        DeviceRegistrationStateStore stateStore = new DeviceRegistrationStateStore(context);
        SmsConsentConfig consent = SmsPermissionAndRoleHelper.buildRuntimeConfig(
            context,
            stateStore.getUserId(),
            stateStore.getDeviceId(),
            stateStore.isSmsProcessingConsented(),
            stateStore.isFullBodyStorageConsented(),
            true
        );

        String activeUserId = stateStore.getUserId();
        return handleDeliverIntentWithConfig(
            context,
            intent,
            consent,
            stateStore.getApiBaseUrl(),
            // Volatile in-process session only; returns null on cold boot (zero persisted JWTs).
            InMemorySessionBridge.getActiveToken(activeUserId),
            SmsDeliveryCoordinator.isNetworkConnected(context)
        );
    }

    public SmsDeliveryCoordinator.ProcessingOutcome handleDeliverIntentWithConfig(
        Context context,
        Intent intent,
        SmsConsentConfig consent,
        String apiBaseUrl,
        String bearerToken,
        boolean networkAvailable
    ) {
        SmsDeliveryCoordinator coordinator = coordinatorProvider.create(context);
        SmsDeliveryCoordinator.ProcessingOutcome outcome = coordinator.processIncomingIntent(
            intent,
            consent,
            apiBaseUrl,
            bearerToken,
            networkAvailable
        );

        if (outcome.queuedInStore && !outcome.syncedWithBackend && consent != null && consent.canUploadToBackend()) {
            syncScheduler.schedule(context);
        }
        return outcome;
    }

    public SmsDeliveryCoordinator.ProcessingOutcome handleDeliverActionWithSegments(
        Context context,
        String action,
        java.util.List<String> parts,
        String senderRaw,
        long receivedAtMs,
        SmsConsentConfig consent,
        String apiBaseUrl,
        String bearerToken,
        boolean networkAvailable,
        long nowMs
    ) {
        if (!isAcceptedDeliverAction(action)) {
            return new SmsDeliveryCoordinator.ProcessingOutcome(
                SmsDeliveryCoordinator.OutcomeStatus.REJECTED_INVALID_ACTION,
                null,
                false,
                false,
                false,
                "Rejected non-SMS_DELIVER broadcast."
            );
        }
        SmsDeliveryCoordinator coordinator = coordinatorProvider.create(context);
        SmsDeliveryCoordinator.ProcessingOutcome outcome = coordinator.processDeliverActionWithSegments(
            action,
            parts,
            senderRaw,
            receivedAtMs,
            consent,
            apiBaseUrl,
            bearerToken,
            networkAvailable,
            nowMs
        );
        if (outcome.queuedInStore && !outcome.syncedWithBackend && consent != null && consent.canUploadToBackend()) {
            syncScheduler.schedule(context);
        }
        return outcome;
    }
}
