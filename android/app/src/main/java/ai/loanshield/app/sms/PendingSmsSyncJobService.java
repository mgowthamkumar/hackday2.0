package ai.loanshield.app.sms;

import android.app.job.JobParameters;
import android.app.job.JobService;
import android.content.Context;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Android JobService bound by system JobScheduler (BIND_JOB_SERVICE) to execute offline
 * pending-SMS synchronization when connectivity is restored or after device reboot.
 */
public final class PendingSmsSyncJobService extends JobService {

    private final ExecutorService executor = Executors.newSingleThreadExecutor();

    @Override
    public boolean onStartJob(final JobParameters params) {
        final Context appContext = getApplicationContext();
        executor.execute(() -> {
            boolean needsReschedule = false;
            try {
                DeviceRegistrationStateStore stateStore = new DeviceRegistrationStateStore(appContext);
                SmsConsentConfig consent = SmsPermissionAndRoleHelper.buildRuntimeConfig(
                    appContext,
                    stateStore.getUserId(),
                    stateStore.getDeviceId(),
                    stateStore.isSmsProcessingConsented(),
                    stateStore.isFullBodyStorageConsented(),
                    true
                );

                String userId = stateStore.getUserId();
                String token = InMemorySessionBridge.getActiveToken(userId);
                String apiUrl = stateStore.getApiBaseUrl();
                long nowMs = System.currentTimeMillis();
                boolean online = SmsDeliveryCoordinator.isNetworkConnected(appContext);

                // Background JobService reads ONLY volatile in-process session memory; on cold boot
                // without an active sign-in token, queued entries remain safely intact in SQLite.
                PendingSmsSyncWorker worker = new PendingSmsSyncWorker(appContext);
                RealMessagesSyncClient realClient = new RealMessagesSyncClient();
                PendingSmsSyncWorker.SyncRunSummary summary = worker.drainPendingQueueToRealMessages(
                    userId,
                    stateStore.getDeviceId(),
                    consent,
                    stateStore.isServerAiAnalysisConsented(),
                    realClient,
                    apiUrl,
                    token,
                    online,
                    "en",
                    nowMs
                );
                if (summary.authExpired) {
                    InMemorySessionBridge.clear();
                    stateStore.recordErrorStatus(
                        DeviceRegistrationStateStore.ConnectionStatus.AUTH_EXPIRED,
                        "Authentication session expired."
                    );
                } else if (summary.status == PendingSmsSyncWorker.RunStatus.COMPLETED
                    && (summary.syncedCount > 0 || summary.duplicateSkippedCount > 0)) {
                    stateStore.recordSyncSuccess(nowMs);
                }
                needsReschedule =
                    summary.status == PendingSmsSyncWorker.RunStatus.OFFLINE_DEFERRED
                        || summary.status == PendingSmsSyncWorker.RunStatus.PARTIAL_WITH_RETRIES;
            } finally {
                jobFinished(params, needsReschedule);
            }
        });
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        // Reschedule cleanly if system interrupts execution due to network/power constraints.
        return true;
    }

    @Override
    public void onDestroy() {
        executor.shutdownNow();
        super.onDestroy();
    }
}
