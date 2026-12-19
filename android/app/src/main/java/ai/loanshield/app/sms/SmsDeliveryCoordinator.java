package ai.loanshield.app.sms;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.Uri;
import android.os.Build;
import android.provider.Telephony;
import java.util.Collections;
import java.util.List;

/**
 * Coordinates end-to-end incoming SMS processing, consent enforcement, multipart assembly,
 * local filtering, durable offline queuing, optional authenticated backend AI/sync, and
 * honest RoleManager.ROLE_SMS eligibility reporting.
 */
public final class SmsDeliveryCoordinator {

    public enum OutcomeStatus {
        REJECTED_INVALID_ACTION,
        REJECTED_NO_CONSENT,
        IGNORED_EMPTY_OR_DUPLICATE,
        PROCESSED_AI_VERIFIED,
        PROCESSED_METADATA_SYNCED,
        QUEUED_OFFLINE_OR_PENDING_AI,
        QUEUED_AUTH_REQUIRED
    }

    public static final class ProcessingOutcome {
        public final OutcomeStatus status;
        public final IncomingSmsRecord record;
        public final boolean queuedInStore;
        public final boolean syncedWithBackend;
        public final boolean rawBodyUploaded;
        public final String note;

        public ProcessingOutcome(
            OutcomeStatus status,
            IncomingSmsRecord record,
            boolean queuedInStore,
            boolean syncedWithBackend,
            boolean rawBodyUploaded,
            String note
        ) {
            this.status = status;
            this.record = record;
            this.queuedInStore = queuedInStore;
            this.syncedWithBackend = syncedWithBackend;
            this.rawBodyUploaded = rawBodyUploaded;
            this.note = note == null ? "" : note;
        }
    }

    public static final class RoleEligibilityReport {
        public final boolean receiveSmsPermissionDeclaredOrGranted;
        public final boolean hasSmsDeliverReceiver;
        public final boolean hasMmsWapPushReceiver;
        public final boolean hasSendToHandler;
        public final boolean hasRespondViaMessageService;
        public final boolean mmsSupported;
        public final boolean smsComposerComplete;
        public final boolean eligibleForCompleteDefaultSmsRole;
        public final boolean currentlyDefaultSmsApp;
        public final boolean defaultRoleRequestDeferred;
        public final String reason;

        public RoleEligibilityReport(
            boolean receiveSmsPermissionDeclaredOrGranted,
            boolean hasSmsDeliverReceiver,
            boolean hasMmsWapPushReceiver,
            boolean hasSendToHandler,
            boolean hasRespondViaMessageService,
            boolean mmsSupported,
            boolean smsComposerComplete,
            boolean currentlyDefaultSmsApp,
            String reason
        ) {
            this.receiveSmsPermissionDeclaredOrGranted = receiveSmsPermissionDeclaredOrGranted;
            this.hasSmsDeliverReceiver = hasSmsDeliverReceiver;
            this.hasMmsWapPushReceiver = hasMmsWapPushReceiver;
            this.hasSendToHandler = hasSendToHandler;
            this.hasRespondViaMessageService = hasRespondViaMessageService;
            this.mmsSupported = mmsSupported;
            this.smsComposerComplete = smsComposerComplete;
            this.currentlyDefaultSmsApp = currentlyDefaultSmsApp;
            this.eligibleForCompleteDefaultSmsRole =
                hasSmsDeliverReceiver
                    && hasMmsWapPushReceiver
                    && hasSendToHandler
                    && hasRespondViaMessageService
                    && mmsSupported
                    && smsComposerComplete;
            this.defaultRoleRequestDeferred = !this.eligibleForCompleteDefaultSmsRole;
            this.reason = reason == null ? "" : reason;
        }
    }

    private final SmsMultipartAssembler assembler;
    private final LocalSmsFilterStore filterStore;
    private final PendingQueueAdapter queueAdapter;
    private final SmsBackendSyncClient backendClient;

    public SmsDeliveryCoordinator(Context context) {
        this(
            new SmsMultipartAssembler(),
            new LocalSmsFilterStore(),
            new SqlPendingQueueAdapter(context),
            new SmsBackendSyncClient()
        );
    }

    public SmsDeliveryCoordinator(
        SmsMultipartAssembler assembler,
        LocalSmsFilterStore filterStore,
        PendingQueueAdapter queueAdapter,
        SmsBackendSyncClient backendClient
    ) {
        this.assembler = assembler;
        this.filterStore = filterStore;
        this.queueAdapter = queueAdapter;
        this.backendClient = backendClient;
    }

    /**
     * Processes a live Android SMS_DELIVER broadcast Intent.
     * Rejects non-SMS_DELIVER actions (including SMS_RECEIVED workarounds) and unconsented calls.
     */
    public ProcessingOutcome processIncomingIntent(
        Intent intent,
        SmsConsentConfig consent,
        String apiBaseUrl,
        String bearerToken,
        boolean networkAvailable
    ) {
        if (intent == null || !Telephony.Sms.Intents.SMS_DELIVER_ACTION.equals(intent.getAction())) {
            return new ProcessingOutcome(
                OutcomeStatus.REJECTED_INVALID_ACTION,
                null,
                false,
                false,
                false,
                "Only Telephony.Sms.Intents.SMS_DELIVER_ACTION broadcasts are accepted."
            );
        }
        if (consent == null || !consent.canProcessIncomingSms()) {
            return new ProcessingOutcome(
                OutcomeStatus.REJECTED_NO_CONSENT,
                null,
                false,
                false,
                false,
                "SMS processing consent or permission is not granted."
            );
        }
        IncomingSmsRecord assembled = assembler.assembleFromIntent(intent, consent);
        if (assembled == null) {
            return new ProcessingOutcome(
                OutcomeStatus.IGNORED_EMPTY_OR_DUPLICATE,
                null,
                false,
                false,
                false,
                "SMS payload was empty, malformed, or duplicate."
            );
        }
        return processRecord(assembled, consent, apiBaseUrl, bearerToken, networkAvailable, System.currentTimeMillis());
    }

    public static final String ACTION_SMS_DELIVER = "android.provider.Telephony.SMS_DELIVER";
    public static final String ACTION_SMS_RECEIVED_WORKAROUND = "android.provider.Telephony.SMS_RECEIVED";

    /**
     * Validates an explicit broadcast action string (rejecting SMS_RECEIVED workarounds) and
     * processes multipart SMS segments through the full consent + queue + filter + AI pipeline.
     */
    public ProcessingOutcome processDeliverActionWithSegments(
        String action,
        List<String> parts,
        String senderRaw,
        long receivedAtMs,
        SmsConsentConfig consent,
        String apiBaseUrl,
        String bearerToken,
        boolean networkAvailable,
        long nowMs
    ) {
        if (!ACTION_SMS_DELIVER.equals(action)) {
            return new ProcessingOutcome(
                OutcomeStatus.REJECTED_INVALID_ACTION,
                null,
                false,
                false,
                false,
                "Only Telephony.Sms.Intents.SMS_DELIVER broadcasts are accepted."
            );
        }
        return processIncomingSegments(parts, senderRaw, receivedAtMs, consent, apiBaseUrl, bearerToken, networkAvailable, nowMs);
    }

    /**
     * Processes multipart SMS text segments cleanly (testable across JVM and device).
     */
    public ProcessingOutcome processIncomingSegments(
        List<String> parts,
        String senderRaw,
        long receivedAtMs,
        SmsConsentConfig consent,
        String apiBaseUrl,
        String bearerToken,
        boolean networkAvailable,
        long nowMs
    ) {
        if (consent == null || !consent.canProcessIncomingSms()) {
            return new ProcessingOutcome(
                OutcomeStatus.REJECTED_NO_CONSENT,
                null,
                false,
                false,
                false,
                "SMS processing consent or permission is not granted."
            );
        }
        IncomingSmsRecord assembled = assembler.assembleParts(
            consent.userId,
            consent.deviceId,
            senderRaw,
            parts,
            receivedAtMs,
            nowMs
        );
        if (assembled == null) {
            return new ProcessingOutcome(
                OutcomeStatus.IGNORED_EMPTY_OR_DUPLICATE,
                null,
                false,
                false,
                false,
                "SMS payload was empty, malformed, or duplicate."
            );
        }
        return processRecord(assembled, consent, apiBaseUrl, bearerToken, networkAvailable, nowMs);
    }

    private ProcessingOutcome processRecord(
        IncomingSmsRecord assembled,
        SmsConsentConfig consent,
        String apiBaseUrl,
        String bearerToken,
        boolean networkAvailable,
        long nowMs
    ) {
        // 1. Durable queue write FIRST so messages are never lost on crash or network loss.
        boolean newlyQueued = queueAdapter.enqueue(assembled, consent);
        if (!newlyQueued) {
            return new ProcessingOutcome(
                OutcomeStatus.IGNORED_EMPTY_OR_DUPLICATE,
                null,
                false,
                false,
                false,
                "Duplicate client_message_id ignored."
            );
        }

        // 2. Local heuristic analysis & honest filtering status (never classifies SAFE alone).
        LocalHeuristicSmsAnalyzer.LocalAnalysisResult heuristic = LocalHeuristicSmsAnalyzer.analyze(assembled);
        SmsConsentConfig.FilteringCapability capability = consent.computeFilteringCapability();
        IncomingSmsRecord localRecord = filterStore.applyAiDecision(
            assembled,
            heuristic.classification,
            heuristic.riskScore,
            heuristic.summaryReason,
            LocalHeuristicSmsAnalyzer.LOCAL_HEURISTIC_VERSION,
            capability
        );
        queueAdapter.updateClassification(
            localRecord.userId,
            localRecord.clientMessageId,
            localRecord.classification,
            localRecord.riskScore,
            localRecord.detectionReason,
            localRecord.modelVersion,
            localRecord.filteringStatus,
            localRecord.actuallyBlockedOnDevice
        );

        // 3. Check network, auth, and upload consent before any backend communication.
        if (!consent.canUploadToBackend()) {
            return new ProcessingOutcome(
                OutcomeStatus.QUEUED_OFFLINE_OR_PENDING_AI,
                localRecord,
                true,
                false,
                false,
                "Kept on device per user auto-sync preference."
            );
        }
        if (!networkAvailable) {
            queueAdapter.scheduleRetry(localRecord.userId, localRecord.clientMessageId, nowMs, 1);
            return new ProcessingOutcome(
                OutcomeStatus.QUEUED_OFFLINE_OR_PENDING_AI,
                localRecord,
                true,
                false,
                false,
                "Network unavailable; queued for background synchronization."
            );
        }
        if (bearerToken == null || bearerToken.trim().isEmpty() || apiBaseUrl == null || apiBaseUrl.trim().isEmpty()) {
            return new ProcessingOutcome(
                OutcomeStatus.QUEUED_AUTH_REQUIRED,
                localRecord,
                true,
                false,
                false,
                "Queued locally; awaiting authenticated user session for backend sync."
            );
        }

        // 4A. Privacy-by-default path: fullBodyStorageConsented=false -> metadata sync ONLY (never uploads body).
        if (!consent.fullBodyStorageConsented) {
            PendingSmsSyncStore.QueuedSyncEntry entry = queueAdapter.getEntry(localRecord.userId, localRecord.clientMessageId);
            if (entry == null) {
                return new ProcessingOutcome(
                    OutcomeStatus.QUEUED_OFFLINE_OR_PENDING_AI,
                    localRecord,
                    true,
                    false,
                    false,
                    "Queue entry missing before sync."
                );
            }
            try {
                backendClient.syncQueuedBatch(apiBaseUrl, bearerToken, Collections.singletonList(entry), consent);
                queueAdapter.markSynced(localRecord.userId, localRecord.clientMessageId);
                return new ProcessingOutcome(
                    OutcomeStatus.PROCESSED_METADATA_SYNCED,
                    localRecord,
                    true,
                    true,
                    false,
                    "Metadata synced idempotently without uploading raw SMS body."
                );
            } catch (DeviceSyncApiClient.ApiException ex) {
                if (ex.authExpired) {
                    return new ProcessingOutcome(
                        OutcomeStatus.QUEUED_AUTH_REQUIRED,
                        localRecord,
                        true,
                        false,
                        false,
                        "Session expired during sync; preserved locally for re-authentication."
                    );
                }
                queueAdapter.scheduleRetry(localRecord.userId, localRecord.clientMessageId, nowMs, 1);
                return new ProcessingOutcome(
                    OutcomeStatus.QUEUED_OFFLINE_OR_PENDING_AI,
                    localRecord,
                    true,
                    false,
                    false,
                    "Metadata sync deferred for retry: " + ex.getMessage()
                );
            }
        }

        // 4B. Explicit full-content AI analysis path (consent.fullBodyStorageConsented == true).
        try {
            SmsBackendSyncClient.SmsAnalyzeResult aiRes = backendClient.analyzeSms(apiBaseUrl, bearerToken, localRecord, consent);
            String joinedReason = aiRes.reasons.isEmpty() ? localRecord.detectionReason : joinWithSemicolon(aiRes.reasons);
            IncomingSmsRecord verified = filterStore.applyAiDecision(
                localRecord,
                aiRes.classification,
                aiRes.riskScore,
                joinedReason,
                aiRes.modelVersion,
                capability
            );
            queueAdapter.updateClassification(
                verified.userId,
                verified.clientMessageId,
                verified.classification,
                verified.riskScore,
                verified.detectionReason,
                verified.modelVersion,
                verified.filteringStatus,
                verified.actuallyBlockedOnDevice
            );
            queueAdapter.markSynced(verified.userId, verified.clientMessageId);
            return new ProcessingOutcome(
                OutcomeStatus.PROCESSED_AI_VERIFIED,
                verified,
                true,
                true,
                true,
                "Analyzed by LoanShield AI backend and stored locally."
            );
        } catch (DeviceSyncApiClient.ApiException ex) {
            if (ex.authExpired) {
                return new ProcessingOutcome(
                    OutcomeStatus.QUEUED_AUTH_REQUIRED,
                    localRecord,
                    true,
                    false,
                    false,
                    "Authentication expired; SMS retained safely in local queue."
                );
            }
            // Never mark SAFE on AI failure.
            IncomingSmsRecord pendingFallback = localRecord.classification == IncomingSmsRecord.Classification.PENDING_ANALYSIS
                ? filterStore.markPendingOnAiFailure(localRecord, "AI verification pending: " + ex.getMessage())
                : localRecord;
            queueAdapter.updateClassification(
                pendingFallback.userId,
                pendingFallback.clientMessageId,
                pendingFallback.classification,
                pendingFallback.riskScore,
                pendingFallback.detectionReason,
                pendingFallback.modelVersion,
                pendingFallback.filteringStatus,
                pendingFallback.actuallyBlockedOnDevice
            );
            queueAdapter.scheduleRetry(pendingFallback.userId, pendingFallback.clientMessageId, nowMs, 1);
            return new ProcessingOutcome(
                OutcomeStatus.QUEUED_OFFLINE_OR_PENDING_AI,
                pendingFallback,
                true,
                false,
                false,
                "Backend AI unavailable; retained as " + pendingFallback.classification.name() + " for retry."
            );
        }
    }

    /**
     * Releases a quarantined or flagged SMS into RELEASED_BY_USER while persisting the override.
     */
    public IncomingSmsRecord releaseQuarantinedMessage(String userId, String clientMessageId) {
        IncomingSmsRecord released = filterStore.releaseMessage(userId, clientMessageId);
        if (released != null) {
            queueAdapter.updateClassification(
                released.userId,
                released.clientMessageId,
                released.classification,
                released.riskScore,
                released.detectionReason,
                released.modelVersion,
                released.filteringStatus,
                false
            );
        }
        return released;
    }

    public LocalSmsFilterStore getFilterStore() {
        return filterStore;
    }

    /**
     * Honestly inspects Android manifest wiring and RoleManager.ROLE_SMS eligibility.
     * Defers default-role requests while MMS delivery/compose parity is not yet implemented.
     */
    public static RoleEligibilityReport verifyDefaultSmsRoleEligibility(Context context) {
        if (context == null) {
            return new RoleEligibilityReport(false, false, false, false, false, false, false, false, "Context unavailable.");
        }
        PackageManager pm = context.getPackageManager();
        String pkg = context.getPackageName();

        boolean receivePerm = SmsPermissionAndRoleHelper.hasReceiveSmsPermission(context);
        boolean isDefault = SmsPermissionAndRoleHelper.isDefaultSmsApp(context);

        Intent smsDeliverIntent = new Intent(Telephony.Sms.Intents.SMS_DELIVER_ACTION);
        boolean hasSmsDeliver = hasMatchingComponent(
            pm.queryBroadcastReceivers(smsDeliverIntent, 0),
            pkg
        );

        Intent wapPushIntent = new Intent(Telephony.Sms.Intents.WAP_PUSH_DELIVER_ACTION);
        wapPushIntent.setType("application/vnd.wap.mms-message");
        boolean hasWapPush = hasMatchingComponent(
            pm.queryBroadcastReceivers(wapPushIntent, 0),
            pkg
        );

        Intent sendToIntent = new Intent(Intent.ACTION_SENDTO, Uri.parse("smsto:+1234567890"));
        boolean hasSendTo = hasMatchingComponent(
            pm.queryIntentActivities(sendToIntent, 0),
            pkg
        );

        Intent respondIntent = new Intent("android.intent.action.RESPOND_VIA_MESSAGE", Uri.parse("smsto:+1234567890"));
        boolean hasRespond = hasMatchingComponent(
            pm.queryIntentServices(respondIntent, 0),
            pkg
        );

        // MMS delivery/compose and full bidirectional SMS inbox composer UI are intentionally deferred.
        boolean mmsSupported = false;
        boolean smsComposerComplete = false;

        String reason = (!hasWapPush || !mmsSupported || !smsComposerComplete)
            ? "Receiver infrastructure ready; Default SMS role deferred until MMS (WAP_PUSH_DELIVER) and full SMS composer parity are implemented."
            : "Eligible for RoleManager.ROLE_SMS.";

        return new RoleEligibilityReport(
            receivePerm,
            hasSmsDeliver,
            hasWapPush,
            hasSendTo,
            hasRespond,
            mmsSupported,
            smsComposerComplete,
            isDefault,
            reason
        );
    }

    public static boolean isNetworkConnected(Context context) {
        if (context == null) {
            return false;
        }
        ConnectivityManager cm = (ConnectivityManager) context.getSystemService(Context.CONNECTIVITY_SERVICE);
        if (cm == null) {
            return false;
        }
        Network active = cm.getActiveNetwork();
        if (active == null) {
            return false;
        }
        NetworkCapabilities caps = cm.getNetworkCapabilities(active);
        return caps != null
            && (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                || caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)
                || caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET));
    }

    private static boolean hasMatchingComponent(List<ResolveInfo> list, String packageName) {
        if (list == null || packageName == null) {
            return false;
        }
        for (ResolveInfo info : list) {
            String resolvedPkg = null;
            if (info.activityInfo != null) {
                resolvedPkg = info.activityInfo.packageName;
            } else if (info.serviceInfo != null) {
                resolvedPkg = info.serviceInfo.packageName;
            }
            if (packageName.equals(resolvedPkg)) {
                return true;
            }
        }
        return false;
    }

    private static String joinWithSemicolon(List<String> items) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                sb.append("; ");
            }
            sb.append(items.get(i));
        }
        return sb.toString();
    }
}
