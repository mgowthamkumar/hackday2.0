package ai.loanshield.app.sms;

/**
 * Immutable consent, permission, and Android Default SMS role state for LoanShield AI.
 * Privacy-by-design defaults:
 * - No automatic SMS reading/processing without explicit user opt-in.
 * - Full SMS bodies remain on-device by default (fullBodyStorageConsented = false).
 * - Filtering capability honestly distinguishes detection-only vs Default SMS role quarantine.
 */
public final class SmsConsentConfig {

    public enum FilteringCapability {
        /** App holds Android Default SMS Role + RECEIVE_SMS: can quarantine into app spam folder without deletion. */
        FULL_ROLE_FILTERING,
        /** App has detection permission only (or role denied): can detect/alert, CANNOT block or filter SMS carrier inbox. */
        DETECTION_ALERT_ONLY,
        /** Permissions or consent missing: no background SMS inspection permitted. */
        DISABLED
    }

    public static final String RECEIVE_SMS_RATIONALE =
        "LoanShield AI requests SMS receive access solely to analyze incoming loan messages for fraud indicators. "
        + "Messages stay on your phone by default and are never deleted automatically.";

    public static final String DEFAULT_SMS_ROLE_RATIONALE =
        "Android restricts automatic spam folder quarantine to the user-chosen Default SMS app. "
        + "Granting the Default SMS role is optional; without it, LoanShield still detects and warns about scams.";

    public final String userId;
    public final String deviceId;
    public final boolean smsProcessingConsented;
    public final boolean fullBodyStorageConsented;
    public final boolean autoSyncEnabled;
    public final boolean hasReceiveSmsPermission;
    public final boolean isDefaultSmsRoleHolder;

    public SmsConsentConfig(
        String userId,
        String deviceId,
        boolean smsProcessingConsented,
        boolean fullBodyStorageConsented,
        boolean autoSyncEnabled,
        boolean hasReceiveSmsPermission,
        boolean isDefaultSmsRoleHolder
    ) {
        this.userId = userId == null ? "" : userId.trim();
        this.deviceId = deviceId == null ? "" : deviceId.trim();
        this.smsProcessingConsented = smsProcessingConsented;
        this.fullBodyStorageConsented = smsProcessingConsented && fullBodyStorageConsented;
        this.autoSyncEnabled = smsProcessingConsented && autoSyncEnabled;
        this.hasReceiveSmsPermission = hasReceiveSmsPermission;
        this.isDefaultSmsRoleHolder = isDefaultSmsRoleHolder;
    }

    public boolean canProcessIncomingSms() {
        return !userId.isEmpty()
            && !deviceId.isEmpty()
            && smsProcessingConsented
            && hasReceiveSmsPermission;
    }

    public boolean canUploadToBackend() {
        return canProcessIncomingSms() && autoSyncEnabled;
    }

    public FilteringCapability computeFilteringCapability() {
        if (!canProcessIncomingSms()) {
            return FilteringCapability.DISABLED;
        }
        if (isDefaultSmsRoleHolder) {
            return FilteringCapability.FULL_ROLE_FILTERING;
        }
        return FilteringCapability.DETECTION_ALERT_ONLY;
    }
}
