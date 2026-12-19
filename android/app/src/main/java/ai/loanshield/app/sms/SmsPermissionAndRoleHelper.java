package ai.loanshield.app.sms;

import android.Manifest;
import android.app.role.RoleManager;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.provider.Telephony;
import androidx.core.content.ContextCompat;
import java.util.HashMap;
import java.util.Map;

/**
 * Helper checking Android RECEIVE_SMS permission, optional Default SMS App role
 * (RoleManager.ROLE_SMS on Android 10+ / ACTION_CHANGE_DEFAULT pre-Q), and reporting
 * accurate runtime capability without overclaiming automatic blocking.
 */
public final class SmsPermissionAndRoleHelper {

    private SmsPermissionAndRoleHelper() {}

    public static boolean hasReceiveSmsPermission(Context context) {
        if (context == null) {
            return false;
        }
        return ContextCompat.checkSelfPermission(context, Manifest.permission.RECEIVE_SMS)
            == PackageManager.PERMISSION_GRANTED;
    }

    public static boolean isDefaultSmsApp(Context context) {
        if (context == null) {
            return false;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            RoleManager rm = context.getSystemService(RoleManager.class);
            return rm != null
                && rm.isRoleAvailable(RoleManager.ROLE_SMS)
                && rm.isRoleHeld(RoleManager.ROLE_SMS);
        }
        String defaultPkg = Telephony.Sms.getDefaultSmsPackage(context);
        return context.getPackageName().equals(defaultPkg);
    }

    /**
     * Builds the system-approved Intent to request Default SMS handler role cleanly.
     * Never bypasses Android consent dialogs.
     */
    public static Intent createRequestDefaultSmsRoleIntent(Context context) {
        if (context == null) {
            return null;
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            RoleManager rm = context.getSystemService(RoleManager.class);
            if (rm != null && rm.isRoleAvailable(RoleManager.ROLE_SMS)) {
                return rm.createRequestRoleIntent(RoleManager.ROLE_SMS);
            }
            return null;
        }
        Intent intent = new Intent(Telephony.Sms.Intents.ACTION_CHANGE_DEFAULT);
        intent.putExtra(Telephony.Sms.Intents.EXTRA_PACKAGE_NAME, context.getPackageName());
        return intent;
    }

    public static SmsConsentConfig buildRuntimeConfig(
        Context context,
        String userId,
        String deviceId,
        boolean smsProcessingConsented,
        boolean fullBodyStorageConsented,
        boolean autoSyncEnabled
    ) {
        return new SmsConsentConfig(
            userId,
            deviceId,
            smsProcessingConsented,
            fullBodyStorageConsented,
            autoSyncEnabled,
            hasReceiveSmsPermission(context),
            isDefaultSmsApp(context)
        );
    }

    public static Map<String, Object> describePermissionAndRoleStatus(SmsConsentConfig config) {
        Map<String, Object> status = new HashMap<>();
        status.put("hasReceiveSmsPermission", config.hasReceiveSmsPermission);
        status.put("isDefaultSmsRoleHolder", config.isDefaultSmsRoleHolder);
        status.put("smsProcessingConsented", config.smsProcessingConsented);
        status.put("fullBodyStorageConsented", config.fullBodyStorageConsented);
        status.put("filteringCapability", config.computeFilteringCapability().name());
        status.put("canQuarantineOnDevice", config.computeFilteringCapability() == SmsConsentConfig.FilteringCapability.FULL_ROLE_FILTERING);
        status.put("receiveSmsRationale", SmsConsentConfig.RECEIVE_SMS_RATIONALE);
        status.put("defaultSmsRoleRationale", SmsConsentConfig.DEFAULT_SMS_ROLE_RATIONALE);
        return status;
    }
}
