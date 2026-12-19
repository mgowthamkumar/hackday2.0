package ai.loanshield.app;

import static org.junit.Assert.*;

import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import java.util.Arrays;
import java.util.List;
import org.junit.Test;
import org.junit.runner.RunWith;

/**
 * Android instrumented security and Share Intent resolution tests.
 * Intended to run under Gradle `connectedAndroidTest` on an emulator or physical device.
 */
@RunWith(AndroidJUnit4.class)
public class ShareIntentInstrumentedTest {

    @Test
    public void verifyMinimalPermissionsNoReadSmsAndBackupDisabled() throws Exception {
        Context appContext = InstrumentationRegistry.getInstrumentation().getTargetContext();
        assertEquals("ai.loanshield.app", appContext.getPackageName());

        PackageManager pm = appContext.getPackageManager();
        PackageInfo pkgInfo = pm.getPackageInfo(appContext.getPackageName(), PackageManager.GET_PERMISSIONS);
        List<String> perms = pkgInfo.requestedPermissions == null
            ? List.of()
            : Arrays.asList(pkgInfo.requestedPermissions);

        assertFalse("READ_SMS permission must never be requested", perms.contains("android.permission.READ_SMS"));
        assertFalse("RECEIVE_SMS permission must never be requested", perms.contains("android.permission.RECEIVE_SMS"));
        assertFalse("READ_CONTACTS must not be requested", perms.contains("android.permission.READ_CONTACTS"));

        ApplicationInfo appInfo = appContext.getApplicationInfo();
        assertEquals("Backup must remain disabled for privacy", 0, appInfo.flags & ApplicationInfo.FLAG_ALLOW_BACKUP);
    }

    @Test
    public void verifyShareIntentResolvesMainActivitySingleTask() {
        Context appContext = InstrumentationRegistry.getInstrumentation().getTargetContext();
        PackageManager pm = appContext.getPackageManager();

        Intent sendIntent = new Intent(Intent.ACTION_SEND);
        sendIntent.setType("text/plain");
        sendIntent.setPackage(appContext.getPackageName());

        List<ResolveInfo> resolved = pm.queryIntentActivities(sendIntent, 0);
        assertFalse("LoanShield AI must resolve text/plain ACTION_SEND intent", resolved.isEmpty());

        ActivityInfo target = resolved.get(0).activityInfo;
        assertEquals("ai.loanshield.app.MainActivity", target.name);
        assertEquals(ActivityInfo.LAUNCH_SINGLE_TASK, target.launchMode);
    }
}
