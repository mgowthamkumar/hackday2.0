package ai.loanshield.app.sms;

import android.app.Service;
import android.content.Intent;
import android.os.IBinder;
import android.telephony.TelephonyManager;

/**
 * Required Android RESPOND_VIA_MESSAGE service declaration component protected by
 * android.permission.SEND_RESPOND_VIA_MESSAGE. Does not dispatch silent carrier SMS
 * because LoanShield does not hold or request SEND_SMS for automated replies.
 */
public final class HeadlessSmsSendService extends Service {

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && TelephonyManager.ACTION_RESPOND_VIA_MESSAGE.equals(intent.getAction())) {
            // LoanShield intentionally omits SEND_SMS and does not dispatch automatic replies.
            stopSelf(startId);
            return START_NOT_STICKY;
        }
        stopSelf(startId);
        return START_NOT_STICKY;
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
