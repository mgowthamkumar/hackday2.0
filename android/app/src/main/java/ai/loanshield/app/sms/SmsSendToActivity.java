package ai.loanshield.app.sms;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import ai.loanshield.app.MainActivity;

/**
 * Handles Android ACTION_SENDTO (sms:, smsto:) Intents required for SMS handler registration.
 * Safely forwards any attached draft message text to MainActivity for local inspection without
 * sending carrier SMS silently or claiming complete SMS composer parity.
 */
public final class SmsSendToActivity extends Activity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        Intent incoming = getIntent();
        if (incoming != null && Intent.ACTION_SENDTO.equals(incoming.getAction())) {
            Uri data = incoming.getData();
            String scheme = data == null ? null : data.getScheme();
            if ("sms".equalsIgnoreCase(scheme) || "smsto".equalsIgnoreCase(scheme)) {
                String draftBody = incoming.getStringExtra("sms_body");
                if (draftBody == null || draftBody.trim().isEmpty()) {
                    draftBody = incoming.getStringExtra(Intent.EXTRA_TEXT);
                }

                Intent launch = new Intent(this, MainActivity.class);
                if (draftBody != null && !draftBody.trim().isEmpty()) {
                    launch.setAction(Intent.ACTION_SEND);
                    launch.setType("text/plain");
                    launch.putExtra(Intent.EXTRA_TEXT, draftBody);
                } else {
                    launch.setAction(Intent.ACTION_MAIN);
                }
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                startActivity(launch);
            }
        }
        finish();
    }
}
