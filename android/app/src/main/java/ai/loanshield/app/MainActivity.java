package ai.loanshield.app;

import android.content.Intent;
import android.os.Bundle;
import android.webkit.WebSettings;
import com.getcapacitor.BridgeActivity;

/**
 * Main Capacitor Android Activity with hardened WebView configuration and
 * cold/warm ACTION_SEND SMS share intake.
 */
public class MainActivity extends BridgeActivity {

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        registerPlugin(LoanShieldSharePlugin.class);
        registerPlugin(LoanShieldPdfPlugin.class);
        registerPlugin(ai.loanshield.app.sms.LoanShieldSmsSyncPlugin.class);
        super.onCreate(savedInstanceState);
        hardenWebViewSettings();
        LoanShieldSharePlugin.handleIncomingIntent(getIntent());
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        LoanShieldSharePlugin.handleIncomingIntent(intent);
    }

    private void hardenWebViewSettings() {
        if (this.bridge == null || this.bridge.getWebView() == null) {
            return;
        }
        WebSettings settings = this.bridge.getWebView().getSettings();
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        settings.setAllowContentAccess(false);
        settings.setSaveFormData(false);
    }
}

