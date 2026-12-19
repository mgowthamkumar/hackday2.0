package ai.loanshield.app;

import android.content.Intent;
import android.os.Bundle;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

/**
 * Capacitor plugin exposing incoming Android ACTION_SEND SMS shares safely to the LoanShield UI.
 * Never writes message bodies to Android Logcat.
 */
@CapacitorPlugin(name = "LoanShieldShare")
public class LoanShieldSharePlugin extends Plugin {

    private static final Object QUEUE_LOCK = new Object();
    private static final ShareIntentProcessor PROCESSOR = new ShareIntentProcessor();
    private static ShareIntentProcessor.ParsedSharePayload pendingPayload = null;
    private static LoanShieldSharePlugin activeInstance = null;

    @Override
    public void load() {
        super.load();
        synchronized (QUEUE_LOCK) {
            activeInstance = this;
        }
    }

    @Override
    protected void handleOnDestroy() {
        synchronized (QUEUE_LOCK) {
            if (activeInstance == this) {
                activeInstance = null;
            }
        }
        super.handleOnDestroy();
    }

    /**
     * Extracts and validates an incoming Android Intent safely without persisting SMS text on disk
     * or logging sensitive content.
     */
    public static void handleIncomingIntent(Intent intent) {
        if (intent == null) {
            return;
        }
        String action = intent.getAction();
        String mimeType = intent.getType();
        boolean fromHistory = (intent.getFlags() & Intent.FLAG_ACTIVITY_LAUNCHED_FROM_HISTORY) != 0;

        CharSequence extraText = null;
        String subject = null;
        try {
            extraText = intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
            if (extraText == null) {
                Bundle extras = intent.getExtras();
                if (extras != null) {
                    Object smsBody = extras.get("sms_body");
                    if (smsBody != null) {
                        extraText = smsBody.toString();
                    }
                }
            }
            subject = intent.getStringExtra(Intent.EXTRA_SUBJECT);
        } catch (RuntimeException ignored) {
            // Malformed parcelable or untrusted intent extra safely ignored
            return;
        }

        String rawText = extraText != null ? extraText.toString() : null;
        ShareIntentProcessor.ParsedSharePayload parsed = PROCESSOR.processShare(
            action,
            mimeType,
            rawText,
            subject,
            fromHistory,
            System.currentTimeMillis()
        );
        if (parsed == null) {
            return;
        }

        LoanShieldSharePlugin pluginRef;
        synchronized (QUEUE_LOCK) {
            pluginRef = activeInstance;
            if (pluginRef == null || !pluginRef.hasListeners("smsShared")) {
                pendingPayload = parsed;
            } else {
                pendingPayload = null;
            }
        }

        if (pluginRef != null && pluginRef.hasListeners("smsShared")) {
            JSObject event = toJsObject(parsed);
            pluginRef.notifyListeners("smsShared", event);
        }
    }

    @PluginMethod
    public void consumePendingShare(PluginCall call) {
        ShareIntentProcessor.ParsedSharePayload payload;
        synchronized (QUEUE_LOCK) {
            payload = pendingPayload;
            pendingPayload = null;
        }

        JSObject result = new JSObject();
        if (payload == null) {
            result.put("hasShare", false);
        } else {
            result.put("hasShare", true);
            result.put("payload", toJsObject(payload));
        }
        call.resolve(result);
    }

    private static JSObject toJsObject(ShareIntentProcessor.ParsedSharePayload payload) {
        JSObject obj = new JSObject();
        obj.put("originalMessage", payload.originalMessage);
        if (payload.sender != null) {
            obj.put("sender", payload.sender);
        }
        obj.put("fingerprint", payload.fingerprint);
        obj.put("receivedAtMs", payload.receivedAtMs);
        obj.put("source", "share-intent");
        return obj;
    }
}
