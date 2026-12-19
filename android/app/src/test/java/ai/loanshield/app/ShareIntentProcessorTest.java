package ai.loanshield.app;

import static org.junit.Assert.*;

import org.junit.Test;

/**
 * Unit tests for LoanShield AI native Android Share Intent validation, deduplication,
 * Tamil/Unicode preservation, and malformed payload rejection.
 */
public class ShareIntentProcessorTest {

    @Test
    public void testValidSmsTextPreservedVerbatimWithSender() {
        ShareIntentProcessor processor = new ShareIntentProcessor(3000L);
        String rawSms = "From: AD-HDFCBK\nUrgent! Pay ₹999 processing fee via https://bit.ly/fake-loan now.";
        ShareIntentProcessor.ParsedSharePayload parsed = processor.processShare(
            ShareIntentProcessor.ACTION_SEND,
            "text/plain",
            rawSms,
            "SMS from AD-HDFCBK",
            false,
            1000L
        );
        assertNotNull(parsed);
        assertEquals(rawSms, parsed.originalMessage);
        assertEquals("AD-HDFCBK", parsed.sender);
        assertNotNull(parsed.fingerprint);
    }

    @Test
    public void testEmptyAndWhitespaceAndNullRejected() {
        ShareIntentProcessor processor = new ShareIntentProcessor();
        assertNull(processor.processShare(ShareIntentProcessor.ACTION_SEND, "text/plain", null, null, false, 1000L));
        assertNull(processor.processShare(ShareIntentProcessor.ACTION_SEND, "text/plain", "   \n\t  ", null, false, 1000L));
        assertNull(processor.processShare(ShareIntentProcessor.ACTION_SEND, "text/plain", "\u0000\u0000", null, false, 1000L));
    }

    @Test
    public void testMalformedActionAndMimeTypeAndHistoryFlagRejected() {
        ShareIntentProcessor processor = new ShareIntentProcessor();
        assertNull(processor.processShare("android.intent.action.VIEW", "text/plain", "Loan approved", null, false, 1000L));
        assertNull(processor.processShare(ShareIntentProcessor.ACTION_SEND, "application/octet-stream", "Loan approved", null, false, 1000L));
        assertNull(processor.processShare(ShareIntentProcessor.ACTION_SEND, "text/plain", "Loan approved", null, true, 1000L));
    }

    @Test
    public void testDuplicateShareSuppressedWithinWindowAndAllowedLater() {
        ShareIntentProcessor processor = new ShareIntentProcessor(3000L);
        String msg = "Your loan is approved. Share OTP now.";
        assertNotNull(processor.processShare(ShareIntentProcessor.ACTION_SEND, "text/plain", msg, null, false, 1000L));
        assertNull(processor.processShare(ShareIntentProcessor.ACTION_SEND, "text/plain", msg, null, false, 2500L));
        assertNotNull(processor.processShare(ShareIntentProcessor.ACTION_SEND, "text/plain", msg, null, false, 4500L));
    }

    @Test
    public void testTamilUnicodeAndLengthCapPreserved() {
        ShareIntentProcessor processor = new ShareIntentProcessor();
        String tamilMsg = "உங்கள் ₹2 lakh கடன் தயாராக உள்ளது. உடனே ஓடிபி அனுப்பவும்.";
        ShareIntentProcessor.ParsedSharePayload parsed = processor.processShare(
            ShareIntentProcessor.ACTION_SEND,
            "text/plain",
            tamilMsg,
            null,
            false,
            1000L
        );
        assertNotNull(parsed);
        assertEquals(tamilMsg, parsed.originalMessage);

        StringBuilder huge = new StringBuilder();
        for (int i = 0; i < 2500; i++) {
            huge.append('A');
        }
        ShareIntentProcessor.ParsedSharePayload capped = processor.processShare(
            ShareIntentProcessor.ACTION_SEND,
            "text/plain",
            huge.toString(),
            null,
            false,
            2000L
        );
        assertNotNull(capped);
        assertEquals(ShareIntentProcessor.MAX_MESSAGE_CHARS, capped.originalMessage.length());
    }
}
