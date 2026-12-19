package ai.loanshield.app.sms;

import static org.junit.Assert.*;

import java.util.Arrays;
import java.util.Collections;
import org.junit.Test;

/**
 * Phase 2 isolated unit tests verifying incoming SMS assembly, multipart handling,
 * unknown/empty/duplicate SMS, explicit consent & OTP privacy defaults, Default SMS role
 * honesty, quarantine/undo recovery, and AI outage fallback behavior.
 */
public class Phase2SmsIntegrationTest {

    private static SmsConsentConfig buildConsentedAlertOnlyConfig() {
        return new SmsConsentConfig(
            "user-uuid-1",
            "device-uuid-1",
            true,
            false,
            true,
            true,
            false
        );
    }

    private static SmsConsentConfig buildConsentedFullRoleConfig() {
        return new SmsConsentConfig(
            "user-uuid-1",
            "device-uuid-1",
            true,
            false,
            true,
            true,
            true
        );
    }

    @Test
    public void testLegitimatePhishingFraudLoanBankingOtpAndTamilSmsAssembly() {
        SmsMultipartAssembler assembler = new SmsMultipartAssembler(5000L);

        IncomingSmsRecord legit = assembler.assembleParts(
            "user-uuid-1",
            "device-uuid-1",
            "VK-HDFCBK",
            Collections.singletonList("Your monthly home loan statement for December is ready in our official banking app."),
            1700000001000L,
            1700000001100L
        );
        assertNotNull(legit);
        assertFalse(legit.unknownSender);
        assertEquals(64, legit.senderHash.length());
        assertEquals(IncomingSmsRecord.Classification.PENDING_ANALYSIS, legit.classification);

        IncomingSmsRecord tamilFraud = assembler.assembleParts(
            "user-uuid-1",
            "device-uuid-1",
            "+919876501234",
            Arrays.asList(
                "உங்கள் ₹3 lakh உடனடி கடன் தயார். ",
                "பணம் பெற ₹999 செயல்பாட்டு கட்டணம் http://hdfc-kyc-update.tk/verify மூலம் அனுப்பவும்."
            ),
            1700000002000L,
            1700000002100L
        );
        assertNotNull(tamilFraud);
        assertEquals(2, tamilFraud.partCount);
        assertTrue(tamilFraud.messageBody.contains("உங்கள் ₹3 lakh உடனடி கடன் தயார்."));
        assertTrue(tamilFraud.messageBody.contains("http://hdfc-kyc-update.tk/verify"));
    }

    @Test
    public void testOtpMaskingAndPrivacyDefaultHidesBodyWhenConsentFalse() {
        SmsMultipartAssembler assembler = new SmsMultipartAssembler(5000L);
        IncomingSmsRecord otpMsg = assembler.assembleParts(
            "user-uuid-1",
            "device-uuid-1",
            "AD-SBIBNK",
            Collections.singletonList("Dear customer, 482910 is your OTP for loan login. Never share it."),
            1700000003000L,
            1700000003100L
        );
        assertNotNull(otpMsg);
        assertTrue(otpMsg.containsOtpOrSecretPattern());
        assertNull("Preview MUST be null when fullBodyStorageConsented=false", otpMsg.buildSafePreview(false));
        assertEquals(
            "[OTP/verification code message hidden for security]",
            otpMsg.buildSafePreview(true)
        );
        String logLine = otpMsg.toRedactedLogSummary();
        assertFalse("Log output must NEVER contain OTP digits or SMS body", logLine.contains("482910"));
        assertFalse("Log output must NEVER expose raw sender", logLine.contains("AD-SBIBNK"));
    }

    @Test
    public void testUnknownSenderMalformedEmptyAndDuplicateSuppression() {
        SmsMultipartAssembler assembler = new SmsMultipartAssembler(5000L);

        assertNull(assembler.assembleParts("user-1", "dev-1", "BK-TEST", Collections.emptyList(), 1000L, 1000L));
        assertNull(assembler.assembleParts("user-1", "dev-1", "BK-TEST", Collections.singletonList("   \n\t "), 1000L, 1000L));
        assertNull(assembler.assembleParts("user-1", "dev-1", "BK-TEST", Collections.singletonList("\u0000"), 1000L, 1000L));

        IncomingSmsRecord unknownSenderMsg = assembler.assembleParts(
            "user-1",
            "dev-1",
            "   ",
            Collections.singletonList("Pay Rs 500 registration fee now!"),
            1000L,
            1000L
        );
        assertNotNull(unknownSenderMsg);
        assertTrue(unknownSenderMsg.unknownSender);
        assertEquals(SmsMultipartAssembler.UNKNOWN_SENDER_LABEL, unknownSenderMsg.senderRaw);

        // Duplicate delivery inside 5000ms window must be suppressed
        assertNull(
            assembler.assembleParts(
                "user-1",
                "dev-1",
                "   ",
                Collections.singletonList("Pay Rs 500 registration fee now!"),
                1000L,
                3000L
            )
        );
        // Delivery after window expires is allowed cleanly
        assertNotNull(
            assembler.assembleParts(
                "user-1",
                "dev-1",
                "   ",
                Collections.singletonList("Pay Rs 500 registration fee now!"),
                1000L,
                7000L
            )
        );
    }

    @Test
    public void testConsentPermissionsAndDefaultSmsRoleHonesty() {
        SmsConsentConfig deniedPerm = new SmsConsentConfig("u1", "d1", true, false, true, false, false);
        assertFalse(deniedPerm.canProcessIncomingSms());
        assertEquals(SmsConsentConfig.FilteringCapability.DISABLED, deniedPerm.computeFilteringCapability());

        SmsConsentConfig noConsent = new SmsConsentConfig("u1", "d1", false, true, true, true, true);
        assertFalse("Consent cannot be bypassed by permissions", noConsent.canProcessIncomingSms());
        assertFalse("Full body storage requires smsProcessingConsented", noConsent.fullBodyStorageConsented);

        SmsConsentConfig roleDenied = buildConsentedAlertOnlyConfig();
        assertTrue(roleDenied.canProcessIncomingSms());
        assertEquals(SmsConsentConfig.FilteringCapability.DETECTION_ALERT_ONLY, roleDenied.computeFilteringCapability());

        SmsConsentConfig roleGranted = buildConsentedFullRoleConfig();
        assertEquals(SmsConsentConfig.FilteringCapability.FULL_ROLE_FILTERING, roleGranted.computeFilteringCapability());
    }

    @Test
    public void testFilteringQuarantineReleaseAiFailureAndUserIsolation() {
        SmsMultipartAssembler assembler = new SmsMultipartAssembler(5000L);
        LocalSmsFilterStore store = new LocalSmsFilterStore();

        IncomingSmsRecord spamRaw = assembler.assembleParts(
            "user-uuid-1",
            "device-uuid-1",
            "AX-SCAMMR",
            Collections.singletonList("Instant 5 lakh loan without CIBIL! Pay ₹999 fee today."),
            2000L,
            2000L
        );
        assertNotNull(spamRaw);

        // When Default SMS Role is DENIED, SPAM is flagged only — NEVER reported as actuallyBlockedOnDevice
        IncomingSmsRecord flaggedOnly = store.applyAiDecision(
            spamRaw,
            IncomingSmsRecord.Classification.SPAM,
            91,
            "Advance fee demand",
            "v1.0.0-sklearn",
            SmsConsentConfig.FilteringCapability.DETECTION_ALERT_ONLY
        );
        assertEquals(IncomingSmsRecord.FilteringStatus.FLAGGED_SPAM, flaggedOnly.filteringStatus);
        assertFalse("Must NOT report blocked when Default SMS role is absent", flaggedOnly.actuallyBlockedOnDevice);

        // When Default SMS Role IS held, SPAM moves to QUARANTINED and user can undo/release it
        IncomingSmsRecord quarantined = store.applyAiDecision(
            spamRaw,
            IncomingSmsRecord.Classification.SPAM,
            91,
            "Advance fee demand",
            "v1.0.0-sklearn",
            SmsConsentConfig.FilteringCapability.FULL_ROLE_FILTERING
        );
        assertEquals(IncomingSmsRecord.FilteringStatus.QUARANTINED, quarantined.filteringStatus);
        assertTrue(quarantined.actuallyBlockedOnDevice);

        // Cross-user release attempt must fail cleanly
        assertNull(store.releaseMessage("attacker-user-2", quarantined.clientMessageId));
        assertEquals(0, store.listForUser("attacker-user-2").size());

        // Owner release restores ALLOWED/RELEASED_BY_USER cleanly
        IncomingSmsRecord released = store.releaseMessage("user-uuid-1", quarantined.clientMessageId);
        assertNotNull(released);
        assertEquals(IncomingSmsRecord.FilteringStatus.RELEASED_BY_USER, released.filteringStatus);
        assertEquals(IncomingSmsRecord.Classification.SAFE, released.classification);
        assertFalse(released.actuallyBlockedOnDevice);

        // AI failure must mark PENDING_ANALYSIS — never Safe
        IncomingSmsRecord aiDown = store.markPendingOnAiFailure(spamRaw, "Backend timeout");
        assertEquals(IncomingSmsRecord.Classification.PENDING_ANALYSIS, aiDown.classification);
        assertEquals(IncomingSmsRecord.FilteringStatus.PENDING_ANALYSIS, aiDown.filteringStatus);
        assertFalse(aiDown.actuallyBlockedOnDevice);
    }
}
