package io.github.runsecure.hkdfguard.diagnostics;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** What is logged of an exception: while sensitive logging is off, and a remote service's error text always. */
class RedactedExceptionTest {
    @AfterEach
    void sensitiveLoggingOff() {
        HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(false);
        HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED.setSensitiveLoggingEnabled(false);
    }

    private static Throwable failure() {
        return new IllegalStateException("Vault refused to read 'prod/db-password': permission denied",
                new IOException("/etc/hkdfguard/dek-v3.bin", new IllegalArgumentException("hvs.token")));
    }

    @Test
    void itCarriesTheTypesAndTheStackTrace_AndNoMessage() {
        var failure = failure();

        var redacted = RedactedException.of(failure);

        assertEquals("java.lang.IllegalStateException, caused by java.io.IOException, caused by java.lang.IllegalArgumentException",
                redacted.getMessage());
        assertArrayEquals(failure.getStackTrace(), redacted.getStackTrace());
        assertNull(redacted.getCause());
        var printed = new StringWriter();
        redacted.printStackTrace(new PrintWriter(printed));
        for (var secret : new String[] {"prod/db-password", "permission denied", "dek-v3", "hvs.token"})
            assertFalse(printed.toString().contains(secret), printed.toString());
        assertTrue(printed.toString().contains("RedactedExceptionTest.failure"));
    }

    @Test
    void describe_FollowsCausesOnlySoFar_AndSurvivesALoop() {
        var first = new IllegalStateException("a");
        var second = new IllegalArgumentException("b", first);
        first.initCause(second);
        assertEquals("java.lang.IllegalStateException, caused by java.lang.IllegalArgumentException", RedactedException.describe(first));

        Throwable deep = new IOException("0");
        for (var i = 0; i < 50; i++)
            deep = new RuntimeException("n" + i, deep);
        assertEquals(8, RedactedException.describe(deep).split(", caused by ").length - 1);
        assertEquals("null", RedactedException.describe(null));
    }

    @Test
    void loggable_IsTheExceptionItselfOnlyWhileSensitiveLoggingIsOnSomewhere() {
        var failure = failure();

        assertTrue(HkdfGuardLog.loggable(failure) instanceof RedactedException);
        assertNull(HkdfGuardLog.loggable(null));
        assertFalse(HkdfGuardTelemetry.isAnySensitiveLoggingEnabled());

        for (var component : new ComponentTelemetry[] {HkdfGuardTelemetry.CACHE, HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED}) {
            component.setSensitiveLoggingEnabled(true);
            assertTrue(HkdfGuardTelemetry.isAnySensitiveLoggingEnabled());
            assertSame(failure, HkdfGuardLog.loggable(failure));
            component.setSensitiveLoggingEnabled(false);
            assertTrue(HkdfGuardLog.loggable(failure) instanceof RedactedException);
        }
    }

    // As VaultRequestException is: a message quoting what the service said.
    private static final class RemoteFailure extends RuntimeException implements RemoteErrorText {
        RemoteFailure(String message) {
            super(message);
        }

        @Override
        public String redactedMessage() {
            return "Vault answered 403 Forbidden.";
        }
    }

    private static String printed(Throwable exception) {
        var printed = new StringWriter();
        exception.printStackTrace(new PrintWriter(printed));
        return printed.toString();
    }

    @Test
    void withoutRemoteErrorText_LeavesAnExceptionThatQuotesNoService_AsItIs() {
        var failure = failure();

        assertSame(failure, RedactedException.withoutRemoteErrorText(failure));
        assertNull(RedactedException.withoutRemoteErrorText(null));
    }

    @Test
    void withoutRemoteErrorText_ReplacesOnlyTheServicesText_AndKeepsTheChainAndItsStackTraces() {
        var remote = new RemoteFailure("403: permission denied on policy 'payments-admin'");
        var failure = new IllegalStateException("Couldn't unwrap the key 'payments'", remote);

        var shown = RedactedException.withoutRemoteErrorText(failure);

        assertNotSame(failure, shown);
        assertEquals("java.lang.IllegalStateException: Couldn't unwrap the key 'payments'", shown.getMessage());
        assertArrayEquals(failure.getStackTrace(), shown.getStackTrace());
        assertEquals(RemoteFailure.class.getName() + ": Vault answered 403 Forbidden.", shown.getCause().getMessage());
        assertArrayEquals(remote.getStackTrace(), shown.getCause().getStackTrace());
        assertNull(shown.getCause().getCause());
        assertFalse(printed(shown).contains("payments-admin"), printed(shown));
    }

    @Test
    void withoutRemoteErrorText_DropsWhatTheChainSuppressed_WhenThatQuotesAService() {
        var failure = new IllegalStateException("The pipeline write failed.");
        failure.addSuppressed(new RuntimeException("An earlier attempt", new RemoteFailure("permission denied on 'payments-admin'")));

        var shown = RedactedException.withoutRemoteErrorText(failure);

        assertEquals("java.lang.IllegalStateException: The pipeline write failed.", shown.getMessage());
        assertEquals(0, shown.getSuppressed().length);
        assertFalse(printed(shown).contains("payments-admin"), printed(shown));
    }

    @Test
    void loggable_LeavesAServicesErrorTextOut_EvenWhileSensitiveLoggingIsOn() {
        var failure = new IllegalStateException("Couldn't read 'prod/db'", new RemoteFailure("permission denied on 'payments-admin'"));
        HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(true);

        var logged = HkdfGuardLog.loggable(failure);

        assertTrue(printed(logged).contains("prod/db"), printed(logged));
        assertTrue(printed(logged).contains("Vault answered 403 Forbidden."), printed(logged));
        assertFalse(printed(logged).contains("payments-admin"), printed(logged));
    }
}
