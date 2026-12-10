package io.github.runsecure.hkdfguard.diagnostics;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** What is logged of an exception while sensitive logging is off. */
class RedactedExceptionTest {
    @AfterEach
    void sensitiveLoggingOff() {
        HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(false);
        HkdfGuardTelemetry.CRYPTO_PROVIDER_AES_GCM256.setSensitiveLoggingEnabled(false);
        HkdfGuardTelemetry.KEY_WRAPPING.setSensitiveLoggingEnabled(false);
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

        for (var component : new ComponentTelemetry[] {HkdfGuardTelemetry.CACHE, HkdfGuardTelemetry.CRYPTO_PROVIDER_AES_GCM256, HkdfGuardTelemetry.KEY_WRAPPING}) {
            component.setSensitiveLoggingEnabled(true);
            assertTrue(HkdfGuardTelemetry.isAnySensitiveLoggingEnabled());
            assertSame(failure, HkdfGuardLog.loggable(failure));
            component.setSensitiveLoggingEnabled(false);
            assertTrue(HkdfGuardLog.loggable(failure) instanceof RedactedException);
        }
    }
}
