package io.github.runsecure.hkdfguard.diagnostics;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.metrics.SdkMeterProvider;
import io.opentelemetry.sdk.metrics.data.LongPointData;
import io.opentelemetry.sdk.testing.exporter.InMemoryMetricReader;
import org.junit.jupiter.api.Test;
import org.slf4j.event.Level;

class CacheMetricsAndLoggerTest {
    @Test
    void cacheMetricsOperations_ReportsMeasurementsWithTheirTags_OnTheCacheMeter() {
        var reader = InMemoryMetricReader.create();
        var sdk = OpenTelemetrySdk.builder().setMeterProvider(SdkMeterProvider.builder().registerMetricReader(reader).build()).build();
        HkdfGuardTelemetry.setOpenTelemetry(sdk);
        try {
            CacheMetrics.operations().add(1, Attributes.of(AttributeKey.stringKey(AttributeNames.RESULT), "success"));

            var metric = reader.collectAllMetrics().stream()
                    .filter(m -> m.getName().equals(MetricNames.Cache.OPERATIONS))
                    .findFirst().orElseThrow();
            assertEquals(HkdfGuardTelemetry.CACHE.getSourceName(), metric.getInstrumentationScopeInfo().getName());
            assertEquals(CacheMetrics.OPERATIONS_UNIT, metric.getUnit());
            LongPointData point = metric.getLongSumData().getPoints().iterator().next();
            assertEquals(1, point.getValue());
            assertEquals("success", point.getAttributes().get(AttributeKey.stringKey(AttributeNames.RESULT)));
        } finally {
            HkdfGuardTelemetry.setOpenTelemetry(null);
            sdk.close();
        }
    }

    @Test
    void cacheMetricsOperations_FollowsAnSdkInstalledAfterFirstUse() {
        CacheMetrics.operations().add(1); // no SDK yet: a no-op
        var reader = InMemoryMetricReader.create();
        var sdk = OpenTelemetrySdk.builder().setMeterProvider(SdkMeterProvider.builder().registerMetricReader(reader).build()).build();
        HkdfGuardTelemetry.setOpenTelemetry(sdk);
        try {
            CacheMetrics.operations().add(2);

            assertSame(CacheMetrics.operations(), CacheMetrics.operations());
            assertTrue(reader.collectAllMetrics().stream()
                    .anyMatch(m -> m.getName().equals(MetricNames.Cache.OPERATIONS)
                            && m.getLongSumData().getPoints().iterator().next().getValue() == 2));
        } finally {
            HkdfGuardTelemetry.setOpenTelemetry(null);
            sdk.close();
        }
    }

    @Test
    void sensitiveOperationLogged_WritesADebugEntryNamingTheOperationAndName() {
        var logger = new RecordingLogger();

        HkdfGuardLog.sensitiveOperationLogged(logger, "hkdfguard.cache.add", "item");

        var entry = single(logger);
        assertEquals(Level.DEBUG, entry.level());
        assertEquals(1, entry.eventId());
        assertEquals("hkdfguard.cache.add completed for item.", entry.message());
    }

    /** Security review P-13: a name can't start a log line of its own. */
    @Test
    void sensitiveOperationLogged_KeepsANameOnOneLine() {
        var logger = new RecordingLogger();

        HkdfGuardLog.sensitiveOperationLogged(logger, "hkdfguard.cache.add", "item.\r\nERROR forged\u2028\u001b[2K\u202e");

        assertEquals("hkdfguard.cache.add completed for item.??ERROR forged??[2K?.", single(logger).message());
    }

    @Test
    void sensitiveOperationLogged_KeepsALongSecretNameWhole_AndCutsAnEndlessOne() {
        var logger = new RecordingLogger();
        var longest = "a/b#".repeat(LogText.MAX_QUOTED_PATH_LENGTH / 4);

        HkdfGuardLog.sensitiveOperationLogged(logger, "op", longest);
        HkdfGuardLog.sensitiveOperationLogged(logger, "op", longest + "x");
        HkdfGuardLog.sensitiveOperationLogged(logger, "op", null);

        var entries = logger.entries();
        assertEquals("op completed for " + longest + ".", entries.get(0).message());
        assertEquals("op completed for " + longest + "... (1025 characters).", entries.get(1).message());
        assertEquals("op completed for null.", entries.get(2).message());
    }

    @Test
    void operationFailed_WritesAnErrorEntryCarryingTheException() {
        var logger = new RecordingLogger();
        var failure = new IllegalStateException("boom");

        HkdfGuardLog.operationFailed(logger, "hkdfguard.cache.add", failure);

        var entry = single(logger);
        assertEquals(Level.ERROR, entry.level());
        assertEquals(2, entry.eventId());
        assertEquals("hkdfguard.cache.add failed.", entry.message());
        assertEquals("java.lang.IllegalStateException", assertInstanceOf(RedactedException.class, entry.exception()).getMessage());
        assertArrayEquals(failure.getStackTrace(), entry.exception().getStackTrace());
    }

    @Test
    void ephemeralKeyRotated_WritesAnInformationEntryNamingTheNewVersion() {
        var logger = new RecordingLogger();

        HkdfGuardLog.ephemeralKeyRotated(logger, 8);

        var entry = single(logger);
        assertEquals(Level.INFO, entry.level());
        assertEquals(6, entry.eventId());
        assertEquals("Ephemeral key rotated: version 8 is now current.", entry.message());
    }

    @Test
    void ephemeralKeyRotationFailed_WritesAnErrorEntryNamingTheVersionStillCurrent() {
        var logger = new RecordingLogger();
        var failure = new IllegalStateException("KEK unavailable");

        HkdfGuardLog.ephemeralKeyRotationFailed(logger, 7, failure);

        var entry = single(logger);
        assertEquals(Level.ERROR, entry.level());
        assertEquals(7, entry.eventId());
        assertEquals("Ephemeral key rotation failed; version 7 stays current until the next attempt.", entry.message());
        assertEquals("java.lang.IllegalStateException", assertInstanceOf(RedactedException.class, entry.exception()).getMessage());
        assertArrayEquals(failure.getStackTrace(), entry.exception().getStackTrace());
    }

    @Test
    void ephemeralKeyRotationStarted_WritesAnInformationEntryNamingTheVersionAndWhy() {
        var logger = new RecordingLogger();

        HkdfGuardLog.ephemeralKeyRotationStarted(logger, 7, "its encryption budget is spent");

        var entry = single(logger);
        assertEquals(Level.INFO, entry.level());
        assertEquals(14, entry.eventId());
        assertEquals("Early ephemeral key rotation started: version 7 can no longer encrypt (its encryption budget is spent).", entry.message());
    }

    @Test
    void ephemeralKeyRetiredAndRetirementFailed_CarryTheirEventIds() {
        var logger = new RecordingLogger();

        HkdfGuardLog.ephemeralKeyRetired(logger, 2);
        HkdfGuardLog.ephemeralKeyRetirementFailed(logger, 3, new IllegalStateException());
        HkdfGuardLog.encryptionBudgetWarning(logger, 2, 10);

        var entries = logger.entries();
        assertEquals(8, entries.get(0).eventId());
        assertEquals(9, entries.get(1).eventId());
        assertEquals(10, entries.get(2).eventId());
        assertEquals(Level.WARN, entries.get(2).level());
        assertEquals("This key has performed 2 encryptions of its 10 limit; rotate it before the limit, when it stops encrypting.",
                entries.get(2).message());
    }

    @Test
    void anException_IsLoggedWhole_OnlyWithSensitiveLoggingOn() {
        var logger = new RecordingLogger();
        var failure = new IllegalStateException("secret 'prod/db-password' was refused");

        HkdfGuardLog.operationFailed(logger, "hkdfguard.cache.add", failure);
        HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED.setSensitiveLoggingEnabled(true);
        try {
            HkdfGuardLog.operationFailed(logger, "hkdfguard.cache.add", failure);
        } finally {
            HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED.setSensitiveLoggingEnabled(false);
        }

        assertFalse(logger.entries().get(0).exception().toString().contains("db-password"));
        assertSame(failure, logger.entries().get(1).exception());
    }

    @Test
    void logMessages_WhenTheLevelIsDisabled_WriteNothing() {
        var logger = new RecordingLogger(false);

        HkdfGuardLog.sensitiveOperationLogged(logger, "hkdfguard.cache.add", "item");
        HkdfGuardLog.operationFailed(logger, "hkdfguard.cache.add", new IllegalStateException());
        HkdfGuardLog.ephemeralKeyRotationStarted(logger, 1, "spent");
        HkdfGuardLog.ephemeralKeyRotated(logger, 1);
        HkdfGuardLog.ephemeralKeyRotationFailed(logger, 1, new IllegalStateException());
        HkdfGuardLog.backgroundTaskTerminated(logger, "ephemeral key rotation", "", new IllegalStateException());

        assertTrue(logger.entries().isEmpty());
    }

    /** Security review I-2: turning sensitive logging on is a warning; off, information. */
    @Test
    void sensitiveLoggingChanged_WarnsWhenTurnedOn() {
        var on = new RecordingLogger();
        HkdfGuardLog.sensitiveLoggingChanged(on, "HkdfGuard", true);
        var entry = single(on);
        assertEquals(Level.WARN, entry.level());
        assertEquals(HkdfGuardLog.SENSITIVE_LOGGING_CHANGED, entry.eventId());
        assertTrue(entry.message().contains("turned on for HkdfGuard"), entry.message());

        var off = new RecordingLogger();
        HkdfGuardLog.sensitiveLoggingChanged(off, "HkdfGuard", false);
        assertEquals(Level.INFO, single(off).level());
    }

    /**
     * Security review I-5: a plaintext key is a warning at every load - naming its file, quoted,
     * only while sensitive logging is on.
     */
    @Test
    void unprotectedPrivateKeyLoaded_IsAWarning_QuotingThePathOnlyWithSensitiveLogging() {
        var logger = new RecordingLogger();
        HkdfGuardLog.unprotectedPrivateKeyLoaded(logger, "/etc/tls/key.pem");
        var entry = single(logger);
        assertEquals(Level.WARN, entry.level());
        assertEquals(HkdfGuardLog.UNPROTECTED_PRIVATE_KEY_LOADED, entry.eventId());
        assertFalse(entry.message().contains("key.pem"), entry.message());

        var sensitive = new RecordingLogger();
        HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(true);
        try {
            HkdfGuardLog.unprotectedPrivateKeyLoaded(sensitive, "/etc/tls/key.pem\nforged");
        } finally {
            HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(false);
        }
        var named = single(sensitive);
        assertEquals(HkdfGuardLog.UNPROTECTED_PRIVATE_KEY_LOADED, named.eventId());
        assertTrue(named.message().contains("'/etc/tls/key.pem?forged'"), named.message());
    }

    @Test
    void logMessages_WithANullLogger_DoNothing() {
        assertDoesNotThrow(() -> HkdfGuardLog.ephemeralKeyRotationStarted(null, 1, "spent"));
        assertDoesNotThrow(() -> HkdfGuardLog.operationFailed(null, "op", new IllegalStateException()));
        assertDoesNotThrow(() -> HkdfGuardLog.backgroundTaskTerminated(null, "task", "", new IllegalStateException()));
    }

    private static RecordingLogger.Entry single(RecordingLogger logger) {
        var entries = logger.entries();
        assertEquals(1, entries.size());
        return entries.getFirst();
    }
}
