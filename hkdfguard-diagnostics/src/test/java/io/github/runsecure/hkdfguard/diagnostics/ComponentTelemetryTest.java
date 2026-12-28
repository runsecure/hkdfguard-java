package io.github.runsecure.hkdfguard.diagnostics;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.sdk.OpenTelemetrySdk;
import io.opentelemetry.sdk.testing.exporter.InMemorySpanExporter;
import io.opentelemetry.sdk.trace.SdkTracerProvider;
import io.opentelemetry.sdk.trace.data.SpanData;
import io.opentelemetry.sdk.trace.export.SimpleSpanProcessor;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

class ComponentTelemetryTest {
    private InMemorySpanExporter exporter;
    private OpenTelemetrySdk sdk;

    static Stream<ComponentTelemetry> allComponents() {
        return Stream.of(HkdfGuardTelemetry.ROOT, HkdfGuardTelemetry.CACHE, HkdfGuardTelemetry.DATA_PROTECTION,
                HkdfGuardTelemetry.ENCRYPTED_CONFIGURATION, HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED);
    }

    @BeforeEach
    void installSdk() {
        exporter = InMemorySpanExporter.create();
        sdk = OpenTelemetrySdk.builder()
                .setTracerProvider(SdkTracerProvider.builder().addSpanProcessor(SimpleSpanProcessor.create(exporter)).build())
                .build();
        HkdfGuardTelemetry.setOpenTelemetry(sdk);
    }

    @AfterEach
    void removeSdk() {
        HkdfGuardTelemetry.setOpenTelemetry(null);
        sdk.close();
    }

    @ParameterizedTest
    @MethodSource("allComponents")
    void spans_AreReportedUnderTheComponentsScopeName(ComponentTelemetry component) {
        try (var ignored = component.startSpan("test-span")) {
            // nothing
        }

        assertEquals(component.getSourceName(), single().getInstrumentationScopeInfo().getName());
    }

    @Test
    void recordException_WithNullSpan_DoesNotThrow() {
        assertDoesNotThrow(() -> ComponentTelemetry.recordException(null, new IllegalStateException("boom")));
    }

    @ParameterizedTest
    @MethodSource("allComponents")
    void recordException_WithARealSpan_RecordsExceptionAndErrorStatus(ComponentTelemetry component) {
        try (var scope = component.startSpan("test-span")) {
            scope.recordException(new IllegalStateException("boom"));
        }

        var span = single();
        assertEquals(StatusCode.ERROR, span.getStatus().getStatusCode());
        // Its type alone: a message may quote a secret's name, a path or a server's reply.
        assertEquals("java.lang.IllegalStateException", span.getStatus().getDescription());
        var event = span.getEvents().stream().filter(e -> e.getName().equals("exception")).findFirst().orElseThrow();
        assertEquals(Map.of(AttributeKey.stringKey("exception.type"), "java.lang.IllegalStateException"), event.getAttributes().asMap());
    }

    @ParameterizedTest
    @MethodSource("allComponents")
    void recordException_WithSensitiveLoggingOn_RecordsTheWholeException(ComponentTelemetry component) {
        component.setSensitiveLoggingEnabled(true);
        try (var scope = component.startSpan("test-span")) {
            scope.recordException(new IllegalStateException("boom", new java.io.IOException("inner")));
        } finally {
            component.setSensitiveLoggingEnabled(false);
        }

        var span = single();
        assertEquals(StatusCode.ERROR, span.getStatus().getStatusCode());
        assertEquals("boom", span.getStatus().getDescription());
        var event = span.getEvents().stream().filter(e -> e.getName().equals("exception")).findFirst().orElseThrow();
        assertEquals("boom", event.getAttributes().get(AttributeKey.stringKey("exception.message")));
        assertTrue(event.getAttributes().get(AttributeKey.stringKey("exception.stacktrace")).contains("inner"));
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

    @Test
    void recordException_WithSensitiveLoggingOn_LeavesAServicesErrorTextOut_ButNamesTheType() {
        HkdfGuardTelemetry.CACHE.setSensitiveLoggingEnabled(true);
        try (var scope = HkdfGuardTelemetry.CACHE.startSpan("test-span")) {
            scope.recordException(new RemoteFailure("permission denied on policy 'payments-admin'"));
        } finally {
            HkdfGuardTelemetry.CACHE.setSensitiveLoggingEnabled(false);
        }

        var span = single();
        assertEquals("Vault answered 403 Forbidden.", span.getStatus().getDescription());
        var event = span.getEvents().stream().filter(e -> e.getName().equals("exception")).findFirst().orElseThrow();
        assertEquals(RemoteFailure.class.getName(), event.getAttributes().get(AttributeKey.stringKey("exception.type")));
        assertEquals("Vault answered 403 Forbidden.", event.getAttributes().get(AttributeKey.stringKey("exception.message")));
        var recorded = span.getStatus().getDescription() + span.getEvents() + span.getAttributes();
        assertFalse(recorded.contains("payments-admin"), recorded);
    }

    @Test
    void recordException_NamesTheCausesByType_AndKeepsEveryMessageOut() {
        try (var scope = HkdfGuardTelemetry.CACHE.startSpan("test-span")) {
            scope.recordException(new IllegalStateException("secret 'prod/db-password' was refused", new java.io.IOException("/etc/hkdfguard/dek-v3.bin")));
        }

        var span = single();
        assertEquals("java.lang.IllegalStateException, caused by java.io.IOException", span.getStatus().getDescription());
        var recorded = span.getStatus().getDescription() + span.getEvents() + span.getAttributes();
        assertFalse(recorded.contains("db-password"), recorded);
        assertFalse(recorded.contains("dek-v3"), recorded);
    }

    @ParameterizedTest
    @MethodSource("allComponents")
    void logSensitiveOperation_WithNullOrNonRecordingSpan_DoesNotThrow(ComponentTelemetry component) {
        assertDoesNotThrow(() -> component.logSensitiveOperation(null, "test-op"));
        assertDoesNotThrow(() -> component.logSensitiveOperation(Span.getInvalid(), "test-op"));
    }

    @ParameterizedTest
    @MethodSource("allComponents")
    void logSensitiveOperation_WhenDisabled_DoesNotAddEvent(ComponentTelemetry component) {
        var original = component.isSensitiveLoggingEnabled();
        try {
            component.setSensitiveLoggingEnabled(false);
            try (var scope = component.startSpan("test-span")) {
                component.logSensitiveOperation(scope.span(), "test-op", Attributes.of(AttributeKey.stringKey("key"), "value"));
            }

            assertTrue(single().getEvents().isEmpty());
        } finally {
            component.setSensitiveLoggingEnabled(original);
        }
    }

    @ParameterizedTest
    @MethodSource("allComponents")
    void logSensitiveOperation_WhenEnabled_AddsFixedNameEventWithOperationAndDetailAttributes(ComponentTelemetry component) {
        var original = component.isSensitiveLoggingEnabled();
        try {
            component.setSensitiveLoggingEnabled(true);
            try (var scope = component.startSpan("test-span")) {
                component.logSensitiveOperation(scope.span(), "test-op", Attributes.of(AttributeKey.stringKey(AttributeNames.NAME), "item"));
            }

            var events = single().getEvents();
            assertEquals(1, events.size());
            var event = events.getFirst();
            assertEquals(EventNames.SENSITIVE_OPERATION, event.getName());
            assertEquals("test-op", event.getAttributes().get(AttributeKey.stringKey(AttributeNames.OPERATION_NAME)));
            assertEquals("item", event.getAttributes().get(AttributeKey.stringKey(AttributeNames.NAME)));
        } finally {
            component.setSensitiveLoggingEnabled(original);
        }
    }

    /** Security review P-13: a name is quoted on the span as in the log; other details are untouched. */
    @ParameterizedTest
    @MethodSource("allComponents")
    void logSensitiveOperation_QuotesStringDetails(ComponentTelemetry component) {
        var original = component.isSensitiveLoggingEnabled();
        try {
            component.setSensitiveLoggingEnabled(true);
            try (var scope = component.startSpan("test-span")) {
                component.logSensitiveOperation(scope.span(), "test-op", Attributes.of(
                        AttributeKey.stringKey(AttributeNames.NAME), "item\r\nERROR forged\u001b[2K",
                        AttributeKey.longKey(AttributeNames.PLAINTEXT_LENGTH), 12L));
            }

            var attributes = single().getEvents().getFirst().getAttributes();
            assertEquals("item??ERROR forged?[2K", attributes.get(AttributeKey.stringKey(AttributeNames.NAME)));
            assertEquals(12L, attributes.get(AttributeKey.longKey(AttributeNames.PLAINTEXT_LENGTH)));
            assertEquals(3, attributes.size());
        } finally {
            component.setSensitiveLoggingEnabled(original);
        }
    }

    @Test
    void sensitiveLogging_RootSharesItsFlagWithCacheDataProtectionAndEncryptedConfiguration() {
        var original = HkdfGuardTelemetry.ROOT.isSensitiveLoggingEnabled();
        try {
            HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(true);
            assertTrue(HkdfGuardTelemetry.CACHE.isSensitiveLoggingEnabled());
            assertTrue(HkdfGuardTelemetry.DATA_PROTECTION.isSensitiveLoggingEnabled());
            assertTrue(HkdfGuardTelemetry.ENCRYPTED_CONFIGURATION.isSensitiveLoggingEnabled());

            HkdfGuardTelemetry.CACHE.setSensitiveLoggingEnabled(false);
            assertFalse(HkdfGuardTelemetry.ROOT.isSensitiveLoggingEnabled());
            assertFalse(HkdfGuardTelemetry.DATA_PROTECTION.isSensitiveLoggingEnabled());
            assertFalse(HkdfGuardTelemetry.ENCRYPTED_CONFIGURATION.isSensitiveLoggingEnabled());
        } finally {
            HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(original);
        }
    }

    @Test
    void sensitiveLogging_CryptoProviderManaged_IsIndependentFromRoot() {
        var originalRoot = HkdfGuardTelemetry.ROOT.isSensitiveLoggingEnabled();
        var originalCrypto = HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED.isSensitiveLoggingEnabled();
        try {
            HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(false);
            HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED.setSensitiveLoggingEnabled(false);

            HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(true);
            assertFalse(HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED.isSensitiveLoggingEnabled());

            HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(false);
            HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED.setSensitiveLoggingEnabled(true);
            assertFalse(HkdfGuardTelemetry.ROOT.isSensitiveLoggingEnabled());
        } finally {
            HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(originalRoot);
            HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED.setSensitiveLoggingEnabled(originalCrypto);
        }
    }

    @Test
    void theManagedProvidersSource_IsNamedForThePackage_AsInDotnet() {
        assertEquals("HkdfGuard.CryptoProvider.Managed", HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED.getSourceName());
        assertEquals("hkdfguard.crypto_provider_managed.encrypt", SpanNames.CryptoProviderManaged.ENCRYPT);
        assertEquals("hkdfguard.crypto_provider_managed.decrypt", SpanNames.CryptoProviderManaged.DECRYPT);
        assertEquals("hkdfguard.algorithm", AttributeNames.ALGORITHM);
        assertEquals("hkdfguard.trigger", AttributeNames.TRIGGER);
    }

    @Test
    void withoutAConfiguredInstance_TelemetryIsANoOpAndNeverLatchesTheGlobal() {
        HkdfGuardTelemetry.setOpenTelemetry(null);

        try (var scope = HkdfGuardTelemetry.ROOT.startSpan("unrecorded")) {
            assertFalse(scope.span().isRecording());
        }
        assertFalse(io.opentelemetry.api.GlobalOpenTelemetry.isSet());
    }

    private SpanData single() {
        var spans = exporter.getFinishedSpanItems();
        assertEquals(1, spans.size());
        return spans.getFirst();
    }
}
