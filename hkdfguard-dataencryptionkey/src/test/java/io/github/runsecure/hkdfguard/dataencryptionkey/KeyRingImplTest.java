package io.github.runsecure.hkdfguard.dataencryptionkey;

import static io.github.runsecure.hkdfguard.dataencryptionkey.Futures.await;
import static io.github.runsecure.hkdfguard.dataencryptionkey.TestKeys.utf8;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatProvider;
import io.github.runsecure.hkdfguard.abstractions.KeyTrackingValue;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import java.util.NoSuchElementException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class KeyRingImplTest {
    private static KeyRingImpl ring() {
        return new KeyRingImpl(new DefaultFormatProviderImpl());
    }

    @Test
    void currentVersion_BeforeAnyAdd_ThrowsIllegalState() {
        try (var ring = ring()) {
            assertThrows(IllegalStateException.class, ring::getCurrentVersion);
            assertThrows(IllegalStateException.class, ring::getCurrent);
        }
    }

    @Test
    void theHighestVersionAdded_IsCurrent_WhateverTheOrder() {
        try (var ring = ring()) {
            ring.add(1, TestKeys.newKey());
            assertEquals(1, ring.getCurrentVersion());
            ring.add(5, TestKeys.newKey());
            assertEquals(5, ring.getCurrentVersion());
            ring.add(3, TestKeys.newKey());
            assertEquals(5, ring.getCurrentVersion());
        }
    }

    @Test
    void add_WithSensitiveLoggingEnabled_StillWorks() {
        TestKeys.withSensitiveLogging(() -> {
            try (var ring = ring()) {
                ring.add(1, TestKeys.newKey());
                assertEquals(1, ring.getCurrentVersion());
            }
        });
    }

    @Test
    void add_ADuplicateVersion_Throws_AndLeavesOwnershipWithTheCaller() {
        var ring = ring();
        ring.add(1, TestKeys.newKey());
        var rejected = TestKeys.newKey();

        assertThrows(IllegalArgumentException.class, () -> ring.add(1, rejected));
        ring.close();

        assertTrue(rejected.encrypt(utf8("value")).length > 0);
        rejected.close();
    }

    @Test
    void getAndFind_ReturnTheRegisteredKey_OrReportAMiss() {
        try (var ring = ring()) {
            var key = TestKeys.newKey();
            ring.add(3, key);

            assertSame(key, ring.get(3));
            assertSame(key, ring.find(3).orElseThrow());
            assertTrue(ring.find(999).isEmpty());
            assertThrows(NoSuchElementException.class, () -> ring.get(999));

            var current = ring.getCurrent();
            assertEquals(3, current.version());
            assertSame(key, current.key());
        }
    }

    @Test
    void createProtector_UsesTheRingsFormatProvider() {
        var recording = new RecordingFormatProvider();
        try (var ring = new KeyRingImpl(recording)) {
            ring.add(1, TestKeys.newKey());

            var formatted = ring.createProtector("purpose").encrypt("hello");
            assertTrue(recording.formatCalled);

            var result = new char[16];
            assertEquals("hello", new String(result, 0, ring.createProtector("purpose").decrypt(formatted, result)));
            assertTrue(recording.parseCalled);
        }
    }

    @Test
    void close_ClosesEveryClosableKey_AndLeavesOthersAlone() {
        var ring = ring();
        var first = TestKeys.newKey();
        var tracking = new TestKeys.TrackingKey();
        ring.add(1, first);
        ring.add(2, tracking);
        ring.add(3, new TestKeys.NonClosableKey());

        ring.close();

        assertThrows(IllegalStateException.class, () -> first.encrypt(utf8("value")));
        assertTrue(tracking.closed);
    }

    @Test
    void close_KeepsGoingWhenAKeyFailsToClose() {
        var ring = ring();
        var failing = new TestKeys.TrackingKey(true);
        var after = new TestKeys.TrackingKey();
        ring.add(1, failing);
        ring.add(2, after);

        assertDoesNotThrow(ring::close);
        assertTrue(after.closed);
    }

    // Telemetry whose spans throw on addEvent and end, as a broken exporter or SDK might.
    private static Object throwingTelemetry(Class<?> type) {
        return java.lang.reflect.Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, (proxy, method, args) -> {
            var name = method.getName();
            if (name.equals("addEvent") || name.equals("end"))
                throw new IllegalStateException("telemetry failed");
            var returns = method.getReturnType();
            if (returns == io.opentelemetry.context.Scope.class)
                return io.opentelemetry.context.Scope.noop();
            if (returns == io.opentelemetry.api.trace.SpanContext.class)
                return io.opentelemetry.api.trace.SpanContext.getInvalid();
            if (returns == io.opentelemetry.context.propagation.ContextPropagators.class)
                return io.opentelemetry.context.propagation.ContextPropagators.noop();
            if (returns == io.opentelemetry.context.Context.class)
                return io.opentelemetry.context.Context.root();
            if (returns == boolean.class)
                return true;
            if (returns == int.class || returns == long.class)
                return 0;
            if (name.equals("hashCode"))
                return System.identityHashCode(proxy);
            if (name.equals("equals"))
                return proxy == args[0];
            if (name.equals("toString"))
                return type.getSimpleName();
            if (returns.isInterface() && returns.getName().startsWith("io.opentelemetry.api"))
                return throwingTelemetry(returns);
            return null;
        });
    }

    // 2026-12-23 L-12: once add has registered a key it doesn't throw, even when its telemetry
    // does - its caller (a rotation) would take that to mean the key is still its own, and close
    // the key the ring had just made current.
    @Test
    void add_DoesntThrowOnceTheKeyIsRegistered_EvenWhenTelemetryThrows() {
        try (var ring = ring()) {
            io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry.setOpenTelemetry(
                    (io.opentelemetry.api.OpenTelemetry) throwingTelemetry(io.opentelemetry.api.OpenTelemetry.class));
            try {
                TestKeys.withSensitiveLogging(() -> {
                    ring.add(1, TestKeys.newKey());
                    ring.add(2, TestKeys.newKey());
                    // A refused add still throws.
                    assertThrows(IllegalArgumentException.class, () -> ring.add(2, new TestKeys.NonClosableKey()));
                });
            } finally {
                io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry.setOpenTelemetry(null);
            }

            // Registered, current, and not closed.
            assertEquals(2, ring.getCurrentVersion());
            var result = new char[16];
            var protector = ring.createProtector("purpose");
            assertEquals("v", new String(result, 0, protector.decrypt(protector.encrypt("v"), result)));
        }
    }

    // 2026-12-23 I-14: closeAsync while another thread is still closing keys completes only once
    // that close has closed them all.
    @Test
    void closeAsync_DuringAnotherThreadsClose_CompletesWhenItsKeysAreClosed() throws Exception {
        var ring = ring();
        var closing = new java.util.concurrent.CountDownLatch(1);
        var release = new java.util.concurrent.CountDownLatch(1);
        var closed = new java.util.concurrent.atomic.AtomicBoolean();
        class SlowKey extends TestKeys.NonClosableKey implements AutoCloseable {
            @Override
            public void close() {
                closing.countDown();
                try {
                    release.await();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                closed.set(true);
            }
        }
        var slow = new SlowKey();
        ring.add(1, slow);
        var closer = Thread.ofPlatform().start(ring::close);
        closing.await();

        var pending = ring.closeAsync();

        Thread.sleep(50);
        assertTrue(!pending.isDone(), "closeAsync completed while a key was still being closed");
        release.countDown();
        await(pending);
        assertTrue(closed.get());
        closer.join();
    }

    @Test
    void closeAsync_ClosesEveryKey_AndCloseTwiceIsSafe() {
        var ring = ring();
        var key = TestKeys.newKey();
        ring.add(1, key);

        await(ring.closeAsync());
        await(ring.closeAsync());
        ring.close();

        assertThrows(IllegalStateException.class, () -> key.encrypt(utf8("value")));
        var late = TestKeys.newKey();
        assertThrows(IllegalStateException.class, () -> ring.add(2, late));
        late.close();
    }

    @ParameterizedTest
    @ValueSource(ints = {Integer.MIN_VALUE, -1, 0, Integer.MAX_VALUE})
    void anyIntVersion_BecomesCurrent_AndEncryptsAndDecrypts(int version) {
        try (var ring = ring()) {
            ring.add(version, TestKeys.newKey());

            assertEquals(version, ring.getCurrentVersion());
            assertEquals(version, ring.getCurrent().version());
            var protector = ring.createProtector("range");
            var formatted = protector.encrypt("value");
            var result = new char[protector.getMaxDecryptedLength(formatted)];
            assertEquals("value", new String(result, 0, protector.decrypt(formatted, result)));
        }
    }

    @Test
    void minValue_IsReplacedByAnyHigherVersion_AndNeverReplacesOne() {
        try (var ring = ring(); var other = ring()) {
            ring.add(Integer.MIN_VALUE, TestKeys.newKey());
            ring.add(5, TestKeys.newKey());
            assertEquals(5, ring.getCurrentVersion());

            other.add(5, TestKeys.newKey());
            other.add(Integer.MIN_VALUE, TestKeys.newKey());
            assertEquals(5, other.getCurrentVersion());
        }
    }

    /** A real format provider that records being used. */
    static final class RecordingFormatProvider implements EncryptedFormatProvider {
        private final DefaultFormatProviderImpl inner = new DefaultFormatProviderImpl();
        volatile boolean formatCalled;
        volatile boolean parseCalled;

        @Override
        public String format(int keyVersion, byte[] value, int length) {
            formatCalled = true;
            return inner.format(keyVersion, value, length);
        }

        @Override
        public KeyTrackingValue parse(CharSequence encrypted) {
            parseCalled = true;
            return inner.parse(encrypted);
        }

        @Override
        public int getMaxDecryptedLength(CharSequence encrypted) {
            return inner.getMaxDecryptedLength(encrypted);
        }
    }
}
