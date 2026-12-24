package io.github.runsecure.hkdfguard.dataencryptionkey;

import static io.github.runsecure.hkdfguard.dataencryptionkey.Futures.await;
import static io.github.runsecure.hkdfguard.dataencryptionkey.Futures.sleep;
import static io.github.runsecure.hkdfguard.dataencryptionkey.TestKeys.utf8;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import io.github.runsecure.hkdfguard.abstractions.EphemeralKeyStorage;
import io.github.runsecure.hkdfguard.diagnostics.AttributeNames;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardLog;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import io.opentelemetry.api.common.AttributeKey;
import java.time.Duration;
import java.util.List;
import java.util.ArrayList;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.function.BooleanSupplier;
import org.junit.jupiter.api.Test;

/**
 * Early rotation: when the current ephemeral key refuses an encrypt with
 * {@link EncryptionLimitReachedException}, the ring rotates once, in the background, merging
 * reports and starting at most once per minimum gap. The failing call still throws. Key files never
 * rotate early.
 */
class EarlyRotationTest {
    private static final String SERVICE = "com.example.test";

    private static KeyRingBuilder builder(TestKeys.RecordingCryptoProviderFactory factory) {
        return new KeyRingBuilder().withCryptoProviderFactory(factory).withoutEphemeralKeyRotation();
    }

    private static void eventually(BooleanSupplier condition) {
        var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        while (!condition.getAsBoolean()) {
            if (System.nanoTime() > deadline)
                throw new AssertionError("The condition never held.");
            sleep(10);
        }
    }

    private static long countEvent(RecordingLogger logger, int eventId) {
        return logger.entries().stream().filter(e -> e.eventId() != null && e.eventId() == eventId).count();
    }

    @Test
    void anEphemeralKeyAtItsLimit_RotatesEarly_EvenWithoutScheduledRotation_AndTheFailingCallStillThrows() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.ephemeralEncryptLimit = 1;
        var logger = new RecordingLogger();
        try (var ring = await(builder(factory).withEphemeralKey(1).withLogger(logger).buildAsync())) {
            var protector = ring.createProtector("early");
            var underV1 = protector.encrypt("first");

            assertThrows(EncryptionLimitReachedException.class, () -> protector.encrypt("refused"));

            eventually(() -> ring.getCurrentVersion() == 2);
            var underV2 = protector.encrypt("after");
            assertTrue(underV2.startsWith("enc::v2::"));
            var result = new char[16];
            assertEquals("first", new String(result, 0, protector.decrypt(underV1, result)));
            assertEquals(1, countEvent(logger, HkdfGuardLog.EPHEMERAL_KEY_ROTATED));
        }
    }

    @Test
    void anEarlyRotation_RunsTheRotationCallbacks_WithTheNewVersion() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.ephemeralEncryptLimit = 1;
        try (var ring = await(builder(factory).withEphemeralKey(1).buildAsync())) {
            var seen = new java.util.concurrent.CopyOnWriteArrayList<Integer>();
            java.util.function.IntConsumer onRotated = seen::add;
            ring.addRotationCallback(onRotated);
            var protector = ring.createProtector("early");
            protector.encrypt("first");

            assertThrows(EncryptionLimitReachedException.class, () -> protector.encrypt("refused"));

            eventually(() -> !seen.isEmpty());
            assertEquals(List.of(2), List.copyOf(seen));
            java.lang.ref.Reference.reachabilityFence(onRotated);
        }
    }

    @Test
    void anEarlyRotation_LogsThatItStarted_AndTagsItsSpanWithTheLimitTrigger() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.ephemeralEncryptLimit = 1;
        var logger = new RecordingLogger();
        try (var capture = new SpanCapture(); var ring = await(builder(factory).withEphemeralKey(1).withLogger(logger).buildAsync())) {
            var protector = ring.createProtector("early");
            protector.encrypt("first");
            assertThrows(EncryptionLimitReachedException.class, () -> protector.encrypt("refused"));
            // The span ends after the rotation logs, so wait for the span.
            eventually(() -> capture.spans(SpanNames.DataProtection.KEY_RING_ROTATE_EPHEMERAL).size() == 1);

            var started = logger.entries().stream().filter(e -> e.eventId() != null && e.eventId() == HkdfGuardLog.EPHEMERAL_KEY_ROTATION_STARTED).toList();
            assertEquals(1, started.size());
            assertTrue(started.getFirst().message().startsWith("Early ephemeral key rotation started: version 1 can no longer encrypt ("),
                    started.getFirst().message());
            // What the refusal means, not the provider's message, which can name a service.
            assertTrue(started.getFirst().message().endsWith("(its encryption budget, or the native policy's encrypt_max_age_seconds, ran out)."),
                    started.getFirst().message());
            var rotations = capture.spans(SpanNames.DataProtection.KEY_RING_ROTATE_EPHEMERAL);
            assertEquals(1, rotations.size());
            assertEquals(KeyRingImpl.LIMIT_TRIGGER, rotations.getFirst().getAttributes().get(AttributeKey.stringKey(AttributeNames.TRIGGER)));
        }
    }

    @Test
    void manyRefusedEncrypts_AtOnce_StartOneRotation() throws InterruptedException {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.ephemeralEncryptLimit = 0;
        try (var ring = await(builder(factory).withEphemeralKey(1).buildAsync())) {
            var key = ring.get(1);
            var start = new CountDownLatch(1);
            var threads = new ArrayList<Thread>();
            for (var i = 0; i < 16; i++)
                threads.add(Thread.ofPlatform().start(() -> {
                    try {
                        start.await();
                        for (var j = 0; j < 20; j++)
                            assertThrows(EncryptionLimitReachedException.class, () -> key.encrypt(utf8("x")));
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }));
            start.countDown();
            for (var thread : threads)
                thread.join();

            eventually(() -> ring.getCurrentVersion() == 2);
            // The new key refuses too, but within the minimum gap that starts nothing.
            assertThrows(EncryptionLimitReachedException.class, () -> ring.get(2).encrypt(utf8("x")));
            sleep(200);
            assertEquals(2, ring.getCurrentVersion());
            assertEquals(2, factory.createEphemeralCalls.size());
        }
    }

    @Test
    void earlyRotations_StartAtMostOncePerMinimumGap() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.ephemeralEncryptLimit = 0;
        try (var ring = await(builder(factory).withEphemeralKey(1).buildAsync())) {
            assertEquals(Duration.ofMinutes(1), ring.earlyRotationMinimumGap);
            ring.earlyRotationMinimumGap = Duration.ofMillis(400);
            var protector = ring.createProtector("gap");

            assertThrows(EncryptionLimitReachedException.class, () -> protector.encrypt("x"));
            eventually(() -> ring.getCurrentVersion() == 2);

            assertThrows(EncryptionLimitReachedException.class, () -> protector.encrypt("x"));
            sleep(100);
            assertEquals(2, ring.getCurrentVersion());

            sleep(400);
            assertThrows(EncryptionLimitReachedException.class, () -> protector.encrypt("x"));
            eventually(() -> ring.getCurrentVersion() == 3);
        }
    }

    @Test
    void aKeyFileAtItsLimit_NeverRotates() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.keyFileEncryptLimit = 0;
        try (var ring = await(builder(factory).withServiceName(SERVICE).withKeyFile(1, "v1.key").buildAsync())) {
            assertThrows(EncryptionLimitReachedException.class, () -> ring.createProtector("file").encrypt("x"));

            sleep(200);
            assertEquals(1, ring.getCurrentVersion());
            assertTrue(factory.createEphemeralCalls.isEmpty());
        }
    }

    @Test
    void aKeyFileBelowACurrentEphemeralKey_StillNeverRotates_ButTheEphemeralKeyDoes() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.keyFileEncryptLimit = 0;
        factory.ephemeralEncryptLimit = 0;
        try (var ring = await(builder(factory).withServiceName(SERVICE).withKeyFile(1, "v1.key").withEphemeralKey(2).buildAsync())) {
            assertThrows(EncryptionLimitReachedException.class, () -> ring.get(1).encrypt(utf8("x")));
            sleep(200);
            assertEquals(2, ring.getCurrentVersion());

            assertThrows(EncryptionLimitReachedException.class, () -> ring.get(2).encrypt(utf8("x")));
            eventually(() -> ring.getCurrentVersion() == 3);
        }
    }

    @Test
    void aReportAboutAVersionNoLongerCurrent_IsIgnored() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.ephemeralEncryptLimit = 0;
        try (var ring = await(builder(factory).withEphemeralKey(1).buildAsync())) {
            ring.add(2, TestKeys.newKey());

            assertThrows(EncryptionLimitReachedException.class, () -> ring.get(1).encrypt(utf8("x")));

            sleep(200);
            assertEquals(2, ring.getCurrentVersion());
            assertEquals(1, factory.createEphemeralCalls.size());
        }
    }

    @Test
    void aFailedEarlyRotation_KeepsTheCurrentKey_LogsIt_AndTheNextReportTriesAgain() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.ephemeralEncryptLimit = 0;
        var logger = new RecordingLogger();
        try (var ring = await(builder(factory).withEphemeralKey(1).withLogger(logger).buildAsync())) {
            ring.earlyRotationMinimumGap = Duration.ZERO;
            factory.ephemeralFailure = new CryptographicException("KEK unavailable");
            var key = ring.get(1);

            assertThrows(EncryptionLimitReachedException.class, () -> key.encrypt(utf8("x")));
            eventually(() -> countEvent(logger, HkdfGuardLog.EPHEMERAL_KEY_ROTATION_FAILED) == 1);
            assertEquals(1, ring.getCurrentVersion());

            factory.ephemeralFailure = null;
            assertThrows(EncryptionLimitReachedException.class, () -> key.encrypt(utf8("x")));
            eventually(() -> ring.getCurrentVersion() == 2);
        }
    }

    @Test
    void aRotatedKey_KeepsTheAlgorithmOfTheVersionItReplaces() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.ephemeralEncryptLimit = 0;
        try (var ring = await(builder(factory).withAlgorithm(AeadAlgorithm.AES_256_GCM)
                .withEphemeralKey(1, AeadAlgorithm.CHACHA20_POLY1305).buildAsync())) {
            assertThrows(EncryptionLimitReachedException.class, () -> ring.get(1).encrypt(utf8("x")));

            eventually(() -> ring.getCurrentVersion() == 2);
            assertEquals(AeadAlgorithm.CHACHA20_POLY1305, ring.get(2).getAlgorithm());
        }
    }

    @Test
    void nativeEphemeralKeys_RotateEarlyThroughTheNativePath() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.ephemeralEncryptLimit = 0;
        try (var ring = await(builder(factory).withServiceName(SERVICE).withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE)
                .withEphemeralKey(1).buildAsync())) {
            assertThrows(EncryptionLimitReachedException.class, () -> ring.get(1).encrypt(utf8("x")));

            eventually(() -> ring.getCurrentVersion() == 2);
            assertEquals(2, factory.createNativeEphemeralCalls.size());
            assertTrue(factory.createEphemeralCalls.isEmpty());
        }
    }

    @Test
    void afterClose_AReportStartsNothing_AndDoesNotThrow() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        var ring = await(builder(factory).withEphemeralKey(1).buildAsync());
        ring.close();

        assertDoesNotThrow(() -> ring.reportEncryptionLimitReached(1, new EncryptionLimitReachedException("late")));

        sleep(100);
        assertEquals(1, factory.createEphemeralCalls.size());
    }

    @Test
    void close_WhileAnEarlyRotationRuns_StopsIt_AndDoesNotThrow() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.ephemeralEncryptLimit = 0;
        var ring = await(builder(factory).withServiceName(SERVICE).withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE)
                .withEphemeralKey(1).buildAsync());
        var never = new CompletableFuture<CryptoProvider>();
        factory.nativePending = never;

        assertThrows(EncryptionLimitReachedException.class, () -> ring.get(1).encrypt(utf8("x")));
        eventually(() -> factory.createNativeEphemeralCalls.size() == 2);

        assertDoesNotThrow(ring::close);
        assertEquals(1, ring.getCurrentVersion());
        assertFalse(never.isDone());
    }
}
