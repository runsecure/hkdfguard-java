package io.github.runsecure.hkdfguard.dataencryptionkey;

import static io.github.runsecure.hkdfguard.dataencryptionkey.Futures.await;
import static io.github.runsecure.hkdfguard.dataencryptionkey.Futures.sleep;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.abstractions.EphemeralKeyStorage;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.ManagedCryptoProviderFactory;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import io.github.runsecure.hkdfguard.diagnostics.AttributeNames;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardLog;
import io.github.runsecure.hkdfguard.diagnostics.RedactedException;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import io.opentelemetry.api.common.AttributeKey;
import java.time.Duration;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.slf4j.event.Level;

/**
 * Scheduled ephemeral key rotation: a ring with ephemeral keys adds a fresh one at the current
 * version + 1 every interval, keeps each superseded key for decryption until its retention runs out
 * and then retires it, and stops rotating when closed.
 */
class EphemeralKeyRotationTest {
    private static final Duration FAST = Duration.ofMillis(150);

    private static KeyRingBuilder builder(CryptoProviderFactory factory) {
        return new KeyRingBuilder().withCryptoProviderFactory(factory);
    }

    // Native ephemeral storage: FlakyFactory's keys come back as futures it can fail or never complete.
    private static KeyRingBuilder nativeBuilder(CryptoProviderFactory factory) {
        return builder(factory).withServiceName("com.example.test").withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE);
    }

    private static String encryptedVersion(String formatted) {
        return formatted.split("::")[1];
    }

    private static List<RecordingLogger.Entry> withEventId(RecordingLogger logger, int eventId) {
        return logger.entries().stream().filter(e -> e.eventId() != null && e.eventId() == eventId).toList();
    }

    private static Supplier<CompletableFuture<DataEncryptionKey>> creating(DataEncryptionKey key) {
        return () -> CompletableFuture.completedFuture(key);
    }

    private static final java.util.function.BooleanSupplier RUNNING = () -> false;

    // --- Builder configuration ---------------------------------------------------------------

    @Test
    void rotation_DefaultsToEveryTwentyFourHours() {
        assertEquals(Duration.ofHours(24), KeyRingBuilder.DEFAULT_EPHEMERAL_KEY_ROTATION_INTERVAL);
        assertEquals(KeyRingBuilder.DEFAULT_EPHEMERAL_KEY_ROTATION_INTERVAL, new KeyRingBuilder().getEphemeralKeyRotationInterval());
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 6, 24 * 7})
    void withEphemeralKeyRotation_AcceptsTheRange(int hours) {
        var builder = new KeyRingBuilder();

        assertSame(builder, builder.withEphemeralKeyRotation(Duration.ofHours(hours)));
        assertEquals(Duration.ofHours(hours), builder.getEphemeralKeyRotationInterval());
    }

    @Test
    void withEphemeralKeyRotation_RefusesLessThanAnHourOrMoreThanTheMaximum() {
        assertEquals(Duration.ofHours(1), KeyRingBuilder.MIN_EPHEMERAL_KEY_ROTATION_INTERVAL);
        assertThrows(IllegalArgumentException.class, () -> new KeyRingBuilder().withEphemeralKeyRotation(Duration.ofMinutes(59)));
        assertThrows(IllegalArgumentException.class, () -> new KeyRingBuilder().withEphemeralKeyRotation(Duration.ZERO));

        assertDoesNotThrow(() -> new KeyRingBuilder().withEphemeralKeyRotation(KeyRingBuilder.MAX_EPHEMERAL_KEY_ROTATION_INTERVAL));
        assertThrows(IllegalArgumentException.class, () ->
                new KeyRingBuilder().withEphemeralKeyRotation(KeyRingBuilder.MAX_EPHEMERAL_KEY_ROTATION_INTERVAL.plusMillis(1)));
    }

    @Test
    void retention_DefaultsToTwentyFourHours_AndAcceptsFromOneMinuteUp() {
        assertEquals(Duration.ofHours(24), new KeyRingBuilder().getEphemeralKeyRetention());

        var builder = new KeyRingBuilder();
        assertSame(builder, builder.withEphemeralKeyRetention(KeyRingBuilder.MIN_EPHEMERAL_KEY_RETENTION));
        assertEquals(Duration.ofMinutes(1), builder.getEphemeralKeyRetention());
        assertThrows(IllegalArgumentException.class, () -> new KeyRingBuilder().withEphemeralKeyRetention(Duration.ofSeconds(59)));
    }

    @Test
    void withoutEphemeralKeyRotation_TurnsItOff_AndALaterWithTurnsItBackOn() {
        var builder = new KeyRingBuilder();

        assertSame(builder, builder.withoutEphemeralKeyRotation());
        assertNull(builder.getEphemeralKeyRotationInterval());
        builder.withEphemeralKeyRotation(Duration.ofHours(6));
        assertEquals(Duration.ofHours(6), builder.getEphemeralKeyRotationInterval());
    }

    // --- Rotation behaviour ------------------------------------------------------------------

    @Test
    void aRingWithAnEphemeralKey_AddsAFreshCurrentVersionEachInterval_AndOldValuesStillDecrypt() {
        var logger = new RecordingLogger();
        try (var ring = await(builder(new ManagedCryptoProviderFactory()).withEphemeralKey(1)
                .withEphemeralKeyRotationForTesting(FAST).withLogger(logger).buildAsync())) {
            var protector = ring.createProtector("rotation");
            var underV1 = protector.encrypt("written under v1");
            assertEquals(FAST, ring.getEphemeralKeyRotationInterval());

            sleep(FAST.toMillis() * 4);

            var current = ring.getCurrentVersion();
            assertTrue(current >= 3, "current version is " + current);
            // Rotation keeps running, so the version may advance between reading it and encrypting.
            var encrypted = protector.encrypt("written under the current key");
            var encryptedUnder = Integer.parseInt(encryptedVersion(encrypted).substring(1));
            assertTrue(encryptedUnder >= current && encryptedUnder <= ring.getCurrentVersion(),
                    "encrypted under v" + encryptedUnder + ", read current as v" + current);
            assertEquals("v1", encryptedVersion(underV1));
            var result = new char[64];
            assertEquals("written under v1", new String(result, 0, protector.decrypt(underV1, result)));
            assertTrue(withEventId(logger, HkdfGuardLog.EPHEMERAL_KEY_ROTATED).stream().anyMatch(e -> e.level() == Level.INFO));
        }
    }

    @Test
    void aRingOfKeyFilesOnly_NeverRotates() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        try (var ring = await(builder(factory).withServiceName("com.example.test").withKeyFile(4, "v4.key")
                .withEphemeralKeyRotationForTesting(FAST).buildAsync())) {
            sleep(FAST.toMillis() * 3);

            assertNull(ring.getEphemeralKeyRotationInterval());
            assertEquals(4, ring.getCurrentVersion());
            assertTrue(factory.createEphemeralCalls.isEmpty());
        }
    }

    @Test
    void withRotationTurnedOff_TheStartupEphemeralKeyStaysCurrent_AndNothingIsRetired() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        try (var ring = await(builder(factory).withEphemeralKey(1).withoutEphemeralKeyRotation()
                .withEphemeralKeyRetentionForTesting(FAST).buildAsync())) {
            sleep(FAST.toMillis() * 3);

            assertNull(ring.getEphemeralKeyRotationInterval());
            // Configured all the same: an early rotation would supersede the key.
            assertEquals(FAST, ring.getEphemeralKeyRetention());
            assertEquals(1, ring.getCurrentVersion());
            assertEquals(1, factory.createEphemeralCalls.size());
            assertTrue(ring.find(1).isPresent());
        }
    }

    @Test
    void rotatedKeys_KeepTheAlgorithmOfTheVersionTheyReplace_NotTheRingsDefault() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        try (var ring = await(builder(factory).withEphemeralKey(1, AeadAlgorithm.CHACHA20_POLY1305)
                .withEphemeralKeyRotationForTesting(FAST).buildAsync())) {
            sleep(FAST.toMillis() * 3);

            assertTrue(factory.createEphemeralCalls.size() >= 2);
            assertTrue(factory.createEphemeralCalls.stream().allMatch(a -> a == AeadAlgorithm.CHACHA20_POLY1305));
            assertEquals(AeadAlgorithm.CHACHA20_POLY1305, ring.getCurrent().key().getAlgorithm());
        }
    }

    @Test
    void nativeEphemeralStorage_RotatesThroughTheNativeFactoryCall_WithTheServiceName() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        try (var ignored = await(nativeBuilder(factory).withEphemeralKey(1).withEphemeralKeyRotationForTesting(FAST).buildAsync())) {
            sleep(FAST.toMillis() * 3);

            assertTrue(factory.createNativeEphemeralCalls.size() >= 2);
            assertTrue(factory.createNativeEphemeralCalls.stream().allMatch(c -> c.serviceName().equals("com.example.test")));
            assertTrue(factory.createEphemeralCalls.isEmpty());
        }
    }

    @Test
    void aFailedRotation_KeepsTheCurrentKey_LogsAnError_AndTheNextIntervalSucceeds() {
        var logger = new RecordingLogger();
        var factory = new FlakyFactory(1, false);
        try (var ring = await(nativeBuilder(factory).withEphemeralKey(1).withEphemeralKeyRotationForTesting(FAST).withLogger(logger).buildAsync())) {
            factory.armed.set(true);

            sleep(FAST.toMillis() * 4);

            var failures = withEventId(logger, HkdfGuardLog.EPHEMERAL_KEY_ROTATION_FAILED);
            assertEquals(1, failures.size());
            assertEquals(Level.ERROR, failures.getFirst().level());
            assertTrue(failures.getFirst().message().contains("version 1 stays current"));
            assertTrue(ring.getCurrentVersion() >= 2, "a later interval should have rotated");
        }
    }

    @Test
    void aRotationFailingWithAnError_IsLogged_AndTheLoopKeepsRotating() {
        var logger = new RecordingLogger();
        var factory = new FlakyFactory(0, false);
        try (var ring = await(nativeBuilder(factory).withEphemeralKey(1).withEphemeralKeyRotationForTesting(FAST).withLogger(logger).buildAsync())) {
            var linkage = new LinkageError("native binding broke");
            factory.errorOnce.set(linkage);
            factory.armed.set(true);

            sleep(FAST.toMillis() * 4);

            var failures = withEventId(logger, HkdfGuardLog.EPHEMERAL_KEY_ROTATION_FAILED);
            assertEquals(1, failures.size());
            assertEquals("java.lang.LinkageError", assertInstanceOf(RedactedException.class, failures.getFirst().exception()).getMessage());
            assertTrue(withEventId(logger, HkdfGuardLog.BACKGROUND_TASK_TERMINATED).isEmpty());
            assertTrue(ring.getCurrentVersion() >= 2, "a later interval should have rotated");
        }
    }

    @Test
    void rotate_WhenCreatingTheKeyThrowsAnError_ReturnsFalse_AndLogsIt() throws InterruptedException {
        var logger = new RecordingLogger();
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, new TestKeys.TrackingKey());
            var oom = new OutOfMemoryError("simulated");

            var rotated = ring.rotateEphemeralKey(() -> {
                throw oom;
            }, logger, RUNNING);

            assertFalse(rotated);
            assertEquals(1, ring.getCurrentVersion());
            var failures = withEventId(logger, HkdfGuardLog.EPHEMERAL_KEY_ROTATION_FAILED);
            assertEquals(1, failures.size());
            assertEquals("java.lang.OutOfMemoryError", assertInstanceOf(RedactedException.class, failures.getFirst().exception()).getMessage());
        }
    }

    @Test
    void closeAndCloseAsync_StopRotation() {
        for (var async : new boolean[] {false, true}) {
            var factory = new TestKeys.RecordingCryptoProviderFactory();
            var ring = await(builder(factory).withEphemeralKey(1).withEphemeralKeyRotationForTesting(FAST).buildAsync());

            if (async)
                await(ring.closeAsync());
            else
                ring.close();
            var callsAtClose = factory.createEphemeralCalls.size();
            sleep(FAST.toMillis() * 3);

            assertEquals(callsAtClose, factory.createEphemeralCalls.size());
        }
    }

    @Test
    void close_WhileARotationIsWaitingOnTheNativeLibrary_StopsIt_AndDoesNotThrow() throws InterruptedException {
        var factory = new FlakyFactory(0, true);
        var ring = await(nativeBuilder(factory).withEphemeralKey(1).withEphemeralKeyRotationForTesting(FAST).buildAsync());
        factory.armed.set(true);
        assertTrue(factory.hanging.await(10, TimeUnit.SECONDS));

        assertDoesNotThrow(ring::close);
    }

    // --- Retention ---------------------------------------------------------------------------

    @Test
    void aRotatingRing_RetiresSupersededEphemeralKeys_OnceTheirRetentionHasPassed() {
        var logger = new RecordingLogger();
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        var retention = FAST.multipliedBy(5).dividedBy(2);
        try (var ring = await(builder(factory).withEphemeralKey(1).withEphemeralKeyRotationForTesting(FAST)
                .withEphemeralKeyRetentionForTesting(retention).withLogger(logger).buildAsync())) {
            var protector = ring.createProtector("retention");
            var underV1 = protector.encrypt("written under v1");
            assertEquals(retention, ring.getEphemeralKeyRetention());

            sleep(FAST.toMillis() * 8);

            // Version 1 was superseded long ago and is gone - from the ring and from memory.
            assertTrue(ring.find(1).isEmpty());
            assertThrows(AuthenticationTagMismatchException.class, () -> protector.decrypt(underV1, new char[64]));
            assertTrue(withEventId(logger, HkdfGuardLog.EPHEMERAL_KEY_RETIRED).stream().anyMatch(e -> e.message().contains("version 1 ")));
            CryptoProvider first = factory.createdProviders.getFirst();
            assertThrows(IllegalStateException.class, () -> first.encrypt(new byte[1], null, new byte[64]));

            // The current key and the one just before it are still within retention.
            var current = ring.getCurrentVersion();
            assertTrue(current >= 5, "current version is " + current);
            assertTrue(ring.find(current).isPresent());
            assertTrue(ring.find(current - 1).isPresent());
            var result = new char[64];
            assertEquals("still works", new String(result, 0, protector.decrypt(protector.encrypt("still works"), result)));
        }
    }

    // --- Retention and single rotations, driven directly with a movable clock --------------------

    private static long nanosFromNow(Duration duration) {
        return System.nanoTime() + duration.toNanos();
    }

    @Test
    void retire_KeepsASupersededKey_UntilItsRetentionHasPassed_ThenClosesAndRemovesIt() throws InterruptedException {
        var logger = new RecordingLogger();
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            var superseded = new TestKeys.TrackingKey();
            ring.add(1, superseded);
            ring.configureEphemeralKeyRetention(Duration.ofHours(1), List.of(1));

            // The rotation adds 2 and first sees 1 as superseded, starting its retention clock.
            assertTrue(ring.rotateEphemeralKey(creating(new TestKeys.TrackingKey()), logger, RUNNING));
            assertTrue(ring.find(1).isPresent());

            ring.retireSupersededEphemeralKeys(nanosFromNow(Duration.ofMinutes(59)), logger, RUNNING);
            assertTrue(ring.find(1).isPresent());
            assertFalse(superseded.closed);

            ring.retireSupersededEphemeralKeys(nanosFromNow(Duration.ofMinutes(61)), logger, RUNNING);
            assertTrue(ring.find(1).isEmpty());
            assertThrows(NoSuchElementException.class, () -> ring.get(1));
            assertTrue(superseded.closed);
            assertEquals(2, ring.getCurrentVersion());
            var retired = withEventId(logger, HkdfGuardLog.EPHEMERAL_KEY_RETIRED);
            assertEquals(1, retired.size());
            assertTrue(retired.getFirst().message().contains("version 1 "));
        }
    }

    // --- Rotation callbacks ----------------------------------------------------------------------

    @Test
    void rotationCallback_RunsWithTheNewVersion_WhileTheKeyTheRotationRetiresIsStillRegistered() throws InterruptedException {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, new TestKeys.TrackingKey());
            ring.configureEphemeralKeyRetention(Duration.ZERO, List.of(1)); // retired by the same rotation that supersedes it

            var seen = new java.util.ArrayList<String>();
            java.util.function.IntConsumer onRotated = version -> seen.add(version + ":" + ring.find(1).isPresent());
            ring.addRotationCallback(onRotated);

            assertTrue(ring.rotateEphemeralKey(creating(new TestKeys.TrackingKey()), null, RUNNING));

            assertEquals(List.of("2:true"), seen);
            assertTrue(ring.find(1).isEmpty()); // retired once the callback had run
            java.lang.ref.Reference.reachabilityFence(onRotated);
        }
    }

    @Test
    void rotationCallback_RunsOnlyWhenAnAddedVersionSupersedesTheCurrentOne() {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            var seen = new java.util.ArrayList<Integer>();
            java.util.function.IntConsumer onRotated = seen::add;
            ring.addRotationCallback(onRotated);

            ring.add(5, new TestKeys.TrackingKey()); // the first key supersedes nothing
            ring.add(3, new TestKeys.TrackingKey()); // below the current version
            ring.add(7, new TestKeys.TrackingKey());

            assertEquals(List.of(7), seen);
            java.lang.ref.Reference.reachabilityFence(onRotated);
        }
    }

    @Test
    void rotationCallback_AnExceptionFromOne_DoesNotFailTheAdd_OrStopTheOthers() {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, new TestKeys.TrackingKey());
            var seen = new java.util.ArrayList<Integer>();
            java.util.function.IntConsumer throwing = version -> {
                throw new IllegalStateException("application bug");
            };
            java.util.function.IntConsumer recording = seen::add;
            ring.addRotationCallback(throwing);
            ring.addRotationCallback(recording);

            ring.add(2, new TestKeys.TrackingKey());

            assertEquals(2, ring.getCurrentVersion());
            assertEquals(List.of(2), seen);
            java.lang.ref.Reference.reachabilityFence(throwing);
            java.lang.ref.Reference.reachabilityFence(recording);
        }
    }

    @Test
    void rotationCallback_IsHeldWeakly_SoACollectedOneIsDropped_NotRun() throws InterruptedException {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, new TestKeys.TrackingKey());
            var runs = new AtomicInteger();
            var reference = registerUnreferenced(ring, runs);

            for (var i = 0; i < 50 && reference.get() != null; i++) {
                System.gc();
                Thread.sleep(10);
            }

            org.junit.jupiter.api.Assertions.assertNull(reference.get());
            ring.add(2, new TestKeys.TrackingKey());
            assertEquals(0, runs.get());
        }
    }

    // Its own method, so nothing in the test keeps the callback reachable.
    private static java.lang.ref.WeakReference<java.util.function.IntConsumer> registerUnreferenced(KeyRingImpl ring, AtomicInteger runs) {
        java.util.function.IntConsumer onRotated = version -> runs.incrementAndGet();
        ring.addRotationCallback(onRotated);
        return new java.lang.ref.WeakReference<>(onRotated);
    }

    @Test
    void rotationCallback_NullIsRefused() {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            assertThrows(NullPointerException.class, () -> ring.addRotationCallback(null));
        }
    }

    @Test
    void retire_NeverTouchesKeyFileVersions_OrTheCurrentKey() throws InterruptedException {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            var keyFile = new TestKeys.TrackingKey();
            var ephemeral = new TestKeys.TrackingKey();
            ring.add(1, keyFile);   // a key file: not ephemeral
            ring.add(2, ephemeral);
            ring.configureEphemeralKeyRetention(Duration.ofHours(1), List.of(2));

            assertTrue(ring.rotateEphemeralKey(creating(new TestKeys.TrackingKey()), null, RUNNING));
            ring.retireSupersededEphemeralKeys(nanosFromNow(Duration.ofDays(365)), null, RUNNING);

            assertTrue(ring.find(1).isPresent());
            assertFalse(keyFile.closed);
            assertTrue(ring.find(2).isEmpty());
            assertTrue(ephemeral.closed);
            assertTrue(ring.find(3).isPresent()); // current, however old
            assertEquals(3, ring.getCurrentVersion());
        }
    }

    @Test
    void retire_WithoutRetentionConfigured_DoesNothing() throws InterruptedException {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, new TestKeys.TrackingKey());

            assertTrue(ring.rotateEphemeralKey(creating(new TestKeys.TrackingKey()), null, RUNNING));
            ring.retireSupersededEphemeralKeys(nanosFromNow(Duration.ofDays(365)), null, RUNNING);

            assertNull(ring.getEphemeralKeyRetention());
            assertTrue(ring.find(1).isPresent());
        }
    }

    @Test
    void retire_WhenClosingAKeyThrows_StillRemovesIt_AndLogsAnError() throws InterruptedException {
        var logger = new RecordingLogger();
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, new TestKeys.TrackingKey(true));
            ring.configureEphemeralKeyRetention(Duration.ofMinutes(1), List.of(1));
            assertTrue(ring.rotateEphemeralKey(creating(new TestKeys.TrackingKey()), logger, RUNNING));

            ring.retireSupersededEphemeralKeys(nanosFromNow(Duration.ofMinutes(2)), logger, RUNNING);

            assertTrue(ring.find(1).isEmpty());
            var failures = withEventId(logger, HkdfGuardLog.EPHEMERAL_KEY_RETIREMENT_FAILED);
            assertEquals(1, failures.size());
            assertEquals(Level.ERROR, failures.getFirst().level());
        }
    }

    @Test
    void rotate_WhenTheNextVersionIsAlreadyTaken_Fails_AndClosesTheKeyItMade() throws InterruptedException {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, new TestKeys.TrackingKey());
            var made = new TestKeys.TrackingKey();

            var rotated = ring.rotateEphemeralKey(() -> {
                ring.add(2, new TestKeys.TrackingKey()); // someone else takes version 2 first
                return CompletableFuture.completedFuture(made);
            }, null, RUNNING);

            assertFalse(rotated);
            assertTrue(made.closed);
            assertEquals(2, ring.getCurrentVersion());
        }
    }

    @Test
    void rotate_AtVersionIntMaxValue_RefusesWithoutCreatingAKey() throws InterruptedException {
        var logger = new RecordingLogger();
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(Integer.MAX_VALUE, new TestKeys.TrackingKey());
            var created = new AtomicBoolean();

            var rotated = ring.rotateEphemeralKey(() -> {
                created.set(true);
                return CompletableFuture.completedFuture(new TestKeys.TrackingKey());
            }, logger, RUNNING);

            assertFalse(rotated);
            assertFalse(created.get());
            assertEquals(Integer.MAX_VALUE, ring.getCurrentVersion());
            // Logged by its type alone: sensitive logging is off.
            assertEquals("java.lang.IllegalStateException", logger.entries().getFirst().exception().getMessage());
            assertFalse(ring.rotateEphemeralKey(creating(new TestKeys.TrackingKey()), null, RUNNING));
        }
    }

    @Test
    void rotate_FailingDuringShutdown_Rethrows_AndStillClosesTheKeyItMade() {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, new TestKeys.TrackingKey());
            var made = new TestKeys.TrackingKey();
            var stopping = new AtomicBoolean();

            assertThrows(IllegalArgumentException.class, () -> ring.rotateEphemeralKey(() -> {
                stopping.set(true);
                ring.add(2, new TestKeys.TrackingKey()); // makes the rotation's own add fail
                return CompletableFuture.completedFuture(made);
            }, null, stopping::get));

            assertTrue(made.closed);
        }
    }

    @Test
    void rotate_RecordsASpanTaggedWithTheNewVersion() throws InterruptedException {
        try (var capture = new SpanCapture(); var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(41, new TestKeys.TrackingKey());

            assertTrue(ring.rotateEphemeralKey(creating(new TestKeys.TrackingKey()), null, RUNNING));

            var rotations = capture.spans(SpanNames.DataProtection.KEY_RING_ROTATE_EPHEMERAL);
            assertEquals(1, rotations.size());
            assertEquals(42L, rotations.getFirst().getAttributes().get(AttributeKey.longKey(AttributeNames.KEY_VERSION)));
            assertEquals(KeyRingImpl.SCHEDULE_TRIGGER, rotations.getFirst().getAttributes().get(AttributeKey.stringKey(AttributeNames.TRIGGER)));
        }
    }

    // Creates real providers, but once armed can fail a set number of times or hang until interrupted.
    private static final class FlakyFactory implements CryptoProviderFactory {
        private final ManagedCryptoProviderFactory inner = new ManagedCryptoProviderFactory();
        private final AtomicInteger failures = new AtomicInteger();
        private final int failuresBeforeSuccess;
        private final boolean hang;
        final AtomicBoolean armed = new AtomicBoolean();
        final CountDownLatch hanging = new CountDownLatch(1);
        // Thrown once, synchronously, by the next armed createNativeEphemeralAsync.
        final AtomicReference<Error> errorOnce = new AtomicReference<>();

        FlakyFactory(int failuresBeforeSuccess, boolean hang) {
            this.failuresBeforeSuccess = failuresBeforeSuccess;
            this.hang = hang;
        }

        @Override
        public CompletableFuture<CryptoProvider> openKeyFileAsync(String serviceName, String keyFilePath, AeadAlgorithm algorithm) {
            return inner.openKeyFileAsync(serviceName, keyFilePath, algorithm);
        }

        @Override
        public CryptoProvider createEphemeral(AeadAlgorithm algorithm) {
            return inner.createEphemeral(algorithm);
        }

        @Override
        public CompletableFuture<CryptoProvider> createNativeEphemeralAsync(String serviceName, AeadAlgorithm algorithm) {
            var error = armed.get() ? errorOnce.getAndSet(null) : null;
            if (error != null)
                throw error;

            if (armed.get() && hang) {
                hanging.countDown();
                return new CompletableFuture<>(); // never completes: the ring must stop waiting on close
            }

            if (armed.get() && failures.incrementAndGet() <= failuresBeforeSuccess)
                return CompletableFuture.failedFuture(new CryptographicException("KEK unavailable"));

            // A managed key stands in for a native one.
            return CompletableFuture.completedFuture(inner.createEphemeral(algorithm));
        }
    }
}
