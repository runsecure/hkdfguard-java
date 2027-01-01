package io.github.runsecure.hkdfguard.nativelib;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import io.github.runsecure.hkdfguard.abstractions.EphemeralKeyStorage;
import io.github.runsecure.hkdfguard.abstractions.FutureUtility;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingBuilder;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCapability;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.time.Duration;
import java.util.EnumSet;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.api.Test;

/**
 * A key ring with native ephemeral keys (spec §8.3, §8.5) over a fake library: each version is a
 * native ephemeral key of the ring's algorithm, there is no managed fallback, closing the ring
 * releases each key once, and KEY_ROTATION_REQUIRED rotates early to a new native key.
 */
class NativeEphemeralKeyRingTest {
    private static final String SERVICE = "com.example.sessions";

    private final FakeNativeAead nativeAead = new FakeNativeAead();
    private final RecordingFactory factory = new RecordingFactory(
            new NativeCryptoProviderFactory(nativeAead, NativeErrors.CURRENT, Runnable::run, new RecordingLogger()));

    /** Records every provider the ring is handed, and how it was made. */
    static final class RecordingFactory implements CryptoProviderFactory {
        final List<CryptoProvider> providers = new CopyOnWriteArrayList<>();
        final CryptoProviderFactory inner;
        volatile int nativeEphemeralCalls;
        volatile int managedEphemeralCalls;

        RecordingFactory(CryptoProviderFactory inner) {
            this.inner = inner;
        }

        @Override
        public CompletableFuture<CryptoProvider> openKeyFileAsync(String serviceName, String keyFilePath, AeadAlgorithm algorithm) {
            return inner.openKeyFileAsync(serviceName, keyFilePath, algorithm).thenApply(this::record);
        }

        @Override
        public CompletableFuture<CryptoProvider> createNativeEphemeralAsync(String serviceName, AeadAlgorithm algorithm) {
            nativeEphemeralCalls++;
            return inner.createNativeEphemeralAsync(serviceName, algorithm).thenApply(this::record);
        }

        @Override
        public CryptoProvider createEphemeral(AeadAlgorithm algorithm) {
            managedEphemeralCalls++;
            return record(inner.createEphemeral(algorithm));
        }

        private CryptoProvider record(CryptoProvider provider) {
            providers.add(provider);
            return provider;
        }
    }

    private KeyRingBuilder builder() {
        return new KeyRingBuilder()
                .withServiceName(SERVICE)
                .withCryptoProviderFactory(factory)
                .withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE);
    }

    private static <T> T await(CompletableFuture<T> future) throws Exception {
        try {
            return future.get(10, TimeUnit.SECONDS);
        } catch (ExecutionException e) {
            if (FutureUtility.unwrap(e) instanceof Exception cause)
                throw cause;
            throw e;
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void registeredVersions_AreNativeEphemeralKeys_OfTheRingsAlgorithm(AeadAlgorithm algorithm) throws Exception {
        try (var ring = await(builder().withAlgorithm(algorithm).withEphemeralKey(1).withEphemeralKey(2).buildAsync())) {
            assertEquals(2, factory.nativeEphemeralCalls);
            assertEquals(0, factory.managedEphemeralCalls);
            for (var provider : factory.providers) {
                assertTrue(((NativeCryptoProvider) provider).isWrapped());
                assertEquals(algorithm, provider.getAlgorithm());
            }
            assertEquals(algorithm, ring.get(1).getAlgorithm());
        }
    }

    @Test
    void aLibraryWithoutWrappedKeys_FailsTheBuild_WithNoManagedFallback() {
        nativeAead.capabilities = EnumSet.of(NativeCapability.AEAD);

        assertThrows(UnsupportedOperationException.class, () -> await(builder().withEphemeralKey(1).buildAsync()));

        assertEquals(0, factory.managedEphemeralCalls);
        assertEquals(List.of(), nativeAead.callNames());
    }

    @Test
    void everyCall_HandsTheLibraryTheKeysPayload() throws Exception {
        try (var ring = await(builder().withEphemeralKey(1).buildAsync())) {
            var protector = ring.createProtector("sessions");
            for (var i = 0; i < 4; i++)
                protector.encrypt("value " + i);

            var uses = nativeAead.calls().stream().filter(c -> c.name().equals("encryptWrapped")).toList();
            assertEquals(5, uses.size()); // the probe, then four
            for (var use : uses)
                assertEquals(nativeAead.payloadLength, use.payload().length);
        }
    }

    @Test
    void closingTheRing_ReleasesEachKeyOnce_AndZeroesItsPayload() throws Exception {
        var ring = await(builder().withEphemeralKey(1).withEphemeralKey(2).buildAsync());
        ring.createProtector("sessions").encrypt("x");

        ring.close();
        ring.close();

        assertEquals(2, nativeAead.callNames().stream().filter("releaseWrappedKey"::equals).count());
        for (var provider : factory.providers)
            assertTrue(((NativeCryptoProvider) provider).payloadIsZeroed());
    }

    @Test
    void keyRotationRequired_RotatesEarly_ToANewNativeKey() throws Exception {
        try (var ring = await(builder().withEphemeralKey(1).withoutEphemeralKeyRotation().buildAsync())) {
            var protector = ring.createProtector("sessions");
            protector.encrypt("before");

            nativeAead.statuses.add(NativeStatus.KEY_ROTATION_REQUIRED);
            var e = assertThrows(EncryptionLimitReachedException.class, () -> protector.encrypt("refused"));
            assertTrue(e.getMessage().startsWith("The native ephemeral key of service 'com.example.sessions'"), e.getMessage());

            var deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
            while (ring.getCurrentVersion() != 2 && System.nanoTime() < deadline)
                Thread.sleep(10);

            assertEquals(2, ring.getCurrentVersion());
            assertTrue(protector.encrypt("after").startsWith("enc::v2::"));
            assertEquals(2, factory.nativeEphemeralCalls);
            assertInstanceOf(NativeCryptoProvider.class, factory.providers.getLast());
        }
    }
}
