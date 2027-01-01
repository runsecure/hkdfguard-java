package io.github.runsecure.hkdfguard.nativelib;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.EphemeralKeyStorage;
import io.github.runsecure.hkdfguard.abstractions.FutureUtility;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingBuilder;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeTestEnvironment;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.ExecutionException;
import org.junit.jupiter.api.Test;

/**
 * Native ephemeral keys (spec §8.5) against the installed library: the factory's provider, a ring
 * with native storage, and a service with no KEK. Each closes what it opens, so the wrapped sessions
 * are released at once rather than held to the idle timeout.
 */
class NativeEphemeralKeyIntegrationTest {
    private static KeyRingBuilder builder(String service) {
        return new KeyRingBuilder()
                .withServiceName(service)
                .withCryptoProviderFactory(new NativeCryptoProviderFactory())
                .withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE);
    }

    @Test
    void aNativeEphemeralKey_RoundTrips_UnderEachAlgorithm_AndIsReleasedOnClose() throws Exception {
        var service = NativeTestEnvironment.assumeService();
        for (var algorithm : AeadAlgorithm.values()) {
            var provider = (NativeCryptoProvider) new NativeCryptoProviderFactory().createNativeEphemeralAsync(service, algorithm).get();
            try {
                var plaintext = "kept by the native library".getBytes(StandardCharsets.UTF_8);
                var value = new byte[provider.getValueBufferLength(plaintext.length)];
                var written = provider.encrypt(plaintext.clone(), new byte[] {1}, value);
                var result = new byte[provider.getMaxPlaintextLength(written)];

                var read = provider.decrypt(Arrays.copyOf(value, written), new byte[] {1}, result);

                assertArrayEquals(plaintext, Arrays.copyOf(result, read));
            } finally {
                provider.close();
            }
            assertTrue(provider.payloadIsZeroed());
        }
    }

    @Test
    void aRing_WithNativeStorage_RoundTrips_UnderEachAlgorithm() throws Exception {
        var service = NativeTestEnvironment.assumeService();
        for (var algorithm : AeadAlgorithm.values()) {
            try (var ring = builder(service).withAlgorithm(algorithm).withEphemeralKey(1).withEphemeralKey(2).buildAsync().get()) {
                var protector = ring.createProtector("sessions");

                var formatted = protector.encrypt("kept by the native library");

                assertTrue(formatted.startsWith("enc::v2::"), formatted);
                assertEquals("kept by the native library", NativeKeyFileIntegrationTest.read(protector, formatted));
                assertEquals(algorithm, ring.get(1).getAlgorithm());
                assertEquals(algorithm, ring.get(2).getAlgorithm());
            }
        }
    }

    @Test
    void twoNativeKeys_DoNotReadEachOthersValues() throws Exception {
        var service = NativeTestEnvironment.assumeService();
        try (var one = builder(service).withEphemeralKey(1).buildAsync().get();
                var two = builder(service).withEphemeralKey(1).buildAsync().get()) {
            var formatted = one.createProtector("sessions").encrypt("only for one");

            assertThrows(CryptographicException.class, () -> NativeKeyFileIntegrationTest.read(two.createProtector("sessions"), formatted));
        }
    }

    @Test
    void aServiceWithNoKek_FailsTheBuild() {
        NativeTestEnvironment.assumeService();
        var unprovisioned = NativeTestEnvironment.UNPROVISIONED_SERVICE_NAME;

        var e = assertThrows(ExecutionException.class, () -> builder(unprovisioned).withEphemeralKey(1).buildAsync().get());

        var cause = assertInstanceOf(CryptographicException.class, FutureUtility.unwrap(e));
        assertTrue(cause.getMessage().contains(unprovisioned), cause.getMessage());
    }
}
