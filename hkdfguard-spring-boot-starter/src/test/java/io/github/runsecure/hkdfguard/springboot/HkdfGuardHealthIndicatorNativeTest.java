package io.github.runsecure.hkdfguard.springboot;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.runsecure.hkdfguard.abstractions.EphemeralKeyStorage;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingBuilder;
import io.github.runsecure.hkdfguard.nativelib.NativeCryptoProviderFactory;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeTestEnvironment;
import org.junit.jupiter.api.Test;
import org.springframework.boot.health.contributor.Status;

/**
 * The health check over the real native library, whose decrypt refuses a result buffer smaller
 * than the bound the value's length gives. Skipped where no native service is provisioned.
 */
class HkdfGuardHealthIndicatorNativeTest {
    @Test
    void aNativeCurrentKey_IsUp() throws Exception {
        var service = NativeTestEnvironment.assumeService();
        try (var ring = new KeyRingBuilder().withServiceName(service).withCryptoProviderFactory(new NativeCryptoProviderFactory())
                .withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE).withEphemeralKey(100).buildAsync().get()) {
            var indicator = new HkdfGuardHealthIndicator(ring);

            var health = indicator.health();

            assertThat(health.getStatus()).as("%s", health.getDetails()).isEqualTo(Status.UP);
            assertThat(health.getDetails()).containsEntry("currentVersion", 100);
            // A poll within the interval decrypts the same probe.
            assertThat(indicator.health().getStatus()).isEqualTo(Status.UP);
        }
    }
}
