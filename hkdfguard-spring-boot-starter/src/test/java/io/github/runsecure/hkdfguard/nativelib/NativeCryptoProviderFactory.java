package io.github.runsecure.hkdfguard.nativelib;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory;
import java.util.concurrent.CompletableFuture;

/**
 * Test-only stand-in at the name of hkdfguard-native's factory, which this starter creates by name
 * when its class loads: lets the starter's tests see that lookup succeed without the native library.
 * The tests' context runners filter this package out wherever the managed factory is expected.
 */
public final class NativeCryptoProviderFactory implements CryptoProviderFactory {
    @Override
    public CompletableFuture<CryptoProvider> openKeyFileAsync(String serviceName, String keyFilePath, AeadAlgorithm algorithm) {
        return CompletableFuture.failedFuture(new UnsupportedOperationException("A test stand-in."));
    }

    @Override
    public CompletableFuture<CryptoProvider> createNativeEphemeralAsync(String serviceName, AeadAlgorithm algorithm) {
        return CompletableFuture.failedFuture(new UnsupportedOperationException("A test stand-in."));
    }

    @Override
    public CryptoProvider createEphemeral(AeadAlgorithm algorithm) {
        throw new UnsupportedOperationException("A test stand-in.");
    }
}
