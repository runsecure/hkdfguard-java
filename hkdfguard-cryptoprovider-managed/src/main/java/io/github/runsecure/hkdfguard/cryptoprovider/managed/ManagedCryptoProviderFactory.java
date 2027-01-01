package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory;
import java.util.concurrent.CompletableFuture;
import org.slf4j.Logger;

/**
 * A {@link CryptoProviderFactory} with no native library: it mints managed ephemeral keys
 * ({@link InMemoryCryptoProvider}) and nothing else. For rings of ephemeral keys alone, such as
 * protected in-memory caches, on any platform. Key files and native ephemeral keys need the native
 * library: use hkdfguard-native's NativeCryptoProviderFactory for those, which mints managed
 * ephemeral keys too.
 */
public final class ManagedCryptoProviderFactory implements CryptoProviderFactory {
    private final Logger logger;

    /** A factory whose keys log through InMemoryCryptoProvider's logger. */
    public ManagedCryptoProviderFactory() {
        this(null);
    }

    /** @param logger receives a warning when a key nears its encryption limit; null for the default */
    public ManagedCryptoProviderFactory(Logger logger) {
        this.logger = logger;
    }

    /** Always fails with {@link UnsupportedOperationException}: only the native library reads key files. */
    @Override
    public CompletableFuture<CryptoProvider> openKeyFileAsync(String serviceName, String keyFilePath, AeadAlgorithm algorithm) {
        return CompletableFuture.failedFuture(new UnsupportedOperationException("Key file '" + keyFilePath
                + "' can't be opened: only the native library reads key files. Use hkdfguard-native's NativeCryptoProviderFactory."));
    }

    /** Always fails with {@link UnsupportedOperationException}: native ephemeral keys need the native library. */
    @Override
    public CompletableFuture<CryptoProvider> createNativeEphemeralAsync(String serviceName, AeadAlgorithm algorithm) {
        return CompletableFuture.failedFuture(new UnsupportedOperationException(
                "Native ephemeral keys need the native library. Use hkdfguard-native's NativeCryptoProviderFactory, or EphemeralKeyStorage.MANAGED."));
    }

    @Override
    public CryptoProvider createEphemeral(AeadAlgorithm algorithm) {
        return InMemoryCryptoProvider.create(algorithm, logger);
    }
}
