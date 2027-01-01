package io.github.runsecure.hkdfguard.abstractions;

import java.util.concurrent.CompletableFuture;

/**
 * Mints the {@link CryptoProvider}s a key ring holds, one per key version. The key ring keeps no
 * reference to native code: key files and native ephemeral keys reach the native library only
 * through a factory that has one.
 * <p>
 * Invalid arguments are rejected with an exception thrown by the call itself, before any native
 * call; failures opening or creating the key complete the returned future exceptionally.
 * Cancelling a returned future before its native call starts prevents the call; a call already
 * running can't be stopped.
 */
public interface CryptoProviderFactory {
    /**
     * A provider over the DEK in a key file, which only the native library reads.
     *
     * @param serviceName the service whose KEK the key file is wrapped under
     * @param keyFilePath the key file's full path, as the key ring normalized it; never read here
     * @param algorithm   the one algorithm the key file's DEK is used with
     * @return completes with the provider once the key file's session is open; exceptionally with
     *         {@link UnsupportedOperationException} from a factory that opens no key files
     */
    CompletableFuture<CryptoProvider> openKeyFileAsync(String serviceName, String keyFilePath, AeadAlgorithm algorithm);

    /**
     * A provider over a fresh DEK the native library generates, wraps under the service's KEK and
     * keeps; the ring holds only the wrapped payload, in memory.
     *
     * @return completes with the provider; exceptionally with {@link UnsupportedOperationException}
     *         from a factory with no native library, or one whose library can't hold wrapped keys
     */
    CompletableFuture<CryptoProvider> createNativeEphemeralAsync(String serviceName, AeadAlgorithm algorithm);

    /**
     * A provider over a fresh random DEK held in this process's memory, with no KEK: protected only
     * by the process's memory, and gone with the provider.
     *
     * @throws UnsupportedOperationException this platform has no managed implementation of the algorithm
     */
    CryptoProvider createEphemeral(AeadAlgorithm algorithm);
}
