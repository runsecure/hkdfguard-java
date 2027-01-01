package io.github.runsecure.hkdfguard.nativelib;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.ServiceNames;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.InMemoryCryptoProvider;
import io.github.runsecure.hkdfguard.nativelib.interop.HkdfGuardNative;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCapability;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.Executor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The {@link CryptoProviderFactory} for a host with the native HkdfGuard library installed: key
 * files and native ephemeral keys open in the library's protected memory, and managed ephemeral keys
 * come from hkdfguard-cryptoprovider-managed. Pass it to {@code KeyRingBuilder.withCryptoProviderFactory}.
 * <p>
 * Only the native library reads key files (spec D13): this class hands it the path and never
 * touches the file. Each key is opened with a probe that runs every check a first call would, so a
 * bad key fails the ring's build rather than its first encrypt. Opening runs on a virtual thread,
 * never the caller's: the probe can open the KEK, which on a TPM takes tens to hundreds of
 * milliseconds.
 * <p>
 * One DEK has one algorithm (spec §7.2). Within a process, this factory remembers the algorithm each
 * (service, key file) was first opened with, for the life of the process, and refuses to open it
 * under the other. The guard is for configuration mistakes, and compares the key file path as given
 * (ignoring case on Windows only). It never looks at the file, so it can't tell that two paths name
 * one file: a hard link, a copy, or on macOS a spelling in other case. Symbolic links, junctions and
 * short names are the native library's to refuse, and it does. Opening one DEK under both
 * algorithms is no cryptographic break: each algorithm's key is derived from the DEK separately.
 * <p>
 * Constructing the factory loads nothing: the native library is loaded and verified on the first
 * open, whose future then fails if it is missing or refused.
 */
public final class NativeCryptoProviderFactory implements CryptoProviderFactory {
    // (service, full key file path) -> the algorithm it was opened with: one DEK, one algorithm.
    private static final ConcurrentMap<String, AeadAlgorithm> ALGORITHM_BY_KEY_FILE = new ConcurrentHashMap<>();

    private static final boolean IGNORE_PATH_CASE = NativeErrors.Platform.CURRENT == NativeErrors.Platform.WINDOWS;

    private static final Executor VIRTUAL_THREADS = task -> Thread.ofVirtual().name("hkdfguard-native-open").start(task);

    private final NativeAead nativeAead;
    private final NativeErrors errors;
    private final Executor executor;
    private final Logger logger; // null for each kind of provider's own default

    /** A factory whose native keys log through NativeCryptoProvider's logger, and managed keys through InMemoryCryptoProvider's. */
    public NativeCryptoProviderFactory() {
        this(null);
    }

    /**
     * @param logger receives each native key's state changes (suspended, resumed, at its limits) and
     *               managed ephemeral keys' budget warnings; null for the defaults
     */
    public NativeCryptoProviderFactory(Logger logger) {
        this(NativeAead.INSTANCE, NativeErrors.CURRENT, VIRTUAL_THREADS, logger);
    }

    NativeCryptoProviderFactory(NativeAead nativeAead, NativeErrors errors, Executor executor, Logger logger) {
        this.nativeAead = Objects.requireNonNull(nativeAead, "nativeAead");
        this.errors = Objects.requireNonNull(errors, "errors");
        this.executor = Objects.requireNonNull(executor, "executor");
        this.logger = logger;
    }

    /**
     * Opens the key file's native session (with the §6.2 probe) and completes with a provider bound
     * to it. Cancelling the future before the probe starts prevents it.
     *
     * @param serviceName the service whose KEK the key file is wrapped under
     * @param keyFilePath the key file's full path; never read here
     * @param algorithm   the key's one algorithm
     * @return completes exceptionally with {@link UnsupportedOperationException} (the library lacks
     *         encrypt and decrypt, can't use the algorithm, or doesn't exist for this platform),
     *         {@link IllegalStateException} (this key file was opened in this process under the
     *         other algorithm), {@link java.nio.file.NoSuchFileException} (the key file is missing),
     *         {@link java.nio.file.AccessDeniedException} (it is unreadable, untrusted, or outside
     *         the policy's key file roots), {@link io.github.runsecure.hkdfguard.abstractions.InvalidKeyFileException}
     *         (it is not a valid key file), {@link java.io.IOException} (it could not be read),
     *         {@link io.github.runsecure.hkdfguard.nativelib.interop.NativeLibraryNotFoundException}
     *         or {@link SecurityException} (the library is not installed, or failed verification), or
     *         {@link CryptographicException} (any other refusal, spec §11)
     * @throws NullPointerException     an argument is null
     * @throws IllegalArgumentException serviceName breaks a ServiceNames rule; keyFilePath is empty,
     *                                  contains NUL, or is not absolute
     */
    @Override
    public CompletableFuture<CryptoProvider> openKeyFileAsync(String serviceName, String keyFilePath, AeadAlgorithm algorithm) {
        ServiceNames.requireValid(serviceName, "serviceName");
        Objects.requireNonNull(keyFilePath, "keyFilePath");
        Objects.requireNonNull(algorithm, "algorithm");
        if (keyFilePath.isEmpty())
            throw new IllegalArgumentException("keyFilePath: the key file path is empty.");
        if (keyFilePath.indexOf('\0') >= 0)
            throw new IllegalArgumentException("keyFilePath: the key file path contains NUL.");
        if (!isAbsolute(keyFilePath))
            throw new IllegalArgumentException("keyFilePath: the key file path '" + keyFilePath + "' is not fully qualified.");

        var mapKey = serviceName + "\0" + (IGNORE_PATH_CASE ? keyFilePath.toUpperCase(Locale.ROOT) : keyFilePath);
        return offThread(() -> {
            requireCapability(NativeCapability.AEAD, "encrypt and decrypt");

            var existing = ALGORITHM_BY_KEY_FILE.get(mapKey);
            if (existing != null && existing != algorithm)
                throw mixedAlgorithms(serviceName, keyFilePath, existing, algorithm);

            var provider = NativeCryptoProvider.forKeyFile(nativeAead, errors, serviceName, keyFilePath, algorithm, nativeLogger());
            provider.open();

            existing = ALGORITHM_BY_KEY_FILE.putIfAbsent(mapKey, algorithm);
            if (existing != null && existing != algorithm) {
                provider.close();
                throw mixedAlgorithms(serviceName, keyFilePath, existing, algorithm);
            }
            return provider;
        });
    }

    /**
     * A new native ephemeral key (spec §8.5): a DEK the library generates and wraps under the
     * service's KEK, held as its payload in this process's memory only, and probed as a key file is.
     * Its session is released, and the payload zeroed, when the provider is closed.
     *
     * @return completes exceptionally with {@link UnsupportedOperationException} (the library lacks
     *         wrapped keys, can't use the algorithm, or doesn't exist for this platform), or
     *         {@link CryptographicException} (no KEK for the service, one this identity can't use,
     *         the policy's max_wrapped_sessions reached, or any other refusal, spec §11)
     * @throws NullPointerException     an argument is null
     * @throws IllegalArgumentException serviceName breaks a ServiceNames rule
     */
    @Override
    public CompletableFuture<CryptoProvider> createNativeEphemeralAsync(String serviceName, AeadAlgorithm algorithm) {
        ServiceNames.requireValid(serviceName, "serviceName");
        Objects.requireNonNull(algorithm, "algorithm");

        return offThread(() -> {
            requireCapability(NativeCapability.WRAPPED, "native ephemeral keys (wrapped keys)");
            return createWrapped(serviceName, algorithm);
        });
    }

    private NativeCryptoProvider createWrapped(String serviceName, AeadAlgorithm algorithm) throws Exception {
        var identity = NativeKeyIdentity.forWrappedKey(serviceName, algorithm);
        var buffer = new byte[HkdfGuardNative.WRAPPED_MAX_LENGTH];
        byte[] payload;
        try {
            var result = nativeAead.generateAndWrapDek(serviceName, buffer);
            if (!result.isOk())
                throw errors.map(result.status(), NativeErrors.Phase.OPEN, identity, nativeAead);
            if (result.written() <= 0 || result.written() > buffer.length)
                throw new CryptographicException(identity + ": the native library reported a payload of " + result.written() + " bytes.");

            payload = Arrays.copyOf(buffer, result.written());
        } finally {
            ArrayUtility.zeroMemory(buffer);
        }

        var provider = NativeCryptoProvider.forWrappedKey(nativeAead, errors, serviceName, payload, algorithm, nativeLogger());
        try {
            provider.open();
            return provider;
        } catch (Exception | Error e) {
            provider.close(); // releases the session the probe may have opened, and zeroes the payload
            throw e;
        }
    }

    /**
     * A managed in-memory key (hkdfguard-cryptoprovider-managed): needs no native library.
     *
     * @throws NullPointerException algorithm is null
     */
    @Override
    public CryptoProvider createEphemeral(AeadAlgorithm algorithm) {
        return InMemoryCryptoProvider.create(algorithm, logger);
    }

    // NativeCryptoProvider takes null as "don't log"; InMemoryCryptoProvider has a default of its own.
    private Logger nativeLogger() {
        return logger != null ? logger : LoggerFactory.getLogger(NativeCryptoProvider.class);
    }

    /**
     * Runs {@code open} on the executor and completes the returned future with its result. A future
     * cancelled before {@code open} starts prevents it; a provider opened for a future that was
     * cancelled meanwhile is closed, so its session (or payload) is never left behind.
     */
    private CompletableFuture<CryptoProvider> offThread(Callable<NativeCryptoProvider> open) {
        var result = new CompletableFuture<CryptoProvider>();
        try {
            executor.execute(() -> {
                if (result.isDone())
                    return;
                try {
                    var provider = open.call();
                    if (!result.complete(provider))
                        provider.close();
                } catch (Throwable e) {
                    result.completeExceptionally(e);
                }
            });
        } catch (RuntimeException e) {
            result.completeExceptionally(e);
        }
        return result;
    }

    private void requireCapability(NativeCapability capability, String what) {
        if (!nativeAead.capabilities().contains(capability))
            throw new UnsupportedOperationException("The installed native HkdfGuard library does not support " + what
                    + ": it is older than 0.9.4, or broken. Install hkdfguard 0.9.4 or later.");
    }

    private static boolean isAbsolute(String path) {
        try {
            return Path.of(path).isAbsolute();
        } catch (InvalidPathException e) {
            return false;
        }
    }

    private static IllegalStateException mixedAlgorithms(String serviceName, String keyFilePath, AeadAlgorithm first, AeadAlgorithm second) {
        return new IllegalStateException("Key file '" + keyFilePath + "' of service '" + serviceName + "' was opened in this process with "
                + first.portableName() + ", and can't be opened with " + second.portableName() + ": a DEK has one algorithm for its whole life.");
    }
}
