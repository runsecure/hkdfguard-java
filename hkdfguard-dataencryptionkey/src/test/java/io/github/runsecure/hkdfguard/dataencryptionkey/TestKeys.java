package io.github.runsecure.hkdfguard.dataencryptionkey;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory;
import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.InMemoryCryptoProvider;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/** Shared test doubles: real managed keys, keys over a chosen DEK, a recording factory, and helpers. */
final class TestKeys {
    private static final SecureRandom RANDOM = new SecureRandom();

    private TestKeys() {
    }

    static byte[] randomKey() {
        var key = new byte[32];
        RANDOM.nextBytes(key);
        return key;
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    /** A real managed AES-256-GCM key over a fresh random DEK. */
    static DataEncryptionKeyImpl newKey() {
        return newKey(AeadAlgorithm.AES_256_GCM);
    }

    /** A real managed key of {@code algorithm} over a fresh random DEK. */
    static DataEncryptionKeyImpl newKey(AeadAlgorithm algorithm) {
        return new DataEncryptionKeyImpl(InMemoryCryptoProvider.create(algorithm));
    }

    /** A key of {@code algorithm} over the given DEK (see {@link DekCryptoProvider}). */
    static DataEncryptionKeyImpl dekKey(AeadAlgorithm algorithm, byte[] dek) {
        return new DataEncryptionKeyImpl(new DekCryptoProvider(algorithm, dek));
    }

    /** Runs {@code body} with the shared DataProtection sensitive-logging flag set, restoring it after. */
    static void withSensitiveLogging(Runnable body) {
        var original = HkdfGuardTelemetry.DATA_PROTECTION.isSensitiveLoggingEnabled();
        HkdfGuardTelemetry.DATA_PROTECTION.setSensitiveLoggingEnabled(true);
        try {
            body.run();
        } finally {
            HkdfGuardTelemetry.DATA_PROTECTION.setSensitiveLoggingEnabled(original);
        }
    }

    /** One call to {@link CryptoProviderFactory#openKeyFileAsync} or {@link CryptoProviderFactory#createNativeEphemeralAsync}. */
    record NativeCall(String serviceName, String path, AeadAlgorithm algorithm) {
    }

    /**
     * Stands in for a native factory: "opens" a key file as a key over the DEK registered for its
     * full path (a fresh random one otherwise), and makes ephemeral keys, managed or "native",
     * over fresh DEKs - recording every call. Never touches the file system.
     */
    static class RecordingCryptoProviderFactory implements CryptoProviderFactory {
        final Map<String, byte[]> keyFileDeks = new ConcurrentHashMap<>();
        final List<NativeCall> openKeyFileCalls = new CopyOnWriteArrayList<>();
        final List<NativeCall> createNativeEphemeralCalls = new CopyOnWriteArrayList<>();
        final List<AeadAlgorithm> createEphemeralCalls = new CopyOnWriteArrayList<>();
        final List<DekCryptoProvider> createdProviders = new CopyOnWriteArrayList<>();
        /** Encryptions each ephemeral key allows before refusing; unlimited by default. */
        volatile int ephemeralEncryptLimit = Integer.MAX_VALUE;
        /** Encryptions each key file allows before refusing; unlimited by default. */
        volatile int keyFileEncryptLimit = Integer.MAX_VALUE;
        /** When set, every createNativeEphemeralAsync returns it, e.g. a future that never completes. */
        volatile CompletableFuture<CryptoProvider> nativePending;
        /** When set, opening any key file fails with it. */
        volatile RuntimeException openFailure;
        /** When set, creating any ephemeral key fails with it. */
        volatile RuntimeException ephemeralFailure;

        @Override
        public CompletableFuture<CryptoProvider> openKeyFileAsync(String serviceName, String keyFilePath, AeadAlgorithm algorithm) {
            openKeyFileCalls.add(new NativeCall(serviceName, keyFilePath, algorithm));
            var failure = openFailure;
            if (failure != null)
                return CompletableFuture.failedFuture(failure);
            var dek = keyFileDeks.getOrDefault(keyFilePath, randomKey());
            return CompletableFuture.completedFuture(record(new DekCryptoProvider(algorithm, dek, keyFileEncryptLimit)));
        }

        @Override
        public CompletableFuture<CryptoProvider> createNativeEphemeralAsync(String serviceName, AeadAlgorithm algorithm) {
            createNativeEphemeralCalls.add(new NativeCall(serviceName, null, algorithm));
            var pending = nativePending;
            if (pending != null)
                return pending;
            var failure = ephemeralFailure;
            if (failure != null)
                return CompletableFuture.failedFuture(failure);
            return CompletableFuture.completedFuture(record(new DekCryptoProvider(algorithm, randomKey(), ephemeralEncryptLimit)));
        }

        @Override
        public CryptoProvider createEphemeral(AeadAlgorithm algorithm) {
            createEphemeralCalls.add(algorithm);
            var failure = ephemeralFailure;
            if (failure != null)
                throw failure;
            return record(new DekCryptoProvider(algorithm, randomKey(), ephemeralEncryptLimit));
        }

        private DekCryptoProvider record(DekCryptoProvider provider) {
            createdProviders.add(provider);
            return provider;
        }
    }

    /** A key that does nothing, records whether it was closed, and can fail to close. */
    static final class TrackingKey extends NonClosableKey implements AutoCloseable {
        volatile boolean closed;
        final boolean throwOnClose;

        TrackingKey() {
            this(false);
        }

        TrackingKey(boolean throwOnClose) {
            this.throwOnClose = throwOnClose;
        }

        @Override
        public void close() {
            closed = true;
            if (throwOnClose)
                throw new IllegalStateException("close failed");
        }
    }

    /** A key with no close at all. */
    static class NonClosableKey implements DataEncryptionKey {
        @Override
        public AeadAlgorithm getAlgorithm() {
            return AeadAlgorithm.AES_256_GCM;
        }

        @Override
        public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
            return 0;
        }

        @Override
        public int getValueBufferLength(int plaintextLength) {
            return 0;
        }

        @Override
        public int decrypt(byte[] value, byte[] aad, byte[] result) {
            return 0;
        }
    }
}
