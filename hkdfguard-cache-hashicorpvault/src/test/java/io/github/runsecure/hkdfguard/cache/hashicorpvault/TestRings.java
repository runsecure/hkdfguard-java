package io.github.runsecure.hkdfguard.cache.hashicorpvault;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.InMemoryCryptoProvider;
import io.github.runsecure.hkdfguard.dataencryptionkey.DataEncryptionKeyImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;

/** Real key rings of real AES-256-GCM keys for the cache to encrypt fetched secrets under. */
final class TestRings {
    private TestRings() {
    }

    /** A real key over a fresh random DEK. */
    static DataEncryptionKey newKey() {
        return new DataEncryptionKeyImpl(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM));
    }

    /** A ring holding one fresh key as {@code version}, its current version. */
    static KeyRingImpl ring(int version) {
        var ring = new KeyRingImpl(new DefaultFormatProviderImpl());
        ring.add(version, newKey());
        return ring;
    }

    /** A ring holding one fresh key as version 1, its current version. */
    static KeyRingImpl ring() {
        return ring(1);
    }

    /** Runs {@code body} with the shared Cache sensitive-logging flag set, restoring it after. */
    static void withSensitiveLogging(Runnable body) {
        var original = HkdfGuardTelemetry.CACHE.isSensitiveLoggingEnabled();
        HkdfGuardTelemetry.CACHE.setSensitiveLoggingEnabled(true);
        try {
            body.run();
        } finally {
            HkdfGuardTelemetry.CACHE.setSensitiveLoggingEnabled(original);
        }
    }
}
