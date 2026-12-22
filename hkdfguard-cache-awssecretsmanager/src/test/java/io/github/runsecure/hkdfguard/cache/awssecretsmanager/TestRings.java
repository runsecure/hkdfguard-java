package io.github.runsecure.hkdfguard.cache.awssecretsmanager;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.InMemoryCryptoProvider;
import io.github.runsecure.hkdfguard.dataencryptionkey.DataEncryptionKeyImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import java.nio.charset.StandardCharsets;

/** Real key rings of real AES-256-GCM keys for the cache to resolve from (copied from hkdfguard-cache's tests). */
final class TestRings {
    private TestRings() {
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    static String text(byte[] bytes, int length) {
        return new String(bytes, 0, length, StandardCharsets.UTF_8);
    }

    /** A real key over a fresh random DEK. */
    static DataEncryptionKey newKey() {
        return new DataEncryptionKeyImpl(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM));
    }

    /** A ring holding one fresh key as version 1, its current version. */
    static KeyRingImpl ring() {
        var ring = new KeyRingImpl(new DefaultFormatProviderImpl());
        ring.add(1, newKey());
        return ring;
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
