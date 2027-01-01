package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import java.security.SecureRandom;

final class TestKeys {
    private static final SecureRandom RANDOM = new SecureRandom();

    private TestKeys() {
    }

    static byte[] randomKey() {
        var key = new byte[32];
        RANDOM.nextBytes(key);
        return key;
    }

    /** An AES-256-GCM session over key, with a budget of its own. */
    static AeadCryptoSession aesGcm(byte[] key) {
        return AeadCryptoSession.create(AeadAlgorithm.AES_256_GCM, key, new EncryptionBudget(), null);
    }
}
