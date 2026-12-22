package io.github.runsecure.hkdfguard.integration.hashicorpvault;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.DataProtector;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.InMemoryCryptoProvider;
import io.github.runsecure.hkdfguard.dataencryptionkey.DataEncryptionKeyImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;

/** Real key rings of real AES-256-GCM keys, and token protectors over them. */
final class TestRings {
    private TestRings() {
    }

    /** A ring holding one fresh key as version 1. */
    static KeyRingImpl ring() {
        var ring = new KeyRingImpl(new DefaultFormatProviderImpl());
        ring.add(1, new DataEncryptionKeyImpl(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM)));
        return ring;
    }

    /** A protector for {@link VaultClient#TOKEN_PURPOSE} on a fresh ring. */
    static DataProtector protector() {
        return ring().createProtector(VaultClient.TOKEN_PURPOSE);
    }

    /** What protectedToken decrypts to with protector. */
    static String decrypt(DataProtector protector, String protectedToken) {
        var chars = new char[protector.getMaxDecryptedLength(protectedToken)];
        return new String(chars, 0, protector.decrypt(protectedToken, chars));
    }
}
