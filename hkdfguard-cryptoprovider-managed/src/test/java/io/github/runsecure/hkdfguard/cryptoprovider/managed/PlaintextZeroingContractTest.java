package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * CryptoProvider's contract, which DataEncryptionKey passes on to its callers: encrypt zeroes the
 * caller's plaintext before it returns, and on every path where it throws - including when no key
 * is available to encrypt with at all. For both algorithms.
 */
class PlaintextZeroingContractTest {
    private static byte[] secret() {
        return "top secret".getBytes(StandardCharsets.UTF_8);
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void encrypt_ZeroesThePlaintext_OnSuccess(AeadAlgorithm algorithm) {
        try (var provider = InMemoryCryptoProvider.create(algorithm)) {
            var plaintext = secret();

            provider.encrypt(plaintext, null, new byte[provider.getValueBufferLength(plaintext.length)]);

            assertArrayEquals(new byte[plaintext.length], plaintext);
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void encrypt_ZeroesThePlaintext_WhenTheValueBufferIsTooSmall(AeadAlgorithm algorithm) {
        try (var provider = InMemoryCryptoProvider.create(algorithm)) {
            var plaintext = secret();

            assertThrows(IllegalArgumentException.class, () -> provider.encrypt(plaintext, null, new byte[1]));

            assertArrayEquals(new byte[plaintext.length], plaintext);
            // Refused before the budget was spent.
            org.junit.jupiter.api.Assertions.assertEquals(0, provider.getEncryptionCount());
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void encrypt_ZeroesThePlaintext_WhenTheBudgetIsSpent(AeadAlgorithm algorithm) {
        try (var provider = new InMemoryCryptoProvider(algorithm, TestKeys.randomKey(), new EncryptionBudget(1, 1), null)) {
            provider.encrypt(secret(), null, new byte[64]);
            var plaintext = secret();

            assertThrows(EncryptionLimitReachedException.class, () -> provider.encrypt(plaintext, null, new byte[64]));

            assertArrayEquals(new byte[plaintext.length], plaintext);
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void encrypt_ZeroesThePlaintext_AfterClose(AeadAlgorithm algorithm) {
        var provider = InMemoryCryptoProvider.create(algorithm);
        provider.close();
        var plaintext = secret();

        assertThrows(IllegalStateException.class, () -> provider.encrypt(plaintext, "aad".getBytes(StandardCharsets.UTF_8), new byte[64]));

        assertArrayEquals(new byte[plaintext.length], plaintext);
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void close_ZeroesTheKey_AndIsIdempotent(AeadAlgorithm algorithm) {
        var provider = InMemoryCryptoProvider.create(algorithm);
        var key = provider.session().key();

        provider.close();
        provider.close();

        assertArrayEquals(new byte[32], key);
        assertNull(provider.session());
        assertThrows(IllegalStateException.class, () -> provider.decrypt(new byte[40], null, new byte[16]));
    }
}
