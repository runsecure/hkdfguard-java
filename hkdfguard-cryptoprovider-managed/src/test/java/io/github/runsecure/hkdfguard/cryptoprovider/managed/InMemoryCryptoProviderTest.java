package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.CompletionException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class InMemoryCryptoProviderTest {
    private static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    private static byte[] encrypt(InMemoryCryptoProvider provider, String plaintext, String aad) {
        var bytes = utf8(plaintext);
        var value = new byte[provider.getValueBufferLength(bytes.length)];
        return Arrays.copyOf(value, provider.encrypt(bytes, aad == null ? null : utf8(aad), value));
    }

    private static String decrypt(InMemoryCryptoProvider provider, byte[] value, String aad) {
        var result = new byte[provider.getMaxPlaintextLength(value.length)];
        return new String(result, 0, provider.decrypt(value, aad == null ? null : utf8(aad), result), StandardCharsets.UTF_8);
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void aValue_RoundTrips_AndIsCanonicalBase64OfTheRightLength(AeadAlgorithm algorithm) {
        try (var provider = InMemoryCryptoProvider.create(algorithm)) {
            assertSame(algorithm, provider.getAlgorithm());
            for (var text : new String[] {"", "a", "hello world", "pässwörd – 秘密", "x".repeat(3035)}) {
                var value = encrypt(provider, text, "purpose");

                assertEquals(AeadValue.getLength(utf8(text).length), value.length);
                assertTrue(AeadValue.isCanonical(value));
                assertEquals(text, decrypt(provider, value, "purpose"));
            }
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void aNullAad_IsTheEmptyAad(AeadAlgorithm algorithm) {
        try (var provider = InMemoryCryptoProvider.create(algorithm)) {
            assertEquals("secret", decrypt(provider, encrypt(provider, "secret", null), ""));
            assertEquals("secret", decrypt(provider, encrypt(provider, "secret", ""), null));
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void aWrongAad_OrAFlippedCharacter_FailsAuthentication(AeadAlgorithm algorithm) {
        try (var provider = InMemoryCryptoProvider.create(algorithm)) {
            var value = encrypt(provider, "secret", "one");

            assertThrows(AuthenticationTagMismatchException.class, () -> decrypt(provider, value, "two"));
            var flipped = value.clone();
            flipped[5] = (byte) (flipped[5] == 'A' ? 'B' : 'A');
            assertThrows(AuthenticationTagMismatchException.class, () -> decrypt(provider, flipped, "one"));
        }
    }

    @Test
    void oneDek_UnderTheOtherAlgorithm_FailsAuthentication_NeverDecryptsWrongly() {
        var dek = TestKeys.randomKey();
        try (var aes = InMemoryCryptoProvider.fromDek(AeadAlgorithm.AES_256_GCM, dek.clone());
             var chacha = InMemoryCryptoProvider.fromDek(AeadAlgorithm.CHACHA20_POLY1305, dek.clone())) {
            assertThrows(AuthenticationTagMismatchException.class, () -> decrypt(chacha, encrypt(aes, "secret", "aad"), "aad"));
            assertThrows(AuthenticationTagMismatchException.class, () -> decrypt(aes, encrypt(chacha, "secret", "aad"), "aad"));
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void aNonCanonicalValue_IsRefusedAsMalformed_BeforeAnythingIsWritten(AeadAlgorithm algorithm) {
        try (var provider = InMemoryCryptoProvider.create(algorithm)) {
            var value = encrypt(provider, "secret", "aad");
            var unpadded = new String(value, StandardCharsets.US_ASCII).replace("=", "").getBytes(StandardCharsets.US_ASCII);
            var result = new byte[64];
            Arrays.fill(result, (byte) 7);

            var thrown = assertThrows(IllegalArgumentException.class, () -> provider.decrypt(unpadded, utf8("aad"), result));
            assertEquals("Value malformed.", thrown.getMessage());
            assertThrows(IllegalArgumentException.class, () -> provider.decrypt(new byte[0], null, result));
            assertTrue(Arrays.stream(new int[result.length]).allMatch(i -> result[i] == 7));
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void aResultTooSmall_IsRefused_AndLeftUntouched(AeadAlgorithm algorithm) {
        try (var provider = InMemoryCryptoProvider.create(algorithm)) {
            var value = encrypt(provider, "hello world", null);
            var result = new byte[10];

            assertThrows(IllegalArgumentException.class, () -> provider.decrypt(value, null, result));
            assertArrayEquals(new byte[10], result);
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void aSpentBudget_RefusesToEncrypt_AndStillDecrypts(AeadAlgorithm algorithm) {
        try (var provider = new InMemoryCryptoProvider(algorithm, TestKeys.randomKey(), new EncryptionBudget(1, 1), null)) {
            var value = encrypt(provider, "first", null);

            assertThrows(EncryptionLimitReachedException.class, () -> encrypt(provider, "second", null));
            assertEquals("first", decrypt(provider, value, null));
            assertEquals(1, provider.getEncryptionCount());
        }
    }

    @Test
    void twoProviders_HaveDifferentDeks() {
        try (var one = InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM);
             var two = InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM)) {
            assertNotEquals(Arrays.toString(one.session().key()), Arrays.toString(two.session().key()));
            assertThrows(AuthenticationTagMismatchException.class, () -> decrypt(two, encrypt(one, "secret", null), null));
        }
    }

    @Test
    void aChaChaSession_HoldsKChacha_NeverTheDek() {
        var dek = TestKeys.randomKey();
        var expected = new byte[32];
        AeadKeys.deriveChaCha20Poly1305Key(dek, expected);
        var given = dek.clone();

        try (var provider = InMemoryCryptoProvider.fromDek(AeadAlgorithm.CHACHA20_POLY1305, given)) {
            assertArrayEquals(expected, provider.session().key());
            assertArrayEquals(new byte[32], given, "the DEK is zeroed once K_chacha is derived");
        }
    }

    @Test
    void theManagedFactory_MintsEphemeralKeys_AndRefusesKeyFilesAndNativeKeys() {
        var factory = new ManagedCryptoProviderFactory();
        try (var provider = factory.createEphemeral(AeadAlgorithm.CHACHA20_POLY1305)) {
            assertInstanceOf(InMemoryCryptoProvider.class, provider);
            assertSame(AeadAlgorithm.CHACHA20_POLY1305, provider.getAlgorithm());
        }

        var keyFile = assertThrows(CompletionException.class, () -> factory.openKeyFileAsync("svc", "/etc/hkdfguard/keys/svc/v1.key",
                AeadAlgorithm.AES_256_GCM).join());
        assertInstanceOf(UnsupportedOperationException.class, keyFile.getCause());
        var nativeKey = assertThrows(CompletionException.class, () -> factory.createNativeEphemeralAsync("svc", AeadAlgorithm.AES_256_GCM).join());
        assertInstanceOf(UnsupportedOperationException.class, nativeKey.getCause());
    }
}
