package io.github.runsecure.hkdfguard.dataencryptionkey;

import static io.github.runsecure.hkdfguard.dataencryptionkey.TestKeys.utf8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.api.Test;

class DataEncryptionKeyImplTest {
    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void encryptDecrypt_RoundTrips_AndTheValueIsExactlySizedAndCanonical(AeadAlgorithm algorithm) {
        try (var key = TestKeys.newKey(algorithm)) {
            assertEquals(algorithm, key.getAlgorithm());
            var expected = utf8("top secret");

            var value = key.encrypt(expected.clone());
            assertEquals(AeadValue.getLength(expected.length), value.length);
            assertTrue(AeadValue.isCanonical(value));

            var decrypted = new byte[expected.length];
            assertEquals(expected.length, key.decrypt(value, decrypted));
            assertArrayEquals(expected, decrypted);
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void encryptDecrypt_WithAad_RoundTrips(AeadAlgorithm algorithm) {
        try (var key = TestKeys.newKey(algorithm)) {
            var value = key.encrypt(utf8("top secret"), utf8("context"));

            var decrypted = new byte[10];
            var length = key.decrypt(value, utf8("context"), decrypted);

            assertArrayEquals(utf8("top secret"), Arrays.copyOf(decrypted, length));
        }
    }

    @Test
    void nullAad_IsTheEmptyAad() {
        try (var key = TestKeys.newKey()) {
            var value = key.encrypt(utf8("abc"), null);

            assertEquals(3, key.decrypt(value, new byte[0], new byte[3]));
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void decrypt_WithMismatchedAad_Throws(AeadAlgorithm algorithm) {
        try (var key = TestKeys.newKey(algorithm)) {
            var value = key.encrypt(utf8("top secret"), utf8("context-a"));

            assertThrows(AuthenticationTagMismatchException.class, () -> key.decrypt(value, utf8("context-b"), new byte[10]));
        }
    }

    @Test
    void aValueUnderOneAlgorithm_FailsAuthenticationUnderTheOther_WithTheSameDek() {
        var dek = TestKeys.randomKey();
        try (var aes = TestKeys.dekKey(AeadAlgorithm.AES_256_GCM, dek);
             var chacha = TestKeys.dekKey(AeadAlgorithm.CHACHA20_POLY1305, dek)) {
            var aesValue = aes.encrypt(utf8("secret"));
            var chachaValue = chacha.encrypt(utf8("secret"));

            assertThrows(AuthenticationTagMismatchException.class, () -> chacha.decrypt(aesValue, new byte[6]));
            assertThrows(AuthenticationTagMismatchException.class, () -> aes.decrypt(chachaValue, new byte[6]));
        }
    }

    @Test
    void encryptDecrypt_WithSensitiveLoggingEnabled_StillRoundTrips() {
        TestKeys.withSensitiveLogging(() -> {
            try (var capture = new SpanCapture(); var key = TestKeys.newKey()) {
                var value = key.encrypt(utf8("top secret"));
                var decrypted = new byte[10];

                assertArrayEquals(utf8("top secret"), Arrays.copyOf(decrypted, key.decrypt(value, decrypted)));
                assertEquals(1, capture.spans(SpanNames.DataProtection.KEY_WRAPPED_KEY_ENCRYPT).size());
            }
        });
    }

    @Test
    void encrypt_ZeroesThePlaintext_AsTheProviderContractPromises() {
        try (var key = TestKeys.newKey()) {
            var plaintext = utf8("top secret");

            key.encrypt(plaintext, utf8("aad"));

            assertArrayEquals(new byte[plaintext.length], plaintext);
        }
    }

    @Test
    void close_ClosesTheProvider_Once() {
        var provider = new StubProvider();
        var key = new DataEncryptionKeyImpl(provider);

        key.close();
        key.close();

        assertEquals(1, provider.closeCount);
    }

    @Test
    void afterClose_EncryptThrows() {
        var key = TestKeys.newKey();

        key.close();

        assertThrows(IllegalStateException.class, () -> key.encrypt(utf8("top secret")));
    }

    @Test
    void constructor_RefusesAProviderWithoutAnAlgorithm() {
        var provider = new StubProvider();
        provider.algorithm = null;

        assertThrows(NullPointerException.class, () -> new DataEncryptionKeyImpl(provider));
    }

    @Test
    void encrypt_WhenTheBufferHasASpareByte_TrimsToWhatWasWritten() {
        try (var key = new DataEncryptionKeyImpl(new StubProvider())) {
            assertArrayEquals(utf8("abc"), key.encrypt(utf8("abc")));
        }
    }

    // --- Early-rotation report --------------------------------------------------------------------

    @Test
    void encrypt_RefusedByTheLimit_ReportsIt_StillThrows_AndZeroesThePlaintext() {
        var reports = new ArrayList<EncryptionLimitReachedException>();
        try (var key = new DataEncryptionKeyImpl(new DekCryptoProvider(AeadAlgorithm.AES_256_GCM, TestKeys.randomKey(), 1))) {
            key.setEncryptionLimitReached(reports::add);
            var value = key.encrypt(utf8("first"));

            var plaintext = utf8("second");
            var refused = assertThrows(EncryptionLimitReachedException.class, () -> key.encrypt(plaintext));

            assertEquals(List.of(refused), reports);
            assertArrayEquals(new byte[plaintext.length], plaintext);
            // Decryption still works.
            assertEquals(5, key.decrypt(value, new byte[5]));
        }
    }

    @Test
    void aThrowingReportListener_DoesNotReplaceTheCallersException() {
        try (var key = new DataEncryptionKeyImpl(new DekCryptoProvider(AeadAlgorithm.AES_256_GCM, TestKeys.randomKey(), 0))) {
            key.setEncryptionLimitReached(reason -> {
                throw new IllegalStateException("bad listener");
            });

            assertThrows(EncryptionLimitReachedException.class, () -> key.encrypt(utf8("x")));
        }
    }

    @Test
    void otherEncryptFailures_AreNotReported() {
        var reports = new ArrayList<EncryptionLimitReachedException>();
        var provider = new StubProvider();
        provider.encryptFailure = new IllegalStateException("closed");
        try (var key = new DataEncryptionKeyImpl(provider)) {
            key.setEncryptionLimitReached(reports::add);

            var thrown = assertThrows(IllegalStateException.class, () -> key.encrypt(utf8("x")));

            assertSame(provider.encryptFailure, thrown);
            assertEquals(List.of(), reports);
        }
    }

    // Asks for one spare byte (as the native library does, for a NUL) and "encrypts" by copying.
    private static final class StubProvider implements CryptoProvider {
        AeadAlgorithm algorithm = AeadAlgorithm.AES_256_GCM;
        RuntimeException encryptFailure;
        int closeCount;

        @Override
        public AeadAlgorithm getAlgorithm() {
            return algorithm;
        }

        @Override
        public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
            if (encryptFailure != null)
                throw encryptFailure;
            System.arraycopy(plaintext, 0, value, 0, plaintext.length);
            return plaintext.length;
        }

        @Override
        public int decrypt(byte[] value, byte[] aad, byte[] result) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int getValueBufferLength(int plaintextLength) {
            return plaintextLength + 1;
        }

        @Override
        public int getMaxPlaintextLength(int valueLength) {
            return valueLength;
        }

        @Override
        public void close() {
            closeCount++;
        }
    }
}
