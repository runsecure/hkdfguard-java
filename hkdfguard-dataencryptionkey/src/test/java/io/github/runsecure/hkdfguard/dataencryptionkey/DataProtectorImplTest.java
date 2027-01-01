package io.github.runsecure.hkdfguard.dataencryptionkey;

import static io.github.runsecure.hkdfguard.dataencryptionkey.TestKeys.utf8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatException;
import io.github.runsecure.hkdfguard.abstractions.ProtectedCacheBase;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.InMemoryCryptoProvider;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import java.util.Base64;
import java.util.NoSuchElementException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/** DataProtectorImpl's behaviour, reached as callers reach it: through KeyRingImpl.createProtector. */
class DataProtectorImplTest {
    private static KeyRingImpl ringWithOneKey() {
        var ring = new KeyRingImpl(new DefaultFormatProviderImpl());
        ring.add(1, TestKeys.newKey());
        return ring;
    }

    @ParameterizedTest
    @ValueSource(strings = {"HkdfGuard.Cache:", "HkdfGuard.Cache:SECRET"})
    void createProtector_RefusesTheCachesReservedPrefix(String name) {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            var ex = assertThrows(IllegalArgumentException.class, () -> ring.createProtector(name));

            assertTrue(ex.getMessage().contains("reserved"));
        }
    }

    @Test
    void createProtector_RefusesANameThatIsNotValidUtf16() {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            assertThrows(IllegalArgumentException.class, () -> ring.createProtector("purpose\uD800"));
            assertThrows(IllegalArgumentException.class, () -> ring.createProtector("purpose\uDC00tail"));
        }
    }

    @Test
    void createProtector_RefusesAnEmptyOrNullName() {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            assertThrows(IllegalArgumentException.class, () -> ring.createProtector(""));
            assertThrows(NullPointerException.class, () -> ring.createProtector(null));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"hkdfguard.cache:secret", "MyApp.Cache:secret", "HkdfGuard.EncryptedConfiguration:ConnectionStrings:Admin"})
    void createProtector_AcceptsEveryOtherName(String name) {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            assertNotNull(ring.createProtector(name));
        }
    }

    @Test
    void aProtector_CannotDecryptACacheEntry_BecauseItCanNeverShareItsAad() {
        try (var ring = ringWithOneKey()) {
            var cacheAad = ProtectedCacheBase.aadFor("secret");

            // The only protector name whose AAD equals the cache entry's is the reserved one.
            assertArrayEquals(utf8("HkdfGuard.Cache:SECRET"), cacheAad);
            assertThrows(IllegalArgumentException.class, () -> ring.createProtector("HkdfGuard.Cache:SECRET"));
        }
    }

    // 2026-12-23 I-13: HkdfGuard's own AADs - and any it adds - are reserved; the purposes it
    // publishes for protectors are not.
    @Test
    void hkdfGuardsOwnAads_AreReserved_ButItsPublishedPurposesArent() {
        try (var ring = ringWithOneKey()) {
            for (var reserved : java.util.List.of("HkdfGuard.Health", "HkdfGuard.Native:open", "HkdfGuard.Anything", "HkdfGuard.",
                    "HkdfGuard.EncryptedConfigurationX", "HkdfGuard.Cache:x"))
                assertThrows(IllegalArgumentException.class, () -> ring.createProtector(reserved), reserved);
            for (var published : java.util.List.of("HkdfGuard.EncryptedConfiguration:MY-SERVICE.API-KEY", "HkdfGuard.EncryptedConfiguration",
                    "HkdfGuard.Integration.HashiCorpVault.Token", "HkdfGuard.Integration.HashiCorpVault.TlsPassword",
                    "HkdfGuard.Cache.HashiCorpVault.Token", "hkdfguard.health", "MyApp.HkdfGuard.Health"))
            {
                var protector = ring.createProtector(published);
                var result = new char[16];
                var written = protector.decrypt(protector.encrypt("v"), result);
                assertEquals("v", new String(result, 0, written), published);
            }
        }
    }

    @Test
    void encrypt_OnAnEmptyRing_ThrowsIllegalState() {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            assertThrows(IllegalStateException.class, () -> ring.createProtector("purpose").encrypt("hello"));
        }
    }

    @Test
    void decrypt_WithMalformedInput_ThrowsTheFormatException() {
        try (var ring = ringWithOneKey()) {
            assertThrows(EncryptedFormatException.class, () -> ring.createProtector("purpose").decrypt("not-a-valid-format", new char[16]));
        }
    }

    // A managed key whose decrypt fails as the native library's does: a tag mismatch whose message
    // says more than the fixed one.
    private static final class DescriptiveMismatchProvider implements CryptoProvider {
        static final String MESSAGE = "A key file: the value was altered, its AAD differs, or it was encrypted under another algorithm"
                + " or DEK than this key's (Aes256Gcm).";
        private final CryptoProvider inner = InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM);

        @Override public AeadAlgorithm getAlgorithm() { return inner.getAlgorithm(); }
        @Override public int encrypt(byte[] plaintext, byte[] aad, byte[] value) { return inner.encrypt(plaintext, aad, value); }
        @Override public int decrypt(byte[] value, byte[] aad, byte[] result) { throw new AuthenticationTagMismatchException(MESSAGE, null); }
        @Override public int getValueBufferLength(int plaintextLength) { return inner.getValueBufferLength(plaintextLength); }
        @Override public int getMaxPlaintextLength(int valueLength) { return inner.getMaxPlaintextLength(valueLength); }
        @Override public void close() { inner.close(); }
    }

    @Test
    void decrypt_AProvidersOwnMismatch_FailsWithTheFixedMessage_UnlessSensitiveLoggingIsOn() {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, new DataEncryptionKeyImpl(new DescriptiveMismatchProvider()));
            var protector = ring.createProtector("purpose");
            var token = protector.encrypt("hello");
            var unknown = assertThrows(AuthenticationTagMismatchException.class,
                    () -> protector.decrypt(token.replace("::v1::", "::v99::"), new char[16]));

            // A held version fails as one the ring doesn't hold: its message tells no one which.
            var held = assertThrows(AuthenticationTagMismatchException.class, () -> protector.decrypt(token, new char[16]));
            assertEquals(unknown.getMessage(), held.getMessage());
            assertNull(held.getCause());

            TestKeys.withSensitiveLogging(() -> assertEquals(DescriptiveMismatchProvider.MESSAGE,
                    assertThrows(AuthenticationTagMismatchException.class, () -> protector.decrypt(token, new char[16])).getMessage()));
        }
    }

    @Test
    void decrypt_ForAnUnregisteredVersion_FailsAsATamperedValueDoes() {
        try (var ring = ringWithOneKey()) {
            var protector = ring.createProtector("purpose");
            var token = protector.encrypt("hello");
            var unknownVersion = token.replace("::v1::", "::v99::");
            // One error for both, so that whoever submits a value can't learn from the failure
            // which versions the ring holds.
            var unknown = assertThrows(AuthenticationTagMismatchException.class, () -> protector.decrypt(unknownVersion, new char[16]));
            var mismatch = assertThrows(AuthenticationTagMismatchException.class,
                    () -> ring.createProtector("another purpose").decrypt(token, new char[16]));
            assertEquals(mismatch.getMessage(), unknown.getMessage());
            assertEquals(mismatch.getClass(), unknown.getClass());
            assertFalse(unknown.getMessage().contains("99"));

            // Nor from its cause, which callers log and unwrap.
            assertNull(unknown.getCause());
            assertNull(mismatch.getCause());
            // It says which it was only while sensitive logging is on.
            TestKeys.withSensitiveLogging(() -> assertInstanceOf(NoSuchElementException.class,
                    assertThrows(AuthenticationTagMismatchException.class, () -> protector.decrypt(unknownVersion, new char[16])).getCause()));
            // The ring itself, which is no one's oracle, still names a version it lacks.
            assertThrows(NoSuchElementException.class, () -> ring.get(99));
        }
    }

    // The same spans, and the same decrypt attempted: neither a trace nor the time taken tells them apart.
    @Test
    void decrypt_ForAnUnregisteredVersion_DoesAndTracesWhatATamperedValueDoes() {
        var decrypts = new java.util.concurrent.atomic.AtomicInteger();
        var inner = InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM);
        var counting = new CryptoProvider() {
            @Override public AeadAlgorithm getAlgorithm() { return inner.getAlgorithm(); }
            @Override public int encrypt(byte[] plaintext, byte[] aad, byte[] value) { return inner.encrypt(plaintext, aad, value); }
            @Override public int decrypt(byte[] value, byte[] aad, byte[] result) {
                decrypts.incrementAndGet();
                return inner.decrypt(value, aad, result);
            }
            @Override public int getValueBufferLength(int plaintextLength) { return inner.getValueBufferLength(plaintextLength); }
            @Override public int getMaxPlaintextLength(int valueLength) { return inner.getMaxPlaintextLength(valueLength); }
            @Override public void close() { inner.close(); }
        };
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, new DataEncryptionKeyImpl(counting));
            var token = ring.createProtector("purpose").encrypt("hello");

            var tampered = spansOfFailedDecrypt(ring.createProtector("another purpose"), token);
            assertEquals(1, decrypts.getAndSet(0));
            // Under the right name and key, with only its version changed: still never decrypted.
            var unheld = spansOfFailedDecrypt(ring.createProtector("purpose"), token.replace("::v1::", "::v99::"));
            assertEquals(1, decrypts.get());
            assertEquals(tampered, unheld);
        }
    }

    private static java.util.List<String> spansOfFailedDecrypt(io.github.runsecure.hkdfguard.abstractions.DataProtector protector, String value) {
        try (var capture = new SpanCapture()) {
            var result = new char[16];
            assertThrows(AuthenticationTagMismatchException.class, () -> protector.decrypt(value, result));
            assertArrayEquals(new char[16], result);
            return capture.spans().stream().map(s -> s.getName() + " " + s.getStatus() + " " + s.getAttributes()
                    + s.getEvents().stream().map(e -> e.getName() + e.getAttributes()).toList()).toList();
        }
    }

    @Test
    void decrypt_OnAnEmptyRing_FailsAsATamperedValueDoes() {
        try (var full = ringWithOneKey(); var empty = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            var token = full.createProtector("purpose").encrypt("hello");
            assertNull(assertThrows(AuthenticationTagMismatchException.class,
                    () -> empty.createProtector("purpose").decrypt(token, new char[16])).getCause());
        }
    }

    @Test
    void encrypt_TextThatIsNotValidUtf16_IsRefused_WithoutQuotingIt() {
        try (var ring = ringWithOneKey()) {
            var e = assertThrows(IllegalArgumentException.class, () -> ring.createProtector("purpose").encrypt("secret\uD800"));
            assertFalse(e.getMessage().contains("secret"), e.getMessage());
        }
    }

    @Test
    void encryptDecrypt_WithSensitiveLoggingEnabled_StillRoundTrips() {
        TestKeys.withSensitiveLogging(() -> {
            try (var ring = ringWithOneKey()) {
                var protector = ring.createProtector("purpose");
                var result = new char[16];

                assertEquals("hello", new String(result, 0, protector.decrypt(protector.encrypt("hello"), result)));
            }
        });
    }

    @Test
    void decrypt_UnderADifferentProtectorName_FailsAuthentication() {
        try (var ring = ringWithOneKey()) {
            var formatted = ring.createProtector("purpose-a").encrypt("hello");

            assertThrows(AuthenticationTagMismatchException.class, () -> ring.createProtector("purpose-b").decrypt(formatted, new char[16]));
        }
    }

    @Test
    void encrypt_WhenTheKeyThrows_PropagatesTheException() {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, new ThrowingKey());

            assertThrows(IllegalStateException.class, () -> ring.createProtector("purpose").encrypt("hello"));
        }
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 4096, -1})
    void largeAndSmallValues_RoundTrip(int length) {
        // 15,000 UTF-8 bytes, mixing 1-, 2- and 3-byte characters, when length is negative.
        var plaintext = length < 0 ? "é-秘密-".repeat(1500) : "x".repeat(length);
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl(100_000))) {
            ring.add(1, TestKeys.newKey());
            var protector = ring.createProtector("large");

            var formatted = protector.encrypt(plaintext);
            var result = new char[protector.getMaxDecryptedLength(formatted)];

            assertEquals(plaintext, new String(result, 0, protector.decrypt(formatted, result)));
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void eachAlgorithm_RoundTripsThroughAProtector_AndWritesTheValueForm(AeadAlgorithm algorithm) {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(4, TestKeys.newKey(algorithm));
            var protector = ring.createProtector("purpose");

            var formatted = protector.encrypt("héllo");
            var payload = formatted.substring("enc::v4::".length());
            assertTrue(formatted.startsWith("enc::v4::"));
            assertTrue(AeadValue.isCanonical(payload, 0, payload.length()));
            assertEquals(6 + AeadValue.OVERHEAD, Base64.getDecoder().decode(payload).length);

            var result = new char[protector.getMaxDecryptedLength(formatted)];
            assertEquals("héllo", new String(result, 0, protector.decrypt(formatted, result)));
        }
    }

    @Test
    void versionsOfDifferentAlgorithms_EachDecryptTheirOwnValues() {
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, TestKeys.newKey(AeadAlgorithm.CHACHA20_POLY1305));
            var protector = ring.createProtector("purpose");
            var underOne = protector.encrypt("one");
            ring.add(2, TestKeys.newKey(AeadAlgorithm.AES_256_GCM));
            var underTwo = protector.encrypt("two");

            var result = new char[16];
            assertEquals("one", new String(result, 0, protector.decrypt(underOne, result)));
            assertEquals("two", new String(result, 0, protector.decrypt(underTwo, result)));
        }
    }

    @Test
    void aValueRelabelledToAVersionOfTheOtherAlgorithm_FailsAuthentication() {
        var dek = TestKeys.randomKey();
        try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
            ring.add(1, TestKeys.dekKey(AeadAlgorithm.AES_256_GCM, dek));
            ring.add(2, TestKeys.dekKey(AeadAlgorithm.CHACHA20_POLY1305, dek));
            var protector = ring.createProtector("purpose");

            var underTwo = protector.encrypt("hello");

            assertThrows(AuthenticationTagMismatchException.class, () -> protector.decrypt(underTwo.replace("::v2::", "::v1::"), new char[16]));
        }
    }

    @Test
    void decrypt_OfANonCanonicalValue_ThrowsTheFormatException() {
        try (var ring = ringWithOneKey()) {
            var protector = ring.createProtector("purpose");
            var formatted = protector.encrypt("hello");
            // Strip the padding: the same bytes to a lenient decoder, malformed here.
            var unpadded = formatted.endsWith("=") ? formatted.replace("=", "") : formatted.substring(0, formatted.length() - 1);

            assertThrows(EncryptedFormatException.class, () -> protector.decrypt(unpadded, new char[16]));
            assertThrows(EncryptedFormatException.class, () -> protector.decrypt("enc::v1::AQID", new char[16]));
        }
    }

    // Throws without zeroing its input - DataProtectorImpl must zero the UTF-8 plaintext itself.
    private static final class ThrowingKey extends TestKeys.NonClosableKey {
        @Override
        public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
            throw new IllegalStateException("encrypt failed");
        }

        @Override
        public int getValueBufferLength(int plaintextLength) {
            return AeadValue.getLength(plaintextLength);
        }
    }
}
