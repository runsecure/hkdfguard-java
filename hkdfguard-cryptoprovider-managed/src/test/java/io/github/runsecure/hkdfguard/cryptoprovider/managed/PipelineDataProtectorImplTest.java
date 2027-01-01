package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatException;
import io.github.runsecure.hkdfguard.abstractions.PipelineDataProtector;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.UncheckedIOException;
import java.nio.CharBuffer;
import java.nio.ReadOnlyBufferException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.NoSuchElementException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

class PipelineDataProtectorImplTest {
    private static final String ID = "Pipeline:Secret";
    private static final int VERSION = 3;

    private static PipelineDataProtectorImpl create() {
        return create(VERSION);
    }

    private static PipelineDataProtectorImpl create(int version) {
        return new PipelineDataProtectorImpl(new TestFormatProvider(), version);
    }

    private static String decrypt(PipelineDataProtector protector, String formatted, String secretIdentifier) {
        var result = new char[protector.getMaxDecryptedLength(formatted)];
        var written = protector.decrypt(formatted, secretIdentifier, result);
        return new String(result, 0, written);
    }

    @ParameterizedTest
    @ValueSource(strings = {"hello", "héllo wörld ✓ 🔐", ""})
    void encryptDecrypt_RoundTrips(String plaintext) {
        try (var protector = create()) {
            var formatted = protector.encrypt(plaintext, ID);

            assertEquals(plaintext, decrypt(protector, formatted, ID));
        }
    }

    @Test
    void encryptDecrypt_ACharBufferPlaintext_NeverNeedsAString() {
        try (var protector = create()) {
            var secret = "s3cret".toCharArray();
            var formatted = protector.encrypt(CharBuffer.wrap(secret), ID);
            ArrayUtility.zeroMemory(secret);

            var result = new char[protector.getMaxDecryptedLength(formatted)];
            var written = protector.decrypt(formatted, ID, result);

            assertEquals("s3cret", new String(result, 0, written));
        }
    }

    @Test
    void valuesLargerThanOnePage_RoundTrip() {
        // 1,500 × (2 + 1 + 6 + 1) = 15,000 UTF-8 bytes.
        var large = "é-秘密-".repeat(1500);
        try (var protector = create()) {
            assertEquals(large, decrypt(protector, protector.encrypt(large, "Big:Secret"), "Big:Secret"));
        }
    }

    @Test
    void encryptAndDecrypt_WithAnEmptySecretIdentifier_Throw() {
        try (var protector = create()) {
            var formatted = protector.encrypt("hello", ID);

            assertThrows(IllegalArgumentException.class, () -> protector.encrypt("hello", ""));
            assertThrows(IllegalArgumentException.class, () -> protector.decrypt(formatted, "", new char[16]));
        }
    }

    @Test
    void encryptAndDecrypt_WithASecretIdentifierThatIsNotValidUtf16_Throw() {
        try (var protector = create()) {
            var formatted = protector.encrypt("hello", ID);

            assertThrows(IllegalArgumentException.class, () -> protector.encrypt("hello", "Key\uD800"));
            assertThrows(IllegalArgumentException.class, () -> protector.decrypt(formatted, "Key\uD800", new char[16]));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"pipeline:secret", "PIPELINE:SECRET"})
    void secretIdentifiers_AreCaseInsensitive_LikeConfigurationKeys(String lookup) {
        try (var protector = create()) {
            assertEquals("hello", decrypt(protector, protector.encrypt("hello", ID), lookup));
        }
    }

    @Test
    void aLongSecretIdentifier_RoundTrips() {
        var longId = IntStream.range(0, 60).mapToObj(i -> "Section" + i).collect(Collectors.joining(":"));
        try (var protector = create()) {
            var formatted = protector.encrypt("hello", longId);

            assertEquals("hello", decrypt(protector, formatted, longId));
            assertThrows(CryptographicException.class, () -> protector.decrypt(formatted, longId + "X", new char[16]));
        }
    }

    @Test
    void keyVersion_IsStampedOnEveryValue() {
        try (var protector = create(42)) {
            var formatted = protector.encrypt("hello", ID);

            assertEquals(42, protector.getKeyVersion());
            assertTrue(formatted.startsWith("enc::v42::"));
            assertFalse(formatted.contains("hello"));
        }
    }

    @Test
    void encrypt_SameValueTwice_ProducesDifferentOutput() {
        try (var protector = create()) {
            assertNotEquals(protector.encrypt("hello", ID), protector.encrypt("hello", ID));
        }
    }

    @Test
    void oneKey_ProtectsManySecrets_EachBoundToItsOwnIdentifier() {
        try (var protector = create()) {
            var adminValue = protector.encrypt("admin-secret", "ConnectionStrings:Admin");
            var reportingValue = protector.encrypt("reporting-secret", "ConnectionStrings:Reporting");

            assertEquals("admin-secret", decrypt(protector, adminValue, "ConnectionStrings:Admin"));
            assertEquals("reporting-secret", decrypt(protector, reportingValue, "ConnectionStrings:Reporting"));
        }
    }

    @Test
    void decrypt_AValueMovedToAnotherIdentifier_FailsAuthentication() {
        try (var protector = create()) {
            var adminValue = protector.encrypt("admin-secret", "ConnectionStrings:Admin");

            assertThrows(AuthenticationTagMismatchException.class,
                    () -> protector.decrypt(adminValue, "ConnectionStrings:Reporting", new char[32]));
        }
    }

    @Test
    void decrypt_OfAValueStampedWithAnotherVersion_ThrowsNoSuchElement() {
        try (var protector = create()) {
            var formatted = protector.encrypt("hello", ID).replace("::v" + VERSION + "::", "::v99::");

            // The version it names only while sensitive logging is on.
            var e = assertThrows(NoSuchElementException.class, () -> protector.decrypt(formatted, ID, new char[16]));
            assertFalse(e.getMessage().contains("99") || e.getMessage().contains(Integer.toString(VERSION)), e.getMessage());

            HkdfGuardTelemetry.DATA_PROTECTION.setSensitiveLoggingEnabled(true);
            try {
                var named = assertThrows(NoSuchElementException.class, () -> protector.decrypt(formatted, ID, new char[16]));
                assertTrue(named.getMessage().contains("version 99"), named.getMessage());
            } finally {
                HkdfGuardTelemetry.DATA_PROTECTION.setSensitiveLoggingEnabled(false);
            }
        }
    }

    @Test
    void decrypt_UnderADifferentInstance_Fails() {
        try (var writer = create(); var reader = create()) {
            var formatted = writer.encrypt("hello", ID);

            assertThrows(CryptographicException.class, () -> reader.decrypt(formatted, ID, new char[16]));
        }
    }

    @Test
    void decrypt_WithMalformedInput_ThrowsTheFormatProvidersException() {
        try (var protector = create()) {
            assertThrows(EncryptedFormatException.class, () -> protector.decrypt("not-a-valid-format", ID, new char[16]));
        }
    }

    @Test
    void encryptDecrypt_WithSensitiveLoggingEnabled_StillRoundTrips() {
        var original = HkdfGuardTelemetry.DATA_PROTECTION.isSensitiveLoggingEnabled();
        HkdfGuardTelemetry.DATA_PROTECTION.setSensitiveLoggingEnabled(true);
        try (var capture = new SpanCapture(); var protector = create()) {
            assertEquals("hello", decrypt(protector, protector.encrypt("hello", ID), ID));
        } finally {
            HkdfGuardTelemetry.DATA_PROTECTION.setSensitiveLoggingEnabled(original);
        }
    }

    @Test
    void getKeyAsBase64_EncodesTheKey_AsAReadOnlyViewOfOneBuffer() {
        var key = TestKeys.randomKey();
        try (var protector = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, key.clone(), AeadAlgorithm.AES_256_GCM)) {
            var first = protector.getKeyAsBase64();
            var second = protector.getKeyAsBase64();

            assertEquals(Base64.getEncoder().encodeToString(key), first.toString());
            assertTrue(first.isReadOnly());
            assertThrows(ReadOnlyBufferException.class, () -> first.put(0, 'x'));
            assertEquals(first, second);
        }
    }

    @Test
    void getKeyAsBase64_IsTheKeyThatEncryptedTheValues() {
        try (var pipeline = create()) {
            var formatted = pipeline.encrypt("hello", ID);
            var key = Base64.getDecoder().decode(pipeline.getKeyAsBase64().toString());

            try (var reader = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, key, AeadAlgorithm.AES_256_GCM)) {
                assertEquals("hello", decrypt(reader, formatted, ID));
            }
        }
    }

    @Test
    void writeDekAsync_WritesTheBase64KeyAsAscii_WithoutALineEnding_AndLeavesTheStreamOpen() throws Exception {
        var key = TestKeys.randomKey();
        try (var protector = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, key.clone(), AeadAlgorithm.AES_256_GCM);
             var stdin = new RecordingStream()) {
            protector.writeDekAsync(stdin).get(10, TimeUnit.SECONDS);

            assertArrayEquals(Base64.getEncoder().encodeToString(key).getBytes(StandardCharsets.US_ASCII), stdin.toByteArray());
            assertEquals(44, stdin.size());
            assertTrue(stdin.flushed);
            assertFalse(stdin.closed);
            // Written from an array of its own, zeroed once the write and flush were done.
            assertArrayEquals(new byte[44], stdin.lastWritten);
        }
    }

    @Test
    void writeDekAsync_RefusesNoStream_AndAClosedProtector() {
        var protector = create();
        assertThrows(NullPointerException.class, () -> protector.writeDekAsync(null));

        protector.close();

        var stdin = new ByteArrayOutputStream();
        assertThrows(IllegalStateException.class, () -> protector.writeDekAsync(stdin));
        assertEquals(0, stdin.size());
    }

    @Test
    void writeDekAsync_AFailedWrite_FailsTheFuture_AndStillZeroesTheBytes() throws Exception {
        try (var protector = create()) {
            var stdin = new RecordingStream() {
                @Override
                public void flush() throws IOException {
                    throw new IOException("Broken pipe");
                }
            };

            var e = assertThrows(ExecutionException.class, () -> protector.writeDekAsync(stdin).get(10, TimeUnit.SECONDS));

            assertInstanceOf(IOException.class, e.getCause());
            assertArrayEquals(new byte[44], stdin.lastWritten);
        }
    }

    @Test
    void writeDekAsync_Cancelled_InterruptsTheWrite_AndZeroesTheBytes() throws Exception {
        try (var protector = create()) {
            var writing = new CountDownLatch(1);
            var stdin = new RecordingStream() {
                @Override
                public synchronized void write(byte[] b, int off, int len) {
                    lastWritten = b;
                    writing.countDown();
                    try {
                        new CountDownLatch(1).await(10, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        throw new UncheckedIOException(new InterruptedIOException("interrupted"));
                    }
                    super.write(b, off, len);
                }
            };

            CompletableFuture<Void> write = protector.writeDekAsync(stdin);
            assertTrue(writing.await(10, TimeUnit.SECONDS));
            assertTrue(write.cancel(true));

            var deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
            while (!Arrays.equals(new byte[44], stdin.lastWritten) && System.nanoTime() < deadline)
                Thread.onSpinWait();
            assertArrayEquals(new byte[44], stdin.lastWritten);
            assertTrue(write.isCancelled());
            assertEquals(0, stdin.size());
        }
    }

    /** Records whether it was flushed or closed, and the last array written from. */
    private static class RecordingStream extends ByteArrayOutputStream {
        volatile byte[] lastWritten;
        volatile boolean flushed;
        volatile boolean closed;

        @Override
        public synchronized void write(byte[] b, int off, int len) {
            lastWritten = b;
            super.write(b, off, len);
        }

        @Override
        public void flush() throws IOException {
            flushed = true;
        }

        @Override
        public void close() {
            closed = true;
        }
    }

    @Test
    void encrypt_CountsAgainstTheKeysBudgetAndStopsAtTheLimit() {
        try (var protector = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION,
                TestKeys.randomKey(), AeadAlgorithm.AES_256_GCM, new EncryptionBudget(1, 2))) {
            var formatted = protector.encrypt("one", ID);
            protector.encrypt("two", ID);

            assertEquals(2, protector.getEncryptionCount());
            assertThrows(CryptographicException.class, () -> protector.encrypt("three", ID));
            assertEquals("one", decrypt(protector, formatted, ID));
        }
    }

    @Test
    void close_ZeroesTheKeyAndItsBase64Form() {
        var key = TestKeys.randomKey();
        var protector = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, key, AeadAlgorithm.AES_256_GCM);
        protector.getKeyAsBase64();
        var base64 = protector.base64Buffer();

        protector.close();

        assertArrayEquals(new byte[32], key);
        assertArrayEquals(new char[base64.length], base64);
    }

    @Test
    void close_CalledTwice_DoesNotThrow() {
        var protector = create();

        protector.close();
        assertDoesNotThrow(protector::close);
    }

    @Test
    void afterClose_EveryOperationThrowsIllegalState() {
        var protector = create();
        var formatted = protector.encrypt("hello", ID);
        protector.close();

        assertThrows(IllegalStateException.class, () -> protector.encrypt("hello", ID));
        assertThrows(IllegalStateException.class, () -> protector.decrypt(formatted, ID, new char[16]));
        assertThrows(IllegalStateException.class, protector::getKeyAsBase64);
    }

    @Test
    void constructor_WithNullFormatProvider_Throws() {
        assertThrows(NullPointerException.class, () -> new PipelineDataProtectorImpl(null, VERSION));
    }

    @Test
    void theStoredValue_IsNonceCiphertextAndTag_ForThePlaintextsUtf8Bytes() {
        try (var protector = create()) {
            var formatted = protector.encrypt("héllo", ID);
            var value = new TestFormatProvider().parse(formatted).value();

            // The value form: canonical base64 of nonce, ciphertext and tag.
            assertEquals(12 + "héllo".getBytes(StandardCharsets.UTF_8).length + 16, java.util.Base64.getDecoder().decode(value).length);
            assertTrue(io.github.runsecure.hkdfguard.abstractions.AeadValue.isCanonical(value));
        }
    }

    // --- Each algorithm (spec §9.1) -------------------------------------------------------------

    @Test
    void theDefaultAlgorithm_IsAes256Gcm() {
        try (var protector = create()) {
            assertEquals(AeadAlgorithm.AES_256_GCM, protector.getAlgorithm());
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void eachAlgorithm_RoundTrips(AeadAlgorithm algorithm) {
        try (var protector = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, algorithm)) {
            var formatted = protector.encrypt("hello, pipeline", ID);

            assertEquals(algorithm, protector.getAlgorithm());
            assertTrue(formatted.startsWith("enc::v3::"), formatted);
            assertEquals("hello, pipeline", decrypt(protector, formatted, ID));
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void eachAlgorithmsValues_OpenUnderAProviderOverTheDek_WithTheSameAlgorithmOnly(AeadAlgorithm algorithm) {
        try (var pipeline = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, algorithm)) {
            var value = new TestFormatProvider().parse(pipeline.encrypt("hello", ID)).value();
            var dek = Base64.getDecoder().decode(pipeline.getKeyAsBase64().toString());
            var aad = io.github.runsecure.hkdfguard.abstractions.ProtectedConfigurationPurpose.aadFor(ID);

            try (var host = InMemoryCryptoProvider.fromDek(algorithm, dek.clone());
                 var misconfigured = InMemoryCryptoProvider.fromDek(other(algorithm), dek)) {
                var result = new byte[host.getMaxPlaintextLength(value.length)];
                var written = host.decrypt(value, aad, result);
                assertEquals("hello", new String(result, 0, written, StandardCharsets.UTF_8));
                assertThrows(AuthenticationTagMismatchException.class,
                        () -> misconfigured.decrypt(value, aad, new byte[result.length]));
            }
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void eachAlgorithm_ReadsAProvidersValues(AeadAlgorithm algorithm) {
        var dek = TestKeys.randomKey();
        var aad = io.github.runsecure.hkdfguard.abstractions.ProtectedConfigurationPurpose.aadFor(ID);
        var plaintext = "from the host".getBytes(StandardCharsets.UTF_8);
        try (var host = InMemoryCryptoProvider.fromDek(algorithm, dek.clone());
             var pipeline = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, dek, algorithm)) {
            var value = new byte[host.getValueBufferLength(plaintext.length)];
            var written = host.encrypt(plaintext.clone(), aad, value);
            var formatted = new TestFormatProvider().format(VERSION, value, written);

            assertEquals("from the host", decrypt(pipeline, formatted, ID));
        }
    }

    @Test
    void chaCha20Poly1305_KeysItsSessionWithTheVectorsKChacha() {
        try (var protector = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, AeadVectorTest.dek(),
                AeadAlgorithm.CHACHA20_POLY1305)) {
            assertArrayEquals(AeadVectorTest.chaChaKey(), protector.sessionKey());
            assertArrayEquals(AeadVectorTest.dek(), protector.key(), "the DEK itself is kept, to hand over");
        }
    }

    @Test
    void chaCha20Poly1305_HandsOverTheDek_NeverItsDerivedKey() throws Exception {
        var dek = TestKeys.randomKey();
        var kChacha = new byte[32];
        AeadKeys.deriveChaCha20Poly1305Key(dek, kChacha);
        try (var protector = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, dek.clone(),
                AeadAlgorithm.CHACHA20_POLY1305);
             var stdin = new RecordingStream()) {
            protector.writeDekAsync(stdin).get(10, TimeUnit.SECONDS);

            assertArrayEquals(kChacha, protector.sessionKey()); // the session holds K_chacha...
            assertArrayEquals(Base64.getEncoder().encode(dek), stdin.toByteArray()); // ...and hands over the DEK
            assertEquals(Base64.getEncoder().encodeToString(dek), protector.getKeyAsBase64().toString());
            assertNotEquals(Base64.getEncoder().encodeToString(kChacha), protector.getKeyAsBase64().toString());
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void close_ZeroesTheDek_TheSessionKey_AndTheBase64Buffer(AeadAlgorithm algorithm) {
        var protector = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, algorithm);
        protector.getKeyAsBase64();
        var dek = protector.key();
        var sessionKey = protector.sessionKey();
        var base64 = protector.base64Buffer();
        assertFalse(Arrays.equals(new byte[32], dek));
        assertFalse(Arrays.equals(new byte[32], sessionKey));

        protector.close();

        assertArrayEquals(new byte[32], dek);
        assertArrayEquals(new byte[32], sessionKey);
        assertArrayEquals(new char[base64.length], base64);
    }

    @Test
    void aNullAlgorithm_IsRefused_AndTheDekZeroed() {
        assertThrows(NullPointerException.class,
                () -> new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, (AeadAlgorithm) null));
        var dek = TestKeys.randomKey();
        assertThrows(NullPointerException.class, () -> new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, dek, null));
        assertArrayEquals(new byte[32], dek);
    }

    @Test
    void thePublicSurface_OffersNoWayToSupplyADek() {
        var type = PipelineDataProtectorImpl.class;
        var constructors = Arrays.stream(type.getConstructors())
                .map(c -> Arrays.asList(c.getParameterTypes()))
                .collect(Collectors.toSet());
        assertEquals(java.util.Set.of(
                java.util.List.of(io.github.runsecure.hkdfguard.abstractions.EncryptedFormatProvider.class, int.class),
                java.util.List.of(io.github.runsecure.hkdfguard.abstractions.EncryptedFormatProvider.class, int.class, AeadAlgorithm.class)),
                constructors);

        // No public method takes key material: nothing byte-shaped goes in. decrypt's result is the
        // one char[], an output; plaintext and values arrive as CharSequence, never a key.
        var keyShaped = java.util.List.of(byte[].class, java.nio.ByteBuffer.class, String.class, char[].class,
                CharBuffer.class, java.io.InputStream.class);
        for (var method : type.getMethods()) {
            if (method.getDeclaringClass() == Object.class)
                continue;
            var parameters = method.getParameterTypes();
            for (var i = 0; i < parameters.length; i++) {
                var decryptResult = method.getName().equals("decrypt") && i == 2 && parameters[i] == char[].class;
                if (!decryptResult)
                    assertFalse(keyShaped.contains(parameters[i]), method + " parameter " + i + " could take a DEK.");
            }
        }
        // No setters, and no public fields.
        assertTrue(Arrays.stream(type.getMethods()).noneMatch(m -> m.getName().startsWith("set")));
        assertEquals(0, type.getFields().length);
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void twoProtectors_NeverShareADek(AeadAlgorithm algorithm) {
        try (var first = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, algorithm);
             var second = new PipelineDataProtectorImpl(new TestFormatProvider(), VERSION, algorithm)) {
            assertNotEquals(first.getKeyAsBase64().toString(), second.getKeyAsBase64().toString());
            assertThrows(AuthenticationTagMismatchException.class, () -> second.decrypt(first.encrypt("x", ID), ID, new char[16]));
        }
    }

    private static AeadAlgorithm other(AeadAlgorithm algorithm) {
        return algorithm == AeadAlgorithm.AES_256_GCM ? AeadAlgorithm.CHACHA20_POLY1305 : AeadAlgorithm.AES_256_GCM;
    }
}
