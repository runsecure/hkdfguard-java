package io.github.runsecure.hkdfguard.abstractions;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Random;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The value form (native §3.4) and its codec. */
class AeadValueTest {
    @Test
    void theLength_IsTheBase64OfNonceCiphertextAndTag() {
        assertEquals(40, AeadValue.getLength(0));
        assertEquals(AeadValue.MIN_LENGTH, AeadValue.getLength(0));
        for (var n = 0; n < 200; n++)
            assertEquals(Base64.getEncoder().encodeToString(new byte[n + AeadValue.OVERHEAD]).length(), AeadValue.getLength(n));
        assertThrows(IllegalArgumentException.class, () -> AeadValue.getLength(-1));
        assertThrows(IllegalArgumentException.class, () -> AeadValue.getLength(Integer.MAX_VALUE));
        // The native limit's value, with its NUL, still fits an int (if not a Java array).
        assertTrue(4L * ((AeadValue.MAX_PLAINTEXT_LENGTH + 30L) / 3) + 1 <= Integer.MAX_VALUE);
    }

    @Test
    void theMaxPlaintextLength_IsNeverBelowTheRealOne_AndNeverNegative() {
        for (var n = 0; n < 200; n++) {
            var bound = AeadValue.getMaxPlaintextLength(AeadValue.getLength(n));
            assertTrue(bound >= n && bound <= n + 2, "n=" + n + " bound=" + bound);
        }
        assertEquals(0, AeadValue.getMaxPlaintextLength(0));
        assertEquals(0, AeadValue.getMaxPlaintextLength(7));
    }

    @Test
    void encodeAndDecode_MatchTheJdk_AtEveryLength() {
        var random = new Random(1);
        for (var n = AeadValue.OVERHEAD; n < AeadValue.OVERHEAD + 64; n++) {
            var sealed = new byte[n + 5];
            random.nextBytes(sealed);
            var value = new byte[AeadValue.getLength(n - AeadValue.OVERHEAD)];

            var written = AeadValue.encode(sealed, n, value);

            assertEquals(value.length, written);
            assertArrayEquals(Base64.getEncoder().encode(Arrays.copyOf(sealed, n)), value);
            assertTrue(AeadValue.isCanonical(value));
            var decoded = new byte[value.length];
            assertEquals(n, AeadValue.tryDecode(value, decoded));
            assertArrayEquals(Arrays.copyOf(sealed, n), Arrays.copyOf(decoded, n));
        }
    }

    @Test
    void encode_RefusesASealedMessageShorterThanTheOverhead_OrASmallBuffer() {
        assertThrows(IllegalArgumentException.class, () -> AeadValue.encode(new byte[27], 27, new byte[64]));
        assertThrows(IllegalArgumentException.class, () -> AeadValue.encode(new byte[28], 29, new byte[64]));
        assertThrows(IllegalArgumentException.class, () -> AeadValue.encode(new byte[28], 28, new byte[39]));
    }

    // Every non-canonical form the native library refuses: missing padding, non-zero trailing bits,
    // whitespace, line endings, the URL alphabet, a prefix, too short.
    @ParameterizedTest
    @ValueSource(strings = {
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",        // 39: not a multiple of 4
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",         // 38: padding missing
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB=",       // non-zero bits after the last byte (x=)
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB==", // wrong padding length
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB===",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB==", // non-zero bits after the last byte (==)
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA-",   // URL alphabet
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA_",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA A",       // whitespace
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=AAA",       // padding inside
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",           // 36: shorter than any value
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAé",
    })
    void aNonCanonicalValue_IsRefused_AndDecodesNothing(String text) {
        var bytes = text.getBytes(StandardCharsets.UTF_8);

        assertFalse(AeadValue.isCanonical(text, 0, text.length()));
        assertFalse(AeadValue.isCanonical(bytes));
        var sealed = new byte[64];
        assertEquals(-1, AeadValue.tryDecode(bytes, sealed));
        assertArrayEquals(new byte[64], sealed);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "++++////ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/AAAAAAAAAAAAAAAA",
    })
    void aCanonicalValue_IsAccepted_ByteAndChar(String text) {
        assertTrue(AeadValue.isCanonical(text, 0, text.length()));
        assertTrue(AeadValue.isCanonical(text.getBytes(StandardCharsets.US_ASCII)));
        assertTrue(AeadValue.isCanonical("enc::v1::" + text, 9, text.length() + 9));
    }

    @Test
    void theAlgorithms_CarryTheNativeConstants_AndThePortableNames() {
        assertEquals(1, AeadAlgorithm.AES_256_GCM.nativeValue());
        assertEquals(2, AeadAlgorithm.CHACHA20_POLY1305.nativeValue());
        assertSame(AeadAlgorithm.AES_256_GCM, AeadAlgorithm.fromName("Aes256Gcm"));
        assertSame(AeadAlgorithm.CHACHA20_POLY1305, AeadAlgorithm.fromName("chacha20poly1305"));
        assertSame(AeadAlgorithm.CHACHA20_POLY1305, AeadAlgorithm.fromName("CHACHA20_POLY1305"));
        assertThrows(IllegalArgumentException.class, () -> AeadAlgorithm.fromName("Aes128Gcm"));
        assertSame(EphemeralKeyStorage.NATIVE, EphemeralKeyStorage.fromName("native"));
        assertEquals("Managed", EphemeralKeyStorage.MANAGED.portableName());
        assertThrows(IllegalArgumentException.class, () -> EphemeralKeyStorage.fromName("Pinned"));
    }
}
