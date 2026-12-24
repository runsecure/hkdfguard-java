package io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatException;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class DefaultFormatProviderImplTest {
    private static final SecureRandom RANDOM = new SecureRandom();

    // The shortest canonical value: 40 characters, 30 zero bytes (nonce, tag and 2 bytes of ciphertext).
    private static final String V = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    // 36 characters a padded final quartet completes to a 40-character value.
    private static final String P = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    private final DefaultFormatProviderImpl provider = new DefaultFormatProviderImpl();

    /** A canonical value for a plaintext of {@code plaintextLength} bytes (random sealed bytes). */
    private static byte[] value(int plaintextLength) {
        var sealed = new byte[plaintextLength + AeadValue.OVERHEAD];
        RANDOM.nextBytes(sealed);
        var value = new byte[AeadValue.getLength(plaintextLength)];
        var length = AeadValue.encode(sealed, sealed.length, value);
        assertEquals(value.length, length);
        return value;
    }

    private static String ascii(byte[] value) {
        return new String(value, StandardCharsets.US_ASCII);
    }

    @Test
    void formatParseAndGetMaxDecryptedLength_WithSensitiveLoggingEnabled_StillWork() {
        var original = HkdfGuardTelemetry.DATA_PROTECTION.isSensitiveLoggingEnabled();
        HkdfGuardTelemetry.DATA_PROTECTION.setSensitiveLoggingEnabled(true);
        try {
            var value = value(5);
            var formatted = provider.format(2, value);

            assertArrayEquals(value, provider.parse(formatted).value());
            assertEquals(5, provider.getMaxDecryptedLength(formatted));
        } finally {
            HkdfGuardTelemetry.DATA_PROTECTION.setSensitiveLoggingEnabled(original);
        }
    }

    @Test
    void formatThenParse_RoundTrips_WithoutDecoding() {
        var value = value(5);

        var formatted = provider.format(7, value);
        assertEquals("enc::v7::" + ascii(value), formatted);

        var parsed = provider.parse(formatted);
        assertEquals(7, parsed.keyVersion());
        assertArrayEquals(value, parsed.value());
    }

    @Test
    void theWireFormat_MatchesEveryOtherPort_StandardPaddedBase64OfTheSealedMessage() {
        var sealed = new byte[AeadValue.OVERHEAD + 3];
        RANDOM.nextBytes(sealed);
        var value = new byte[AeadValue.getLength(3)];
        AeadValue.encode(sealed, sealed.length, value);

        assertEquals("enc::v1::" + Base64.getEncoder().encodeToString(sealed), provider.format(1, value));
    }

    @Test
    void format_UsesOnlyTheGivenLengthOfTheBuffer() {
        var value = value(3);
        var buffer = Arrays.copyOf(value, value.length + 5);
        buffer[value.length] = 'Z';

        assertEquals(provider.format(1, value), provider.format(1, buffer, value.length));
        assertThrows(IndexOutOfBoundsException.class, () -> provider.format(1, value, value.length + 1));
    }

    @Test
    void format_AValueOfAnEmptyPlaintext_RoundTrips() {
        var parsed = provider.parse(provider.format(1, value(0)));

        assertEquals(1, parsed.keyVersion());
        assertEquals(AeadValue.MIN_LENGTH, parsed.value().length);
        // The bound counts the padding as data: a 40-character value bounds a plaintext at 2.
        assertEquals(2, provider.getMaxDecryptedLength(provider.format(1, value(0))));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "no-delimiters-at-all", "enc::onlyonepart", "wrong::v1::" + V, "enc::1::" + V, "enc::vNotANumber::" + V})
    void parse_WithMalformedInput_Throws(String input) {
        assertThrows(EncryptedFormatException.class, () -> provider.parse(input));
    }

    @Test
    void parse_WithInvalidBase64_Throws() {
        assertThrows(EncryptedFormatException.class, () -> provider.parse("enc::v1::not-valid-base64!!!" + P));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            // Shorter than a nonce and a tag: once-valid short values are refused.
            "enc::v1::AQID", "enc::v1::" + P,
            // Not a multiple of four, or missing its padding.
            "enc::v1::" + V + "A", "enc::v1::" + P + "AQ", "enc::v1::" + P + "AQI",
            // Padding anywhere but the end, or too much of it.
            "enc::v1::" + P + "A=AA", "enc::v1::" + P + "====", "enc::v1::" + P + "A===", "enc::v1::AA==" + P,
            // The URL-safe alphabet.
            "enc::v1::" + P + "AA-_", "enc::v1::" + P + "AA_A",
            // Outside ASCII.
            "enc::v1::" + P + "AAAé"})
    void parseAndGetMaxDecryptedLength_RefuseANonCanonicalValue(String encrypted) {
        assertThrows(EncryptedFormatException.class, () -> provider.parse(encrypted));
        assertThrows(EncryptedFormatException.class, () -> provider.getMaxDecryptedLength(encrypted));
    }

    @Test
    void getMaxDecryptedLength_IsTheValueFormBound_AndNeverBelowThePlaintext() {
        for (var length = 0; length <= 64; length++) {
            var formatted = provider.format(3, value(length));

            var bound = provider.getMaxDecryptedLength(formatted);
            assertEquals(AeadValue.getMaxPlaintextLength(formatted.length() - "enc::v3::".length()), bound);
            assertTrue(bound >= length && bound - length < 3, "length " + length + ", bound " + bound);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "enc::onlyonepart", "enc::1::" + V, "enc::v1::not-valid-base64!!!"})
    void getMaxDecryptedLength_WithMalformedInput_Throws(String input) {
        assertThrows(EncryptedFormatException.class, () -> provider.getMaxDecryptedLength(input));
    }

    @Test
    void formatAndParse_ANegativeVersion_RoundTripUnderAnyLocale() {
        var original = Locale.getDefault();
        Locale.setDefault(Locale.forLanguageTag("ar-EG"));
        try {
            var formatted = provider.format(-5, value(3));

            assertTrue(formatted.startsWith("enc::v-5::"));
            assertEquals(-5, provider.parse(formatted).keyVersion());
        } finally {
            Locale.setDefault(original);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"enc::v+1::" + V, "enc::v 1::" + V, "enc::v1 ::" + V, "enc::v~1::" + V, "enc::v::" + V, "enc::v-::" + V,
            "enc::v١::" + V, "enc::v99999999999::" + V})
    void parse_RejectsVersionsThatAreNotInCanonicalForm(String encrypted) {
        assertThrows(EncryptedFormatException.class, () -> provider.parse(encrypted));
    }

    @ParameterizedTest
    @ValueSource(strings = {"enc::v01::" + V, "enc::v001::" + V, "enc::v00::" + V, "enc::v-0::" + V, "enc::v-01::" + V,
            "enc::v0000000001::" + V, "enc::v02147483647::" + V})
    void aVersion_HasOneSpelling_TheOneFormatWrites(String encrypted) {
        assertThrows(EncryptedFormatException.class, () -> provider.parse(encrypted));
        assertThrows(EncryptedFormatException.class, () -> provider.getMaxDecryptedLength(encrypted));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 10, 100, -1, -10, Integer.MAX_VALUE, Integer.MIN_VALUE})
    void everyVersionFormatWrites_IsParsed(int version) {
        assertEquals(version, provider.parse(provider.format(version, value(4))).keyVersion());
    }

    @ParameterizedTest
    // P + "AQ==" ends in the byte 1 and P + "AQI=" in the bytes 1, 2; each other text here differs
    // only in bits that a lenient decoder throws away, and would read as the same bytes.
    @ValueSource(strings = {"enc::v1::" + P + "AR==", "enc::v1::" + P + "AS==", "enc::v1::" + P + "AZ==", "enc::v1::" + P + "Af==",
            "enc::v1::" + P + "AQJ=", "enc::v1::" + P + "AQK=", "enc::v1::" + P + "AQL="})
    void base64_HasOneSpelling_NoStrayBitsBeforeItsPadding(String encrypted) {
        assertThrows(EncryptedFormatException.class, () -> provider.parse(encrypted));
        assertThrows(EncryptedFormatException.class, () -> provider.getMaxDecryptedLength(encrypted));
    }

    @Test
    void everyValueFormatWrites_IsParsed_WhateverItsLength() {
        for (var length = 0; length <= 64; length++) {
            var value = value(length);
            assertArrayEquals(value, provider.parse(provider.format(3, value)).value());
        }
        assertEquals(P + "AQ==", ascii(provider.parse("enc::v1::" + P + "AQ==").value()));
        assertEquals(P + "AQI=", ascii(provider.parse("enc::v1::" + P + "AQI=").value()));
        assertEquals(P + "/w==", ascii(provider.parse("enc::v1::" + P + "/w==").value()));
        assertEquals(P + "//8=", ascii(provider.parse("enc::v1::" + P + "//8=").value()));
    }

    @ParameterizedTest
    @ValueSource(strings = {"enc::v1::" + V + "    ", "enc::v1::" + P + "AA AA", "enc::v1::" + V + "\t", "enc::v1::" + V + "\r\n",
            "enc::v1:: " + V})
    void parseAndGetMaxDecryptedLength_RejectBase64ContainingWhitespace(String encrypted) {
        assertThrows(EncryptedFormatException.class, () -> provider.parse(encrypted));
        assertThrows(EncryptedFormatException.class, () -> provider.getMaxDecryptedLength(encrypted));
    }

    @Test
    void format_WithANullValue_Throws() {
        assertThrows(NullPointerException.class, () -> provider.format(1, null));
    }

    // "enc::v1234::" is 12 characters, leaving exactly 4084 for the value - a sealed message of 3063
    // bytes, so a plaintext of 3035.
    private static byte[] valueFormattingTo(int extraPlaintextBytes) {
        return value(3035 + extraPlaintextBytes);
    }

    @Test
    void maxEncryptedLength_DefaultsTo4096() {
        assertEquals(4096, DefaultFormatProviderImpl.DEFAULT_MAX_ENCRYPTED_LENGTH);
        assertEquals(4096, new DefaultFormatProviderImpl().getMaxEncryptedLength());
    }

    @Test
    void formatAndParse_AValueOfExactlyTheLimit_RoundTrips() {
        var value = valueFormattingTo(0);

        var formatted = provider.format(1234, value);

        assertEquals(4096, formatted.length());
        assertArrayEquals(value, provider.parse(formatted).value());
        assertEquals(3035, provider.getMaxDecryptedLength(formatted));
    }

    @Test
    void format_AValueOverTheLimit_IsRefusedRatherThanWrittenUnreadable() {
        var exception = assertThrows(IllegalArgumentException.class, () -> provider.format(1234, valueFormattingTo(1)));

        assertTrue(exception.getMessage().contains("4096"));
    }

    @Test
    void parseAndGetMaxDecryptedLength_InputOverTheLimit_AreRejectedBeforeDecoding() {
        var tooLong = "enc::v1234::" + "A".repeat(4088);

        assertThrows(EncryptedFormatException.class, () -> provider.parse(tooLong));
        assertThrows(EncryptedFormatException.class, () -> provider.getMaxDecryptedLength(tooLong));
    }

    // 2026-12-23 I-15: a CharSequence whose length() understates what toString() gives is refused
    // on the snapshot.
    @Test
    void anInputWhoseLengthUnderstatesItsText_IsRefused() {
        var tooLong = "enc::v1234::" + "A".repeat(4088);
        CharSequence lying = new CharSequence() {
            @Override
            public int length() {
                return 10;
            }

            @Override
            public char charAt(int index) {
                return tooLong.charAt(index);
            }

            @Override
            public CharSequence subSequence(int start, int end) {
                return tooLong.subSequence(start, end);
            }

            @Override
            public String toString() {
                return tooLong;
            }
        };

        assertThrows(EncryptedFormatException.class, () -> provider.parse(lying));
        assertThrows(EncryptedFormatException.class, () -> provider.getMaxDecryptedLength(lying));
    }

    @Test
    void aCustomLimit_AppliesToFormatAndParse() {
        var small = new DefaultFormatProviderImpl(64);
        var tooBig = value(14); // 9 + 56 = 65 > 64
        var fits = value(11);   // 9 + 52 = 61

        assertThrows(IllegalArgumentException.class, () -> small.format(1, tooBig));
        assertArrayEquals(fits, small.parse(small.format(1, fits)).value());
        assertThrows(EncryptedFormatException.class, () -> small.parse(provider.format(1, tooBig)));
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void constructor_WithANonPositiveLimit_Throws(int maxEncryptedLength) {
        assertThrows(IllegalArgumentException.class, () -> new DefaultFormatProviderImpl(maxEncryptedLength));
    }
}
