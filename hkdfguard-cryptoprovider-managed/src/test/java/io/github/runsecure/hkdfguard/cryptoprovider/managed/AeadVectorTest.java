package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * The native library's AEAD vectors (hkdfguard-native-linux docs/specs/aead-sessions-v1-vectors.json,
 * copied unedited; see src/test/resources/vectors/README.md) through the managed sessions: the
 * managed code derives K_chacha and opens values exactly as the native library does, so a value from
 * the pipeline decrypts on a host, and one from a host decrypts here (spec §14.2).
 */
class AeadVectorTest {
    private static final HexFormat HEX = HexFormat.of();
    private static final Map<String, Object> VECTORS = load();

    @Test
    void theKChachaKdfInput_IsTheOneNativeSpecifies() {
        var expected = HEX.parseHex((String) map(VECTORS.get("chachapoly_key")).get("kdf_input"));

        assertArrayEquals(expected, AeadKeys.chaCha20Poly1305KdfInput());
        assertEquals(27, expected.length);
    }

    @Test
    void kChacha_DerivedFromTheVectorsDek_IsTheVectorsKey() {
        var dek = dek();
        var key = new byte[32];

        AeadKeys.deriveChaCha20Poly1305Key(dek, key);

        assertArrayEquals(HEX.parseHex((String) map(VECTORS.get("chachapoly_key")).get("key")), key);
        assertArrayEquals(dek(), dek, "the DEK is only read");
    }

    @Test
    void kChacha_RefusesAKeyOrDestinationOfTheWrongLength() {
        assertThrows(IllegalArgumentException.class, () -> AeadKeys.deriveChaCha20Poly1305Key(new byte[31], new byte[32]));
        assertThrows(IllegalArgumentException.class, () -> AeadKeys.deriveChaCha20Poly1305Key(new byte[32], new byte[33]));
    }

    static Stream<String> validIds() {
        return list("valid").stream().map(v -> (String) v.get("id"));
    }

    static Stream<String> invalidIds() {
        return list("invalid").stream().map(v -> (String) v.get("id"));
    }

    @Test
    void theVectors_CoverBothAlgorithms() {
        assertTrue(list("valid").stream().anyMatch(v -> ((Integer) v.get("algorithm")) == 1));
        assertTrue(list("valid").stream().anyMatch(v -> ((Integer) v.get("algorithm")) == 2));
        assertTrue(list("invalid").size() >= 16);
    }

    @ParameterizedTest
    @MethodSource("validIds")
    void everyValidVector_DecryptsToItsPlaintext(String id) {
        var vector = find("valid", id);
        var algorithm = algorithm((Integer) vector.get("algorithm"));
        var value = ascii(vector);

        try (var provider = InMemoryCryptoProvider.fromDek(algorithm, dek())) {
            var result = new byte[provider.getMaxPlaintextLength(value.length)];
            var written = provider.decrypt(value, HEX.parseHex((String) vector.get("aad")), result);

            assertArrayEquals(HEX.parseHex((String) vector.get("plaintext")), Arrays.copyOf(result, written));
        }
        // The value holds the vector's nonce first, as the managed encoder lays one out.
        var sealed = java.util.Base64.getDecoder().decode(value);
        assertArrayEquals(HEX.parseHex((String) vector.get("nonce")), Arrays.copyOf(sealed, 12));
    }

    @ParameterizedTest
    @MethodSource("validIds")
    void everyValidVectorsPlaintext_RoundTripsThroughAFreshValue(String id) {
        var vector = find("valid", id);
        var algorithm = algorithm((Integer) vector.get("algorithm"));
        var aad = HEX.parseHex((String) vector.get("aad"));
        var plaintext = HEX.parseHex((String) vector.get("plaintext"));

        try (var provider = InMemoryCryptoProvider.fromDek(algorithm, dek())) {
            var value = new byte[provider.getValueBufferLength(plaintext.length)];
            var length = provider.encrypt(plaintext.clone(), aad, value);
            assertEquals(value.length, length);

            var result = new byte[provider.getMaxPlaintextLength(length)];
            assertArrayEquals(plaintext, Arrays.copyOf(result, provider.decrypt(value, aad, result)));
        }
    }

    @ParameterizedTest
    @MethodSource("invalidIds")
    void everyInvalidVector_FailsAsItsExpectSays(String id) {
        var vector = find("invalid", id);
        var nativeAlgorithm = (Integer) vector.get("algorithm");
        var expect = (String) vector.get("expect");

        if (expect.equals("ALGORITHM_UNSUPPORTED")) {
            // No AeadAlgorithm carries the number, so such a key can't even be configured.
            assertTrue(Arrays.stream(AeadAlgorithm.values()).noneMatch(a -> a.nativeValue() == nativeAlgorithm));
            return;
        }

        var value = ascii(vector);
        try (var provider = InMemoryCryptoProvider.fromDek(algorithm(nativeAlgorithm), dek())) {
            var result = new byte[Math.max(64, value.length)];
            Arrays.fill(result, (byte) 0x55);
            switch (expect) {
                case "CIPHERTEXT_AUTH_FAILED" -> {
                    assertThrows(AuthenticationTagMismatchException.class,
                            () -> provider.decrypt(value, HEX.parseHex((String) vector.get("aad")), result));
                    // Nothing is left in result: not what the cipher wrote before the tag check, nor what was there.
                    assertArrayEquals(new byte[result.length], result);
                }
                case "CIPHERTEXT_MALFORMED" -> {
                    assertThrows(IllegalArgumentException.class, () -> provider.decrypt(value, HEX.parseHex((String) vector.get("aad")), result));
                    // Refused before anything was written.
                    var untouched = new byte[result.length];
                    Arrays.fill(untouched, (byte) 0x55);
                    assertArrayEquals(untouched, result);
                }
                default -> fail("Unknown expectation " + expect + " for " + id + ": place it in a group.");
            }
        }
    }

    private static AeadAlgorithm algorithm(int nativeValue) {
        return Arrays.stream(AeadAlgorithm.values()).filter(a -> a.nativeValue() == nativeValue).findFirst()
                .orElseThrow(() -> new AssertionError("No algorithm " + nativeValue));
    }

    /** The vectors' K_chacha, for the pipeline protector's test. */
    static byte[] chaChaKey() {
        return HEX.parseHex((String) map(VECTORS.get("chachapoly_key")).get("key"));
    }

    static byte[] dek() {
        return HEX.parseHex((String) VECTORS.get("dek"));
    }

    private static byte[] ascii(Map<String, Object> vector) {
        return ((String) vector.get("value")).getBytes(StandardCharsets.ISO_8859_1);
    }

    private static Map<String, Object> find(String group, String id) {
        return list(group).stream().filter(v -> id.equals(v.get("id"))).findFirst().orElseThrow();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(String group) {
        return (List<Map<String, Object>>) VECTORS.get(group);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> load() {
        try (var in = Objects.requireNonNull(AeadVectorTest.class.getResourceAsStream("/vectors/aead-sessions-v1-vectors.json"))) {
            return (Map<String, Object>) new MiniJson(new String(in.readAllBytes(), StandardCharsets.UTF_8)).value();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
