package io.github.runsecure.hkdfguard.dataencryptionkey;

import static io.github.runsecure.hkdfguard.dataencryptionkey.Futures.await;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.ProtectedConfigurationPurpose;
import io.github.runsecure.hkdfguard.cryptoprovider.aesgcm256.AesGcmCryptoProviderImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Stream;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Every value in the compatibility corpora (hkdfguard-dotnet docs/specs/native-integration-v1.md
 * §14.3) reads back to its plaintext through a key ring holding the corpus DEK: pipeline values
 * through a protector for the configuration key's purpose, protector values through
 * {@code createProtector(name)}. Java's own corpus was written by this repository's code before the
 * native value-form change; the .NET one is a byte-for-byte copy of hkdfguard-dotnet's
 * test/HkdfGuard.DataEncryptionKey.Test/Compatibility/corpus-dotnet-0.9.2.json (commit 736e56a).
 * <p>
 * The corpus files are never edited. When the API changes, this test changes with it and the values
 * stay.
 */
class CompatibilityCorpusTest {
    static final List<String> CORPORA = List.of("corpus-java-0.9.2.json", "corpus-dotnet-0.9.2.json");

    @ParameterizedTest
    @ValueSource(strings = {"corpus-java-0.9.2.json", "corpus-dotnet-0.9.2.json"})
    void theCorpus_CoversBothWritersAtEveryLength(String file) {
        var corpus = load(file);

        assertEquals("Aes256Gcm", corpus.get("algorithm"));
        assertEquals(32, Base64.getDecoder().decode((String) corpus.get("dek")).length);
        assertTrue(((String) source(corpus).get("commit")).matches("[0-9a-f]{40}"));
        var entries = entries(corpus);
        assertTrue(entries.stream().anyMatch(e -> e.get("kind").equals("pipeline")));
        assertTrue(entries.stream().anyMatch(e -> e.get("kind").equals("protector")));
        assertTrue(entries.stream().anyMatch(e -> ((String) e.get("plaintext")).isEmpty()));
        // At the default limit: one more base64 block (4 characters) would pass it.
        assertTrue(entries.stream().map(e -> ((String) e.get("value")).length())
                .anyMatch(n -> n <= DefaultFormatProviderImpl.DEFAULT_MAX_ENCRYPTED_LENGTH && n + 4 > DefaultFormatProviderImpl.DEFAULT_MAX_ENCRYPTED_LENGTH));
    }

    static Stream<Arguments> everyEntry() {
        return CORPORA.stream().flatMap(file -> {
            var count = entries(load(file)).size();
            return Stream.iterate(0, i -> i < count, i -> i + 1).map(i -> Arguments.of(file, i));
        });
    }

    @ParameterizedTest(name = "{0} #{1}")
    @MethodSource("everyEntry")
    void everyEntry_RecordsTheAadItsWriterUses(String file, int index) {
        var entry = entries(load(file)).get(index);
        var name = (String) entry.get("name");

        var expected = switch ((String) entry.get("kind")) {
            case "pipeline" -> ProtectedConfigurationPurpose.aadFor(name);
            case "protector" -> name.getBytes(StandardCharsets.UTF_8);
            default -> throw new AssertionError("Unknown kind " + entry.get("kind"));
        };
        assertArrayEquals(expected, Base64.getDecoder().decode((String) entry.get("aad")));
        assertEquals(entry.get("plaintext"), new String(Base64.getDecoder().decode((String) entry.get("plaintextBase64")), StandardCharsets.UTF_8));
        assertTrue(((String) entry.get("value")).startsWith("enc::v" + entry.get("keyVersion") + "::"));
    }

    @ParameterizedTest(name = "{0} #{1}")
    @MethodSource("everyEntry")
    void everyEntry_DecryptsToItsPlaintext(String file, int index) {
        var corpus = load(file);
        var entry = entries(corpus).get(index);
        var name = (String) entry.get("name");
        var value = (String) entry.get("value");

        try (var ring = ring(corpus, (Integer) entry.get("keyVersion"))) {
            var purpose = entry.get("kind").equals("pipeline") ? ProtectedConfigurationPurpose.forKey(name) : name;
            var protector = ring.createProtector(purpose);
            var result = new char[protector.getMaxDecryptedLength(value)];
            var written = protector.decrypt(value, result);

            assertEquals(entry.get("plaintext"), new String(result, 0, written));
        }
    }

    // The one place that builds a key over the corpus DEK: when the API changes, only this changes.
    private static KeyRingImpl ring(Map<String, Object> corpus, int version) {
        var dek = Base64.getDecoder().decode((String) corpus.get("dek"));
        var ring = new KeyRingImpl(new DefaultFormatProviderImpl());
        ring.add(version, new DataEncryptionKeyImpl(await(AesGcmCryptoProviderImpl.createAsync(new TestKeys.FakeKeyWrapper(dek), new byte[] {1}, 60))));
        return ring;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> source(Map<String, Object> corpus) {
        return (Map<String, Object>) corpus.get("source");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> entries(Map<String, Object> corpus) {
        return (List<Map<String, Object>>) corpus.get("entries");
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> load(String file) {
        try (InputStream in = Objects.requireNonNull(CompatibilityCorpusTest.class.getResourceAsStream("/compatibility/" + file), file)) {
            return (Map<String, Object>) new MiniJson(new String(in.readAllBytes(), StandardCharsets.UTF_8)).value();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** Just enough JSON for the corpus: objects, arrays, strings, integers. */
    private static final class MiniJson {
        private final String text;
        private int at;

        MiniJson(String text) {
            this.text = text;
        }

        Object value() {
            skipSpace();
            var c = text.charAt(at);
            if (c == '{') {
                var map = new LinkedHashMap<String, Object>();
                at++;
                skipSpace();
                if (text.charAt(at) == '}') {
                    at++;
                    return map;
                }
                do {
                    skipSpace();
                    var key = string();
                    skipSpace();
                    expect(':');
                    map.put(key, value());
                    skipSpace();
                } while (text.charAt(at++) == ',');
                if (text.charAt(at - 1) != '}')
                    throw new IllegalStateException("Expected '}' at " + (at - 1));
                return map;
            }
            if (c == '[') {
                var list = new ArrayList<Object>();
                at++;
                skipSpace();
                if (text.charAt(at) == ']') {
                    at++;
                    return list;
                }
                do {
                    list.add(value());
                    skipSpace();
                } while (text.charAt(at++) == ',');
                if (text.charAt(at - 1) != ']')
                    throw new IllegalStateException("Expected ']' at " + (at - 1));
                return list;
            }
            if (c == '"')
                return string();
            var start = at;
            while (at < text.length() && (text.charAt(at) == '-' || Character.isDigit(text.charAt(at))))
                at++;
            return Integer.parseInt(text.substring(start, at));
        }

        private String string() {
            expect('"');
            var out = new StringBuilder();
            while (true) {
                var c = text.charAt(at++);
                if (c == '"')
                    return out.toString();
                if (c != '\\') {
                    out.append(c);
                    continue;
                }
                var e = text.charAt(at++);
                switch (e) {
                    case 'u' -> {
                        out.append((char) Integer.parseInt(text.substring(at, at + 4), 16));
                        at += 4;
                    }
                    case 'n' -> out.append('\n');
                    case 't' -> out.append('\t');
                    case 'r' -> out.append('\r');
                    case 'b' -> out.append('\b');
                    case 'f' -> out.append('\f');
                    default -> out.append(e);
                }
            }
        }

        private void expect(char c) {
            if (text.charAt(at++) != c)
                throw new IllegalStateException("Expected '" + c + "' at " + (at - 1));
        }

        private void skipSpace() {
            while (at < text.length() && Character.isWhitespace(text.charAt(at)))
                at++;
        }
    }
}
