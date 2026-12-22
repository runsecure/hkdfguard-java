package io.github.runsecure.hkdfguard.dataencryptionkey;

import static io.github.runsecure.hkdfguard.dataencryptionkey.Futures.await;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.ProtectedConfigurationPurpose;
import io.github.runsecure.hkdfguard.cryptoprovider.aesgcm256.AesGcmCryptoProviderImpl;
import io.github.runsecure.hkdfguard.cryptoprovider.aesgcm256.AesGcmPipelineDataProtectorImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

/**
 * Generates the compatibility corpus (hkdfguard-dotnet docs/specs/native-integration-v1.md §14.3,
 * §17 step 0) from the code before the native value-form change. Run once, with
 * -Dhkdfguard.corpus.output=&lt;file&gt; -Dhkdfguard.corpus.commit=&lt;commit&gt;; the file is
 * committed and this generator deleted, so later code can't regenerate it.
 */
@EnabledIfSystemProperty(named = "hkdfguard.corpus.output", matches = ".+")
class CompatibilityCorpusGeneratorTest {
    private static final int PIPELINE_VERSION = 42;
    private static final int PROTECTOR_VERSION = 1;
    private static final List<String> CONFIGURATION_KEYS = List.of("ConnectionStrings:Orders", "lower:case:key", "Ünïcode:Schlüssel");
    private static final List<String> PROTECTOR_NAMES = List.of("orders.tokens", "Ünïcode purpose");
    // The last is the longest whose value, at either version, stays within the default limit.
    private static final List<String> PLAINTEXTS = List.of("", "a",
            "Server=db.internal;Database=orders;User Id=svc;Password=correct horse battery staple",
            "pässwörd – 秘密 – \uD83D\uDD10", "x".repeat(3035));

    @Test
    void generate() throws IOException {
        var output = Path.of(System.getProperty("hkdfguard.corpus.output"));
        var commit = System.getProperty("hkdfguard.corpus.commit");
        assertTrue(commit != null && commit.matches("[0-9a-f]{40}"), "hkdfguard.corpus.commit must be a full commit id");

        var json = new StringBuilder();
        try (var pipeline = new AesGcmPipelineDataProtectorImpl(new DefaultFormatProviderImpl(), PIPELINE_VERSION)) {
            var dek = Base64.getDecoder().decode(pipeline.getKeyAsBase64().toString());
            try (var ring = new KeyRingImpl(new DefaultFormatProviderImpl())) {
                ring.add(PROTECTOR_VERSION, new DataEncryptionKeyImpl(await(
                        AesGcmCryptoProviderImpl.createAsync(new TestKeys.FakeKeyWrapper(dek.clone()), new byte[] {1}, 60))));

                json.append("{\n");
                field(json, 1, "description", "Values written by HkdfGuard Java before the native value-form change "
                        + "(hkdfguard-dotnet docs/specs/native-integration-v1.md §14.3, §17 step 0). Never edit: every later "
                        + "release must read each value back to its plaintext.").append(",\n");
                json.append("  \"source\": {\n");
                field(json, 2, "repository", "hkdfguard-java").append(",\n");
                field(json, 2, "commit", commit).append(",\n");
                field(json, 2, "generatedAt", Instant.now().truncatedTo(ChronoUnit.SECONDS).toString()).append(",\n");
                field(json, 2, "writers", "pipeline: AesGcmPipelineDataProtectorImpl.encrypt(plaintext, configurationKey); "
                        + "protector: KeyRingImpl.createProtector(name).encrypt(plaintext); DefaultFormatProviderImpl").append('\n');
                json.append("  },\n");
                field(json, 1, "algorithm", "Aes256Gcm").append(",\n");
                field(json, 1, "dek", Base64.getEncoder().encodeToString(dek)).append(",\n");
                json.append("  \"entries\": [");

                var first = true;
                for (var plaintext : PLAINTEXTS) {
                    for (var key : CONFIGURATION_KEYS) {
                        first = entry(json, first, "pipeline", PIPELINE_VERSION, key, ProtectedConfigurationPurpose.aadFor(key), plaintext,
                                pipeline.encrypt(plaintext, key));
                    }
                    for (var name : PROTECTOR_NAMES) {
                        first = entry(json, first, "protector", PROTECTOR_VERSION, name, name.getBytes(StandardCharsets.UTF_8), plaintext,
                                ring.createProtector(name).encrypt(plaintext));
                    }
                }
                json.append("\n  ]\n}\n");
            }
        }
        Files.writeString(output, json, StandardCharsets.UTF_8);
    }

    private static boolean entry(StringBuilder json, boolean first, String kind, int version, String name, byte[] aad, String plaintext,
                                 String value) {
        assertTrue(value.length() <= DefaultFormatProviderImpl.DEFAULT_MAX_ENCRYPTED_LENGTH, "value over the default limit");
        json.append(first ? "\n" : ",\n").append("    {\n");
        field(json, 3, "kind", kind).append(",\n");
        json.append("      \"keyVersion\": ").append(version).append(",\n");
        field(json, 3, "name", name).append(",\n");
        field(json, 3, "aad", Base64.getEncoder().encodeToString(aad)).append(",\n");
        field(json, 3, "plaintext", plaintext).append(",\n");
        field(json, 3, "plaintextBase64", Base64.getEncoder().encodeToString(plaintext.getBytes(StandardCharsets.UTF_8))).append(",\n");
        field(json, 3, "value", value).append('\n');
        json.append("    }");
        return false;
    }

    private static StringBuilder field(StringBuilder json, int depth, String name, String value) {
        json.append("  ".repeat(depth)).append('"').append(name).append("\": \"");
        for (var i = 0; i < value.length(); i++) {
            var c = value.charAt(i);
            switch (c) {
                case '"' -> json.append("\\\"");
                case '\\' -> json.append("\\\\");
                default -> {
                    if (c < 0x20 || c > 0x7e)
                        json.append(String.format("\\u%04x", (int) c));
                    else
                        json.append(c);
                }
            }
        }
        return json.append('"');
    }
}
