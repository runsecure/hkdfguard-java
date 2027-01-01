package io.github.runsecure.hkdfguard.dataencryptionkey;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.DataProtector;
import io.github.runsecure.hkdfguard.abstractions.ProtectedConfigurationPurpose;
import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.PipelineDataProtectorImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import java.util.Base64;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * A pipeline protects configuration under a fresh key; once that key is in a key file in a
 * ring at the pipeline's version, a protector for the configuration key's purpose reads the values
 * back - exactly what an application's configuration reader does.
 */
class PipelineInteropTest {
    private static final String ID = "Pipeline:Secret";
    private static final int VERSION = 3;

    // The ring the application builds once the pipeline's key is wrapped and registered.
    private static KeyRingImpl ringHolding(byte[] key, AeadAlgorithm algorithm) {
        var ring = new KeyRingImpl(new DefaultFormatProviderImpl());
        ring.add(VERSION, TestKeys.dekKey(algorithm, key));
        return ring;
    }

    private static String decrypt(DataProtector protector, String formatted) {
        var result = new char[protector.getMaxDecryptedLength(formatted)];
        return new String(result, 0, protector.decrypt(formatted, result));
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void pipelineValues_DecryptThroughAKeyRingProtectorForTheIdentifiersPurpose(AeadAlgorithm algorithm) {
        try (var pipeline = new PipelineDataProtectorImpl(new DefaultFormatProviderImpl(), VERSION, algorithm)) {
            var formatted = pipeline.encrypt("hello", ID);
            var key = Base64.getDecoder().decode(pipeline.getKeyAsBase64().toString());

            try (var ring = ringHolding(key, algorithm)) {
                assertEquals("hello", decrypt(ring.createProtector(ProtectedConfigurationPurpose.forKey(ID)), formatted));
                // Case-insensitive like configuration keys.
                assertEquals("hello", decrypt(ring.createProtector(ProtectedConfigurationPurpose.forKey(ID.toUpperCase())), formatted));
            }
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void pipelineValues_DoNotDecryptUnderAPlainPurposeOfTheSameName_OrAnotherKey(AeadAlgorithm algorithm) {
        try (var pipeline = new PipelineDataProtectorImpl(new DefaultFormatProviderImpl(), VERSION, algorithm)) {
            var formatted = pipeline.encrypt("hello", ID);
            var key = Base64.getDecoder().decode(pipeline.getKeyAsBase64().toString());

            try (var ring = ringHolding(key, algorithm)) {
                assertThrows(AuthenticationTagMismatchException.class, () -> ring.createProtector(ID).decrypt(formatted, new char[16]));
                assertThrows(AuthenticationTagMismatchException.class,
                        () -> ring.createProtector(ProtectedConfigurationPurpose.forKey("Pipeline:Other")).decrypt(formatted, new char[16]));
            }
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void keyRingValues_ForTheIdentifiersPurpose_DecryptThroughThePipelineProtectorsKey(AeadAlgorithm algorithm) {
        // The reverse direction: what a ring protector writes under the purpose, the pipeline's key
        // and identifier read - checked here through a second ring holding the same key.
        try (var pipeline = new PipelineDataProtectorImpl(new DefaultFormatProviderImpl(), VERSION, algorithm)) {
            var key = Base64.getDecoder().decode(pipeline.getKeyAsBase64().toString());
            try (var ring = ringHolding(key, algorithm)) {
                var formatted = ring.createProtector(ProtectedConfigurationPurpose.forKey(ID)).encrypt("hello");
                var result = new char[16];

                assertEquals("hello", new String(result, 0, pipeline.decrypt(formatted, ID, result)));
            }
        }
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void pipelineValues_DoNotDecryptUnderTheOtherAlgorithm(AeadAlgorithm algorithm) {
        // The key file doesn't record its algorithm: a host entry naming the wrong one fails every value.
        var other = algorithm == AeadAlgorithm.AES_256_GCM ? AeadAlgorithm.CHACHA20_POLY1305 : AeadAlgorithm.AES_256_GCM;
        try (var pipeline = new PipelineDataProtectorImpl(new DefaultFormatProviderImpl(), VERSION, algorithm)) {
            var formatted = pipeline.encrypt("hello", ID);
            var key = Base64.getDecoder().decode(pipeline.getKeyAsBase64().toString());

            try (var ring = ringHolding(key, other)) {
                assertThrows(AuthenticationTagMismatchException.class,
                        () -> ring.createProtector(ProtectedConfigurationPurpose.forKey(ID)).decrypt(formatted, new char[16]));
            }
        }
    }
}
