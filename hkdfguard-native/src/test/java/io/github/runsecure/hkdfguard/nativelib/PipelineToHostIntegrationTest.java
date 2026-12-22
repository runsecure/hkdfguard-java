package io.github.runsecure.hkdfguard.nativelib;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.ProtectedConfigurationPurpose;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.PipelineDataProtectorImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingBuilder;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeKeyFileDirectories;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeTestEnvironment;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * Pipeline to host, end to end (spec §14.4): a pipeline data protector encrypts a store's secrets
 * and pipes its DEK, through writeDekAsync, to hkdfguard wrap --dek-stdin; a ring over the
 * resulting key file, registered with the protector's version and algorithm, reads every value
 * back, under each algorithm. Each run opens one key file, two in all: within max_sessions (by
 * default 8) alongside NativeKeyFileIntegrationTest's four and NativeEndToEndTest's one.
 */
class PipelineToHostIntegrationTest {
    private static final int KEY_VERSION = 7;

    private static final Map<String, String> SECRETS = new LinkedHashMap<>();

    static {
        SECRETS.put("Database:Password", "correct horse battery staple");
        SECRETS.put("Api:Key", "sk_live_" + "x".repeat(40));
        SECRETS.put("Greeting", "héllo, wörld - 你好");
        SECRETS.put("Big", "z".repeat(20_000));
    }

    private Path keyDirectory;

    @AfterEach
    void deleteKeyDirectory() throws Exception {
        if (keyDirectory != null)
            NativeTestEnvironment.deleteRecursively(keyDirectory);
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void eachAlgorithmsValues_ReadBackOnTheHost(AeadAlgorithm algorithm) throws Exception {
        var service = NativeHost.assumeKeyFiles();
        NativeHost.assumeTool();
        keyDirectory = NativeKeyFileDirectories.create("hkdfguard-pipeline-");
        var format = new DefaultFormatProviderImpl(64 * 1024);
        var encrypted = new LinkedHashMap<String, String>();
        Path keyFile;
        AeadAlgorithm deployedAlgorithm;

        // The pipeline: no native library, no key ring - only the protector's own DEK.
        try (var protector = new PipelineDataProtectorImpl(format, KEY_VERSION, algorithm)) {
            SECRETS.forEach((name, secret) -> encrypted.put(name, protector.encrypt(secret, name)));
            // What the pipeline deploys with the key file: its version and its algorithm (§9.3).
            deployedAlgorithm = protector.getAlgorithm();
            keyFile = NativeHost.wrap(keyDirectory, service, stdin -> protector.writeDekAsync(stdin).get(60, TimeUnit.SECONDS));
        }

        // The host: the key file at the pipeline's version, with the pipeline's algorithm.
        try (var ring = new KeyRingBuilder()
                .withServiceName(service)
                .withCryptoProviderFactory(new NativeCryptoProviderFactory())
                .withFormatProvider(format)
                .withKeyFile(KEY_VERSION, keyFile, deployedAlgorithm)
                .buildAsync().get()) {
            for (var entry : encrypted.entrySet()) {
                assertTrue(entry.getValue().startsWith("enc::v7::"), entry.getValue());
                var protector = ring.createProtector(ProtectedConfigurationPurpose.forKey(entry.getKey()));
                assertEquals(SECRETS.get(entry.getKey()), NativeKeyFileIntegrationTest.read(protector, entry.getValue()), entry.getKey());
            }
        }
    }
}
