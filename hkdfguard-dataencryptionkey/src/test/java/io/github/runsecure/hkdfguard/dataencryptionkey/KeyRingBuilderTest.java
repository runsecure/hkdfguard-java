package io.github.runsecure.hkdfguard.dataencryptionkey;

import static io.github.runsecure.hkdfguard.dataencryptionkey.Futures.assertFailsWith;
import static io.github.runsecure.hkdfguard.dataencryptionkey.Futures.await;
import static io.github.runsecure.hkdfguard.dataencryptionkey.TestKeys.utf8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.EphemeralKeyStorage;
import io.github.runsecure.hkdfguard.abstractions.InvalidKeyFileException;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.ManagedCryptoProviderFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;

class KeyRingBuilderTest {
    private static final String SERVICE = "com.example.test";

    private static KeyRingBuilder configured(io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory factory) {
        return new KeyRingBuilder().withCryptoProviderFactory(factory).withServiceName(SERVICE);
    }

    private static String full(String path) {
        return Path.of(path).toAbsolutePath().normalize().toString();
    }

    private static void assertClosed(CryptoProvider provider) {
        assertThrows(IllegalStateException.class, () -> provider.encrypt(new byte[] {1}, null, new byte[64]));
    }

    // --- Configuration --------------------------------------------------------------------------

    @Test
    void withServiceName_SetsIt_AndRejectsAnInvalidOrNullName() {
        assertEquals("my.service", new KeyRingBuilder().withServiceName("my.service").getServiceName());

        for (var invalid : new String[] {".service", "my..service", "my-service", ""}) {
            var builder = new KeyRingBuilder();
            assertThrows(IllegalArgumentException.class, () -> builder.withServiceName(invalid));
            assertNull(builder.getServiceName());
        }
        assertThrows(NullPointerException.class, () -> new KeyRingBuilder().withServiceName(null));
    }

    @Test
    void withKeyFile_TheSameVersionTwice_Throws() {
        var builder = new KeyRingBuilder().withKeyFile(1, "a.key");

        assertThrows(IllegalArgumentException.class, () -> builder.withKeyFile(1, "b.key"));
        assertThrows(IllegalArgumentException.class, () -> builder.withKeyFile(1, Path.of("c.key"), AeadAlgorithm.CHACHA20_POLY1305));
        assertThrows(NullPointerException.class, () -> builder.withKeyFile(2, (String) null));
    }

    @Test
    void algorithm_DefaultsToAes256Gcm_AndCanBeSet() {
        var builder = new KeyRingBuilder();
        assertEquals(AeadAlgorithm.AES_256_GCM, builder.getAlgorithm());

        assertSame(builder, builder.withAlgorithm(AeadAlgorithm.CHACHA20_POLY1305));
        assertEquals(AeadAlgorithm.CHACHA20_POLY1305, builder.getAlgorithm());
        assertThrows(NullPointerException.class, () -> builder.withAlgorithm(null));
    }

    @Test
    void ephemeralKeyStorage_DefaultsToManaged_AndCanBeSet() {
        var builder = new KeyRingBuilder();
        assertEquals(EphemeralKeyStorage.MANAGED, builder.getEphemeralKeyStorage());

        assertSame(builder, builder.withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE));
        assertEquals(EphemeralKeyStorage.NATIVE, builder.getEphemeralKeyStorage());
        assertThrows(NullPointerException.class, () -> builder.withEphemeralKeyStorage(null));
    }

    @Test
    void buildAsync_WithMissingConfiguration_ThrowsNamingWhatIsMissing() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();

        var noFactory = assertThrows(IllegalStateException.class, () -> new KeyRingBuilder().withEphemeralKey(1).buildAsync());
        assertEquals("A crypto provider factory is required - call withCryptoProviderFactory first.", noFactory.getMessage());

        var noKeys = assertThrows(IllegalStateException.class, () -> configured(factory).buildAsync());
        assertEquals("At least one key file or ephemeral key is required - call withKeyFile or withEphemeralKey first.", noKeys.getMessage());

        var noServiceForFiles = assertThrows(IllegalStateException.class,
                () -> new KeyRingBuilder().withCryptoProviderFactory(factory).withKeyFile(1, "v1.key").buildAsync());
        assertEquals("A service name is required with key files - call withServiceName first.", noServiceForFiles.getMessage());

        var noServiceForNative = assertThrows(IllegalStateException.class, () -> new KeyRingBuilder().withCryptoProviderFactory(factory)
                .withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE).withEphemeralKey(1).buildAsync());
        assertEquals("A service name is required with native ephemeral keys - call withServiceName first.", noServiceForNative.getMessage());

        assertTrue(factory.openKeyFileCalls.isEmpty());
        assertTrue(factory.createNativeEphemeralCalls.isEmpty());
    }

    @Test
    void managedEphemeralKeys_NeedNoServiceName() {
        try (var ring = await(new KeyRingBuilder().withCryptoProviderFactory(new ManagedCryptoProviderFactory()).withEphemeralKey(1).buildAsync())) {
            var protector = ring.createProtector("purpose");
            var result = new char[16];
            assertEquals("hello", new String(result, 0, protector.decrypt(protector.encrypt("hello"), result)));
        }
    }

    // --- Building -------------------------------------------------------------------------------

    @Test
    void build_FromKeyFilesAndEphemeralKeys_GivesAWorkingRingWhoseHighestVersionIsCurrent() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();

        try (var ring = await(configured(factory).withKeyFile(1, "v1.key").withKeyFile(2, Path.of("v2.key")).withEphemeralKey(3).buildAsync())) {
            assertEquals(3, ring.getCurrentVersion());
            var protector = ring.createProtector("purpose");
            var result = new char[16];
            assertEquals("hello", new String(result, 0, protector.decrypt(protector.encrypt("hello"), result)));

            var key = ring.get(1);
            var decrypted = new byte[10];
            assertArrayEquals(utf8("top secret"), Arrays.copyOf(decrypted, key.decrypt(key.encrypt(utf8("top secret")), decrypted)));

            assertEquals(List.of(new TestKeys.NativeCall(SERVICE, full("v1.key"), AeadAlgorithm.AES_256_GCM),
                    new TestKeys.NativeCall(SERVICE, full("v2.key"), AeadAlgorithm.AES_256_GCM)), factory.openKeyFileCalls);
            assertEquals(List.of(AeadAlgorithm.AES_256_GCM), factory.createEphemeralCalls);
        }
    }

    @Test
    void build_HandsTheFactoryTheNormalizedFullPath_WithoutTouchingTheFile() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        var relative = "keys/./sub/../v1.key";
        assertFalse(Files.exists(Path.of(relative)));

        try (var ring = await(configured(factory).withKeyFile(1, relative).buildAsync())) {
            var path = factory.openKeyFileCalls.getFirst().path();
            assertEquals(Path.of("keys", "v1.key").toAbsolutePath().toString(), path);
            assertTrue(Path.of(path).isAbsolute());
            assertFalse(Files.exists(Path.of(path)));
        }
    }

    @Test
    void build_RefusesTheSameFullPathAtTwoVersions_BeforeOpeningAnything() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        var builder = configured(factory).withKeyFile(1, "keys/v1.key").withKeyFile(2, "./keys/../keys/v1.key").withoutEphemeralKeyRotation();

        var thrown = assertThrows(IllegalStateException.class, builder::buildAsync);

        assertEquals("Key file '" + full("keys/v1.key") + "' is registered at versions 1 and 2; each key file holds one DEK and belongs at one version.",
                thrown.getMessage());
        assertTrue(factory.openKeyFileCalls.isEmpty());
    }

    @Test
    void eachKey_TakesItsOwnAlgorithm_OrTheRingsDefault() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();

        try (var ring = await(configured(factory).withAlgorithm(AeadAlgorithm.CHACHA20_POLY1305)
                .withKeyFile(1, "v1.key")
                .withKeyFile(2, "v2.key", AeadAlgorithm.AES_256_GCM)
                .withEphemeralKey(3, AeadAlgorithm.AES_256_GCM)
                .withEphemeralKey(4)
                .buildAsync())) {
            assertEquals(AeadAlgorithm.CHACHA20_POLY1305, ring.get(1).getAlgorithm());
            assertEquals(AeadAlgorithm.AES_256_GCM, ring.get(2).getAlgorithm());
            assertEquals(AeadAlgorithm.AES_256_GCM, ring.get(3).getAlgorithm());
            assertEquals(AeadAlgorithm.CHACHA20_POLY1305, ring.get(4).getAlgorithm());
            assertEquals(List.of(AeadAlgorithm.CHACHA20_POLY1305, AeadAlgorithm.AES_256_GCM),
                    factory.openKeyFileCalls.stream().map(TestKeys.NativeCall::algorithm).toList());
            assertEquals(List.of(AeadAlgorithm.AES_256_GCM, AeadAlgorithm.CHACHA20_POLY1305), factory.createEphemeralCalls);
        }
    }

    @Test
    void theRingsDefault_IsReadAtBuild_NotWhenAKeyIsRegistered() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();

        try (var ring = await(configured(factory).withEphemeralKey(1).withAlgorithm(AeadAlgorithm.CHACHA20_POLY1305).buildAsync())) {
            assertEquals(AeadAlgorithm.CHACHA20_POLY1305, ring.get(1).getAlgorithm());
        }
    }

    @Test
    void nativeEphemeralStorage_CreatesThroughTheNativeCall_WithTheServiceName() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();

        try (var ring = await(configured(factory).withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE)
                .withEphemeralKey(1, AeadAlgorithm.CHACHA20_POLY1305).buildAsync())) {
            assertEquals(List.of(new TestKeys.NativeCall(SERVICE, null, AeadAlgorithm.CHACHA20_POLY1305)), factory.createNativeEphemeralCalls);
            assertTrue(factory.createEphemeralCalls.isEmpty());
            assertEquals(1, ring.getCurrentVersion());
        }
    }

    @Test
    void aManagedFactory_CannotOpenKeyFilesOrMakeNativeEphemeralKeys() {
        var factory = new ManagedCryptoProviderFactory();

        assertFailsWith(UnsupportedOperationException.class, configured(factory).withKeyFile(1, "v1.key").buildAsync());
        assertFailsWith(UnsupportedOperationException.class,
                configured(factory).withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE).withEphemeralKey(1).buildAsync());
    }

    @Test
    void build_UsesTheConfiguredFormatProvider() {
        var recording = new KeyRingImplTest.RecordingFormatProvider();

        try (var ring = await(configured(new ManagedCryptoProviderFactory()).withEphemeralKey(1).withFormatProvider(recording).buildAsync())) {
            ring.createProtector("purpose").encrypt("hello");
            assertTrue(recording.formatCalled);
        }
    }

    @Test
    void build_WhenAVersionIsRegisteredTwice_ClosesEveryProviderItCreated() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();

        assertFailsWith(IllegalArgumentException.class, configured(factory).withKeyFile(1, "v1.key").withEphemeralKey(1).buildAsync());

        assertEquals(2, factory.createdProviders.size());
        factory.createdProviders.forEach(KeyRingBuilderTest::assertClosed);
    }

    @Test
    void buildAsync_WithAKeyFileAboveEveryEphemeralVersion_AndRotationOn_ThrowsBeforeOpeningAnyKeyFile() {
        // The first rotation would add an ephemeral key above the key file and make it current.
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        var builder = configured(factory).withKeyFile(3, "v3.key").withEphemeralKey(2);

        var thrown = assertThrows(IllegalStateException.class, builder::buildAsync);

        assertTrue(thrown.getMessage().startsWith("Key file version 3 is above every ephemeral version"));
        assertTrue(factory.openKeyFileCalls.isEmpty());
        assertTrue(factory.createdProviders.isEmpty());
    }

    @Test
    void build_WithAKeyFileAboveEveryEphemeralVersion_AndRotationOff_KeepsTheKeyFileCurrent() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();

        try (var ring = await(configured(factory).withKeyFile(3, "v3.key").withEphemeralKey(2).withoutEphemeralKeyRotation().buildAsync())) {
            assertEquals(3, ring.getCurrentVersion());
            assertNull(ring.getEphemeralKeyRotationInterval());
        }
    }

    @Test
    void build_WhenAKeyFileCannotBeOpened_FailsWithTheFactorysException_AndClosesTheProvidersAlreadyCreated() {
        var refusal = new InvalidKeyFileException("refused");
        var factory = new TestKeys.RecordingCryptoProviderFactory() {
            @Override
            public CompletableFuture<CryptoProvider> openKeyFileAsync(String serviceName, String keyFilePath, AeadAlgorithm algorithm) {
                if (keyFilePath.endsWith("missing.key")) {
                    openKeyFileCalls.add(new TestKeys.NativeCall(serviceName, keyFilePath, algorithm));
                    return CompletableFuture.failedFuture(refusal);
                }
                return super.openKeyFileAsync(serviceName, keyFilePath, algorithm);
            }
        };

        var thrown = assertFailsWith(InvalidKeyFileException.class, configured(factory).withKeyFile(1, "v1.key").withKeyFile(2, "missing.key").buildAsync());

        assertSame(refusal, thrown);
        assertEquals(1, factory.createdProviders.size());
        assertClosed(factory.createdProviders.getFirst());
    }

    @Test
    void build_WhenAnEphemeralKeyCannotBeMade_ClosesTheProvidersAlreadyCreated() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        var builder = configured(factory).withKeyFile(1, "v1.key").withEphemeralKey(2);
        factory.ephemeralFailure = new IllegalStateException("no randomness");

        assertFailsWith(IllegalStateException.class, builder.buildAsync());

        assertEquals(1, factory.createdProviders.size());
        assertClosed(factory.createdProviders.getFirst());
    }

    @Test
    void theBuiltRing_OwnsItsProviders() {
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        var ring = await(configured(factory).withEphemeralKey(1).buildAsync());

        ring.close();

        assertClosed(factory.createdProviders.getFirst());
    }

    @Test
    void aKeyFilesValues_DecryptUnderTheSameDekOpenedAgain() {
        // What survives a restart: a new ring over the same key file reads the old ring's values.
        var dek = TestKeys.randomKey();
        var factory = new TestKeys.RecordingCryptoProviderFactory();
        factory.keyFileDeks.put(full("v7.key"), dek);
        String formatted;
        try (var ring = await(configured(factory).withKeyFile(7, "v7.key", AeadAlgorithm.CHACHA20_POLY1305).buildAsync())) {
            formatted = ring.createProtector("purpose").encrypt("kept");
        }

        try (var ring = await(configured(factory).withKeyFile(7, "./v7.key", AeadAlgorithm.CHACHA20_POLY1305).buildAsync())) {
            var result = new char[16];
            assertEquals("kept", new String(result, 0, ring.createProtector("purpose").decrypt(formatted, result)));
        }
    }
}
