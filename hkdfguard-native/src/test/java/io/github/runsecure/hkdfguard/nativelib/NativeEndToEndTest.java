package io.github.runsecure.hkdfguard.nativelib;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.EphemeralKeyStorage;
import io.github.runsecure.hkdfguard.abstractions.FutureUtility;
import io.github.runsecure.hkdfguard.abstractions.InvalidKeyFileException;
import io.github.runsecure.hkdfguard.cache.ProtectedCacheImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingBuilder;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeKeyFileDirectories;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeTestEnvironment;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.concurrent.ExecutionException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * A ring and a cache over the real native library, end to end: what hkdfguard-dataencryptionkey's
 * NativeEndToEndTest and NativeKeyFileRingTest and hkdfguard-cache's NativeEndToEndCacheTest
 * covered before the key ring stopped reading key files itself (spec D13), and that the other
 * integration tests here don't. A tampered or plaintext key file opens no session; the one ring
 * that opens a key file stays within max_sessions alongside the other classes'.
 */
class NativeEndToEndTest {
    private static final int KEK_FINGERPRINT_LENGTH = 32;

    private Path directory;

    @AfterEach
    void deleteDirectory() throws Exception {
        if (directory != null)
            NativeTestEnvironment.deleteRecursively(directory);
    }

    private Path directory() throws Exception {
        if (directory == null)
            directory = NativeKeyFileDirectories.create("hkdfguard-end-to-end-");
        return directory;
    }

    private static KeyRingBuilder builder(String service) {
        return new KeyRingBuilder().withServiceName(service).withCryptoProviderFactory(new NativeCryptoProviderFactory());
    }

    private static Throwable buildFailure(KeyRingBuilder builder) {
        var e = assertThrows(ExecutionException.class, () -> builder.buildAsync().get().close());
        return FutureUtility.unwrap(e);
    }

    @Test
    void aTamperedKeyFile_RefusesToBuild() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        var path = NativeHost.newKeyFile(directory(), service);
        // The last byte of the wrapped DEK's tag, which only the KEK can check: the file reads as
        // well formed, and the open fails at unwrap. The tag ends the file on macOS; elsewhere the
        // KEK's fingerprint follows it, and altering that is reported as another KEK's file.
        var bytes = Files.readAllBytes(path);
        var afterTag = NativeErrors.Platform.CURRENT == NativeErrors.Platform.MAC_OS ? 0 : KEK_FINGERPRINT_LENGTH;
        bytes[bytes.length - afterTag - 1] ^= 0x01;
        NativeTestEnvironment.writeKeyFile(path, bytes);

        var e = buildFailure(builder(service).withKeyFile(1, path));

        // A failed authentication names neither the file nor the service...
        assertInstanceOf(CryptographicException.class, e);
        assertTrue(e.getMessage().startsWith("A key file: "), e.getMessage());
        assertFalse(e.getMessage().contains(path.toString()) || e.getMessage().contains(service), e.getMessage());

        // ...unless sensitive logging is on.
        HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(true);
        try {
            var named = buildFailure(builder(service).withKeyFile(1, path));
            assertTrue(named.getMessage().contains(path.toString()), named.getMessage());
        } finally {
            HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(false);
        }
    }

    @Test
    void aPlaintextKeyFile_RefusesToBuild_AsAKeyExposure() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        var dek = new byte[32];
        new SecureRandom().nextBytes(dek);
        var path = NativeTestEnvironment.writeKeyFile(directory().resolve("plaintext.key"), dek);

        var e = buildFailure(builder(service).withKeyFile(1, path));

        assertInstanceOf(InvalidKeyFileException.class, e);
        assertTrue(e.getMessage().contains("UNWRAPPED key"), e.getMessage());
    }

    @Test
    void aDeployedKeyAndANativeRuntimeKey_TogetherInOneRing_EachDoTheirJob() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        var keyFile = NativeHost.newKeyFile(directory(), service);

        String deployed;
        try (var ring = builder(service).withKeyFile(1, keyFile, AeadAlgorithm.CHACHA20_POLY1305).buildAsync().get()) {
            deployed = ring.createProtector("config").encrypt("from the release");
        }

        try (var ring = builder(service)
                .withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE)
                .withKeyFile(1, keyFile, AeadAlgorithm.CHACHA20_POLY1305)
                .withEphemeralKey(100)
                .buildAsync().get()) {
            assertEquals("from the release", NativeKeyFileIntegrationTest.read(ring.createProtector("config"), deployed));
            assertEquals(100, ring.getCurrentVersion());
            var runtime = ring.createProtector("new").encrypt("value");
            assertTrue(runtime.startsWith("enc::v100::"), runtime);
            assertEquals("value", NativeKeyFileIntegrationTest.read(ring.createProtector("new"), runtime));
        }
    }

    @Test
    void nativeRuntimeKeys_ProtectValuesAndTheCache() throws Exception {
        var service = NativeTestEnvironment.assumeService();
        try (var ring = builder(service).withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE).withEphemeralKey(100).buildAsync().get()) {
            var protector = ring.createProtector("session");
            var formatted = protector.encrypt("runtime value");
            assertTrue(formatted.startsWith("enc::v100::"), formatted);
            assertEquals("runtime value", NativeKeyFileIntegrationTest.read(protector, formatted));

            var cache = new ProtectedCacheImpl(ring);
            cache.add("token", "cached secret".toCharArray());
            var revealed = new char[cache.findMaxDecryptedLength("token").orElseThrow()];
            assertEquals("cached secret", new String(revealed, 0, cache.decrypt("token", revealed)));
        }
    }
}
