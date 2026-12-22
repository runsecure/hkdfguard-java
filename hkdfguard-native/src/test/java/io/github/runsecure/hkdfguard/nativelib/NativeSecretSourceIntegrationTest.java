package io.github.runsecure.hkdfguard.nativelib;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.InvalidKeyFileException;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeKeyFileDirectories;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeTestEnvironment;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * NativeSecretSource against the installed library (spec §14.4): a password written by hkdfguard
 * protect reads back, and is refused under another secret name or service. Protected-secret files
 * go beneath a key file root, as key files do; reading one opens no session. Linux only: on macOS
 * and Windows the source refuses to be built, pointing at the OS certificate stores.
 */
class NativeSecretSourceIntegrationTest {
    private static final String NAME = "tls-pfx-password";
    private static final String PASSWORD = "correct horse battery staple - pässwörd";

    private Path directory;

    private Path directory() throws IOException {
        if (directory == null)
            directory = NativeKeyFileDirectories.create("hkdfguard-secrets-");
        return directory;
    }

    @AfterEach
    void deleteDirectory() throws IOException {
        if (directory != null)
            NativeTestEnvironment.deleteRecursively(directory);
    }

    private static NativeSecretSource source(String service, String name, Path path) {
        return new NativeSecretSource(service, Map.of(name, path.toString()));
    }

    /** The provisioned service on Linux, with the key file folder and the hkdfguard command; skips elsewhere. */
    private static String assumeLinuxSecrets() {
        NativeTestEnvironment.assumeLinux();
        var service = NativeHost.assumeKeyFiles();
        NativeHost.assumeTool();
        return service;
    }

    @Test
    void onMacOsAndWindows_TheSourcePointsAtTheCertificateStores() {
        NativeTestEnvironment.assumeLibraryInstalled();
        if (NativeTestEnvironment.isLinux()) {
            assertNotNull(source(NativeTestEnvironment.assumeService(), NAME, Path.of("/var/lib/hkdfguard/keys/unread.secret")));
            return;
        }

        var e = assertThrows(UnsupportedOperationException.class,
                () -> source("com.example.orders", NAME, Path.of(System.getProperty("java.io.tmpdir"), "unread.secret").toAbsolutePath()));

        assertEquals(NativeSecretSource.noSecretsMessage(false), e.getMessage());
    }

    @Test
    void aPasswordWrittenByHkdfguardProtect_ReadsBack_AsTextAndAsBytes() throws Exception {
        var service = assumeLinuxSecrets();
        var path = NativeHost.protect(directory(), service, NAME, PASSWORD);
        var source = source(service, NAME, path);

        var max = source.findMaxDecryptedLength(NAME).getAsInt();
        var chars = new char[max];
        assertEquals(PASSWORD, new String(chars, 0, source.decrypt(NAME, chars)));

        var bytes = new byte[max];
        assertArrayEquals(PASSWORD.getBytes(StandardCharsets.UTF_8), Arrays.copyOf(bytes, source.decrypt(NAME, bytes)));
    }

    @Test
    void underAnotherSecretName_ThePasswordIsRefused() throws Exception {
        var service = assumeLinuxSecrets();
        var path = NativeHost.protect(directory(), service, NAME, PASSWORD);
        var source = source(service, "other-password", path);

        var e = assertThrows(CryptographicException.class, () -> source.decrypt("other-password", new char[256]));

        assertTrue(e.getMessage().contains("wrong service or secret name"), e.getMessage());
    }

    @Test
    void underAnotherService_ThePasswordIsRefused() throws Exception {
        var service = assumeLinuxSecrets();
        var path = NativeHost.protect(directory(), service, NAME, PASSWORD);
        var source = source(NativeTestEnvironment.otherServiceName(), NAME, path);

        assertThrows(CryptographicException.class, () -> source.decrypt(NAME, new char[256]));
    }

    @Test
    void aMissingFile_IsReportedAsOne() throws Exception {
        var service = assumeLinuxSecrets();
        var path = directory().resolve("missing.secret");
        var source = source(service, NAME, path);

        var e = assertThrows(UncheckedIOException.class, () -> source.decrypt(NAME, new char[256]));

        var missing = assertInstanceOf(NoSuchFileException.class, e.getCause());
        assertEquals(path.toString(), missing.getFile());
    }

    @Test
    void aKeyFile_IsNotAProtectedSecretFile() throws Exception {
        var service = assumeLinuxSecrets();
        var keyFile = NativeHost.newKeyFile(directory(), service);
        var source = source(service, NAME, keyFile);

        // A DEK payload is shorter than a secret's, or fails as one: never read as a password.
        var e = assertThrows(RuntimeException.class, () -> source.decrypt(NAME, new char[256]));
        assertTrue(e instanceof CryptographicException
                || (e instanceof UncheckedIOException io && io.getCause() instanceof InvalidKeyFileException), e.toString());
    }
}
