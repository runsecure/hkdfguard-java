package io.github.runsecure.hkdfguard.systemdcredentials;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class SystemdCredentialSourceTest {
    private TrustedTempDirectory trusted;
    private Path folder;

    @org.junit.jupiter.api.BeforeEach
    void createTrustedFolder() throws IOException {
        trusted = new TrustedTempDirectory();
        folder = trusted.path();
    }

    @org.junit.jupiter.api.AfterEach
    void deleteTrustedFolder() throws IOException {
        trusted.close();
    }

    private Path loaded;
    private final FakeSystemdCreds creds = new FakeSystemdCreds();
    private SystemdCredentials credentials;

    @BeforeEach
    void setUp() throws IOException {
        loaded = Files.createDirectory(folder.resolve("loaded"));
        credentials = new SystemdCredentials(null, creds);
    }

    private String encryptedFile(String name, String value) {
        var path = folder.resolve(name + ".cred").toString();
        credentials.encryptAsync(name, value, path).join();
        return path;
    }

    private long decryptRuns() {
        return creds.runs.stream().filter(r -> r.arguments().contains("decrypt")).count();
    }

    @Test
    void anEncryptedFile_IsDecryptedBySystemdCreds_ForEveryLookup() {
        var source = new SystemdCredentialSource(credentials, Map.of("tls-password", encryptedFile("tls-password", "pässwörd")), loaded.toString(), trusted.trust());

        var max = source.findMaxDecryptedLength("tls-password").orElseThrow();
        var chars = new char[max];
        assertEquals("pässwörd", new String(chars, 0, source.decrypt("tls-password", chars)));
        var bytes = new byte[max];
        assertArrayEquals("pässwörd".getBytes(StandardCharsets.UTF_8), Arrays.copyOf(bytes, source.decrypt("tls-password", bytes)));
        assertEquals("pässwörd", new String(chars, 0, source.decryptAsync("tls-password", chars).join()));
        assertEquals(10, source.decryptAsync("tls-password", bytes).join());
        assertEquals(OptionalInt.of(max), source.findMaxDecryptedLengthAsync("tls-password").join());

        // Every value read is a systemd-creds run; a length isn't.
        assertEquals(4, decryptRuns());
        // And every value it read was zeroed once copied out.
        for (var output : creds.outputs)
            assertThrows(IllegalStateException.class, output::getValue);
    }

    @Test
    void aLoadedCredential_IsReadFirst_WithoutSystemdCreds() throws IOException {
        Files.writeString(loaded.resolve("tls-password"), "from-systemd");
        var source = new SystemdCredentialSource(credentials, Map.of("tls-password", encryptedFile("tls-password", "from-file")), loaded.toString(), trusted.trust());

        var chars = new char[64];
        assertEquals("from-systemd", new String(chars, 0, source.decrypt("tls-password", chars)));
        assertEquals("from-systemd", new String(chars, 0, source.decryptAsync("tls-password", chars).join()));
        assertEquals(0, decryptRuns());
    }

    @Test
    void onlyLoadedCredentials_NeedNoSystemdCredentials() throws IOException {
        Files.writeString(loaded.resolve("tls-password"), "s3cret");
        var source = new SystemdCredentialSource(null, null, loaded.toString(), trusted.trust());

        var max = source.findMaxDecryptedLength("tls-password").orElseThrow();
        assertEquals(6, source.decrypt("tls-password", new byte[max]));
        new SystemdCredentialSource();
    }

    @Test
    void aMissingOrInvalidName_IsReportedMissing() {
        var source = new SystemdCredentialSource(credentials, Map.of("gone", folder.resolve("gone.cred").toString()), loaded.toString(), trusted.trust());

        for (var name : List.of("absent", "gone", "../etc")) {
            assertEquals(OptionalInt.empty(), source.findMaxDecryptedLength(name));
            assertEquals(0, source.decrypt(name, new char[8]));
            assertEquals(0, source.decrypt(name, new byte[8]));
            assertEquals(0, source.decryptAsync(name, new char[8]).join());
            assertEquals(0, source.decryptAsync(name, new byte[8]).join());
            assertEquals(OptionalInt.empty(), source.findMaxDecryptedLengthAsync(name).join());
        }

        assertThrows(NullPointerException.class, () -> source.decrypt(null, new char[8]));
        // decryptAsync reports every failure through its future, a null name included.
        var ex = assertThrows(CompletionException.class, () -> source.decryptAsync(null, new char[8]).join());
        assertInstanceOf(NullPointerException.class, ex.getCause());
    }

    @Test
    void aResultTooSmall_IsRefused() {
        var source = new SystemdCredentialSource(credentials, Map.of("item", encryptedFile("item", "s3cret")), null, trusted.trust());

        var chars = new char[3];
        assertThrows(IllegalArgumentException.class, () -> source.decrypt("item", chars));
        assertTrue(ArrayUtility.isNullOrEmpty(chars));
        assertThrows(IllegalArgumentException.class, () -> source.decrypt("item", new byte[3]));
        var ex = assertThrows(CompletionException.class, () -> source.decryptAsync("item", new byte[3]).join());
        assertInstanceOf(IllegalArgumentException.class, ex.getCause());
    }

    @Test
    void aFailedDecryption_IsReported() {
        var source = new SystemdCredentialSource(credentials, Map.of("item", encryptedFile("item", "s3cret")), null, trusted.trust());
        creds.failExitCode = 1;
        creds.failError = "No access to the TPM.";

        var sync = assertThrows(IllegalStateException.class, () -> source.decrypt("item", new byte[16]));
        assertEquals("systemd-creds decrypt failed with exit code 1: No access to the TPM.", sync.getMessage());
        var async = assertThrows(CompletionException.class, () -> source.decryptAsync("item", new byte[16]).join());
        assertEquals(sync.getMessage(), async.getCause().getMessage());
    }

    @Test
    void cancellingAnAsyncLookup_CancelsTheRun() throws Exception {
        var source = new SystemdCredentialSource(credentials, Map.of("item", encryptedFile("item", "s3cret")), null, trusted.trust());
        var started = new CountDownLatch(1);
        var interrupted = new CountDownLatch(1);
        creds.before = () -> {
            started.countDown();
            try {
                Thread.sleep(60_000);
            } catch (InterruptedException e) {
                interrupted.countDown();
                throw e;
            }
        };

        var lookup = source.decryptAsync("item", new byte[16]);
        assertTrue(started.await(10, TimeUnit.SECONDS));
        lookup.cancel(true);

        assertTrue(interrupted.await(10, TimeUnit.SECONDS));
    }

    // --- Where credentials are read from ------------------------------------------------------

    private static java.nio.file.AccessDeniedException denied(org.junit.jupiter.api.function.Executable lookup) {
        var e = assertThrows(java.io.UncheckedIOException.class, lookup);
        return org.junit.jupiter.api.Assertions.assertInstanceOf(java.nio.file.AccessDeniedException.class, e.getCause());
    }

    @Test
    @org.junit.jupiter.api.condition.DisabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS)
    void aCredentialsDirectoryAnyoneCanWrite_IsRefused_AndNeverPassedOverForTheEncryptedFile() throws IOException {
        // What CREDENTIALS_DIRECTORY could be pointed at: somewhere others can put files.
        Files.writeString(loaded.resolve("tls-password"), "planted");
        Files.setPosixFilePermissions(loaded, java.nio.file.attribute.PosixFilePermissions.fromString("rwxrwxrwx"));
        var source = new SystemdCredentialSource(credentials, Map.of("tls-password", encryptedFile("tls-password", "from-file")), loaded.toString(),
                trusted.trust());

        assertTrue(denied(() -> source.decrypt("tls-password", new char[64])).getMessage().contains("not trusted"));
        denied(() -> source.findMaxDecryptedLength("tls-password"));
        var e = assertThrows(java.util.concurrent.ExecutionException.class, () -> source.decryptAsync("tls-password", new char[64]).get(5, TimeUnit.SECONDS));
        org.junit.jupiter.api.Assertions.assertInstanceOf(java.io.UncheckedIOException.class, e.getCause());
        assertEquals(0, decryptRuns());
        denied(() -> SystemdCredentials.readLoadedCredential("tls-password", loaded.toString(), trusted.trust()));
    }

    @Test
    @org.junit.jupiter.api.condition.DisabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS)
    void aLoadedCredentialThatIsALinkIntoSomewhereAnyoneCanWrite_IsRefused() throws IOException {
        var elsewhere = Files.createDirectory(folder.resolve("elsewhere"));
        Files.writeString(elsewhere.resolve("value"), "planted");
        Files.setPosixFilePermissions(elsewhere, java.nio.file.attribute.PosixFilePermissions.fromString("rwxrwxrwx"));
        Files.createSymbolicLink(loaded.resolve("tls-password"), elsewhere.resolve("value"));
        var source = new SystemdCredentialSource(null, null, loaded.toString(), trusted.trust());

        denied(() -> source.decrypt("tls-password", new char[64]));
    }

    @Test
    @org.junit.jupiter.api.condition.DisabledOnOs(org.junit.jupiter.api.condition.OS.WINDOWS)
    void aLoadedCredential_MayBeOwnedByTheUserTheServiceRunsAs_AnEncryptedFileMayNot() throws IOException {
        // With no KeyFileTrust given: systemd makes the credentials directory for the service's
        // own user, but an application that can rewrite its encrypted credentials can be made to.
        Files.writeString(loaded.resolve("loaded-one"), "s3cret");
        var source = new SystemdCredentialSource(credentials, Map.of("tls-password", encryptedFile("tls-password", "from-file")), loaded.toString());
        org.junit.jupiter.api.Assumptions.assumeTrue(new com.sun.security.auth.module.UnixSystem().getUid() != 0, "root owns everything it makes.");

        // Only when nothing above the folder is group-writable: a default trust has no groups.
        try {
            assertEquals(6, source.decrypt("loaded-one", new char[64]));
        } catch (java.io.UncheckedIOException e) {
            org.junit.jupiter.api.Assumptions.abort("This checkout is under a folder the default trust refuses: " + e.getMessage());
        }
        assertTrue(denied(() -> source.decrypt("tls-password", new char[64])).getMessage().contains("not trusted"));
        assertEquals(0, decryptRuns());
    }

    @Test
    void aRelativeCredentialsDirectory_IsRefused() {
        var source = new SystemdCredentialSource(null, null, "credentials", trusted.trust());

        var e = assertThrows(IllegalArgumentException.class, () -> source.decrypt("tls-password", new char[64]));
        assertTrue(e.getMessage().contains("absolute"), e.getMessage());
        assertThrows(IllegalArgumentException.class, () -> SystemdCredentials.readLoadedCredential("tls-password", "credentials"));
    }

    @Test
    void theLengthReported_IsNeverMoreThanACredentialCanBe() throws IOException {
        // A file of a gigabyte, by its size alone: a caller sizing a buffer by it isn't made to allocate that.
        try (var file = java.nio.channels.FileChannel.open(loaded.resolve("big"), java.nio.file.StandardOpenOption.CREATE_NEW,
                java.nio.file.StandardOpenOption.WRITE)) {
            file.write(java.nio.ByteBuffer.wrap(new byte[1]), 1L << 30);
        }
        var source = new SystemdCredentialSource(null, null, loaded.toString(), trusted.trust());

        assertEquals(OptionalInt.of(SystemdCredential.MAX_LENGTH), source.findMaxDecryptedLength("big"));
        assertThrows(io.github.runsecure.hkdfguard.cache.InvalidSecretDataException.class, () -> source.decrypt("big", new byte[16]));
    }

    @Test
    void theTrust_IsRequired() {
        assertThrows(NullPointerException.class, () -> new SystemdCredentialSource(null, null, null, null));
        assertThrows(NullPointerException.class, () -> SystemdCredentials.readLoadedCredential("item", loaded.toString(), null));
    }

    @Test
    void theEncryptedFiles_AreChecked() {
        var somewhere = folder.resolve("x").toString();
        assertThrows(IllegalArgumentException.class, () -> new SystemdCredentialSource(credentials, Map.of("a b", somewhere), null));
        assertThrows(IllegalArgumentException.class, () -> new SystemdCredentialSource(credentials, Map.of("item", "relative.cred"), null));
        assertThrows(IllegalArgumentException.class, () -> new SystemdCredentialSource(credentials, Map.of("item", ""), null));
        assertThrows(IllegalArgumentException.class, () -> new SystemdCredentialSource(null, Map.of("item", somewhere), null));
    }
}
