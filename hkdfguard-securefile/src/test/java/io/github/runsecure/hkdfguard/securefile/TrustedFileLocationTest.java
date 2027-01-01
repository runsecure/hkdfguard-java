package io.github.runsecure.hkdfguard.securefile;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import io.github.runsecure.hkdfguard.platform.unix.UnixFiles;
import io.github.runsecure.hkdfguard.testsupport.WindowsTempDirectory;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;

/**
 * TrustedFile's location checks against real files and folders: the symbolic-link, ownership and
 * permission rules every trusted read applies (WindowsKeyFileChecks, UnixKeyFileChecks). These ran
 * through TrustedKeyFile until it was removed (hkdfguard-dotnet docs/specs/native-integration-v1.md
 * §4, D13: only the native library reads a key file); they hold TrustedFile, which reads secrets
 * files and certificates, to the same rules.
 */
class TrustedFileLocationTest {
    private static final int LIMIT = 4096;

    private static final SecureRandom RANDOM = new SecureRandom();

    private static byte[] random(int length) {
        var bytes = new byte[length];
        RANDOM.nextBytes(bytes);
        return bytes;
    }

    // Any small file's contents: TrustedFile has no rules about them.
    private static byte[] wrapped() {
        return random(184);
    }

    /** The failure a completed future holds; fails the test if it succeeded. */
    private static <E extends Throwable> E failure(Class<E> type, CompletableFuture<?> future) {
        try {
            future.get(10, TimeUnit.SECONDS);
        } catch (ExecutionException e) {
            return assertInstanceOf(type, e.getCause());
        } catch (InterruptedException | TimeoutException e) {
            throw new AssertionError("The future did not complete.", e);
        }
        return fail("Expected the read to fail with " + type.getSimpleName() + ".");
    }

    private static byte[] await(CompletableFuture<byte[]> future) throws Exception {
        try {
            return future.get(10, TimeUnit.SECONDS);
        } catch (ExecutionException e) {
            throw e.getCause() instanceof Exception cause ? cause : e;
        }
    }

    @Test
    void keyFileTrust_CopiesItsLists_AndRefusesIdsOutOfRange() {
        var sids = new java.util.ArrayList<>(java.util.List.of("S-1-5-21-1-2-3-1005"));
        var trust = new KeyFileTrust(sids, java.util.List.of(), java.util.List.of());
        sids.add("S-1-1-0");

        assertEquals(java.util.List.of("S-1-5-21-1-2-3-1005"), trust.windowsPrincipals());
        assertThrows(IllegalArgumentException.class, () -> KeyFileTrust.ADMINISTRATORS_ONLY.withUnixUserIds(-1));
        assertThrows(IllegalArgumentException.class, () -> KeyFileTrust.ADMINISTRATORS_ONLY.withUnixGroupIds(0x1_0000_0000L));
        assertEquals(java.util.List.of(4294967295L), KeyFileTrust.ADMINISTRATORS_ONLY.withUnixUserIds(4294967295L).unixUserIds());
    }

    // --- Windows, real files -----------------------------------------------------------------

    @Test
    @EnabledOnOs(value = OS.WINDOWS, disabledReason = "Windows only.")
    void readAsync_Windows_AFileInTheUsersOwnFolder_IsRefusedByDefault() throws IOException {
        try (var dir = new WindowsTempDirectory()) {
            var path = dir.write("v1.key", wrapped());

            var ex = failure(AccessDeniedException.class, TrustedFile.readAsync(path, KeyFileTrust.ADMINISTRATORS_ONLY, LIMIT));
            assertTrue(ex.getMessage().contains("not trusted"));
        }
    }

    @Test
    @EnabledOnOs(value = OS.WINDOWS, disabledReason = "Windows only.")
    void readAsync_Windows_WithTheUserTrusted_ReadsTheFile() throws Exception {
        try (var dir = new WindowsTempDirectory()) {
            var wrapped = wrapped();
            var path = dir.write("v1.key", wrapped);

            assertArrayEquals(wrapped, await(TrustedFile.readAsync(path, trustCurrentWindowsUser(), LIMIT)));
        }
    }

    @Test
    @EnabledOnOs(value = OS.WINDOWS, disabledReason = "Windows only.")
    void readAsync_Windows_ARelativePath_IsReadFromTheWorkingDirectory() throws Exception {
        try (var dir = new WindowsTempDirectory()) {
            var wrapped = wrapped();
            var path = dir.write("v1.key", wrapped);

            var workingDirectory = Path.of(System.getProperty("user.dir")).toAbsolutePath();
            Assumptions.assumeTrue(workingDirectory.getRoot().equals(path.getRoot()), "The temp folder is on another drive than the working directory.");
            var relative = workingDirectory.relativize(path);
            assertFalse(relative.isAbsolute());
            assertArrayEquals(wrapped, await(TrustedFile.readAsync(relative, trustCurrentWindowsUser(), LIMIT)));
        }
    }

    @Test
    @EnabledOnOs(value = OS.WINDOWS, disabledReason = "Windows only.")
    void readAsync_Windows_AFileOthersMayWrite_IsRefused_EvenWithTheUserTrusted() throws Exception {
        try (var dir = new WindowsTempDirectory()) {
            var path = dir.write("v1.key", wrapped());
            // Users: Write.
            icacls(path.toString(), "/grant", "*S-1-5-32-545:(W)");

            var ex = failure(AccessDeniedException.class, TrustedFile.readAsync(path, trustCurrentWindowsUser(), LIMIT));
            assertTrue(ex.getMessage().contains("grants"));
        }
    }

    @Test
    @EnabledOnOs(value = OS.WINDOWS, disabledReason = "Windows only.")
    void readAsync_Windows_AShortName_IsExpanded_AndTheRealPathChecked() throws Exception {
        try (var dir = new WindowsTempDirectory()) {
            var wrapped = wrapped();
            var path = dir.write("a-long-key-file-name.key", wrapped);
            var shortPath = Path.of(WindowsTempDirectory.shortPath(path.toString()));

            // The full path expands 8.3 names, so the folders checked are the real ones.
            assertArrayEquals(wrapped, await(TrustedFile.readAsync(shortPath, trustCurrentWindowsUser(), LIMIT)));
            failure(AccessDeniedException.class, TrustedFile.readAsync(shortPath, KeyFileTrust.ADMINISTRATORS_ONLY, LIMIT));
        }
    }

    @Test
    @EnabledOnOs(value = OS.WINDOWS, disabledReason = "Windows only.")
    void readAsync_Windows_AMissingFile_IsNotFound() throws IOException {
        try (var dir = new WindowsTempDirectory()) {
            failure(NoSuchFileException.class, TrustedFile.readAsync(dir.path().resolve("missing.key"), trustCurrentWindowsUser(), LIMIT));
        }
    }

    @Test
    @EnabledOnOs(value = OS.WINDOWS, disabledReason = "Windows only.")
    void readAsync_Windows_AFileOpenForWriting_IsRefused() throws IOException {
        try (var dir = new WindowsTempDirectory()) {
            var path = dir.write("v1.key", wrapped());
            try (var writer = new FileOutputStream(path.toFile(), true)) {
                var ex = failure(IOException.class, TrustedFile.readAsync(path, trustCurrentWindowsUser(), LIMIT));
                assertFalse(ex instanceof AccessDeniedException || ex instanceof NoSuchFileException);
                assertNotNull(writer);
            }
        }
    }

    @Test
    @EnabledOnOs(value = OS.WINDOWS, disabledReason = "Windows only.")
    void readAsync_Windows_AUncPath_IsRefusedWithoutBeingOpened() {
        var ex = failure(AccessDeniedException.class,
                TrustedFile.readAsync(Path.of("\\\\hkdfguard-no-such-server.invalid\\share\\v1.key"), KeyFileTrust.ADMINISTRATORS_ONLY, LIMIT));
        assertTrue(ex.getMessage().contains("UNC"));
    }

    @Test
    @EnabledOnOs(value = OS.WINDOWS, disabledReason = "Windows only.")
    void readAsync_Windows_TrustingEveryone_IsRefused() throws IOException {
        try (var dir = new WindowsTempDirectory()) {
            var path = dir.write("v1.key", wrapped());

            failure(IllegalArgumentException.class, TrustedFile.readAsync(path, KeyFileTrust.ADMINISTRATORS_ONLY.withWindowsPrincipals("S-1-1-0"), LIMIT));
        }
    }

    private static void icacls(String... arguments) throws IOException, InterruptedException {
        var command = new String[arguments.length + 1];
        command[0] = Path.of(System.getenv("SystemRoot"), "System32", "icacls.exe").toString();
        System.arraycopy(arguments, 0, command, 1, arguments.length);
        var process = new ProcessBuilder(command).redirectErrorStream(true).start();
        var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertEquals(0, process.waitFor(), output);
    }

    // --- Linux and macOS, real files ---------------------------------------------------------

    @Test
    @EnabledOnOs(value = {OS.LINUX, OS.MAC}, disabledReason = "Linux and macOS only.")
    void readAsync_Unix_AFileUnderTheSharedTempDirectory_IsRefused() throws IOException {
        // /tmp is writable by everyone (sticky or not), so nothing beneath it is trusted.
        var dir = Files.createDirectory(Path.of("/tmp", "hkdfguard-" + UUID.randomUUID()));
        try {
            var path = Files.write(dir.resolve("v1.key"), wrapped());

            failure(AccessDeniedException.class, TrustedFile.readAsync(path, unixTrustCurrentUser(), LIMIT));
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    @EnabledOnOs(value = {OS.LINUX, OS.MAC}, disabledReason = "Linux and macOS only.")
    void readAsync_Unix_AFileTheUserOwns_IsRefusedByDefault() throws IOException {
        Assumptions.assumeFalse(unixTrustCurrentUser().unixUserIds().getFirst() == 0, "Running as root, whose files are trusted.");

        var dir = Files.createDirectory(Path.of("target", "keys-" + UUID.randomUUID()).toAbsolutePath());
        try {
            var path = Files.write(dir.resolve("v1.key"), wrapped());

            failure(AccessDeniedException.class, TrustedFile.readAsync(path, KeyFileTrust.ADMINISTRATORS_ONLY, LIMIT));
        } finally {
            deleteRecursively(dir);
        }
    }

    @Test
    @EnabledOnOs(value = {OS.LINUX, OS.MAC}, disabledReason = "Linux and macOS only.")
    void readAsync_Unix_AMissingFile_IsNotFound() {
        failure(NoSuchFileException.class, TrustedFile.readAsync(Path.of("/hkdfguard-missing-" + UUID.randomUUID() + ".key"), KeyFileTrust.ADMINISTRATORS_ONLY, LIMIT));
    }

    @Test
    @EnabledOnOs(value = {OS.LINUX, OS.MAC}, disabledReason = "Linux and macOS only.")
    void readAsync_Unix_AFileOnlyItsTrustedOwnerCanReplace_IsRead_AndALinkToItFollowedOnlyWhenTrusted() throws Exception {
        // A private directory in the user's home (root's, when running as root): trusted all the way
        // up when the home directory and everything above it are, which the assumption checks.
        var trust = unixTrustCurrentUser();
        var home = Path.of(System.getProperty("user.home"));
        Assumptions.assumeTrue(isPrivatePath(home, trust), "The home directory, or a directory above it, can be written by others.");

        var dir = Files.createTempDirectory(home, "hkdfguard-keys-", PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        try {
            var wrapped = wrapped();
            var path = Files.write(dir.resolve("v1.key"), wrapped);
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
            var link = Files.createSymbolicLink(dir.resolve("current.key"), Path.of("v1.key"));

            assertArrayEquals(wrapped, await(TrustedFile.readAsync(path, trust, LIMIT)));
            assertArrayEquals(wrapped, await(TrustedFile.readAsync(link, trust, LIMIT)));
            assertArrayEquals(wrapped, await(TrustedFile.readAsync(dir.resolve("../" + dir.getFileName() + "/./v1.key"), trust, LIMIT)));
            if (trust.unixUserIds().getFirst() != 0) {
                // The same file and link, owned by a user only the first trust names.
                failure(AccessDeniedException.class, TrustedFile.readAsync(link, KeyFileTrust.ADMINISTRATORS_ONLY, LIMIT));
            }
        } finally {
            deleteRecursively(dir);
        }
    }

    /** True if UnixKeyFileChecks would trust {@code directory} and every directory above it. */
    private static boolean isPrivatePath(Path directory, KeyFileTrust trust) throws IOException {
        for (var item = directory.toRealPath(); item != null; item = item.getParent()) {
            var status = UnixFiles.statusOrNull(item.toString());
            if (status == null)
                return false;
            var trustedOwner = status.ownerId() == 0 || trust.unixUserIds().contains(status.ownerId());
            var groupWritable = status.groupWritable() && !trust.unixGroupIds().contains(status.groupId());
            if (!trustedOwner || groupWritable || status.otherWritable())
                return false;
        }
        // A home directory reached through a link is resolved by the checks themselves.
        return true;
    }

    private static KeyFileTrust unixTrustCurrentUser() throws IOException {
        var probe = Path.of("target", "hkdfguard.trust.probe-" + UUID.randomUUID()).toAbsolutePath();
        Files.write(probe, new byte[0]);
        try {
            // The probe was just created by this process, so its owner and group are this
            // process's effective user and group.
            var status = UnixFiles.statusOrNull(probe.toString());
            assertNotNull(status);
            return KeyFileTrust.ADMINISTRATORS_ONLY.withUnixUserIds(status.ownerId()).withUnixGroupIds(status.groupId());
        } finally {
            Files.delete(probe);
        }
    }

    private static void deleteRecursively(Path dir) throws IOException {
        try (var paths = Files.walk(dir)) {
            for (var item : paths.sorted(java.util.Comparator.reverseOrder()).toList())
                Files.deleteIfExists(item);
        }
    }

    private static KeyFileTrust trustCurrentWindowsUser() {
        return KeyFileTrust.ADMINISTRATORS_ONLY.withWindowsPrincipals(WindowsTempDirectory.currentUserSid());
    }
}
