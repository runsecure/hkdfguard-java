package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import io.github.runsecure.hkdfguard.testsupport.PrivateTempFiles;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.UUID;
import org.junit.jupiter.api.Assumptions;

/**
 * Folders for key files the native library 0.9.4 or later opens. Each platform's library reads key
 * files only beneath its policy's key file roots (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS, -40, otherwise),
 * so a plain temporary folder won't do (hkdfguard-dotnet's TestDirectories, which this follows):
 * <ul>
 * <li>macOS: by default /Library/Application Support/HkdfGuard/keys, which only root may write in,
 * and, in development mode (no policy installed), the account's ~/.hkdfguard. The folders are
 * private (0700) ones inside ~/.hkdfguard/java-tests, created on first use, as the other ports use
 * ~/.hkdfguard/&lt;port&gt;-tests. A Mac with a policy installed must list ~/.hkdfguard in
 * KeyFileRoots, or these tests fail with FILE_OUTSIDE_ROOTS.</li>
 * <li>Linux: by default /etc/hkdfguard/keys and /var/lib/hkdfguard/keys. The folders go inside
 * /var/lib/hkdfguard/keys/&lt;user&gt;-tests, which scripts/provision-linux-test-key.sh creates, owned by
 * the test account; the calling test is skipped when it is missing.</li>
 * <li>Windows: by default %SystemDrive%\HkdfGuardKeys. The folders go inside
 * %SystemDrive%\HkdfGuardKeys\&lt;user&gt;-tests, which scripts/provision-windows-test-key.ps1 creates;
 * the calling test is skipped when it is missing. Unlike .NET's helper this one does not read a
 * KeyRootPaths policy value: a host that moves the root must create the folder under the default
 * root too, or the tests are skipped.</li>
 * </ul>
 */
public final class NativeKeyFileDirectories {
    /**
     * Set to 1 where the installed library enforces key file roots, to run the test that a key file
     * outside them is refused. Opt-in, because the library's answer can't tell a build without roots
     * from a broken one: deciding from it would turn a regression into a skip.
     */
    public static final String KEY_FILE_ROOTS_VARIABLE = "HKDFGUARD_TEST_KEY_FILE_ROOTS";

    /** The folder under ~/.hkdfguard (macOS) that holds these tests' key file folders. */
    public static final String MAC_OS_TEST_FOLDER = "java-tests";

    /** A default key file root of the Linux library, which its packages create. */
    public static final String LINUX_KEY_ROOT = "/var/lib/hkdfguard/keys";

    /** The Windows library's default key file root's name, on the system drive. */
    public static final String WINDOWS_KEY_ROOT_NAME = "HkdfGuardKeys";

    private static final String PRIVATE = "rwx------";

    private NativeKeyFileDirectories() {
    }

    /** The folder this platform's test key file folders go in. */
    public static Path testRoot() {
        var user = System.getProperty("user.name", "");
        if (NativeTestEnvironment.isLinux())
            return Path.of(LINUX_KEY_ROOT, user + "-tests");
        if (NativeTestEnvironment.isWindows()) {
            var drive = System.getenv("SystemDrive");
            return Path.of((drive == null || drive.isEmpty() ? "C:" : drive) + "\\", WINDOWS_KEY_ROOT_NAME, user + "-tests");
        }
        return Path.of(System.getProperty("user.home", ""), ".hkdfguard", MAC_OS_TEST_FOLDER);
    }

    /** Why a test that needs {@link #create} can't run here, or null when it can. Never non-null on macOS. */
    public static String skipReason() {
        if (NativeTestEnvironment.isLinux() && !Files.isDirectory(testRoot()))
            return "'" + testRoot() + "' does not exist: the Linux library reads key files only beneath its key file roots (by default "
                    + LINUX_KEY_ROOT + "); run scripts/provision-linux-test-key.sh as the account that runs the tests.";
        if (NativeTestEnvironment.isWindows() && !Files.isDirectory(testRoot()))
            return "'" + testRoot() + "' does not exist: the Windows library reads key files only beneath its key file roots (by default "
                    + "%SystemDrive%\\" + WINDOWS_KEY_ROOT_NAME + "), and only an administrator can make a folder there; run "
                    + "scripts/provision-windows-test-key.ps1 from an elevated PowerShell, as the account that runs the tests.";
        return null;
    }

    /** Skips the calling test unless {@link #create} can be used here. */
    public static void assumeUsable() {
        var reason = skipReason();
        Assumptions.assumeTrue(reason == null, reason);
    }

    /**
     * A new, empty folder the native library reads key files from on this platform: private (0700)
     * on Linux and macOS, whatever the umask. Delete it with {@link NativeTestEnvironment#deleteRecursively}.
     *
     * @throws IllegalStateException {@link #skipReason} is not null: gate the test on {@link #assumeUsable}
     */
    public static Path create(String prefix) throws IOException {
        var reason = skipReason();
        if (reason != null)
            throw new IllegalStateException("No folder for key files: " + reason);

        var root = testRoot();
        if (NativeTestEnvironment.isMacOs())
            createPrivateLevels(root);

        var path = root.resolve(prefix + UUID.randomUUID().toString().replace("-", ""));
        if (NativeTestEnvironment.isWindows())
            return Files.createDirectory(path);
        Files.createDirectory(path, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(PRIVATE)));
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(PRIVATE));
        return path;
    }

    /**
     * A new, empty, trusted folder beneath no default key file root: a key file in it is refused with
     * FILE_OUTSIDE_ROOTS by a library that enforces roots. On Linux one of
     * {@link NativeTestEnvironment#createTempDirectory}'s private folders; elsewhere a private
     * temporary folder, by its real path.
     */
    public static Path createOutsideRoots(String prefix) throws IOException {
        if (NativeTestEnvironment.isLinux())
            return NativeTestEnvironment.createTempDirectory(prefix);
        return PrivateTempFiles.createDirectory(prefix).toRealPath();
    }

    // ~/.hkdfguard and ~/.hkdfguard/java-tests, each made 0700 if missing: the library refuses a key
    // file with a group- or other-writable folder above it.
    private static void createPrivateLevels(Path root) throws IOException {
        for (var level : new Path[] {root.getParent(), root}) {
            if (!Files.isDirectory(level)) {
                try {
                    Files.createDirectory(level, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(PRIVATE)));
                } catch (java.nio.file.FileAlreadyExistsException raced) {
                    // Another test made it first.
                }
            }
        }
    }
}
