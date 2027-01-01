package io.github.runsecure.hkdfguard.nativelib;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.nativelib.interop.HkdfGuardNative;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeKeyFileDirectories;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeTestEnvironment;
import io.github.runsecure.hkdfguard.testsupport.PrivateTempFiles;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Assumptions;

/**
 * The installed native library and its hkdfguard command, for the integration tests: key files made
 * from a fresh wrapped DEK, or from a given DEK through hkdfguard wrap --dek-stdin, as a pipeline
 * delivers one (hkdfguard-dotnet's NativeHost).
 */
final class NativeHost {
    private NativeHost() {
    }

    /**
     * The provisioned test service, skipping the calling test when there is none, or when this
     * platform's key file folder is missing ({@link NativeKeyFileDirectories#skipReason}).
     */
    static String assumeKeyFiles() {
        var service = NativeTestEnvironment.assumeService();
        NativeKeyFileDirectories.assumeUsable();
        return service;
    }

    /** The hkdfguard command installed with the library, or null if it can't be found. */
    static String tool() {
        if (NativeTestEnvironment.isLinux())
            return Files.isRegularFile(Path.of(NativeTestEnvironment.LINUX_CLI)) ? NativeTestEnvironment.LINUX_CLI : null;
        if (NativeTestEnvironment.isMacOs())
            return NativeTestEnvironment.macOsProvisioningTool();
        if (NativeTestEnvironment.isWindows()) {
            var programFiles = System.getenv("ProgramFiles");
            if (programFiles == null)
                return null;
            var tool = Path.of(programFiles, "HkdfGuard", "v1", "hkdfguard.exe");
            return Files.isRegularFile(tool) ? tool.toString() : null;
        }
        return null;
    }

    /** Skips the calling test when the hkdfguard command isn't installed beside the library. */
    static String assumeTool() {
        var tool = tool();
        Assumptions.assumeTrue(tool != null, "The hkdfguard command was not found beside the installed native library.");
        return tool;
    }

    /** A fresh DEK, wrapped under the service's KEK. */
    static byte[] newPayload(String service) {
        var payload = new byte[HkdfGuardNative.WRAPPED_MAX_LENGTH];
        var result = HkdfGuardNative.generateAndWrapDek(service, payload);
        assertEquals(NativeStatus.OK, result.status(), () -> "generate_and_wrap_dek: " + HkdfGuardNative.describe(result.status()));
        return Arrays.copyOf(payload, result.written());
    }

    /** A key file holding a DEK the library generates, written as hkdfguard wrap writes one. */
    static Path newKeyFile(Path directory, String service) throws IOException {
        return NativeTestEnvironment.writeKeyFile(directory.resolve(UUID.randomUUID().toString().replace("-", "") + ".key"), newPayload(service));
    }

    /** Delivers {@code dek} into a new key file with hkdfguard wrap --dek-stdin, as a pipeline does. */
    static Path wrap(Path directory, String service, byte[] dek) throws Exception {
        var base64 = Base64.getEncoder().encode(dek);
        try {
            return wrap(directory, service, stdin -> stdin.write(base64));
        } finally {
            Arrays.fill(base64, (byte) 0);
        }
    }

    /** What writes a DEK to hkdfguard wrap's standard input. */
    interface DekWriter {
        void write(OutputStream stdin) throws Exception;
    }

    /**
     * Runs hkdfguard wrap --dek-stdin into a new key file, with {@code writeDek} writing its standard
     * input - a pipeline protector's writeDekAsync, for one. A non-zero exit fails the test.
     */
    static Path wrap(Path directory, String service, DekWriter writeDek) throws Exception {
        var tool = assumeTool();
        var path = directory.resolve(UUID.randomUUID().toString().replace("-", "") + ".key");
        var output = PrivateTempFiles.createFile("hkdfguard-wrap-", ".out");
        try {
            var process = new ProcessBuilder(List.of(tool, "wrap", "--key-file-path", path.toString(), "--service-name", service, "--dek-stdin"))
                    .redirectErrorStream(true)
                    .redirectOutput(output.toFile())
                    .start();
            try (var stdin = process.getOutputStream()) {
                writeDek.write(stdin);
            }
            if (!process.waitFor(60, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new IllegalStateException("hkdfguard wrap did not exit within 60 seconds.");
            }
            assertEquals(0, process.exitValue(), () -> "hkdfguard wrap failed: " + read(output));
            assertTrue(Files.isRegularFile(path));
            return path;
        } finally {
            Files.deleteIfExists(output);
        }
    }

    /**
     * Protects {@code secret} into a new protected-secret file with hkdfguard protect --secret-stdin,
     * as a deployment does, and returns the file's path. Linux only. A non-zero exit fails the test.
     */
    static Path protect(Path directory, String service, String secretName, String secret) throws Exception {
        var tool = assumeTool();
        var path = directory.resolve(UUID.randomUUID().toString().replace("-", "") + ".secret");
        var output = PrivateTempFiles.createFile("hkdfguard-protect-", ".out");
        try {
            var process = new ProcessBuilder(List.of(tool, "protect", "--service-name", service, "--secret-name", secretName, "--secret-stdin",
                    "--key-file-path", path.toString()))
                    .redirectErrorStream(true)
                    .redirectOutput(output.toFile())
                    .start();
            try (var stdin = process.getOutputStream()) {
                stdin.write(secret.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
            if (!process.waitFor(60, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                throw new IllegalStateException("hkdfguard protect did not exit within 60 seconds.");
            }
            assertEquals(0, process.exitValue(), () -> "hkdfguard protect failed: " + read(output));
            assertTrue(Files.isRegularFile(path));
            return path;
        } finally {
            Files.deleteIfExists(output);
        }
    }

    private static String read(Path output) {
        try {
            return Files.readString(output);
        } catch (IOException e) {
            return "(output unreadable: " + e + ")";
        }
    }

    /**
     * A key file in the layout hkdfguard wrote before 0.9.4 added dek_created_at: the same payload
     * with those 8 bytes taken out. They sit at offset 77 on macOS (after the 32-byte fingerprint,
     * suite byte, 32-byte salt and 12-byte nonce), at 40 on Windows (after the version, provider type,
     * reserved, key id and 32-byte salt), and at 48 + key_id_len on Linux.
     */
    static Path newPre094KeyFile(Path directory, String service) throws IOException {
        var payload = newPayload(service);
        int createdAt;
        if (NativeTestEnvironment.isMacOs())
            createdAt = 32 + 1 + 32 + 12;
        else if (NativeTestEnvironment.isWindows())
            createdAt = 1 + 1 + 2 + 4 + 32;
        else
            createdAt = 48 + Short.toUnsignedInt(ByteBuffer.wrap(payload, 2, 2).order(java.nio.ByteOrder.LITTLE_ENDIAN).getShort());

        var old = new byte[payload.length - 8];
        System.arraycopy(payload, 0, old, 0, createdAt);
        System.arraycopy(payload, createdAt + 8, old, createdAt, payload.length - createdAt - 8);
        return NativeTestEnvironment.writeKeyFile(directory.resolve(UUID.randomUUID().toString().replace("-", "") + ".key"), old);
    }
}
