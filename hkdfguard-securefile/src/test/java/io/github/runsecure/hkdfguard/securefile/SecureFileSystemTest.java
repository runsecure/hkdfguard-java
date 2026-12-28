package io.github.runsecure.hkdfguard.securefile;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

class SecureFileSystemTest {
    // <folder>/link/../out is <folder>/out as text, but the link's target's sibling to the system.
    @Test
    @DisabledOnOs(value = OS.WINDOWS, disabledReason = "Windows itself removes .. as text")
    void verifyPrivateFolder_RefusesDotDot(@TempDir Path folder) throws IOException {
        var ownerOnly = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------"));
        for (var name : new String[] {"out", "..out"}) {
            var plain = Files.createDirectory(folder.resolve(name), ownerOnly);
            assertDoesNotThrow(() -> SecureFileSystem.verifyPrivateFolder(plain));
        }
        Files.createSymbolicLink(folder.resolve("link"), Path.of("/usr/bin"));

        for (var path : new Path[] {folder.resolve("link/../out"), folder.resolve("out/.."), Path.of(".."), Path.of("../out")}) {
            var ex = assertThrows(IllegalArgumentException.class, () -> SecureFileSystem.verifyPrivateFolder(path));
            assertTrue(ex.getMessage().contains("holds '..'"), ex.getMessage());
        }
    }
}
