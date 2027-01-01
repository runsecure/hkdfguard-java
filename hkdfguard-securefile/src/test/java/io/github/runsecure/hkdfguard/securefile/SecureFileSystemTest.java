package io.github.runsecure.hkdfguard.securefile;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.AccessDeniedException;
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

    @Test
    void createPrivateFolder_MakesEveryMissingFolder_AndAcceptsAnExistingOne(@TempDir Path temp) throws IOException {
        var folder = temp.resolve("a").resolve("b").resolve("c");

        SecureFileSystem.createPrivateFolder(folder);
        SecureFileSystem.createPrivateFolder(folder);

        assertTrue(Files.isDirectory(folder));
        SecureFileSystem.verifyPrivateFolder(folder);
    }

    // Refused before anything is made there, not after.
    @Test
    @DisabledOnOs(OS.WINDOWS)
    void createPrivateFolder_UnderAFolderOthersCanWrite_CreatesNothing(@TempDir Path temp) throws IOException {
        var shared = Files.createDirectory(temp.resolve("shared"));
        Files.setPosixFilePermissions(shared, PosixFilePermissions.fromString("rwxrwxrwx"));
        // A link somebody planted there, to a folder of this user's: nothing may be made where it points.
        var target = Files.createDirectory(temp.resolve("target"));
        Files.createSymbolicLink(shared.resolve("planted"), target);

        for (var folder : new Path[] {shared.resolve("new/out"), shared.resolve("planted/out")})
            assertThrows(AccessDeniedException.class, () -> SecureFileSystem.createPrivateFolder(folder), folder.toString());

        try (var made = Files.list(shared); var written = Files.list(target)) {
            assertEquals(1, made.count());
            assertEquals(0, written.count());
        }
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    void createPrivateFolder_AtALink_IsRefused(@TempDir Path temp) throws IOException {
        Files.createSymbolicLink(temp.resolve("dangling"), temp.resolve("nowhere"));
        Files.createSymbolicLink(temp.resolve("link"), Files.createDirectory(temp.resolve("real")));

        assertThrows(AccessDeniedException.class, () -> SecureFileSystem.createPrivateFolder(temp.resolve("dangling")));
        assertThrows(AccessDeniedException.class, () -> SecureFileSystem.createPrivateFolder(temp.resolve("link")));
        assertFalse(Files.exists(temp.resolve("nowhere")));
        assertThrows(IllegalArgumentException.class, () -> SecureFileSystem.createPrivateFolder(temp.resolve("real/../out")));
    }
}
