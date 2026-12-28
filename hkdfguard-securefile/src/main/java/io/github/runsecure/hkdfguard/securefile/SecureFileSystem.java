package io.github.runsecure.hkdfguard.securefile;

import io.github.runsecure.hkdfguard.platform.unix.UnixFiles;
import io.github.runsecure.hkdfguard.platform.windows.WindowsSecurity;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.Locale;

/** Checks a folder files are about to be written into. */
public final class SecureFileSystem {
    private SecureFileSystem() {
    }

    /**
     * Fails unless {@code folder}, which must exist, is a folder only this process's user and the
     * administrators can change, so whatever is written into it stays as written. On Linux and macOS:
     * the folder is owned by the effective user or root, writable by neither its group nor others,
     * with no access control list entry letting anyone else change it; every folder above it is held
     * to the same rule, but for a root-owned sticky one such as /tmp; and a symbolic link on the way
     * is followed only if root or the user owns it. The folder itself must not be a symbolic link. On
     * Windows: the folder and every folder above it are owned by the user, SYSTEM, Administrators or
     * TrustedInstaller; the folder grants no one else the right to change it or what is in it, or is created
     * in it; no folder above it grants anyone else the right to delete or rename what is in it, or to take control of it;
     * and none is a symbolic link, junction or other reparse point.
     *
     * @param folder the folder, absolute or relative to the working directory. On Linux and macOS it may
     *               hold no {@code ..}: after a symbolic link the system takes that as the parent of the
     *               link's target, so the folder checked need not be the one written to. Pass
     *               {@code folder.toAbsolutePath().normalize()}, and write to that same path
     * @throws NoSuchFileException           the folder, or one above it, doesn't exist
     * @throws AccessDeniedException         the folder, or one above it, could be changed by someone else,
     *                                       or it is a link or reparse point
     * @throws IOException                   the folder could not be examined
     * @throws NullPointerException          folder is null
     * @throws IllegalArgumentException      on Linux and macOS, folder holds {@code ..}
     * @throws UnsupportedOperationException macOS on an Intel processor
     */
    public static void verifyPrivateFolder(Path folder) throws IOException {
        var full = folder.toAbsolutePath().normalize();
        if (!System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows")) {
            // normalize removes ".." as text; the system resolves it after following links. (Windows removes it as text too.)
            for (var name : folder) {
                if (name.toString().equals(".."))
                    throw new IllegalArgumentException("'" + folder + "' holds '..', which the system resolves only after following symbolic links,"
                            + " so the folder checked might not be the one written to. Pass the full path, and write to that same path.");
            }
            UnixKeyFileChecks.verifyPrivateFolder(full.toString(), UnixFiles.effectiveUserId(), UnixFiles::statusOrNull, UnixFiles::readLink);
            return;
        }

        var attributes = Files.readAttributes(full, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        // isOther is how Java reports a junction, or any reparse point that isn't a symbolic link.
        if (attributes.isSymbolicLink() || attributes.isOther())
            throw new AccessDeniedException(full.toString(), null, "it is a symbolic link, junction or other reparse point, so nothing was written."
                    + " Write to the folder itself");
        if (!attributes.isDirectory())
            throw new NotDirectoryException(full.toString());

        var folders = new ArrayList<String>();
        for (var item = full; item != null; item = item.getParent())
            folders.addFirst(item.toString());
        WindowsFolderChecks.verifyPrivateFolder(folders, WindowsSecurity.currentUserSid(),
                item -> WindowsSecurity.securityDescriptorOf(WindowsFolderChecks.extendedLength(item)),
                item -> WindowsSecurity.fileAttributes(WindowsFolderChecks.extendedLength(item)), WindowsSecurity::accountName);
    }
}
