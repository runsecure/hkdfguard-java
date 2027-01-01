package io.github.runsecure.hkdfguard.securefile;

import io.github.runsecure.hkdfguard.platform.unix.UnixFiles;
import io.github.runsecure.hkdfguard.platform.windows.WindowsSecurity;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Locale;

/** Checks, or makes, a folder files are about to be written into. */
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
        verify(fullPath(folder), false);
    }

    /**
     * Creates {@code folder}, and any folder above it that is missing, then checks it as
     * {@link #verifyPrivateFolder} does; one that exists is only checked. What is there already is checked
     * before anything is created in it: the lowest existing folder, and every one above it, must be one
     * nobody else could swap for another or plant a link in, so that a refusal leaves nothing behind and
     * nothing is made where somebody else's link points. Each new folder is checked before the next is made
     * inside it.
     * <p>
     * On Linux and macOS a new folder's permissions are 0755 less what the umask takes away; on Windows it
     * inherits those of the folder it is in.
     *
     * @param folder as for {@link #verifyPrivateFolder}
     * @throws AccessDeniedException as {@link #verifyPrivateFolder}, for the folder or an existing one above it
     * @throws IOException           a folder could not be examined or created
     * @throws NullPointerException     folder is null
     * @throws IllegalArgumentException on Linux and macOS, folder holds {@code ..}
     */
    public static void createPrivateFolder(Path folder) throws IOException {
        var full = fullPath(folder);
        var missing = new ArrayDeque<Path>();
        var existing = full;
        // A link counts as there whatever it points to: the check decides about it, not what creating does.
        while (!Files.exists(existing, LinkOption.NOFOLLOW_LINKS)) {
            missing.push(existing);
            existing = existing.getParent();
            if (existing == null)
                throw new NoSuchFileException(full.toString());
        }

        if (!missing.isEmpty())
            verify(existing, true);
        // Asked for as 0755, which the umask can only narrow: one that leaves the group's write permission
        // (002) would otherwise have the check refuse the folder just created.
        // Others may list it by design (S2612): an application under another account reads what is written
        // here, which is encrypted. Only who may write matters, and that is the owner alone.
        @SuppressWarnings("java:S2612")
        var asked = full.getFileSystem().supportedFileAttributeViews().contains("posix")
                ? new FileAttribute<?>[] {PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwxr-xr-x"))}
                : new FileAttribute<?>[0];
        for (var item : missing) {
            try {
                Files.createDirectory(item, asked);
            } catch (FileAlreadyExistsException e) {
                // Made in the meantime, perhaps by another run of this user's: checked like any other.
            }
            verify(item, false);
        }
        if (missing.isEmpty())
            verify(full, false);
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows");
    }

    private static Path fullPath(Path folder) {
        if (!isWindows()) {
            // normalize removes ".." as text; the system resolves it after following links. (Windows removes it as text too.)
            for (var name : folder) {
                if (name.toString().equals(".."))
                    throw new IllegalArgumentException("'" + folder + "' holds '..', which the system resolves only after following symbolic links,"
                            + " so the folder checked might not be the one written to. Pass the full path, and write to that same path.");
            }
        }
        return folder.toAbsolutePath().normalize();
    }

    // forCreating: full is only where a new folder will be made, so it is held to the rules for a folder
    // above the one written into, which others may create in (/tmp, a Windows drive's root).
    private static void verify(Path full, boolean forCreating) throws IOException {
        if (!isWindows()) {
            UnixKeyFileChecks.verifyPrivateFolder(full.toString(), forCreating, UnixFiles.effectiveUserId(), UnixFiles::statusOrNull,
                    UnixFiles::readLink);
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
        WindowsFolderChecks.verifyPrivateFolder(folders, forCreating, WindowsSecurity.currentUserSid(),
                item -> WindowsSecurity.securityDescriptorOf(WindowsFolderChecks.extendedLength(item)),
                item -> WindowsSecurity.fileAttributes(WindowsFolderChecks.extendedLength(item)), WindowsSecurity::accountName);
    }
}
