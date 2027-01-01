package io.github.runsecure.hkdfguard.securefile;

import io.github.runsecure.hkdfguard.platform.windows.WindowsAccessRules;
import io.github.runsecure.hkdfguard.platform.windows.WindowsSecurity;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import java.util.function.ToIntFunction;

/**
 * Decides whether a folder on Windows is one only this process's user and the administrators can
 * change: the folder a writer puts its files in.
 * <ul>
 * <li>The folder, and every folder above it, is owned by SYSTEM, Administrators, TrustedInstaller or
 * the user.</li>
 * <li>The folder grants no one else any right to create, change or delete what is in it, to delete or
 * rename it, or to change its attributes (enough to turn an empty folder into a junction),
 * permissions or owner; nor any of those rights on what is created in it, through an inherit-only
 * entry, since each file written there would take it.</li>
 * <li>A folder above it grants no one else the right to delete or rename it or what is in it, or to
 * change its permissions or owner. Creating new entries there is allowed: it can't affect a folder
 * that already exists. On the drive root, Delete is ignored, since a root can't be deleted or renamed
 * and a data drive's grants it to Authenticated Users.</li>
 * <li>None of them, the drive root aside, is a symbolic link, junction or other reparse point.</li>
 * </ul>
 * They are checked from the root down, so once one has passed, no one else can swap what is below it
 * for another, during the check or the writes that follow it, which are by path.
 */
final class WindowsFolderChecks {
    // OWNER RIGHTS: whoever owns the folder, which is one of the trusted. Python's mkdir(0o700) grants it, say.
    private static final String OWNER_RIGHTS = "S-1-3-4";

    // CREATOR OWNER: in an inherit-only entry, replaced by whoever creates the file, the user writing. (CREATOR
    // GROUP becomes that user's primary group, which can be every user of a domain, so it isn't trusted.)
    private static final String CREATOR_OWNER = "S-1-3-0";

    // From here CreateDirectoryW, and past 260 every call, needs a path in its extended-length form.
    private static final int LONG_PATH = 248;

    private static final String OWNERS = "this user, SYSTEM, Administrators or TrustedInstaller";

    private WindowsFolderChecks() {
    }

    /** Reads a folder's owner and access control list. */
    @FunctionalInterface
    interface SecurityReader {
        WindowsSecurity.SecurityDescriptorInfo read(String folder) throws IOException;
    }

    /**
     * @param folders       the drive root, then each folder down to the one to write into
     * @param forCreating   the last folder is only where another will be made: held to the rules for one
     *                      above the folder written into
     * @param user          the SID of the user writing
     * @param getAttributes a folder's own GetFileAttributesW value
     * @param accountName   the account a SID string maps to, or null
     * @throws AccessDeniedException someone else could change the folder, or swap it for another
     * @throws IOException           a folder could not be examined
     */
    static void verifyPrivateFolder(List<String> folders, boolean forCreating, String user, SecurityReader getSecurity,
                                    ToIntFunction<String> getAttributes, Function<String, String> accountName) throws IOException {
        var trusted = new ArrayList<>(WindowsAccessRules.ALWAYS_TRUSTED);
        trusted.add(user);
        trusted.add(OWNER_RIGHTS);

        var path = folders.getLast();
        WindowsSecurity.SecurityDescriptorInfo security = null;
        for (var i = 0; i < folders.size(); i++) {
            var folder = folders.get(i);
            // Permissions first: they are read through a link, so a link put there afterwards is seen.
            security = getSecurity.read(folder);
            if (i > 0 && (getAttributes.applyAsInt(folder) & WindowsSecurity.FILE_ATTRIBUTE_REPARSE_POINT) != 0)
                throw refused(path, "'" + folder + "' is a symbolic link, junction or other reparse point; write to the real folder");

            var guarded = i == folders.size() - 1 && !forCreating ? WindowsAccessRules.GUARDED_RIGHTS
                    : i == 0 ? WindowsAccessRules.GUARDED_ROOT_RIGHTS : WindowsAccessRules.GUARDED_PARENT_RIGHTS;
            var violation = WindowsAccessRules.findViolation(security, guarded, trusted);
            if (violation != null)
                throw refused(path, WindowsKeyFileChecks.describe(violation, folder, OWNERS, accountName));
        }

        if (forCreating)
            return;
        trusted.add(CREATOR_OWNER);
        var violation = WindowsAccessRules.findViolation(onlyInherited(security), WindowsAccessRules.GUARDED_RIGHTS, trusted);
        if (violation != null)
            throw refused(path, WindowsKeyFileChecks.describe(violation, path, OWNERS, accountName) + ", on what is created in it");
    }

    /** A folder's inherit-only entries alone, as they apply to what is created in it. */
    private static WindowsSecurity.SecurityDescriptorInfo onlyInherited(WindowsSecurity.SecurityDescriptorInfo security) {
        return new WindowsSecurity.SecurityDescriptorInfo(security.ownerSid(), security.grantsEveryoneFull(), security.aces().stream()
                .filter(ace -> (ace.flags() & WindowsSecurity.INHERIT_ONLY_ACE) != 0)
                .map(ace -> new WindowsSecurity.Ace(ace.type(), ace.flags() & ~WindowsSecurity.INHERIT_ONLY_ACE, ace.mask(), ace.sid()))
                .toList());
    }

    /** A long path (absolute and normalized) in its extended-length form; a shorter one, or one already in it, as it is. */
    static String extendedLength(String path) {
        if (path.length() < LONG_PATH || path.startsWith("\\\\?\\") || path.startsWith("\\\\.\\"))
            return path;
        return path.startsWith("\\\\") ? "\\\\?\\UNC\\" + path.substring(2) : "\\\\?\\" + path;
    }

    private static AccessDeniedException refused(String path, String why) {
        return new AccessDeniedException(path, null, "it isn't a folder only this user and administrators can change, so nothing was written: " + why
                + ". Remove that access, with inherited permissions if it comes from them, or write to a folder under this user's profile");
    }
}
