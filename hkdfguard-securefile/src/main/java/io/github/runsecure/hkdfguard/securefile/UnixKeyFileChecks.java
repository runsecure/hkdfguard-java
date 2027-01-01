package io.github.runsecure.hkdfguard.securefile;

import io.github.runsecure.hkdfguard.platform.unix.UnixAclWriter;
import io.github.runsecure.hkdfguard.platform.unix.UnixFileStatus;
import io.github.runsecure.hkdfguard.platform.unix.UnixFileType;
import io.github.runsecure.hkdfguard.platform.unix.UnixPathResolver;
import io.github.runsecure.hkdfguard.platform.unix.UnixPathResolver.Resolution;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;

/**
 * Decides whether a file's path on Linux or macOS can be trusted (a key file's, or any file
 * {@link TrustedFile} reads): resolves it the way the kernel would, from {@code /}, checking everything it passes through. Every directory and the file
 * itself must be owned by root or a {@link KeyFileTrust#unixUserIds()} user, must not be writable
 * by others, and may be writable by its group only if that is a {@link KeyFileTrust#unixGroupIds()}
 * group. Its access control list may let only root, trusted users and trusted groups modify it: a
 * POSIX ACL (Linux) or extended ACL (macOS) entry granting anyone else write - or, on macOS, any
 * right that changes it, or an entry whose principal maps to no uid or gid - fails it (see
 * {@link io.github.runsecure.hkdfguard.platform.unix.UnixFiles}). Each must also be on a filesystem whose
 * owners and permissions mean what they say here: not a network filesystem or a folder shared by a virtual
 * machine's host, not a macOS volume mounted with ownership ignored, and not a FUSE filesystem or macOS
 * volume that anyone but root or a trusted user mounted. A symbolic link is followed only if a trusted user owns it, and its target is then checked
 * in turn - so macOS's root-owned /etc to private/etc works, and a link anyone else made doesn't.
 * Nothing under /tmp, /var/tmp or another world-writable directory passes, sticky or not.
 * <p>
 * The path is checked before it is opened, not through the opened descriptor. That is enough:
 * nobody untrusted can write to any directory on the resolved path, or to the file, so nobody
 * untrusted can change what it resolves to between the check and the open.
 */
final class UnixKeyFileChecks {
    private UnixKeyFileChecks() {
    }

    /**
     * Resolves {@code path} with {@link UnixPathResolver}, checking each component, and returns the
     * resolved path, which contains no symbolic links.
     *
     * @param path      an absolute path
     * @param trust     who besides root is trusted
     * @param getStatus lstat-style status of a path
     * @param readLink  a symbolic link's stored target
     * @return the resolved path
     * @throws NoSuchFileException      nothing is at the path, or a directory on it is missing
     * @throws AccessDeniedException    a component is not trusted, or the path isn't a regular file
     * @throws IOException              a component could not be examined
     * @throws IllegalArgumentException the path is not absolute
     */
    static String resolveTrusted(String path, KeyFileTrust trust, UnixPathResolver.StatusReader getStatus,
                                 UnixPathResolver.LinkReader readLink) throws IOException {
        var resolution = UnixPathResolver.resolve(path, getStatus, readLink, status -> whyFileUntrusted(status, trust) == null,
                uid -> isTrustedUser(uid, trust));

        return switch (resolution) {
            case Resolution.Resolved(var resolved, var type) -> {
                if (type != UnixFileType.REGULAR_FILE)
                    throw untrusted(path, "it resolves to '" + resolved + "', which is not a regular file");
                yield resolved;
            }
            case Resolution.RootUnreadable() -> throw new AccessDeniedException(path, null, "'/' could not be examined.");
            case Resolution.Missing(var component) ->
                    throw new NoSuchFileException(path, null, "'" + path + "' was not found ('" + component + "' does not exist).");
            case Resolution.NotADirectory(var component) ->
                    throw new NoSuchFileException(path, null, "'" + path + "' runs through '" + component + "', which is not a directory.");
            case Resolution.UntrustedComponent(var component, var status) ->
                    throw untrusted(path, "'" + component + "' " + whyFileUntrusted(status, trust));
            case Resolution.UntrustedLink(var component, var status) -> throw untrusted(path, "'" + component
                    + "' is a symbolic link owned by uid " + status.ownerId() + ", and only links owned by root or a trusted user are followed");
            case Resolution.TooManyLinks() -> throw untrusted(path, "it follows more than " + UnixPathResolver.MAX_SYMBOLIC_LINKS + " symbolic links");
            case Resolution.UnreadableLink(var component) -> throw untrusted(path, "'" + component + "' could not be read as a symbolic link");
        };
    }

    /**
     * Fails unless the folder at {@code path} is one only {@code effectiveUserId} and root can
     * change: owned by one of them, writable by neither its group nor others, with no access control
     * list entry letting anyone else modify it, and not a symbolic link, since the files would go
     * wherever it points. Every folder above it is held to the same rule, but for a root-owned sticky
     * one (/tmp), where nobody else can rename or remove what the user owns; and a symbolic link on
     * the way is followed only if one of them owns it. Nobody else can then swap the folder, or one
     * above it, between this check and the writes that follow it. The filesystem's kind isn't checked, as
     * {@link #resolveTrusted} checks it: what is written is ciphertext, which a reader checks again.
     *
     * @param forCreating the folder is only where another will be made: held to the rule for one above,
     *                    so it may be a root-owned sticky one, or a link one of them owns
     * @throws NoSuchFileException   nothing is at the path, or a directory on it is missing
     * @throws AccessDeniedException the folder, or one above it, could be changed by someone else
     * @throws IOException           a component could not be examined
     */
    static void verifyPrivateFolder(String path, boolean forCreating, long effectiveUserId, UnixPathResolver.StatusReader getStatus,
                                    UnixPathResolver.LinkReader readLink) throws IOException {
        var trust = KeyFileTrust.ADMINISTRATORS_ONLY.withUnixUserIds(effectiveUserId);
        var named = getStatus.statusOrNull(path);
        if (!forCreating && named != null && named.type() == UnixFileType.SYMBOLIC_LINK)
            throw notPrivate(path, "it is a symbolic link; write to the folder itself");

        var resolution = UnixPathResolver.resolve(path, getStatus, readLink, status -> isSharedSticky(status) || whyUntrusted(status, trust) == null,
                uid -> isTrustedUser(uid, trust));
        switch (resolution) {
            case Resolution.Resolved(var resolved, var type) -> {
                if (type != UnixFileType.DIRECTORY)
                    throw notPrivate(path, "'" + resolved + "' is not a folder");
                if (forCreating)
                    return;
                // The folder itself has no sticky allowance: it is where the files go.
                var status = getStatus.statusOrNull(resolved);
                if (status == null)
                    throw new NoSuchFileException(path);
                var why = whyUntrusted(status, trust);
                if (why != null)
                    throw notPrivate(path, "'" + resolved + "' " + why);
            }
            case Resolution.RootUnreadable() -> throw new AccessDeniedException(path, null, "'/' could not be examined.");
            case Resolution.Missing(var component) ->
                    throw new NoSuchFileException(path, null, "'" + path + "' was not found ('" + component + "' does not exist).");
            case Resolution.NotADirectory(var component) ->
                    throw new NoSuchFileException(path, null, "'" + path + "' runs through '" + component + "', which is not a directory.");
            case Resolution.UntrustedComponent(var component, var status) -> throw notPrivate(path, "'" + component + "' " + whyUntrusted(status, trust));
            case Resolution.UntrustedLink(var component, var status) -> throw notPrivate(path, "'" + component
                    + "' is a symbolic link owned by uid " + status.ownerId() + ", and only links owned by root or this user are followed");
            case Resolution.TooManyLinks() -> throw notPrivate(path, "it follows more than " + UnixPathResolver.MAX_SYMBOLIC_LINKS + " symbolic links");
            case Resolution.UnreadableLink(var component) -> throw notPrivate(path, "'" + component + "' could not be read as a symbolic link");
        }
    }

    private static boolean isSharedSticky(UnixFileStatus status) {
        return status.type() == UnixFileType.DIRECTORY && status.ownerId() == 0 && (status.mode() & UnixFileStatus.STICKY) != 0;
    }

    private static AccessDeniedException notPrivate(String path, String why) {
        return new AccessDeniedException(path, null, "it isn't a folder only this user can change, so nothing was written: " + why);
    }

    // Why a directory or the file may not be on a trusted file's path, or null if it may.
    private static String whyFileUntrusted(UnixFileStatus status, KeyFileTrust trust) {
        // First: on these, the owner and permissions checked next aren't what decides who can write.
        var filesystem = status.filesystem();
        var why = switch (filesystem.kind()) {
            case LOCAL -> null;
            case NETWORK -> "is on a network or host-shared filesystem (" + filesystem.name()
                    + "), where another machine decides who may write a file, whatever owner and mode it shows here";
            case OWNERS_IGNORED -> "is on a volume (" + filesystem.name()
                    + ") mounted with ownership ignored, where whoever asks is treated as each file's owner";
            case USER_MOUNTED -> filesystem.mountedBy() != null && isTrustedUser(filesystem.mountedBy(), trust) ? null
                    : "is on a filesystem (" + filesystem.name() + ") mounted by "
                            + (filesystem.mountedBy() == null ? "an unknown account" : "uid " + filesystem.mountedBy())
                            + ", not root or a trusted user, and whoever mounts one decides the owners and modes it shows";
        };
        return why != null ? why : whyUntrusted(status, trust);
    }

    // Why its owner, permissions or access control list let someone else change it, or null if they don't.
    private static String whyUntrusted(UnixFileStatus status, KeyFileTrust trust) {
        if (!isTrustedUser(status.ownerId(), trust))
            return "is owned by uid " + status.ownerId() + ", not root or a trusted user";

        if (status.otherWritable())
            return "is writable by every user";

        if (status.groupWritable() && !trust.unixGroupIds().contains(status.groupId()))
            return "is writable by group " + status.groupId() + ", which is not a trusted group";

        for (var writer : status.aclWriters()) {
            if (!isTrustedAclWriter(writer, trust))
                return "has an access control list that lets " + writer + " modify it, which is not trusted";
        }

        return null;
    }

    private static boolean isTrustedAclWriter(UnixAclWriter writer, KeyFileTrust trust) {
        return switch (writer.kind()) {
            case USER -> isTrustedUser(writer.id(), trust);
            // As for the owning group: trusted only when named, root's group included.
            case GROUP -> trust.unixGroupIds().contains(writer.id());
            case UNKNOWN -> false;
        };
    }

    private static boolean isTrustedUser(long uid, KeyFileTrust trust) {
        return uid == 0 || trust.unixUserIds().contains(uid);
    }

    private static AccessDeniedException untrusted(String path, String why) {
        return new AccessDeniedException(path, null, "'" + path + "' is not trusted: " + why
                + ". Keep it where only root (or a trusted deployer, see KeyFileTrust) can write, all the way up from /.");
    }
}
