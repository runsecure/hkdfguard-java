package io.github.runsecure.hkdfguard.platform.unix;

import java.util.List;
import java.util.Objects;

/**
 * What lstat reports about one path: who owns it, its permissions, and its type - and who else its
 * access control list lets modify it.
 *
 * @param ownerId    the owning uid
 * @param groupId    the owning gid
 * @param mode       the permission bits of {@code st_mode} (the low twelve bits: set-id, sticky, and
 *                   read, write and execute for owner, group and others)
 * @param type       what kind of file it is - a symbolic link is reported as such, never followed
 * @param aclWriters the principals its ACL lets modify it beyond its permission bits; empty when it
 *                   has no ACL, or one that grants nothing more. Copied.
 * @param device     the device it is on ({@code st_dev}; on Linux the major number in the high 32
 *                   bits, the minor in the low); 0 when not known
 * @param inode      its inode number ({@code st_ino}); 0 when not known. With device, which file it
 *                   is, so a file opened afterwards can be shown to be the one checked
 * @param filesystem the filesystem it is on; {@link UnixFilesystem#LOCAL} when not read, as for a
 *                   symbolic link, which is stored in a directory that is itself checked
 */
public record UnixFileStatus(long ownerId, long groupId, int mode, UnixFileType type, List<UnixAclWriter> aclWriters, long device, long inode,
                             UnixFilesystem filesystem) {
    /** S_ISVTX: in a directory, only an entry's owner (or the directory's) may rename or remove it. */
    public static final int STICKY = 0_1000; // octal

    /** S_IWGRP: writable by the file's group. */
    public static final int GROUP_WRITE = 0_020; // octal

    /** S_IWOTH: writable by every other user. */
    public static final int OTHER_WRITE = 0_002; // octal

    /** @throws NullPointerException aclWriters or filesystem is null, or aclWriters holds a null */
    public UnixFileStatus {
        aclWriters = List.copyOf(aclWriters);
        Objects.requireNonNull(filesystem, "filesystem");
    }

    /** A status on a local filesystem. */
    public UnixFileStatus(long ownerId, long groupId, int mode, UnixFileType type, List<UnixAclWriter> aclWriters, long device, long inode) {
        this(ownerId, groupId, mode, type, aclWriters, device, inode, UnixFilesystem.LOCAL);
    }

    /** A status with no ACL writers, and no device or inode. */
    public UnixFileStatus(long ownerId, long groupId, int mode, UnixFileType type) {
        this(ownerId, groupId, mode, type, List.of());
    }

    /** A status with no device or inode. */
    public UnixFileStatus(long ownerId, long groupId, int mode, UnixFileType type, List<UnixAclWriter> aclWriters) {
        this(ownerId, groupId, mode, type, aclWriters, 0, 0);
    }

    /** The same status, with these ACL writers. */
    public UnixFileStatus withAclWriters(List<UnixAclWriter> writers) {
        return new UnixFileStatus(ownerId, groupId, mode, type, writers, device, inode, filesystem);
    }

    /** The same status, on this filesystem. */
    public UnixFileStatus withFilesystem(UnixFilesystem on) {
        return new UnixFileStatus(ownerId, groupId, mode, type, aclWriters, device, inode, on);
    }

    /**
     * Whether {@code other} is the same file, with the same owner, group, permissions and type: what
     * a file opened after its path was checked must be to be the file that was checked. False when
     * either doesn't know its device and inode.
     */
    public boolean isSameFileAs(UnixFileStatus other) {
        return inode != 0 && device == other.device && inode == other.inode && ownerId == other.ownerId && groupId == other.groupId
                && mode == other.mode && type == other.type;
    }

    /** Whether the file's group may write it. */
    public boolean groupWritable() {
        return (mode & GROUP_WRITE) != 0;
    }

    /** Whether every other user may write it. */
    public boolean otherWritable() {
        return (mode & OTHER_WRITE) != 0;
    }
}
