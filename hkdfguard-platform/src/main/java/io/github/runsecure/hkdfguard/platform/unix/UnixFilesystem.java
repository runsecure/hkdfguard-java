package io.github.runsecure.hkdfguard.platform.unix;

import java.util.Map;
import java.util.function.Supplier;

/**
 * The filesystem a path is on: statfs's answer, reduced to whether the owners and permissions it
 * shows can be relied on.
 *
 * @param kind      how far they can be
 * @param name      its type, for messages, such as "nfs"; empty for a local one
 * @param mountedBy for {@link Kind#USER_MOUNTED}, the uid that mounted it, or null if that couldn't be found
 */
public record UnixFilesystem(Kind kind, String name, Long mountedBy) {
    /** How far a filesystem's owners and permissions can be relied on. */
    public enum Kind {
        /** This machine's kernel stores and enforces every owner and mode. */
        LOCAL,
        /**
         * Another machine (a file server, or a virtual machine's host) holds the files, and decides who
         * may write them whatever lstat reports here.
         */
        NETWORK,
        /** A macOS volume mounted with ownership ignored, where whoever asks is treated as each file's owner. */
        OWNERS_IGNORED,
        /**
         * A FUSE filesystem, whose daemon makes up every owner, mode and file, or a macOS volume an
         * ordinary user mounted, such as a disk image.
         */
        USER_MOUNTED
    }

    /** A filesystem whose owners and permissions can be relied on. */
    public static final UnixFilesystem LOCAL = new UnixFilesystem(Kind.LOCAL, "", null);

    // FUSE_SUPER_MAGIC (linux/magic.h): f_type for every FUSE filesystem, and for virtiofs.
    static final int FUSE_MAGIC = 0x65735546;

    // The f_type (linux/magic.h, and the out-of-tree drivers' own) of filesystems whose files another
    // machine holds. Docker Desktop's bind mounts ("fakeowner", 0x6a656a63) are left out on purpose,
    // as in the Node port: that is how a developer mounts files into a container.
    private static final Map<Integer, String> LINUX_NETWORK = Map.ofEntries(Map.entry(0x6969, "nfs"), Map.entry(0x517b, "smb"),
            Map.entry(0xff534d42, "cifs"), Map.entry(0xfe534d42, "smb2"), Map.entry(0x01021997, "9p"), Map.entry(0x00c36400, "ceph"),
            Map.entry(0x5346414f, "afs"), Map.entry(0x6b414653, "afs"), Map.entry(0x73757245, "coda"), Map.entry(0x564c, "ncp"),
            Map.entry(0x0bd00bd0, "lustre"), Map.entry(0x47504653, "gpfs"), Map.entry(0x786f4256, "vboxsf"), Map.entry(0xbacbacbc, "vmhgfs"),
            Map.entry(0x7c7c6673, "prl_fs"), Map.entry(0x19830326, "beegfs"), Map.entry(0x7461636f, "ocfs2"), Map.entry(0x01161970, "gfs2"),
            Map.entry(0x20030528, "orangefs"), Map.entry(0xaad7aaea, "panfs"), Map.entry(0xbeefdead, "snfs"), Map.entry(0x61636673, "acfs"),
            Map.entry(0x013111a8, "ibrix"));

    // macOS statfs f_flags (sys/mount.h).
    static final int MNT_LOCAL = 0x0000_1000;
    static final int MNT_IGNORE_OWNERSHIP = 0x0020_0000;

    /**
     * Classifies a Linux filesystem by the low 32 bits of statfs's f_type; any type not known to be
     * otherwise is local.
     *
     * @param mountUser for FUSE, the uid that mounted it, or null if that can't be found
     */
    static UnixFilesystem fromLinux(int magic, Supplier<Long> mountUser) {
        if (magic == FUSE_MAGIC)
            return new UnixFilesystem(Kind.USER_MOUNTED, "fuse", mountUser.get());
        var name = LINUX_NETWORK.get(magic);
        return name == null ? LOCAL : new UnixFilesystem(Kind.NETWORK, name, null);
    }

    /**
     * The user_id option of the FUSE mount whose device is {@code major:minor}, in the text of
     * /proc/self/mountinfo. Null when no FUSE mount has that device, or it names no user: virtiofs, a
     * virtual machine host's folder, reports FUSE's magic number but isn't a FUSE mount there.
     */
    static Long fuseMountUser(String mountinfo, long major, long minor) {
        final String userOption = "user_id=";
        var device = major + ":" + minor;
        for (var line : mountinfo.split("\n")) {
            // "36 35 0:42 / /mnt rw,nosuid shared:1 - fuse.sshfs host:/ rw,user_id=1000,group_id=1000"
            var halves = line.split(" - ", 2);
            if (halves.length < 2)
                continue;
            var mount = halves[0].split(" ");
            var superblock = halves[1].split(" ");
            if (mount.length < 3 || !mount[2].equals(device) || superblock.length < 3 || !superblock[0].startsWith("fuse"))
                continue;

            for (var option : superblock[2].split(",")) {
                if (option.startsWith(userOption)) {
                    var id = option.substring(userOption.length());
                    return id.matches("[0-9]{1,10}") ? Long.valueOf(id) : null;
                }
            }
            return null;
        }
        return null;
    }

    /** Classifies a macOS filesystem by statfs's f_flags, f_fstypename and f_owner (the uid that mounted it). */
    static UnixFilesystem fromMacOs(int flags, String name, long owner) {
        if ((flags & MNT_LOCAL) == 0)
            return new UnixFilesystem(Kind.NETWORK, name, null);
        if ((flags & MNT_IGNORE_OWNERSHIP) != 0)
            return new UnixFilesystem(Kind.OWNERS_IGNORED, name, null);
        return owner == 0 ? LOCAL : new UnixFilesystem(Kind.USER_MOUNTED, name, owner);
    }
}
