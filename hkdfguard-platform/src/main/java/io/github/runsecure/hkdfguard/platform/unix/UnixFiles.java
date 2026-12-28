package io.github.runsecure.hkdfguard.platform.unix;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static java.lang.foreign.ValueLayout.JAVA_SHORT;

import io.github.runsecure.hkdfguard.platform.NativeCalls;
import java.io.IOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * The system calls the Linux and macOS path checks need that Java doesn't expose as such: the
 * owner, group, permissions and type of a path itself, never what a symbolic link points to, and a
 * symbolic link's stored target. Linux uses statx and readlink from the C library this JVM already
 * runs on, found through the linker's default lookup - matched by name before anything is
 * searched, so LD_LIBRARY_PATH cannot substitute it - and statx (glibc 2.28 or later) has one struct
 * layout on every architecture. macOS uses lstat and readlink from libSystem, named by absolute
 * path, on arm64 only, whose struct stat this reads. Bound only on first use, so inert elsewhere.
 * <p>
 * A regular file's or directory's access control list is read too, for who it lets modify the path
 * beyond its permission bits ({@link UnixFileStatus#aclWriters()}). On Linux that is the POSIX ACL
 * (lgetxattr of system.posix_acl_access, never following a link): each named user or group whose
 * write permission survives the mask. The owner, owning group and others are already in the mode
 * bits - with a mask, the group bits are the mask, which bounds every named entry. NFSv4 ACLs
 * (system.nfs4_acl) aren't read. On macOS it is the extended ACL (acl_get_link_np): each allow entry
 * that applies to the path itself and grants any right that changes it - write or append data (add
 * a file or subdirectory), delete, delete a child, write attributes or extended attributes, change
 * the ACL or the owner - by the uid or gid its GUID maps to (mbr_uuid_to_id), or as
 * {@link UnixAclWriter.Kind#UNKNOWN} when it maps to neither. Deny entries are ignored: they can only
 * take rights away.
 * <p>
 * So is the filesystem it is on (statfs; on Linux, for FUSE, /proc/self/mountinfo too), since a network
 * or FUSE filesystem shows whatever owner and permissions its server chooses.
 */
@SuppressWarnings("restricted") // Native access is this class's purpose; the module requires --enable-native-access.
public final class UnixFiles {
    private static final String MAC_OS_LIB_SYSTEM = "/usr/lib/libSystem.B.dylib";

    private static final int AT_FDCWD = -100;
    private static final int AT_SYMLINK_NOFOLLOW = 0x100;

    // struct statx: stx_mask u32 @0, stx_uid u32 @20, stx_gid u32 @24, stx_mode u16 @28; 256 bytes.
    private static final int STATX_BUFFER_SIZE = 256;
    private static final int STATX_TYPE = 0x1;
    private static final int STATX_MODE = 0x2;
    private static final int STATX_UID = 0x8;
    private static final int STATX_GID = 0x10;
    private static final int STATX_INO = 0x100;
    private static final int STATX_REQUIRED = STATX_TYPE | STATX_MODE | STATX_UID | STATX_GID | STATX_INO;
    private static final int AT_EMPTY_PATH = 0x1000;

    // macOS arm64 struct stat: st_mode u16 @4, st_uid u32 @16, st_gid u32 @20; 144 bytes.
    private static final int STAT_BUFFER_SIZE = 256;

    // struct statfs is 120 bytes on 64-bit Linux and 2168 on macOS. Linux: f_type is a long @0, of which
    // the kernel sets 32 bits. macOS arm64: f_owner u32 @56, f_flags u32 @64, f_fstypename char[16] @72.
    private static final int STATFS_BUFFER_SIZE = 4096;

    private static final int FILE_TYPE_MASK = 0xF000; // S_IFMT
    private static final int REGULAR_FILE = 0x8000;   // S_IFREG
    private static final int DIRECTORY = 0x4000;      // S_IFDIR
    private static final int SYMBOLIC_LINK = 0xA000;  // S_IFLNK
    private static final int PERMISSION_MASK = 0x0FFF;

    private static final int ENOENT = 2;
    private static final int EACCES = 13;
    private static final int ENOTDIR = 20;
    private static final int EINVAL = 22;
    private static final int EINTR = 4;
    private static final int LINUX_ELOOP = 40;
    private static final int MAC_OS_ELOOP = 62;

    // open(2) flags: read only, never through a symbolic link, never inherited by a child, and never
    // waiting (a FIFO put where the file was checked).
    private static final int LINUX_O_NONBLOCK = 0x800;
    private static final int LINUX_O_CLOEXEC = 0x80000;
    // O_NOFOLLOW differs by architecture: 0400000 octal in asm-generic/fcntl.h (x86-64), 0100000
    // octal in arch/arm64/include/uapi/asm/fcntl.h.
    private static final int LINUX_X64_O_NOFOLLOW = 0x20000;
    private static final int LINUX_ARM64_O_NOFOLLOW = 0x8000;
    private static final int MAC_OS_O_NONBLOCK = 0x4;
    private static final int MAC_OS_O_NOFOLLOW = 0x100;
    private static final int MAC_OS_O_CLOEXEC = 0x1000000;

    // The native buffer a file is read through, zeroed after every read and on close.
    private static final int READ_BUFFER_SIZE = 64 * 1024;

    // Linux: no such attribute, and a filesystem without attributes (ENOTSUP is EOPNOTSUPP there).
    private static final int LINUX_ENODATA = 61;
    private static final int LINUX_EOPNOTSUPP = 95;
    // macOS: ENOTSUP and EOPNOTSUPP differ.
    private static final int MAC_OS_ENOTSUP = 45;
    private static final int MAC_OS_EOPNOTSUPP = 102;

    // Linux POSIX ACL xattr: a u32 version (2), then 8-byte entries of u16 tag, u16 perm, u32 id, little-endian.
    private static final String POSIX_ACL_ACCESS = "system.posix_acl_access";
    private static final int POSIX_ACL_XATTR_VERSION = 2;
    private static final int ACL_USER = 0x02;
    private static final int ACL_GROUP = 0x08;
    private static final int ACL_MASK = 0x10;
    private static final int ACL_WRITE = 0x02;
    // Far beyond any ACL a filesystem stores (ext4 holds one in a 4 KiB block).
    private static final int ACL_BUFFER_SIZE = 64 * 1024;

    // macOS <sys/acl.h>.
    private static final int ACL_TYPE_EXTENDED = 0x00000100;
    private static final int ACL_FIRST_ENTRY = 0;
    private static final int ACL_NEXT_ENTRY = -1;
    private static final int ACL_EXTENDED_ALLOW = 1;
    private static final int ACL_ENTRY_ONLY_INHERIT = 1 << 8;
    private static final int[] ACL_MODIFYING_PERMISSIONS = {
            1 << 2,  // ACL_WRITE_DATA, ACL_ADD_FILE
            1 << 4,  // ACL_DELETE
            1 << 5,  // ACL_APPEND_DATA, ACL_ADD_SUBDIRECTORY
            1 << 6,  // ACL_DELETE_CHILD
            1 << 8,  // ACL_WRITE_ATTRIBUTES
            1 << 10, // ACL_WRITE_EXTATTRIBUTES
            1 << 12, // ACL_WRITE_SECURITY
            1 << 13, // ACL_CHANGE_OWNER
    };
    // <membership.h>
    private static final int ID_TYPE_UID = 0;
    private static final int ID_TYPE_GID = 1;

    // Longer than PATH_MAX on either system (4096 on Linux, 1024 on macOS), so a full buffer means a
    // truncated target.
    private static final int LINK_BUFFER_SIZE = 4097;

    private static final Linker LINKER = Linker.nativeLinker();
    private static final Linker.Option CAPTURE_ERRNO = Linker.Option.captureCallState("errno");
    private static final MemoryLayout CAPTURE_LAYOUT = Linker.Option.captureStateLayout();
    private static final VarHandle ERRNO = CAPTURE_LAYOUT.varHandle(MemoryLayout.PathElement.groupElement("errno"));

    private UnixFiles() {
    }

    private static MethodHandle bind(SymbolLookup library, String name, FunctionDescriptor descriptor) {
        return NativeCalls.bind(library, "C library", name, descriptor, CAPTURE_ERRNO);
    }

    // open(const char *path, int flags, ...) is variadic: bound as such, passing no mode, so the
    // call follows the variadic convention on every ABI (Apple's arm64 one differs for variadics).
    private static MethodHandle bindOpen(SymbolLookup library) {
        return NativeCalls.bind(library, "C library", "open", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT), CAPTURE_ERRNO,
                Linker.Option.firstVariadicArg(2));
    }

    private static final class Linux {
        static final SymbolLookup LIBRARY = LINKER.defaultLookup();
        static final MethodHandle STATX = bind(LIBRARY, "statx", FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, JAVA_INT, JAVA_INT, ADDRESS));
        static final MethodHandle READLINK = bind(LIBRARY, "readlink", FunctionDescriptor.of(JAVA_LONG, ADDRESS, ADDRESS, JAVA_LONG));
        static final MethodHandle STATFS = bind(LIBRARY, "statfs", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        static final MethodHandle LGETXATTR = bind(LIBRARY, "lgetxattr", FunctionDescriptor.of(JAVA_LONG, ADDRESS, ADDRESS, ADDRESS, JAVA_LONG));
        static final MethodHandle OPEN = bindOpen(LIBRARY);
        static final MethodHandle READ = bind(LIBRARY, "read", FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG));
        static final MethodHandle CLOSE = bind(LIBRARY, "close", FunctionDescriptor.of(JAVA_INT, JAVA_INT));
        static final MethodHandle GETEUID = NativeCalls.bind(LIBRARY, "C library", "geteuid", FunctionDescriptor.of(JAVA_INT));
    }

    private static final class MacOs {
        // By name: system libraries live in the dyld shared cache, not as files on disk.
        static final SymbolLookup LIBRARY = SymbolLookup.libraryLookup(MAC_OS_LIB_SYSTEM, Arena.global());
        static final MethodHandle STATFS = bind(LIBRARY, "statfs", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        static final MethodHandle LSTAT = bind(LIBRARY, "lstat", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        static final MethodHandle READLINK = bind(LIBRARY, "readlink", FunctionDescriptor.of(JAVA_LONG, ADDRESS, ADDRESS, JAVA_LONG));
        static final MethodHandle OPEN = bindOpen(LIBRARY);
        static final MethodHandle FSTAT = bind(LIBRARY, "fstat", FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS));
        static final MethodHandle READ = bind(LIBRARY, "read", FunctionDescriptor.of(JAVA_LONG, JAVA_INT, ADDRESS, JAVA_LONG));
        static final MethodHandle CLOSE = bind(LIBRARY, "close", FunctionDescriptor.of(JAVA_INT, JAVA_INT));
        static final MethodHandle GETEUID = NativeCalls.bind(LIBRARY, "C library", "geteuid", FunctionDescriptor.of(JAVA_INT));
    }

    // The macOS ACL calls, bound only when an ACL is read. Every one but acl_get_link_np reports
    // failure by its return value alone; errno is captured for that one.
    private static final class MacOsAcl {
        static final MethodHandle GET_LINK = bind(MacOs.LIBRARY, "acl_get_link_np", FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT));
        static final MethodHandle GET_ENTRY = plain("acl_get_entry", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
        static final MethodHandle GET_TAG_TYPE = plain("acl_get_tag_type", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        static final MethodHandle GET_FLAGSET = plain("acl_get_flagset_np", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        static final MethodHandle GET_FLAG = plain("acl_get_flag_np", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));
        static final MethodHandle GET_PERMSET = plain("acl_get_permset", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        static final MethodHandle GET_PERM = plain("acl_get_perm_np", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT));
        static final MethodHandle GET_QUALIFIER = plain("acl_get_qualifier", FunctionDescriptor.of(ADDRESS, ADDRESS));
        static final MethodHandle FREE = plain("acl_free", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        static final MethodHandle UUID_TO_ID = plain("mbr_uuid_to_id", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));

        private static MethodHandle plain(String name, FunctionDescriptor descriptor) {
            return NativeCalls.bind(MacOs.LIBRARY, "C library", name, descriptor);
        }
    }

    private static boolean isLinux() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("linux");
    }

    /** Refuses an Intel Mac before anything is bound: its "lstat" symbol fills an older, different struct. */
    private static void requireAppleSilicon() {
        var arch = System.getProperty("os.arch", "");
        if (!arch.equals("aarch64") && !arch.equals("arm64"))
            throw new UnsupportedOperationException("Only Apple silicon Macs are supported; this process is " + arch + ".");
    }

    private static RuntimeException rethrow(Throwable t) {
        return NativeCalls.rethrow(t, "A system call failed.");
    }

    /** {@return the user id this process acts as: geteuid} */
    public static long effectiveUserId() {
        try {
            return Integer.toUnsignedLong(isLinux() ? (int) Linux.GETEUID.invokeExact() : (int) MacOs.GETEUID.invokeExact());
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * Describes the path itself, never what a symbolic link points to.
     *
     * @return the status, or null when nothing is there (ENOENT or ENOTDIR)
     * @throws AccessDeniedException         this account may not look (EACCES)
     * @throws IOException                   the call failed for any other reason
     * @throws UnsupportedOperationException macOS on an Intel processor
     */
    public static UnixFileStatus statusOrNull(String path) throws IOException {
        var status = new UnixFileStatus[1];
        var errno = status(path, status);
        return switch (errno) {
            case 0 -> withFilesystem(path, withAcl(path, status[0]));
            case ENOENT, ENOTDIR -> null;
            case EACCES -> throw new AccessDeniedException(path, null, "This account may not look up '" + path + "' (EACCES).");
            default -> throw new IOException("Could not look up '" + path + "' (errno " + errno + ").");
        };
    }

    /**
     * Whether something is at a path whose existence is only being probed.
     *
     * @return 0 if it exists, else the errno the status call failed with
     * @throws IOException                   statx succeeded without reporting what is asked of it
     * @throws UnsupportedOperationException macOS on an Intel processor
     */
    public static int probe(String path) throws IOException {
        return status(path, new UnixFileStatus[1]);
    }

    /**
     * readlink: a symbolic link's target, exactly as stored (possibly relative).
     *
     * @return the target, or null if the path isn't a symbolic link (or isn't there)
     * @throws AccessDeniedException this account may not read it (EACCES)
     * @throws IOException           readlink failed for any other reason
     */
    public static String readLink(String path) throws IOException {
        MethodHandle readlink;
        if (isLinux()) {
            readlink = Linux.READLINK;
        } else {
            requireAppleSilicon();
            readlink = MacOs.READLINK;
        }

        long length;
        int errno;
        byte[] target;
        try (var arena = Arena.ofConfined()) {
            var capture = arena.allocate(CAPTURE_LAYOUT);
            var buffer = arena.allocate(LINK_BUFFER_SIZE);
            length = (long) readlink.invokeExact(capture, arena.allocateFrom(path), buffer, (long) LINK_BUFFER_SIZE);
            errno = length < 0 ? (int) ERRNO.get(capture, 0L) : 0;
            target = length > 0 && length < LINK_BUFFER_SIZE ? buffer.asSlice(0, length).toArray(JAVA_BYTE) : new byte[0];
        } catch (Throwable t) {
            throw rethrow(t);
        }

        if (length < 0) {
            if (errno == EINVAL || errno == ENOENT || errno == ENOTDIR)
                return null;
            if (errno == EACCES)
                throw new AccessDeniedException(path, null, "This account may not read the symbolic link '" + path + "' (EACCES).");
            throw new IOException("readlink('" + path + "') failed with errno " + errno + ".");
        }
        if (length >= LINK_BUFFER_SIZE)
            throw new IOException("readlink('" + path + "') returned a target longer than PATH_MAX.");

        return new String(target, StandardCharsets.UTF_8);
    }

    // 0 with the status in result[0], or the errno.
    private static int status(String path, UnixFileStatus[] result) throws IOException {
        return isLinux() ? linuxStatus(path, result) : macOsStatus(path, result);
    }

    private static int linuxStatus(String path, UnixFileStatus[] result) throws IOException {
        int rc;
        int mask;
        int mode;
        int uid;
        int gid;
        long inode;
        long device;
        try (var arena = Arena.ofConfined()) {
            var capture = arena.allocate(CAPTURE_LAYOUT);
            var buffer = arena.allocate(STATX_BUFFER_SIZE, 8);
            rc = (int) Linux.STATX.invokeExact(capture, AT_FDCWD, arena.allocateFrom(path), AT_SYMLINK_NOFOLLOW, STATX_REQUIRED, buffer);
            if (rc != 0)
                return (int) ERRNO.get(capture, 0L);

            mask = buffer.get(JAVA_INT, 0);
            uid = buffer.get(JAVA_INT, 20);
            gid = buffer.get(JAVA_INT, 24);
            mode = Short.toUnsignedInt(buffer.get(JAVA_SHORT, 28));
            inode = buffer.get(JAVA_LONG, 32);
            device = linuxDevice(buffer);
        } catch (Throwable t) {
            throw rethrow(t);
        }

        if ((mask & STATX_REQUIRED) != STATX_REQUIRED)
            throw new IOException("statx('" + path + "') did not report the file's type, mode, owner and inode.");

        result[0] = decode(mode, uid, gid, device, inode);
        return 0;
    }

    // statx's stx_dev_major and stx_dev_minor, as one number.
    private static long linuxDevice(MemorySegment statx) {
        return (Integer.toUnsignedLong(statx.get(JAVA_INT, 136)) << 32) | Integer.toUnsignedLong(statx.get(JAVA_INT, 140));
    }

    private static int macOsStatus(String path, UnixFileStatus[] result) {
        requireAppleSilicon();
        try (var arena = Arena.ofConfined()) {
            var capture = arena.allocate(CAPTURE_LAYOUT);
            var buffer = arena.allocate(STAT_BUFFER_SIZE, 8);
            if ((int) MacOs.LSTAT.invokeExact(capture, arena.allocateFrom(path), buffer) != 0)
                return (int) ERRNO.get(capture, 0L);

            result[0] = macOsDecode(buffer);
            return 0;
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    // A regular file's or directory's status with its ACL writers; any other kind as it is.
    private static UnixFileStatus withAcl(String path, UnixFileStatus status) throws IOException {
        if (status.type() != UnixFileType.REGULAR_FILE && status.type() != UnixFileType.DIRECTORY)
            return status;
        var writers = isLinux() ? linuxAclWriters(path) : macOsAclWriters(path);
        return writers.isEmpty() ? status : status.withAclWriters(writers);
    }

    // The status with the filesystem it is on; a symbolic link's as it is, since statfs would follow it.
    private static UnixFileStatus withFilesystem(String path, UnixFileStatus status) throws IOException {
        if (status.type() == UnixFileType.SYMBOLIC_LINK)
            return status;

        int errno;
        UnixFilesystem filesystem = null;
        try (var arena = Arena.ofConfined()) {
            var capture = arena.allocate(CAPTURE_LAYOUT);
            var buffer = arena.allocate(STATFS_BUFFER_SIZE, 8);
            var name = arena.allocateFrom(path);
            var statfs = isLinux() ? Linux.STATFS : MacOs.STATFS;
            do {
                errno = (int) statfs.invokeExact(capture, name, buffer) == 0 ? 0 : (int) ERRNO.get(capture, 0L);
            } while (errno == EINTR);
            if (errno == 0)
                filesystem = isLinux() ? UnixFilesystem.fromLinux((int) buffer.get(JAVA_LONG, 0), () -> fuseMountUser(status.device()))
                        : UnixFilesystem.fromMacOs(buffer.get(JAVA_INT, 64), buffer.getString(72), Integer.toUnsignedLong(buffer.get(JAVA_INT, 56)));
        } catch (Throwable t) {
            throw rethrow(t);
        }

        if (filesystem == null)
            throw new IOException("Could not examine the filesystem '" + path + "' is on (errno " + errno + ").");
        return status.withFilesystem(filesystem);
    }

    // The uid that mounted the FUSE filesystem with this device (linuxDevice's form), or null if that
    // can't be found - no /proc - which the checks refuse.
    private static Long fuseMountUser(long device) {
        try {
            // ISO 8859-1: a mount point's name may be any bytes, and what is looked for is ASCII.
            var mountinfo = Files.readString(Path.of("/proc/self/mountinfo"), StandardCharsets.ISO_8859_1);
            return UnixFilesystem.fuseMountUser(mountinfo, device >>> 32, device & 0xFFFFFFFFL);
        } catch (IOException e) {
            return null;
        }
    }

    private static List<UnixAclWriter> linuxAclWriters(String path) throws IOException {
        long length;
        int errno;
        byte[] acl;
        try (var arena = Arena.ofConfined()) {
            var capture = arena.allocate(CAPTURE_LAYOUT);
            var buffer = arena.allocate(ACL_BUFFER_SIZE);
            length = (long) Linux.LGETXATTR.invokeExact(capture, arena.allocateFrom(path), arena.allocateFrom(POSIX_ACL_ACCESS), buffer,
                    (long) ACL_BUFFER_SIZE);
            errno = length < 0 ? (int) ERRNO.get(capture, 0L) : 0;
            acl = length > 0 ? buffer.asSlice(0, length).toArray(JAVA_BYTE) : new byte[0];
        } catch (Throwable t) {
            throw rethrow(t);
        }

        if (length < 0) {
            if (errno == LINUX_ENODATA || errno == LINUX_EOPNOTSUPP)
                return List.of();
            if (errno == EACCES)
                throw new AccessDeniedException(path, null, "This account may not read the ACL of '" + path + "' (EACCES).");
            throw new IOException("Could not read the ACL of '" + path + "' (errno " + errno + ").");
        }
        return parseLinuxAcl(acl, path);
    }

    /**
     * The named users and groups a Linux system.posix_acl_access value lets write, after the mask.
     *
     * @throws IOException the value isn't a version 2 POSIX ACL
     */
    static List<UnixAclWriter> parseLinuxAcl(byte[] xattr, String path) throws IOException {
        if (xattr.length < 4 || (xattr.length - 4) % 8 != 0)
            throw new IOException("The ACL of '" + path + "' is " + xattr.length + " bytes, which isn't a POSIX ACL.");
        var data = ByteBuffer.wrap(xattr).order(ByteOrder.LITTLE_ENDIAN);
        if (data.getInt(0) != POSIX_ACL_XATTR_VERSION)
            throw new IOException("The ACL of '" + path + "' is version " + data.getInt(0) + ", not " + POSIX_ACL_XATTR_VERSION + ".");

        var mask = 0xFFFF;
        for (var at = 4; at < xattr.length; at += 8) {
            if (Short.toUnsignedInt(data.getShort(at)) == ACL_MASK)
                mask = Short.toUnsignedInt(data.getShort(at + 2));
        }

        var writers = new ArrayList<UnixAclWriter>();
        for (var at = 4; at < xattr.length; at += 8) {
            var tag = Short.toUnsignedInt(data.getShort(at));
            var permissions = Short.toUnsignedInt(data.getShort(at + 2)) & mask;
            if ((permissions & ACL_WRITE) == 0)
                continue;
            var id = Integer.toUnsignedLong(data.getInt(at + 4));
            if (tag == ACL_USER)
                writers.add(new UnixAclWriter(UnixAclWriter.Kind.USER, id));
            else if (tag == ACL_GROUP)
                writers.add(new UnixAclWriter(UnixAclWriter.Kind.GROUP, id));
        }
        return writers;
    }

    private static List<UnixAclWriter> macOsAclWriters(String path) throws IOException {
        requireAppleSilicon();
        try (var arena = Arena.ofConfined()) {
            var capture = arena.allocate(CAPTURE_LAYOUT);
            var acl = (MemorySegment) MacOsAcl.GET_LINK.invokeExact(capture, arena.allocateFrom(path), ACL_TYPE_EXTENDED);
            if (acl.equals(MemorySegment.NULL)) {
                var errno = (int) ERRNO.get(capture, 0L);
                if (errno == ENOENT || errno == MAC_OS_ENOTSUP || errno == MAC_OS_EOPNOTSUPP)
                    return List.of();
                if (errno == EACCES)
                    throw new AccessDeniedException(path, null, "This account may not read the ACL of '" + path + "' (EACCES).");
                throw new IOException("Could not read the ACL of '" + path + "' (errno " + errno + ").");
            }

            try {
                return macOsAllowedWriters(acl, arena);
            } finally {
                var ignored = (int) MacOsAcl.FREE.invokeExact(acl);
            }
        } catch (IOException e) {
            throw e;
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    // Who the ACL's allow entries let modify the path itself.
    private static List<UnixAclWriter> macOsAllowedWriters(MemorySegment acl, Arena arena) throws Throwable {
        var writers = new ArrayList<UnixAclWriter>();
        var entry = arena.allocate(ADDRESS);
        var out = arena.allocate(ADDRESS);
        var tag = arena.allocate(JAVA_INT);
        for (var which = ACL_FIRST_ENTRY; (int) MacOsAcl.GET_ENTRY.invokeExact(acl, which, entry) == 0; which = ACL_NEXT_ENTRY) {
            var current = entry.get(ADDRESS, 0);
            if ((int) MacOsAcl.GET_TAG_TYPE.invokeExact(current, tag) != 0)
                throw new IOException("acl_get_tag_type failed.");
            if (tag.get(JAVA_INT, 0) != ACL_EXTENDED_ALLOW)
                continue;

            // An entry only inherited by what is created inside grants nothing on the path itself.
            if ((int) MacOsAcl.GET_FLAGSET.invokeExact(current, out) != 0)
                throw new IOException("acl_get_flagset_np failed.");
            if ((int) MacOsAcl.GET_FLAG.invokeExact(out.get(ADDRESS, 0), ACL_ENTRY_ONLY_INHERIT) == 1)
                continue;

            if ((int) MacOsAcl.GET_PERMSET.invokeExact(current, out) != 0)
                throw new IOException("acl_get_permset failed.");
            var permset = out.get(ADDRESS, 0);
            var modifies = false;
            for (var permission : ACL_MODIFYING_PERMISSIONS)
                modifies |= (int) MacOsAcl.GET_PERM.invokeExact(permset, permission) == 1;
            if (modifies)
                writers.add(macOsPrincipal(current, arena));
        }
        return writers;
    }

    // The uid or gid an entry's GUID maps to.
    private static UnixAclWriter macOsPrincipal(MemorySegment entry, Arena arena) throws Throwable {
        var qualifier = (MemorySegment) MacOsAcl.GET_QUALIFIER.invokeExact(entry);
        if (qualifier.equals(MemorySegment.NULL))
            return new UnixAclWriter(UnixAclWriter.Kind.UNKNOWN, -1);
        try {
            var id = arena.allocate(JAVA_INT);
            var idType = arena.allocate(JAVA_INT);
            if ((int) MacOsAcl.UUID_TO_ID.invokeExact(qualifier.reinterpret(16), id, idType) != 0)
                return new UnixAclWriter(UnixAclWriter.Kind.UNKNOWN, -1);
            var value = Integer.toUnsignedLong(id.get(JAVA_INT, 0));
            return switch (idType.get(JAVA_INT, 0)) {
                case ID_TYPE_UID -> new UnixAclWriter(UnixAclWriter.Kind.USER, value);
                case ID_TYPE_GID -> new UnixAclWriter(UnixAclWriter.Kind.GROUP, value);
                default -> new UnixAclWriter(UnixAclWriter.Kind.UNKNOWN, -1);
            };
        } finally {
            var ignored = (int) MacOsAcl.FREE.invokeExact(qualifier);
        }
    }

    /** A status from {@code st_mode} and the raw (unsigned) uid and gid. */
    static UnixFileStatus decode(int mode, int uid, int gid) {
        return decode(mode, uid, gid, 0, 0);
    }

    private static UnixFileStatus decode(int mode, int uid, int gid, long device, long inode) {
        var type = switch (mode & FILE_TYPE_MASK) {
            case REGULAR_FILE -> UnixFileType.REGULAR_FILE;
            case DIRECTORY -> UnixFileType.DIRECTORY;
            case SYMBOLIC_LINK -> UnixFileType.SYMBOLIC_LINK;
            default -> UnixFileType.OTHER;
        };
        return new UnixFileStatus(Integer.toUnsignedLong(uid), Integer.toUnsignedLong(gid), mode & PERMISSION_MASK, type, List.of(), device, inode);
    }

    // arm64 macOS's struct stat: st_dev (int32) at 0, st_mode (u16) at 4, st_ino (u64) at 8,
    // st_uid at 16 and st_gid at 20.
    private static UnixFileStatus macOsDecode(MemorySegment stat) {
        return decode(Short.toUnsignedInt(stat.get(JAVA_SHORT, 4)), stat.get(JAVA_INT, 16), stat.get(JAVA_INT, 20),
                Integer.toUnsignedLong(stat.get(JAVA_INT, 0)), stat.get(JAVA_LONG, 8));
    }

    /**
     * Opens the file at {@code path} for reading: read only, never through a symbolic link at its
     * last component (O_NOFOLLOW), not inherited by a child process (O_CLOEXEC), and without waiting
     * on a FIFO (O_NONBLOCK). The path is encoded as UTF-8, as {@link #statusOrNull} encodes it, so
     * both name the same entry whatever the locale.
     *
     * @throws java.nio.file.NoSuchFileException nothing is there (ENOENT, ENOTDIR)
     * @throws AccessDeniedException             this account may not read it (EACCES), or it is a symbolic link (ELOOP)
     * @throws IOException                       open failed for any other reason
     * @throws UnsupportedOperationException     macOS on an Intel processor, or Linux on a processor
     *                                           other than x86-64 or arm64
     */
    public static OpenFile open(String path) throws IOException {
        MethodHandle open;
        int flags;
        int eloop;
        if (isLinux()) {
            open = Linux.OPEN;
            flags = linuxNoFollow() | LINUX_O_NONBLOCK | LINUX_O_CLOEXEC;
            eloop = LINUX_ELOOP;
        } else {
            requireAppleSilicon();
            open = MacOs.OPEN;
            flags = MAC_OS_O_NOFOLLOW | MAC_OS_O_NONBLOCK | MAC_OS_O_CLOEXEC;
            eloop = MAC_OS_ELOOP;
        }

        int fd;
        int errno;
        try (var arena = Arena.ofConfined()) {
            var capture = arena.allocate(CAPTURE_LAYOUT);
            do {
                fd = (int) open.invokeExact(capture, arena.allocateFrom(path), flags);
                errno = fd < 0 ? (int) ERRNO.get(capture, 0L) : 0;
            } while (fd < 0 && errno == EINTR);
        } catch (Throwable t) {
            throw rethrow(t);
        }

        if (fd < 0) {
            if (errno == ENOENT || errno == ENOTDIR)
                throw new java.nio.file.NoSuchFileException(path, null, "'" + path + "' was not found when opened.");
            if (errno == EACCES)
                throw new AccessDeniedException(path, null, "This account may not read '" + path + "' (EACCES).");
            if (errno == eloop)
                throw new AccessDeniedException(path, null, "'" + path + "' was a symbolic link when opened, not the file that was checked.");
            throw new IOException("Could not open '" + path + "' (errno " + errno + ").");
        }
        try {
            return new OpenFile(fd, path);
        } catch (Throwable t) {
            // Its read buffer couldn't be allocated: the descriptor isn't left open.
            closeDescriptor(fd);
            throw t;
        }
    }

    // close(2), its result unchecked: a failed close of a file only read loses nothing, and the
    // descriptor is released either way.
    private static void closeDescriptor(int fd) {
        try (var local = Arena.ofConfined()) {
            var capture = local.allocate(CAPTURE_LAYOUT);
            var ignored = (int) (isLinux() ? Linux.CLOSE : MacOs.CLOSE).invokeExact(capture, fd);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    private static int linuxNoFollow() {
        return switch (System.getProperty("os.arch", "")) {
            case "amd64", "x86_64" -> LINUX_X64_O_NOFOLLOW;
            case "aarch64", "arm64" -> LINUX_ARM64_O_NOFOLLOW;
            default -> throw new UnsupportedOperationException("Trusted files are opened on x86-64 and arm64 Linux only; this process is "
                    + System.getProperty("os.arch") + ".");
        };
    }

    /**
     * A file {@link #open} opened: what its descriptor says it is, and its contents, read through a
     * native buffer that is zeroed after every read and when the file is closed. Not thread-safe.
     */
    public static final class OpenFile implements java.io.Closeable {
        private final int fd;
        private final String path;
        private final Arena arena;
        private final MemorySegment buffer;
        private boolean closed;

        private OpenFile(int fd, String path) {
            this.fd = fd;
            this.path = path;
            var arena = Arena.ofShared();
            try {
                this.buffer = arena.allocate(READ_BUFFER_SIZE);
            } catch (Throwable t) {
                arena.close();
                throw t;
            }
            this.arena = arena;
        }

        /**
         * fstat of the open descriptor: the owner, group, permissions, type, device and inode of the
         * file that is open, whatever is at its path now. No ACL writers.
         *
         * @throws IOException fstat failed
         */
        public UnixFileStatus status() throws IOException {
            requireOpen();
            try (var local = Arena.ofConfined()) {
                var capture = local.allocate(CAPTURE_LAYOUT);
                if (isLinux()) {
                    var statx = local.allocate(STATX_BUFFER_SIZE, 8);
                    var rc = (int) Linux.STATX.invokeExact(capture, fd, local.allocateFrom(""), AT_EMPTY_PATH, STATX_REQUIRED, statx);
                    if (rc != 0)
                        throw new IOException("statx of the open '" + path + "' failed (errno " + (int) ERRNO.get(capture, 0L) + ").");
                    if ((statx.get(JAVA_INT, 0) & STATX_REQUIRED) != STATX_REQUIRED)
                        throw new IOException("statx of the open '" + path + "' did not report the file's type, mode, owner and inode.");
                    return decode(Short.toUnsignedInt(statx.get(JAVA_SHORT, 28)), statx.get(JAVA_INT, 20), statx.get(JAVA_INT, 24),
                            linuxDevice(statx), statx.get(JAVA_LONG, 32));
                }
                var stat = local.allocate(STAT_BUFFER_SIZE, 8);
                if ((int) MacOs.FSTAT.invokeExact(capture, fd, stat) != 0)
                    throw new IOException("fstat of the open '" + path + "' failed (errno " + (int) ERRNO.get(capture, 0L) + ").");
                return macOsDecode(stat);
            } catch (IOException e) {
                throw e;
            } catch (Throwable t) {
                throw rethrow(t);
            }
        }

        /**
         * Reads up to length bytes into destination at offset.
         *
         * @return how many were read; -1 at the end of the file (or for a length of 0, 0)
         * @throws IOException read failed
         */
        public int read(byte[] destination, int offset, int length) throws IOException {
            java.util.Objects.checkFromIndexSize(offset, length, destination.length);
            requireOpen();
            if (length == 0)
                return 0;

            var wanted = Math.min(length, READ_BUFFER_SIZE);
            long count;
            int errno;
            try (var local = Arena.ofConfined()) {
                var capture = local.allocate(CAPTURE_LAYOUT);
                var read = isLinux() ? Linux.READ : MacOs.READ;
                do {
                    count = (long) read.invokeExact(capture, fd, buffer, (long) wanted);
                    errno = count < 0 ? (int) ERRNO.get(capture, 0L) : 0;
                } while (count < 0 && errno == EINTR);
            } catch (Throwable t) {
                throw rethrow(t);
            }
            if (count < 0)
                throw new IOException("Could not read '" + path + "' (errno " + errno + ").");
            if (count == 0)
                return -1;

            try {
                MemorySegment.copy(buffer, JAVA_BYTE, 0, destination, offset, (int) count);
            } finally {
                buffer.asSlice(0, count).fill((byte) 0);
            }
            return (int) count;
        }

        /** Zeroes the buffer and closes the descriptor. Safe to call more than once. */
        @Override
        public void close() throws IOException {
            if (closed)
                return;
            closed = true;
            try {
                buffer.fill((byte) 0);
                arena.close();
            } finally {
                // Whatever happened to the buffer, the descriptor is closed.
                closeDescriptor(fd);
            }
        }

        private void requireOpen() throws IOException {
            if (closed)
                throw new IOException("'" + path + "' has been closed.");
        }
    }
}
