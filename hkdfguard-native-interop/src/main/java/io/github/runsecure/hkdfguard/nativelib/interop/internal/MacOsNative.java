package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import static io.github.runsecure.hkdfguard.platform.NativeCalls.isNull;
import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_BYTE;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import io.github.runsecure.hkdfguard.platform.NativeCalls;
import io.github.runsecure.hkdfguard.platform.unix.UnixFileStatus;
import io.github.runsecure.hkdfguard.platform.unix.UnixFiles;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.NoSuchFileException;

/**
 * The macOS system calls {@link MacOsNativeLibraryLoader}'s checks rely on, bound through the FFM
 * API: lstat for ownership, permissions and type (hkdfguard-platform's UnixFiles, shared with the
 * key-file checks), and again for which file a path names and when it last changed; geteuid and getpwuid_r for the user's home; dlopen/dlsym/dlclose, and dladdr for
 * which file dyld really loaded; and the Security framework's static code signature check. Every
 * library is named by absolute path. Bound only on first use, so inert off macOS.
 */
@SuppressWarnings("restricted") // Native access is this class's purpose; the module requires --enable-native-access.
final class MacOsNative {
    private static final String LIB_SYSTEM = "/usr/lib/libSystem.B.dylib";
    private static final String CORE_FOUNDATION = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation";
    private static final String SECURITY = "/System/Library/Frameworks/Security.framework/Security";

    private static final int RTLD_NOW = 0x2;
    private static final int RTLD_LOCAL = 0x4;

    private static final int CF_STRING_ENCODING_UTF8 = 0x08000100;
    private static final int SEC_CS_CHECK_ALL_ARCHITECTURES = 1;
    private static final int SEC_CS_STRICT_VALIDATE = 1 << 4;
    private static final int SEC_CS_ENFORCE_REVOCATION_CHECKS = 1 << 30;


    private MacOsNative() {
    }

    private static MethodHandle bind(SymbolLookup library, String name, FunctionDescriptor descriptor, Linker.Option... options) {
        return NativeCalls.bind(library, "macOS", name, descriptor, options);
    }

    private static final class LibSystem {
        // By name: system libraries live in the dyld shared cache, not as files on disk.
        static final SymbolLookup LIBRARY = SymbolLookup.libraryLookup(LIB_SYSTEM, Arena.global());
        static final MethodHandle GETEUID = bind(LIBRARY, "geteuid", FunctionDescriptor.of(JAVA_INT));
        static final MethodHandle DLOPEN = bind(LIBRARY, "dlopen", FunctionDescriptor.of(ADDRESS, ADDRESS, JAVA_INT));
        static final MethodHandle DLSYM = bind(LIBRARY, "dlsym", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS));
        static final MethodHandle DLCLOSE = bind(LIBRARY, "dlclose", FunctionDescriptor.of(JAVA_INT, ADDRESS));
        static final MethodHandle DLERROR = bind(LIBRARY, "dlerror", FunctionDescriptor.of(ADDRESS));
        static final MethodHandle DLADDR = bind(LIBRARY, "dladdr", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        static final MethodHandle LSTAT = bind(LIBRARY, "lstat", FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS));
        static final MethodHandle GETPWUID_R = bind(LIBRARY, "getpwuid_r",
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS, ADDRESS, JAVA_LONG, ADDRESS));
    }

    private static final class Frameworks {
        static final SymbolLookup CF = SymbolLookup.libraryLookup(CORE_FOUNDATION, Arena.global());
        static final SymbolLookup SEC = SymbolLookup.libraryLookup(SECURITY, Arena.global());
        static final MethodHandle CF_URL_CREATE = bind(CF, "CFURLCreateFromFileSystemRepresentation",
                FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_LONG, JAVA_BYTE));
        static final MethodHandle CF_STRING_CREATE = bind(CF, "CFStringCreateWithCString", FunctionDescriptor.of(ADDRESS, ADDRESS, ADDRESS, JAVA_INT));
        static final MethodHandle CF_RELEASE = bind(CF, "CFRelease", FunctionDescriptor.ofVoid(ADDRESS));
        static final MethodHandle STATIC_CODE_CREATE = bind(SEC, "SecStaticCodeCreateWithPath", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
        static final MethodHandle REQUIREMENT_CREATE = bind(SEC, "SecRequirementCreateWithString", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
        static final MethodHandle CHECK_VALIDITY = bind(SEC, "SecStaticCodeCheckValidity", FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_INT, ADDRESS));
    }

    private static RuntimeException rethrow(Throwable t) {
        return NativeCalls.rethrow(t, "A macOS system call failed.");
    }

    /** lstat's result for a path whose existence is only being probed: 0 if it exists, else the errno. */
    static int probe(String path) {
        try {
            return UnixFiles.probe(path);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * lstat: describes the path itself, never what a symbolic link points to.
     *
     * @throws UncheckedIOException lstat failed, or nothing is there
     */
    static UnixFileStatus status(String path) {
        UnixFileStatus status;
        try {
            status = UnixFiles.statusOrNull(path);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        if (status == null)
            throw new UncheckedIOException(new NoSuchFileException(path, null, "lstat('" + path + "') found nothing there."));
        return status;
    }

    // struct stat on arm64 (sys/stat.h, 64-bit inodes): st_dev i32 @0, st_ino u64 @8, st_mtimespec @48
    // and st_ctimespec @64 (each tv_sec i64, tv_nsec i64), st_size i64 @96; 144 bytes.
    private static final int STAT_BUFFER_SIZE = 256;

    /**
     * Which file a path names, and when it and its directory entry last changed (lstat: the path
     * itself, never what a symbolic link points to). Only root can set a change time, so one that
     * is unchanged means the file was neither written nor renamed in between.
     *
     * @param device       st_dev
     * @param inode        st_ino
     * @param size         st_size
     * @param modifiedNanos st_mtimespec, in nanoseconds
     * @param changedNanos  st_ctimespec, in nanoseconds
     */
    record FileIdentity(long device, long inode, long size, long modifiedNanos, long changedNanos) {
        /** The same file, whatever has happened to its content, name or times. */
        boolean sameFile(FileIdentity other) {
            return device == other.device && inode == other.inode;
        }
    }

    /**
     * lstat's identity of a path.
     *
     * @throws UncheckedIOException lstat failed, or nothing is there
     */
    static FileIdentity identity(String path) {
        try (var arena = Arena.ofConfined()) {
            var buffer = arena.allocate(STAT_BUFFER_SIZE, 8);
            if ((int) LibSystem.LSTAT.invokeExact(arena.allocateFrom(path), buffer) != 0)
                throw new UncheckedIOException(new NoSuchFileException(path, null, "lstat('" + path + "') failed."));
            return new FileIdentity(buffer.get(JAVA_INT, 0), buffer.get(JAVA_LONG, 8), buffer.get(JAVA_LONG, 96),
                    Math.addExact(Math.multiplyExact(buffer.get(JAVA_LONG, 48), 1_000_000_000L), buffer.get(JAVA_LONG, 56)),
                    Math.addExact(Math.multiplyExact(buffer.get(JAVA_LONG, 64), 1_000_000_000L), buffer.get(JAVA_LONG, 72)));
        } catch (UncheckedIOException e) {
            throw e;
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    // struct passwd on arm64 (pwd.h): pw_name @0, pw_passwd @8, pw_uid @16, pw_gid @20, pw_change @24,
    // pw_class @32, pw_gecos @40, pw_dir @48, pw_shell @56, pw_expire @64; 72 bytes.
    private static final int PASSWD_SIZE = 72;
    private static final int PASSWD_DIR_OFFSET = 48;
    private static final int ERANGE = 34;

    /**
     * This process's effective user's home directory from the account database (getpwuid_r), or
     * null if there's no entry or it can't be read. Unlike the user.home property - which a
     * {@code -Duser.home} on the command line overrides - whoever launches the process can't
     * redirect it.
     */
    static String accountHomeDirectory() {
        try (var arena = Arena.ofConfined()) {
            var uid = (int) LibSystem.GETEUID.invokeExact();
            var passwd = arena.allocate(PASSWD_SIZE, 8);
            var result = arena.allocate(ADDRESS);
            for (long size = 4096; size <= 1 << 20; size *= 2) {
                var buffer = arena.allocate(size, 8);
                var rc = (int) LibSystem.GETPWUID_R.invokeExact(uid, passwd, buffer, size, result);
                if (rc == ERANGE)
                    continue;
                if (rc != 0 || isNull(result.get(ADDRESS, 0)))
                    return null;
                var directory = passwd.get(ADDRESS, PASSWD_DIR_OFFSET);
                return isNull(directory) ? null : directory.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_8);
            }
            return null;
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    static long effectiveUserId() {
        try {
            return Integer.toUnsignedLong((int) LibSystem.GETEUID.invokeExact());
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /** dlopen of an absolute path; null with {@code error} set if it failed. */
    static MemorySegment open(String path, StringBuilder error) {
        try (var arena = Arena.ofConfined()) {
            var handle = (MemorySegment) LibSystem.DLOPEN.invokeExact(arena.allocateFrom(path), RTLD_NOW | RTLD_LOCAL);
            if (!isNull(handle))
                return handle;

            var message = (MemorySegment) LibSystem.DLERROR.invokeExact();
            error.append(isNull(message) ? "unknown error" : message.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_8));
            return null;
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /** dlsym: the export's address, or null. */
    static MemorySegment symbol(MemorySegment handle, String name) {
        try (var arena = Arena.ofConfined()) {
            var address = (MemorySegment) LibSystem.DLSYM.invokeExact(handle, arena.allocateFrom(name));
            return isNull(address) ? null : address;
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    static void close(MemorySegment handle) {
        try {
            var ignored = (int) LibSystem.DLCLOSE.invokeExact(handle);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * dladdr: the file dyld actually mapped the code at {@code address} from, or null if dyld
     * doesn't know the address. This is what was loaded, as opposed to what was asked for.
     */
    static String imagePath(MemorySegment address) {
        try (var arena = Arena.ofConfined()) {
            // Dl_info: dli_fname, dli_fbase, dli_sname, dli_saddr - four pointers.
            var info = arena.allocate(ADDRESS.byteSize() * 4, 8);
            if ((int) LibSystem.DLADDR.invokeExact(address, info) == 0)
                return null;

            var fileName = info.get(ADDRESS, 0);
            return isNull(fileName) ? null : fileName.reinterpret(Long.MAX_VALUE).getString(0, StandardCharsets.UTF_8);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }

    /**
     * SecStaticCodeCheckValidity against {@code requirementText}, for every architecture in the
     * file, with strict validation.
     *
     * @return 0 (errSecSuccess) if valid and satisfied, otherwise the failing OSStatus
     */
    static int checkCodeSignature(String path, String requirementText) {
        return checkCodeSignature(path, requirementText, SEC_CS_CHECK_ALL_ARCHITECTURES | SEC_CS_STRICT_VALIDATE);
    }

    /**
     * {@link #checkCodeSignature(String, String)} with kSecCSEnforceRevocationChecks: the signer's
     * certificates are checked for revocation with Apple's servers, whatever the user's preference.
     * Which results refuse the load is {@link MacOsRevocationPolicy}'s to say.
     *
     * @return 0 (errSecSuccess) if valid, satisfied and not revoked, otherwise the failing OSStatus
     */
    static int checkCodeSignatureRevocation(String path, String requirementText) {
        return checkCodeSignature(path, requirementText, SEC_CS_CHECK_ALL_ARCHITECTURES | SEC_CS_STRICT_VALIDATE | SEC_CS_ENFORCE_REVOCATION_CHECKS);
    }

    private static int checkCodeSignature(String path, String requirementText, int flags) {
        var url = MemorySegment.NULL;
        var code = MemorySegment.NULL;
        var requirementString = MemorySegment.NULL;
        var requirement = MemorySegment.NULL;
        try (var arena = Arena.ofConfined()) {
            var pathBytes = path.getBytes(StandardCharsets.UTF_8);
            var pathSegment = arena.allocate(pathBytes.length + 1L);
            MemorySegment.copy(pathBytes, 0, pathSegment, JAVA_BYTE, 0, pathBytes.length);
            url = (MemorySegment) Frameworks.CF_URL_CREATE.invokeExact(MemorySegment.NULL, pathSegment, (long) pathBytes.length, (byte) 0);
            if (isNull(url))
                return -1;

            var out = arena.allocate(ADDRESS);
            var status = (int) Frameworks.STATIC_CODE_CREATE.invokeExact(url, 0, out);
            code = out.get(ADDRESS, 0);
            if (status != 0)
                return status;

            requirementString = (MemorySegment) Frameworks.CF_STRING_CREATE.invokeExact(MemorySegment.NULL, arena.allocateFrom(requirementText),
                    CF_STRING_ENCODING_UTF8);
            if (isNull(requirementString))
                return -1;

            status = (int) Frameworks.REQUIREMENT_CREATE.invokeExact(requirementString, 0, out);
            requirement = out.get(ADDRESS, 0);
            if (status != 0)
                return status;

            return (int) Frameworks.CHECK_VALIDITY.invokeExact(code, flags, requirement);
        } catch (Throwable t) {
            throw rethrow(t);
        } finally {
            for (var reference : new MemorySegment[] {requirement, requirementString, code, url})
                release(reference);
        }
    }

    private static void release(MemorySegment reference) {
        if (isNull(reference))
            return;
        try {
            Frameworks.CF_RELEASE.invokeExact(reference);
        } catch (Throwable t) {
            throw rethrow(t);
        }
    }
}
