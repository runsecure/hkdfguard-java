package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import io.github.runsecure.hkdfguard.nativelib.interop.NativeLibraryNotFoundException;
import io.github.runsecure.hkdfguard.platform.unix.UnixAclWriter;
import io.github.runsecure.hkdfguard.platform.unix.UnixFileStatus;
import io.github.runsecure.hkdfguard.platform.unix.UnixFileType;
import java.lang.foreign.MemorySegment;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.ToIntBiFunction;
import java.util.function.ToIntFunction;

/**
 * Loads the macOS native library from one of its two install locations and nowhere else. The library holds every DEK on this host, in its own protected memory, and receives every plaintext
 * the application encrypts or decrypts and every value it reads back; it also chooses every "random"
 * DEK it generates, so loading an impostor would hand over every key and every
 * secret.
 * <ol>
 * <li><b>Location.</b> The system install, {@link #SYSTEM_DIRECTORY}, is used whenever it exists;
 * the per-user install, {@code ~/.hkdfguard/v1}, only when there is no system install and the
 * application opted in first ({@link #allowUserInstall}). "~" is the
 * effective user's home from the account database (getpwuid_r), never the user.home property,
 * which {@code -Duser.home} on the command line could point anywhere. Anything
 * running as the user can write to the user's home, so a per-user file must never be able to
 * override a root-owned system one. If the system install exists but fails a check, loading fails -
 * it never falls back to the user install. Nor does it fall back when the system install merely
 * can't be examined (lstat fails with anything but ENOENT or ENOTDIR): only "nothing is there"
 * counts as "not installed".</li>
 * <li><b>Path integrity.</b> No component of the path, from the file up to /, may be a symbolic link,
 * or writable by anyone other than its owner - except that the system directories above an install
 * (/, /Library, /Library/Application Support, /Users) may also be writable by the wheel or admin
 * group when root owns them and they are sticky. Without the sticky bit a member of admin could, with
 * no password, rename the install's folder aside between these checks and dlopen. An access control
 * list entry for a group is refused everywhere: it can grant deleting what is in a folder, which the
 * sticky bit doesn't stop. Every component of a system install must be owned by root; of a user
 * install, by root or the current user.</li>
 * <li><b>Code signature.</b> The file's signature must be valid and satisfy {@link #CODE_REQUIREMENT}
 * - signed through Apple's CA by the HkdfGuard team. A second pass checks revocation with Apple's
 * servers and refuses a certificate or notarization macOS reports revoked; a host that can't reach
 * them still loads the library ({@link MacOsRevocationPolicy}).</li>
 * <li><b>Version.</b> The library's own version - LC_ID_DYLIB's current version, in the Mach-O header
 * the signature covers - must be at least {@link #MINIMUM_LIBRARY_VERSION}, so an older release,
 * though genuinely signed, can't be put in place of a current one. The file must be a thin arm64
 * library, as every release is: a universal (fat) file is refused, because which of its slices
 * dyld maps is decided by a header no signature covers.</li>
 * <li><b>What dyld loaded.</b> dlopen of an absolute path first looks for the path's leaf name in
 * every DYLD_LIBRARY_PATH directory, and dyld looks there, by leaf name, for the libraries the
 * native library itself uses. So every DYLD_LIBRARY_PATH directory
 * must be as well protected as the install - an absolute path, no symbolic links, owned and
 * writable as the install's own path must be - and none may hold a {@link #FILE_NAME}. After
 * dlopen the loader asks dyld (dladdr) which file it mapped; anything but the verified path is
 * unloaded and refused. Every other dyld variable that injects code or redirects a library or a
 * framework ({@link #REFUSED_DYLD_VARIABLES}), the fallback search paths included, refuses the load
 * outright.</li>
 * <li><b>The same file throughout.</b> The checks above are made on a path, and dlopen opens that
 * path again. So the file and its install directories are identified (device, inode, size, and
 * the times of last change) before the first check and again after dlopen; any difference unloads
 * the library and refuses it.</li>
 * </ol>
 * Any failed check throws; there is deliberately no other fallback and no override.
 * <p>
 * <b>What a per-user install does not give</b>, and why it needs the opt-in. The current user owns a per-user install, so these
 * checks can't hold against other code running as that user: it can replace the file between a
 * check and the load (the last check narrows that to a swap it can't hide, short of changing the
 * clock, but does not make the checks and the load one operation), and it can change this process
 * in other ways besides. Only the system install, which an administrator alone can write, is
 * protected from the account the service runs as.
 */
final class MacOsNativeLibraryLoader {
    static final String FILE_NAME = "libhkdfguard.dylib";

    /** The system-wide install, used whenever it exists. */
    static final String SYSTEM_DIRECTORY = "/Library/Application Support/HkdfGuard/v1";

    /** The per-user install, relative to the user's home directory. */
    static final String USER_DIRECTORY_UNDER_HOME = ".hkdfguard/v1";

    /** The Apple team ID the library must be signed by. */
    static final String TEAM_ID = "MFW3T8R8J3";

    /**
     * The code requirement the library's signature must satisfy, matching the release build's own
     * designated requirement: this library's identifier, signed with a Developer ID Application
     * certificate issued to the HkdfGuard team.
     */
    static final String CODE_REQUIREMENT =
            "identifier \"libhkdfguard\" and anchor apple generic"
                    + " and certificate 1[field.1.2.840.113635.100.6.2.6] exists"    // Developer ID CA
                    + " and certificate leaf[field.1.2.840.113635.100.6.1.13] exists" // Developer ID Application leaf
                    + " and certificate leaf[subject.OU] = \"" + TEAM_ID + "\"";

    /**
     * The oldest library release this package loads, as Mach-O packs a version: major &lt;&lt; 16 |
     * minor &lt;&lt; 8 | patch (0.9.4): the first release with native encrypt and decrypt, wrapped-key
     * sessions and the current wrapped-payload format (hkdfguard-dotnet
     * docs/specs/native-integration-v1.md §5.2). Raise it when a release fixes a security issue in an
     * older one.
     */
    static final int MINIMUM_LIBRARY_VERSION = 0x0000_0904;

    /** How much of the file is read to find its version: the header and load commands. */
    static final int VERSION_READ_LIMIT = 64 * 1024;

    /** The library's own minimum macOS major version. */
    static final int MINIMUM_MAC_OS_MAJOR_VERSION = 13;

    /** An export every genuine build has; its address tells dladdr which file was loaded. */
    static final String PROBE_EXPORT = "hkdfguard_wrap_dek";

    // gid 0 (wheel) and 80 (admin), which may write to a root-owned, sticky system directory: in
    // one, only root can rename or remove what root owns.
    private static final Set<Long> ADMINISTRATIVE_GROUPS = Set.of(0L, 80L);

    // The only directories that exception applies to.
    private static final Set<String> SHARED_SYSTEM_DIRECTORIES = Set.of("/", "/Library", "/Library/Application Support", "/Users");

    private static final int ENOENT = 2;
    private static final int ENOTDIR = 20;

    private static boolean userInstallAllowed;
    private static MemorySegment handle;
    private static String loadedPath;
    private static String loadedVersion;

    private MacOsNativeLibraryLoader() {
    }

    /** The system install's full path. */
    static String systemPath() {
        return SYSTEM_DIRECTORY + "/" + FILE_NAME;
    }

    /** The per-user install's full path under {@code homeDirectory}. */
    static String userPath(String homeDirectory) {
        return stripTrailingSlashes(homeDirectory) + "/" + USER_DIRECTORY_UNDER_HOME + "/" + FILE_NAME;
    }

    /**
     * Lets {@link #load()} use the per-user install when there is no system one. Once the library is
     * loaded, which install it came from is settled: a repeated call does nothing, and a first one is
     * refused rather than looking as if it took effect.
     *
     * @throws IllegalStateException the library is already loaded, and this wasn't called before
     */
    static synchronized void allowUserInstall() {
        if (userInstallAllowed)
            return;
        if (handle != null)
            throw new IllegalStateException("The HkdfGuard native library is already loaded: call allowMacUserInstall() before the library is first used"
                    + " (the first key opened, or process hardening).");
        userInstallAllowed = true;
    }

    /**
     * Verifies and loads the installed library, once per process; later calls return the same
     * handle. A failure isn't cached, so a fixed installation is picked up on the next call.
     *
     * @throws NativeLibraryNotFoundException the library is installed at neither location
     * @throws SecurityException              the installed file or its location failed verification, or only a
     *                                        per-user install exists and {@link #allowUserInstall} wasn't called
     */
    static synchronized MemorySegment load() {
        if (handle != null)
            return handle;

        requireSupportedPlatform(CpuArchitecture.current(), System.getProperty("os.version", ""));

        var choice = choosePath(MacOsNative::probe, MacOsNative.accountHomeDirectory(), userInstallAllowed);
        List<Long> trustedOwners = choice.isSystem() ? List.of(0L) : List.of(0L, MacOsNative.effectiveUserId());
        // Every check below names the file by path, and so does dlopen: what the path named
        // before the first of them must be what it still names after the last.
        var before = identify(choice.path(), MacOsNative::identity);
        verifyLocation(choice.path(), MacOsNative::status, trustedOwners);
        verifySignature(choice.path(), MacOsNative::checkCodeSignature);
        // Refused only for a definite revocation; offline, the load continues (as on Windows).
        verifyNotRevoked(choice.path(), MacOsNative::checkCodeSignatureRevocation);
        var head = readHead(choice.path());
        verifyVersion(choice.path(), head);
        refuseShadowing(System::getenv, candidate -> Files.exists(Path.of(candidate), java.nio.file.LinkOption.NOFOLLOW_LINKS),
                MacOsNativeLibraryLoader::statusOrNull, trustedOwners);

        // dyld may still map a different file than the path asks for, so the loaded image is
        // checked and, if it isn't the verified file, unloaded.
        var error = new StringBuilder();
        var loaded = MacOsNative.open(choice.path(), error);
        if (loaded == null)
            throw new NativeLibraryNotFoundException("dlopen('" + choice.path() + "') failed: " + error);

        try {
            var probe = MacOsNative.symbol(loaded, PROBE_EXPORT);
            verifyLoadedImage(choice.path(), probe == null ? null : MacOsNative.imagePath(probe));
            verifyUnchanged(choice.path(), before, identify(choice.path(), MacOsNative::identity));
        } catch (RuntimeException e) {
            MacOsNative.close(loaded);
            throw e;
        }

        handle = loaded;
        loadedPath = choice.path();
        loadedVersion = formatVersion(readLibraryVersion(head));
        return handle;
    }

    /** The verified path {@link #load()} loaded, or null before it has. */
    static synchronized String loadedPath() {
        return loadedPath;
    }

    /** The loaded library's version, major.minor.patch, or null before it has loaded. */
    static synchronized String loadedVersion() {
        return loadedVersion;
    }

    /** How many directories above the file are the install's own: v1 and the HkdfGuard directory. */
    static final int INSTALL_DIRECTORY_DEPTH = 2;

    /**
     * The identity of the file at {@code path} and of every directory above it, the file first and
     * "/" last.
     *
     * @param getIdentity lstat's identity of a path
     */
    static List<MacOsNative.FileIdentity> identify(String path, Function<String, MacOsNative.FileIdentity> getIdentity) {
        var identities = new java.util.ArrayList<MacOsNative.FileIdentity>();
        for (var component = path; component != null; component = parentOf(component))
            identities.add(getIdentity.apply(component));
        return List.copyOf(identities);
    }

    /**
     * Requires that {@code path} named the same, unchanged file when the checks began as it does
     * now that dyld has loaded it. {@code before} and {@code after} are {@link #identify}'s answers
     * at those two moments.
     * <p>
     * The file and the install's own directories ({@link #INSTALL_DIRECTORY_DEPTH} of them) must be
     * identical, times included: writing a file changes its times, renaming a file or directory
     * changes its change time and its directory's modification time, and nobody but root can set
     * a change time back. The directories above the install - a home directory, /Library - change
     * whenever anything is created in them, so they need only be the same directories.
     *
     * @throws SecurityException something on the path was replaced, renamed or written
     */
    static void verifyUnchanged(String path, List<MacOsNative.FileIdentity> before, List<MacOsNative.FileIdentity> after) {
        var component = path;
        for (var i = 0; i < before.size(); i++, component = parentOf(component)) {
            var same = i < after.size()
                    && (i <= INSTALL_DIRECTORY_DEPTH ? before.get(i).equals(after.get(i)) : before.get(i).sameFile(after.get(i)));
            if (!same)
                throw new SecurityException("'" + component + "' was replaced, renamed or written while '" + path
                        + "' was being verified and loaded, so what was loaded may not be what was verified; it has been unloaded and the HkdfGuard native library was not loaded."
                        + " If the library was being installed or updated just now, try again.");
        }
    }

    // lstat's status of a path, or null if nothing is there.
    private static UnixFileStatus statusOrNull(String path) {
        try {
            return io.github.runsecure.hkdfguard.platform.unix.UnixFiles.statusOrNull(path);
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    /**
     * The address of a named export of a library {@link #load()} returned.
     *
     * @throws IllegalStateException it has no such export
     */
    static MemorySegment export(MemorySegment library, String name) {
        var address = MacOsNative.symbol(library, name);
        if (address == null)
            throw new IllegalStateException("The HkdfGuard native library has no '" + name + "' export.");
        return address;
    }

    /**
     * Requires what the library itself requires: an arm64 process (the library is built for Apple
     * silicon only, and needs its Secure Enclave) on macOS {@link #MINIMUM_MAC_OS_MAJOR_VERSION} or
     * later. Checked first, so an unsupported Mac gets this explanation rather than dyld's.
     *
     * @param processArchitecture the process's architecture - X64 under Rosetta, even on Apple silicon
     * @param osVersion           the macOS version, as the os.version property reports it
     * @throws UnsupportedOperationException either requirement is not met
     */
    static void requireSupportedPlatform(CpuArchitecture processArchitecture, String osVersion) {
        if (processArchitecture != CpuArchitecture.ARM64)
            throw new UnsupportedOperationException(
                    "The HkdfGuard native library requires Apple silicon: an arm64 process on an arm64 Mac. This process is " + processArchitecture
                            + (processArchitecture == CpuArchitecture.X64
                            ? " - an Intel Mac, or an x64 Java runtime running under Rosetta; on Apple silicon, use the arm64 Java runtime."
                            : "."));

        if (majorVersion(osVersion) < MINIMUM_MAC_OS_MAJOR_VERSION)
            throw new UnsupportedOperationException(
                    "The HkdfGuard native library requires macOS " + MINIMUM_MAC_OS_MAJOR_VERSION + " or later; this is macOS " + osVersion + ".");
    }

    private static int majorVersion(String version) {
        var end = 0;
        while (end < version.length() && Character.isDigit(version.charAt(end)))
            end++;
        return end == 0 ? 0 : Integer.parseInt(version.substring(0, end));
    }

    /** Which install was chosen. */
    record PathChoice(String path, boolean isSystem) {
    }

    /**
     * The system install if it exists, otherwise the user install if that exists and
     * {@code allowUserInstall} is true. "Exists" is decided by lstat, so that "can't look" is never
     * mistaken for "not there".
     *
     * @param probe lstat's result for a path: 0 if it exists, else the errno
     * @throws NativeLibraryNotFoundException neither exists
     * @throws SecurityException              an install location could not be examined, or only the user
     *                                        install exists and it isn't allowed
     */
    static PathChoice choosePath(ToIntFunction<String> probe, String homeDirectory, boolean allowUserInstall) {
        if (isPresent(systemPath(), probe, "system-wide"))
            return new PathChoice(systemPath(), true);

        // No account-database home, or a relative one (which would resolve against the working
        // directory): only the system install is considered.
        if (homeDirectory == null || !homeDirectory.startsWith("/"))
            throw new NativeLibraryNotFoundException("The HkdfGuard native library is not installed. Install it at '" + systemPath()
                    + "' (system-wide); it is never loaded from anywhere else.");

        var user = userPath(homeDirectory);
        if (isPresent(user, probe, "per-user")) {
            if (!allowUserInstall)
                throw new SecurityException("The HkdfGuard native library is installed only for this user, at '" + user
                        + "', which is loaded only when the application opts in with HkdfGuardNative.allowMacUserInstall() before it first uses the library:"
                        + " another process of this user could replace that library as it is loaded, so it is for developer machines. Install it system-wide, at '"
                        + systemPath() + "', for production.");
            return new PathChoice(user, false);
        }

        throw new NativeLibraryNotFoundException("The HkdfGuard native library is not installed. Install it at '" + systemPath()
                + "' (system-wide), or - on a developer machine, with HkdfGuardNative.allowMacUserInstall() - at '" + user + "' (this user); it is never loaded from anywhere else.");
    }

    /**
     * Refuses a library older than {@link #MINIMUM_LIBRARY_VERSION}, one whose version can't be
     * read, or a universal (fat) file. {@code head} is the start of the verified file (see
     * {@link #readHead}).
     *
     * @throws SecurityException the file is universal, or the version is missing, unreadable or too old
     */
    static void verifyVersion(String path, byte[] head) {
        if (isUniversal(head))
            throw new SecurityException("'" + path + "' is a universal (fat) file. Every release of the HkdfGuard native library is a thin arm64 library, and which slice of a universal file dyld loads is decided by a header no signature covers; refusing to load it.");
        var version = readLibraryVersion(head);
        if (version == null)
            throw new SecurityException("'" + path + "' is not an arm64 Mach-O library whose version can be read; refusing to load it.");
        if (Integer.compareUnsigned(version, MINIMUM_LIBRARY_VERSION) < 0)
            throw new SecurityException("'" + path + "' is HkdfGuard native library version " + formatVersion(version)
                    + ", older than the minimum this package accepts (" + formatVersion(MINIMUM_LIBRARY_VERSION) + "); install a current release.");
    }

    /** Major.minor.patch of a Mach-O packed version. */
    static String formatVersion(int packed) {
        return (packed >>> 16) + "." + ((packed >>> 8) & 0xFF) + "." + (packed & 0xFF);
    }

    /** The first {@link #VERSION_READ_LIMIT} bytes of the file (fewer if it's shorter). */
    private static byte[] readHead(String path) {
        try (var stream = Files.newInputStream(Path.of(path))) {
            return stream.readNBytes(VERSION_READ_LIMIT);
        } catch (java.io.IOException e) {
            throw new SecurityException("Could not read '" + path + "' to check its version; refusing to load it.", e);
        }
    }

    private static final int MACH_MAGIC_64 = 0xFEEDFACF;  // MH_MAGIC_64, little-endian on arm64
    private static final int FAT_MAGIC = 0xCAFEBABE;      // FAT_MAGIC, big-endian
    private static final int FAT_MAGIC_64 = 0xCAFEBABF;   // FAT_MAGIC_64, big-endian
    private static final int CPU_TYPE_ARM64 = 0x0100000C; // CPU_TYPE_ARM64
    private static final int LC_ID_DYLIB = 0xD;
    private static final int MACH_HEADER_64_SIZE = 32;
    private static final int DYLIB_COMMAND_SIZE = 24;     // current_version is at offset 16

    /**
     * Whether {@code data}, the start of a file, begins a universal (fat) file. Such a file is a
     * table of slices, each a Mach-O file with its own signature; nothing signs the table, so an
     * entry can be labelled for one CPU subtype and hold another's code, and dyld chooses a slice
     * by those labels. Reading "the arm64 slice" here could therefore read a different one than
     * dyld maps - a current release beside an old one, say.
     */
    static boolean isUniversal(byte[] data) {
        if (data.length < 4)
            return false;
        var magic = java.nio.ByteBuffer.wrap(data).order(java.nio.ByteOrder.BIG_ENDIAN).getInt(0);
        return magic == FAT_MAGIC || magic == FAT_MAGIC_64;
    }

    /**
     * The current version in a thin arm64 Mach-O library's LC_ID_DYLIB, from {@code data}, the start
     * of the file; null if it is malformed, not arm64, universal, has no LC_ID_DYLIB, or its header
     * and load commands don't fit in {@code data}. Every length is checked before it is used.
     */
    static Integer readLibraryVersion(byte[] data) {

        if (data.length < MACH_HEADER_64_SIZE)
            return null;
        var le = java.nio.ByteBuffer.wrap(data).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        if (le.getInt(0) != MACH_MAGIC_64 || le.getInt(4) != CPU_TYPE_ARM64)
            return null;

        var commandCount = Integer.toUnsignedLong(le.getInt(16));
        var commandsSize = Integer.toUnsignedLong(le.getInt(20));
        if (commandsSize > data.length - MACH_HEADER_64_SIZE || commandCount > commandsSize / 8)
            return null;

        long at = MACH_HEADER_64_SIZE;
        var end = MACH_HEADER_64_SIZE + commandsSize;
        for (long i = 0; i < commandCount; i++) {
            if (end - at < 8)
                return null;
            var command = le.getInt((int) at);
            var size = Integer.toUnsignedLong(le.getInt((int) at + 4));
            if (size < 8 || size % 8 != 0 || size > end - at)
                return null;
            if (command == LC_ID_DYLIB)
                return size < DYLIB_COMMAND_SIZE ? null : le.getInt((int) at + 16);
            at += size;
        }
        return null;
    }

    // ENOENT and ENOTDIR: nothing is installed there. Anything else (EACCES, ELOOP, EIO, ...) means
    // something may well be there that this process isn't allowed to see; a system install hidden
    // that way must not let the per-user one take its place.
    private static boolean isPresent(String path, ToIntFunction<String> probe, String kind) {
        var errno = probe.applyAsInt(path);
        if (errno == 0)
            return true;
        if (errno == ENOENT || errno == ENOTDIR)
            return false;

        throw new SecurityException("Could not tell whether the " + kind + " HkdfGuard native library '" + path + "' exists (lstat failed with errno "
                + errno + "); refusing to guess or to fall back to another location.");
    }

    /**
     * The dyld variables whose presence alone refuses the load: each makes dyld inject code into
     * this process, or load another file in place of a library it names - including the frameworks
     * the HkdfGuard native library calls with every DEK and every plaintext. None is set on a production host.
     */
    static final java.util.List<String> REFUSED_DYLD_VARIABLES = java.util.List.of(
            "DYLD_INSERT_LIBRARIES", "DYLD_FRAMEWORK_PATH", "DYLD_VERSIONED_LIBRARY_PATH", "DYLD_VERSIONED_FRAMEWORK_PATH", "DYLD_IMAGE_SUFFIX",
            "DYLD_FALLBACK_LIBRARY_PATH", "DYLD_FALLBACK_FRAMEWORK_PATH");

    /** The dyld variable naming directories dyld searches, by leaf name, before a library's own path. */
    static final String LIBRARY_PATH_VARIABLE = "DYLD_LIBRARY_PATH";

    /**
     * Refuses, before anything is loaded, if one of {@link #REFUSED_DYLD_VARIABLES} is set, or
     * {@link #LIBRARY_PATH_VARIABLE} names a directory that holds a file named
     * {@link #FILE_NAME} - dyld would load that in place of the verified path - or one that is less
     * well protected than the install itself: dyld looks there, by leaf name, for the libraries the
     * native library uses too, so whoever can write it can substitute one. Each directory must be
     * an absolute path with no "." or ".." component and no symbolic link, and it and every
     * directory above it must pass {@link #verifyComponent} for {@code trustedOwners}. A directory
     * that doesn't exist is judged by the nearest one above it that does, whose writers are who
     * could create it.
     * <p>
     * A guard against a misconfigured environment, not against whoever controls it: dyld acts on
     * these variables when the process starts, so code they injected has already run - and can hide
     * - by the time this looks. Running the host with the Hardened Runtime, which makes dyld ignore
     * them, is what keeps that code out.
     *
     * @param getEnvironmentVariable reads an environment variable; null if unset
     * @param exists                 whether anything is at a path (a symbolic link counts)
     * @param getStatusOrNull        lstat's status of a path; null if nothing is there
     * @param trustedOwners          who may own a search directory: the install's own trusted owners
     * @throws SecurityException a refused variable is set, a shadowing library was found, or a
     *                           search directory is not protected
     */
    static void refuseShadowing(Function<String, String> getEnvironmentVariable, Predicate<String> exists,
                                Function<String, UnixFileStatus> getStatusOrNull, Collection<Long> trustedOwners) {
        for (var name : REFUSED_DYLD_VARIABLES) {
            var value = getEnvironmentVariable.apply(name);
            if (value != null && !value.isEmpty())
                throw new SecurityException(name + " is set, so dyld may inject code into this process or substitute a library the HkdfGuard native library uses; refusing to load it. Unset " + name + ".");
        }

        var searchPath = getEnvironmentVariable.apply(LIBRARY_PATH_VARIABLE);
        if (searchPath == null || searchPath.isEmpty())
            return;

        for (var directory : searchPath.split(":")) {
            if (directory.isEmpty())
                continue;

            verifySearchDirectory(LIBRARY_PATH_VARIABLE, directory, getStatusOrNull, trustedOwners);

            var candidate = stripTrailingSlashes(directory) + "/" + FILE_NAME;
            if (exists.test(candidate))
                throw new SecurityException("'" + candidate + "' is on " + LIBRARY_PATH_VARIABLE + " and would be loaded in place of the verified HkdfGuard native library; refusing to load. Remove it from " + LIBRARY_PATH_VARIABLE + ".");
        }
    }

    // One DYLD_LIBRARY_PATH directory: see refuseShadowing.
    private static void verifySearchDirectory(String variable, String directory, Function<String, UnixFileStatus> getStatusOrNull,
                                              Collection<Long> trustedOwners) {
        var remedy = " dyld looks there for the libraries the HkdfGuard native library uses, so it is not loaded. Remove the directory from " + variable
                + ", or unset " + variable + ".";
        if (!directory.startsWith("/"))
            throw new SecurityException(variable + " names '" + directory + "', which is not an absolute path, so what it names depends on the working directory or the executable."
                    + remedy);
        for (var component : directory.split("/")) {
            if (component.equals(".") || component.equals(".."))
                throw new SecurityException(variable + " names '" + directory + "', which has a \".\" or \"..\" component; name the directory itself." + remedy);
        }

        // One slash between components: lstat of "link/" would describe what the link points to.
        var normalized = stripTrailingSlashes(directory.replaceAll("/+", "/"));
        for (var component = normalized.isEmpty() ? "/" : normalized; component != null; component = parentOf(component)) {
            var status = getStatusOrNull.apply(component);
            if (status == null)
                continue; // Not there: whoever can write the nearest directory above it could create it.

            if (status.type() != UnixFileType.DIRECTORY)
                throw new SecurityException(variable + " names '" + directory + "', and '" + component + "' is not a directory (it is a " + describe(status.type())
                        + "); name a directory by its real path, without symbolic links." + remedy);
            try {
                verifyComponent(component, status, trustedOwners);
            } catch (SecurityException e) {
                throw new SecurityException(variable + " names '" + directory + "', which is less protected than the library's own location: " + e.getMessage() + remedy, e);
            }
        }
    }

    /**
     * Requires that the file dyld reports having loaded is the one that was verified.
     *
     * @param loadedPath the path dladdr reports for the loaded library's export, or null if it has
     *                   no such export or dyld can't say
     * @throws SecurityException they differ
     */
    static void verifyLoadedImage(String expectedPath, String loadedPath) {
        if (loadedPath == null)
            throw new SecurityException("The library loaded for '" + expectedPath + "' has no '" + PROBE_EXPORT
                    + "' export, or dyld cannot say where it came from; it is not the HkdfGuard native library and has been unloaded.");

        if (!loadedPath.equals(expectedPath))
            throw new SecurityException("dyld loaded '" + loadedPath + "' in place of the verified '" + expectedPath
                    + "' (DYLD_LIBRARY_PATH, most likely); it has been unloaded and the HkdfGuard native library was not loaded.");
    }

    /**
     * Checks the file and every parent directory up to /: not a symbolic link, owned by one of
     * {@code trustedOwners}, and not writable by anyone else.
     *
     * @throws SecurityException a path component failed a check
     */
    static void verifyLocation(String path, Function<String, UnixFileStatus> getStatus, Collection<Long> trustedOwners) {
        var file = getStatus.apply(path);
        if (file.type() != UnixFileType.REGULAR_FILE)
            throw new SecurityException("'" + path + "' is not a regular file (it is a " + describe(file.type()) + ").");
        verifyComponent(path, file, trustedOwners);

        for (var directory = parentOf(path); directory != null; directory = parentOf(directory)) {
            var status = getStatus.apply(directory);
            if (status.type() != UnixFileType.DIRECTORY)
                throw new SecurityException("'" + directory + "' is not a directory (it is a " + describe(status.type())
                        + "); the library is only loaded through a real path.");
            verifyComponent(directory, status, trustedOwners);
        }
    }

    static void verifyComponent(String path, UnixFileStatus status, Collection<Long> trustedOwners) {
        // Root owns the system directories above every install (/, /Library, /Users).
        if (status.ownerId() != 0 && !trustedOwners.contains(status.ownerId()))
            throw new SecurityException("'" + path + "' is owned by uid " + status.ownerId() + "; the HkdfGuard native library is only loaded from a location owned by "
                    + (trustedOwners.size() == 1 ? "root" : "root or the current user") + ".");

        if (status.otherWritable())
            throw new SecurityException("'" + path + "' is writable by every user; the HkdfGuard native library is only loaded from a location only its owner can modify.");

        if (status.groupWritable()
                && !(status.ownerId() == 0 && (status.mode() & UnixFileStatus.STICKY) != 0 && ADMINISTRATIVE_GROUPS.contains(status.groupId()) && SHARED_SYSTEM_DIRECTORIES.contains(path)))
            throw new SecurityException("'" + path + "' is writable by group " + status.groupId()
                    + "; the HkdfGuard native library is only loaded from a location only its owner can modify (administrators may also write to the system directories above an install, but only if sticky: "
                    + String.join(", ", new TreeSet<>(SHARED_SYSTEM_DIRECTORIES)) + "). Remove group write (chmod g-w).");

        // An extended ACL can let others modify it where the mode bits don't: only the owners
        // trusted above may. A group never may, not even an administrative one on a shared system
        // directory: the entry can grant deleting what is in it, whatever the sticky bit says.
        for (var writer : status.aclWriters()) {
            var trusted = switch (writer.kind()) {
                case USER -> writer.id() == 0 || trustedOwners.contains(writer.id());
                case GROUP, UNKNOWN -> false;
            };
            if (!trusted)
                throw new SecurityException("'" + path + "' has an access control list that lets " + writer
                        + " modify it; the HkdfGuard native library is only loaded from a location only its owner can modify.");
        }
    }

    /**
     * Requires a valid code signature that satisfies {@link #CODE_REQUIREMENT}.
     *
     * @param checkSignature returns 0 (errSecSuccess) when the signature is valid and satisfies the
     *                       requirement, else the OSStatus
     * @throws SecurityException the signature is missing, invalid, or from another team
     */
    static void verifySignature(String path, ToIntBiFunction<String, String> checkSignature) {
        var status = checkSignature.applyAsInt(path, CODE_REQUIREMENT);
        if (status != 0)
            throw new SecurityException("'" + path + "' is not validly signed by the HkdfGuard team (" + TEAM_ID + "); code signature check failed with OSStatus " + status + ".");
    }

    /**
     * Refuses a library whose signing certificate, or notarization, macOS reports revoked. Run after
     * {@link #verifySignature}, so any other failure here - Apple's servers unreachable, most often -
     * only means revocation couldn't be checked.
     *
     * @param checkWithRevocation the signature check with revocation enforced; returns its OSStatus
     * @throws SecurityException the certificate or notarization has been revoked
     */
    static void verifyNotRevoked(String path, ToIntBiFunction<String, String> checkWithRevocation) {
        MacOsRevocationPolicy.verify(path, checkWithRevocation.applyAsInt(path, CODE_REQUIREMENT));
    }

    // macOS paths are always '/'-separated, whatever platform runs the tests. Null above /.
    static String parentOf(String path) {
        if (path.equals("/"))
            return null;

        var slash = stripTrailingSlashes(path).lastIndexOf('/');
        return slash <= 0 ? "/" : path.substring(0, slash);
    }

    private static String stripTrailingSlashes(String path) {
        var end = path.length();
        while (end > 0 && path.charAt(end - 1) == '/')
            end--;
        return path.substring(0, end);
    }

    private static String describe(UnixFileType type) {
        return switch (type) {
            case SYMBOLIC_LINK -> "symbolic link";
            case DIRECTORY -> "directory";
            case REGULAR_FILE -> "regular file";
            case OTHER -> "special file";
        };
    }
}
