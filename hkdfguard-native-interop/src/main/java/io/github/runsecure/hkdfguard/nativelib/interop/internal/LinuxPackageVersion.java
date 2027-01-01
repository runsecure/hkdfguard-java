package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import io.github.runsecure.hkdfguard.platform.unix.UnixFileType;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * The Linux library's version floor.
 * <p>
 * From 0.9.5 on, libhkdfguard.so.1 states its version in an ELF note, read from the file itself before
 * it is loaded ({@link ElfDependencies#readVersionNote(String)}). So the version is the loaded file's
 * own, however it was installed: by a package, from the container overlay image, or from the
 * standalone tarball. It is the file's word about itself, not proof; the path checks are what stop
 * anyone but root from replacing the file.
 * <p>
 * An older library has no note, and its version is the package manager's record: dpkg's status file,
 * which is root's, like the library; or, where dpkg has no record of it, rpm, asked which installed
 * package owns the file (/usr/bin/rpm, run only if it passes the same path checks, with an environment
 * of its own). A library with neither a note nor an installed record has no version that can be
 * established, and is refused. So is one without a note whose package is recorded at 0.9.5 or later:
 * that release's file has one, so this file is not the package's. The policy is the same as the Go
 * port's linuxversion.go.
 */
final class LinuxPackageVersion {
    /** The Debian package that installs the library. */
    static final String PACKAGE_NAME = "libhkdfguard1";

    /** dpkg's record of every package and its installed version. */
    static final String STATUS_PATH = "/var/lib/dpkg/status";

    /** Bounds how much of that file is read. A desktop install's is a few megabytes. */
    static final int STATUS_LIMIT = 256 << 20;

    /** rpm, asked which package owns the library where dpkg has no record of it. */
    static final String RPM_PATH = "/usr/bin/rpm";

    /**
     * What rpm prints for each package that owns a file: its name and version (without the release),
     * one per line. The backslash is rpm's own escape, not Java's.
     */
    static final String RPM_QUERY_FORMAT = "%{NAME} %{VERSION}\\n";

    /** Bounds rpm's answer, in seconds: it reads its own database. */
    static final long RPM_TIMEOUT_SECONDS = 30;

    /** Bounds what rpm may print; a real answer is one short line. */
    static final int RPM_OUTPUT_LIMIT = 64 << 10;

    /**
     * The RPM packages that install the library: Fedora-family distributions' hkdfguard-libs, and
     * SUSE's libhkdfguard1 (named after the SONAME).
     */
    static final List<String> RPM_PACKAGE_NAMES = List.of("hkdfguard-libs", PACKAGE_NAME);

    // Major, minor, patch: the first release with native encrypt and decrypt, wrapped-key sessions and
    // the current wrapped-payload format. Raise it when a release fixes a security issue in an older one.
    private static final int[] MINIMUM = {0, 9, 4};

    /** The oldest library release this package loads. */
    static final String MINIMUM_LIBRARY_VERSION = MINIMUM[0] + "." + MINIMUM[1] + "." + MINIMUM[2];

    private static final int[] FIRST_WITH_NOTE = {0, 9, 5};

    /** The first release whose library states its own version. */
    static final String FIRST_VERSION_WITH_NOTE = FIRST_WITH_NOTE[0] + "." + FIRST_WITH_NOTE[1] + "." + FIRST_WITH_NOTE[2];

    private static final Pattern STATED_VERSION = Pattern.compile("([0-9]+)\\.([0-9]+)\\.([0-9]+)(-[0-9A-Za-z.-]+)?");

    private LinuxPackageVersion() {
    }

    /**
     * Refuses the installed library unless it is {@link #MINIMUM_LIBRARY_VERSION} or later: by the
     * version it states itself, or, for a release too old to, by its package's, from dpkg or rpm.
     *
     * @param path   the library's resolved, link-free path
     * @param chosen the path it was found at, which may lead to {@code path} through a link
     * @throws SecurityException its version can't be established, or is older
     */
    static void requireMinimum(String path, String chosen, CpuArchitecture processArchitecture) {
        String stated;
        try {
            stated = ElfDependencies.readVersionNote(path);
        } catch (UncheckedIOException e) {
            throw new SecurityException("Could not read the version '" + path + "' states: " + e.getCause().getMessage(), e);
        }
        if (stated != null) {
            requireStatedVersion(path, stated);
            return;
        }

        var architecture = packageArchitecture(processArchitecture);
        var version = installedVersion(readStatus(), PACKAGE_NAME, architecture);
        if (version == null)
            version = rpmVersion(RPM_PATH, List.copyOf(new LinkedHashSet<>(List.of(path, chosen))), RPM_PACKAGE_NAMES);
        requireVersion(path, architecture, version);
    }

    /** dpkg's name for the architecture of the library this process can load, or null for one it isn't built for. */
    static String packageArchitecture(CpuArchitecture processArchitecture) {
        return switch (processArchitecture) {
            case X64 -> "amd64";
            case ARM64 -> "arm64";
            default -> null;
        };
    }

    /**
     * Refuses the library at {@code path} unless {@code text}, the version its own note states, is
     * {@link #MINIMUM_LIBRARY_VERSION} or later.
     */
    static void requireStatedVersion(String path, String text) {
        var version = parseStated(text);
        if (version == null)
            throw new SecurityException("'" + path + "' states a version this package can't read, '" + printable(text)
                    + "' (expected major.minor.patch), so it can't be shown to be version " + MINIMUM_LIBRARY_VERSION + " or later.");

        if (isOlder(version, MINIMUM))
            throw new SecurityException("'" + path + "' is HkdfGuard native library version " + text + ", older than the minimum this package accepts ("
                    + MINIMUM_LIBRARY_VERSION + "); install a current release.");
    }

    // The start of text that could be anything, for a message.
    private static String printable(String text) {
        return text.substring(0, Math.min(text.length(), 64)).replaceAll("[^ -~]", "?");
    }

    // A pre-release (1.0.0~rc1) sorts before the release it names.
    private static boolean isOlder(Version version, int[] other) {
        var order = Arrays.compare(new int[] {version.major(), version.minor(), version.patch()}, other);
        return order < 0 || (order == 0 && version.prerelease());
    }

    /**
     * Refuses the library at {@code path}, which has no version note, unless {@code text} - its installed
     * package's version, from dpkg or rpm, or null if neither has one - is
     * {@link #MINIMUM_LIBRARY_VERSION} or later, and before {@link #FIRST_VERSION_WITH_NOTE}.
     */
    static void requireVersion(String path, String architecture, String text) {
        if (text == null)
            throw new SecurityException("'" + path + "' doesn't state its version, as the library does from " + FIRST_VERSION_WITH_NOTE
                    + " on, and neither dpkg nor rpm records it as installed by the " + PACKAGE_NAME + " package for "
                    + architecture + " (hkdfguard-libs on Fedora-family RPM distributions), so its version can't be established; this package accepts only version "
                    + MINIMUM_LIBRARY_VERSION + " or later. Install a current " + PACKAGE_NAME
                    + " package, or the library from a current release's overlay image or tarball.");

        var version = parse(text);
        if (version == null)
            throw new SecurityException("The installed " + PACKAGE_NAME + " package's version, '" + text
                    + "', is not one this package can read (expected major.minor.patch), so '" + path + "' can't be shown to be version "
                    + MINIMUM_LIBRARY_VERSION + " or later.");

        if (isOlder(version, MINIMUM))
            throw new SecurityException("'" + path + "' is HkdfGuard native library version " + text + " (the installed " + PACKAGE_NAME
                    + " package), older than the minimum this package accepts (" + MINIMUM_LIBRARY_VERSION + "); install a current release.");

        if (!isOlder(version, FIRST_WITH_NOTE))
            throw new SecurityException("The installed " + PACKAGE_NAME + " package is version " + text + ", but '" + path
                    + "' doesn't state its version, as the library does from " + FIRST_VERSION_WITH_NOTE
                    + " on: the file is not that package's, and may be older. Reinstall the package.");
    }

    /**
     * The Version of the named package's stanza for {@code architecture} in the contents of dpkg's
     * status file, or null unless that stanza says the package is installed. dpkg's Status is "want
     * flag state": only the error flag (ok, not reinstreq) and the state (installed: not half-unpacked,
     * not removed with its configuration left behind) say what is on disk. The selection (install,
     * hold, deinstall, purge) is only what apt is to do next - a held package is as installed as any
     * other - so it is not checked.
     */
    static String installedVersion(byte[] status, String name, String architecture) {
        if (name == null || name.isEmpty() || architecture == null || architecture.isEmpty())
            return null;

        // Stanzas are separated by blank lines; a field is "Name: value" at the start of a line, and a
        // line that starts with a space or tab continues the field above it. The names compared are
        // ASCII, so any single-byte charset reads them.
        var stanza = new ArrayList<String>();
        var lines = new String(status, StandardCharsets.ISO_8859_1).split("\n", -1);
        for (var i = 0; i <= lines.length; i++) {
            var line = i == lines.length ? "" : lines[i].endsWith("\r") ? lines[i].substring(0, lines[i].length() - 1) : lines[i];
            if (!line.isEmpty()) {
                stanza.add(line);
                continue;
            }
            var fields = fields(stanza);
            stanza.clear();
            if (!name.equals(fields.get("Package")) || !architecture.equals(fields.get("Architecture")))
                continue;
            var state = fields.getOrDefault("Status", "").split("[ \t]+");
            var version = fields.getOrDefault("Version", "");
            return state.length == 3 && state[1].equals("ok") && state[2].equals("installed") && !version.isEmpty() ? version : null;
        }
        return null;
    }

    // A stanza's fields; none if it repeats one. dpkg never writes a field twice, and a stanza that
    // does can't be trusted to mean what its first, or its last, copy says.
    private static Map<String, String> fields(List<String> stanza) {
        var fields = new HashMap<String, String>();
        for (var line : stanza) {
            var colon = line.indexOf(':');
            if (line.charAt(0) == ' ' || line.charAt(0) == '\t' || colon < 0)
                continue;
            if (fields.put(line.substring(0, colon), line.substring(colon + 1).strip()) != null)
                return Map.of();
        }
        return fields;
    }

    /** A package version's major, minor and patch numbers, and whether it is a pre-release of them. */
    record Version(int major, int minor, int patch, boolean prerelease) {
    }

    /**
     * Reads the version in the library's note, as Cargo writes it: major.minor.patch and optionally "-"
     * and a pre-release. Unlike a package's version ({@link #parse}), it has no epoch or revision, and
     * "-" starts a pre-release. Null for anything else.
     */
    static Version parseStated(String text) {
        var match = STATED_VERSION.matcher(text);
        if (!match.matches())
            return null;
        var numbers = new int[MINIMUM.length];
        for (var i = 0; i < numbers.length; i++) {
            try {
                numbers[i] = Integer.parseInt(match.group(i + 1));
            } catch (NumberFormatException e) {
                return null; // digits alone, but too large
            }
            if (numbers[i] > 0xFFFF)
                return null;
        }
        return new Version(numbers[0], numbers[1], numbers[2], match.group(4) != null);
    }

    /**
     * Reads major.minor.patch from a Debian package version ([epoch:]upstream[-revision]), or returns
     * null. It is a pre-release when the upstream version continues with '~', which sorts before the
     * plain version (0.9.2~rc1 is older than 0.9.2). Anything else after the patch number (+build, a
     * fourth field) is at or after it and is ignored.
     */
    static Version parse(String text) {
        var rest = text.substring(text.indexOf(':') + 1);
        var revision = rest.lastIndexOf('-');
        if (revision >= 0)
            rest = rest.substring(0, revision);

        var numbers = new int[MINIMUM.length];
        for (var i = 0; i < numbers.length; i++) {
            if (i > 0) {
                if (!rest.startsWith("."))
                    return null;
                rest = rest.substring(1);
            }
            var value = 0;
            var digits = 0;
            for (; digits < rest.length() && rest.charAt(digits) >= '0' && rest.charAt(digits) <= '9'; digits++) {
                value = value * 10 + (rest.charAt(digits) - '0');
                if (value > 0xFFFF)
                    return null;
            }
            if (digits == 0)
                return null;
            numbers[i] = value;
            rest = rest.substring(digits);
        }
        return new Version(numbers[0], numbers[1], numbers[2], rest.startsWith("~"));
    }

    /**
     * What dpkg's status file holds, which says which release the installed library is and so must pass
     * the same path checks as the library itself. Empty on a host with no dpkg database.
     */
    static byte[] readStatus() {
        var resolved = LinuxNativeLibraryLoader.resolveTrusted(STATUS_PATH, UnixFileType.REGULAR_FILE, LinuxNative::statusOrNull, LinuxNative::readLink, true);
        if (resolved == null)
            return new byte[0];

        byte[] status;
        try (var stream = Files.newInputStream(Path.of(resolved))) {
            status = stream.readNBytes(STATUS_LIMIT + 1);
        } catch (IOException e) {
            throw new SecurityException("Could not read '" + resolved + "' to find the installed " + PACKAGE_NAME + " package's version.", e);
        }
        if (status.length > STATUS_LIMIT)
            throw new SecurityException("'" + resolved + "' is larger than " + STATUS_LIMIT + " bytes; refusing to read it to find the installed "
                    + PACKAGE_NAME + " package's version.");
        return status;
    }

    /**
     * Asks rpm, at its path, which package owns each of {@code paths}, and returns the version of the
     * first owned by one of {@code names} ({@link #rpmOwnerVersion}). Null on a host with no rpm, or
     * when rpm fails, doesn't answer in time, or no such package owns any of them.
     *
     * @throws SecurityException rpm fails the path checks
     */
    static String rpmVersion(String rpm, List<String> paths, List<String> names) {
        var resolved = LinuxNativeLibraryLoader.resolveTrusted(rpm, UnixFileType.REGULAR_FILE, LinuxNative::statusOrNull, LinuxNative::readLink, true);
        if (resolved == null)
            return null;
        for (var path : paths) {
            var output = queryRpm(resolved, path);
            var version = output == null ? null : rpmOwnerVersion(output, names);
            if (version != null)
                return version;
        }
        return null;
    }

    /**
     * Reads what {@code rpm --query --file --queryformat} {@link #RPM_QUERY_FORMAT} printed for the
     * library: the version of the one package that owns it, when that is one of {@code names}. Several
     * owners, another package, or anything that isn't "name version" is no version.
     */
    static String rpmOwnerVersion(String output, List<String> names) {
        var end = output.length();
        while (end > 0 && output.charAt(end - 1) == '\n')
            end--;
        var line = output.substring(0, end);
        var fields = line.strip().split("[ \t]+");
        return line.indexOf('\n') < 0 && fields.length == 2 && names.contains(fields[0]) ? fields[1] : null;
    }

    // rpm's answer for one file, or null if it gave none. It runs never through a shell, with an
    // environment of its own (no PATH, no HOME, so no ~/.rpmmacros, nothing from this process's), and
    // nothing on its standard input.
    private static String queryRpm(String rpm, String path) {
        var builder = new ProcessBuilder(rpm, "--query", "--file", "--queryformat", RPM_QUERY_FORMAT, "--", path);
        builder.environment().clear();
        builder.environment().put("LC_ALL", "C");
        builder.redirectError(ProcessBuilder.Redirect.DISCARD);

        Process process;
        try {
            process = builder.start();
        } catch (IOException e) {
            return null;
        }
        try {
            process.getOutputStream().close();
            var output = CompletableFuture.supplyAsync(() -> readAtMost(process.getInputStream(), RPM_OUTPUT_LIMIT + 1), task -> Thread.ofVirtual().start(task));
            if (!process.waitFor(RPM_TIMEOUT_SECONDS, TimeUnit.SECONDS) || process.exitValue() != 0)
                return null;
            var bytes = output.join();
            return bytes.length > RPM_OUTPUT_LIMIT ? null : new String(bytes, StandardCharsets.UTF_8);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new SecurityException("Interrupted while asking rpm which package installed '" + path + "'; refusing to load it.", e);
        } catch (IOException | CompletionException e) {
            return null;
        } finally {
            process.destroyForcibly();
        }
    }

    // The first limit bytes; the rest is read and dropped, so the writer never stalls on a full pipe.
    private static byte[] readAtMost(InputStream stream, int limit) {
        try (stream) {
            var bytes = stream.readNBytes(limit);
            stream.transferTo(OutputStream.nullOutputStream());
            return bytes;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
