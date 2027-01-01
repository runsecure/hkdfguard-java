package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** The Linux library's version floor. The cases are those of the Go port's linuxversion_test.go. */
class LinuxPackageVersionTest {
    private static final String LIBRARY = "/usr/lib/x86_64-linux-gnu/libhkdfguard.so.1";

    // A dpkg status file holding other packages around one stanza.
    private static byte[] dpkgStatus(String stanza) {
        return ("""
                Package: libc6
                Status: install ok installed
                Priority: optional
                Architecture: amd64
                Multi-Arch: same
                Version: 2.39-0ubuntu8.4
                Description: GNU C Library: Shared libraries
                 Contains the standard libraries that are used by nearly all programs on
                 the system.
                 Package: libhkdfguard1
                 Version: 9.9.9

                """ + stanza + """


                Package: zlib1g
                Status: install ok installed
                Architecture: amd64
                Version: 1:1.3.dfsg-3.1ubuntu2.1
                """).getBytes(StandardCharsets.UTF_8);
    }

    private static String stanza(String status, String architecture, String version) {
        return "Package: libhkdfguard1\nStatus: " + status + "\nPriority: optional\nSection: libs\nArchitecture: " + architecture
                + "\nMulti-Arch: same\nVersion: " + version + "\nDescription: HkdfGuard native KMS library";
    }

    private static void require(byte[] status) {
        LinuxPackageVersion.requireVersion(LIBRARY, "amd64", LinuxPackageVersion.installedVersion(status, LinuxPackageVersion.PACKAGE_NAME, "amd64"));
    }

    private static void assertRefused(byte[] status, String... expected) {
        var message = assertThrows(SecurityException.class, () -> require(status)).getMessage();
        for (var text : expected)
            assertTrue(message.contains(text), message);
    }

    @Test
    void theMinimumVersion_IsZeroNineFour() {
        assertEquals("0.9.4", LinuxPackageVersion.MINIMUM_LIBRARY_VERSION);
    }

    @ParameterizedTest
    @ValueSource(strings = {"0.9.4", "0.9.4-1", "0.9.4-1ubuntu1~24.04", "1:0.9.4-1", "0.9.4+build.7-1", "0.9.4.1", "0.9.5~rc1"})
    void releasesFromTheMinimum_ThatHaveNoNote_AreAccepted(String version) {
        assertDoesNotThrow(() -> require(dpkgStatus(stanza("install ok installed", "amd64", version))));
    }

    // From 0.9.5 on, the package's file has a version note: one without isn't the package's.
    @ParameterizedTest
    @ValueSource(strings = {"0.9.5", "0.9.5-1", "0.9.5-1~ubuntu24.04.1", "0.9.10", "0.10.0-1", "1.0.0", "1:0.9.5-1"})
    void withoutANote_aPackageWhoseFileWouldHaveOne_IsRefused(String version) {
        assertRefused(dpkgStatus(stanza("install ok installed", "amd64", version)), "not that package's", version, LIBRARY);
    }

    @ParameterizedTest
    @ValueSource(strings = {"0.9.4", "0.9.5", "0.9.5-rc.1", "0.9.10", "0.10.0", "1.0.0", "1.0.0-alpha-2", "65535.65535.65535"})
    void aStatedVersion_FromTheMinimumOn_IsAccepted(String version) {
        assertDoesNotThrow(() -> LinuxPackageVersion.requireStatedVersion(LIBRARY, version));
    }

    @ParameterizedTest
    @ValueSource(strings = {"0.9.3", "0.9.4-rc.1", "0.8.65535", "0.0.0"})
    void anOlderStatedVersion_IsRefused(String version) {
        var message = assertThrows(SecurityException.class, () -> LinuxPackageVersion.requireStatedVersion(LIBRARY, version)).getMessage();
        assertTrue(message.contains("older than the minimum") && message.contains("0.9.4") && message.contains(version) && message.contains(LIBRARY), message);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "0.9", "0.9.5.1", "v0.9.5", "0.9.5-", "0.9.5~rc1", "0.9.5 ", "0.9.5\n", "0.9.5\0", "1:0.9.5", "+1.0.0", "1.0.65536", "1..0",
            "1.0.0-a\nb", "99999999999999999999.0.0"})
    void aStatedVersionItCannotRead_IsRefused(String version) {
        var message = assertThrows(SecurityException.class, () -> LinuxPackageVersion.requireStatedVersion(LIBRARY, version)).getMessage();
        assertTrue(message.contains("can't read") && message.contains(LIBRARY) && message.indexOf('\n') < 0, message);
    }

    @ParameterizedTest
    @ValueSource(strings = {"install ok installed", "hold ok installed", "deinstall ok installed", "purge ok installed", "unknown ok installed"})
    void anInstalledPackage_IsAccepted_WhateverItsSelection(String status) {
        // apt-mark hold changes only the selection, the first word of Status.
        assertDoesNotThrow(() -> require(dpkgStatus(stanza(status, "amd64", "0.9.4-1"))));
        assertRefused(dpkgStatus(stanza(status, "amd64", "0.9.3-1")), "older than the minimum");
    }

    @ParameterizedTest
    @ValueSource(strings = {"0.9.3", "0.9.3-9", "0.9.2", "0.9.1", "0.9.0", "0.8.65535", "0.0.0", "0.9.4~rc1", "0.9.4~rc1-1", "9:0.9.3-1"})
    void anOlderPackage_IsRefused(String version) {
        assertRefused(dpkgStatus(stanza("install ok installed", "amd64", version)), "older than the minimum", "0.9.4", version, LIBRARY);
    }

    @ParameterizedTest
    @ValueSource(strings = {"0.9", "0.9.", "v0.9.2", "0.9.x", "2024.65536.1", ".9.2", "-1", "0..2", "99999999999999999999.0.0"})
    void aVersionItCannotRead_IsRefused(String version) {
        assertRefused(dpkgStatus(stanza("install ok installed", "amd64", version)), "not one this package can read", LIBRARY);
    }

    @Test
    void aLibraryDpkgHasNoInstalledRecordOf_IsRefused() {
        var cases = new LinkedHashMap<String, byte[]>();
        cases.put("no database", new byte[0]);
        cases.put("no such package", dpkgStatus("Package: other\nStatus: install ok installed\nArchitecture: amd64\nVersion: 1.0.0"));
        for (var status : List.of("deinstall ok config-files", "install ok half-installed", "install ok unpacked", "install reinstreq installed",
                "hold reinstreq installed", "hold ok half-installed", "hold ok config-files", "ok installed", "hold ok installed extra"))
            cases.put(status, dpkgStatus(stanza(status, "amd64", "1.0.0")));
        cases.put("no status", "Package: libhkdfguard1\nArchitecture: amd64\nVersion: 1.0.0".getBytes(StandardCharsets.UTF_8));
        cases.put("another architecture", dpkgStatus(stanza("install ok installed", "arm64", "1.0.0")));
        cases.put("no version", dpkgStatus("Package: libhkdfguard1\nStatus: install ok installed\nArchitecture: amd64"));
        cases.put("a repeated version field", dpkgStatus(stanza("install ok installed", "amd64", "0.9.0") + "\nVersion: 1.0.0"));
        cases.put("only inside a description", ("Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.39\n"
                + "Description: text\n Package: libhkdfguard1\n Status: install ok installed\n Architecture: amd64\n Version: 1.0.0\n").getBytes(StandardCharsets.UTF_8));

        cases.forEach((name, status) -> assertRefused(status, "can't be established", LinuxPackageVersion.PACKAGE_NAME, LIBRARY));
    }

    @Test
    void installedVersion_ReadsTheStanzaForTheProcessArchitecture() {
        var status = new String(dpkgStatus(stanza("install ok installed", "arm64", "0.9.1") + "\n\n" + stanza("install ok installed", "amd64", "0.9.4-1")),
                StandardCharsets.UTF_8);
        for (var text : List.of(status, status.replace("\n", "\r\n"))) {
            var bytes = text.getBytes(StandardCharsets.UTF_8);
            assertEquals("0.9.4-1", LinuxPackageVersion.installedVersion(bytes, "libhkdfguard1", "amd64"));
            assertEquals("0.9.1", LinuxPackageVersion.installedVersion(bytes, "libhkdfguard1", "arm64"));
            assertEquals("1:1.3.dfsg-3.1ubuntu2.1", LinuxPackageVersion.installedVersion(bytes, "zlib1g", "amd64"));
            assertNull(LinuxPackageVersion.installedVersion(bytes, "", "amd64"));
            assertNull(LinuxPackageVersion.installedVersion(bytes, "libhkdfguard1", null));
            assertNull(LinuxPackageVersion.installedVersion(bytes, "libhkdfguard", "amd64"));
        }
    }

    @Test
    void packageArchitecture_CoversEveryArchitectureTheLoaderHasALocationFor() {
        assertEquals("amd64", LinuxPackageVersion.packageArchitecture(CpuArchitecture.X64));
        assertEquals("arm64", LinuxPackageVersion.packageArchitecture(CpuArchitecture.ARM64));
        Stream.of(CpuArchitecture.values()).filter(a -> a != CpuArchitecture.X64 && a != CpuArchitecture.ARM64)
                .forEach(a -> assertNull(LinuxPackageVersion.packageArchitecture(a)));
    }

    @Test
    void rpmOwnerVersion_IsTheOneOwningPackagesVersion_WhenItIsTheLibrarysPackage() {
        var names = LinuxPackageVersion.RPM_PACKAGE_NAMES;
        assertEquals("0.9.4", LinuxPackageVersion.rpmOwnerVersion("hkdfguard-libs 0.9.4\n", names));
        assertEquals("1.0.0", LinuxPackageVersion.rpmOwnerVersion("libhkdfguard1 1.0.0\n", names));
        assertEquals("0.9.4", LinuxPackageVersion.rpmOwnerVersion("hkdfguard-libs 0.9.4", names));
        for (var output : List.of("", "\n",
                "glibc 2.39\n", // another package owns the file
                "hkdfguard-libs 0.9.4\nhkdfguard-evil 9.9.9\n", // owned twice
                "hkdfguard-libs 0.9.4\nhkdfguard-libs 0.9.5\n", // two installed versions
                "hkdfguard-libs\n", // no version
                "hkdfguard-libs 0.9.4 extra\n", // not "name version"
                "file /usr/lib64/libhkdfguard.so.1 is not owned")) // rpm's own message
            assertNull(LinuxPackageVersion.rpmOwnerVersion(output, names), output);
    }

    @Test
    void requireVersion_AppliesTheFloorToAnRpmVersion_AndNamesItsPackage() {
        assertDoesNotThrow(() -> LinuxPackageVersion.requireVersion(LIBRARY, "amd64", "0.9.4"));
        assertTrue(assertThrows(SecurityException.class, () -> LinuxPackageVersion.requireVersion(LIBRARY, "amd64", "0.9.3")).getMessage()
                .contains("older than the minimum"));
        var none = assertThrows(SecurityException.class, () -> LinuxPackageVersion.requireVersion(LIBRARY, "amd64", null)).getMessage();
        assertTrue(none.contains("can't be established") && none.contains("rpm") && none.contains("hkdfguard-libs"), none);
    }

    // --- Against this host's own package manager --------------------------------------------------

    private static final Path LIBC = Stream.of("/usr/lib64/libc.so.6", "/usr/lib/libc.so.6", "/lib64/libc.so.6").map(Path::of)
            .filter(Files::exists).findFirst().orElse(null);

    @Test
    @EnabledOnOs(OS.LINUX)
    void readStatus_ReadsThisHostsDpkgDatabase() {
        Assumptions.assumeTrue(Files.exists(Path.of(LinuxPackageVersion.STATUS_PATH)), "No dpkg database.");

        // libc6 is installed for the process's architecture on every dpkg host.
        assertNotNull(LinuxPackageVersion.installedVersion(LinuxPackageVersion.readStatus(), "libc6",
                LinuxPackageVersion.packageArchitecture(CpuArchitecture.current())));
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    void rpmVersion_ReadsTheOwningPackagesVersion(@TempDir Path directory) throws IOException {
        Assumptions.assumeTrue(Files.exists(Path.of(LinuxPackageVersion.RPM_PATH)) && LIBC != null, "No rpm, or no libc.so.6 to ask it about.");
        var rpm = LinuxPackageVersion.RPM_PATH;

        // A file glibc owns stands in for the library, whose package isn't installed here.
        assertNotNull(LinuxPackageVersion.rpmVersion(rpm, List.of(LIBC.toString()), List.of("glibc")));
        assertNull(LinuxPackageVersion.rpmVersion(rpm, List.of(LIBC.toString()), LinuxPackageVersion.RPM_PACKAGE_NAMES));
        var unowned = Files.createFile(directory.resolve("libhkdfguard.so.1")).toString();
        assertNull(LinuxPackageVersion.rpmVersion(rpm, List.of(unowned, "/usr/lib64/no-such-library.so.1"), List.of("glibc")));
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    void rpmVersion_WithNoRpm_IsNoVersion() {
        assertNull(LinuxPackageVersion.rpmVersion("/usr/bin/no-such-rpm", List.of("/usr/lib64/libc.so.6"), List.of("glibc")));
    }

    @Test
    @EnabledOnOs(OS.LINUX)
    void rpmVersion_WithAnRpmOutsideTheTrustedPaths_RefusesTheLoad(@TempDir Path directory) throws IOException {
        var fake = Files.writeString(directory.resolve("rpm"), "#!/bin/sh\necho 'glibc 9.9.9'\n");
        Files.setPosixFilePermissions(fake, PosixFilePermissions.fromString("rwxrwxrwx")); // refused even as root's own file

        assertThrows(SecurityException.class, () -> LinuxPackageVersion.rpmVersion(fake.toString(), List.of("/usr/lib64/libc.so.6"), List.of("glibc")));
    }
}
