/**
 Reads files only from where no untrusted account could have written or replaced them, through
 * {@link io.github.runsecure.hkdfguard.securefile.TrustedFile}: secrets files and certificates. Not
 * key files: only the native library reads a key file, with its own checks (hkdfguard-dotnet
 * docs/specs/native-integration-v1.md D13), and no Java check is applied to one. Grant this module, and
 * io.github.runsecure.hkdfguard.platform, which makes the permission checks' system calls, native
 * access with the JVM option
 * {@code --enable-native-access=io.github.runsecure.hkdfguard.securefile,io.github.runsecure.hkdfguard.platform}.
 */
module io.github.runsecure.hkdfguard.securefile {
    requires transitive io.github.runsecure.hkdfguard.abstractions;
    requires io.github.runsecure.hkdfguard.platform;

    exports io.github.runsecure.hkdfguard.securefile;
}
