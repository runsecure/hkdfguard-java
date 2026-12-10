/**
 * Linux credentials through systemd-creds:
 * {@link io.github.runsecure.hkdfguard.systemdcredentials.SystemdCredentials} encrypts and decrypts
 * them, bound to this machine's host key, TPM or both, and
 * {@link io.github.runsecure.hkdfguard.systemdcredentials.SystemdCredentialSource} is a protected
 * read-only cache over them and the credentials systemd decrypts for a service. Credentials are read
 * through {@code hkdfguard-securefile}'s TrustedFile, so grant that module, and
 * io.github.runsecure.hkdfguard.platform, native access with the JVM option
 * {@code --enable-native-access=io.github.runsecure.hkdfguard.securefile,io.github.runsecure.hkdfguard.platform}.
 */
module io.github.runsecure.hkdfguard.systemdcredentials {
    requires transitive io.github.runsecure.hkdfguard.abstractions;
    requires transitive io.github.runsecure.hkdfguard.cache;
    requires transitive io.github.runsecure.hkdfguard.securefile;
    // UnixSystem: the user this process runs as, who may own its credentials directory.
    requires jdk.security.auth;

    exports io.github.runsecure.hkdfguard.systemdcredentials;
}
