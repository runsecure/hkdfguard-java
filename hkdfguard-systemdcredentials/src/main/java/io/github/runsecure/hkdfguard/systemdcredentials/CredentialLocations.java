package io.github.runsecure.hkdfguard.systemdcredentials;

import io.github.runsecure.hkdfguard.securefile.KeyFileTrust;
import io.github.runsecure.hkdfguard.securefile.TrustedFile;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Locale;

/**
 * Where a credential may be read from: only a file that no one but root and the trusted principals
 * could have written or replaced, checked by hkdfguard-securefile's {@link TrustedFile} - every
 * directory above it, and every symbolic link on the way, included. A credential's value is
 * whatever its file holds, so whoever can replace the file, or point the lookup at another one,
 * chooses the value.
 */
final class CredentialLocations {
    private CredentialLocations() {
    }

    /**
     * The checked location of the file at {@code path}, or null if nothing is there.
     *
     * @throws UncheckedIOException its location isn't trusted, it isn't a regular file, this account
     *                              may not read it (each an AccessDeniedException), or it couldn't be examined
     */
    static Path trustedOrNull(Path path, KeyFileTrust trust) {
        try {
            return TrustedFile.requireTrustedLocation(path, trust);
        } catch (NoSuchFileException e) {
            return null;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * {@code trust}, with the user this process runs as trusted too, on Linux and macOS: systemd
     * hands a service its credentials in a directory that, depending on systemd's version and the
     * file system, root owns or the service's own user does. Unchanged on Windows, where there is
     * no systemd.
     */
    static KeyFileTrust withThisUser(KeyFileTrust trust) {
        if (System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows"))
            return trust;
        var users = new ArrayList<>(trust.unixUserIds());
        users.add(new com.sun.security.auth.module.UnixSystem().getUid());
        return new KeyFileTrust(trust.windowsPrincipals(), users, trust.unixGroupIds());
    }
}
