package io.github.runsecure.hkdfguard.dataencryptionkey;

import io.github.runsecure.hkdfguard.abstractions.DataProtector;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatProvider;
import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import io.github.runsecure.hkdfguard.abstractions.ProtectedCacheBase;
import io.github.runsecure.hkdfguard.abstractions.ProtectedConfigurationPurpose;
import java.util.Objects;

/**
 * Creates {@link DataProtector}s over any {@link KeyRing} - an application's own, not only
 * {@link KeyRingImpl}, whose {@link KeyRingImpl#createProtector} comes here with its own format
 * provider. Every protector follows the same rules, whichever ring it is over.
 */
public final class DataProtectors {
    private DataProtectors() {
    }

    /**
     * A protector bound to {@code keyRing}: encrypt resolves the current version on every call, and
     * decrypt the version each formatted value names.
     *
     * @param keyRing        the ring whose keys protect and reveal values
     * @param name           the protector's Additional Authenticated Data on every encrypt/decrypt
     * @param formatProvider formats and parses every value the protector produces
     * @return the protector
     * @throws NullPointerException     an argument is null
     * @throws IllegalArgumentException name is empty - an empty purpose binds nothing - or is
     *                                  {@linkplain #isReserved reserved}, or isn't valid UTF-16
     */
    public static DataProtector create(KeyRing keyRing, String name, EncryptedFormatProvider formatProvider) {
        Objects.requireNonNull(keyRing, "keyRing");
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(formatProvider, "formatProvider");
        if (name.isEmpty())
            throw new IllegalArgumentException("A protector name must not be empty.");
        if (name.startsWith(ProtectedCacheBase.AAD_PREFIX))
            throw new IllegalArgumentException("Protector names starting with '" + ProtectedCacheBase.AAD_PREFIX
                    + "' are reserved for ProtectedCache's entries.");
        if (isReserved(name))
            throw new IllegalArgumentException("Protector names starting with '" + RESERVED_PREFIX + "' are reserved for HkdfGuard's own "
                    + "AADs, apart from the purposes it publishes for protectors (" + String.join(", ", PUBLISHED_PURPOSE_PREFIXES) + "...).");

        return new DataProtectorImpl(name, keyRing, formatProvider);
    }

    /** The prefix of every AAD HkdfGuard uses itself. */
    static final String RESERVED_PREFIX = "HkdfGuard.";

    /**
     * The purposes under {@link #RESERVED_PREFIX} an application creates protectors with:
     * configuration values (ProtectedConfigurationPurpose, and its PREFIX alone, the purpose values
     * shared before each was bound to its name), and the token and password purposes of
     * the HashiCorp Vault client and cache (VaultClient.TOKEN_PURPOSE, VaultTlsOptions.PASSWORD_PURPOSE,
     * HashiCorpVaultSecretCacheImpl.TOKEN_PURPOSE).
     */
    static final java.util.List<String> PUBLISHED_PURPOSE_PREFIXES = java.util.List.of(
            ProtectedConfigurationPurpose.PREFIX + ":", "HkdfGuard.Integration.", "HkdfGuard.Cache.");

    /**
     * Whether name is one of HkdfGuard's own AADs - the health probe's ("HkdfGuard.Health"), the
     * native library's ("HkdfGuard.Native:open"), a protected cache's entries' - or one it may add:
     * every name starting {@value #RESERVED_PREFIX} but a {@linkplain #PUBLISHED_PURPOSE_PREFIXES
     * published purpose}. A protector can't be made with one, so none of its values could pass as
     * one of those, or the other way round.
     */
    static boolean isReserved(String name) {
        // The shared purpose configuration values were written under before each was bound to its
        // name: a migration reads them with it.
        if (!name.startsWith(RESERVED_PREFIX) || name.equals(ProtectedConfigurationPurpose.PREFIX))
            return false;
        for (var published : PUBLISHED_PURPOSE_PREFIXES) {
            if (name.startsWith(published))
                return false;
        }
        return true;
    }
}
