package io.github.runsecure.hkdfguard.abstractions;

import java.io.Serial;

/**
 * A key can no longer encrypt; rotate it. Decryption still works. Thrown by encrypt when a managed
 * key reaches its encryption budget, or when the native library refuses to encrypt under a key (its
 * policy's encryption limit or age, {@code encrypt_max_age_seconds}). A key ring rotates an
 * ephemeral key early when its current one throws this; a key file is replaced by deploying a new
 * one at a higher version.
 */
public class EncryptionLimitReachedException extends CryptographicException {
    @Serial
    private static final long serialVersionUID = 1L;

    /** @param message which key reached its limit, and what to do about it */
    public EncryptionLimitReachedException(String message) {
        super(message);
    }
}
