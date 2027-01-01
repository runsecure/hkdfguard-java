package io.github.runsecure.hkdfguard.abstractions;

import io.github.runsecure.hkdfguard.diagnostics.LogText;
import java.util.Objects;

/**
 * The AEAD a data encryption key is used with. A DEK has exactly one, for its whole life: the
 * stored value doesn't record it, so every reader of a key must be configured with the same one.
 * Each constant carries the native library's HKDFGUARD_AEAD_* value, so it passes through
 * unchanged, and the name the other ports and the options use ("Aes256Gcm", "ChaCha20Poly1305").
 */
public enum AeadAlgorithm {
    /** AES-256-GCM keyed by the DEK itself (HKDFGUARD_AEAD_AES_256_GCM). */
    AES_256_GCM(1, "Aes256Gcm"),

    /** ChaCha20-Poly1305 keyed by a subkey derived from the DEK (HKDFGUARD_AEAD_CHACHA20_POLY1305). */
    CHACHA20_POLY1305(2, "ChaCha20Poly1305");

    private final int nativeValue;
    private final String portableName;

    AeadAlgorithm(int nativeValue, String portableName) {
        this.nativeValue = nativeValue;
        this.portableName = portableName;
    }

    /** The native library's HKDFGUARD_AEAD_* constant. */
    public int nativeValue() {
        return nativeValue;
    }

    /** The name every port and every options file uses: "Aes256Gcm" or "ChaCha20Poly1305". */
    public String portableName() {
        return portableName;
    }

    /**
     * The algorithm named {@code name}: its portable name ("Aes256Gcm") or this enum's constant name
     * ("AES_256_GCM"), ignoring case.
     *
     * @throws NullPointerException     name is null
     * @throws IllegalArgumentException name names no algorithm
     */
    public static AeadAlgorithm fromName(String name) {
        Objects.requireNonNull(name, "name");
        for (var algorithm : values()) {
            if (algorithm.portableName.equalsIgnoreCase(name) || algorithm.name().equalsIgnoreCase(name))
                return algorithm;
        }
        throw new IllegalArgumentException("'" + LogText.quote(name) + "' is not an AEAD algorithm; use Aes256Gcm or ChaCha20Poly1305.");
    }
}
