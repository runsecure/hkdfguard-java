package io.github.runsecure.hkdfguard.abstractions;

import io.github.runsecure.hkdfguard.diagnostics.LogText;
import java.util.Objects;

/** Where a ring's ephemeral keys keep their DEKs. */
public enum EphemeralKeyStorage {
    /**
     * A random DEK in this process's memory, with no KEK: protected only by the process's memory.
     * The default, and the only kind where no native library is installed.
     */
    MANAGED("Managed"),

    /**
     * A DEK the native library generates, wraps under the service's KEK and keeps in its protected
     * memory; the ring holds only the wrapped payload. Needs a native library that holds wrapped keys.
     */
    NATIVE("Native");

    private final String portableName;

    EphemeralKeyStorage(String portableName) {
        this.portableName = portableName;
    }

    /** The name every port and every options file uses: "Managed" or "Native". */
    public String portableName() {
        return portableName;
    }

    /**
     * The storage named {@code name}, ignoring case.
     *
     * @throws NullPointerException     name is null
     * @throws IllegalArgumentException name names no storage
     */
    public static EphemeralKeyStorage fromName(String name) {
        Objects.requireNonNull(name, "name");
        for (var storage : values()) {
            if (storage.portableName.equalsIgnoreCase(name))
                return storage;
        }
        throw new IllegalArgumentException("'" + LogText.quote(name) + "' is not an ephemeral key storage; use Managed or Native.");
    }
}
