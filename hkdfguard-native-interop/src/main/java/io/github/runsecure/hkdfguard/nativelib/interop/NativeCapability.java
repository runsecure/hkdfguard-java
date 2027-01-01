package io.github.runsecure.hkdfguard.nativelib.interop;

/**
 * A function group the loaded native library exports, found once, when it is first loaded. A
 * group is present only when every function in it is (hkdfguard-dotnet
 * docs/specs/native-integration-v1.md §5.2). Every 0.9.4 library exports {@link #AEAD},
 * {@link #HARDENING} and {@link #WRAPPED}; only the Linux library exports {@link #SECRETS}. A
 * missing group means an older or broken install, except {@link #SECRETS} off Linux. The
 * counterpart of .NET's {@code NativeCapabilities}.
 */
public enum NativeCapability {
    /** hkdfguard_encrypt and hkdfguard_decrypt (ADR-0003). */
    AEAD(1, "hkdfguard_encrypt", "hkdfguard_decrypt"),

    /**
     * hkdfguard_open_secret_file and hkdfguard_unwrap_secret: Linux only. On macOS and Windows a
     * certificate comes from the keychain or the certificate store, which need no password, so
     * their libraries never export this group.
     */
    SECRETS(2, "hkdfguard_open_secret_file", "hkdfguard_unwrap_secret"),

    /** hkdfguard_harden_process_with_flags. */
    HARDENING(4, "hkdfguard_harden_process_with_flags"),

    /**
     * hkdfguard_generate_and_wrap_dek, hkdfguard_encrypt_wrapped, hkdfguard_decrypt_wrapped and
     * hkdfguard_wrapped_key_release (ADR-0005): what native ephemeral keys need.
     */
    WRAPPED(8, "hkdfguard_generate_and_wrap_dek", "hkdfguard_encrypt_wrapped", "hkdfguard_decrypt_wrapped",
            "hkdfguard_wrapped_key_release");

    private final int bit;
    private final java.util.List<String> exports;

    NativeCapability(int bit, String... exports) {
        this.bit = bit;
        this.exports = java.util.List.of(exports);
    }

    /** This group's bit, as .NET's NativeCapabilities numbers it. */
    public int bit() {
        return bit;
    }

    /** The exports the group consists of. */
    public java.util.List<String> exports() {
        return exports;
    }

    /** The groups in a bitwise OR of {@link #bit()}s. */
    public static java.util.Set<NativeCapability> fromBits(int bits) {
        var set = java.util.EnumSet.noneOf(NativeCapability.class);
        for (var capability : values()) {
            if ((bits & capability.bit) == capability.bit)
                set.add(capability);
        }
        return java.util.Collections.unmodifiableSet(set);
    }
}
