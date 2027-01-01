package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;

/**
 * Shared surface over a platform's native HkdfGuard library. The library holds every KEK and every
 * DEK on its host: it encrypts and decrypts with a key file's DEK inside its own protected memory,
 * generates and wraps the DEKs of native ephemeral keys, and hardens the process. Its functions are
 * identical in shape across platforms, and so are their status codes ({@link NativeStatus}).
 * <p>
 * Internal to the native interop module: this package is not exported.
 */
public abstract class AbstractHkdfGuardNativeLibrary {
    /** HKDFGUARD_OK. */
    public static final int OK = 0;

    /** HKDFGUARD_WRAPPED_MAX_LEN: a buffer this long always holds a wrapped payload. */
    public static final int WRAPPED_MAX_LENGTH = 284;

    /**
     * hkdfguard_harden_process_with_flags' HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE: fail unless
     * no other process of the same user can debug or inject into this one. Same bit on every
     * platform.
     */
    public static final int HARDEN_REQUIRE_PROTECTED_SIGNATURE = 0x1;

    protected AbstractHkdfGuardNativeLibrary() {
    }

    /**
     * What a non-{@link #OK} status means, for error messages - or null when the code is unknown.
     * This platform's own advice where it has some ({@link #describeOnPlatform}), and otherwise
     * {@link NativeStatus#description()}.
     */
    public String describeStatus(int status) {
        var known = NativeStatus.fromCode(status);
        if (known == null || known == NativeStatus.OK)
            return null;
        var specific = describeOnPlatform(known);
        return specific != null ? specific : known.description();
    }

    /**
     * What a status means on this platform, naming its settings and folders, or null to use the
     * shared description.
     */
    protected String describeOnPlatform(NativeStatus status) {
        return null;
    }

    /**
     * This platform's library's functions, loading and verifying it on the first call. A failed
     * load isn't cached, so a fixed installation is picked up on the next call.
     *
     * @throws NativeLibraryNotFoundException the library is not installed
     * @throws SecurityException              the installed library failed verification
     */
    public abstract NativeApi api();

    /** The verified path the library was loaded from, loading it first if it hasn't been. */
    public abstract String libraryPath();

    /**
     * The library's version, major.minor.patch, loading it first if it hasn't been; null where the
     * platform's library carries none the loader reads (Linux).
     */
    public abstract String libraryVersion();

    /**
     * Generates a fresh, random DEK inside the library and wraps it under the persistent KEK
     * identified by {@code service}. The DEK never crosses this boundary; the payload is not secret.
     *
     * @return {@link #OK} and the number of bytes written; or a negative status - with, on a
     *         buffer-too-small failure, the required capacity
     */
    public abstract NativeResult generateAndWrapDek(String service, byte[] destination);

    /**
     * Makes this process's memory harder to recover, through hkdfguard_harden_process_with_flags -
     * on every platform: no crash dumps of its memory, and no debugger attach or memory reads by
     * other processes of the same user. What that takes differs per platform; see
     * NativeProcessHardening.
     *
     * @param flags a bitwise OR of the HKDFGUARD_HARDEN_* flags ({@link #HARDEN_REQUIRE_PROTECTED_SIGNATURE}), or 0
     * @return {@link #OK} on success, or a negative status: PROCESS_HARDENING_FAILED, or
     *         INVALID_ARGUMENT for an unknown flag
     */
    public abstract int hardenProcess(int flags);
}
