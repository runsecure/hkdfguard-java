package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;

/**
 * Binds libhkdfguard.dylib (see the hkdfguard.h installed beside it), which holds the
 * per-service KEK as a Secure Enclave key. Each distinct service string gets its own, independent
 * Secure Enclave key - a payload wrapped under one service's identifier and used under a different
 * one fails by design ({@link NativeStatus#KEK_FINGERPRINT_MISMATCH}). The library is installed separately -
 * system-wide at /Library/Application Support/HkdfGuard/v1, or, only for an application that opts in ({@link #allowUserInstall}), per user at
 * ~/.hkdfguard/v1 - and loaded only from there, after the checks in {@link MacOsNativeLibraryLoader}.
 * <p>
 * No call here creates a KEK: a service must be provisioned first with
 * {@code hkdfguard provision --service-name <name>}, or every call under it fails with
 * {@link NativeStatus#KEK_NOT_FOUND}. Status codes are the shared
 * {@link NativeStatus} table.
 */
public final class MacOsHkdfGuardNativeLibrary extends BoundNativeLibrary {
    /**
     * Lets the loader use the per-user install when there is no system-wide one.
     *
     * @throws IllegalStateException the library is already loaded, and this wasn't called before
     */
    public static void allowUserInstall() {
        MacOsNativeLibraryLoader.allowUserInstall();
    }

    @Override
    protected String describeOnPlatform(NativeStatus status) {
        return switch (status) {
            case PROVIDER_UNAVAILABLE -> "this Mac has no Secure Enclave";
            case PAYLOAD_AUTH_FAILED -> "authentication failed: the payload was altered, or wrapped for another service or secret name under this KEK";
            case PAYLOAD_UNSUPPORTED -> "the wrapped payload's suite is one this native library doesn't implement, or one this Mac's policy refuses (RequirePostQuantum refuses a P-256 payload); check the KEK suite settings in the HkdfGuard policy";
            case KEK_NOT_FOUND -> "no KEK is provisioned for this service in this keychain mode; run hkdfguard provision";
            case KEK_ACCESS_DENIED -> "the keychain denied access: it is locked, there is no session to prompt in, or this process isn't allowed";
            case KEK_INVALID -> "the keychain item for this service can't be reconstructed into a key";
            case PROCESS_HARDENING_FAILED -> "process hardening failed: core dumps or debugger attachment could not be denied, or (with RequireProtectedSignature) the host executable's code signature still allows it - it needs the Hardened Runtime, without get-task-allow or DYLD_* entitlements";
            case FILE_OUTSIDE_ROOTS -> "the file is not beneath a folder the native policy allows key files in (KeyFileRoots; by default /Library/Application Support/HkdfGuard/keys, and ~/.hkdfguard when no policy is installed), so it was not opened; move it there, or list its folder in the policy";
            case SESSION_LIMIT_REACHED -> "this process already holds the policy's maximum number of sessions (SessionMaxSessions for key files, SessionMaxWrappedSessions for wrapped keys)";
            case MEMORY_PROTECTION_FAILED -> "key memory could not be locked, and the policy requires it (SessionRequireLockedMemory)";
            case KEY_ROTATION_REQUIRED -> "the key is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new key; decryption still works";
            case PAYLOAD_EXPIRED -> "the key is older than the policy's PayloadMaxAgeSeconds, or is dated in the future while an age limit is set, and can't be used";
            default -> null;
        };
    }

    @Override
    protected String loadedPath() {
        return MacOsNativeLibraryLoader.loadedPath();
    }

    @Override
    protected String loadedVersion() {
        return MacOsNativeLibraryLoader.loadedVersion();
    }

    @Override
    protected NativeFunctions bind() {
        var handle = MacOsNativeLibraryLoader.load();
        return NativeFunctions.bind(name -> MacOsNativeLibraryLoader.export(handle, name));
    }
}
