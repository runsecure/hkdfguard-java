package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;

/**
 * Binds HkdfGuard.dll, loaded only from %ProgramFiles%\HkdfGuard\v1 after the checks in
 * {@link WindowsNativeLibraryLoader}. It holds the per-service KEK as a persistent,
 * machine-wide-scoped, non-exportable P-256 key in the Microsoft Platform Crypto Provider
 * (TPM/vTPM) when available, or the Microsoft Software Key Storage Provider otherwise.
 * <p>
 * No call here creates a KEK: an elevated {@code hkdfguard provision} must create it first. A
 * service name is 1-128 ASCII letters, digits or '.'. Status codes are the shared
 * {@link NativeStatus} table.
 */
public final class WindowsHkdfGuardNativeLibrary extends BoundNativeLibrary {
    @Override
    protected String describeOnPlatform(NativeStatus status) {
        return switch (status) {
            case PROVIDER_UNAVAILABLE -> "payload version 2 is unavailable on this host: the TPM can't be used for it and KeyStoragePolicy, or an existing TPM KEK, rules out the software key store (event 2008 names the reason); set HKLM\\Software\\Policies\\HkdfGuard\\ClassicalMode to 1 to keep using version 1";
            case PROVIDER_ERROR -> "the KEK's key storage provider (Platform Crypto Provider or Software KSP) could not open or create the key";
            case POLICY_INVALID -> "a machine policy value under HKLM\\Software\\Policies\\HkdfGuard is invalid";
            case PAYLOAD_VERSION_REFUSED -> "the wrapped payload is the other payload version from the one HKLM\\Software\\Policies\\HkdfGuard\\ClassicalMode selects (absent or 0: version 2; 1: version 1); a host unwraps only its own version";
            case KEK_NOT_FOUND -> "no KEK is provisioned for this service; run hkdfguard provision from an elevated prompt";
            case KEK_ACCESS_DENIED -> "the KEK exists, but this account is not authorized to use it (or, for a new KEK, the process is not elevated); add it to the HkdfGuardUsers group or a KeyUseGroups group";
            case KEK_INVALID -> "the existing KEK's ACL is missing, lacks SYSTEM/Administrators, or grants an over-broad principal";
            case PROCESS_HARDENING_FAILED -> "process hardening failed: the crash-report heap exclusion or the process and thread access lists could not be set, or (with RequireProtectedSignature) the process could not be closed to its own user";
            case FILE_UNTRUSTED -> "the file's path is not trusted: it passes through a link, junction or other reparse point, spells a folder with its 8.3 short name, or is not on a local fixed drive; or the file or a folder above it is owned by, or lets another account change, replace or (below the drive root) create entries in it - only SYSTEM, Administrators, TrustedInstaller and, by SecurityModel, a direct member of a deployer group (production) or this account (developer) may; or, under the production model, the file inherits its ACL instead of carrying its own protected one, as wrap writes it";
            case FILE_OUTSIDE_ROOTS -> "the file is not beneath a folder the native policy allows key files in (KeyRootPaths under HKLM\\Software\\Policies\\HkdfGuard; by default %SystemDrive%\\HkdfGuardKeys), so it was not opened; move it there, or list its folder in the policy";
            case SESSION_LIMIT_REACHED -> "this process already holds the policy's maximum number of sessions (SessionMaxSessions for key files, SessionMaxWrappedSessions for wrapped keys)";
            case ALGORITHM_UNSUPPORTED -> "the algorithm is not one this native library can use here: ChaCha20-Poly1305 needs CNG's ChaCha20-Poly1305 provider, which Windows 10 lacks";
            case MEMORY_PROTECTION_FAILED -> "key memory could not be locked or put in a VBS enclave, and the policy requires it (SessionRequireLockedMemory, SessionUseVbsEnclave)";
            case KEY_ROTATION_REQUIRED -> "the key is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new key; decryption still works";
            case PAYLOAD_EXPIRED -> "the key is older than the policy's PayloadMaxAgeSeconds, or is dated in the future while an age limit is set, and can't be used";
            default -> null;
        };
    }

    @Override
    protected String loadedPath() {
        return WindowsNativeLibraryLoader.loadedPath();
    }

    @Override
    protected String loadedVersion() {
        return WindowsNativeLibraryLoader.loadedVersion();
    }

    @Override
    protected NativeFunctions bind() {
        var handle = WindowsNativeLibraryLoader.load();
        return NativeFunctions.bind(name -> WindowsNativeLibraryLoader.export(handle, name));
    }
}
