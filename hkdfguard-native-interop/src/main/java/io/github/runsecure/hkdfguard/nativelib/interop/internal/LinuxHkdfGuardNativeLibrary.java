package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;

/**
 * Binds libhkdfguard.so.1 from the libhkdfguard1 package (hkdfguard-libs on RPM distributions; see
 * hkdfguard.h), loaded only from its install location - /usr/lib/&lt;multiarch&gt; or /usr/lib64 -
 * after the checks in {@link LinuxNativeLibraryLoader}, never by name through the dynamic linker's
 * search. It holds the per-service KEK on the strongest provider the root-owned policy allows -
 * TPM2, PKCS#11 or an external secret file. Every native call returns a plain status code, from the
 * shared {@link NativeStatus} table.
 * <p>
 * No call here creates a KEK: {@code hkdfguard provision --service-name <name>} (/usr/bin/hkdfguard)
 * must create it first, or every call under it fails with {@link NativeStatus#KEK_NOT_FOUND}.
 */
public final class LinuxHkdfGuardNativeLibrary extends BoundNativeLibrary {
    @Override
    protected String describeOnPlatform(NativeStatus status) {
        return switch (status) {
            case PROVIDER_UNAVAILABLE -> "no KEK provider could be reached: no usable TPM, PKCS#11 token or external secret under /etc/hkdfguard/policy.toml";
            case PROVIDER_ERROR -> "a KEK provider was reached but failed (policy file, secret file permissions, TPM or token error); the native library's log names the reason";
            case POLICY_INVALID -> "/etc/hkdfguard/policy.toml can't be used: unparsable, an invalid or contradictory setting, insecure ownership or permissions, or a provider this build lacks";
            case KEK_FINGERPRINT_MISMATCH -> "the payload was wrapped under a different KEK than this service's current one: another service, or the KEK or TPM derivation secret has changed";
            case PROCESS_HARDENING_FAILED -> "process hardening failed: core dumps or ptrace access could not be disabled";
            case FILE_OUTSIDE_ROOTS -> "the file is not beneath a folder the native policy allows key files in ([key_files] roots; by default /etc/hkdfguard/keys and /var/lib/hkdfguard/keys), so it was not opened; move it there, or list its folder in the policy";
            default -> null;
        };
    }

    @Override
    protected String loadedPath() {
        return LinuxNativeLibraryLoader.loadedPath();
    }

    @Override
    protected String loadedVersion() {
        return null;
    }

    @Override
    protected NativeFunctions bind() {
        var library = LinuxNativeLibraryLoader.load();
        return NativeFunctions.bind(name -> LinuxNativeLibraryLoader.export(library, name));
    }
}
