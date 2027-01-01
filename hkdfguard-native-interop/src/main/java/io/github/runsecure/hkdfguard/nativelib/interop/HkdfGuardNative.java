package io.github.runsecure.hkdfguard.nativelib.interop;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.MacOsHkdfGuardNativeLibrary;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeBinding;
import java.util.Objects;
import java.util.Set;

/**
 * The native HkdfGuard library for this operating system: the only way any HkdfGuard module calls
 * it (hkdfguard-dotnet docs/specs/native-integration-v1.md §5.3). The library is loaded and verified
 * on first use (see the platform loaders), and every function is called through a handle bound from
 * that verified library.
 * <p>
 * Every call method returns the native status, with the header's written count, rather than
 * throwing for a native failure; the higher-level modules decide what each status means for them.
 * Methods throw, before any native call, for an argument the native header calls invalid: a null
 * string or array ({@link NullPointerException}); a string containing NUL or an unpaired
 * surrogate, or an output array also passed as an input ({@link IllegalArgumentException}). A
 * successful call that reports writing outside its buffer zeroes the output and throws
 * {@link io.github.runsecure.hkdfguard.abstractions.CryptographicException}. On any failure the
 * output array is zeroed. A method whose function group the library lacks returns
 * {@link NativeStatus#NOT_SUPPORTED} without calling native code.
 * <p>
 * Each output array's length is the capacity passed to the library. Java arrays can't be handed to
 * native code, so inputs are copied into native memory for the call and outputs copied back; the
 * native copies of plaintext and outputs are zeroed before that memory is released. No method keeps
 * a copy of plaintext or a secret: the caller owns every array, and should zero what it no longer
 * needs. The counterpart of .NET's {@code HkdfGuardNative}.
 */
public final class HkdfGuardNative {
    /** HKDFGUARD_AEAD_OVERHEAD: the nonce (12 bytes) and tag (16 bytes) in every value. */
    public static final int AEAD_OVERHEAD = 28;

    /** HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN: the largest plaintext encrypt takes. */
    public static final int AEAD_MAX_PLAINTEXT_LENGTH = 1_610_612_705;

    /** HKDFGUARD_SECRET_MAX_LEN: the largest secret, in bytes. */
    public static final int SECRET_MAX_LENGTH = 256;

    /** HKDFGUARD_SECRET_NAME_MAX_LEN: the longest secret name, in bytes. */
    public static final int SECRET_NAME_MAX_LENGTH = 64;

    /** HKDFGUARD_SECRET_WRAPPED_MAX_LEN: an array this long always holds a protected-secret file's payload. */
    public static final int SECRET_WRAPPED_MAX_LENGTH = 510;

    /** HKDFGUARD_WRAPPED_MAX_LEN: an array this long always holds a wrapped DEK. */
    public static final int WRAPPED_MAX_LENGTH = 284;

    private static volatile NativeBinding binding;

    private HkdfGuardNative() {
    }

    /**
     * Lets this process load the native library from the per-user install on macOS,
     * {@code ~/.hkdfguard/v1}, when there is no system-wide one at
     * {@code /Library/Application Support/HkdfGuard/v1}. Without it, a per-user install is refused
     * with {@link SecurityException}.
     * <p>
     * For developer machines. The library is verified by its path and then loaded by it, so in a
     * folder the user can write, another process of the same user could swap in a library of its own
     * between the two - one that would be handed every DEK - or an older, genuinely signed release.
     * Production hosts install system-wide, where only an administrator can write.
     * <p>
     * Call it before the library is first used: before the first key is opened, or
     * {@link NativeProcessHardening#apply}. It does nothing on Windows and Linux, which have no
     * per-user install, and nothing if the system-wide install is there.
     *
     * @throws IllegalStateException on macOS, the library is already loaded, and this wasn't called before
     */
    public static void allowMacUserInstall() {
        if (OsPlatform.current() == OsPlatform.MAC_OS)
            MacOsHkdfGuardNativeLibrary.allowUserInstall();
    }

    /**
     * HKDFGUARD_AEAD_VALUE_LEN(n): the characters in the base64 value of an n-byte plaintext, not
     * counting the NUL encrypt also writes. Encrypt needs this plus one byte of output.
     *
     * @throws IllegalArgumentException plaintextLength is negative or over {@link #AEAD_MAX_PLAINTEXT_LENGTH}
     */
    public static int aeadValueLength(int plaintextLength) {
        if (plaintextLength < 0 || plaintextLength > AEAD_MAX_PLAINTEXT_LENGTH)
            throw new IllegalArgumentException("The plaintext length must be 0 to " + AEAD_MAX_PLAINTEXT_LENGTH + "; it is " + plaintextLength + ".");
        return 4 * ((plaintextLength + AEAD_OVERHEAD + 2) / 3);
    }

    /**
     * The function groups the loaded library exports. Loads and verifies it on first use.
     *
     * @throws UnsupportedOperationException  no native library exists for this platform or architecture
     * @throws NativeLibraryNotFoundException the library is not installed
     * @throws SecurityException              the installed library failed verification
     */
    public static Set<NativeCapability> getCapabilities() {
        return binding().capabilities();
    }

    /** The verified path the library was loaded from. Loads it on first use. */
    public static String getLibraryPath() {
        return NativeHost.library().libraryPath();
    }

    /** The library's version (major.minor.patch), or null where the platform records none (Linux). Loads it on first use. */
    public static String getLibraryVersion() {
        return NativeHost.library().libraryVersion();
    }

    /**
     * hkdfguard_encrypt: encrypts {@code plaintext} under the key file's DEK, bound to {@code aad}.
     * {@code value} receives the base64 value as ASCII bytes, so needs {@link #aeadValueLength} + 1
     * bytes (room for the library's NUL); on OK, the written count is the characters without the NUL.
     */
    public static NativeCallResult encrypt(String service, String keyFilePath, AeadAlgorithm algorithm, byte[] aad, byte[] plaintext,
                                           byte[] value) {
        return binding().encrypt(service, keyFilePath, algorithm, aad, plaintext, value);
    }

    /**
     * hkdfguard_decrypt: authenticates and decrypts a base64 value (ASCII bytes, no NUL; the whole
     * array) into {@code plaintext}, which is zeroed on failure.
     */
    public static NativeCallResult decrypt(String service, String keyFilePath, AeadAlgorithm algorithm, byte[] aad, byte[] value,
                                           byte[] plaintext) {
        return binding().decrypt(service, keyFilePath, algorithm, aad, value, plaintext);
    }

    /**
     * hkdfguard_generate_and_wrap_dek: a new DEK, wrapped under the service's KEK. {@code payload}
     * should be {@link #WRAPPED_MAX_LENGTH} bytes. The DEK never crosses the ABI, and the payload
     * isn't secret: it opens only through the service's KEK.
     */
    public static NativeCallResult generateAndWrapDek(String service, byte[] payload) {
        return binding().generateAndWrapDek(service, payload);
    }

    /** hkdfguard_encrypt_wrapped: {@link #encrypt} with the DEK in {@code payload} (the whole array). */
    public static NativeCallResult encryptWrapped(String service, byte[] payload, AeadAlgorithm algorithm, byte[] aad, byte[] plaintext,
                                                  byte[] value) {
        return binding().encryptWrapped(service, payload, algorithm, aad, plaintext, value);
    }

    /** hkdfguard_decrypt_wrapped: {@link #decrypt} with the DEK in {@code payload} (the whole array). */
    public static NativeCallResult decryptWrapped(String service, byte[] payload, AeadAlgorithm algorithm, byte[] aad, byte[] value,
                                                  byte[] plaintext) {
        return binding().decryptWrapped(service, payload, algorithm, aad, value, plaintext);
    }

    /**
     * hkdfguard_wrapped_key_release: ends this identity's session for {@code payload} now, wiping
     * its keys, instead of at its idle timeout. OK also when there was none.
     */
    public static NativeStatus releaseWrappedKey(String service, byte[] payload) {
        return binding().releaseWrappedKey(service, payload);
    }

    /**
     * hkdfguard_open_secret_file: reads a protected-secret file (from {@code hkdfguard protect})
     * with the native ownership and permission checks, without unwrapping it. {@code wrapped}
     * should be {@link #SECRET_WRAPPED_MAX_LENGTH} bytes. Linux only.
     */
    public static NativeCallResult openSecretFile(String path, byte[] wrapped) {
        return binding().openSecretFile(path, wrapped);
    }

    /**
     * hkdfguard_unwrap_secret: recovers a protected secret, bound to its service and secret name.
     * {@code wrapped} is the whole array; {@code secret} should be at least
     * {@link #SECRET_MAX_LENGTH} bytes. Linux only.
     */
    public static NativeCallResult unwrapSecret(String service, String secretName, byte[] wrapped, byte[] secret) {
        return binding().unwrapSecret(service, secretName, wrapped, secret);
    }

    /**
     * What {@code status} means, with this platform's own advice where it has one; null for
     * {@link NativeStatus#OK}. Never loads the library.
     */
    public static String describe(NativeStatus status) {
        Objects.requireNonNull(status, "status");
        try {
            return NativeHost.library().describeStatus(status.code());
        } catch (UnsupportedOperationException noLibraryForThisPlatform) {
            return status.description();
        }
    }

    private static NativeBinding binding() {
        var bound = binding;
        if (bound != null)
            return bound;

        synchronized (HkdfGuardNative.class) {
            if (binding == null)
                binding = new NativeBinding(NativeHost.library().api());
            return binding;
        }
    }
}
