package io.github.runsecure.hkdfguard.nativelib.interop.internal;

/**
 * The native functions, one method each, as the shared header (hkdfguard.h) declares them, with
 * Java arrays in place of pointers: each input array's length is the length passed, and each
 * output array's length is the capacity passed in {@code outLen[0]}, which on return holds what
 * the function wrote (or, for BUFFER_TOO_SMALL, needed). Strings are passed as the header's
 * NUL-terminated UTF-8. Every method returns the native status code.
 * <p>
 * Nothing here validates anything: {@link NativeBinding} does, before it calls and after. A
 * method is called only when {@link #capabilities()} has its group. {@link NativeFunctions} calls
 * the loaded library; tests use a fake.
 */
public interface NativeApi {
    /** A bitwise OR of the {@link io.github.runsecure.hkdfguard.nativelib.interop.NativeCapability} bits the library exports. */
    int capabilities();

    int encrypt(String service, String keyFilePath, int algorithm, byte[] aad, byte[] plaintext, byte[] out, int[] outLen);

    int decrypt(String service, String keyFilePath, int algorithm, byte[] aad, byte[] value, byte[] out, int[] outLen);

    int generateAndWrapDek(String service, byte[] out, int[] outLen);

    int encryptWrapped(String service, byte[] payload, int algorithm, byte[] aad, byte[] plaintext, byte[] out, int[] outLen);

    int decryptWrapped(String service, byte[] payload, int algorithm, byte[] aad, byte[] value, byte[] out, int[] outLen);

    int wrappedKeyRelease(String service, byte[] payload);

    int openSecretFile(String path, byte[] out, int[] outLen);

    int unwrapSecret(String service, String secretName, byte[] wrapped, byte[] out, int[] outLen);

    /** {@code flags} is a bitwise OR of the HKDFGUARD_HARDEN_* flags, or 0. */
    int hardenProcess(int flags);
}
