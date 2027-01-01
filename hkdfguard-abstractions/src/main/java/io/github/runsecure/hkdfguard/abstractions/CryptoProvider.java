package io.github.runsecure.hkdfguard.abstractions;

/**
 * Holds one data encryption key, used with one {@link AeadAlgorithm} for its whole life, and
 * performs the AEAD with it. Every member speaks the value form ({@link AeadValue}):
 * {@code base64(nonce(12) ‖ ciphertext ‖ tag(16))} as ASCII bytes, exactly the text after
 * {@code enc::v<n>::}. None takes raw ciphertext.
 * <p>
 * <b>Implementations must zero {@code plaintext} in every encrypt</b>, before returning and on every
 * failure path - including when the key is unavailable (suspended or closed) and the call throws
 * before any encryption happens. {@link DataEncryptionKey} promises its callers exactly this and
 * relies on the provider to keep it. Decrypt never modifies its value.
 */
public interface CryptoProvider extends AutoCloseable {
    /** The one algorithm this provider's key is used with; fixed when it is created. */
    AeadAlgorithm getAlgorithm();

    /**
     * Encrypts plaintext, bound to {@code aad}, and writes its value at the start of {@code value}.
     *
     * @param plaintext the bytes to protect; zeroed before this returns or throws
     * @param aad       Additional Authenticated Data; decrypt must supply the same bytes. Empty (or
     *                  null) for none
     * @param value     receives the value: at least {@link #getValueBufferLength} bytes
     * @return the value's length, {@link AeadValue#getLength} of the plaintext's length
     * @throws IllegalArgumentException value is too small, or plaintext too long
     * @throws IllegalStateException    this provider has been closed; plaintext is still zeroed
     * @throws EncryptionLimitReachedException the key can't encrypt any more; decryption still works
     */
    int encrypt(byte[] plaintext, byte[] aad, byte[] value);

    /**
     * Authenticates and decrypts a value bound to {@code aad}.
     *
     * @param value  the value, the whole array; never modified
     * @param aad    the Additional Authenticated Data it was encrypted with; empty (or null) for none
     * @param result receives the plaintext: at least {@link #getMaxPlaintextLength} of the value's
     *               length. Zeroed on failure
     * @return the plaintext's length
     * @throws IllegalArgumentException value is malformed, or result is too small
     * @throws IllegalStateException    this provider has been closed
     * @throws AuthenticationTagMismatchException the value was altered, its AAD differs, or it was
     *                                  encrypted under another algorithm or DEK
     */
    int decrypt(byte[] value, byte[] aad, byte[] result);

    /**
     * The buffer encrypt needs for {@code plaintextLength} bytes of plaintext: the value's length,
     * plus any working room the provider needs (one byte, for the native library's NUL).
     */
    int getValueBufferLength(int plaintextLength);

    /** An upper bound on the plaintext in a value of {@code valueLength} bytes. */
    int getMaxPlaintextLength(int valueLength);

    /**
     * Closes this provider: later calls throw {@link IllegalStateException}. Never blocks, and is
     * safe to call more than once. What it releases is the provider's own: a managed key is zeroed,
     * a native ephemeral key released; a key file's key is left to the native library, which owns it.
     */
    @Override
    void close();
}
