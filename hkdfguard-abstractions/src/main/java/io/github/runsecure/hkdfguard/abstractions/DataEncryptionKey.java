package io.github.runsecure.hkdfguard.abstractions;

import java.util.Arrays;

/**
 * One data encryption key (DEK), used with one {@link AeadAlgorithm}: AEAD-encrypts and decrypts
 * byte payloads under it, optionally bound to Additional Authenticated Data. Every encrypted payload
 * is a value ({@link AeadValue}): {@code base64(nonce ‖ ciphertext ‖ tag)} as ASCII bytes, the text
 * after {@code enc::v<n>::}.
 * <p>
 * <b>Encrypt consumes its plaintext.</b> The {@code plaintext} array is zeroed before encrypt
 * returns, and also when it throws, so a secret handed in is never left behind in the caller's
 * buffer. Callers that still need the value afterwards must pass a copy. Decrypt never modifies
 * its value.
 */
public interface DataEncryptionKey {
    /** The one algorithm this key is used with. */
    AeadAlgorithm getAlgorithm();

    /**
     * Encrypts plaintext under this key, with no AAD.
     *
     * @param plaintext the bytes to protect; zeroed before this returns or throws - pass a copy if
     *                  you still need them
     * @return the value, sized exactly, ready to be stored
     */
    default byte[] encrypt(byte[] plaintext) {
        return encrypt(plaintext, null);
    }

    /**
     * Encrypts plaintext under this key, bound to {@code aad}.
     *
     * @param plaintext the bytes to protect; zeroed before this returns or throws - pass a copy if
     *                  you still need them
     * @param aad       Additional Authenticated Data; decrypt must supply the same bytes
     * @return the value, sized exactly, ready to be stored
     */
    default byte[] encrypt(byte[] plaintext, byte[] aad) {
        byte[] buffer;
        try {
            buffer = new byte[getValueBufferLength(plaintext.length)];
        } catch (RuntimeException | Error e) {
            ArrayUtility.zeroMemory(plaintext);
            throw e;
        }
        var written = encrypt(plaintext, aad, buffer);
        // The value is ciphertext, not a secret; the buffer's spare byte (a native NUL) is dropped.
        return written == buffer.length ? buffer : Arrays.copyOf(buffer, written);
    }

    /**
     * Encrypts plaintext under this key, bound to {@code aad}, into a caller's buffer.
     *
     * @param plaintext the bytes to protect; zeroed before this returns or throws
     * @param aad       Additional Authenticated Data; decrypt must supply the same bytes
     * @param value     receives the value: at least {@link #getValueBufferLength} bytes
     * @return the value's length
     */
    int encrypt(byte[] plaintext, byte[] aad, byte[] value);

    /** The buffer {@link #encrypt(byte[], byte[], byte[])} needs for {@code plaintextLength} bytes. */
    int getValueBufferLength(int plaintextLength);

    /**
     * Decrypts and authenticates a value produced by {@link #encrypt(byte[])}.
     *
     * @param value  the value, the whole array; not modified
     * @param result receives the plaintext: at least {@code AeadValue.getMaxPlaintextLength(value.length)}
     *               bytes. The caller owns it and should zero it once done
     * @return the number of bytes written to result
     */
    default int decrypt(byte[] value, byte[] result) {
        return decrypt(value, null, result);
    }

    /**
     * Decrypts and authenticates a value produced with the same {@code aad}.
     *
     * @param value  the value, the whole array; not modified
     * @param aad    the Additional Authenticated Data it was encrypted with
     * @param result receives the plaintext: at least {@code AeadValue.getMaxPlaintextLength(value.length)}
     *               bytes. The caller owns it and should zero it once done
     * @return the number of bytes written to result
     */
    int decrypt(byte[] value, byte[] aad, byte[] result);
}
