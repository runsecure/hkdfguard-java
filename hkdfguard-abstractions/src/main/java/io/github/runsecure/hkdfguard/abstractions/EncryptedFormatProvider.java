package io.github.runsecure.hkdfguard.abstractions;

import java.util.Objects;

/**
 * Writes a key version and its value ({@link AeadValue}) into the stored string, and reads them
 * back. The value is already text - {@code base64(nonce ‖ ciphertext ‖ tag)} as ASCII bytes - so a
 * format provider only copies it, widening or narrowing each byte.
 */
public interface EncryptedFormatProvider {
    /**
     * The stored string for {@code value[0, length)}, encrypted under {@code keyVersion}. Providers
     * produce only canonical values, so it isn't validated here.
     *
     * @param keyVersion the key ring version whose key wrote the value
     * @param value      the value, as ASCII bytes
     * @param length     how many bytes of value are the value
     * @throws EncryptedFormatException the formatted value would be longer than this provider allows
     */
    String format(int keyVersion, byte[] value, int length);

    /** {@link #format(int, byte[], int)} over the whole of {@code value}. */
    default String format(int keyVersion, byte[] value) {
        Objects.requireNonNull(value, "value");
        return format(keyVersion, value, value.length);
    }

    /**
     * Parses a stored value. {@link KeyTrackingValue#value()} is the value as ASCII bytes, not decoded.
     *
     * @throws EncryptedFormatException encrypted isn't in this format, or its value isn't canonical
     */
    KeyTrackingValue parse(CharSequence encrypted);

    /**
     * Computes an upper bound on the decrypted plaintext's length (bytes or chars - safe for
     * either, since the UTF-8-decoded char count never exceeds the byte count) from the value's
     * length alone, without decoding it ({@link AeadValue#getMaxPlaintextLength}). The actual
     * decrypted length is this value or less.
     *
     * @throws EncryptedFormatException encrypted is malformed
     */
    int getMaxDecryptedLength(CharSequence encrypted);
}
