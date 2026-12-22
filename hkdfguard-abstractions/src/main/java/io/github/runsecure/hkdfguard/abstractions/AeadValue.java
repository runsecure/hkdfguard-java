package io.github.runsecure.hkdfguard.abstractions;

import java.util.Objects;

/**
 * The value form every {@link CryptoProvider} speaks (native §3.4): {@code base64(nonce(12) ‖
 * ciphertext ‖ tag(16))} in the standard alphabet, padded, canonical, as ASCII bytes with no NUL and
 * no whitespace. It is exactly the text after {@code enc::v<n>::}, the same for both algorithms, so
 * formatting and parsing a value only copy it, widening or narrowing each byte.
 * <p>
 * The codec here is written out rather than taken from {@link java.util.Base64}, which works only on
 * whole arrays and accepts non-canonical input (non-zero bits after the last encoded byte): a value
 * is sealed into, and opened from, a slice of a scratch buffer, and every value the native library
 * would call malformed must be refused here too.
 */
public final class AeadValue {
    /** The AEAD nonce's length, in bytes. */
    public static final int NONCE_LENGTH = 12;

    /** The AEAD tag's length, in bytes. */
    public static final int TAG_LENGTH = 16;

    /** What sealing adds to a plaintext before it is encoded: the nonce and the tag. */
    public static final int OVERHEAD = NONCE_LENGTH + TAG_LENGTH;

    /** The shortest value: an empty plaintext's, {@code getLength(0)} = 40. */
    public static final int MIN_LENGTH = 40;

    /**
     * The longest plaintext the native library encrypts (HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN): its value,
     * with the library's NUL, still fits an int.
     */
    public static final int MAX_PLAINTEXT_LENGTH = 1_610_612_705;

    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    private static final byte[] ENCODE = new byte[64];
    private static final byte[] DECODE = new byte[128];

    static {
        java.util.Arrays.fill(DECODE, (byte) -1);
        for (var i = 0; i < ALPHABET.length(); i++) {
            ENCODE[i] = (byte) ALPHABET.charAt(i);
            DECODE[ALPHABET.charAt(i)] = (byte) i;
        }
    }

    private AeadValue() {
    }

    /**
     * The value's length for {@code plaintextLength} bytes of plaintext: {@code 4 * ((n + 30) / 3)}.
     *
     * @throws IllegalArgumentException plaintextLength is negative, or its value would not fit an array
     */
    public static int getLength(int plaintextLength) {
        if (plaintextLength < 0)
            throw new IllegalArgumentException("plaintextLength must not be negative; it is " + plaintextLength + ".");
        var length = 4L * ((plaintextLength + 30L) / 3);
        if (length > Integer.MAX_VALUE - 8)
            throw new IllegalArgumentException("The value for " + plaintextLength + " bytes of plaintext would be too large.");
        return (int) length;
    }

    /**
     * An upper bound on the plaintext in a value of {@code valueLength} bytes or chars:
     * {@code max(0, m / 4 * 3 - 28)}. Exact for a canonical value with no padding, and at most two
     * over otherwise - always safe to size a result buffer to.
     */
    public static int getMaxPlaintextLength(int valueLength) {
        return Math.max(0, valueLength / 4 * 3 - OVERHEAD);
    }

    /**
     * Whether {@code value} is a canonical value, as the native library accepts one: at least
     * {@link #MIN_LENGTH} characters, a multiple of 4, only the standard alphabet with '=' padding at
     * the end alone, and zero bits after the last encoded byte. Refuses whitespace, line endings, the
     * URL-safe alphabet and any prefix.
     * <p>
     * Not constant-time: the scan stops at the first character outside the alphabet. A value is
     * ciphertext, not a secret, so where it fails reveals nothing an attacker didn't send.
     */
    public static boolean isCanonical(byte[] value) {
        Objects.requireNonNull(value, "value");
        return isCanonical(value, 0, value.length);
    }

    /** {@link #isCanonical(byte[])} over {@code value[offset, offset + length)}. */
    public static boolean isCanonical(byte[] value, int offset, int length) {
        Objects.checkFromIndexSize(offset, length, value.length);
        if (length < MIN_LENGTH || length % 4 != 0)
            return false;
        var end = offset + length;
        for (var i = offset; i < end - 2; i++) {
            if (sextet(value[i]) < 0)
                return false;
        }
        return lastTwoAreCanonical(value[end - 3], value[end - 2], value[end - 1]);
    }

    /** {@link #isCanonical(byte[])} over {@code value[start, end)}. */
    public static boolean isCanonical(CharSequence value, int start, int end) {
        Objects.requireNonNull(value, "value");
        Objects.checkFromToIndex(start, end, value.length());
        var length = end - start;
        if (length < MIN_LENGTH || length % 4 != 0)
            return false;
        for (var i = start; i < end - 2; i++) {
            if (sextet(narrow(value.charAt(i))) < 0)
                return false;
        }
        return lastTwoAreCanonical(narrow(value.charAt(end - 3)), narrow(value.charAt(end - 2)), narrow(value.charAt(end - 1)));
    }

    /**
     * Encodes a sealed message, {@code sealed[0, sealedLength)} = nonce ‖ ciphertext ‖ tag, into its
     * value at the start of {@code value}.
     *
     * @return the value's length
     * @throws IllegalArgumentException sealedLength is shorter than {@link #OVERHEAD} or longer than
     *                                  sealed, or value is too small
     */
    public static int encode(byte[] sealed, int sealedLength, byte[] value) {
        Objects.requireNonNull(sealed, "sealed");
        Objects.requireNonNull(value, "value");
        if (sealedLength < OVERHEAD || sealedLength > sealed.length)
            throw new IllegalArgumentException("A sealed message is at least the nonce and the tag, and within its buffer.");
        var length = (sealedLength + 2) / 3 * 4;
        if (value.length < length)
            throw new IllegalArgumentException("Value buffer too small.");

        var out = 0;
        var i = 0;
        for (; i + 3 <= sealedLength; i += 3) {
            var bits = (sealed[i] & 0xFF) << 16 | (sealed[i + 1] & 0xFF) << 8 | (sealed[i + 2] & 0xFF);
            value[out++] = ENCODE[bits >>> 18 & 0x3F];
            value[out++] = ENCODE[bits >>> 12 & 0x3F];
            value[out++] = ENCODE[bits >>> 6 & 0x3F];
            value[out++] = ENCODE[bits & 0x3F];
        }
        var left = sealedLength - i;
        if (left > 0) {
            var bits = (sealed[i] & 0xFF) << 16 | (left == 2 ? (sealed[i + 1] & 0xFF) << 8 : 0);
            value[out++] = ENCODE[bits >>> 18 & 0x3F];
            value[out++] = ENCODE[bits >>> 12 & 0x3F];
            value[out++] = left == 2 ? ENCODE[bits >>> 6 & 0x3F] : (byte) '=';
            value[out++] = (byte) '=';
        }
        return out;
    }

    /**
     * Decodes a canonical value, {@code value[offset, offset + length)}, into its sealed message,
     * nonce ‖ ciphertext ‖ tag, at the start of {@code sealed}. A value that isn't canonical
     * ({@link #isCanonical(byte[])}) is refused before anything is written.
     *
     * @param sealed at least the sealed message's length: {@code length / 4 * 3}, less one byte
     *               for each '=' of padding
     * @return the sealed message's length, or -1 if the value isn't canonical, sealed untouched
     * @throws IllegalArgumentException sealed is too small
     */
    public static int tryDecode(byte[] value, int offset, int length, byte[] sealed) {
        Objects.requireNonNull(sealed, "sealed");
        if (!isCanonical(value, offset, length))
            return -1;
        var end = offset + length;
        var padding = value[end - 1] != '=' ? 0 : value[end - 2] == '=' ? 2 : 1;
        if (sealed.length < length / 4 * 3 - padding)
            throw new IllegalArgumentException("Destination too small.");

        var out = 0;
        for (var i = offset; i < end; i += 4) {
            var a = sextet(value[i]);
            var b = sextet(value[i + 1]);
            sealed[out++] = (byte) (a << 2 | b >>> 4);
            if (value[i + 2] == '=')
                break;
            var c = sextet(value[i + 2]);
            sealed[out++] = (byte) (b << 4 | c >>> 2);
            if (value[i + 3] == '=')
                break;
            sealed[out++] = (byte) (c << 6 | sextet(value[i + 3]));
        }
        return out;
    }

    /** {@link #tryDecode(byte[], int, int, byte[])} over the whole of {@code value}. */
    public static int tryDecode(byte[] value, byte[] sealed) {
        Objects.requireNonNull(value, "value");
        return tryDecode(value, 0, value.length, sealed);
    }

    // A char above 0x7F can't be in the alphabet, so map it to one that isn't.
    private static byte narrow(char c) {
        return c <= 0x7F ? (byte) c : (byte) ' ';
    }

    // The value's last two characters, given that everything before them, the third from last
    // included, is in the alphabet. "==" ends a value with one byte in its last block, "x=" with
    // two, "xx" with three; the bits after the last encoded byte must be zero.
    private static boolean lastTwoAreCanonical(byte third, byte second, byte last) {
        if (last != '=')
            return sextet(second) >= 0 && sextet(last) >= 0;
        if (second == '=')
            return (sextet(third) & 0x0F) == 0;     // "==": the low four bits of the character before
        var x = sextet(second);
        return x >= 0 && (x & 0x03) == 0;           // "x=": the low two bits of x
    }

    // The character's six bits, or -1 when it isn't in the standard alphabet ('=' included).
    private static int sextet(byte c) {
        return c >= 0 ? DECODE[c] : -1;
    }
}
