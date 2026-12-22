package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import java.util.Objects;

/**
 * Seals into, and opens from, the value form ({@link AeadValue}) with a managed session: the sealed
 * message lives only in a scratch array, zeroed after each call. The base64 work that leaves the
 * host path lives here, where the key is managed anyway.
 */
final class AeadValueCodec {
    private AeadValueCodec() {
    }

    /**
     * Encrypts {@code plaintext} into {@code value}. Zeroes plaintext before returning or throwing,
     * as the session does - except when the session was closed, which leaves plaintext for the
     * caller to zero or retry with.
     *
     * @return the value's length, or -1 when the session was closed, plaintext untouched
     * @throws IllegalArgumentException value is too small, or plaintext too long
     */
    static int trySeal(AeadCryptoSession session, byte[] plaintext, byte[] aad, byte[] value) {
        Objects.requireNonNull(plaintext, "plaintext");
        byte[] sealed;
        try {
            Objects.requireNonNull(value, "value");
            if (plaintext.length > AeadValue.MAX_PLAINTEXT_LENGTH)
                throw new IllegalArgumentException("The plaintext is longer than " + AeadValue.MAX_PLAINTEXT_LENGTH + " bytes.");
            if (value.length < AeadValue.getLength(plaintext.length))
                throw new IllegalArgumentException("Value buffer too small.");
            sealed = new byte[plaintext.length + AeadValue.OVERHEAD];
        } catch (RuntimeException | Error e) {
            ArrayUtility.zeroMemory(plaintext);
            throw e;
        }

        try {
            var sealedLength = session.tryEncrypt(plaintext, aad, sealed);
            if (sealedLength < 0)
                return -1;
            return AeadValue.encode(sealed, sealedLength, value);
        } finally {
            ArrayUtility.zeroMemory(sealed);
        }
    }

    /**
     * Decodes {@code value} strictly and decrypts it into {@code result}.
     *
     * @return the plaintext's length, or -1 when the session was closed, having done nothing
     * @throws IllegalArgumentException value isn't a canonical value, or result is too small; result
     *                                  untouched
     * @throws CryptographicException   the value failed authentication (an
     *                                  AuthenticationTagMismatchException) or decryption; result zeroed
     */
    static int tryOpen(AeadCryptoSession session, byte[] value, byte[] aad, byte[] result) {
        Objects.requireNonNull(value, "value");
        Objects.requireNonNull(result, "result");
        if (!AeadValue.isCanonical(value))
            throw new IllegalArgumentException("Value malformed.");

        // Sized to the sealed message exactly - the session opens a whole array - so no second copy.
        var padding = value[value.length - 1] != '=' ? 0 : value[value.length - 2] == '=' ? 2 : 1;
        var sealed = new byte[value.length / 4 * 3 - padding];
        try {
            AeadValue.tryDecode(value, sealed);
            return session.tryDecrypt(sealed, aad, result);
        } catch (CryptographicException e) {
            // The contract: on a failed decryption nothing is left in result, not only where the
            // cipher had written. (An argument refused earlier leaves result as it was.)
            ArrayUtility.zeroMemory(result);
            throw e;
        } finally {
            ArrayUtility.zeroMemory(sealed);
        }
    }
}
