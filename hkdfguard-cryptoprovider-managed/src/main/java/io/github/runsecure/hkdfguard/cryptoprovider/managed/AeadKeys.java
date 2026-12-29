package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The keys each AEAD uses, from a DEK (native §3.2). AES-256-GCM uses the DEK itself;
 * ChaCha20-Poly1305 uses K_chacha, derived here.
 */
final class AeadKeys {
    static final int KEY_LENGTH = 32;

    /** The JDK's own provider, asked for by name so that no other one is ever handed a key. */
    static final String JCE_PROVIDER = "SunJCE";

    private static final byte[] LABEL = "hkdfguard-aead-v1".getBytes(StandardCharsets.US_ASCII);
    private static final byte CHACHA_CONTEXT = 0x02;

    private AeadKeys() {
    }

    /**
     * The 27-byte input native §3.2 specifies for K_chacha: the SP 800-108 counter-mode encoding
     * {@code [1]_32 ‖ "hkdfguard-aead-v1" ‖ 0x00 ‖ 0x02 ‖ [256]_32} - counter 1, the label, a zero
     * separator, the context, and the output length in bits. Not secret.
     */
    static byte[] chaCha20Poly1305KdfInput() {
        var input = new byte[4 + LABEL.length + 1 + 1 + 4];
        input[3] = 1;
        System.arraycopy(LABEL, 0, input, 4, LABEL.length);
        input[4 + LABEL.length] = 0x00;
        input[4 + LABEL.length + 1] = CHACHA_CONTEXT;
        input[input.length - 2] = 0x01; // 256 = 0x00000100
        return input;
    }

    /**
     * K_chacha = SP 800-108 HMAC-SHA256 counter-mode KDF of the DEK, label "hkdfguard-aead-v1",
     * context {0x02}, 32 bytes: one HMAC block, since SHA-256's output is the key's length. The JDK
     * has no SP 800-108 KDF, so it is written out over javax.crypto.Mac. The Mac and its key spec keep
     * copies of the DEK the JCE gives no way to wipe; that is accepted for the managed keys this module
     * holds (see {@link AeadCryptoSession}). The vectors' chachapoly_key confirms the encoding.
     *
     * @param dek         the 32-byte DEK; not modified
     * @param destination receives K_chacha; exactly 32 bytes
     * @throws IllegalArgumentException dek or destination is not exactly 32 bytes
     */
    static void deriveChaCha20Poly1305Key(byte[] dek, byte[] destination) {
        if (dek.length != KEY_LENGTH)
            throw new IllegalArgumentException("The DEK must be exactly " + KEY_LENGTH + " bytes.");
        if (destination.length != KEY_LENGTH)
            throw new IllegalArgumentException("The destination must be exactly " + KEY_LENGTH + " bytes.");

        var keySpec = new SecretKeySpec(dek, "HmacSHA256");
        try {
            var mac = Mac.getInstance("HmacSHA256", JCE_PROVIDER);
            mac.init(keySpec);
            mac.update(chaCha20Poly1305KdfInput());
            mac.doFinal(destination, 0);
        } catch (GeneralSecurityException e) {
            throw new UnsupportedOperationException("HmacSHA256 is not available from this Java runtime's " + JCE_PROVIDER + " provider.", e);
        }
        // keySpec's copy of the DEK can't be wiped: no supported JDK implements
        // SecretKeySpec.destroy(). It is left to the garbage collector.
    }
}
