package io.github.runsecure.hkdfguard.dataencryptionkey;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * A test-only {@link CryptoProvider} over a DEK the test chooses, in the value form, written
 * independently of the managed provider with the JDK's own AES-GCM and ChaCha20-Poly1305 (and the
 * K_chacha derivation). No public API takes a DEK, and the managed provider's {@code fromDek} is
 * out of reach on the module path; this also cross-checks the managed provider against a second
 * implementation. Optionally refuses to encrypt after {@code encryptLimit} encryptions, the way a
 * spent budget or a native age limit does.
 */
final class DekCryptoProvider implements CryptoProvider {
    private static final SecureRandom RANDOM = new SecureRandom();

    private final AeadAlgorithm algorithm;
    private final byte[] key;
    private final int encryptLimit;
    final AtomicInteger encryptCount = new AtomicInteger();
    volatile boolean closed;

    DekCryptoProvider(AeadAlgorithm algorithm, byte[] dek) {
        this(algorithm, dek, Integer.MAX_VALUE);
    }

    DekCryptoProvider(AeadAlgorithm algorithm, byte[] dek, int encryptLimit) {
        if (dek.length != 32)
            throw new IllegalArgumentException("A DEK is 32 bytes.");
        this.algorithm = algorithm;
        this.key = algorithm == AeadAlgorithm.CHACHA20_POLY1305 ? deriveChaChaKey(dek) : dek.clone();
        this.encryptLimit = encryptLimit;
    }

    /** K_chacha = HMAC-SHA256(DEK, 00000001 || "hkdfguard-aead-v1" || 00 || 02 || 00000100). */
    static byte[] deriveChaChaKey(byte[] dek) {
        try {
            var mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(dek, "HmacSHA256"));
            mac.update(new byte[] {0, 0, 0, 1});
            mac.update("hkdfguard-aead-v1".getBytes(StandardCharsets.US_ASCII));
            mac.update(new byte[] {0, 2, 0, 0, 1, 0});
            return mac.doFinal();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    @Override
    public AeadAlgorithm getAlgorithm() {
        return algorithm;
    }

    @Override
    public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
        try {
            if (closed)
                throw new IllegalStateException("closed");
            if (encryptCount.incrementAndGet() > encryptLimit)
                throw new EncryptionLimitReachedException("This test key's encryption limit (" + encryptLimit + ") is reached.");
            var sealed = new byte[AeadValue.NONCE_LENGTH + plaintext.length + AeadValue.TAG_LENGTH];
            var nonce = new byte[AeadValue.NONCE_LENGTH];
            RANDOM.nextBytes(nonce);
            System.arraycopy(nonce, 0, sealed, 0, nonce.length);
            var cipher = cipher(Cipher.ENCRYPT_MODE, nonce);
            if (aad != null)
                cipher.updateAAD(aad);
            cipher.doFinal(plaintext, 0, plaintext.length, sealed, AeadValue.NONCE_LENGTH);
            return AeadValue.encode(sealed, sealed.length, value);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    @Override
    public int decrypt(byte[] value, byte[] aad, byte[] result) {
        if (closed)
            throw new IllegalStateException("closed");
        var sealed = new byte[value.length / 4 * 3];
        var length = AeadValue.tryDecode(value, sealed);
        if (length < AeadValue.OVERHEAD)
            throw new IllegalArgumentException("Value malformed.");
        try {
            var cipher = cipher(Cipher.DECRYPT_MODE, Arrays.copyOf(sealed, AeadValue.NONCE_LENGTH));
            if (aad != null)
                cipher.updateAAD(aad);
            var plaintext = cipher.doFinal(sealed, AeadValue.NONCE_LENGTH, length - AeadValue.NONCE_LENGTH);
            System.arraycopy(plaintext, 0, result, 0, plaintext.length);
            Arrays.fill(plaintext, (byte) 0);
            return length - AeadValue.OVERHEAD;
        } catch (AEADBadTagException e) {
            throw new AuthenticationTagMismatchException(e);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private Cipher cipher(int mode, byte[] nonce) throws GeneralSecurityException {
        if (algorithm == AeadAlgorithm.CHACHA20_POLY1305) {
            var cipher = Cipher.getInstance("ChaCha20-Poly1305");
            cipher.init(mode, new SecretKeySpec(key, "ChaCha20"), new IvParameterSpec(nonce));
            return cipher;
        }
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        return cipher;
    }

    @Override
    public int getValueBufferLength(int plaintextLength) {
        return AeadValue.getLength(plaintextLength);
    }

    @Override
    public int getMaxPlaintextLength(int valueLength) {
        return AeadValue.getMaxPlaintextLength(valueLength);
    }

    @Override
    public void close() {
        closed = true;
        Arrays.fill(key, (byte) 0);
    }
}
