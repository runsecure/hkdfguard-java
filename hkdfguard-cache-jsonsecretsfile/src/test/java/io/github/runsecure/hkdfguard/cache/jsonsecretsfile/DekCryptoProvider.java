package io.github.runsecure.hkdfguard.cache.jsonsecretsfile;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * A test-only AES-256-GCM {@link CryptoProvider} over a DEK the test chooses, in the value form: what
 * the native library does with a key file's DEK, so a test can read what a pipeline protector wrote
 * under its own DEK. No public API takes a DEK.
 */
final class DekCryptoProvider implements CryptoProvider {
    private static final SecureRandom RANDOM = new SecureRandom();

    private final byte[] key;

    DekCryptoProvider(byte[] dek) {
        if (dek.length != 32)
            throw new IllegalArgumentException("A DEK is 32 bytes.");
        key = dek.clone();
    }

    @Override
    public AeadAlgorithm getAlgorithm() {
        return AeadAlgorithm.AES_256_GCM;
    }

    @Override
    public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
        try {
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
        Arrays.fill(key, (byte) 0);
    }
}
