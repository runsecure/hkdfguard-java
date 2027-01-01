package io.github.runsecure.hkdfguard.springboot;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.InMemoryCryptoProvider;
import io.github.runsecure.hkdfguard.dataencryptionkey.DataEncryptionKeyImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Crypto provider factories standing in for the native library, and rings over known DEKs. */
final class TestCryptoProviders {
    private static final SecureRandom RANDOM = new SecureRandom();

    private TestCryptoProviders() {
    }

    static byte[] randomKey() {
        var key = new byte[32];
        RANDOM.nextBytes(key);
        return key;
    }

    /**
     * Stands in for the native library in end-to-end tests: a KEK held only in this instance's
     * memory, under which {@link #wrap} wraps a DEK with real AES-256-GCM (nonce | ciphertext | tag).
     * {@link #openKeyFileAsync} reads such a file and unwraps it, so a tampered key file, or one
     * wrapped under another TestKekFactory, fails as the native library would. Ephemeral keys are
     * managed ones.
     */
    static final class TestKekFactory implements CryptoProviderFactory {
        private static final int NONCE_SIZE = 12;
        private static final int TAG_BITS = 128;

        private final SecretKeySpec kek = new SecretKeySpec(randomKey(), "AES");

        /** @return {@code dek} wrapped under this factory's KEK, as a key file holds it */
        byte[] wrap(byte[] dek) {
            try {
                var nonce = new byte[NONCE_SIZE];
                RANDOM.nextBytes(nonce);
                var cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, kek, new GCMParameterSpec(TAG_BITS, nonce));
                var sealed = cipher.doFinal(dek);
                var wrapped = Arrays.copyOf(nonce, NONCE_SIZE + sealed.length);
                System.arraycopy(sealed, 0, wrapped, NONCE_SIZE, sealed.length);
                return wrapped;
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        }

        @Override
        public CompletableFuture<CryptoProvider> openKeyFileAsync(String serviceName, String keyFilePath, AeadAlgorithm algorithm) {
            try {
                var wrapped = Files.readAllBytes(Path.of(keyFilePath));
                var cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, kek, new GCMParameterSpec(TAG_BITS, wrapped, 0, NONCE_SIZE));
                var dek = cipher.doFinal(wrapped, NONCE_SIZE, wrapped.length - NONCE_SIZE);
                try {
                    return CompletableFuture.completedFuture(new DekCryptoProvider(algorithm, dek));
                } finally {
                    Arrays.fill(dek, (byte) 0);
                }
            } catch (GeneralSecurityException e) {
                return CompletableFuture.failedFuture(new CryptographicException("The key file did not unwrap under this KEK.", e));
            } catch (IOException | RuntimeException e) {
                return CompletableFuture.failedFuture(e);
            }
        }

        @Override
        public CompletableFuture<CryptoProvider> createNativeEphemeralAsync(String serviceName, AeadAlgorithm algorithm) {
            return CompletableFuture.completedFuture(InMemoryCryptoProvider.create(algorithm));
        }

        @Override
        public CryptoProvider createEphemeral(AeadAlgorithm algorithm) {
            return InMemoryCryptoProvider.create(algorithm);
        }
    }

    /** A ring holding {@code key} as version {@code version}, as a key file's DEK would be held. */
    static KeyRingImpl ringOver(byte[] key, int version, DefaultFormatProviderImpl formatProvider) {
        var ring = new KeyRingImpl(formatProvider);
        ring.add(version, new DataEncryptionKeyImpl(new DekCryptoProvider(AeadAlgorithm.AES_256_GCM, key)));
        return ring;
    }

    static KeyRingImpl ring() {
        return ringOver(randomKey(), 1, new DefaultFormatProviderImpl());
    }
}
