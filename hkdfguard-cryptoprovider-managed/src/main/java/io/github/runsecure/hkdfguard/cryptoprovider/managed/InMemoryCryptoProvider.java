package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * A managed ephemeral key: a random 32-byte DEK generated in this process's memory, with no KEK and
 * no refresh, used with one {@link AeadAlgorithm}. It counts its encryptions with an encryption
 * budget (encrypt throws {@link EncryptionLimitReachedException} past it), and zeroes the DEK - and
 * K_chacha, for ChaCha20-Poly1305 - on close.
 * <p>
 * Unlike a key file's key, it is protected only by the process's memory: anything that can read
 * that memory can read the DEK, and the JVM can't pin an array, so a compacting collector may leave
 * a moved copy of it behind that close can't reach. Where that matters, use native ephemeral keys
 * ({@code EphemeralKeyStorage.NATIVE}), whose DEK never leaves the native library's protected memory.
 * <p>
 * It speaks the value form ({@link AeadValue}): it seals into a scratch array and encodes that into
 * the value, and on decrypt it decodes the value strictly into scratch before opening it. The
 * scratch is zeroed after each call. Thread-safe.
 */
public final class InMemoryCryptoProvider implements CryptoProvider {
    private final AeadAlgorithm algorithm;
    private final EncryptionBudget budget;
    private volatile AeadCryptoSession session;

    /**
     * A provider over a fresh random DEK, for {@code algorithm}, logging through this class's logger.
     *
     * @throws NullPointerException algorithm is null
     */
    public static InMemoryCryptoProvider create(AeadAlgorithm algorithm) {
        return create(algorithm, null);
    }

    /**
     * A provider over a fresh random DEK, for {@code algorithm}.
     *
     * @param logger receives a warning when the key nears its encryption limit; null for this class's
     * @throws NullPointerException algorithm is null
     */
    public static InMemoryCryptoProvider create(AeadAlgorithm algorithm, Logger logger) {
        Objects.requireNonNull(algorithm, "algorithm");
        var dek = new byte[AeadCryptoSession.KEY_LENGTH];
        AeadCryptoSession.RANDOM.nextBytes(dek);
        return new InMemoryCryptoProvider(algorithm, dek, new EncryptionBudget(), logger);
    }

    /**
     * Tests only: a provider over a given DEK, as a key file's provider would be - so a test can
     * read what a pipeline protector wrote. Ownership of {@code dek} transfers. Package-private: no
     * public API accepts a DEK.
     */
    static InMemoryCryptoProvider fromDek(AeadAlgorithm algorithm, byte[] dek) {
        return new InMemoryCryptoProvider(algorithm, dek, new EncryptionBudget(), null);
    }

    /** @param dek the 32-byte DEK - ownership transfers to this instance (see {@link AeadCryptoSession#create}) */
    InMemoryCryptoProvider(AeadAlgorithm algorithm, byte[] dek, EncryptionBudget budget, Logger logger) {
        this.algorithm = Objects.requireNonNull(algorithm, "algorithm");
        this.budget = Objects.requireNonNull(budget, "budget");
        this.session = AeadCryptoSession.create(algorithm, dek, budget,
                logger != null ? logger : LoggerFactory.getLogger(InMemoryCryptoProvider.class));
    }

    @Override
    public AeadAlgorithm getAlgorithm() {
        return algorithm;
    }

    /** Encryptions performed under this key so far. */
    long getEncryptionCount() {
        return budget.getCount();
    }

    /** The session, for tests to check its key is zeroed; null once closed. */
    AeadCryptoSession session() {
        return session;
    }

    /**
     * {@inheritDoc}
     *
     * @throws IllegalStateException           this provider has been closed; plaintext is still zeroed
     * @throws IllegalArgumentException        value is smaller than {@link #getValueBufferLength}
     * @throws EncryptionLimitReachedException the key has reached its encryption limit
     */
    @Override
    public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
        Objects.requireNonNull(plaintext, "plaintext");
        var current = session;
        if (current != null) {
            var written = AeadValueCodec.trySeal(current, plaintext, aad, value);
            if (written >= 0)
                return written;
        }

        ArrayUtility.zeroMemory(plaintext);
        throw closedException();
    }

    /**
     * {@inheritDoc}
     *
     * @throws IllegalStateException              this provider has been closed
     * @throws IllegalArgumentException           value isn't a canonical value, or result is too small
     * @throws AuthenticationTagMismatchException the value was altered, its AAD differs, or it was
     *                                            encrypted under another algorithm or DEK
     */
    @Override
    public int decrypt(byte[] value, byte[] aad, byte[] result) {
        var current = session;
        if (current != null) {
            var written = AeadValueCodec.tryOpen(current, value, aad, result);
            if (written >= 0)
                return written;
        }

        throw closedException();
    }

    @Override
    public int getValueBufferLength(int plaintextLength) {
        return AeadValue.getLength(plaintextLength);
    }

    @Override
    public int getMaxPlaintextLength(int valueLength) {
        return AeadValue.getMaxPlaintextLength(valueLength);
    }

    /** Zeroes the DEK (and K_chacha). Safe to call more than once. */
    @Override
    public void close() {
        AeadCryptoSession current;
        synchronized (this) {
            current = session;
            session = null;
        }
        if (current != null)
            current.close();
    }

    private IllegalStateException closedException() {
        return new IllegalStateException("This in-memory crypto provider has been closed.");
    }
}
