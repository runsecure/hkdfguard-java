package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.diagnostics.AttributeNames;
import io.github.runsecure.hkdfguard.diagnostics.EventNames;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardLog;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicInteger;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.AEADCipher;
import org.bouncycastle.crypto.modes.ChaCha20Poly1305;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.slf4j.Logger;

/**
 * An AEAD cipher - AES-256-GCM or ChaCha20-Poly1305 - bound to a single 32-byte key, supplied once
 * at construction. Meant to be held for a while - by {@link InMemoryCryptoProvider} or
 * {@link AesGcmPipelineDataProtectorImpl} for its whole lifetime - and closed (releasing every
 * cipher instance and zeroing the key) once no longer needed, rather than rebuilt per operation.
 * {@link #create} builds one from a DEK: AES-256-GCM keyed by the DEK itself, ChaCha20-Poly1305 by
 * K_chacha derived from it (native §3.2, {@link AeadKeys}), the DEK then zeroed.
 * <p>
 * Thread-safe. A BouncyCastle AEAD cipher is not: each instance carries the nonce and buffers of the
 * operation in progress, so two threads sharing one could encrypt one plaintext under the other's
 * nonce - a nonce reuse that breaks both ciphers. Every encrypt/decrypt here therefore takes a
 * cipher for its exclusive use from a small per-session pool and returns it after. The pool grows to
 * the peak number of concurrent operations and no further. Each pooled cipher is keyed once, when
 * built, and every later operation re-initializes it with only a fresh nonce and AAD.
 * <p>
 * Key hygiene: the raw key is copied into BouncyCastle only for that one keying, and the copy is
 * zeroed straight after; what each cipher keeps is its expanded key state (for AES-GCM, the key
 * schedule and GHASH tables; for ChaCha20-Poly1305, the ChaCha state). On close every pooled cipher
 * is re-keyed with an all-zero key, and the session's own key array is zeroed. Re-keying overwrites
 * the GHASH tables and the ChaCha state in place, but BouncyCastle builds a new AES key schedule
 * array on every keying, so the old schedule is released, not overwritten: it stays in the heap
 * until the garbage collector reuses that memory, and the key can be recovered from it. The JVM
 * can't pin an array either, so a compacting collector may leave a moved copy of the key behind.
 * <p>
 * Every encrypt is counted against the key's {@link EncryptionBudget} after its arguments are
 * checked, so a call refused for a too-small buffer never spends the budget.
 */
final class AeadCryptoSession implements AutoCloseable {
    static final int TAG_SIZE = 16;
    static final int NONCE_SIZE = 12;
    static final int KEY_LENGTH = AeadKeys.KEY_LENGTH;

    // This library's own, and the JDK's default: never Bouncy Castle's
    // CryptoServicesRegistrar.getSecureRandom(), which is one generator for the whole process that
    // any other code in it can replace (setSecureRandom) - with a predictable one, nonces would
    // repeat and keys could be guessed. Also the source of the pipeline's key and the encryption
    // budget's registry key.
    static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] EMPTY = new byte[0];

    private static final AttributeKey<String> ALGORITHM = AttributeKey.stringKey(AttributeNames.ALGORITHM);
    private static final AttributeKey<Long> PLAINTEXT_LENGTH = AttributeKey.longKey(AttributeNames.PLAINTEXT_LENGTH);
    private static final AttributeKey<Long> CIPHERTEXT_LENGTH = AttributeKey.longKey(AttributeNames.CIPHERTEXT_LENGTH);
    private static final AttributeKey<Long> AAD_LENGTH = AttributeKey.longKey(AttributeNames.AAD_LENGTH);
    private static final AttributeKey<Long> ENCRYPTION_COUNT = AttributeKey.longKey(AttributeNames.ENCRYPTION_COUNT);
    private static final AttributeKey<Long> ENCRYPTION_LIMIT = AttributeKey.longKey(AttributeNames.ENCRYPTION_LIMIT);

    private final AeadAlgorithm algorithm;
    private final byte[] key;
    private final EncryptionBudget budget;
    private final Logger logger;
    // Ciphers not currently in use by an operation. tryRent pops one (or builds one if empty),
    // returnCipher pushes it back - so a cipher is only ever touched by one thread at a time.
    private final ConcurrentLinkedDeque<AEADCipher> idle = new ConcurrentLinkedDeque<>();
    // Serializes building a new cipher from the key against close zeroing the key.
    private final Object gate = new Object();
    private final AtomicInteger instanceCount = new AtomicInteger();
    private volatile boolean closed;

    /**
     * A session over {@code dek} for {@code algorithm}. Takes ownership of {@code dek}: for
     * AES-256-GCM it is the session's key, zeroed on close; for ChaCha20-Poly1305 the session keeps
     * only K_chacha, and the DEK is zeroed before this returns or throws - a caller that must keep
     * the DEK (the pipeline, to deliver it) passes a copy.
     *
     * @param budget the encryption count for this DEK, shared by every session on it
     * @param logger receives a warning when the budget's warning threshold is crossed; may be null
     * @throws NullPointerException     algorithm, dek or budget is null
     * @throws IllegalArgumentException dek is empty/all-zero, or not exactly 32 bytes
     */
    static AeadCryptoSession create(AeadAlgorithm algorithm, byte[] dek, EncryptionBudget budget, Logger logger) {
        Objects.requireNonNull(algorithm, "algorithm");
        Objects.requireNonNull(dek, "dek");
        return switch (algorithm) {
            case AES_256_GCM -> new AeadCryptoSession(algorithm, dek, budget, logger);
            case CHACHA20_POLY1305 -> {
                var chaChaKey = new byte[KEY_LENGTH];
                try {
                    checkKey(dek);
                    AeadKeys.deriveChaCha20Poly1305Key(dek, chaChaKey);
                    yield new AeadCryptoSession(algorithm, chaChaKey, budget, logger);
                } catch (RuntimeException | Error e) {
                    ArrayUtility.zeroMemory(chaChaKey);
                    throw e;
                } finally {
                    ArrayUtility.zeroMemory(dek);
                }
            }
        };
    }

    /**
     * @param key    the cipher's 32-byte key (the DEK, or K_chacha) - ownership transfers to this
     *               instance, which zeroes it on close
     * @param budget the encryption count for this key - shared across every session built on the
     *               same key, since the nonce-reuse limit applies to the key, not the session
     * @param logger receives a warning when the budget's warning threshold is crossed; may be null
     */
    private AeadCryptoSession(AeadAlgorithm algorithm, byte[] key, EncryptionBudget budget, Logger logger) {
        checkKey(key);
        this.algorithm = algorithm;
        this.key = key;
        this.budget = Objects.requireNonNull(budget, "budget");
        this.logger = logger;

        // Build the first cipher eagerly so a bad key fails here, and the first operation never
        // takes the construction lock.
        idle.push(newCipher(algorithm, key));
        instanceCount.set(1);
    }

    private static void checkKey(byte[] key) {
        if (ArrayUtility.isNullOrEmpty(key))
            throw new IllegalArgumentException("The key must not be empty or all zero.");
        if (key.length != KEY_LENGTH)
            throw new IllegalArgumentException("The key must be exactly " + KEY_LENGTH + " bytes.");
    }

    /** The one algorithm this session encrypts and decrypts with. */
    AeadAlgorithm algorithm() {
        return algorithm;
    }

    /** The key array, for tests to check it is zeroed. */
    byte[] key() {
        return key;
    }

    /** The encryption count this session draws on - the same one every session on this key shares. */
    EncryptionBudget budget() {
        return budget;
    }

    /** How many ciphers this session has built so far - the peak concurrency it has seen. */
    int instanceCount() {
        return instanceCount.get();
    }

    /** How many ciphers are pooled and not in use by an operation right now. */
    int idleInstanceCount() {
        return idle.size();
    }

    int encrypt(byte[] plaintext, byte[] result) {
        return encrypt(plaintext, EMPTY, result);
    }

    int encrypt(byte[] plaintext, byte[] aad, byte[] result) {
        var written = tryEncrypt(plaintext, aad, result);
        if (written >= 0)
            return written;

        ArrayUtility.zeroMemory(plaintext);
        throw closedException();
    }

    /**
     * Encrypts, unless this session has been closed - then returns -1 having touched nothing: no
     * encryption counted, and {@code plaintext} still intact, so a caller holding a session that
     * was retired under it can retry on the current one. Once it starts, it zeroes plaintext on
     * success and on every failure, as encrypt does.
     *
     * @return the number of bytes written, or -1 if this session is closed
     */
    int tryEncrypt(byte[] plaintext, byte[] aad, byte[] result) {
        Objects.requireNonNull(plaintext, "plaintext");
        var associatedData = aad == null ? EMPTY : aad;
        if (result == null || result.length < NONCE_SIZE + plaintext.length + TAG_SIZE) {
            // Checked before the budget is spent and before a cipher is rented.
            ArrayUtility.zeroMemory(plaintext);
            Objects.requireNonNull(result, "result");
            throw new IllegalArgumentException("Result buffer too small.");
        }

        var cipher = tryRent();
        if (cipher == null)
            return -1;

        var telemetry = HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED;
        try (var op = telemetry.startSpan(SpanNames.CryptoProviderManaged.ENCRYPT)) {
            op.span().setAttribute(ALGORITHM, algorithm.portableName());
            if (telemetry.isSensitiveLoggingEnabled())
                telemetry.logSensitiveOperation(op.span(), SpanNames.CryptoProviderManaged.ENCRYPT,
                        Attributes.of(PLAINTEXT_LENGTH, (long) plaintext.length, AAD_LENGTH, (long) associatedData.length));

            try {
                if (budget.consume()) {
                    op.span().addEvent(EventNames.ENCRYPTION_BUDGET_WARNING,
                            Attributes.of(ENCRYPTION_COUNT, budget.getCount(), ENCRYPTION_LIMIT, budget.getLimit()));
                    // A span event alone is lost without a tracer; the log is not.
                    HkdfGuardLog.encryptionBudgetWarning(logger, budget.getCount(), budget.getLimit());
                }

                return coreEncrypt(cipher, algorithm, plaintext, associatedData, result);
            } catch (RuntimeException e) {
                op.recordException(e);
                throw e;
            } finally {
                returnCipher(cipher);
                ArrayUtility.zeroMemory(plaintext);
            }
        }
    }

    private static int coreEncrypt(AEADCipher cipher, AeadAlgorithm algorithm, byte[] plaintext, byte[] aad, byte[] result) {
        // Layout: [nonce | ciphertext | tag]
        var nonce = new byte[NONCE_SIZE];
        RANDOM.nextBytes(nonce);
        System.arraycopy(nonce, 0, result, 0, NONCE_SIZE);

        try {
            cipher.init(true, new AEADParameters(null, TAG_SIZE * 8, nonce, aad));
            var written = cipher.processBytes(plaintext, 0, plaintext.length, result, NONCE_SIZE);
            written += cipher.doFinal(result, NONCE_SIZE + written);
            return NONCE_SIZE + written;
        } catch (InvalidCipherTextException | IllegalStateException e) {
            throw new CryptographicException(algorithm.portableName() + " encryption failed.", e);
        }
    }

    int decrypt(byte[] ciphertext, byte[] result) {
        return decrypt(ciphertext, EMPTY, result);
    }

    int decrypt(byte[] ciphertext, byte[] aad, byte[] result) {
        var written = tryDecrypt(ciphertext, aad, result);
        if (written >= 0)
            return written;

        throw closedException();
    }

    /**
     * Decrypts, unless this session has been closed - then returns -1, having done nothing.
     *
     * @return the number of bytes written, or -1 if this session is closed
     */
    int tryDecrypt(byte[] ciphertext, byte[] aad, byte[] result) {
        Objects.requireNonNull(ciphertext, "ciphertext");
        var associatedData = aad == null ? EMPTY : aad;

        var cipher = tryRent();
        if (cipher == null)
            return -1;

        var telemetry = HkdfGuardTelemetry.CRYPTO_PROVIDER_MANAGED;
        try (var op = telemetry.startSpan(SpanNames.CryptoProviderManaged.DECRYPT)) {
            op.span().setAttribute(ALGORITHM, algorithm.portableName());
            if (telemetry.isSensitiveLoggingEnabled())
                telemetry.logSensitiveOperation(op.span(), SpanNames.CryptoProviderManaged.DECRYPT,
                        Attributes.of(CIPHERTEXT_LENGTH, (long) ciphertext.length, AAD_LENGTH, (long) associatedData.length));

            try {
                return coreDecrypt(cipher, algorithm, ciphertext, associatedData, result);
            } catch (RuntimeException e) {
                op.recordException(e);
                throw e;
            } finally {
                returnCipher(cipher);
            }
        }
    }

    private static int coreDecrypt(AEADCipher cipher, AeadAlgorithm algorithm, byte[] ciphertext, byte[] aad, byte[] result) {
        Objects.requireNonNull(result, "result");
        if (ciphertext.length < NONCE_SIZE + TAG_SIZE)
            throw new IllegalArgumentException("Ciphertext too short.");

        var resultLength = ciphertext.length - NONCE_SIZE - TAG_SIZE;
        if (result.length < resultLength)
            throw new IllegalArgumentException("Result buffer too small.");

        var nonce = Arrays.copyOfRange(ciphertext, 0, NONCE_SIZE);
        try {
            cipher.init(false, new AEADParameters(null, TAG_SIZE * 8, nonce, aad));
            // Either cipher may write plaintext before it checks the tag at the end, so on failure
            // the result may already hold unauthenticated bytes: zero them before throwing.
            var written = cipher.processBytes(ciphertext, NONCE_SIZE, ciphertext.length - NONCE_SIZE, result, 0);
            written += cipher.doFinal(result, written);
            return written;
        } catch (InvalidCipherTextException e) {
            ArrayUtility.zeroMemory(result, 0, resultLength);
            // The fixed message, as for every other tag mismatch: DataProtectorImpl reports a value
            // naming an unregistered version with the same one, so the two can't be told apart.
            throw new AuthenticationTagMismatchException(e);
        } catch (IllegalStateException e) {
            ArrayUtility.zeroMemory(result, 0, resultLength);
            throw new CryptographicException(algorithm.portableName() + " decryption failed.", e);
        }
    }

    /**
     * Takes a cipher for the calling operation's exclusive use: an idle one if there is one,
     * otherwise a new one built from the key. Pair with {@link #returnCipher}.
     *
     * @throws IllegalStateException this session has been closed
     */
    AEADCipher rent() {
        var cipher = tryRent();
        if (cipher == null)
            throw closedException();
        return cipher;
    }

    /**
     * {@link #rent} without throwing: null once this session has been closed - including when a
     * cipher an in-flight operation returned after close is still briefly in the pool, so a closed
     * session never runs another operation.
     */
    AEADCipher tryRent() {
        var cipher = idle.pollFirst();
        if (cipher != null) {
            if (!closed)
                return cipher;

            // Pushed back by an operation finishing after close drained the pool: release it.
            scrub(cipher);
            return null;
        }

        synchronized (gate) {
            // close drains the pool and zeroes the key under this same lock, so a closed session
            // can't hand out a cipher built from a zeroed key.
            if (closed)
                return null;

            instanceCount.incrementAndGet();
            return newCipher(algorithm, key);
        }
    }

    /**
     * Gives a cipher taken by {@link #rent} back to the pool. If the session was closed in the
     * meantime the cipher is released instead of pooled.
     */
    void returnCipher(AEADCipher cipher) {
        idle.push(cipher);

        // close may have drained the pool before this push landed; if so, drain it again so no
        // cipher (and its key schedule) outlives the session.
        if (closed)
            drainIdle();
    }

    private void drainIdle() {
        AEADCipher cipher;
        while ((cipher = idle.pollFirst()) != null)
            scrub(cipher);
    }

    /**
     * Releases every pooled cipher and zeroes the key. A cipher an in-flight operation holds is
     * released when that operation returns it. Safe to call more than once.
     */
    @Override
    public void close() {
        synchronized (gate) {
            if (closed)
                return;

            closed = true;
            drainIdle();
            ArrayUtility.zeroMemory(key);
        }
    }

    boolean isClosed() {
        return closed;
    }

    private IllegalStateException closedException() {
        return new IllegalStateException("This " + algorithm.portableName() + " session has been closed.");
    }

    private static AEADCipher newCipher(AeadAlgorithm algorithm, byte[] key) {
        AEADCipher cipher = switch (algorithm) {
            case AES_256_GCM -> GCMBlockCipher.newInstance(AESEngine.newInstance());
            case CHACHA20_POLY1305 -> new ChaCha20Poly1305();
        };
        // KeyParameter copies the key, and the cipher keeps a reference to that copy (to refuse a
        // repeated key/nonce pair): zero it once the key schedule has been derived from it.
        var keyParameter = new KeyParameter(key);
        try {
            cipher.init(false, new AEADParameters(keyParameter, TAG_SIZE * 8, new byte[NONCE_SIZE]));
        } finally {
            ArrayUtility.zeroMemory(keyParameter.getKey());
        }
        return cipher;
    }

    // Re-keys a cipher with an all-zero key before it is dropped. That overwrites the GHASH tables
    // and the ChaCha state in place; the AES key schedule is replaced by a new array, and the old one
    // is left for the garbage collector (see the class description).
    private static void scrub(AEADCipher cipher) {
        try {
            cipher.init(false, new AEADParameters(new KeyParameter(new byte[KEY_LENGTH]), TAG_SIZE * 8, new byte[NONCE_SIZE]));
        } catch (RuntimeException ignored) {
            // Best effort: the cipher is being discarded either way.
        }
    }
}
