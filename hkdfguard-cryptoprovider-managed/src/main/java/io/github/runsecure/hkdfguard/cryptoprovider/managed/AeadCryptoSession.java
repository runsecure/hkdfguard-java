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
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import java.util.Objects;
import java.util.concurrent.ConcurrentLinkedDeque;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;

/**
 * An AEAD cipher - AES-256-GCM or ChaCha20-Poly1305 - bound to a single 32-byte key, supplied once
 * at construction. Meant to be held for a while - by {@link InMemoryCryptoProvider} or
 * {@link PipelineDataProtectorImpl} for its whole lifetime - and closed (releasing every
 * cipher instance and zeroing the key) once no longer needed, rather than rebuilt per operation.
 * {@link #create} builds one from a DEK: AES-256-GCM keyed by the DEK itself, ChaCha20-Poly1305 by
 * K_chacha derived from it (native §3.2, {@link AeadKeys}), the DEK then zeroed.
 * <p>
 * The ciphers are the JDK's own (SunJCE's {@code AES/GCM/NoPadding} and {@code ChaCha20-Poly1305}),
 * which use the CPU's AES and carry-less-multiply instructions where it has them. They, and the
 * random source, are asked for by provider: whichever provider a process has put first in its list,
 * keys and plaintext go to none but the JDK's.
 * <p>
 * Thread-safe. A JCE {@link Cipher} is not: each instance carries the nonce and buffers of the
 * operation in progress, so two threads sharing one could encrypt one plaintext under the other's
 * nonce - a nonce reuse that breaks both ciphers. Every encrypt/decrypt here therefore takes a
 * cipher for its exclusive use from a small per-session pool and returns it after. The pool grows to
 * the peak number of concurrent operations and no further. Every operation initializes its cipher
 * with the session's one {@link SecretKeySpec}, a fresh nonce and its AAD; SunJCE keeps a cipher's
 * expanded key while it is handed the same key, so that costs no key expansion.
 * <p>
 * Key hygiene, best effort. This provider holds only managed keys: in-memory ephemeral keys and the
 * pipeline's DEK. A host's key-file DEKs and native ephemeral keys live in the native library's
 * protected memory and never reach this class. Here the session's key array is zeroed on close, but
 * the {@link SecretKeySpec} and each cipher keep copies (the spec's clone, the expanded key) that the
 * JCE gives no way to wipe: no JDK this library supports (21 and 25) implements
 * {@code SecretKeySpec.destroy()}, so it isn't called. They stay in the heap until the garbage
 * collector reuses that memory; where that copy matters, use a native ephemeral key. The JVM can't pin an array either, so a
 * compacting collector may leave a moved copy of the key behind.
 * <p>
 * Every encrypt is counted against the key's {@link EncryptionBudget} after its arguments are
 * checked, so a call refused for a too-small buffer never spends the budget.
 */
final class AeadCryptoSession implements AutoCloseable {
    static final int TAG_SIZE = 16;
    static final int NONCE_SIZE = 12;
    static final int KEY_LENGTH = AeadKeys.KEY_LENGTH;

    // This library's own instance: no other code in the process can replace or reseed it. Also the
    // source of the pipeline's key and the encryption budget's registry key.
    static final SecureRandom RANDOM = newRandom();
    private static final byte[] EMPTY = new byte[0];

    private static final AttributeKey<String> ALGORITHM = AttributeKey.stringKey(AttributeNames.ALGORITHM);
    private static final AttributeKey<Long> PLAINTEXT_LENGTH = AttributeKey.longKey(AttributeNames.PLAINTEXT_LENGTH);
    private static final AttributeKey<Long> CIPHERTEXT_LENGTH = AttributeKey.longKey(AttributeNames.CIPHERTEXT_LENGTH);
    private static final AttributeKey<Long> AAD_LENGTH = AttributeKey.longKey(AttributeNames.AAD_LENGTH);
    private static final AttributeKey<Long> ENCRYPTION_COUNT = AttributeKey.longKey(AttributeNames.ENCRYPTION_COUNT);
    private static final AttributeKey<Long> ENCRYPTION_LIMIT = AttributeKey.longKey(AttributeNames.ENCRYPTION_LIMIT);

    private final AeadAlgorithm algorithm;
    private final byte[] key;
    private final SecretKeySpec keySpec;
    private final EncryptionBudget budget;
    private final Logger logger;
    // Ciphers not currently in use by an operation. tryRent pops one (or builds one if empty),
    // returnCipher pushes it back - so a cipher is only ever touched by one thread at a time.
    private final ConcurrentLinkedDeque<Cipher> idle = new ConcurrentLinkedDeque<>();
    // Serializes building a new cipher from the key against close zeroing the key.
    private final Object gate = new Object();
    private final AtomicInteger instanceCount = new AtomicInteger();
    private volatile boolean closed;

    /**
     * A session over {@code dek} for {@code algorithm}. Takes ownership of {@code dek}: for
     * AES-256-GCM it is the session's key, zeroed on close (or before this throws); for ChaCha20-Poly1305 the session keeps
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
            case AES_256_GCM -> {
                // The session takes the DEK as its key; if it can't be made, the DEK is zeroed here,
                // as ownership passed on the call.
                try {
                    yield new AeadCryptoSession(algorithm, dek, budget, logger);
                } catch (RuntimeException | Error e) {
                    ArrayUtility.zeroMemory(dek);
                    throw e;
                }
            }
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
        this.keySpec = new SecretKeySpec(key, algorithm == AeadAlgorithm.AES_256_GCM ? "AES" : "ChaCha20");

        // Build the first cipher eagerly so an algorithm this JDK lacks fails here, and the first
        // operation never takes the construction lock.
        idle.push(newCipher(algorithm));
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

                return coreEncrypt(cipher, algorithm, keySpec, plaintext, associatedData, result);
            } catch (RuntimeException e) {
                op.recordException(e);
                throw e;
            } finally {
                returnCipher(cipher);
                ArrayUtility.zeroMemory(plaintext);
            }
        }
    }

    private static int coreEncrypt(Cipher cipher, AeadAlgorithm algorithm, SecretKeySpec keySpec, byte[] plaintext, byte[] aad,
                                   byte[] result) {
        // Layout: [nonce | ciphertext | tag]
        var nonce = new byte[NONCE_SIZE];
        RANDOM.nextBytes(nonce);
        System.arraycopy(nonce, 0, result, 0, NONCE_SIZE);

        try {
            // Without a random source init makes the process's default one, though nothing here uses it.
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, parameters(algorithm, nonce), RANDOM);
            if (aad.length > 0)
                cipher.updateAAD(aad);
            return NONCE_SIZE + cipher.doFinal(plaintext, 0, plaintext.length, result, NONCE_SIZE);
        } catch (GeneralSecurityException | IllegalStateException e) {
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
                return coreDecrypt(cipher, algorithm, keySpec, ciphertext, associatedData, result);
            } catch (RuntimeException e) {
                op.recordException(e);
                throw e;
            } finally {
                returnCipher(cipher);
            }
        }
    }

    private static int coreDecrypt(Cipher cipher, AeadAlgorithm algorithm, SecretKeySpec keySpec, byte[] ciphertext, byte[] aad,
                                   byte[] result) {
        Objects.requireNonNull(result, "result");
        if (ciphertext.length < NONCE_SIZE + TAG_SIZE)
            throw new IllegalArgumentException("Ciphertext too short.");

        var resultLength = ciphertext.length - NONCE_SIZE - TAG_SIZE;
        if (result.length < resultLength)
            throw new IllegalArgumentException("Result buffer too small.");

        try {
            cipher.init(Cipher.DECRYPT_MODE, keySpec, parameters(algorithm, ciphertext), RANDOM);
            if (aad.length > 0)
                cipher.updateAAD(aad);
            // SunJCE checks the tag before it writes plaintext, but that isn't the JCE's contract:
            // on failure, zero whatever reached result before throwing.
            return cipher.doFinal(ciphertext, NONCE_SIZE, ciphertext.length - NONCE_SIZE, result, 0);
        } catch (AEADBadTagException e) {
            ArrayUtility.zeroMemory(result, 0, resultLength);
            // The fixed message, as for every other tag mismatch: DataProtectorImpl reports a value
            // naming an unregistered version with the same one, so the two can't be told apart.
            throw new AuthenticationTagMismatchException(e);
        } catch (GeneralSecurityException | IllegalStateException e) {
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
    Cipher rent() {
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
    Cipher tryRent() {
        var cipher = idle.pollFirst();
        if (cipher != null) {
            if (!closed)
                return cipher;

            // Pushed back by an operation finishing after close drained the pool: release it.
            drainIdle();
            return null;
        }

        synchronized (gate) {
            // close drains the pool and zeroes the key under this same lock, so a closed session
            // can't hand out a cipher built from a zeroed key.
            if (closed)
                return null;

            instanceCount.incrementAndGet();
            return newCipher(algorithm);
        }
    }

    /**
     * Gives a cipher taken by {@link #rent} back to the pool. If the session was closed in the
     * meantime the cipher is released instead of pooled.
     */
    void returnCipher(Cipher cipher) {
        idle.push(cipher);

        // close may have drained the pool before this push landed; if so, drain it again so no
        // cipher (and its key schedule) outlives the session.
        if (closed)
            drainIdle();
    }

    private void drainIdle() {
        // Dropped, not scrubbed: a JCE cipher's key state can't be overwritten (see the class description).
        idle.clear();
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
            // keySpec isn't destroyed. No supported JDK implements SecretKeySpec.destroy() - it
            // throws DestroyFailedException - and one that did might zero the key in place, while an
            // operation that took its cipher before close() still uses it: that operation would
            // then encrypt under an all-zero key. close() doesn't wait for operations in flight, so
            // the spec is left whole and to the garbage collector.
        }
    }

    boolean isClosed() {
        return closed;
    }

    private IllegalStateException closedException() {
        return new IllegalStateException("This " + algorithm.portableName() + " session has been closed.");
    }

    private static Cipher newCipher(AeadAlgorithm algorithm) {
        try {
            return Cipher.getInstance(algorithm == AeadAlgorithm.AES_256_GCM ? "AES/GCM/NoPadding" : "ChaCha20-Poly1305",
                    AeadKeys.JCE_PROVIDER);
        } catch (GeneralSecurityException e) {
            // Both are in every JDK from 11; a runtime without one is broken or stripped.
            throw new UnsupportedOperationException(algorithm.portableName() + " is not available from this Java runtime's "
                    + AeadKeys.JCE_PROVIDER + " provider.", e);
        }
    }

    // What new SecureRandom() gives an unchanged JDK: the operating system's generator, or on Windows,
    // where the SUN provider has none, its DRBG, which the operating system seeds.
    static SecureRandom newRandom() {
        final String provider = "SUN";
        try {
            return SecureRandom.getInstance("NativePRNG", provider);
        } catch (GeneralSecurityException e) {
            try {
                return SecureRandom.getInstance("DRBG", provider);
            } catch (GeneralSecurityException missing) {
                throw new UnsupportedOperationException("This Java runtime's " + provider + " provider has no secure random generator.", missing);
            }
        }
    }

    // The nonce is the first NONCE_SIZE bytes of source.
    private static AlgorithmParameterSpec parameters(AeadAlgorithm algorithm, byte[] source) {
        return algorithm == AeadAlgorithm.AES_256_GCM
                ? new GCMParameterSpec(TAG_SIZE * 8, source, 0, NONCE_SIZE)
                : new IvParameterSpec(source, 0, NONCE_SIZE);
    }
}
