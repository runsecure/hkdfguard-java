package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatProvider;
import io.github.runsecure.hkdfguard.abstractions.PipelineDataProtector;
import io.github.runsecure.hkdfguard.abstractions.ProtectedConfigurationPurpose;
import io.github.runsecure.hkdfguard.abstractions.Utf8Utility;
import io.github.runsecure.hkdfguard.diagnostics.AttributeNames;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import java.io.OutputStream;
import java.nio.CharBuffer;
import java.util.Base64;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;

/**
 * The deployment pipeline's {@link PipelineDataProtector} (spec §9.1): generates one random
 * 32-byte DEK in memory at construction and encrypts every value with it under one algorithm,
 * AES-256-GCM or ChaCha20-Poly1305 - no key ring, no refresh. Each encrypt/decrypt binds the secret
 * identifier as AAD (via {@link ProtectedConfigurationPurpose}); output is formatted via the
 * supplied {@link EncryptedFormatProvider} and tagged with {@code keyVersion}, in the same value
 * form as the ring's providers.
 * <p>
 * <b>The DEK exists in memory only, and is persisted only on the host.</b> It is generated here,
 * and no public API accepts one: no public constructor, method or option supplies one, so every
 * run, and every protector, has its own. (The package-private constructor that takes a DEK is for
 * this module's tests. Package privacy is no barrier against code already in the process, which
 * can reach it by reflection; the guarantee is the public API's.) It leaves the process only
 * through {@link #writeDekAsync} or {@link #getKeyAsBase64}, to the hkdfguard CLI that wraps it on
 * the host ({@code hkdfguard wrap --dek-stdin}) or seals it for the host
 * ({@code hkdfguard seal-dek --dek-stdin}). Never write it to a secret store, a pipeline variable,
 * an artifact, a cache or a log. Both hand over the DEK itself, never ChaCha20-Poly1305's derived
 * key: the host derives that itself.
 * <p>
 * The host must register the resulting key file at {@link #getKeyVersion()} with the same
 * {@link #getAlgorithm()}: neither the key file nor the DEK records it, so the pipeline delivers
 * both with the key file's deployment settings (the host's key file entry: version, path,
 * algorithm).
 * <p>
 * close zeroes the DEK, ChaCha20-Poly1305's derived key and the base64 buffer; any use afterwards
 * throws {@link IllegalStateException}. Java can't pin memory, so a compacting collector may
 * leave copies, and JCE keeps its own copy of the session key: the zeroing is best effort.
 */
public final class PipelineDataProtectorImpl implements PipelineDataProtector {
    private static final int KEY_LENGTH = 32;

    private static final AttributeKey<String> NAME = AttributeKey.stringKey(AttributeNames.NAME);
    private static final AttributeKey<Long> PLAINTEXT_LENGTH = AttributeKey.longKey(AttributeNames.PLAINTEXT_LENGTH);
    private static final AttributeKey<Long> ENCRYPTED_LENGTH = AttributeKey.longKey(AttributeNames.ENCRYPTED_LENGTH);

    private final EncryptedFormatProvider formatProvider;
    private final AeadAlgorithm algorithm;
    private final int keyVersion;
    private final byte[] key;
    private final EncryptionBudget budget;
    private final Object gate = new Object();
    private char[] base64;
    private volatile AeadCryptoSession session;

    /**
     * A protector that encrypts with AES-256-GCM.
     *
     * @param formatProvider formats/parses the protected values, e.g. DefaultFormatProviderImpl
     * @param keyVersion     the version stamped on every value - the version this key will be
     *                       registered under once wrapped
     * @throws NullPointerException formatProvider is null
     */
    public PipelineDataProtectorImpl(EncryptedFormatProvider formatProvider, int keyVersion) {
        this(formatProvider, keyVersion, AeadAlgorithm.AES_256_GCM);
    }

    /**
     * @param formatProvider formats/parses the protected values, e.g. DefaultFormatProviderImpl
     * @param keyVersion     the version stamped on every value - the version this key will be
     *                       registered under once wrapped
     * @param algorithm      the one algorithm every value is encrypted with. The host's key file
     *                       entry for this DEK must name the same one.
     * @throws NullPointerException formatProvider or algorithm is null
     */
    public PipelineDataProtectorImpl(EncryptedFormatProvider formatProvider, int keyVersion, AeadAlgorithm algorithm) {
        this(formatProvider, keyVersion, newKey(), algorithm, new EncryptionBudget());
    }

    /**
     * Tests only: a protector over a known DEK. Never public (§9.1).
     *
     * @param dek the 32-byte DEK - ownership transfers to this instance, which zeroes it on close
     */
    PipelineDataProtectorImpl(EncryptedFormatProvider formatProvider, int keyVersion, byte[] dek, AeadAlgorithm algorithm) {
        this(formatProvider, keyVersion, dek, algorithm, new EncryptionBudget());
    }

    PipelineDataProtectorImpl(EncryptedFormatProvider formatProvider, int keyVersion, byte[] dek, AeadAlgorithm algorithm,
            EncryptionBudget budget) {
        Objects.requireNonNull(dek, "dek");
        try {
            Objects.requireNonNull(formatProvider, "formatProvider");
            Objects.requireNonNull(algorithm, "algorithm");
            // AES-256-GCM keys its session with the DEK itself, which the session zeroes too. A
            // ChaCha20-Poly1305 session derives K_chacha from a copy it zeroes, keeping only K_chacha.
            this.session = AeadCryptoSession.create(algorithm,
                    algorithm == AeadAlgorithm.CHACHA20_POLY1305 ? dek.clone() : dek, budget, null);
        } catch (RuntimeException | Error e) {
            ArrayUtility.zeroMemory(dek);
            throw e;
        }
        this.formatProvider = formatProvider;
        this.keyVersion = keyVersion;
        this.algorithm = algorithm;
        this.key = dek;
        this.budget = budget;
    }

    private static byte[] newKey() {
        var key = new byte[KEY_LENGTH];
        AeadCryptoSession.RANDOM.nextBytes(key);
        return key;
    }

    /** The DEK array, for tests to check it is zeroed. */
    byte[] key() {
        return key;
    }

    /** The session's key - the DEK for AES-256-GCM, K_chacha for ChaCha20-Poly1305 - for tests to check it is zeroed. */
    byte[] sessionKey() {
        return session().key();
    }

    /** The base64 key buffer once getKeyAsBase64 has run, for tests to check it is zeroed. */
    char[] base64Buffer() {
        synchronized (gate) {
            return base64;
        }
    }

    /** The one algorithm every value is encrypted with. */
    public AeadAlgorithm getAlgorithm() {
        return algorithm;
    }

    @Override
    public int getKeyVersion() {
        return keyVersion;
    }

    /** Encryptions performed under this key so far; the key refuses to encrypt past 2^31. */
    public long getEncryptionCount() {
        return budget.getCount();
    }

    /**
     * {@inheritDoc}
     * <p>
     * Encoded once; every call returns a read-only view of the same buffer.
     *
     * @throws IllegalStateException this instance has been closed
     */
    @Override
    public CharBuffer getKeyAsBase64() {
        synchronized (gate) {
            session();

            if (base64 == null) {
                // The key in text form, held until close.
                var encoded = Base64.getEncoder().encode(key);
                try {
                    var chars = new char[encoded.length];
                    for (var i = 0; i < encoded.length; i++)
                        chars[i] = (char) encoded[i];
                    base64 = chars;
                } finally {
                    ArrayUtility.zeroMemory(encoded);
                }
            }

            return CharBuffer.wrap(base64).asReadOnlyBuffer();
        }
    }

    /**
     * {@inheritDoc}
     * <p>
     * Encoded straight from the key into an array of its own - never through a String or the
     * {@link #getKeyAsBase64()} buffer - which is zeroed once the write ends, however it ends.
     *
     * @throws IllegalStateException this instance has been closed
     */
    @Override
    public CompletableFuture<Void> writeDekAsync(OutputStream destination) {
        Objects.requireNonNull(destination, "destination");

        byte[] ascii;
        synchronized (gate) {
            session();
            ascii = Base64.getEncoder().encode(key); // the DEK, never K_chacha
        }

        var written = new CompletableFuture<Void>();
        // Until the thread starts it is this method's to zero: a thread that can't be made or
        // started never runs the finally below.
        try {
            startDekWriter(destination, ascii, written);
        } catch (RuntimeException | Error e) {
            ArrayUtility.zeroMemory(ascii);
            throw e;
        }
        return written;
    }

    private static void startDekWriter(OutputStream destination, byte[] ascii, CompletableFuture<Void> written) {
        var thread = Thread.ofVirtual().name("hkdfguard-write-dek").unstarted(() -> {
            Throwable failure = null;
            try {
                // Cancelled before the thread started, when interrupting it did nothing.
                if (!written.isDone()) {
                    destination.write(ascii);
                    destination.flush();
                }
            } catch (Throwable e) {
                failure = e;
            } finally {
                // Zeroed before the future completes, so a caller that sees it done never sees the key.
                ArrayUtility.zeroMemory(ascii);
            }
            if (failure == null)
                written.complete(null);
            else
                written.completeExceptionally(failure);
        });
        written.whenComplete((ignored, error) -> {
            if (error instanceof CancellationException)
                thread.interrupt();
        });
        thread.start();
    }

    @Override
    public String encrypt(CharSequence plaintext, CharSequence secretIdentifier) {
        Objects.requireNonNull(plaintext, "plaintext");
        var telemetry = HkdfGuardTelemetry.DATA_PROTECTION;
        try (var op = telemetry.startSpan(SpanNames.DataProtection.PROTECTOR_ENCRYPT)) {
            if (telemetry.isSensitiveLoggingEnabled())
                telemetry.logSensitiveOperation(op.span(), SpanNames.DataProtection.PROTECTOR_ENCRYPT,
                        Attributes.of(NAME, String.valueOf(secretIdentifier), PLAINTEXT_LENGTH, (long) plaintext.length()));

            try {
                var current = session();
                var aad = ProtectedConfigurationPurpose.aadFor(secretIdentifier);
                var plaintextBytes = Utf8Utility.encode(plaintext);
                try {
                    // The value form (AeadValue): what follows enc::v<n>:: in the stored string.
                    var value = new byte[AeadValue.getLength(plaintextBytes.length)];
                    var written = AeadValueCodec.trySeal(current, plaintextBytes, aad, value);
                    if (written < 0)
                        throw new IllegalStateException("This pipeline data protector has been closed.");
                    return formatProvider.format(keyVersion, value, written);
                } finally {
                    ArrayUtility.zeroMemory(plaintextBytes);
                }
            } catch (RuntimeException e) {
                op.recordException(e);
                throw e;
            }
        }
    }

    /**
     * {@inheritDoc}
     *
     * @throws NoSuchElementException the value was protected under a different key version
     */
    @Override
    public int decrypt(CharSequence encrypted, CharSequence secretIdentifier, char[] result) {
        Objects.requireNonNull(encrypted, "encrypted");
        var telemetry = HkdfGuardTelemetry.DATA_PROTECTION;
        try (var op = telemetry.startSpan(SpanNames.DataProtection.PROTECTOR_DECRYPT)) {
            if (telemetry.isSensitiveLoggingEnabled())
                telemetry.logSensitiveOperation(op.span(), SpanNames.DataProtection.PROTECTOR_DECRYPT,
                        Attributes.of(NAME, String.valueOf(secretIdentifier), ENCRYPTED_LENGTH, (long) encrypted.length()));

            try {
                var current = session();
                var aad = ProtectedConfigurationPurpose.aadFor(secretIdentifier);
                var value = formatProvider.parse(encrypted);
                // The version only while sensitive logging is on: it would tell whoever hands in
                // values which version this protector holds.
                if (value.keyVersion() != keyVersion)
                    throw new NoSuchElementException(HkdfGuardTelemetry.isAnySensitiveLoggingEnabled()
                            ? "No key is registered for version " + value.keyVersion() + "."
                            : "No key is registered for the value's version.");

                // The value's length bounds the plaintext it encloses (AeadValue.getMaxPlaintextLength).
                return Utf8Utility.decodeWritten(AeadValue.getMaxPlaintextLength(value.value().length), bytes -> {
                    var written = AeadValueCodec.tryOpen(current, value.value(), aad, bytes);
                    if (written < 0)
                        throw new IllegalStateException("This pipeline data protector has been closed.");
                    return written;
                }, result);
            } catch (RuntimeException e) {
                op.recordException(e);
                throw e;
            }
        }
    }

    @Override
    public int getMaxDecryptedLength(CharSequence encrypted) {
        return formatProvider.getMaxDecryptedLength(encrypted);
    }

    private AeadCryptoSession session() {
        var current = session;
        if (current == null)
            throw new IllegalStateException("This pipeline data protector has been closed.");
        return current;
    }

    /**
     * Closes the session, zeroing its key (K_chacha for ChaCha20-Poly1305), and zeroes the DEK and
     * its base64 form. Safe to call more than once.
     */
    @Override
    public void close() {
        synchronized (gate) {
            var current = session;
            if (current == null)
                return;

            session = null;
            try {
                current.close();
            } finally {
                ArrayUtility.zeroMemory(key);
                ArrayUtility.zeroMemory(base64);
            }
        }
    }
}
