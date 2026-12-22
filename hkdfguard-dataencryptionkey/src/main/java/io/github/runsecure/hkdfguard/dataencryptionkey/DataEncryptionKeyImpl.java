package io.github.runsecure.hkdfguard.dataencryptionkey;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import io.github.runsecure.hkdfguard.diagnostics.AttributeNames;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

/**
 * A {@link DataEncryptionKey} backed by a {@link CryptoProvider}, which holds the actual key
 * material and performs the AEAD in the value form. This class sizes the value buffer via the
 * provider, trims the result to exactly what was written, and records telemetry for every
 * operation. Owns its provider: close closes it.
 * <p>
 * It sets no limits of its own. A provider refuses to encrypt once its key has reached its
 * encryption budget or, for a key file or native ephemeral key, the native policy's
 * encrypt_max_age_seconds: encrypt then throws {@link EncryptionLimitReachedException}, and decrypt
 * keeps working. A ring holding this key as an ephemeral version is told, so it can rotate early
 * (see {@link KeyRingImpl}); the call still throws.
 */
public final class DataEncryptionKeyImpl implements DataEncryptionKey, AutoCloseable {
    private static final byte[] EMPTY = new byte[0];
    private static final AttributeKey<String> ALGORITHM = AttributeKey.stringKey(AttributeNames.ALGORITHM);
    private static final AttributeKey<Long> PLAINTEXT_LENGTH = AttributeKey.longKey(AttributeNames.PLAINTEXT_LENGTH);
    private static final AttributeKey<Long> VALUE_LENGTH = AttributeKey.longKey(AttributeNames.VALUE_LENGTH);
    private static final AttributeKey<Long> AAD_LENGTH = AttributeKey.longKey(AttributeNames.AAD_LENGTH);

    private final CryptoProvider provider;
    private final AeadAlgorithm algorithm;
    private final AtomicBoolean closed = new AtomicBoolean();
    // Set by KeyRingImpl on its ephemeral keys only, so key files never rotate early.
    private volatile Consumer<EncryptionLimitReachedException> encryptionLimitReached;

    /**
     * @param provider holds the key material and performs the AEAD; owned by this key from here on
     * @throws NullPointerException provider is null, or has no algorithm
     */
    public DataEncryptionKeyImpl(CryptoProvider provider) {
        this.provider = Objects.requireNonNull(provider, "provider");
        this.algorithm = Objects.requireNonNull(provider.getAlgorithm(), "provider.getAlgorithm()");
    }

    @Override
    public AeadAlgorithm getAlgorithm() {
        return algorithm;
    }

    /**
     * Told when encrypt fails with {@link EncryptionLimitReachedException}. Run quietly: whatever it
     * throws, the caller sees the original exception.
     */
    void setEncryptionLimitReached(Consumer<EncryptionLimitReachedException> listener) {
        encryptionLimitReached = listener;
    }

    @Override
    public int getValueBufferLength(int plaintextLength) {
        return provider.getValueBufferLength(plaintextLength);
    }

    /**
     * {@inheritDoc}
     *
     * @throws EncryptionLimitReachedException the key can no longer encrypt; it must be rotated, and
     *                                         decryption still works
     */
    @Override
    public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
        Objects.requireNonNull(plaintext, "plaintext");
        var associatedData = aad == null ? EMPTY : aad;
        var telemetry = HkdfGuardTelemetry.DATA_PROTECTION;
        try (var op = telemetry.startSpan(SpanNames.DataProtection.KEY_WRAPPED_KEY_ENCRYPT)) {
            try {
                op.span().setAttribute(ALGORITHM, algorithm.portableName());
                if (telemetry.isSensitiveLoggingEnabled())
                    telemetry.logSensitiveOperation(op.span(), SpanNames.DataProtection.KEY_WRAPPED_KEY_ENCRYPT,
                            Attributes.of(PLAINTEXT_LENGTH, (long) plaintext.length, AAD_LENGTH, (long) associatedData.length));

                return provider.encrypt(plaintext, associatedData, value);
            } catch (RuntimeException e) {
                // The provider zeroes plaintext on every path it reaches; this covers telemetry that
                // threw before it was called.
                ArrayUtility.zeroMemory(plaintext);
                op.recordException(e);
                if (e instanceof EncryptionLimitReachedException limit)
                    reportLimitQuietly(limit);
                throw e;
            }
        }
    }

    private void reportLimitQuietly(EncryptionLimitReachedException limit) {
        var listener = encryptionLimitReached;
        if (listener == null)
            return;
        try {
            listener.accept(limit);
        } catch (RuntimeException ignored) {
            // Deliberately ignored: the caller must see why its encrypt failed, not this.
        }
    }

    @Override
    public int decrypt(byte[] value, byte[] aad, byte[] result) {
        Objects.requireNonNull(value, "value");
        var associatedData = aad == null ? EMPTY : aad;
        var telemetry = HkdfGuardTelemetry.DATA_PROTECTION;
        try (var op = telemetry.startSpan(SpanNames.DataProtection.KEY_WRAPPED_KEY_DECRYPT)) {
            try {
                op.span().setAttribute(ALGORITHM, algorithm.portableName());
                if (telemetry.isSensitiveLoggingEnabled())
                    telemetry.logSensitiveOperation(op.span(), SpanNames.DataProtection.KEY_WRAPPED_KEY_DECRYPT,
                            Attributes.of(VALUE_LENGTH, (long) value.length, AAD_LENGTH, (long) associatedData.length));

                return provider.decrypt(value, associatedData, result);
            } catch (RuntimeException e) {
                op.recordException(e);
                throw e;
            }
        }
    }

    /** Closes the provider. Never blocks, and safe to call more than once. */
    @Override
    public void close() {
        if (closed.compareAndSet(false, true))
            provider.close();
    }
}
