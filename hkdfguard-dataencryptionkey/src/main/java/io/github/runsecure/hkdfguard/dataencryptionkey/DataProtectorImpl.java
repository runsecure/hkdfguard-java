package io.github.runsecure.hkdfguard.dataencryptionkey;

import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.abstractions.DataProtector;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatProvider;
import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import io.github.runsecure.hkdfguard.abstractions.Utf8Utility;
import io.github.runsecure.hkdfguard.diagnostics.AttributeNames;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import java.util.NoSuchElementException;
import java.util.Objects;

/**
 * The default {@link DataProtector}. Package-private: only {@link DataProtectors#create} (which
 * {@link KeyRingImpl#createProtector} calls) constructs one, so every instance is bound to a key
 * ring and its name has passed the reserved-prefix checks. The name is UTF-8-encoded once
 * into the AAD used for every encrypt/decrypt, so a value protected under one name fails to decrypt
 * under another. Encrypt resolves the ring's current key on every call, so it always protects new
 * data with the latest rotation; decrypt resolves whichever version the formatted value names, so
 * old versions stay readable.
 */
final class DataProtectorImpl implements DataProtector {
    private static final AttributeKey<String> NAME_ATTRIBUTE = AttributeKey.stringKey(AttributeNames.NAME);
    private static final AttributeKey<Long> PLAINTEXT_LENGTH = AttributeKey.longKey(AttributeNames.PLAINTEXT_LENGTH);
    private static final AttributeKey<Long> ENCRYPTED_LENGTH = AttributeKey.longKey(AttributeNames.ENCRYPTED_LENGTH);

    private final String name;
    private final KeyRing keyRing;
    private final EncryptedFormatProvider formatProvider;
    private final byte[] aad;

    /**
     * @throws IllegalArgumentException name is not valid UTF-16: lenient encoding would give two
     *                                  different names (an unpaired surrogate each) the same AAD
     */
    DataProtectorImpl(String name, KeyRing keyRing, EncryptedFormatProvider formatProvider) {
        this.name = name;
        this.keyRing = keyRing;
        this.formatProvider = formatProvider;
        this.aad = Utf8Utility.encodeStrict(name);
    }

    @Override
    public String encrypt(CharSequence plaintext) {
        Objects.requireNonNull(plaintext, "plaintext");
        var telemetry = HkdfGuardTelemetry.DATA_PROTECTION;
        try (var op = telemetry.startSpan(SpanNames.DataProtection.PROTECTOR_ENCRYPT)) {
            if (telemetry.isSensitiveLoggingEnabled())
                telemetry.logSensitiveOperation(op.span(), SpanNames.DataProtection.PROTECTOR_ENCRYPT,
                        Attributes.of(NAME_ATTRIBUTE, name, PLAINTEXT_LENGTH, (long) plaintext.length()));

            try {
                var current = keyRing.getCurrent();

                byte[] value;
                int written;
                var plaintextBytes = Utf8Utility.encode(plaintext);
                try {
                    // Encrypted straight into a buffer the size the key asks for (a native key wants
                    // one byte past the value, for its NUL), then formatted from it: no exact copy.
                    value = new byte[current.key().getValueBufferLength(plaintextBytes.length)];
                    written = current.key().encrypt(plaintextBytes, aad, value);
                } finally {
                    ArrayUtility.zeroMemory(plaintextBytes);
                }

                return formatProvider.format(current.version(), value, written);
            } catch (RuntimeException e) {
                op.recordException(e);
                throw e;
            }
        }
    }

    @Override
    public int decrypt(CharSequence encrypted, char[] result) {
        Objects.requireNonNull(encrypted, "encrypted");
        var telemetry = HkdfGuardTelemetry.DATA_PROTECTION;
        try (var op = telemetry.startSpan(SpanNames.DataProtection.PROTECTOR_DECRYPT)) {
            if (telemetry.isSensitiveLoggingEnabled())
                telemetry.logSensitiveOperation(op.span(), SpanNames.DataProtection.PROTECTOR_DECRYPT,
                        Attributes.of(NAME_ATTRIBUTE, name, ENCRYPTED_LENGTH, (long) encrypted.length()));

            try {
                var value = formatProvider.parse(encrypted);
                var key = keyFor(value.keyVersion());

                // The value's length bounds the plaintext it holds (AeadValue.getMaxPlaintextLength):
                // a safe upper bound for the decrypted UTF-8 byte count.
                return Utf8Utility.decodeWritten(AeadValue.getMaxPlaintextLength(value.value().length),
                        bytes -> key.decrypt(value.value(), aad, bytes), result);
            } catch (RuntimeException e) {
                var thrown = alike(e);
                op.recordException(thrown);
                throw thrown;
            }
        }
    }

    @Override
    public int getMaxDecryptedLength(CharSequence encrypted) {
        return formatProvider.getMaxDecryptedLength(encrypted);
    }

    // Every tag mismatch with the one fixed message while sensitive logging is off. A provider's own
    // says more - the native library's names the key's kind and algorithm - and differs from the
    // one keyFor gives a version the ring doesn't hold, so it would tell whoever hands in values
    // which versions are held. Its own message stays with the failure, as its cause.
    private static RuntimeException alike(RuntimeException e) {
        if (!(e instanceof AuthenticationTagMismatchException) || HkdfGuardTelemetry.isAnySensitiveLoggingEnabled()
                || TAG_MISMATCH_MESSAGE.equals(e.getMessage()))
            return e;
        return new AuthenticationTagMismatchException(e);
    }

    private static final String TAG_MISMATCH_MESSAGE = new AuthenticationTagMismatchException().getMessage();

    // The key a value names - or, when the ring holds none for that version, the failure a value
    // under the wrong key gives. Whoever hands in values and sees how they fail would otherwise
    // learn which versions this process holds, and when an ephemeral key was retired, by trying
    // each. The reason stays with the failure as its cause, for whoever reads the stack trace.
    private DataEncryptionKey keyFor(int version) {
        try {
            return keyRing.get(version);
        } catch (NoSuchElementException e) {
            throw new AuthenticationTagMismatchException(e);
        }
    }
}
