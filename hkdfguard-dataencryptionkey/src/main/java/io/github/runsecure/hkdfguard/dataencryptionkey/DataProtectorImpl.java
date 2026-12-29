package io.github.runsecure.hkdfguard.dataencryptionkey;

import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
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
    private final byte[] unmatchableAad;

    /**
     * @throws IllegalArgumentException name is not valid UTF-16 (it holds an unpaired
     *                                  surrogate)
     */
    DataProtectorImpl(String name, KeyRing keyRing, EncryptedFormatProvider formatProvider) {
        this.name = name;
        this.keyRing = keyRing;
        this.formatProvider = formatProvider;
        this.aad = Utf8Utility.encode(name);
        // As long as the AAD, so authenticating it takes as long, but not UTF-8: no name encodes to it.
        this.unmatchableAad = aad.clone();
        if (unmatchableAad.length > 0)
            unmatchableAad[0] = (byte) 0xFF;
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
                // find, not get: a miss through get opens a span of its own, which a held version doesn't.
                var key = keyRing.find(value.keyVersion()).orElse(null);

                // The value's length bounds the plaintext it holds (AeadValue.getMaxPlaintextLength):
                // a safe upper bound for the decrypted UTF-8 byte count.
                return Utf8Utility.decodeWritten(AeadValue.getMaxPlaintextLength(value.value().length),
                        bytes -> key != null ? key.decrypt(value.value(), aad, bytes)
                                : refuseUnheldVersion(value.keyVersion(), value.value(), bytes), result);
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

    // Every tag mismatch as the same new exception, with one fixed message and no cause, while
    // sensitive logging is off. A provider's own says more - the native library's names the key's
    // kind and algorithm - and the reason a version's key is missing says that it is, so either would
    // tell whoever hands in values, and sees how they fail, which versions are held.
    private static RuntimeException alike(RuntimeException e) {
        return e instanceof AuthenticationTagMismatchException && !HkdfGuardTelemetry.isAnySensitiveLoggingEnabled()
                ? new AuthenticationTagMismatchException()
                : e;
    }

    // Fails for a version the ring doesn't hold as a value under the wrong key does. Whoever hands in
    // values could otherwise learn which versions this process holds, and when an ephemeral key was
    // retired, by trying each. A missing key costs nothing to refuse and opens no decrypt span, so the
    // same work is done under the current key first: against an AAD no protector has, so that it fails
    // even for a value of the current key whose version was changed.
    private int refuseUnheldVersion(int version, byte[] value, byte[] result) {
        try {
            keyRing.getCurrent().key().decrypt(value, unmatchableAad, result);
        } catch (RuntimeException e) {
            // Expected, or an empty ring's: either way the version is what is reported.
        } finally {
            ArrayUtility.zeroMemory(result);
        }
        throw new AuthenticationTagMismatchException(new NoSuchElementException("No key is registered for version " + version + "."));
    }
}
