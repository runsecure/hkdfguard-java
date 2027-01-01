package io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider;

import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatException;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatProvider;
import io.github.runsecure.hkdfguard.abstractions.KeyTrackingValue;
import io.github.runsecure.hkdfguard.diagnostics.AttributeNames;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

/**
 * The {@code enc::v{version}::{base64}} wire format, identical on every port. The base64 segment is
 * the value ({@link AeadValue}) exactly as a provider writes it, so format and parse only copy it,
 * widening or narrowing each byte; neither encodes nor decodes base64. Formatted values are capped
 * at {@link #getMaxEncryptedLength()} characters (4096 by default, which leaves room for about 3 KB
 * of UTF-8 plaintext): parse rejects anything longer before copying it, so oversized input can't
 * force a large allocation ahead of any cryptographic check, and format refuses to produce a value
 * parse would then reject. parse accepts only the one text format writes for a value: the version
 * as {@code Integer.toString} gives it (no leading zeros, no "-0", no '+') and a canonical value
 * (native §3.4: at least 40 characters, padded, the standard alphabet, no whitespace and no stray
 * bits in its last character), so a value has no second spelling that would decrypt the same, and
 * everything the native library would call malformed is refused here first.
 */
public class DefaultFormatProviderImpl implements EncryptedFormatProvider {
    public static final int DEFAULT_MAX_ENCRYPTED_LENGTH = 4096;

    private static final String ENC_PREFIX = "enc";
    private static final String DELIMITER = "::";
    private static final String VERSION_PREFIX = "v";
    private static final String MALFORMED = "Invalid encrypted format. Expected '" + ENC_PREFIX + DELIMITER + VERSION_PREFIX + "<version>" + DELIMITER + "<base64>'.";

    private static final AttributeKey<Long> KEY_VERSION = AttributeKey.longKey(AttributeNames.KEY_VERSION);
    private static final AttributeKey<Long> VALUE_LENGTH = AttributeKey.longKey(AttributeNames.VALUE_LENGTH);
    private static final AttributeKey<Long> ENCRYPTED_LENGTH = AttributeKey.longKey(AttributeNames.ENCRYPTED_LENGTH);

    private final int maxEncryptedLength;

    /** A provider with the default {@link #DEFAULT_MAX_ENCRYPTED_LENGTH} limit. */
    public DefaultFormatProviderImpl() {
        this(DEFAULT_MAX_ENCRYPTED_LENGTH);
    }

    /**
     * @param maxEncryptedLength longest formatted value, in characters, that format will produce or
     *                           parse will accept
     * @throws IllegalArgumentException maxEncryptedLength is not positive
     */
    public DefaultFormatProviderImpl(int maxEncryptedLength) {
        if (maxEncryptedLength <= 0)
            throw new IllegalArgumentException("maxEncryptedLength must be positive; it is " + maxEncryptedLength + ".");
        this.maxEncryptedLength = maxEncryptedLength;
    }

    /** Longest formatted value, in characters, that format will produce or parse will accept. */
    public int getMaxEncryptedLength() {
        return maxEncryptedLength;
    }

    /**
     * {@inheritDoc}
     * <p>
     * The value isn't validated: providers produce only canonical values, and parse refuses any
     * other.
     *
     * @throws IllegalArgumentException the formatted value would exceed the limit, or length is
     *                                  outside value
     */
    @Override
    public String format(int keyVersion, byte[] value, int length) {
        var telemetry = HkdfGuardTelemetry.DATA_PROTECTION;
        try (var op = telemetry.startSpan(SpanNames.DataProtection.FORMAT_PROVIDER_FORMAT)) {
            try {
                Objects.requireNonNull(value, "value");
                Objects.checkFromIndexSize(0, length, value.length);
                if (telemetry.isSensitiveLoggingEnabled())
                    telemetry.logSensitiveOperation(op.span(), SpanNames.DataProtection.FORMAT_PROVIDER_FORMAT,
                            Attributes.of(KEY_VERSION, (long) keyVersion, VALUE_LENGTH, (long) length));

                // Integer.toString is locale-independent: the version reads back identically anywhere.
                var version = Integer.toString(keyVersion);
                var formattedLength = ENC_PREFIX.length() + DELIMITER.length() * 2 + VERSION_PREFIX.length() + version.length() + length;
                if (formattedLength > maxEncryptedLength)
                    throw new IllegalArgumentException("The formatted value would be " + formattedLength + " characters, over the "
                            + maxEncryptedLength + "-character limit.");

                // The value is ASCII: ISO-8859-1 widens each byte to the char of the same number.
                return ENC_PREFIX + DELIMITER + VERSION_PREFIX + version + DELIMITER + new String(value, 0, length, StandardCharsets.ISO_8859_1);
            } catch (RuntimeException e) {
                op.recordException(e);
                throw e;
            }
        }
    }

    @Override
    public KeyTrackingValue parse(CharSequence encrypted) {
        var telemetry = HkdfGuardTelemetry.DATA_PROTECTION;
        try (var op = telemetry.startSpan(SpanNames.DataProtection.FORMAT_PROVIDER_PARSE)) {
            if (telemetry.isSensitiveLoggingEnabled())
                telemetry.logSensitiveOperation(op.span(), SpanNames.DataProtection.FORMAT_PROVIDER_PARSE,
                        Attributes.of(ENCRYPTED_LENGTH, (long) encrypted.length()));

            try {
                var segments = parseValid(encrypted);
                // Narrowed, not decoded: the value is held in its base64 form (AeadValue). parseValid
                // has checked it is canonical, so every char is ASCII.
                var base64 = segments.base64();
                var value = new byte[base64.length()];
                for (var i = 0; i < value.length; i++)
                    value[i] = (byte) base64.charAt(i);
                return new KeyTrackingValue(segments.version(), value);
            } catch (RuntimeException e) {
                op.recordException(e);
                throw e;
            }
        }
    }

    @Override
    public int getMaxDecryptedLength(CharSequence encrypted) {
        var telemetry = HkdfGuardTelemetry.DATA_PROTECTION;
        try (var op = telemetry.startSpan(SpanNames.DataProtection.FORMAT_PROVIDER_GET_MAX_DECRYPTED_LENGTH)) {
            if (telemetry.isSensitiveLoggingEnabled())
                telemetry.logSensitiveOperation(op.span(), SpanNames.DataProtection.FORMAT_PROVIDER_GET_MAX_DECRYPTED_LENGTH,
                        Attributes.of(ENCRYPTED_LENGTH, (long) encrypted.length()));

            try {
                var segments = parseValid(encrypted);
                return AeadValue.getMaxPlaintextLength(segments.base64().length());
            } catch (RuntimeException e) {
                op.recordException(e);
                throw e;
            }
        }
    }

    private record Segments(int version, CharSequence base64) {
    }

    // The segments of a well-formed encrypted value, whose payload is a canonical value.
    private Segments parseValid(CharSequence encrypted) {
        var segments = parseSegments(encrypted);
        if (segments == null)
            throw new EncryptedFormatException(MALFORMED);

        var base64 = segments.base64();
        if (!AeadValue.isCanonical(base64, 0, base64.length()))
            throw new EncryptedFormatException("Encrypted value is not a canonical value: padded, standard base64 of at least "
                    + AeadValue.MIN_LENGTH + " characters, with no whitespace.");
        return segments;
    }

    // Shared by parse and getMaxDecryptedLength so both agree on exactly what counts as
    // well-formed - only getMaxDecryptedLength skips the copy.
    private Segments parseSegments(CharSequence encrypted) {
        Objects.requireNonNull(encrypted, "encrypted");
        if (encrypted.length() > maxEncryptedLength)
            throw new EncryptedFormatException("Encrypted value is " + encrypted.length() + " characters, over the " + maxEncryptedLength + "-character limit.");

        // Checked again on the snapshot: a CharSequence's length() and toString() need not agree.
        var text = encrypted.toString();
        if (text.length() > maxEncryptedLength)
            throw new EncryptedFormatException("Encrypted value is " + text.length() + " characters, over the " + maxEncryptedLength + "-character limit.");
        var firstDelimiter = text.indexOf(DELIMITER);
        if (firstDelimiter < 0)
            return null;

        var afterPrefix = firstDelimiter + DELIMITER.length();
        var secondDelimiter = text.indexOf(DELIMITER, afterPrefix);
        if (secondDelimiter < 0)
            return null;

        var prefix = text.substring(0, firstDelimiter);
        var versionSegment = text.substring(afterPrefix, secondDelimiter);
        var base64 = text.substring(secondDelimiter + DELIMITER.length());

        if (!prefix.equals(ENC_PREFIX) || !versionSegment.startsWith(VERSION_PREFIX))
            return null;

        // Only the canonical form format writes: ASCII digits with an optional leading '-' - no
        // whitespace, '+', or other scripts' digits.
        var digits = versionSegment.substring(VERSION_PREFIX.length());
        var start = digits.startsWith("-") ? 1 : 0;
        if (digits.length() == start)
            return null;
        for (var i = start; i < digits.length(); i++)
            if (digits.charAt(i) < '0' || digits.charAt(i) > '9')
                return null;

        int version;
        try {
            version = Integer.parseInt(digits);
        } catch (NumberFormatException e) {
            return null;
        }
        // One spelling per version, the one format writes: "v01", "v-0" and the like would
        // otherwise be further texts for the same value, none of them authenticated.
        if (!Integer.toString(version).equals(digits))
            return null;

        return new Segments(version, base64);
    }
}
