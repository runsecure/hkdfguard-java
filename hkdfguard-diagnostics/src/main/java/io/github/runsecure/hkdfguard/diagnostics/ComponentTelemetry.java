package io.github.runsecure.hkdfguard.diagnostics;

import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.AttributeType;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.common.AttributesBuilder;
import io.opentelemetry.api.metrics.Meter;
import io.opentelemetry.api.trace.Span;
import io.opentelemetry.api.trace.StatusCode;
import io.opentelemetry.api.trace.Tracer;
import java.util.Objects;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * One component's telemetry surface: a {@link Tracer} and {@link Meter} sharing that component's
 * instrumentation scope name, a sensitive-logging toggle, and the
 * {@link #recordException}/{@link #logSensitiveOperation} helpers every operation across the
 * library calls through. A single implementation shared by every component in
 * {@link HkdfGuardTelemetry}.
 * <p>
 * The tracer and meter are resolved from {@link HkdfGuardTelemetry#getOpenTelemetry()} on every
 * call rather than captured once, so an SDK installed after this class loads is still picked up.
 */
public final class ComponentTelemetry {
    // OpenTelemetry's own names for a recorded exception, so a redacted one is found the same way.
    private static final String EXCEPTION_EVENT = "exception";
    private static final AttributeKey<String> EXCEPTION_TYPE = AttributeKey.stringKey("exception.type");
    private static final AttributeKey<String> EXCEPTION_MESSAGE = AttributeKey.stringKey("exception.message");
    private static final Logger LOGGER = LoggerFactory.getLogger(ComponentTelemetry.class);

    private final String sourceName;
    private final ComponentTelemetry sharedFlagOwner;
    private volatile boolean sensitiveLoggingEnabled;

    ComponentTelemetry(String sourceName) {
        this(sourceName, null);
    }

    /**
     * @param sourceName      this component's instrumentation scope name
     * @param sharedFlagOwner the sensitive-logging flag delegates to this component's own flag
     *                        instead of keeping an independent one - e.g. Cache/DataProtection/
     *                        EncryptedConfiguration all share Root's flag; null for an independent flag
     */
    ComponentTelemetry(String sourceName, ComponentTelemetry sharedFlagOwner) {
        this.sourceName = Objects.requireNonNull(sourceName, "sourceName");
        this.sharedFlagOwner = sharedFlagOwner;
    }

    /** This component's instrumentation scope name - e.g. "HkdfGuard.Cache". */
    public String getSourceName() {
        return sourceName;
    }

    /** This component's tracer, from the currently configured OpenTelemetry instance. */
    public Tracer getTracer() {
        return HkdfGuardTelemetry.getOpenTelemetry().getTracer(sourceName);
    }

    /** This component's meter, from the currently configured OpenTelemetry instance. */
    public Meter getMeter() {
        return HkdfGuardTelemetry.getOpenTelemetry().getMeter(sourceName);
    }

    /**
     * Starts a span named {@code spanName} under this component's tracer and makes it current;
     * close the returned scope (try-with-resources) to end it.
     */
    public SpanScope startSpan(String spanName) {
        return SpanScope.start(getTracer().spanBuilder(spanName).startSpan());
    }

    /**
     * When enabled, sensitive operations emit additional debug telemetry (operation metadata such
     * as buffer lengths and identifiers). Raw key, plaintext, and ciphertext bytes are never
     * logged, regardless of this setting. Components constructed with a shared flag owner read and
     * write that owner's flag instead of keeping their own.
     */
    public boolean isSensitiveLoggingEnabled() {
        return sharedFlagOwner != null ? sharedFlagOwner.isSensitiveLoggingEnabled() : sensitiveLoggingEnabled;
    }

    /**
     * See {@link #isSensitiveLoggingEnabled()}. The components are static and this is public, so
     * any code in the process can call it: each change is logged
     * ({@link HkdfGuardLog#SENSITIVE_LOGGING_CHANGED}, a warning when turned on), so one that
     * wasn't expected shows. Setting the value it already has logs nothing.
     */
    public void setSensitiveLoggingEnabled(boolean enabled) {
        if (sharedFlagOwner != null) {
            sharedFlagOwner.setSensitiveLoggingEnabled(enabled);
            return;
        }
        // Logged under the lock, so concurrent changes are logged in the order they were made and
        // the last line logged is the value now in force. Changes are rare; the lock is this one's.
        synchronized (this) {
            if (sensitiveLoggingEnabled == enabled)
                return;
            sensitiveLoggingEnabled = enabled;
            HkdfGuardLog.sensitiveLoggingChanged(LOGGER, sourceName, enabled);
        }
    }

    /**
     * Records an exception on the span and marks it as errored. A null span is ignored.
     * <p>
     * While sensitive logging is off for every component
     * ({@link HkdfGuardTelemetry#isAnySensitiveLoggingEnabled()}), only the exception's type and
     * its causes' types are recorded - as the {@code exception} event's {@code exception.type} and
     * as the status description - never its message or stack trace: messages name secrets, key
     * files and Vault paths, and can quote text a remote service sent. While it is on, the exception
     * is recorded whole, except for a remote service's error text, which is never recorded
     * ({@link RedactedException#withoutRemoteErrorText}); {@code exception.type} still names the
     * exception's own class.
     */
    public static void recordException(Span span, Throwable exception) {
        if (span == null)
            return;

        if (HkdfGuardTelemetry.isAnySensitiveLoggingEnabled()) {
            var shown = RedactedException.withoutRemoteErrorText(exception);
            if (shown == exception) {
                span.recordException(exception);
                span.setStatus(StatusCode.ERROR, String.valueOf(exception.getMessage()));
            } else {
                // The copy's message is "type: message"; recorded as the original's would be, the
                // type and the message apart.
                var prefix = exception.getClass().getName() + ": ";
                var message = shown.getMessage().startsWith(prefix) ? shown.getMessage().substring(prefix.length()) : "null";
                span.recordException(shown, Attributes.of(EXCEPTION_TYPE, exception.getClass().getName(), EXCEPTION_MESSAGE, message));
                span.setStatus(StatusCode.ERROR, message);
            }
            return;
        }

        span.addEvent(EXCEPTION_EVENT, Attributes.of(EXCEPTION_TYPE, exception.getClass().getName()));
        span.setStatus(StatusCode.ERROR, RedactedException.describe(exception));
    }

    /**
     * Emits a fixed-name ({@link EventNames#SENSITIVE_OPERATION}) event on the span when sensitive
     * logging is enabled and the span is recording, carrying operationName and every detail as
     * attributes. A string detail - the value's name - goes through
     * {@link LogText#quote(String, int)}, as in the log entry {@link HkdfGuardLog#sensitiveOperationLogged}
     * writes: an exporter may print it on a line. Only pass non-sensitive metadata (lengths, identifiers, timings) as details -
     * never raw key, plaintext, or ciphertext bytes.
     */
    public void logSensitiveOperation(Span span, String operationName, Attributes details) {
        if (!isSensitiveLoggingEnabled() || span == null || !span.isRecording())
            return;

        AttributesBuilder attributes = Attributes.builder();
        attributes.put(AttributeNames.OPERATION_NAME, operationName);
        if (details != null)
            details.forEach((key, value) -> putQuoted(attributes, key, value));

        span.addEvent(EventNames.SENSITIVE_OPERATION, attributes.build());
    }

    // Attributes only holds values of their key's own type, so both casts are safe.
    @SuppressWarnings("unchecked")
    private static void putQuoted(AttributesBuilder attributes, AttributeKey<?> key, Object value) {
        var quoted = key.getType() == AttributeType.STRING ? LogText.quote((String) value, LogText.MAX_QUOTED_PATH_LENGTH) : value;
        attributes.put((AttributeKey<Object>) key, quoted);
    }

    /** {@link #logSensitiveOperation(Span, String, Attributes)} with no details beyond the operation. */
    public void logSensitiveOperation(Span span, String operationName) {
        logSensitiveOperation(span, operationName, Attributes.empty());
    }
}
