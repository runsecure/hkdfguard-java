package io.github.runsecure.hkdfguard.diagnostics;

import org.slf4j.Logger;
import org.slf4j.Marker;
import org.slf4j.MarkerFactory;

/**
 * The log messages every component that accepts an SLF4J {@link Logger} shares - the counterpart
 * of the .NET library's HkdfGuardLoggerExtensions, with the same event ids and messages. Each entry
 * carries its event id and name as the {@link #EVENT_ID_KEY} and {@link #EVENT_NAME_KEY} key-values, so a structured backend can filter
 * on it exactly as on a .NET EventId. A null logger is accepted and ignored.
 * <p>
 * Mirrors logSensitiveOperation/recordException's gating: {@link #sensitiveOperationLogged} is only
 * worth calling when sensitive logging is enabled, while failures are always worth logging - but
 * while sensitive logging is off for every component
 * ({@link HkdfGuardTelemetry#isAnySensitiveLoggingEnabled()}) a failure is logged as a
 * {@link RedactedException}: the exception's type, its causes' types and its stack trace, without
 * their messages, which name secrets, key files and Vault paths and can quote text a remote service
 * sent.
 */
public final class HkdfGuardLog {
    /** The key-value every entry carries its event id under, the same key in every port. */
    public static final String EVENT_ID_KEY = "event.id";

    /** The key-value every entry carries its event's name under - .NET's, "OperationFailed" say. */
    public static final String EVENT_NAME_KEY = "event.name";

    /**
     * Marks entries .NET logs at Critical, which SLF4J has no level for: they are logged at ERROR
     * with this marker.
     */
    public static final Marker CRITICAL = MarkerFactory.getMarker("CRITICAL");

    public static final int SENSITIVE_OPERATION_LOGGED = 1;
    public static final int OPERATION_FAILED = 2;
    // Event ids 3-5 (the refresh loop's KeyRefreshFailed, KeyAccessSuspended, KeyAccessResumed)
    // and 11-13 (the key-file age entries) were removed with what logged them and are not reused.
    // Java's own FailOpenEnabled (14) and KeyWrapperWithoutContext (15) went with them: 14 is now
    // EphemeralKeyRotationStarted, and 15-19 are the native key-state events, as in .NET.
    public static final int EPHEMERAL_KEY_ROTATED = 6;
    public static final int EPHEMERAL_KEY_ROTATION_FAILED = 7;
    public static final int EPHEMERAL_KEY_RETIRED = 8;
    public static final int EPHEMERAL_KEY_RETIREMENT_FAILED = 9;
    public static final int ENCRYPTION_BUDGET_WARNING = 10;
    public static final int EPHEMERAL_KEY_ROTATION_STARTED = 14;
    public static final int NATIVE_KEY_ACCESS_SUSPENDED = 15;
    public static final int NATIVE_KEY_ACCESS_RESUMED = 16;
    public static final int NATIVE_ENCRYPTION_LIMIT_REACHED = 17;
    public static final int NATIVE_KEY_ROTATION_REQUIRED = 18;
    public static final int NATIVE_PAYLOAD_EXPIRED = 19;
    /** Java's own: who may turn sensitive logging on is any code in the process, so each change is logged. */
    public static final int SENSITIVE_LOGGING_CHANGED = 20;
    /** Java's own: a certificate's private key was read from a file without a password. */
    public static final int UNPROTECTED_PRIVATE_KEY_LOADED = 21;
    /**
     * Java's and Python's: .NET's timers can't die with an exception the way a scheduled task does.
     * It was 11 in Java, a number .NET had used for a key-file age entry.
     */
    public static final int BACKGROUND_TASK_TERMINATED = 22;

    private HkdfGuardLog() {
    }

    /**
     * exception as it may be logged: while sensitive logging is on for any component, itself - but
     * with a remote service's error text left out ({@link RedactedException#withoutRemoteErrorText}),
     * which is never logged; else a {@link RedactedException} carrying its types and stack trace but
     * no message. Null for null.
     */
    public static Throwable loggable(Throwable exception) {
        if (exception == null)
            return null;
        if (HkdfGuardTelemetry.isAnySensitiveLoggingEnabled())
            return RedactedException.withoutRemoteErrorText(exception);
        return RedactedException.of(exception);
    }

    /**
     * Debug: an operation completed, named for the value it touched. The name goes through
     * {@link LogText#quote(String, int)}, so one with a line break in it can't forge a log entry.
     */
    public static void sensitiveOperationLogged(Logger logger, String operationName, String name) {
        if (logger == null)
            return;

        logger.atDebug()
                .addKeyValue(EVENT_ID_KEY, SENSITIVE_OPERATION_LOGGED)
                .addKeyValue(EVENT_NAME_KEY, "SensitiveOperationLogged")
                .log("{} completed for {}.", operationName, LogText.quote(name, LogText.MAX_QUOTED_PATH_LENGTH));
    }

    /** Error: an operation failed. */
    public static void operationFailed(Logger logger, String operationName, Throwable exception) {
        if (logger == null)
            return;

        logger.atError()
                .addKeyValue(EVENT_ID_KEY, OPERATION_FAILED)
                .addKeyValue(EVENT_NAME_KEY, "OperationFailed")
                .setCause(loggable(exception))
                .log("{} failed.", operationName);
    }

    /** Info: a rotation (scheduled or early) added a fresh ephemeral key, which is now the current version. */
    public static void ephemeralKeyRotated(Logger logger, int keyVersion) {
        if (logger == null)
            return;

        logger.atInfo()
                .addKeyValue(EVENT_ID_KEY, EPHEMERAL_KEY_ROTATED)
                .addKeyValue(EVENT_NAME_KEY, "EphemeralKeyRotated")
                .log("Ephemeral key rotated: version {} is now current.", keyVersion);
    }

    /**
     * Error: a rotation (scheduled or early) could not add a new key; the current version stays in
     * use and the next interval, or the next refused encrypt, tries again.
     */
    public static void ephemeralKeyRotationFailed(Logger logger, int keyVersion, Throwable exception) {
        if (logger == null)
            return;

        logger.atError()
                .addKeyValue(EVENT_ID_KEY, EPHEMERAL_KEY_ROTATION_FAILED)
                .addKeyValue(EVENT_NAME_KEY, "EphemeralKeyRotationFailed")
                .setCause(loggable(exception))
                .log("Ephemeral key rotation failed; version {} stays current until the next attempt.", keyVersion);
    }

    /**
     * Info: a superseded ephemeral key's retention ran out: it has been removed from the ring and
     * closed, so values encrypted under it can no longer be decrypted.
     */
    public static void ephemeralKeyRetired(Logger logger, int keyVersion) {
        if (logger == null)
            return;

        logger.atInfo()
                .addKeyValue(EVENT_ID_KEY, EPHEMERAL_KEY_RETIRED)
                .addKeyValue(EVENT_NAME_KEY, "EphemeralKeyRetired")
                .log("Ephemeral key retired: version {} has been removed and its key zeroed; values encrypted under it no longer decrypt.", keyVersion);
    }

    /** Error: a retired ephemeral key was removed from the ring but closing it threw. */
    public static void ephemeralKeyRetirementFailed(Logger logger, int keyVersion, Throwable exception) {
        if (logger == null)
            return;

        logger.atError()
                .addKeyValue(EVENT_ID_KEY, EPHEMERAL_KEY_RETIREMENT_FAILED)
                .addKeyValue(EVENT_NAME_KEY, "EphemeralKeyRetirementFailed")
                .setCause(loggable(exception))
                .log("Ephemeral key version {} was removed from the ring, but disposing it failed.", keyVersion);
    }

    /**
     * Info: the current ephemeral key refused to encrypt - its encryption budget or the native
     * policy's encrypt_max_age_seconds ran out - so an early rotation has started, ahead of the
     * schedule. {@link #ephemeralKeyRotated} or {@link #ephemeralKeyRotationFailed} follows.
     */
    public static void ephemeralKeyRotationStarted(Logger logger, int keyVersion, String reason) {
        if (logger == null)
            return;

        logger.atInfo()
                .addKeyValue(EVENT_ID_KEY, EPHEMERAL_KEY_ROTATION_STARTED)
                .addKeyValue(EVENT_NAME_KEY, "EphemeralKeyRotationStarted")
                .log("Early ephemeral key rotation started: version {} can no longer encrypt ({}).", keyVersion, reason);
    }

    /**
     * Warn: a managed key has performed enough encryptions to cross the warning threshold of its
     * encryption budget; once it reaches the limit it refuses to encrypt, so rotate it before then.
     */
    public static void encryptionBudgetWarning(Logger logger, long encryptionCount, long encryptionLimit) {
        if (logger == null)
            return;

        logger.atWarn()
                .addKeyValue(EVENT_ID_KEY, ENCRYPTION_BUDGET_WARNING)
                .addKeyValue(EVENT_NAME_KEY, "EncryptionBudgetWarning")
                .log("This key has performed {} encryptions of its {} limit; rotate it before the limit, when it stops encrypting.",
                        encryptionCount, encryptionLimit);
    }

    /**
     * Warning when sensitive logging is turned on for {@code component}, information when it is
     * turned off: from then on, exceptions are logged and recorded with or without their messages.
     */
    public static void sensitiveLoggingChanged(Logger logger, String component, boolean enabled) {
        if (logger == null)
            return;

        (enabled ? logger.atWarn() : logger.atInfo())
                .addKeyValue(EVENT_ID_KEY, SENSITIVE_LOGGING_CHANGED)
                .addKeyValue(EVENT_NAME_KEY, "SensitiveLoggingChanged")
                .log(enabled ? "Sensitive logging was turned on for {}: exceptions are now logged and recorded with their messages."
                        : "Sensitive logging was turned off for {}.", component);
    }

    /**
     * Warning: a certificate's private key was loaded from {@code keyPath} in the clear, as
     * File.AllowUnprotectedPrivateKey allows - a development setting, logged at every load so it
     * can't reach production unnoticed.
     */
    public static void unprotectedPrivateKeyLoaded(Logger logger, String keyPath) {
        if (logger == null)
            return;

        // The file's path only while sensitive logging is on.
        if (HkdfGuardTelemetry.isAnySensitiveLoggingEnabled())
            logger.atWarn()
                    .addKeyValue(EVENT_ID_KEY, UNPROTECTED_PRIVATE_KEY_LOADED)
                    .addKeyValue(EVENT_NAME_KEY, "UnprotectedPrivateKeyLoaded")
                    .log("The private key in '{}' was loaded without a password (File.AllowUnprotectedPrivateKey), which is for development only.",
                            LogText.quote(keyPath, LogText.MAX_QUOTED_PATH_LENGTH));
        else
            logger.atWarn()
                    .addKeyValue(EVENT_ID_KEY, UNPROTECTED_PRIVATE_KEY_LOADED)
                    .addKeyValue(EVENT_NAME_KEY, "UnprotectedPrivateKeyLoaded")
                    .log("A private key was loaded without a password (File.AllowUnprotectedPrivateKey), which is for development only.");
    }

    /**
     * Error, marked {@link #CRITICAL}: a background task that guards key material (an ephemeral
     * key rotation) ended unexpectedly and will not run again in this process.
     * {@code consequence} says what that means for the keys it looked after.
     */
    public static void backgroundTaskTerminated(Logger logger, String taskName, String consequence, Throwable exception) {
        if (logger == null)
            return;

        logger.atError()
                .addMarker(CRITICAL)
                .addKeyValue(EVENT_ID_KEY, BACKGROUND_TASK_TERMINATED)
                .addKeyValue(EVENT_NAME_KEY, "BackgroundTaskTerminated")
                .setCause(loggable(exception))
                .log("The {} stopped unexpectedly and will not run again until the process restarts. {}", taskName, consequence);
    }

    /**
     * Error, marked {@link #CRITICAL}: the native library suspended access to a key - it could not
     * refresh it and its policy fails closed. Every call fails until a refresh succeeds.
     */
    public static void nativeKeyAccessSuspended(Logger logger, String key) {
        if (logger == null)
            return;

        logger.atError()
                .addMarker(CRITICAL)
                .addKeyValue(EVENT_ID_KEY, NATIVE_KEY_ACCESS_SUSPENDED)
                .addKeyValue(EVENT_NAME_KEY, "NativeKeyAccessSuspended")
                .log("Key access suspended for {}: the native library could not refresh it and its policy fails closed. Calls fail until a "
                        + "refresh succeeds; see the native audit log.", key);
    }

    /** Info: a call under a key the native library had suspended succeeded again. */
    public static void nativeKeyAccessResumed(Logger logger, String key) {
        if (logger == null)
            return;

        logger.atInfo()
                .addKeyValue(EVENT_ID_KEY, NATIVE_KEY_ACCESS_RESUMED)
                .addKeyValue(EVENT_NAME_KEY, "NativeKeyAccessResumed")
                .log("Key access resumed for {}.", key);
    }

    /** Error: a native key reached its encryption budget - it no longer encrypts, and still decrypts. */
    public static void nativeEncryptionLimitReached(Logger logger, String key) {
        if (logger == null)
            return;

        logger.atError()
                .addKeyValue(EVENT_ID_KEY, NATIVE_ENCRYPTION_LIMIT_REACHED)
                .addKeyValue(EVENT_NAME_KEY, "NativeEncryptionLimitReached")
                .log("{} has reached its encryption limit: it no longer encrypts; values under it still decrypt.", key);
    }

    /**
     * Error, marked {@link #CRITICAL}: a native key reached the policy's [payloads]
     * encrypt_max_age_seconds - it no longer encrypts, and still decrypts. {@code remedy} says what
     * to do: deploy a new key file, or (for a native ephemeral key) that the ring rotates.
     */
    public static void nativeKeyRotationRequired(Logger logger, String key, String remedy) {
        if (logger == null)
            return;

        logger.atError()
                .addMarker(CRITICAL)
                .addKeyValue(EVENT_ID_KEY, NATIVE_KEY_ROTATION_REQUIRED)
                .addKeyValue(EVENT_NAME_KEY, "NativeKeyRotationRequired")
                .log("{} has passed the native policy's encrypt_max_age_seconds and no longer encrypts; values under it still decrypt. {}",
                        key, remedy);
    }

    /**
     * Error, marked {@link #CRITICAL}: a native key is past the policy's [payloads] max_age_seconds,
     * or dated in the future - it neither encrypts nor decrypts.
     */
    public static void nativePayloadExpired(Logger logger, String key) {
        if (logger == null)
            return;

        logger.atError()
                .addMarker(CRITICAL)
                .addKeyValue(EVENT_ID_KEY, NATIVE_PAYLOAD_EXPIRED)
                .addKeyValue(EVENT_NAME_KEY, "NativePayloadExpired")
                .log("{} has passed the native policy's max_age_seconds, or its DEK is dated in the future: it no longer encrypts or decrypts.",
                        key);
    }
}
