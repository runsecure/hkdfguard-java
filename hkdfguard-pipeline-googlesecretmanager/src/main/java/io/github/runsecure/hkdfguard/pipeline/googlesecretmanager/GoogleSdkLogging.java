package io.github.runsecure.hkdfguard.pipeline.googlesecretmanager;

import java.util.Objects;
import java.util.function.Function;

/**
 * The Google SDK's own request and response logging. gax installs a GrpcLoggingInterceptor on every
 * channel, and when the GOOGLE_SDK_JAVA_LOGGING environment variable is "true" (any case) it logs
 * each parsed response as JSON at DEBUG - an AccessSecretVersionResponse's payload included - before
 * this library sees the message, so neither the zeroing nor the receive buffer scrubber can keep it
 * out of the log, or out of the heap as a String. gax reads the variable once, when it loads, and
 * offers no supported way to turn the interceptor off for one client, so the client is refused
 * instead. The check mirrors gax's own (LoggingUtils, which is internal API).
 */
final class GoogleSdkLogging {
    static final String VARIABLE = "GOOGLE_SDK_JAVA_LOGGING";

    private GoogleSdkLogging() {
    }

    /** Refuses to build a client while the SDK's payload logging is on. */
    static void refuseIfEnabled() {
        refuseIfEnabled(System::getenv);
    }

    /**
     * @throws IllegalStateException the variable is "true"
     */
    static void refuseIfEnabled(Function<String, String> environment) {
        if ("true".equalsIgnoreCase(Objects.requireNonNull(environment, "environment").apply(VARIABLE)))
            throw new IllegalStateException(VARIABLE + " is true, so the Google SDK would log every Secret Manager response, secret "
                    + "payloads included, as text at DEBUG. Unset it, or set it to false, for any process that uses this client.");
    }
}
