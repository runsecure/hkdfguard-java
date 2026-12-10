package io.github.runsecure.hkdfguard.diagnostics;

import java.io.Serial;
import java.util.Collections;
import java.util.IdentityHashMap;

/**
 * What is logged in place of an exception while sensitive logging is off: the types of the
 * exception and of each of its causes, and where the exception was thrown, but none of their
 * messages - which name secrets, key files and Vault paths, and can quote text a remote service
 * sent. Turn sensitive logging on to log the exception itself.
 */
public final class RedactedException extends Exception {
    @Serial
    private static final long serialVersionUID = 1L;

    // Deep enough for any real chain; a longer one is cut rather than followed.
    private static final int MAX_CAUSES = 8;

    private RedactedException(String types, StackTraceElement[] stackTrace) {
        super(types, null, false, true);
        setStackTrace(stackTrace);
    }

    /** exception's types and stack trace, without its message or its causes' messages. */
    public static RedactedException of(Throwable exception) {
        return new RedactedException(describe(exception), exception.getStackTrace());
    }

    /**
     * The class name of exception, then of each of its causes: "a.B, caused by c.D". Never a
     * message.
     */
    public static String describe(Throwable exception) {
        if (exception == null)
            return "null";

        var types = new StringBuilder(exception.getClass().getName());
        var seen = Collections.newSetFromMap(new IdentityHashMap<Throwable, Boolean>());
        seen.add(exception);
        var cause = exception.getCause();
        for (var depth = 0; cause != null && depth < MAX_CAUSES && seen.add(cause); depth++, cause = cause.getCause())
            types.append(", caused by ").append(cause.getClass().getName());
        return types.toString();
    }
}
