package io.github.runsecure.hkdfguard.diagnostics;

import java.io.Serial;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.IdentityHashMap;

/**
 * What is logged in place of an exception while sensitive logging is off: the types of the
 * exception and of each of its causes, and where the exception was thrown, but none of their
 * messages - which name secrets, key files and Vault paths, and can quote text a remote service
 * sent. Turn sensitive logging on to log the exception itself - except for a
 * {@link RemoteErrorText} exception's message, which is never logged
 * ({@link #withoutRemoteErrorText}).
 */
public final class RedactedException extends Exception {
    @Serial
    private static final long serialVersionUID = 1L;

    // Deep enough for any real chain; a longer one is cut rather than followed.
    private static final int MAX_CAUSES = 8;

    private RedactedException(String types, StackTraceElement[] stackTrace) {
        this(types, null, stackTrace);
    }

    private RedactedException(String message, Throwable cause, StackTraceElement[] stackTrace) {
        super(message, cause, false, true);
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

    /**
     * exception as it may be logged while sensitive logging is on: itself, unless it or one of its
     * causes is a {@link RemoteErrorText} - an exception quoting a remote service's error text,
     * which is never logged. Then a copy of the chain: each link a RedactedException whose message
     * is the original's class name and message ("a.B: message"), a RemoteErrorText's
     * {@link RemoteErrorText#redactedMessage() redactedMessage()} in place of its own, with the
     * original's stack trace. What the chain's exceptions suppressed isn't copied. Null for null.
     */
    public static Throwable withoutRemoteErrorText(Throwable exception) {
        if (exception == null || !hasRemoteErrorText(exception))
            return exception;

        var chain = new ArrayList<Throwable>();
        var seen = Collections.newSetFromMap(new IdentityHashMap<Throwable, Boolean>());
        for (var link = exception; link != null && chain.size() <= MAX_CAUSES && seen.add(link); link = link.getCause())
            chain.add(link);

        RedactedException copy = null;
        for (var i = chain.size() - 1; i >= 0; i--) {
            var link = chain.get(i);
            var message = link instanceof RemoteErrorText remote ? remote.redactedMessage() : link.getMessage();
            var shown = message == null ? link.getClass().getName() : link.getClass().getName() + ": " + message;
            copy = new RedactedException(shown, copy, link.getStackTrace());
        }
        return copy;
    }

    // Whether exception, a cause, or what any of them suppressed (and its causes) is a RemoteErrorText.
    private static boolean hasRemoteErrorText(Throwable exception) {
        var seen = Collections.newSetFromMap(new IdentityHashMap<Throwable, Boolean>());
        var pending = new ArrayDeque<Throwable>();
        pending.add(exception);
        while (!pending.isEmpty() && seen.size() < 64) {
            var next = pending.poll();
            if (!seen.add(next))
                continue;
            if (next instanceof RemoteErrorText)
                return true;
            if (next.getCause() != null)
                pending.add(next.getCause());
            pending.addAll(Arrays.asList(next.getSuppressed()));
        }
        return false;
    }
}
