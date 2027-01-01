package io.github.runsecure.hkdfguard.diagnostics;

/**
 * Implemented by an exception whose message quotes error text a remote service sent - HashiCorp
 * Vault's error list, say. HkdfGuard never logs or records that message, not even while sensitive
 * logging is on: in its place it uses {@link #redactedMessage()}, which says what failed without
 * the service's own words (see {@link RedactedException#withoutRemoteErrorText}). The exception
 * itself, as thrown, keeps its whole message for the caller.
 */
public interface RemoteErrorText {
    /** The exception's message without the text the remote service sent: the status, say. */
    String redactedMessage();
}
