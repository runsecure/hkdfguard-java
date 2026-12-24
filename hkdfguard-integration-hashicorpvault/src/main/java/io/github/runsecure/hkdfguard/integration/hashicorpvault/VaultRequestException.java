package io.github.runsecure.hkdfguard.integration.hashicorpvault;

import io.github.runsecure.hkdfguard.diagnostics.RemoteErrorText;
import java.io.Serial;

/**
 * Vault answered a request with a status other than success: 400 for a request it refused, 403 for
 * a token that is invalid or not allowed the path, 503 while Vault is sealed, a redirect, and so
 * on. The counterpart of the HttpRequestException (with a status) .NET's Vault code throws: what
 * the transit key wrapper puts as the cause of the CryptographicException it fails with, what the
 * secret cache throws, and the base of {@link VaultClient}'s {@link VaultResponseException} and
 * {@link VaultRedirectException}. Its message holds the status and the errors Vault listed, never
 * a token, key or secret. Unchecked, like every other HkdfGuard exception.
 * <p>
 * Vault's errors are its own text, which HkdfGuard never logs or records on a span, even while
 * sensitive logging is on: it logs {@link #redactedMessage()} in their place
 * ({@link RemoteErrorText}). The message itself, as thrown, keeps them for the caller.
 */
public class VaultRequestException extends RuntimeException implements RemoteErrorText {
    @Serial
    private static final long serialVersionUID = 1L;

    private final int statusCode;
    private final String redactedMessage;

    /**
     * An exception whose message may quote Vault's own text; what HkdfGuard logs in its place is
     * the status alone.
     */
    public VaultRequestException(String message, int statusCode) {
        this(message, "Vault answered " + statusCode + VaultHttp.reasonPhrase(statusCode) + ".", statusCode);
    }

    /**
     * @param message         the message, which may quote Vault's own text
     * @param redactedMessage the message without anything Vault sent, which is what HkdfGuard logs
     */
    public VaultRequestException(String message, String redactedMessage, int statusCode) {
        super(message);
        this.statusCode = statusCode;
        this.redactedMessage = redactedMessage;
    }

    /** The HTTP status Vault answered with. */
    public int statusCode() {
        return statusCode;
    }

    /**
     * Whether another attempt may be answered differently: 429 (rate limited) or a 5xx other than
     * 501 (Vault answers 503 while sealed or electing a leader).
     */
    public boolean isTransient() {
        return VaultHttp.isTransientStatus(statusCode);
    }

    /** The message without anything Vault sent: what HkdfGuard logs and records in its place. */
    @Override
    public String redactedMessage() {
        return redactedMessage;
    }
}
