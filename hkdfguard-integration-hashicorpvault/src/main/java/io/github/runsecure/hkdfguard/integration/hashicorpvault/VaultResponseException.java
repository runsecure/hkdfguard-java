package io.github.runsecure.hkdfguard.integration.hashicorpvault;

import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.LogText;
import io.github.runsecure.hkdfguard.remote.JsonReader;
import io.github.runsecure.hkdfguard.remote.JsonReader.Token;
import java.io.Serial;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Vault answered a {@link VaultClient} request with a status outside 200-299 (vault-client-go's
 * ResponseError, which counts 3xx as success; here a redirect the client doesn't follow - any but
 * 301, 302 and 307, or those with followRedirects off - fails with this or
 * {@link VaultRedirectException}). A request that gets no answer - Vault unreachable, say - fails with the
 * IOException java.net.http threw.
 */
public final class VaultResponseException extends VaultRequestException {
    @Serial
    private static final long serialVersionUID = 1L;

    // An array, not a List: a List isn't Serializable.
    private final String[] errors;
    private final byte[] rawResponseBytes;
    private final String requestMethod;
    private final URI requestUri;

    VaultResponseException(String message, int statusCode, List<String> errors, byte[] rawResponseBytes, String requestMethod, URI requestUri) {
        // Logged in place of the message: the request and the status, without Vault's errors or
        // the body (a proxy's page, say).
        super(message, statusCode + VaultHttp.reasonPhrase(statusCode) + " for " + requestMethod + " " + requestUri
                + " (the response's text isn't logged).", statusCode);
        this.errors = errors.toArray(String[]::new);
        this.rawResponseBytes = rawResponseBytes;
        this.requestMethod = requestMethod;
        this.requestUri = requestUri;
    }

    /** The errors Vault listed in its response; empty if it listed none. */
    public List<String> errors() {
        return List.of(errors);
    }

    /**
     * A copy of the whole response body, when it held no errors to list and isn't a Vault response
     * carrying {@code data}, {@code auth} or {@code wrap_info}; null otherwise. A refused transit
     * batch, say, answers with an error status and the envelope, whose batch_results hold the
     * plaintexts of the items that succeeded, so such a body isn't kept. The message shows a body
     * only while sensitive logging is on: a JSON body with every value replaced by {@value #REDACTED},
     * any other body's first 256 characters with control characters replaced.
     */
    public byte[] rawResponseBytes() {
        return rawResponseBytes == null ? null : rawResponseBytes.clone();
    }

    /** The method of the request Vault refused. */
    public String requestMethod() {
        return requestMethod;
    }

    /** The URI of the request Vault refused. Of its query, only the values of {@code list} and {@code version} are kept; every other reads REDACTED, since a query can hold a credential. */
    public URI requestUri() {
        return requestUri;
    }

    // The errors body[0, length) lists, as {"errors":[...]} or {"error":"..."}; failing those, the
    // body's length - and, with sensitive logging on, the body redacted.
    static VaultResponseException create(int status, byte[] body, int length, String method, URI uri) {
        var reason = VaultHttp.reasonPhrase(status);
        var errors = readErrors(body, length);
        if (errors != null && !errors.isEmpty())
            return new VaultResponseException(status + reason + ": " + quote(String.join(", ", errors), MAX_QUOTED_ERRORS_LENGTH), status, errors,
                    null, method, uri);
        if (length == 0)
            return new VaultResponseException(status + reason, status, List.of(), null, method, uri);

        var redacted = redactedJson(body, length);
        String message;
        if (!HkdfGuardTelemetry.isAnySensitiveLoggingEnabled())
            message = status + reason + ": a body of " + length + " bytes, shown (redacted) only with sensitive logging on";
        else if (redacted != null)
            message = status + reason + ": " + redacted.text();
        else
            message = status + reason + ": " + excerpt(Arrays.copyOf(body, length));
        var raw = redacted != null && redacted.carriesVaultData() ? null : Arrays.copyOf(body, length);
        return new VaultResponseException(message, status, List.of(), raw, method, uri);
    }

    /** What every value of a JSON body shown in the message reads as. */
    static final String REDACTED = "REDACTED";

    /** The longest redacted JSON body shown in the message, in characters. */
    static final int MAX_REDACTED_LENGTH = 1024;

    // A JSON body as shown: its structure and property names, every string, number and boolean
    // replaced by REDACTED; and whether it is a Vault response carrying data, auth or wrap_info.
    private record RedactedJson(String text, boolean carriesVaultData) {
    }

    private static boolean isVaultDataProperty(String name) {
        return "data".equals(name) || "auth".equals(name) || "wrap_info".equals(name);
    }

    // body[0, length) redacted, or null if it isn't JSON.
    private static RedactedJson redactedJson(byte[] body, int length) {
        try {
            var reader = new JsonReader(body, length);
            var out = new StringBuilder();
            // For each open object or array: whether nothing has been written in it yet.
            var empty = new ArrayDeque<Boolean>();
            var carriesVaultData = false;
            var afterName = false;
            var lastName = (String) null;
            while (reader.read()) {
                var token = reader.token();
                if (token == Token.END_OBJECT || token == Token.END_ARRAY) {
                    empty.pop();
                    out.append(token == Token.END_OBJECT ? '}' : ']');
                    continue;
                }
                if (afterName) {
                    // A property's value: at the top level, data, auth or wrap_info that isn't null.
                    if (empty.size() == 1 && token != Token.NULL && isVaultDataProperty(lastName))
                        carriesVaultData = true;
                    afterName = false;
                } else if (!empty.isEmpty()) {
                    if (!empty.pop())
                        out.append(',');
                    empty.push(false);
                }
                switch (token) {
                    case START_OBJECT -> {
                        out.append('{');
                        empty.push(true);
                    }
                    case START_ARRAY -> {
                        out.append('[');
                        empty.push(true);
                    }
                    case PROPERTY_NAME -> {
                        lastName = reader.getString();
                        // Only the names are Vault's text, so only they are quoted (LogText.quote);
                        // the structure around them is this method's own.
                        out.append('"').append(LogText.quote(lastName)).append("\":");
                        afterName = true;
                    }
                    case NULL -> out.append("null");
                    default -> out.append(REDACTED);
                }
            }
            var text = out.length() <= MAX_REDACTED_LENGTH ? out.toString()
                    : out.substring(0, MAX_REDACTED_LENGTH) + "... (" + length + " bytes)";
            return new RedactedJson(text, carriesVaultData);
        } catch (JsonReader.Malformed e) {
            return null;
        }
    }

    /** The longest part of a body without errors quoted in the message, in characters. */
    static final int MAX_QUOTED_LENGTH = 256;

    /** The longest list of Vault's errors quoted in the message, in characters; all stay in errors(). */
    static final int MAX_QUOTED_ERRORS_LENGTH = 2048;

    // The start of a body that isn't Vault's error list (a proxy's page, say), for the message. The
    // whole body stays in rawResponseBytes.
    private static String excerpt(byte[] raw) {
        var text = new String(raw, 0, Math.min(raw.length, MAX_QUOTED_LENGTH * 4), StandardCharsets.UTF_8);
        if (text.length() <= MAX_QUOTED_LENGTH && raw.length <= MAX_QUOTED_LENGTH * 4)
            return LogText.quote(text, MAX_QUOTED_LENGTH);
        // Cut: said in bytes, the body's own length, rather than the decoded excerpt's characters.
        return LogText.quote(text.substring(0, Math.min(text.length(), MAX_QUOTED_LENGTH)), MAX_QUOTED_LENGTH) + "... (" + raw.length + " bytes)";
    }

    // text for a message: at most maxLength characters, marked when cut, with every character that
    // could forge or hide a log line replaced (LogText.quote).
    static String quote(String text, int maxLength) {
        return LogText.quote(text, maxLength);
    }

    private static List<String> readErrors(byte[] body, int length) {
        if (length == 0)
            return null;

        try {
            var reader = new JsonReader(body, length);
            if (!reader.read() || reader.token() != Token.START_OBJECT)
                return null;

            List<String> errors = null;
            String error = null;
            while (reader.read() && reader.token() == Token.PROPERTY_NAME) {
                if (reader.valueTextEquals("errors")) {
                    reader.read();
                    errors = readStrings(reader);
                } else if (reader.valueTextEquals("error")) {
                    reader.read();
                    if (reader.token() == Token.STRING)
                        error = reader.getString();
                    else
                        reader.skip();
                } else {
                    reader.read();
                    reader.skip();
                }
            }

            // Anything after the object makes it not JSON: the reader is given the whole body.
            if (reader.read())
                return null;
            if (errors != null && !errors.isEmpty())
                return errors;
            return error == null || error.isEmpty() ? null : List.of(error);
        } catch (JsonReader.Malformed e) {
            return null;
        }
    }

    // A JSON array of strings; null if it is anything else.
    private static List<String> readStrings(JsonReader reader) {
        if (reader.token() != Token.START_ARRAY) {
            reader.skip();
            return null;
        }

        var strings = new ArrayList<String>();
        var allStrings = true;
        while (reader.read() && reader.token() != Token.END_ARRAY) {
            if (reader.token() == Token.STRING) {
                strings.add(reader.getString());
            } else {
                allStrings = false;
                reader.skip();
            }
        }
        return allStrings ? strings : null;
    }
}
