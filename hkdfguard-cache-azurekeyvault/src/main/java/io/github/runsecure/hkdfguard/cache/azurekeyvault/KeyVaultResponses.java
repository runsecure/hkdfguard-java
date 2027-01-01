package io.github.runsecure.hkdfguard.cache.azurekeyvault;

import com.azure.core.http.HttpHeaderName;
import com.azure.core.http.HttpResponse;
import com.azure.core.util.CoreUtils;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.cache.InvalidSecretDataException;
import io.github.runsecure.hkdfguard.diagnostics.LogText;
import io.github.runsecure.hkdfguard.remote.JsonReader;
import io.github.runsecure.hkdfguard.remote.JsonReader.Token;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * What the cache checks about a Key Vault response before trusting it: that a 404 is Key Vault's own
 * "no such secret", that a secret's {@code id} names the secret asked for in the vault asked, and that a body arriving
 * in pieces stays under a fixed size. The same class is in hkdfguard-pipeline-azurekeyvault.
 */
final class KeyVaultResponses {
    /** The error code of Key Vault's 404 for a secret (or version) that doesn't exist. */
    static final String SECRET_NOT_FOUND = "SecretNotFound";

    // An error body holds no secret and is short; a longer one isn't looked at.
    private static final int MAX_ERROR_BODY_LENGTH = 64 * 1024;

    private KeyVaultResponses() {
    }

    /**
     * Whether body is Key Vault's error for a missing secret:
     * {@code {"error":{"code":"SecretNotFound",...}}}. A 404 with any other body - a proxy's page, a
     * gateway's error, another service's JSON - says nothing about the secret.
     */
    static boolean isSecretNotFound(byte[] body) {
        if (body == null || body.length == 0 || body.length > MAX_ERROR_BODY_LENGTH)
            return false;

        var reader = new JsonReader(body, body.length);
        try {
            if (!reader.read() || reader.token() != Token.START_OBJECT)
                return false;

            var found = false;
            while (reader.read() && reader.token() == Token.PROPERTY_NAME) {
                var isError = reader.valueTextEquals("error");
                reader.read();
                if (!isError || reader.token() != Token.START_OBJECT) {
                    reader.skip();
                    continue;
                }
                while (reader.read() && reader.token() == Token.PROPERTY_NAME) {
                    var isCode = reader.valueTextEquals("code");
                    reader.read();
                    if (isCode && reader.token() == Token.STRING && reader.valueTextEquals(SECRET_NOT_FOUND))
                        found = true;
                    else if (isCode)
                        return false; // a second code, or one that isn't a string
                    reader.skip();
                }
            }
            return found && !reader.read();
        } catch (JsonReader.Malformed e) {
            return false;
        }
    }

    /**
     * Whether body is exactly {@code {"error":{...}}}, Key Vault's error shape: a single top-level
     * property, whose value is an object.
     */
    static boolean isKeyVaultError(byte[] body) {
        if (body.length == 0)
            return false;

        var reader = new JsonReader(body, body.length);
        try {
            if (!reader.read() || reader.token() != Token.START_OBJECT)
                return false;
            if (!reader.read() || reader.token() != Token.PROPERTY_NAME || !reader.valueTextEquals("error"))
                return false;
            if (!reader.read() || reader.token() != Token.START_OBJECT)
                return false;
            reader.skip();
            return reader.read() && reader.token() == Token.END_OBJECT && !reader.read();
        } catch (JsonReader.Malformed e) {
            return false;
        }
    }

    /**
     * The secret name in a secret's identifier, {@code https://{vault}/secrets/{name}[/{version}]},
     * or null when id isn't one.
     */
    static String secretName(String id) {
        if (id == null)
            return null;

        String path;
        try {
            path = URI.create(id).getRawPath();
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (path == null)
            return null;

        var segments = path.split("/", -1);
        if (segments.length < 3 || segments.length > 4 || !segments[0].isEmpty() || !"secrets".equals(segments[1]) || segments[2].isEmpty())
            return null;
        return segments[2];
    }

    /**
     * Refuses a vault URL that isn't a vault's https address alone. SecretClient puts each request's
     * path after it, so a path, query or fragment would send requests, and the bearer token, somewhere
     * other than the vault's API.
     *
     * @throws IllegalStateException    vaultUrl is null: the builder has none of its own
     * @throws IllegalArgumentException vaultUrl isn't https, or holds credentials, a path, a query or
     *                                  a fragment. It isn't quoted, since it may hold credentials.
     */
    static void requireVaultAddress(String vaultUrl) {
        if (vaultUrl == null)
            throw new IllegalStateException("The builder has no vault URL; set one with vaultUrl.");

        URI vault;
        try {
            vault = new URI(vaultUrl);
        } catch (URISyntaxException e) {
            vault = null; // not chained: its message quotes the URL
        }
        if (vault == null || !"https".equalsIgnoreCase(vault.getScheme()) || vault.getHost() == null || vault.getRawUserInfo() != null
                || !(vault.getRawPath().isEmpty() || vault.getRawPath().equals("/")) || vault.getRawQuery() != null || vault.getRawFragment() != null)
            throw new IllegalArgumentException("The builder's vault URL must be https://{vault}.vault.azure.net/ (or a sovereign cloud's) alone,"
                    + " with no path, query, fragment or credentials.");
    }

    /**
     * Refuses a 401 whose challenge asks for a token to anything but the service the vault asked is
     * part of: each resource and scope it names must be on a parent domain of the request's host, as
     * vault.azure.net is of myvault.vault.azure.net. SecretClient checks this too unless its builder
     * had disableChallengeResourceVerification called, which can't be read back; the credential's
     * token for whatever the server named would then be sent to that server. SecretClient's
     * authentication policy runs outside the capture policy that calls this, so nothing has asked
     * for that token yet.
     *
     * @throws CryptographicException the challenge names another resource, or one that isn't a URI
     */
    static void requireVaultsChallenge(HttpResponse response) {
        var header = response.getStatusCode() == 401 ? response.getHeaders().getValue(HttpHeaderName.WWW_AUTHENTICATE) : null;
        if (header == null)
            return;

        var host = response.getRequest().getUrl().getHost();
        // Parsed as SecretClient parses it.
        for (var challenge : CoreUtils.parseAuthenticateHeader(header)) {
            for (var parameter : challenge.getParameters().entrySet()) {
                var isTarget = "resource".equalsIgnoreCase(parameter.getKey()) || "scope".equalsIgnoreCase(parameter.getKey());
                if (isTarget && !isParentDomain(parameter.getValue(), host))
                    throw new CryptographicException("Key Vault's challenge asks for a token to '" + LogText.quote(parameter.getValue(), 512)
                            + "', which the vault asked isn't part of, so none was requested.");
            }
        }
    }

    private static boolean isParentDomain(String resource, String host) {
        try {
            var domain = new URI(resource).getHost();
            if (domain == null)
                return false;
            var suffix = "." + domain;
            return host.length() > suffix.length() && equalsIgnoreAsciiCase(host.substring(host.length() - suffix.length()), suffix);
        } catch (URISyntaxException e) {
            return false;
        }
    }

    /**
     * Whether id is the identifier of the secret called name in the vault at vaultUrl: the same
     * scheme, host and port as vaultUrl, and the same secret name. Names and hosts are compared as
     * Key Vault and DNS compare them, ignoring ASCII case only - String.equalsIgnoreCase would also
     * fold some non-ASCII letters, such as the Kelvin sign, onto ASCII ones.
     */
    static boolean names(String id, String name, String vaultUrl) {
        if (!equalsIgnoreAsciiCase(name, secretName(id)))
            return false;
        try {
            var reported = URI.create(id);
            var vault = URI.create(vaultUrl);
            return reported.getScheme() != null && equalsIgnoreAsciiCase(reported.getScheme(), vault.getScheme())
                    && reported.getHost() != null && equalsIgnoreAsciiCase(reported.getHost(), vault.getHost())
                    && port(reported) == port(vault)
                    && reported.getRawUserInfo() == null;
        } catch (IllegalArgumentException | NullPointerException e) {
            return false;
        }
    }

    // A URI's port, the scheme's default when it names none.
    private static int port(URI uri) {
        if (uri.getPort() >= 0)
            return uri.getPort();
        return equalsIgnoreAsciiCase(uri.getScheme(), "http") ? 80 : 443;
    }

    /** Whether a and b are equal ignoring the case of ASCII letters, and only of those. */
    static boolean equalsIgnoreAsciiCase(String a, String b) {
        if (a == null || b == null || a.length() != b.length())
            return false;
        for (var i = 0; i < a.length(); i++) {
            var x = a.charAt(i);
            var y = b.charAt(i);
            if (x != y && (x > 0x7f || y > 0x7f || Character.toLowerCase(x) != Character.toLowerCase(y)))
                return false;
        }
        return true;
    }

    /**
     * A body collected from the pieces a reactive response delivers, into one array of the
     * library's own that {@link #close} zeroes, and refused once it reaches maxLength - where
     * azure-core's own aggregation (HttpResponse.getBodyAsByteArray) has no limit.
     */
    static final class BoundedBody implements AutoCloseable {
        private static final int INITIAL_BUFFER_LENGTH = 16 * 1024;

        private final int maxLength;
        private byte[] buffer = new byte[INITIAL_BUFFER_LENGTH];
        private int length;
        private boolean refused;

        BoundedBody(int maxLength) {
            this.maxLength = maxLength;
        }

        /**
         * Appends what remains of chunk, and zeroes it in chunk's own array when that can be reached
         * - the chunk that reaches maxLength, and any after it, too.
         *
         * @throws InvalidSecretDataException the body is maxLength bytes or more
         */
        void add(ByteBuffer chunk) {
            var count = chunk.remaining();
            if (refused || count >= maxLength - length) {
                refused = true;
                zero(chunk, chunk.position(), count);
                throw new InvalidSecretDataException("The response body is " + maxLength + " bytes or more.");
            }

            if (count > buffer.length - length) {
                var larger = Arrays.copyOf(buffer, Math.min(Math.max(buffer.length * 2, length + count), maxLength));
                ArrayUtility.zeroMemory(buffer);
                buffer = larger;
            }

            var position = chunk.position();
            chunk.get(buffer, length, count);
            length += count;
            zero(chunk, position, count);
        }

        // Zeroes count bytes of chunk from position, in its own array when that can be reached (a
        // read-only or direct buffer's can't).
        private static void zero(ByteBuffer chunk, int position, int count) {
            if (chunk.hasArray())
                Arrays.fill(chunk.array(), chunk.arrayOffset() + position, chunk.arrayOffset() + position + count, (byte) 0);
        }

        /** The array collected into: its first {@link #length()} bytes are the body. */
        byte[] buffer() {
            return buffer;
        }

        int length() {
            return length;
        }

        /** Zeroes the body. */
        @Override
        public void close() {
            ArrayUtility.zeroMemory(buffer);
        }
    }

    /**
     * The first maxLength bytes of an error response's body, collected from the pieces a response
     * delivers; once it holds that many, no more is asked for. azure-core's own buffering
     * (HttpResponse.buffer) keeps a body of any length, and SecretClient quotes the whole of it in
     * its HttpResponseException's message, which is logged - so a body that held a value, a 203 from
     * an intermediary, say, would put the secret in a log. SecretClient is given what
     * {@link #forClient} makes of it instead.
     */
    static final class ErrorBody {
        private static final int INITIAL_BUFFER_LENGTH = 4 * 1024;

        private final int maxLength;
        private byte[] buffer;
        private int length;

        ErrorBody(int maxLength) {
            this.maxLength = maxLength;
            buffer = new byte[Math.min(INITIAL_BUFFER_LENGTH, maxLength)];
        }

        /** Appends what fits of chunk; false once the body is maxLength bytes, so nothing more need be read. */
        boolean add(ByteBuffer chunk) {
            var count = Math.min(chunk.remaining(), maxLength - length);
            if (count > buffer.length - length) {
                var larger = Arrays.copyOf(buffer, Math.min(Math.max(buffer.length * 2, length + count), maxLength));
                ArrayUtility.zeroMemory(buffer);
                buffer = larger;
            }
            chunk.get(buffer, length, count);
            length += count;
            return length < maxLength;
        }

        /**
         * What SecretClient may see of the body, which is zeroed: Key Vault's own error as it came,
         * for its code and message; in place of anything else, or of a body maxLength bytes or
         * longer, an error naming only the status.
         */
        byte[] forClient(int status) {
            var body = Arrays.copyOf(buffer, length);
            ArrayUtility.zeroMemory(buffer);
            if (length < maxLength && isKeyVaultError(body))
                return body;

            ArrayUtility.zeroMemory(body);
            return ("{\"error\":{\"code\":\"ResponseWithheld\",\"message\":\"HkdfGuard withheld the body of this " + status
                    + " response to a secret request: it wasn't a Key Vault error, and could hold the secret.\"}}").getBytes(StandardCharsets.UTF_8);
        }
    }
}
