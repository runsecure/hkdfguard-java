package io.github.runsecure.hkdfguard.cache.azurekeyvault;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.cache.InvalidSecretDataException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** What is checked about a Key Vault response before it is trusted. */
class KeyVaultResponsesTest {
    private static String forClient(String body) {
        var error = new KeyVaultResponses.ErrorBody(1024);
        error.add(java.nio.ByteBuffer.wrap(body.getBytes(StandardCharsets.UTF_8)));
        return new String(error.forClient(403), StandardCharsets.UTF_8);
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "{\"error\":{\"code\":\"Forbidden\",\"message\":\"m\",\"innererror\":{\"code\":\"AccessDenied\"}}}",
        " {\"error\" : {} } "})
    void keyVaultsOwnError_IsLeftForTheClient(String body) {
        assertEquals(body, forClient(body));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "",
        "S3CRET",
        "{\"value\":\"S3CRET\"}",
        "{\"error\":{\"code\":\"Forbidden\"},\"value\":\"S3CRET\"}",
        "{\"value\":\"S3CRET\",\"error\":{\"code\":\"Forbidden\"}}",
        "{\"error\":\"S3CRET\"}",
        "{\"error\":{\"code\":\"S3CRET\"}",
        "{\"error\":{}} S3CRET"})
    void anyOtherErrorBody_IsWithheld(String body) {
        var shown = forClient(body);

        assertFalse(shown.contains("S3CRET"));
        assertTrue(shown.contains("\"code\":\"ResponseWithheld\"") && shown.contains("403"), shown);
    }

    @Test
    void anErrorBodyAtTheLimit_IsWithheld() {
        assertTrue(forClient("{\"error\":{\"message\":\"" + "x".repeat(2000) + "\"}}").contains("ResponseWithheld"));
    }

    private static boolean isSecretNotFound(String body) {
        return KeyVaultResponses.isSecretNotFound(body.getBytes(StandardCharsets.UTF_8));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "{\"error\":{\"code\":\"SecretNotFound\",\"message\":\"A secret with (name/id) x was not found in this key vault.\"}}",
        " {\"error\" : {\"message\":\"m\",\"code\":\"SecretNotFound\"}, \"other\":[1,{\"code\":\"x\"}]} ",
        "{\"error\":{\"code\":\"Secret\\u004eotFound\"}}"})
    void keyVaultsOwnNotFound_IsRecognized(String body) {
        assertTrue(isSecretNotFound(body));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "",
        "<html><body><h1>404 Not Found</h1></body></html>",
        "Not Found",
        "{}",
        "[]",
        "{\"error\":\"SecretNotFound\"}",
        "{\"code\":\"SecretNotFound\"}",
        "{\"error\":{\"code\":\"ResourceNotFound\"}}",
        "{\"error\":{\"code\":\"secretnotfound\"}}",
        "{\"error\":{\"code\":null}}",
        "{\"error\":{\"message\":\"SecretNotFound\"}}",
        "{\"error\":{\"code\":\"SecretNotFound\",\"code\":\"Forbidden\"}}",
        "{\"error\":{\"code\":\"Forbidden\",\"code\":\"SecretNotFound\"}}",
        "{\"error\":{\"innererror\":{\"code\":\"SecretNotFound\"}}}",
        "{\"error\":{\"code\":\"SecretNotFound\"}",
        "{\"error\":{\"code\":\"SecretNotFound\"}} trailing"})
    void anyOtherBody_IsNot(String body) {
        assertFalse(isSecretNotFound(body));
    }

    @Test
    void aNullOrOversizedBody_IsNot() {
        assertFalse(KeyVaultResponses.isSecretNotFound(null));

        var padded = "{\"error\":{\"code\":\"SecretNotFound\",\"message\":\"" + "m".repeat(64 * 1024) + "\"}}";
        assertFalse(isSecretNotFound(padded));
    }

    @ParameterizedTest
    @CsvSource({
        "https://v.vault.azure.net/secrets/Db-Password/0123456789abcdef0123456789abcdef, Db-Password",
        "https://v.vault.azure.net/secrets/Db-Password, Db-Password",
        "https://v.vault.azure.net:443/secrets/x/1, x"})
    void secretName_IsTheSegmentAfterSecrets(String id, String name) {
        assertEquals(name, KeyVaultResponses.secretName(id));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "",
        "x",
        "not a url",
        "https://v.vault.azure.net",
        "https://v.vault.azure.net/",
        "https://v.vault.azure.net/secrets",
        "https://v.vault.azure.net/secrets/",
        "https://v.vault.azure.net/secrets//1",
        "https://v.vault.azure.net/keys/Db-Password/1",
        "https://v.vault.azure.net/deletedsecrets/Db-Password",
        "https://v.vault.azure.net/a/secrets/Db-Password/1",
        "https://v.vault.azure.net/secrets/Db-Password/1/extra",
        "https://v.vault.azure.net/Db-Password?/secrets/Db-Password/1"})
    void secretName_IsNullForAnythingElse(String id) {
        assertNull(KeyVaultResponses.secretName(id));
        assertFalse(KeyVaultResponses.names(id, "Db-Password", VAULT));
    }

    private static final String VAULT = "https://v.vault.azure.net";

    @Test
    void names_ComparesTheNameIgnoringCase_AndRefusesNoIdentifier() {
        assertTrue(KeyVaultResponses.names("https://v.vault.azure.net/secrets/db-password/1", "DB-Password", VAULT));
        assertFalse(KeyVaultResponses.names("https://v.vault.azure.net/secrets/Db-Password-2/1", "Db-Password", VAULT));
        assertFalse(KeyVaultResponses.names("https://v.vault.azure.net/secrets/Db/1", "Db-Password", VAULT));
        assertFalse(KeyVaultResponses.names(null, "Db-Password", VAULT));
    }

    @Test
    void names_IgnoresOnlyAsciiCase() {
        // U+212A KELVIN SIGN: String.equalsIgnoreCase folds it onto 'k'.
        assertFalse(KeyVaultResponses.names("https://v.vault.azure.net/secrets/\u212Aey/1", "key", VAULT));
        assertFalse(KeyVaultResponses.names("https://v.vault.azure.net/secrets/key/1", "key", "https://\u212A.vault.azure.net"));
        assertTrue(KeyVaultResponses.equalsIgnoreAsciiCase("Db-Password", "dB-pASSWORD"));
        assertFalse(KeyVaultResponses.equalsIgnoreAsciiCase("\u212A", "k"));
    }

    @Test
    void names_RequiresTheVaultAskedFor() {
        assertTrue(KeyVaultResponses.names("https://V.Vault.Azure.NET/secrets/key/1", "key", VAULT));
        assertTrue(KeyVaultResponses.names("https://v.vault.azure.net:443/secrets/key/1", "key", VAULT + "/"));
        assertFalse(KeyVaultResponses.names("https://other.vault.azure.net/secrets/key/1", "key", VAULT));
        assertFalse(KeyVaultResponses.names("https://v.vault.azure.net.evil.example/secrets/key/1", "key", VAULT));
        assertFalse(KeyVaultResponses.names("http://v.vault.azure.net/secrets/key/1", "key", VAULT));
        assertFalse(KeyVaultResponses.names("https://v.vault.azure.net:8443/secrets/key/1", "key", VAULT));
        assertFalse(KeyVaultResponses.names("https://user@v.vault.azure.net/secrets/key/1", "key", VAULT));
    }

    @Test
    void aBoundedBody_CollectsItsChunks_ZeroingEachAndItselfOnClose() {
        var first = "{\"value\":".getBytes(StandardCharsets.UTF_8);
        var second = new byte[40_000];
        Arrays.fill(second, (byte) 'x');
        var body = new KeyVaultResponses.BoundedBody(1024 * 1024);

        body.add(ByteBuffer.wrap(first));
        body.add(ByteBuffer.wrap(second, 10, 39_000));
        body.add(ByteBuffer.wrap(new byte[] {'}'}).asReadOnlyBuffer());

        assertEquals(first.length + 39_000 + 1, body.length());
        assertEquals('{', body.buffer()[0]);
        assertEquals('x', body.buffer()[first.length]);
        assertEquals('}', body.buffer()[body.length() - 1]);
        // Each chunk's own array is zeroed where it was read from, and nowhere else.
        assertArrayEquals(new byte[first.length], first);
        assertEquals('x', second[9]);
        assertEquals(0, second[10]);
        assertEquals(0, second[39_009]);
        assertEquals('x', second[39_010]);

        var buffer = body.buffer();
        body.close();
        assertArrayEquals(new byte[buffer.length], buffer);
    }

    @Test
    void aBoundedBody_RefusesABodyThatReachesItsLimit() {
        var body = new KeyVaultResponses.BoundedBody(100);
        body.add(ByteBuffer.wrap(new byte[60]));
        body.add(ByteBuffer.wrap(new byte[39]));
        assertEquals(99, body.length());

        assertThrows(InvalidSecretDataException.class, () -> body.add(ByteBuffer.wrap(new byte[1])));
        assertThrows(InvalidSecretDataException.class, () -> new KeyVaultResponses.BoundedBody(100).add(ByteBuffer.wrap(new byte[100])));
    }

    // Security review I-07: the chunk that reaches the limit, and any delivered after it, are
    // zeroed too, not left in azure-core's arrays.
    @Test
    void aBoundedBody_ZeroesTheChunkThatReachesItsLimit_AndAnyAfterIt() {
        var body = new KeyVaultResponses.BoundedBody(100);
        body.add(ByteBuffer.wrap(new byte[90]));
        var tripping = new byte[20];
        var later = new byte[5];
        java.util.Arrays.fill(tripping, (byte) 7);
        java.util.Arrays.fill(later, (byte) 7);

        assertThrows(InvalidSecretDataException.class, () -> body.add(ByteBuffer.wrap(tripping)));
        assertThrows(InvalidSecretDataException.class, () -> body.add(ByteBuffer.wrap(later)));

        assertArrayEquals(new byte[20], tripping);
        assertArrayEquals(new byte[5], later);
        assertEquals(90, body.length());
    }
}
