package io.github.runsecure.hkdfguard.integration.hashicorpvault;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** What the client's messages and toString methods may show: never a credential or a secret. */
class VaultDisclosureTest {
    @ParameterizedTest
    @CsvSource({
        "https://user:s3cr3t-pw@vault.example.com:8200, https://vault.example.com:8200",
        "https://user:s3cr3t-pw@vault.example.com:8200/prefix?token=s3cr3t-pw#s3cr3t-pw, https://vault.example.com:8200",
        "HTTPS://vault.example.com, https://vault.example.com",
        "http://s3cr3t-pw@[::1]:8200/, http://[::1]:8200",
        "unix:///run/vault.sock, unix:///run/vault.sock",
        "vault.example.com, vault.example.com",
        "user:s3cr3t-pw@vault.example.com, (not shown: it may hold credentials)",
        "//user:s3cr3t-pw@vault.example.com:8200, (not shown: it may hold credentials)",
        "/v1/?token=s3cr3t-pw, (not shown: it may hold credentials)"})
    void anAddress_IsShownAsItsSchemeHostAndPortAlone(String address, String shown) {
        assertEquals(shown.startsWith("(") ? shown : "'" + shown + "'", VaultHttp.shown(URI.create(address)));
        assertFalse(VaultHttp.shown(URI.create(address)).contains("s3cr3t-pw"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "https://user:s3cr3t-pw@vault.example.com:8200",
        "http://user:s3cr3t-pw@vault.example.com:8200",
        "https://vault.example.com:8200/?token=s3cr3t-pw",
        "https://vault.example.com:8200/#s3cr3t-pw",
        "user:s3cr3t-pw@vault.example.com"})
    void aRefusedAddress_NeverPutsItsCredentialsInTheMessage(String address) {
        var uri = URI.create(address);

        var fromApiBase = assertThrows(IllegalArgumentException.class, () -> VaultHttp.apiBase(uri, "a token"));
        assertFalse(fromApiBase.getMessage().contains("s3cr3t-pw"), fromApiBase.getMessage());

        var fromClient = assertThrows(IllegalArgumentException.class,
                () -> new VaultClient(TestRings.protector(), VaultClientOptions.builder().address(uri).build()).close());
        assertFalse(fromClient.getMessage().contains("s3cr3t-pw"), fromClient.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://user:s3cr3t pw@vault.example.com:8200", "//user:s3cr3t-pw@vault.example.com", "https://user:s3cr3t-pw@vault:82 00"})
    void anAddressVariableThatCantBeRead_IsNotQuoted(String value) {
        for (var name : List.of("VAULT_ADDR", "VAULT_AGENT_ADDR")) {
            var e = assertThrows(IllegalArgumentException.class, () -> VaultClientOptions.fromEnvironment(Map.of(name, value)::get, TestRings.protector()));

            assertTrue(e.getMessage().contains(name), e.getMessage());
            for (Throwable t = e; t != null; t = t.getCause())
                assertFalse(String.valueOf(t.getMessage()).contains("s3cr3t"), t.getMessage());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "/v1/auth/token/lookup",
        "/v1/auth/token/lookup-self",
        "/v1/auth/token/lookup-self/",
        "/v1/auth/token/lookup//",
        "/v1/team-a/auth/token/lookup-self",
        "/v1/team-a/prod/auth/token/lookup"})
    void aTokenLookup_IsRecognizedHoweverItsPathIsWritten(String path) {
        assertTrue(VaultClient.isTokenLookup(path));
    }

    @ParameterizedTest
    @ValueSource(strings = {
        "/v1/auth/token/lookup-accessor",
        "/v1/auth/token/lookup-selfish",
        "/v1/auth/token/create",
        "/v1/auth/tokens/lookup",
        "/v1/xauth/token/lookup",
        "/v1/secret/data/lookup",
        "/v1/auth/token/lookup/extra",
        "/auth/token/lookup",
        "/v1/",
        ""})
    void anyOtherPath_IsNot(String path) {
        assertFalse(VaultClient.isTokenLookup(path));
    }

    @Test
    void aJsonValuesToString_SaysWhatItIs_NeverWhatItHolds() {
        var secret = JsonValue.parse("{\"password\":\"s3cr3t-pw\",\"nested\":{\"k\":[\"s3cr3t-pw\",1,true,null]}}");

        assertEquals("JsonValue[object, 2 members]", secret.toString());
        assertEquals("JsonValue[object, 1 member]", JsonValue.parse("{\"k\":\"s3cr3t-pw\"}").toString());
        assertEquals("JsonValue[array, 3 elements]", JsonValue.parse("[\"s3cr3t-pw\",2,3]").toString());
        assertEquals("JsonValue[array, 1 element]", JsonValue.parse("[\"s3cr3t-pw\"]").toString());
        assertEquals("JsonValue[string]", JsonValue.of("s3cr3t-pw").toString());
        assertEquals("JsonValue[number]", JsonValue.parse("31337").toString());
        assertEquals("JsonValue[boolean]", JsonValue.parse("true").toString());
        assertEquals("JsonValue[null]", JsonValue.NULL.toString());
        // Formatted, concatenated or in a collection: still nothing of it.
        assertFalse(("" + secret + Map.of("data", secret) + List.of(secret) + String.format("%s", secret)).contains("s3cr3t"));

        // Its text is there for whoever asks for it by name.
        assertEquals("{\"password\":\"s3cr3t-pw\",\"nested\":{\"k\":[\"s3cr3t-pw\",1,true,null]}}", secret.toJson());
        assertEquals(secret, JsonValue.parse(secret.toJson()));
        assertEquals("[\"s3cr3t-pw\"]", JsonValue.parse("[\"s3cr3t-pw\"]").readString());
    }

    @Test
    void aResponsesToString_LeavesItsDataOut() {
        var data = Map.of("password", JsonValue.of("s3cr3t-pw"));
        var response = new VaultResponse<>("req-1", "lease-1", 60, true, data, List.of("a warning"), null, null);

        var text = response.toString();

        assertEquals("VaultResponse[requestId=req-1, leaseId=lease-1, leaseDuration=60, renewable=true, data=(not shown), "
                + "warnings=1 (not shown), auth=null, wrapInfo=null]", text);
        assertFalse(text.contains("s3cr3t"));
        assertFalse(text.contains("password"));
        assertTrue(new VaultResponse<>("req-2", null, 0, false, null, List.of(), null, null).toString().contains("data=null"));
        // A model, or a String a caller chose to read data as, is left out the same way.
        assertFalse(new VaultResponse<>("req-3", null, 0, false, "s3cr3t-pw", List.of(), null, null).toString().contains("s3cr3t"));
    }

    /** Security review I-13: accessors, the entity id, metadata and Vault's warnings stay out. */
    @Test
    void aResponsesToString_LeavesItsAuthAndWarningsOut() {
        var auth = new VaultResponseAuth(new StaticVaultToken("client-token"), "accessor-1", List.of("default"), List.of(), List.of(),
                Map.of("role", "meta-1"), false, "entity-1", 60, true, null);
        var wrap = new VaultResponseWrapInfo(new StaticVaultToken("wrap-token"), "accessor-2", 30, null, "sys/wrapping/wrap", "accessor-3");
        var response = new VaultResponse<>("req-1", null, 0, false, null, List.of("echoed s3cr3t-pw"), auth, wrap);

        var text = response + " " + auth + " " + wrap;

        for (var hidden : List.of("client-token", "wrap-token", "accessor-", "entity-1", "meta-1", "s3cr3t"))
            assertFalse(text.contains(hidden), hidden + " in " + text);
        assertTrue(text.contains("auth=(not shown)") && text.contains("wrapInfo=(not shown)"), text);
        assertTrue(auth.toString().contains("policies=[default]"), auth.toString());
    }

    /** 2026-12-23 L-21: what Vault sent is quoted in toString, so it can't forge a log line. */
    @Test
    void aResponsesToString_QuotesVaultsText() {
        var auth = new VaultResponseAuth(null, null, List.of("a\nlevel=ERROR"), List.of(), List.of(), Map.of(), false, null, 0, false, null);
        var wrap = new VaultResponseWrapInfo(null, null, 0, null, "sys/\u202ewrap'", null);
        var response = new VaultResponse<>("req\r\n1", "lease\u20601", 0, false, null, List.of(), null, null);

        var text = response + " " + auth + " " + wrap;

        assertFalse(text.contains("\n") || text.contains("\r") || text.contains("\u202e") || text.contains("\u2060") || text.contains("'"), text);
        assertTrue(text.contains("requestId=req??1") && text.contains("leaseId=lease?1"), text);
        assertTrue(text.contains("policies=[a?level=ERROR]") && text.contains("creationPath=sys/?wrap?"), text);
    }
}
