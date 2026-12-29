package io.github.runsecure.hkdfguard.integration.hashicorpvault;

import static io.github.runsecure.hkdfguard.integration.hashicorpvault.Futures.await;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.integration.hashicorpvault.schema.AppRoleLoginRequest;
import io.github.runsecure.hkdfguard.integration.hashicorpvault.schema.KvV2WriteRequest;
import io.github.runsecure.hkdfguard.integration.hashicorpvault.schema.TokenCreateRequest;
import io.github.runsecure.hkdfguard.integration.hashicorpvault.schema.TokenLookUpRequest;
import io.github.runsecure.hkdfguard.integration.hashicorpvault.schema.TransitEncryptRequest;
import io.github.runsecure.hkdfguard.integration.hashicorpvault.schema.TransitSetCertificateForKeyRequest;
import io.github.runsecure.hkdfguard.integration.hashicorpvault.schema.UserpassLoginRequest;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The generated methods, end to end against a fake Vault. */
class GeneratedApiTest {
    @Test
    void aGeneratedRead_EscapesThePath_AndUsesTheDefaultOrGivenMount() {
        try (var t = TestClient.create()) {
            t.vault().respond = r -> new FakeVault.Answer(200, "{\"data\":{\"data\":{\"password\":\"s3cret\"},\"metadata\":{\"version\":3}}}");

            var response = await(t.client().secrets().kvV2ReadAsync("my app/db"));
            await(t.client().secrets().kvV2ReadAsync("x", VaultRequestOptions.builder().mountPath("/my/mount/").build()));
            await(t.client().secrets().kvV2ReadAsync("x", VaultRequestOptions.builder().mountPath("/").build()));

            assertEquals("s3cret", response.data().getData().get("password").asString());
            assertEquals(3, response.data().getMetadata().get("version").asLong());
            assertEquals(List.of("/v1/kv-v2/data/my%20app%2Fdb", "/v1/my%2Fmount/data/x", "/v1/kv-v2/data/x"),
                    t.vault().requests().stream().map(FakeVault.Received::pathAndQuery).toList());
            assertTrue(t.vault().requests().stream().allMatch(r -> r.method().equals("GET")));
        }
    }

    @Test
    void aGeneratedWrite_PostsItsModel_LeavingOutWhatIsntSet() {
        try (var t = TestClient.create()) {
            var data = new LinkedHashMap<String, Object>();
            data.put("password1", "abc123");
            data.put("password2", "correct horse battery staple");
            t.vault().then(200, "{\"data\":{\"version\":1,\"created_time\":\"2024-05-06T07:08:09Z\",\"destroyed\":false}}");

            var written = await(t.client().secrets().kvV2WriteAsync("foo", new KvV2WriteRequest().setData(data).setOptions(Map.of("cas", 0)),
                    VaultRequestOptions.builder().mountPath("secret").build()));

            var request = t.vault().single();
            assertEquals("POST", request.method());
            assertEquals("/v1/secret/data/foo", request.pathAndQuery());
            assertEquals("{\"data\":{\"password1\":\"abc123\",\"password2\":\"correct horse battery staple\"},\"options\":{\"cas\":0}}", request.bodyText());
            assertEquals(1L, written.data().getVersion());
            assertEquals(false, written.data().getDestroyed());
        }
    }

    @Test
    void requiredMembers_AreAlwaysSent_AndTheirAbsenceThrowsFromTheCall() {
        try (var t = TestClient.create()) {
            await(t.client().secrets().transitSetCertificateForKeyAsync("myapp-kek", new TransitSetCertificateForKeyRequest().setCertificateChain("pem")));

            assertEquals("/v1/transit/keys/myapp-kek/set-certificate", t.vault().single().pathAndQuery());
            assertEquals("{\"certificate_chain\":\"pem\"}", t.vault().single().bodyText());
            assertThrows(IllegalStateException.class,
                    () -> t.client().secrets().transitSetCertificateForKeyAsync("myapp-kek", new TransitSetCertificateForKeyRequest()));
            assertEquals(1, t.vault().requests().size());
        }
    }

    @Test
    void aGeneratedList_AddsListTrue_ToTheCallersQuery() {
        try (var t = TestClient.create()) {
            t.vault().then(200, "{\"data\":{\"keys\":[\"a\",\"b/\"]}}");

            var response = await(t.client().secrets().kvV2ListAsync("dir", VaultRequestOptions.builder().queryParameter("after", "a").build()));

            assertEquals(List.of("a", "b/"), response.data().getKeys());
            assertEquals("/v1/kv-v2/metadata/dir/?after=a&list=true", t.vault().single().pathAndQuery());
        }
    }

    @Test
    void aFreeFormBody_IsSentAsItIs() {
        try (var t = TestClient.create()) {
            var body = new LinkedHashMap<String, Object>();
            body.put("text", "hi");
            body.put("n", 1);

            await(t.client().secrets().cubbyholeWriteAsync("note", body));

            assertEquals("/v1/cubbyhole/note", t.vault().single().pathAndQuery());
            assertEquals("{\"text\":\"hi\",\"n\":1}", t.vault().single().bodyText());
        }
    }

    @Test
    void aTransitEncrypt_SendsOnlyWhatsSet() {
        try (var t = TestClient.create()) {
            t.vault().then(200, "{\"data\":{\"ciphertext\":\"vault:v1:abc\",\"key_version\":1}}");

            var response = await(t.client().secrets().transitEncryptAsync("myapp-kek",
                    new TransitEncryptRequest().setPlaintext("c2VjcmV0").setAssociatedData("YWFk")));

            assertEquals("/v1/transit/encrypt/myapp-kek", t.vault().single().pathAndQuery());
            assertEquals("{\"associated_data\":\"YWFk\",\"plaintext\":\"c2VjcmV0\"}", t.vault().single().bodyText());
            assertEquals("vault:v1:abc", response.data().get("ciphertext").asString());
        }
    }

    @Test
    void aSecretMember_IsHeldAsCharacters_AndWrittenWithoutBecomingAString() {
        try (var t = TestClient.create()) {
            t.vault().respond = r -> new FakeVault.Answer(200, "{\"auth\":{\"client_token\":\"hvs.login\"}}");
            var secretId = "s3cret \"id\" \u00e9".toCharArray();
            var request = new AppRoleLoginRequest().setRoleId("role").setSecretId(secretId);

            // The model holds the caller's own array, so zeroing it after the call leaves nothing behind.
            assertSame(secretId, request.getSecretId());
            await(t.client().auth().appRoleLoginAsync(request));
            assertEquals("{\"role_id\":\"role\",\"secret_id\":\"s3cret \\\"id\\\" \u00e9\"}", t.vault().requests().get(0).bodyText());

            // From a String, as before; null for none either way.
            await(t.client().auth().appRoleLoginAsync(new AppRoleLoginRequest().setSecretId("from a string")));
            assertEquals("{\"secret_id\":\"from a string\"}", t.vault().requests().get(1).bodyText());
            assertNull(new AppRoleLoginRequest().setSecretId((String) null).getSecretId());
            assertNull(new AppRoleLoginRequest().setSecretId((char[]) null).getSecretId());

            // What a login proves itself with, a token in a body, and what transit encrypts.
            assertArrayEquals("pw".toCharArray(), new UserpassLoginRequest().setPassword("pw").getPassword());
            assertArrayEquals("hvs.x".toCharArray(), new TokenLookUpRequest().setToken("hvs.x").getToken());
            assertArrayEquals("c2VjcmV0".toCharArray(), new TransitEncryptRequest().setPlaintext("c2VjcmV0").getPlaintext());
            assertArrayEquals("abc".toCharArray(), AppRoleLoginRequest.fromJson(JsonValue.parse("{\"secret_id\":\"abc\"}")).getSecretId());
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"sys", "/sys/", "sys/policies", "auth", "auth/token", "identity", "admin/sys", "admin/auth/token", "a/b/identity", "team/SYS"})
    void aSecretsEngineMethod_RefusesAMountPathUnderVaultsOwnApis(String mountPath) {
        try (var t = TestClient.create()) {
            var options = VaultRequestOptions.builder().mountPath(mountPath).build();

            var kv1 = assertThrows(IllegalArgumentException.class, () -> t.client().secrets().kvV1ReadAsync("policies/acl/root", options));
            assertTrue(kv1.getMessage().contains("Vault's own API"), kv1.getMessage());
            assertThrows(IllegalArgumentException.class, () -> t.client().secrets().kvV2ReadAsync("x", options));
            assertThrows(IllegalArgumentException.class, () -> t.client().secrets().transitEncryptAsync("k", new TransitEncryptRequest(), options));

            assertTrue(t.vault().requests().isEmpty());
        }
    }

    /** Security review L-2: with namespaces as path prefixes, "admin/sys" is namespace admin's sys API. */
    @Test
    void aReservedNestedSegment_IsAllowedOnlyWhenTheRequestSaysSo_AndNeverFirst() {
        try (var t = TestClient.create()) {
            t.vault().respond = r -> new FakeVault.Answer(200, "{\"data\":{}}");
            var nested = VaultRequestOptions.builder().mountPath("team/sys").allowReservedMountSegments(true).build();
            var first = VaultRequestOptions.builder().mountPath("sys/team").allowReservedMountSegments(true).build();

            await(t.client().secrets().kvV1ReadAsync("x", nested));
            assertThrows(IllegalArgumentException.class, () -> t.client().secrets().kvV1ReadAsync("x", first));
            assertTrue(nested.toBuilder().build().allowReservedMountSegments());

            assertEquals(List.of("/v1/team%2Fsys/x"), t.vault().requests().stream().map(FakeVault.Received::pathAndQuery).toList());
        }
    }

    /**
     * Security review L-09: a KV version 1 path goes straight after the mount path, and Vault
     * decodes its escaped '/'; with the mount path "admin" a namespace, "sys/..." would be namespace
     * admin's sys API. Only the first segment, only whole, and only where nothing follows the mount.
     */
    @Test
    void aKvVersion1Path_StartingWithVaultsOwnApi_IsRefused_UnlessReservedSegmentsAreAllowed() {
        try (var t = TestClient.create()) {
            t.vault().respond = r -> new FakeVault.Answer(200, "{\"data\":{}}");
            var admin = VaultRequestOptions.builder().mountPath("admin").build();
            var secrets = t.client().secrets();

            for (var path : List.of("sys/policies/acl/x", "/sys/policies/acl/x", "SYS/x", "auth/token/create", "identity", "identity/entity",
                    "team/sys/policies/acl/x", "a/b/AUTH/token/create", "team//identity", "app/sys")) {
                var e = assertThrows(IllegalArgumentException.class, () -> secrets.kvV1ReadAsync(path, admin), path);
                assertTrue(e.getMessage().contains("Vault's own API"), e.getMessage());
                assertThrows(IllegalArgumentException.class, () -> secrets.kvV1WriteAsync(path, Map.of("a", "b"), admin), path);
                assertThrows(IllegalArgumentException.class, () -> secrets.kvV1DeleteAsync(path, admin), path);
                assertThrows(IllegalArgumentException.class, () -> secrets.kvV1ListAsync(path, admin), path);
            }
            assertTrue(t.vault().requests().isEmpty());

            await(secrets.kvV1ReadAsync("system/x", admin));
            await(secrets.kvV1ReadAsync("app/system", admin));
            await(secrets.kvV1ReadAsync("team/sys/x", VaultRequestOptions.builder().mountPath("admin").allowReservedMountSegments(true).build()));
            // KV version 2's path follows "data/": nothing to refuse.
            await(secrets.kvV2ReadAsync("sys/x", VaultRequestOptions.builder().mountPath("admin").build()));

            assertEquals(List.of("/v1/admin/system%2Fx", "/v1/admin/app%2Fsystem", "/v1/admin/team%2Fsys%2Fx", "/v1/admin/data/sys%2Fx"),
                    t.vault().requests().stream().map(FakeVault.Received::pathAndQuery).toList());
        }
    }

    @Test
    void aMountPathThatOnlyStartsLikeAReservedOne_AndAnAuthMethodsMount_AreAllowed() {
        try (var t = TestClient.create()) {
            t.vault().respond = r -> new FakeVault.Answer(200, "{\"data\":{}}");

            await(t.client().secrets().kvV1ReadAsync("x", VaultRequestOptions.builder().mountPath("system").build()));
            await(t.client().secrets().kvV1ReadAsync("x", VaultRequestOptions.builder().mountPath("team/system").build()));
            // An auth method's mount path goes under /v1/auth/, so it can't reach anything else.
            await(t.client().auth().appRoleLoginAsync(new AppRoleLoginRequest(), VaultRequestOptions.builder().mountPath("sys").build()));

            assertEquals(List.of("/v1/system/x", "/v1/team%2Fsystem/x", "/v1/auth/sys/login"),
                    t.vault().requests().stream().map(FakeVault.Received::pathAndQuery).toList());
        }
    }

    @Test
    void anEmptyPathParameter_IsRefused_ExceptTheFolderAListOperationLists() {
        try (var t = TestClient.create()) {
            t.vault().respond = r -> new FakeVault.Answer(200, "{\"data\":{\"keys\":[]}}");

            // "" for a key's name would turn reading that key into listing every key.
            var read = assertThrows(IllegalArgumentException.class, () -> t.client().secrets().transitReadKeyAsync(""));
            assertTrue(read.getMessage().contains("empty"), read.getMessage());
            assertThrows(IllegalArgumentException.class, () -> t.client().secrets().kvV2ReadAsync(""));
            assertThrows(IllegalArgumentException.class, () -> t.client().secrets().kvV1ReadAsync(""));
            assertTrue(t.vault().requests().isEmpty());

            // Listing the engine's root is what "" means for a list.
            await(t.client().secrets().kvV2ListAsync(""));
            await(t.client().secrets().kvV1ListAsync(""));
            assertEquals(List.of("/v1/kv-v2/metadata//?list=true", "/v1/kv-v1//?list=true"),
                    t.vault().requests().stream().map(FakeVault.Received::pathAndQuery).toList());
        }
    }

    @Test
    void anOidcCallbacksRefusal_DoesNotCarryItsCodeStateOrNonce() {
        try (var t = TestClient.create()) {
            t.vault().then(400, "{\"errors\":[\"Expired or missing OAuth state.\"]}");

            var e = Futures.assertFailsWith(VaultResponseException.class,
                    t.client().auth().jwtOidcCallbackAsync("the-nonce", "the-code", "the-state"));

            // Vault was sent all three...
            assertEquals("/v1/auth/jwt/oidc/callback?client_nonce=the-nonce&code=the-code&state=the-state", t.vault().single().pathAndQuery());
            // ...and the exception, which gets logged, holds none of them.
            assertEquals("client_nonce=REDACTED&code=REDACTED&state=REDACTED", e.requestUri().getRawQuery());
            assertEquals("/v1/auth/jwt/oidc/callback", e.requestUri().getPath());
            for (var secret : List.of("the-nonce", "the-code", "the-state"))
                assertFalse((e + " " + e.requestUri()).contains(secret));
        }
    }

    @Test
    void aTokenCreate_ProtectsTheIssuedToken() {
        try (var t = TestClient.create()) {
            t.vault().then(200, "{\"auth\":{\"client_token\":\"hvs.child\",\"policies\":[\"default\"]}}");

            var created = await(t.client().auth().tokenCreateAsync(new TokenCreateRequest().setPolicies(List.of("default")).setTtl("5m")));

            assertEquals("hvs.child", t.decrypt(created.auth().clientToken()));
            assertEquals("/v1/auth/token/create", t.vault().single().pathAndQuery());
            assertTrue(t.vault().single().bodyText().contains("\"policies\":[\"default\"]"), t.vault().single().bodyText());
        }
    }

    @Test
    void aGeneratedMethod_RefusesNullArguments_SendingNothing() {
        try (var t = TestClient.create()) {
            assertThrows(NullPointerException.class, () -> t.client().secrets().kvV2ReadAsync(null));
            assertThrows(NullPointerException.class, () -> t.client().secrets().kvV2WriteAsync("p", null));
            assertTrue(t.vault().requests().isEmpty());
        }
    }

    @ParameterizedTest
    @CsvSource({"false,false", "true,true"})
    void queryValues_AreFormattedAsGoFormatsThem(boolean value, String expected) {
        assertEquals(expected, VaultClient.formatQueryValue(value));
        assertEquals("12345", VaultClient.formatQueryValue(12345));
        assertEquals("-9", VaultClient.formatQueryValue(-9L));
        assertEquals("str", VaultClient.formatQueryValue("str"));
    }

    @Test
    void escapePathSegment_EscapesAllButUnreserved() {
        assertEquals("aZ09-_.~%2F%20%3F%23%25%C3%A9", VaultClient.escapePathSegment("aZ09-_.~/ ?#%é"));
    }

    @ParameterizedTest
    @ValueSource(strings = {".", "..", "../sys/seal", "a/../b", "a/./b", "a/..", "a/.", "./a", "/..", "../"})
    void escapePathSegment_RefusesADotSegment(String value) {
        var e = assertThrows(IllegalArgumentException.class, () -> VaultClient.escapePathSegment(value));

        assertTrue(e.getMessage().contains("\".\" or \"..\" segment"), e.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {"...", "..a", "a..", ".a", "a.", "a/...", "a..b/c.d", "a//b"})
    void escapePathSegment_KeepsDotsThatAreNoSegment(String value) {
        assertEquals(value.replace("/", "%2F"), VaultClient.escapePathSegment(value));
        assertEquals(value.replace("/", "%2F"), VaultClient.escapePathSegmentOrEmpty(value));
    }

    @Test
    void escapePathSegment_RefusesAnEmptyValue_WhichOnlyAListedFolderMayBe() {
        assertThrows(IllegalArgumentException.class, () -> VaultClient.escapePathSegment(""));
        assertEquals("", VaultClient.escapePathSegmentOrEmpty(""));
        assertThrows(IllegalArgumentException.class, () -> VaultClient.escapePathSegmentOrEmpty("a/.."));
    }

    @Test
    void aGeneratedMethod_RefusesAPathOrMountThatWouldLeadElsewhere_WithoutCallingVault() {
        try (var t = TestClient.create()) {
            assertThrows(IllegalArgumentException.class, () -> t.client().secrets().kvV2ReadAsync(".."));
            assertThrows(IllegalArgumentException.class, () -> t.client().secrets().kvV2ReadAsync("app/../../../sys/seal"));
            assertThrows(IllegalArgumentException.class,
                    () -> t.client().secrets().kvV2ReadAsync("x", VaultRequestOptions.builder().mountPath("kv/../sys").build()));
            assertThrows(IllegalArgumentException.class,
                    () -> t.client().secrets().kvV2ReadAsync("x", VaultRequestOptions.builder().mountPath("..").build()));

            assertEquals(List.of(), t.vault().requests());
        }
    }

    @Test
    void mountPathOr_TrimsSlashes_FallingBackToTheDefault() {
        assertEquals("d", VaultClient.mountPathOr(null, "d"));
        assertEquals("d", VaultClient.mountPathOr(VaultRequestOptions.builder().build(), "d"));
        assertEquals("d", VaultClient.mountPathOr(VaultRequestOptions.builder().mountPath("//").build(), "d"));
        assertEquals("a/b", VaultClient.mountPathOr(VaultRequestOptions.builder().mountPath("/a/b/").build(), "d"));
    }

    @Test
    void theApiGroups_ReachThroughTheClient() {
        try (var t = TestClient.create()) {
            await(t.client().system().sealStatusAsync());
            await(t.client().auth().tokenLookUpSelfAsync());
            assertEquals(List.of("/v1/sys/seal-status", "/v1/auth/token/lookup-self"),
                    t.vault().requests().stream().map(FakeVault.Received::pathAndQuery).toList());
        }
    }
}
