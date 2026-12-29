package io.github.runsecure.hkdfguard.pipeline.azurekeyvault;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.azure.core.exception.HttpResponseException;
import com.azure.core.http.HttpHeaderName;
import com.azure.core.http.HttpMethod;
import com.azure.core.http.HttpPipeline;
import com.azure.core.http.HttpPipelineBuilder;
import com.azure.core.http.HttpRequest;
import com.azure.core.http.policy.HttpLogDetailLevel;
import com.azure.core.http.policy.HttpLogOptions;
import com.azure.core.util.Context;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.PipelineDataProtector;
import io.github.runsecure.hkdfguard.abstractions.SecretPipelineWriter;
import io.github.runsecure.hkdfguard.cache.ErrorResponseBody;
import io.github.runsecure.hkdfguard.cache.InvalidSecretDataException;
import io.github.runsecure.hkdfguard.pipeline.ResponseBody;
import io.github.runsecure.hkdfguard.pipeline.contract.SecretPipelineWriterContractTest;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.concurrent.CompletionException;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** The writer's contract, and what only it does, with a real SecretClient and its own pipeline policy over a stub Key Vault. */
class AzureKeyVaultSecretPipelineWriterImplTest extends SecretPipelineWriterContractTest {
    private final SecretsHttpStub vault = new SecretsHttpStub();

    // No key ring anywhere: the only key is the protector's.
    @Override
    protected SecretPipelineWriter createWriter(PipelineDataProtector protector, List<String> secretNames) {
        return new AzureKeyVaultSecretPipelineWriterImpl(vault.builder(), protector, secretNames);
    }

    @Override
    protected SecretPipelineWriter createPartialWriter(PipelineDataProtector protector, List<String> secretNames) {
        return new AzureKeyVaultSecretPipelineWriterImpl(vault.builder(), protector, secretNames, true);
    }

    @Override
    protected void setText(String name, String text) {
        vault.set(name, text);
    }

    @Override
    protected void setKeys(String name, String json) {
        vault.set(name, json);
    }

    @Override
    protected void failReads() {
        vault.failWith = 403;
    }

    @Override
    protected Class<? extends Throwable> readFailure() {
        return HttpResponseException.class;
    }

    @Override
    protected List<String> reads() {
        return List.copyOf(vault.gets);
    }

    // The stub's own token, so the request needs no authentication policy.
    private static HttpRequest getSecret(String name) {
        return new HttpRequest(HttpMethod.GET, SecretsHttpStub.VAULT + "/secrets/" + name + "/")
                .setHeader(HttpHeaderName.AUTHORIZATION, "Bearer " + SecretsHttpStub.TOKEN);
    }

    private HttpPipeline pipeline() {
        return new HttpPipelineBuilder().policies(PipelineSecretCapturePolicy.INSTANCE).httpClient(vault).build();
    }

    @Test
    void secretClient_SeesOnlyAnEmptyObject_AndTheBodyIsNeverBuffered() {
        vault.set("Item", "s3cret");
        try (var writer = createWriter("Item")) {
            pull(writer);

            assertEquals("s3cret", decrypt(writer.getProtectedSecrets().get("Item"), "Item"));
            assertEquals(List.of("{}"), vault.bodiesSeenBySecretClient);
            assertEquals(List.of(false), vault.eagerReads);
            assertTrue(vault.unexpectedRequests.isEmpty());
        }
    }

    @Test
    void anotherClientFromTheSameBuilder_ReadsSecretsAsUsual() {
        vault.set("Item", "s3cret");
        var builder = vault.builder();
        try (var writer = new AzureKeyVaultSecretPipelineWriterImpl(builder, protector, List.of("Item"))) {
            var other = builder.buildClient();

            assertEquals("s3cret", other.getSecret("Item").getValue());
            assertEquals("s3cret", builder.buildAsyncClient().getSecret("Item").block().getValue());
        }
    }

    @Test
    void aNameWithoutAKey_ReadsTheWholeValue() {
        vault.set("Db-Login", "{\"user\":\"app\"}");
        try (var writer = createWriter("Db-Login", "Db-Login#user")) {
            pull(writer);

            assertEquals("{\"user\":\"app\"}", decrypt(writer.getProtectedSecrets().get("Db-Login"), "Db-Login"));
            assertEquals("app", decrypt(writer.getProtectedSecrets().get("Db-Login__user"), "Db-Login__user"));
            assertEquals(List.of("Db-Login"), reads());
        }
    }

    @Test
    void aBodyTheHttpClientBuffered_IsZeroed() {
        vault.set("Item", "s3cret");
        vault.alwaysBuffer = true;
        try (var writer = createWriter("Item")) {
            pull(writer);

            assertEquals("s3cret", decrypt(writer.getProtectedSecrets().get("Item"), "Item"));
            var buffered = vault.bufferedBodies.get(0);
            assertArrayEquals(new byte[buffered.length], buffered);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"value\":\"x\" ", "[\"value\"]", "", "{\"value\":\"a\",\"value\":\"b\"}",
            // Security review I-09: nothing may follow the object, as the Vault writer and the caches require.
            "{\"id\":\"https://hkdfguard-test.vault.azure.net/secrets/Item/1\",\"value\":\"x\"} {}",
            "{\"id\":\"https://hkdfguard-test.vault.azure.net/secrets/Item/1\",\"value\":\"x\"}x"})
    void aResponseThatIsntKeyVaultsJson_IsRefused(String body) {
        vault.rawBody = body;
        try (var writer = createWriter("Item")) {
            assertPullFails(InvalidSecretDataException.class, writer);
            assertTrue(writer.getProtectedSecrets().isEmpty());
        }
    }

    @Test
    void aResponseWithoutAStringValue_HoldsNothing() {
        vault.rawBody = "{\"value\":5,\"id\":\"" + SecretsHttpStub.VAULT + "/secrets/Item/0123456789abcdef0123456789abcdef\"}";
        try (var writer = createWriter("Item")) {
            assertPullFails(NoSuchElementException.class, writer);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {
        ",\"id\":\"https://hkdfguard-test.vault.azure.net/secrets/Other/0123456789abcdef0123456789abcdef\"",
        ",\"id\":\"https://hkdfguard-test.vault.azure.net/secrets/Item-2/0123456789abcdef0123456789abcdef\"",
        ",\"id\":\"https://hkdfguard-test.vault.azure.net/keys/Item/0123456789abcdef0123456789abcdef\"",
        ",\"id\":\"x\"",
        ",\"id\":null",
        ",\"id\":\"https://hkdfguard-test.vault.azure.net/secrets/Item/1\",\"id\":\"https://hkdfguard-test.vault.azure.net/secrets/Other/1\"",
        ",\"id\":\"https://hkdfguard-test.vault.azure.net/secrets/Other/1\",\"id\":\"https://hkdfguard-test.vault.azure.net/secrets/Item/1\"",
        ""})
    void aResponseForAnotherSecret_IsRefused_AndNothingIsHandedOn(String id) {
        vault.rawBody = "{\"value\":\"another secret's value\"" + id + "}";
        try (var writer = createWriter("Item")) {
            var e = assertPullFails(CryptographicException.class, writer);

            assertFalse(e.getMessage().contains("another secret's value"));
            assertTrue(writer.getProtectedSecrets().isEmpty());
        }
    }

    @Test
    void aResponseNamingTheSecretInAnotherCase_IsAccepted() {
        vault.rawBody = "{\"id\":\"https://hkdfguard-test.vault.azure.net/secrets/item/1\",\"value\":\"s3cret\"}";
        try (var writer = createWriter("Item")) {
            pull(writer);

            assertEquals("s3cret", decrypt(writer.getProtectedSecrets().get("Item"), "Item"));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"<html><body><h1>404 Not Found</h1></body></html>", "", "{\"error\":{\"code\":\"ResourceNotFound\"}}"})
    void a404ThatIsNotKeyVaults_IsAFailure_NotAMissingSecret(String body) {
        vault.set("Item", "s3cret");
        vault.notFoundBody = body;
        try (var writer = createWriter("Item")) {
            var e = assertPullFails(HttpResponseException.class, writer);

            assertEquals(404, e.getResponse().getStatusCode());
        }
    }

    @Test
    void anErrorBodyThatIsNotKeyVaults_IsWithheld_InBothPipelines_AndBeforeSecretClientQuotesIt() {
        vault.set("Item", "s3cret");
        vault.notFoundBody = "<html>S3CRET" + "x".repeat(4 * ErrorResponseBody.MAX_BODY_LENGTH) + "</html>";
        try (var writer = createWriter("Item")) {
            var e = assertPullFails(HttpResponseException.class, writer);

            assertTrue(e.getMessage().contains("ResponseWithheld"), e.getMessage());
            assertFalse(e.getMessage().contains("S3CRET"));
        }

        var pipeline = pipeline();
        var context = PipelineSecretCapturePolicy.context(new PipelineSecretCapturePolicy.Capture((body, length) -> {
            throw new AssertionError("An error body is never handed over.");
        }));
        try (var response = pipeline.send(getSecret("Item"), context).block()) {
            assertTrue(response.getBodyAsBinaryData().toString().contains("ResponseWithheld"));
        }
        try (var response = pipeline.sendSync(getSecret("Item"), context)) {
            assertTrue(response.getBodyAsBinaryData().toString().contains("ResponseWithheld"));
        }
    }

    @Test
    void theAsyncPipeline_RefusesABodyAtTheSizeLimit_AsTheSyncPipelineDoes() {
        var pipeline = pipeline();
        vault.rawBody = "{\"value\":\"" + "x".repeat(ResponseBody.MAX_LENGTH) + "\"}";
        var capture = new PipelineSecretCapturePolicy.Capture((body, length) -> {
            throw new AssertionError("A body at the limit is refused before it is handed over.");
        });

        var e = assertThrows(InvalidSecretDataException.class,
                () -> pipeline.send(getSecret("Item"), PipelineSecretCapturePolicy.context(capture)).block());
        assertTrue(e.getMessage().contains(Integer.toString(ResponseBody.MAX_LENGTH)));
        assertThrows(InvalidSecretDataException.class, () -> pipeline.sendSync(getSecret("Item"), PipelineSecretCapturePolicy.context(capture)));
        assertFalse(capture.captured());
    }

    @Test
    void theAsyncPipeline_CapturesTheBody_AndHandsOnAnEmptyObject() {
        var pipeline = pipeline();
        vault.set("Db-Password", "s3cret");
        var captured = new ArrayList<String>();
        var capture = new PipelineSecretCapturePolicy.Capture((body, length) -> captured.add(new String(body, 0, length, StandardCharsets.UTF_8)));

        try (var response = pipeline.send(getSecret("Db-Password"), PipelineSecretCapturePolicy.context(capture)).block()) {
            assertEquals("{}", response.getBodyAsString().block());
            assertEquals("2", response.getHeaders().getValue(HttpHeaderName.CONTENT_LENGTH));
        }

        assertTrue(capture.captured());
        assertEquals(1, captured.size());
        assertTrue(captured.get(0).contains("\"value\":\"s3cret\""));
        assertEquals(List.of(false), vault.eagerReads);
    }

    @Test
    void theAsyncPipeline_ZeroesABodyTheHttpClientBuffered() {
        var pipeline = pipeline();
        vault.set("Db-Password", "s3cret");
        vault.alwaysBuffer = true;
        var capture = new PipelineSecretCapturePolicy.Capture((body, length) -> { });

        pipeline.send(getSecret("Db-Password"), PipelineSecretCapturePolicy.context(capture)).block().close();

        var buffered = vault.bufferedBodies.get(0);
        assertArrayEquals(new byte[buffered.length], buffered);
    }

    @Test
    void anErrorResponse_IsLeftForTheClient_Buffered() {
        var pipeline = pipeline();
        var capture = new PipelineSecretCapturePolicy.Capture((body, length) -> {
            throw new AssertionError("An error response holds no secret.");
        });

        try (var response = pipeline.send(getSecret("missing"), PipelineSecretCapturePolicy.context(capture)).block()) {
            assertEquals(404, response.getStatusCode());
            assertTrue(response.getBodyAsBinaryData().toString().contains("SecretNotFound"));
        }
        try (var response = pipeline.sendSync(getSecret("missing"), PipelineSecretCapturePolicy.context(capture))) {
            assertEquals(404, response.getStatusCode());
        }
        assertFalse(capture.captured());
    }

    @Test
    void aCaptureThatRefusesTheBody_FailsTheRequest() {
        var pipeline = pipeline();
        vault.set("Item", "s3cret");
        var refusal = new InvalidSecretDataException("refused");
        var capture = new PipelineSecretCapturePolicy.Capture((body, length) -> {
            throw refusal;
        });

        var e = assertThrows(InvalidSecretDataException.class, () -> pipeline.sendSync(getSecret("Item"), PipelineSecretCapturePolicy.context(capture)));
        assertEquals(refusal, e);
    }

    @Test
    void theAsyncPipeline_RefusesAChallengeForAnotherResource() {
        vault.challenge = "resource=\"https://management.azure.com\"";
        var request = new HttpRequest(HttpMethod.GET, SecretsHttpStub.VAULT + "/secrets/Item/");
        var capture = new PipelineSecretCapturePolicy.Capture((body, length) -> { });

        assertThrows(CryptographicException.class, () -> pipeline().send(request, PipelineSecretCapturePolicy.context(capture)).block());
    }

    @Test
    void aRequestWithoutACapture_PassesThroughUntouched() {
        var pipeline = pipeline();
        vault.set("item", "value");

        try (var response = pipeline.send(getSecret("item")).block()) {
            assertInstanceOf(SecretsHttpStub.StubResponse.class, response);
            assertTrue(response.getBodyAsString().block().contains("\"value\":\"value\""));
        }
        try (var response = pipeline.sendSync(getSecret("item"), Context.NONE)) {
            assertInstanceOf(SecretsHttpStub.StubResponse.class, response);
        }
    }

    @ParameterizedTest
    @CsvSource({"BODY, NONE", "BODY_AND_HEADERS, HEADERS", "HEADERS, HEADERS", "BASIC, BASIC", "NONE, NONE"})
    void theLogOptions_NeverLogABody(HttpLogDetailLevel given, HttpLogDetailLevel used) {
        assertEquals(used, AzureKeyVaultSecretPipelineWriterImpl.withoutBodies(new HttpLogOptions().setLogLevel(given)).getLogLevel());
    }

    @ParameterizedTest
    @ValueSource(strings = {"Db_Password", "prod/app"})
    void aNameKeyVaultCantHold_IsRefused(String secretName) {
        assertThrows(IllegalArgumentException.class, () -> createWriter(secretName));
    }

    @Test
    void isValidSecretName_IsKeyVaultsRule() {
        assertTrue(AzureKeyVaultSecretPipelineWriterImpl.isValidSecretName("Db-Login-2"));
        assertTrue(AzureKeyVaultSecretPipelineWriterImpl.isValidSecretName("a".repeat(AzureKeyVaultSecretPipelineWriterImpl.MAX_SECRET_NAME_LENGTH)));
        assertFalse(AzureKeyVaultSecretPipelineWriterImpl.isValidSecretName("a".repeat(AzureKeyVaultSecretPipelineWriterImpl.MAX_SECRET_NAME_LENGTH + 1)));
        assertFalse(AzureKeyVaultSecretPipelineWriterImpl.isValidSecretName(""));
        assertFalse(AzureKeyVaultSecretPipelineWriterImpl.isValidSecretName(null));
    }

    // Hosts of their own: SecretClient keeps each host's last accepted challenge for the whole process.
    @ParameterizedTest
    @ValueSource(strings = {"resource=\"https://management.azure.com\"", "scope=\"https://graph.microsoft.com/.default\"", "resource=\"https://azure.net.evil.example\"",
            "resource=\"https://ault.azure.net\"", "resource=\"https://refused.vault.azure.net\"", "resource=\"vault.azure.net\"", "resource=\"not a uri\"",
            "resource=\"https://vault.azure.net\", scope=\"https://management.azure.com/.default\""})
    void aChallengeForAnotherResource_IsRefused_BeforeATokenIsRequested_EvenWithTheSdksCheckOff(String challenge) {
        vault.challenge = challenge;
        var tokens = new AtomicInteger();
        var builder = vault.builder().vaultUrl("https://refused.vault.azure.net").disableChallengeResourceVerification().credential(request -> {
            tokens.incrementAndGet();
            return SecretsHttpStub.CREDENTIAL.getToken(request);
        });

        try (var writer = new AzureKeyVaultSecretPipelineWriterImpl(builder, protector, List.of("Item"))) {
            var e = assertThrows(CompletionException.class, () -> writer.pullSecretsAsync().join());
            assertInstanceOf(CryptographicException.class, e.getCause());
            assertTrue(e.getCause().getMessage().contains("asks for a token to"), e.getCause().getMessage());
        }
        assertEquals(0, tokens.get());
        assertEquals(0, vault.authorized.get());
    }

    @ParameterizedTest
    @ValueSource(strings = {"resource=\"https://vault.azure.net\"", "scope=\"https://VAULT.azure.net/.default\""})
    void theVaultsOwnChallenge_IsAnswered_WithTheSdksCheckOff(String challenge) {
        vault.challenge = challenge;
        var builder = vault.builder().vaultUrl("https://accepted-" + challenge.charAt(0) + ".vault.azure.net").disableChallengeResourceVerification();

        // Authorized, then answered 403: the stub holds another vault's secrets.
        try (var writer = new AzureKeyVaultSecretPipelineWriterImpl(builder, protector, List.of("Item"))) {
            assertThrows(CompletionException.class, () -> writer.pullSecretsAsync().join());
        }
        assertEquals(1, vault.authorized.get());
    }

    @ParameterizedTest
    @ValueSource(strings = {"http://x.vault.azure.net/", "https://user:hunter2@x.vault.azure.net/", "https://@x.vault.azure.net/", "https://x.vault.azure.net/hunter2",
            "https://x.vault.azure.net//", "https://x.vault.azure.net/?sig=hunter2", "https://x.vault.azure.net?", "https://x.vault.azure.net/#hunter2",
            "https://x.vault.azure.net/#", "https:///", "https://x.vault.azure.net/hunter2 {"})
    void aVaultUrlThatIsMoreThanAVault_IsRefused_AndNotQuoted(String vaultUrl) {
        var builder = vault.builder().vaultUrl(vaultUrl);

        var e = assertThrows(IllegalArgumentException.class, () -> new AzureKeyVaultSecretPipelineWriterImpl(builder, protector, List.of("Item")));
        assertFalse(e.toString().contains("hunter2"), e.toString());
        assertNull(e.getCause());
    }

    @ParameterizedTest
    @ValueSource(strings = {"https://x.vault.azure.net", "https://x.vault.azure.net/", "HTTPS://X.vault.azure.net:443/"})
    void aVaultsOwnUrl_IsAccepted(String vaultUrl) {
        var builder = vault.builder().vaultUrl(vaultUrl);

        assertDoesNotThrow(() -> new AzureKeyVaultSecretPipelineWriterImpl(builder, protector, List.of("Item")));
    }

    @Test
    void constructor_ChecksTheBuilder() {
        assertThrows(NullPointerException.class, () -> new AzureKeyVaultSecretPipelineWriterImpl(null, protector, List.of("Item")));
    }
}
