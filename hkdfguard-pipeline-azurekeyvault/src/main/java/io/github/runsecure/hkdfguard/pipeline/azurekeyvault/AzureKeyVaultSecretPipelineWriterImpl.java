package io.github.runsecure.hkdfguard.pipeline.azurekeyvault;

import com.azure.core.exception.HttpResponseException;
import com.azure.core.http.policy.HttpLogDetailLevel;
import com.azure.core.http.policy.HttpLogOptions;
import com.azure.security.keyvault.secrets.SecretClient;
import com.azure.security.keyvault.secrets.SecretClientBuilder;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.PipelineValueEncryptor;
import io.github.runsecure.hkdfguard.cache.InvalidSecretDataException;
import io.github.runsecure.hkdfguard.diagnostics.LogText;
import io.github.runsecure.hkdfguard.pipeline.SecretPipelineWriterBase;
import io.github.runsecure.hkdfguard.pipeline.SecretRequest;
import io.github.runsecure.hkdfguard.remote.JsonReader;
import io.github.runsecure.hkdfguard.remote.JsonReader.Token;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * The end of a provisioning pipeline: pulls a fixed list of secrets from one Azure Key Vault,
 * encrypts each with a {@link PipelineValueEncryptor} as soon as it is read, and writes them out as
 * one file per secret - the folder layout FilePerSecretCacheImpl reads at runtime. It is independent
 * of hkdfguard-cache-azurekeyvault's runtime cache, and of any key ring, with its own SecretClient.
 * Naming, encrypting, keeping and writing are {@link SecretPipelineWriterBase}'s.
 * <pre>{@code
 * var builder = new SecretClientBuilder()
 *         .vaultUrl("https://myvault.vault.azure.net/")
 *         .credential(new DefaultAzureCredentialBuilder().build());
 * try (var protector = new PipelineDataProtectorImpl(new DefaultFormatProviderImpl(), 3,
 *             AeadAlgorithm.AES_256_GCM); // or AeadAlgorithm.CHACHA20_POLY1305
 *         var writer = new AzureKeyVaultSecretPipelineWriterImpl(builder, protector,
 *                 List.of("Db-Login#username", "Db-Login#password", "Api-Key"))) {
 *     writer.pullSecretsAsync().join();
 *     writer.writeProtectedSecretFiles(Path.of("C:\\HkdfGuardSecrets\\myapp"));
 *     // Then pipe the DEK to hkdfguard - wrap --dek-stdin on the host, or seal-dek --dek-stdin here
 *     // for signed delivery - with protector.writeDekAsync(stdin).join(), and deploy the host's
 *     // key file entry with it: version 3, the key file's path, and protector.getAlgorithm().
 *     // The DEK goes nowhere else: never to a secret store, a pipeline variable, an artifact or a log.
 * }
 * }</pre>
 * <p>
 * A secret name is a Key Vault secret name - 1-127 ASCII letters, digits and hyphens - optionally
 * with a key after '#': "Api-Key" reads the secret's whole value, and "Db-Login#password" the
 * password member of a secret whose value is a JSON object (written as Api-Key and
 * Db-Login__password). A member's string is read as its text; a number, true or false as its JSON
 * text. Each secret's current version is read with Get Secret, so the principal needs only
 * {@code get} on secrets (the Key Vault Secrets User role), never {@code list}. Key Vault compares
 * names ignoring case; so do file names, so two names differing only in case are refused. A secret
 * that doesn't exist (Key Vault's own 404, whose error code is SecretNotFound) is missing; any other
 * failure (access denied, a disabled secret, the vault unreachable, a credential that can't get a
 * token, a 404 that isn't Key Vault's - a proxy's, say) fails the pull as the Azure SDK's exception,
 * and a response whose {@code id} doesn't name the secret asked for fails it with a
 * {@link CryptographicException}.
 * <p>
 * The writer's SecretClient has a pipeline policy that reads the response body off the network into
 * an array of the library's own, encrypts the secret in it, and hands SecretClient an empty object in
 * its place, so the value never becomes a KeyVaultSecret's String; every array holding it is zeroed.
 * Retries and timeouts are the builder's. On AKS, Microsoft Entra Workload Identity supplies the
 * credential through DefaultAzureCredential or WorkloadIdentityCredential. Each read runs on a
 * virtual thread of its own, which cancelling the pull interrupts.
 */
public final class AzureKeyVaultSecretPipelineWriterImpl extends SecretPipelineWriterBase {
    /** The longest name Key Vault accepts for a secret. */
    public static final int MAX_SECRET_NAME_LENGTH = 127;

    private final SecretClient client;

    /**
     * As {@link #AzureKeyVaultSecretPipelineWriterImpl(SecretClientBuilder, PipelineValueEncryptor, List, boolean)}, refusing to
     * write what a pull found when it reported secrets missing.
     */
    public AzureKeyVaultSecretPipelineWriterImpl(SecretClientBuilder builder, PipelineValueEncryptor protector, List<String> secretNames) {
        this(builder, protector, secretNames, false);
    }

    /**
     * A writer over the vault {@code builder} is set up for. No call is made until a pull.
     * <p>
     * The application configures the builder: the vault URL, the credential, and as it needs the
     * HTTP client, retry options, client options and its own policies. The writer then changes the
     * caller's builder - the SDK has no way to copy one, nor to read one back - before building its
     * own SecretClient from it, as hkdfguard-cache-azurekeyvault's cache does:
     * <ul>
     * <li>It adds its capture policy, after the retry policy, so it runs on every attempt. The policy
     * acts only on the writer's own reads: another client built from the same builder reads secrets
     * as usual. Prefer a fresh builder per writer.</li>
     * <li>It replaces any log options the caller set with the environment's defaults
     * ({@code new HttpLogOptions()}), never logging bodies: BODY becomes NONE, and BODY_AND_HEADERS
     * becomes HEADERS. The SDK's logging policy runs closer to the network than the capture policy,
     * so logging response bodies would log every secret's value; replacing the options, rather than
     * refusing them as the .NET writer does, is the only way to be sure, as a builder's options can't
     * be read back.</li>
     * <li>It clears any HttpPipeline the caller set, which would otherwise replace the builder's
     * whole pipeline - the capture policy and the log options with it.</li>
     * </ul>
     * A 401 whose challenge asks for a token to anything but the vault's own service fails the pull with
     * a {@link CryptographicException}, before a token is requested, even if the builder had
     * {@code disableChallengeResourceVerification} called.
     *
     * @param builder     sets up the writer's Key Vault client; changed as described above
     * @param protector   encrypts every value read. Owned by the caller: the writer never closes it.
     * @param secretNames the secrets to pull, each a secret name with the key to read after '#' if
     *                    any. Copied: a later change to the list isn't seen.
     * @param allowPartial whether what a pull found may be written when it reported secrets missing;
     *                    a host given an incomplete set runs with some of its secrets missing
     * @throws NullPointerException     builder, protector or secretNames is null
     * @throws IllegalArgumentException secretNames is empty, or holds a null, a name Key Vault can't
     *                                  hold (with a key), one whose file name isn't one
     *                                  FilePerSecretCacheImpl can read, or two with the same file
     *                                  name, in any case; or the builder's vault URL isn't
     *                                  https, or holds more than a host: credentials, a path,
     *                                  a query or a fragment
     * @throws IllegalStateException    the builder has no vault URL or credential
     */
    public AzureKeyVaultSecretPipelineWriterImpl(SecretClientBuilder builder, PipelineValueEncryptor protector, List<String> secretNames,
            boolean allowPartial) {
        super(protector, secretNames, AzureKeyVaultSecretPipelineWriterImpl::isValidSecretName, allowPartial);
        Objects.requireNonNull(builder, "builder");

        client = builder.pipeline(null)
                .httpLogOptions(withoutBodies(new HttpLogOptions()))
                .addPolicy(PipelineSecretCapturePolicy.INSTANCE)
                .buildClient();
        KeyVaultResponses.requireVaultAddress(client.getVaultUrl());
    }

    /** Whether Key Vault accepts name as a secret name: 1-127 ASCII letters, digits and hyphens. */
    public static boolean isValidSecretName(String name) {
        if (name == null || name.isEmpty() || name.length() > MAX_SECRET_NAME_LENGTH)
            return false;

        for (var i = 0; i < name.length(); i++) {
            var c = name.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-'))
                return false;
        }
        return true;
    }

    /** options, logging no bodies: BODY becomes NONE, and BODY_AND_HEADERS becomes HEADERS. */
    static HttpLogOptions withoutBodies(HttpLogOptions options) {
        var level = options.getLogLevel();
        if (level == HttpLogDetailLevel.BODY)
            options.setLogLevel(HttpLogDetailLevel.NONE);
        else if (level == HttpLogDetailLevel.BODY_AND_HEADERS)
            options.setLogLevel(HttpLogDetailLevel.HEADERS);
        return options;
    }

    /**
     * {@inheritDoc}
     *
     * @throws HttpResponseException      any failure but Key Vault's own 404, whose error code is
     *                                    SecretNotFound (access denied, a disabled secret, the vault
     *                                    unreachable, a 404 that isn't Key Vault's); a credential
     *                                    that can't get a token throws its own exception
     * @throws CryptographicException     the response's {@code id} doesn't name the secret asked for
     * @throws InvalidSecretDataException the response isn't Key Vault's JSON, or a JSON object value
     *                                    holds a key twice
     */
    @Override
    protected void readSecret(String name, List<SecretRequest> requests, Map<String, String> values) {
        // Filled by the client's capture policy, from the body in an array of its own, once per
        // attempt; what SecretClient returns holds nothing, so it isn't read here.
        var read = newValues();
        var capture = new PipelineSecretCapturePolicy.Capture((body, length) -> {
            read.clear();
            protectValues(name, body, length, requests, read);
        });
        try {
            client.getSecretWithResponse(name, "", PipelineSecretCapturePolicy.context(capture));
        } catch (HttpResponseException e) {
            // Missing only when Key Vault says so itself: a 404 from anything else on the way (a
            // proxy, a gateway, a wrong host) says nothing about the secret.
            if (e.getResponse() != null && e.getResponse().getStatusCode() == 404 && capture.secretNotFound())
                return; // missing: nothing handed over
            throw e;
        }

        if (!capture.captured())
            throw new IllegalStateException("Key Vault's response didn't pass through the writer's capture policy.");
        values.putAll(read);
    }

    // Encrypts the top-level value of a Get Secret body, and each requested key it holds, and refuses
    // a body whose id doesn't name the secret asked for - readSecret then hands nothing on.
    private void protectValues(String name, byte[] body, int length, List<SecretRequest> requests, Map<String, String> values) {
        var reader = new JsonReader(body, length);
        try {
            if (!reader.read() || reader.token() != Token.START_OBJECT)
                throw new InvalidSecretDataException("The response body isn't a JSON object.");

            var found = false;
            String id = null;
            var ids = 0;
            while (nextProperty(reader)) {
                var isValue = reader.valueTextEquals("value");
                var isId = !isValue && reader.valueTextEquals("id");
                reader.read();
                if (isId) {
                    ids++;
                    id = reader.token() == Token.STRING ? reader.getString() : null;
                    reader.skip();
                    continue;
                }
                if (!isValue || reader.token() != Token.STRING) {
                    reader.skip();
                    continue;
                }
                if (found)
                    throw new InvalidSecretDataException("The response body holds more than one secret value.");
                found = true;

                // Unescaped, a string is never longer than it is escaped.
                var text = new byte[reader.valueLength()];
                try {
                    protectSecret(text, reader.copyString(text), requests, values);
                } finally {
                    ArrayUtility.zeroMemory(text);
                }
            }

            // Nothing may follow the root object: the reader refuses it as malformed.
            if (reader.read())
                throw new InvalidSecretDataException("The response body holds more after its JSON object.");

            if (ids != 1 || !KeyVaultResponses.names(id, name, client.getVaultUrl())) {
                throw new CryptographicException("Key Vault answered a request for secret '" + name + "' with "
                        + (ids == 0 ? "a secret that has no identifier." : ids > 1 ? "more than one identifier." : "'" + LogText.quote(id, 512) + "'."));
            }
        } catch (JsonReader.Malformed e) {
            // Not chained: what the reader rejected may be in the secret.
            throw new InvalidSecretDataException("The response body isn't valid JSON (at byte " + e.position + " of line " + e.line + ").");
        }
    }

    private static boolean nextProperty(JsonReader reader) {
        reader.read();
        return reader.token() == Token.PROPERTY_NAME;
    }
}
