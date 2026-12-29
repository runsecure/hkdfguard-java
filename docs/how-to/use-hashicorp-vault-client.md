# Call Vault's API with the HashiCorp Vault client

This page uses `VaultClient`, from the artifact `hkdfguard-integration-hashicorpvault`, to call
HashiCorp Vault's HTTP API from Java: logging in, managing tokens, the KV and cubbyhole secrets
engines, the transit engine, and, through generic methods, anything else Vault exposes. It's a port
of HashiCorp's [vault-client-go](https://github.com/hashicorp/vault-client-go), generated from the
same OpenAPI spec but only for the endpoints HkdfGuard needs, and the Java counterpart of .NET's
`HkdfGuard.Integration.HashiCorpVault`. It holds Vault tokens the way the rest of HkdfGuard does:
only in protected form.

To read secrets into memory your application uses, prefer `HashiCorpVaultSecretCacheImpl` (artifact
`hkdfguard-cache-hashicorpvault`). It reads each secret straight into an array of its own and keeps
it encrypted. `VaultClient` returns response data as ordinary `String`s and `JsonValue`s, like any
other API client.

## 1. Add the artifact

```xml
<dependency>
  <groupId>io.github.runsecure</groupId>
  <artifactId>hkdfguard-integration-hashicorpvault</artifactId>
  <version>0.9.2</version>
</dependency>
```

It needs Java 21 or later and brings no third-party dependency: requests go through the JDK's
`java.net.http`. The module is `io.github.runsecure.hkdfguard.integration.hashicorpvault`.

## 2. Create a client

A client needs a token protector: a protector on your application's key ring, created for
`VaultClient.TOKEN_PURPOSE`. Every token the client holds is encrypted with it.

```java
import io.github.runsecure.hkdfguard.integration.hashicorpvault.VaultClient;
import io.github.runsecure.hkdfguard.integration.hashicorpvault.VaultClientOptions;
import java.net.URI;

// keyRing is your application's KeyRing; see the README's example.
var tokenProtector = keyRing.createProtector(VaultClient.TOKEN_PURPOSE);

var vault = new VaultClient(tokenProtector, VaultClientOptions.builder()
        .address(URI.create("https://vault.example.com:8200"))
        .build());
```

Or take every setting from the environment variables vault-client-go and the `vault` CLI read
(`VAULT_ADDR`, `VAULT_TOKEN`, `VAULT_NAMESPACE`, `VAULT_CLIENT_TIMEOUT` and the rest):

```java
var vault = new VaultClient(tokenProtector, VaultClientOptions.fromEnvironment(tokenProtector));
```

`fromEnvironment` protects `VAULT_TOKEN` with the protector you pass. Given null, it ignores
`VAULT_TOKEN`. Change what it read with `toBuilder()`. If the ring retires keys, pass it as well; see
[Keep the token current as the ring rotates](#keep-the-token-current-as-the-ring-rotates).

Whoever sets a variable shouldn't decide which server gets your tokens, so it refuses two kinds
unless `fromEnvironment(tokenProtector, keyRing, allowInsecureFromEnvironment, allowCaFromEnvironment)`
allows them (`keyRing` may be null):

- `VAULT_SKIP_VERIFY=true`, which turns certificate checks off. Set `allowInsecureFromEnvironment`
  for development only. Each client made logs a warning (event 3, `CertificateVerificationSkipped`).
- `VAULT_CACERT`, `VAULT_CACERT_BYTES` and `VAULT_CAPATH`, which replace the certificate authorities
  Vault's certificate must come from. Set `allowCaFromEnvironment` where the environment is as well
  protected as the application. Each client made logs a warning naming the variables, not their
  values (event 4, `CertificateAuthoritiesFromEnvironment`).

A file a variable names is read only through a `fileReader` you set (below):
`options.toBuilder().tls(options.tls().toBuilder().fileReader(reader).build()).build()`.

Close the client when you're done with it, to release its connections.

To trust a private CA or present a client certificate, set `tls` to a `VaultTlsOptions`. It takes
PEM, as vault-client-go does, or a password-protected PKCS#12 or JKS trust store
(`trustStoreFile`) and client key store (`clientKeyStoreFile`). A store's password is given
encrypted, by a protector on your key ring created for `VaultTlsOptions.PASSWORD_PURPOSE`
(`VaultTlsOptions.protectPassword`), and decrypted only while the store is read. A PKCS#12 store the
password doesn't protect - one with no MAC, or with a private key in the clear - is refused. The secret cache
and the pipeline writer take the same `VaultTlsOptions` through their own `tls` option.

Whoever can change one of those files decides which server is trusted, or who your application is. So
every file `VaultTlsOptions` names is read through its `fileReader`, and refused with
`IllegalArgumentException` when none is set. `TrustedFile` (artifact `hkdfguard-securefile`, Java 25)
reads a file only if nobody but administrators and the principals you trust can change it:

```java
var tls = VaultTlsOptions.builder()
        .serverCertificateFile(Path.of("/etc/myapp/vault-ca.pem"))
        .fileReader((path, maxBytes) -> TrustedFile.readAsync(path, KeyFileTrust.ADMINISTRATORS_ONLY, maxBytes).join())
        .build();
```

`VaultFileReader.unchecked()` reads any file, up to 1 MiB, without checking who can change it: use it
only where something else protects the files. Certificates given as PEM bytes need no reader.

> **Security:** The address must be `https`, because every request carries a token. Plain `http`
> is refused unless you ask for it: `allowLoopbackHttp` accepts it to a loopback IP address
> (`127.0.0.1` or `[::1]`, for a local Vault Agent or dev server), and `allowUnencryptedHttp`
> accepts it anywhere. A name is never treated as loopback, `localhost` included, since the hosts
> file and resolver decide where it leads. Neither option can be set from the environment.

## 3. Authenticate

Log in with any auth method. The `auth()` methods are generated, one per endpoint. The token in the
response is protected as the response is read, so it never becomes a `String`. Hand it straight to
the client:

```java
import io.github.runsecure.hkdfguard.integration.hashicorpvault.schema.AppRoleLoginRequest;

var login = vault.auth().appRoleLoginAsync(new AppRoleLoginRequest()
        .setRoleId(roleId)
        .setSecretId(secretId)).join();
vault.setToken(login.auth().clientToken());
```

For a token you already hold, `vault.setToken(token)` protects it and keeps only the protected form.
It takes any `CharSequence`: pass `CharBuffer.wrap(chars)` to keep the token out of `String`, and
clear the array afterwards. To log in, renew and replace tokens on your own schedule, implement
`VaultTokenProvider`; the client asks it for a protected token on every request.

### Keep the token current as the ring rotates

A protected token is encrypted under the ring's key of the moment. A ring with ephemeral keys
retires each key (about 48 hours after it was made, by default), and a token still under it stops
decrypting: every request then fails with `IllegalStateException`. The client has no ring, so give
the token yours:

```java
VaultClientOptions.fromEnvironment(tokenProtector, keyRing);        // VAULT_TOKEN
StaticVaultToken.protect(tokenProtector, keyRing, token);           // a token you hold
vault.setToken(login.auth().clientToken().keepCurrent(tokenProtector, keyRing)); // a login's
```

Each has the token encrypted again under every new key, before the old one can retire.
`HashiCorpVaultSecretCacheImpl` does this itself for a `StaticVaultToken`. Your own
`VaultTokenProvider` must protect its token again as the ring rotates, or on each request.

These are the same token types `HashiCorpVaultSecretCacheImpl` takes. A protected token only works
for the protector it was protected with, though, and the cache's purpose
(`HashiCorpVaultSecretCacheImpl.TOKEN_PURPOSE`) isn't the client's, so protect a token separately
for each. The pipeline writer (`HashiCorpVaultSecretPipelineWriterImpl`) takes a
`VaultTokenSource` instead, because it runs where there is no key ring.

## 4. Call Vault

The generated methods are grouped as vault-client-go groups them. Only a subset of Vault's API is
generated: the endpoints listed in `generator.json`.

| Group | What it has |
|---|---|
| `vault.auth()` | Every auth method's login (`appRoleLoginAsync`, `kubernetesLoginAsync`, `awsLoginAsync`, `certLoginAsync`, `jwtLoginAsync`, ...), the JWT/OIDC browser flow and Okta push verification, and creating, looking up, renewing and revoking tokens |
| `vault.secrets()` | The KV version 2 and 1 engines, cubbyhole, and the whole transit engine (encrypt, decrypt, rewrap, data keys, sign, verify, HMAC, random bytes, and creating, rotating, configuring and trimming keys) |
| `vault.system()` | Health, seal status, leader status, the list of mounts, and wrapping (wrap, unwrap, rewrap, lookup) |

Configuring auth methods and other secrets engines, policies, identity and the rest of `sys/` aren't
generated: use the generic methods below, or add them to `generator.json` and regenerate. Each
generated method is named after the endpoint's operation ID (`kv-v2-read` is `kvV2ReadAsync`). It
takes the path's parameters, a typed request body and the query parameters, with an overload that
also takes `VaultRequestOptions`. It returns a `CompletableFuture` of a `VaultResponse` whose data is
a typed model from the `schema` package, or a `Map<String, JsonValue>` where Vault's spec doesn't
type the response.

```java
import io.github.runsecure.hkdfguard.integration.hashicorpvault.VaultRequestOptions;
import io.github.runsecure.hkdfguard.integration.hashicorpvault.schema.KvV2WriteRequest;
import java.util.Map;

// The engine's default mount is "kv-v2"; a dev server mounts KV version 2 at "secret".
var kv = VaultRequestOptions.builder().mountPath("secret").build();

vault.secrets().kvV2WriteAsync("myapp/config", new KvV2WriteRequest()
        .setData(Map.of("feature", "on")), kv).join();

var config = vault.secrets().kvV2ReadAsync("myapp/config", kv).join();
var feature = config.data().getData().get("feature").asString();

var mounts = vault.system().mountsListSecretsEnginesAsync().join();
```

The generic methods reach any path, typed or not:

```java
var raw = vault.readAsync("sys/mounts").join();
vault.writeAsync("secret/data/myapp/flags", Map.of("data", Map.of("beta", true))).join();
var keys = vault.listAsync("secret/metadata/myapp").join();
vault.deleteAsync("secret/metadata/myapp/flags").join();
```

A request body is written as JSON from a `Map`, `List`, `String`, `char[]`, number, boolean, model
or `JsonValue`. A `char[]` is written without becoming a `String`, and the body is held in an array
that is zeroed once the request is done. `writeFromBytesAsync` and `writeFromStreamAsync` send a
body you've already encoded. `readRawAsync` returns Vault's response unparsed, as a
`VaultRawResponse` whose body you read and close.

`VaultRequestOptions` sets things for one request: another token, a namespace, extra headers or
query parameters, MFA credentials, response wrapping, callbacks, or a forwarding mode. The client's
own `set...` methods set them for every later request, and a request's settings win over the
client's. A request callback is handed the request's `HttpRequest.Builder` before the token is
added; a response callback gets the request without its token, the status and the headers.

Every request runs on a virtual thread of its own and returns at once. Cancelling the returned
future abandons the request.

### Wrap and unwrap a response

```java
import io.github.runsecure.hkdfguard.integration.hashicorpvault.schema.KvV2ReadResponse;
import java.time.Duration;

var wrapped = vault.secrets().kvV2ReadAsync("myapp/config",
        kv.toBuilder().responseWrappingTtl(Duration.ofMinutes(5)).build()).join();
var unwrapped = vault.unwrapAsync(wrapped.wrapInfo().token(), KvV2ReadResponse::fromJson).join();
```

The wrapping token is protected by this client's protector. A process with a different key ring
can't use it as it is.

### Handle errors

The future fails with `VaultResponseException` when Vault refuses a request, carrying Vault's
status and error messages, and with `VaultRedirectException` for a redirect the client won't
follow. Both extend `VaultRequestException`, which the cache and the pipeline writer fail with
too. A request that gets no answer fails with the `IOException` `java.net.http` threw. One that
outlives `requestTimeout` (60 seconds by default) fails with `TimeoutException`. An answer that
isn't the JSON expected fails with `VaultJsonException`.

When the body of a refusal isn't Vault's error list, the message gives only its length while
sensitive logging is off. With it on, a JSON body is shown with every value replaced by
`REDACTED`, and any other body (a proxy's page) by its first 256 characters. `rawResponseBytes()`
has the whole body, except for a Vault response carrying `data`, `auth` or `wrap_info`: a refused
transit batch answers with one whose `batch_results` hold the plaintexts of the items that
succeeded, so it isn't kept.

```java
try {
    vault.secrets().kvV2ReadAsync("myapp/missing", kv).join();
} catch (CompletionException e) {
    if (!VaultClient.isErrorStatus(e, 404))
        throw e;
    // No such secret.
}
```

## How it differs from vault-client-go

| | vault-client-go | `VaultClient` |
|---|---|---|
| Tokens | Plain strings (`SetToken(string)`) | Protected by the token protector; decrypted only into the request's header |
| Login and wrapping tokens in responses | Strings | Protected as they're read (`StaticVaultToken`) |
| A token lookup's `data.id` (the token itself) | A string | Left out unread: it's the token the caller already holds |
| 3xx not followed (303, 304, 308, or any with redirects off) | Success | `VaultResponseException` (or `VaultRedirectException`) |
| Response body size | Unlimited | At most 32 MiB (`MAX_RESPONSE_LENGTH`) |
| Address | Any scheme | `https`; `http` to a loopback IP address needs `allowLoopbackHttp`, and any other `http` needs `allowUnencryptedHttp` |
| A `.` or `..` segment in a typed method's path parameter or mount path | Sent | `IllegalArgumentException`: a server or proxy that resolves it would send the request to another path |
| Values in one response's JSON | Unlimited | At most 1,000,000 (`JsonValue.MAX_VALUES`); more is a `VaultJsonException` |
| `serverName` (`VAULT_TLS_SERVER_NAME`) | Replaces the name checked | The same, and the JDK still applies its TLS algorithm constraints and reads a stapled OCSP response |
| Unix domain sockets | Yes | No: `java.net.http` can't connect to one |
| Redirects | Follows one, never `https` to `http` | Refused (`VaultRedirectException`) unless `followRedirects` is set; then one, never `https` to `http`, and only to the address's own origin or one `redirectOrigins` lists (the cluster's other nodes, for raft calls a standby redirects) |
| Address with a path | Path dropped | Kept as a prefix, for Vault behind a reverse proxy |
| Free-form values | `map[string]interface{}` | `Map<String, Object>` sent, `Map<String, JsonValue>` returned |
| Optional fields | Zero values left out (`omitempty`) | Boxed and nullable; null left out, so `false` and `0` can be sent |
| Response fields Vault types differently from its spec | Decoding fails | A number where the spec says string is read as its text |
| Rate limiting | `rate.Limiter` | `VaultRateLimiter`, the same token bucket |
| Retries, MFA, namespaces, replication, callbacks, TLS | Yes | Yes, as vault-client-go - except that a POST, PUT or PATCH that failed without an answer is resent only if it never connected |
| Generic paths (`readAsync`, `writeAsync`, ...) | Sent as given | `.` and `..` segments, `?`, `#`, `%`, backslashes, spaces and control characters refused (`IllegalArgumentException`) |
| Client certificate key | Read into strings | Parsed as bytes, zeroed once the key is made; a `clientCertificateKeyPem` stays in the options for their life, so prefer `clientCertificateKeyFile` |
| Every request | | Sends `X-Vault-Request: true`, as the `vault` CLI does |
| Typed endpoints | All 907 | The 103 `generator.json` names: logins and tokens, KV, cubbyhole, transit, and a few of `sys/` |

Four things the generated methods do for you, each of which the .NET client does not (yet):

- **Credentials in a request are `char[]`.** A request model holds what a login proves itself with
  (`signature`, `totp`, AWS's `nonce` and the like), any member of any request named `password`,
  `secret_id`, `jwt` or `token`, an OIDC callback's `code`, a new token's chosen `id`, transit's
  `plaintext` and a transit key's restore `backup` as `char[]`. The generator's tests fail if a
  request member with one of those four names is ever generated as a `String`. The model
  keeps your array, not a copy, and writes it straight into the request body, which is zeroed once
  sent - so the secret never becomes a `String` here. Zero your array after the call. Each such
  member also has a `String` setter, for a secret that is a `String` already.
- **No segment of a secrets engine's mount path can be `sys`, `auth` or `identity`.** Those are
  Vault's own APIs, and a KV read with the mount path `sys` would read Vault's configuration. On
  Vault Enterprise and HCP Vault a namespace is a path prefix, so `admin/sys` is namespace
  `admin`'s `sys` API, and is refused too. The call throws `IllegalArgumentException`. If an engine
  really is mounted at such a path, such as `team/sys`, set
  `VaultRequestOptions.builder().allowReservedMountSegments(true)` on that request; the first
  segment is refused regardless. The secret cache and pipeline writer apply the same check to
  their `mountPath`, with the same `allowReservedMountSegments` option. An auth method's mount path
  goes under `/v1/auth/` and is not restricted.
- **No segment of a KV version 1 path can be `sys`, `auth` or `identity` either.** It goes straight
  after the mount path, and Vault decodes the escaped `/` in it: if the mount path `admin` is really
  a namespace, the path `sys/policies/acl/x` reaches namespace `admin`'s `sys` API, and
  `team/sys/policies/acl/x` that of a namespace inside it. The `kvV1*`
  methods and a secret cache lookup throw `IllegalArgumentException`, without a request, and the
  pipeline writer refuses it when constructed. `allowReservedMountSegments`
  allows such a path too, for a KV version 1 engine whose secrets really are named that way.
- **Mount paths are still trusted configuration.** The checks keep a mount path, and a KV
  version 1 path after it, from reaching Vault's own APIs, not from sending one engine's method to
  another engine: a KV read against a `database` mount is a request the token's policy decides on.
  Don't take a mount path from untrusted input.
- **An empty path parameter is refused** with `IllegalArgumentException`: an empty key name would
  turn reading a key into listing every key. The one exception is the folder a list method lists,
  where `""` is the engine's root.
- **An exception's `requestUri()` shows no query values** other than `list` and `version`; every
  other value reads `REDACTED`. An OIDC callback's `code` and `state` travel in the query, and an
  exception is logged far more widely than a request is.

A response's JSON number, or a string read as one, may be at most 1,000 characters long
(`JsonValue.MAX_NUMBER_LENGTH`); a longer one fails with `VaultJsonException`.

Unlike the .NET client, a token's header value is one `String` per request that can't be zeroed:
`java.net.http` takes a header's value only as a `String`. It is made for that request alone and
referenced by nothing once the request has been sent.

## Regenerate from a newer spec, or for other endpoints

The `src/generated/java` folder of `hkdfguard-integration-hashicorpvault` is produced by
`tools/hkdfguard-integration-hashicorpvault-generator` from the module's `openapi.json`, which is
vault-client-go's spec (Vault API 1.15.0) and the same file the .NET library is generated from. As
in vault-client-go, operations whose ID ends in `2`, `3` or `4` (alternative paths to the same
endpoint) or starts with `enterprise-stub` are left out, along with their schemas.

`generator.json`, beside the spec, narrows that to the endpoints HkdfGuard needs. Its `include`
list holds regular expressions matched against operation names in PascalCase, as .NET names its
methods, without `Async` (`"^KvV2"`, `"^AppRoleLogin$"`). Only the operations they match are
generated, with only the schemas those operations use. Each expression must match at least one
operation, so a typo, or an endpoint a newer spec has dropped, stops the generator instead of
quietly generating less. To generate another endpoint, add a pattern and regenerate. To generate
everything vault-client-go does, delete the file.

To update:

1. Replace `openapi.json` with the newer spec. The simplest source is vault-client-go's own
   `openapi.json`. A spec read from your own Vault must use generic mount paths
   (`{kv_v2_mount_path}` and so on), as vault-client-go's does: the generator turns those into
   `VaultRequestOptions.mountPath()` and needs a default for each. Then record the new file's
   SHA-256 (`shasum -a 256 hkdfguard-integration-hashicorpvault/openapi.json`) as `SPEC_SHA256` in
   the generator's `VaultClientGeneratorTest`: `theSpec_IsTheRecordedOne` fails until the recorded
   hash is the file's, so the spec never changes without the change being seen.
2. From `hkdfguard-java`, run the generator with the JDK's source launcher. It needs no build and
   has no dependencies:

   ```bash
   java tools/hkdfguard-integration-hashicorpvault-generator/src/main/java/io/github/runsecure/hkdfguard/integration/hashicorpvault/generator/GeneratorCommand.java
   ```

   It reads `generator.json` beside the spec (or the file `--settings` names), rewrites only the
   files that changed, and deletes those no longer produced. `--spec` and `--output` choose other
   files.
3. Build and test. The generator's test `theGeneratedCode_IsWhatTheSpecGenerates` fails whenever the
   checked-in code isn't what the spec and `generator.json` generate, so a hand edit to
   `src/generated/java` doesn't survive. `theGeneratedApi_IsTheSubsetGeneratorJsonNames` pins the
   subset itself; update it when you change `generator.json` on purpose.

Keep the .NET library's `openapi.json` and `generator.json` the same as these, so the two clients
keep the same endpoints and models.

If the generator meets something it doesn't handle, such as an inline object with its own
properties or a header parameter, it stops with an `IllegalArgumentException` naming the operation
or schema. Extend `VaultClientGenerator` rather than editing its output.

## Run the integration tests

`VaultClientIntegrationTest` writes, reads and deletes secrets under `secret/hkdfguard-client-test/`
on a Vault dev server, wraps and unwraps a response, and creates and revokes a token. It runs only
when `HKDFGUARD_TEST_VAULT_TOKEN` is set and `HKDFGUARD_TEST_VAULT_ADDR` is a loopback IP address
(`127.0.0.1`, not `localhost`).
Otherwise it's reported as skipped.

```bash
docker run --rm -d --name vault-dev -p 8200:8200 hashicorp/vault server -dev -dev-root-token-id=dev-root
HKDFGUARD_TEST_VAULT_ADDR=http://127.0.0.1:8200 HKDFGUARD_TEST_VAULT_TOKEN=dev-root \
  ./mvnw test -pl hkdfguard-integration-hashicorpvault -Dtest=VaultClientIntegrationTest
```
