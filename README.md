# hkdfguard-java

HkdfGuard data and secret protection for Java - the Java port of
[hkdfguard-dotnet](https://github.com/runsecure/hkdfguard-dotnet). Application code encrypts and
decrypts through a `KeyRing`, with versioned keys, AES-256-GCM or ChaCha20-Poly1305, and
purpose-scoped Additional Authenticated Data (AAD). On a host, the keys are held, and every
encryption and decryption under them is done, by the native HkdfGuard library, under a key
encryption key (KEK) the platform protects: TPM2 on Linux, the Secure Enclave on macOS, the
Platform Crypto Provider (TPM) on Windows. Values encrypted by either port decrypt with the other:
the value format, AAD rules, algorithms, span and metric names, and log event ids are the same.

Requires **Java 21** or later (the previous LTS) for every module except `hkdfguard-platform`,
`hkdfguard-native-interop`, `hkdfguard-native`, `hkdfguard-securefile`,
`hkdfguard-cache-filepersecret`, `hkdfguard-cache-jsonsecretsfile`,
`hkdfguard-options-certificate` and the five `hkdfguard-pipeline` modules, which require
**Java 25** (the current LTS). Native library calls and the file checks use the Java FFM API, which
is final only from Java 22 - hence those modules' higher minimum. On Java 21, use the managed crypto
provider (`hkdfguard-cryptoprovider-managed`) with ephemeral keys. Managed keys encrypt through the
JDK's own JCE (`AES/GCM/NoPadding` and `ChaCha20-Poly1305`), and need two of the JDK's providers by
name: `SunJCE`, for both ciphers and the ChaCha20-Poly1305 key derivation, and `SUN`, for random
numbers. Another provider placed before them, such as BouncyCastle, is never handed a key or used
instead, so a Java runtime with either removed, as some FIPS configurations have, can't use managed
keys or the pipeline's protector: without `SunJCE` they fail with an `UnsupportedOperationException`
that names it, and without `SUN` with an `ExceptionInInitializerError` caused by one. Key files and
native ephemeral keys, whose encryption the native library does, need neither. Telemetry is the OpenTelemetry
API; logging is SLF4J. Building the library needs JDK 25; CI also runs the Java 21 modules' tests on a
Java 21 runtime. Hosts need the native library **0.9.4 or later**: see
[Upgrading from 0.9.2](#upgrading-from-092).

## Key concepts

- **On a host, the DEK never enters the JVM.** A data encryption key (DEK) lives in a key file,
  wrapped under the KEK the native library holds for a service. The library opens the key file,
  reveals the DEK into its own protected memory, and does every encrypt and decrypt there
  (`NativeCryptoProvider`, in `hkdfguard-native`). Java hands it the key file's path, the plaintext
  and the value; it never sees the DEK and never opens a key file itself. A DEK is in Java's memory
  in only two places: a deployment pipeline, which generates it (`PipelineDataProtectorImpl`), and
  a managed ephemeral key (below).
- **Identified by service name.** The native library finds a KEK by its service name, not by any
  secret this library holds. `KeyRingBuilder.withServiceName` carries it, and it is required
  whenever the ring has a key file or a native ephemeral key.
- **The native library runs each key's session, under the machine's policy.** A key file's DEK
  stays in a native session between calls. The library re-reads the key file and reveals the DEK
  again every `refresh_seconds` (60 by default), so a revoked KEK, a removed key file or a
  tightened policy stops a running process within a few intervals: after `max_refresh_failures`
  (3) failed refreshes in a row the library wipes the key, and every `encrypt` and `decrypt` throws
  `CryptographicException` ("Key access is suspended") until a refresh succeeds, with no restart.
  An idle session is wiped after `idle_seconds` (900) and reopened by the next call. These
  settings, and fail-open, are in the native policy's `[session]` table, owned by an
  administrator; application code can't change or weaken them. `buildAsync` opens every key with
  a throwaway encrypt, so a missing, untrusted or unusable key file fails at startup, not at the
  first `encrypt`.
- **One DEK, one algorithm.** Each key is AES-256-GCM (the default) or ChaCha20-Poly1305, fixed
  when the ring is built: `withAlgorithm` sets the ring's default, and `withKeyFile` and
  `withEphemeralKey` can override it per key. Values are `enc::v{version}::{base64}` either way,
  and nothing in a value or a key file says which algorithm made it: the key version decides. So
  **every consumer of a key file configures the algorithm that came with it** - the pipeline
  delivers the two together (see [Deliver a DEK](docs/how-to/deliver-a-dek.md)). A key configured
  with the wrong algorithm never yields wrong plaintext: every value fails with an
  `AuthenticationTagMismatchException` that names the key version and the algorithm configured.
- **Three kinds of key, two lifetimes.**
  - *Key files* exist so the application can **decrypt** what its pipeline wrote. Each deployment
    gets a fresh random DEK: the pipeline generates it, protects that deployment's configuration
    with it, and delivers it to the host, where `hkdfguard wrap` turns it into a key file. Keys are
    never rotated in place, so release cadence is rotation cadence. How old a DEK may get is the
    native policy's `[payloads]` limits (see [Key rotation](#key-rotation)).
  - *Ephemeral keys* (`withEphemeralKey`, registered at a higher version so they become the
    current version) are what the running process **encrypts** with - caches and other
    in-process values. They are gone at the next restart, deliberately, and so is everything
    encrypted under them: **never persist runtime ciphertext.** `withEphemeralKeyStorage` chooses
    the kind for the whole ring:
    - *Managed* (`EphemeralKeyStorage.MANAGED`, the default): a random DEK in the JVM's memory,
      with no KEK. It works where no native library is installed. **Unlike a key file's DEK, it is
      protected only by the process's memory**; use native ephemeral keys where that matters.
    - *Native* (`EphemeralKeyStorage.NATIVE`): the native library generates the DEK, wraps it under
      the service's KEK and runs a session for it exactly as for a key file. The ring holds only
      the wrapped payload, in memory, and the DEK never reaches Java. Closing the key (when
      retention retires it, or the ring closes) wipes its native session at once. A copy of the
      payload - from a memory dump, say - still opens for as long as the KEK exists, so a service
      whose keys must not outlive the process at all should use a KEK from the native library's
      ephemeral provider.
- **Purpose-scoped protectors.** A `DataProtector` binds a name (its purpose) to every operation as
  AAD, so a value protected for one purpose never decrypts under another, even under the same key.

## Modules

| Artifact (`io.github.runsecure`)      | .NET assembly                        | Contents |
|---------------------------------------|--------------------------------------|----------|
| `hkdfguard-diagnostics`               | HkdfGuard.Diagnostics                | `HkdfGuardTelemetry`, span/attribute/event/metric names, `HkdfGuardLog` |
| `hkdfguard-abstractions`              | HkdfGuard.Abstractions               | `CryptoProvider`, `CryptoProviderFactory`, `KeyRing`, `DataProtector`, `PipelineDataProtector`, `PipelineValueEncryptor`, `SecretPipelineWriter`, ... ; `ProtectedCacheBase`, `ServiceNames`, `ProtectedConfigurationPurpose` |
| `hkdfguard-cryptoprovider-managed`    | HkdfGuard.CryptoProvider.Managed     | Keys held in the JVM, encrypted through the JDK's JCE: `ManagedCryptoProviderFactory` (managed ephemeral keys only; it can't open key files) and `PipelineDataProtectorImpl`, the pipeline's protector over a DEK it generates. AES-256-GCM and ChaCha20-Poly1305 |
| `hkdfguard-cryptoprovider-pipelineagent` | HkdfGuard.CryptoProvider.PipelineAgent | `PipelineAgent`, for a pipeline on Linux whose DEK never enters the JVM: it drives the native library's `hkdfguard-pipeline` tool (0.9.5 or later), whose agent process generates the DEK in locked memory, encrypts each value (`encrypt`, as a `PipelineValueEncryptor`) and seals the DEK to each host pinned in `hosts.toml` (`exportSealed`). Loads no native library, and runs on Java 21 |
| `hkdfguard-remote-common`             | -                                    | Internal: the strict JSON reader `hkdfguard-cache`, the HashiCorp Vault modules and the pipeline writers take secrets out of response bodies with, and `hkdfguard-cryptoprovider-pipelineagent` reads the tool's manifest with. Not an API for applications |
| `hkdfguard-integration-hashicorpvault` | HkdfGuard.Integration.HashiCorpVault | `VaultClient`, a port of vault-client-go generated from Vault's OpenAPI spec for the endpoints HkdfGuard needs (logins and tokens, KV, cubbyhole, transit, a few of `sys/`), holding tokens only protected by a key ring; and what the two HashiCorp Vault modules share: `VaultTokenProvider`, `StaticVaultToken`, `VaultTokenSource`, `StaticVaultTokenSource`, `VaultRequestException`, `VaultHttp` |
| `hkdfguard-platform`                  | -                                    | Internal: the OS calls and path checks `hkdfguard-native-interop` and `hkdfguard-securefile` share - Windows security descriptors and SIDs, Linux and macOS file status, the symbolic-link-following path walk (Java 25+). Not an API for applications |
| `hkdfguard-native-interop`            | HkdfGuard.Native.Interop             | Loads and verifies the native library (0.9.4 or later) and binds its C API: `HkdfGuardNative` (the calls, and `getCapabilities()`, what the installed library supports), `NativeCapability`, `NativeStatus`, `NativeProcessHardening` (Java 25+) |
| `hkdfguard-native`                    | HkdfGuard.Native                     | `NativeCryptoProviderFactory`: key files and native ephemeral keys, opened in the native library, which does every encryption and decryption under them (managed ephemeral keys come from `hkdfguard-cryptoprovider-managed`); `NativeSecretSource`: certificate passwords written by `hkdfguard protect`, Linux only (see [Certificate passwords](#certificate-passwords)) (Java 25+) |
| `hkdfguard-securefile`                | HkdfGuard.SecureFile                 | `KeyFileTrust`: who besides administrators may have written a file; `TrustedFile`: location checks for any file Java reads itself (a secret's, a certificate), with a caller-given size limit. Key files are read only by the native library (Java 25+) |
| `hkdfguard-dataencryptionkey`         | HkdfGuard.DataEncryptionKey          | `KeyRingImpl`, `KeyRingBuilder`, `DataEncryptionKeyImpl`, `DefaultFormatProviderImpl` |
| `hkdfguard-cache`                     | HkdfGuard.Cache                      | `ProtectedCacheImpl`, `ProtectedCacheCollectionImpl`; `RemoteSecretCache`, `SecretValueSink`, `SecretJsonBody`: the shared base of the secret-store caches below |
| `hkdfguard-cache-awssecretsmanager`   | HkdfGuard.Cache.AwsSecretsManager    | `AwsSecretsManagerSecretCacheImpl` over AWS Secrets Manager, through the AWS SDK for Java 2.x |
| `hkdfguard-cache-azurekeyvault`       | HkdfGuard.Cache.AzureKeyVault        | `AzureKeyVaultSecretCacheImpl` over one Azure Key Vault's secrets, through the Azure SDK for Java |
| `hkdfguard-cache-googlesecretmanager` | HkdfGuard.Cache.GoogleSecretManager  | `GoogleSecretManagerSecretCacheImpl` over one Google Cloud project's Secret Manager |
| `hkdfguard-cache-hashicorpvault`      | HkdfGuard.Cache.HashiCorpVault       | `HashiCorpVaultSecretCacheImpl` over one HashiCorp Vault KV secrets engine, through `java.net.http`, with a `VaultTokenProvider` |
| `hkdfguard-cache-filepersecret`       | HkdfGuard.Cache (`FilePerSecretCache`) | `FilePerSecretCacheImpl` over a local folder of one already-encrypted file per secret, each read through `TrustedFile` on its first lookup and cached still encrypted, as the file holds it; each value bound to its file name through `ProtectedConfigurationPurpose`, and names that can't be a file name inside the folder reported missing. A module of its own because `TrustedFile` needs Java 25 and `hkdfguard-cache` targets 21 (Java 25+) |
| `hkdfguard-cache-jsonsecretsfile`     | HkdfGuard.Cache.JsonSecretsFile      | `JsonSecretsFileReadOnlyCacheImpl` over one JSON file holding every secret, as `SecretPipelineWriter.writeJsonSecrets` writes it: a single object mapping each secret's name to its already-encrypted value. The whole file is read through `TrustedFile` on the first lookup, every value authenticated under its name (any failure refuses the whole file, which is read again next time), and the values kept still encrypted; names match ignoring ASCII case, and follow `FilePerSecretCacheImpl`'s name rule (see [Reading secrets from one JSON file](#reading-secrets-from-one-json-file)) (Java 25+) |
| `hkdfguard-pipeline`                  | HkdfGuard.Pipeline                   | `SecretPipelineWriterBase`, the shared base of the secret stores' `SecretPipelineWriter`s: takes a fixed list of secret names - `name` or `name#key` - and a `PipelineValueEncryptor` (every `PipelineDataProtector` is one), reads each secret once however many of its keys are listed, encrypts every value at once bound to its file name (`/` and `#` become `__`; a name is refused if it holds `__`, has `_` beside `/` or `#`, has an empty part, or has `/` or `#` in its key, so a file name comes from only one secret name - see [Name the secrets](#name-the-secrets)), keeps only the encrypted values, and writes them as one file per secret, the layout `FilePerSecretCacheImpl` reads (replacing a file already there, or with `writeProtectedSecretFiles(folder, false)` refusing to, for a folder runs share), or as one JSON file of them all (`writeJsonSecrets`), the file `JsonSecretsFileReadOnlyCacheImpl` reads - each also to a stream, as a PAX tar archive of the files or as the JSON, for a remote command's stdin such as `ssh -T host sudo -n tar -x …`; no key ring is involved - a store's writer supplies only `readSecret` (and `readSecretAsync` for an asynchronous client). A value that isn't UTF-8 text is refused, since the protector encrypts text. Never depends on the runtime caches, only on `FilePerSecretCacheImpl`'s file-name rule, which is why it needs Java 25 (see [Writing secret files in a provisioning pipeline](#writing-secret-files-in-a-provisioning-pipeline)) (Java 25+) |
| `hkdfguard-pipeline-awssecretsmanager` | HkdfGuard.Pipeline.AwsSecretsManager | `AwsSecretsManagerSecretPipelineWriterImpl`: `name` for the whole SecretString or `name#key` for a member of a key/value secret, read with `GetSecretValue` through the application's `SecretsManagerAsyncClient`, whose per-request plugin hands the response body to the writer and the SDK an empty object; a SecretBinary is refused (Java 25+) |
| `hkdfguard-pipeline-azurekeyvault`    | HkdfGuard.Pipeline.AzureKeyVault     | `AzureKeyVaultSecretPipelineWriterImpl`: `name` for a secret's whole value or `name#key` for a member of a JSON object value, read with Get Secret through the writer's own `SecretClient`, whose pipeline policy hands the response body to the writer and `SecretClient` an empty object (Java 25+) |
| `hkdfguard-pipeline-googlesecretmanager` | HkdfGuard.Pipeline.GoogleSecretManager | `GoogleSecretManagerSecretPipelineWriterImpl`: `id` for the latest version's whole payload or `id#key` for a member of a JSON object payload, read with AccessSecretVersion; each payload checked against its CRC32C and the secret it names, encrypted straight from the parsed bytes and zeroed, as is gRPC's receive buffer (Java 25+) |
| `hkdfguard-pipeline-hashicorpvault`   | HkdfGuard.Pipeline.HashiCorpVault    | `HashiCorpVaultSecretPipelineWriterImpl` over one HashiCorp Vault KV engine, version 1 or 2, through `java.net.http`: `path` or `path#key`, a name without a key reading `HashiCorpVaultPipelineOptions.defaultKey`; the token comes from a `VaultTokenSource`, in plaintext zeroed once sent, so no key ring is needed (Java 25+) |
| `hkdfguard-options`                   | HkdfGuard.Options                    | `HkdfGuardOptions`, `KeyFileOptions` (a version, a path and an optional algorithm), `OptionsValidationException` |
| `hkdfguard-options-certificate`       | HkdfGuard.Options.Certificate        | `CertificateOptions` (with `CertificateStoreOptions`, `LinuxOpenSslProviderOptions`, `CertificateFileOptions`), `CertificateOptionsValidator`, `CertificateOptionsLoader` (`load`/`loadAsync`), `LoadedCertificate`, `CertificateOptionsValidationException`: where one certificate and its private key are opened from - the Windows store or the macOS keychain through the JDK's `KeyStore`, chosen by subject or thumbprint, or a password-protected PKCS#12 or PEM file whose password comes from a `ProtectedReadOnlyCache`; files are read through `TrustedFile` (see [Loading a certificate](#loading-a-certificate)) (Java 25+) |
| `hkdfguard-integration-configurationresolver` | HkdfGuard.Integration.ConfigurationResolver (and the parts of ConfigurationResolver it uses) | `ProtectedCacheValueProvider`: a value provider over any `ProtectedReadOnlyCache`, so `${name}` items in a template resolve from the protected caches, each value decrypted into a scratch array copied into the resolver's buffer and zeroed, never a string; `ResolvingProtectedCacheCollection`: a cache collection whose values may be templates, resolved on first lookup, then cached encrypted until invalidated or the ring retires the key it is under. Ported alongside them: `ConfigurationItemResolver`, `ConfigurationItemReaderImpl`, `DefaultToken`, `ValueProviderBase`, `CompositeValueProvider`, `ConfigurationResolverBuilderImpl` (see [docs/how-to/resolve-configuration-templates.md](docs/how-to/resolve-configuration-templates.md)) |
| `hkdfguard-spring-boot-starter`       | HkdfGuard.DependencyInjection, HkdfGuard.EncryptedConfiguration | Spring Boot 4 auto-configuration of the key ring, `ProtectedEnvironment`, and an Actuator health indicator |

The build has two more modules, never published. `tools/hkdfguard-integration-hashicorpvault-generator`
generates `hkdfguard-integration-hashicorpvault`'s typed API from Vault's OpenAPI spec, and its tests
fail whenever the checked-in code isn't what the spec generates (see
[docs/how-to/use-hashicorp-vault-client.md](docs/how-to/use-hashicorp-vault-client.md)). And
`hkdfguard-test-support`: `NativeTestEnvironment`, the helper the
native integration tests of several modules share (which provisioned service they use),
`NativeKeyFileDirectories` (where their key files go: beneath the native library's key file
roots), and `WindowsTempDirectory`, the folder the Windows file tests of hkdfguard-securefile
write to. It is test code only - a test-scope dependency of hkdfguard-native, hkdfguard-securefile,
hkdfguard-cache-filepersecret, hkdfguard-cache-jsonsecretsfile and hkdfguard-options-certificate,
compiled straight into hkdfguard-native-interop's tests (which it depends on) - and is never
published, signed or shipped in a release.

Naming: interfaces drop the .NET `I` prefix (`ICryptoProvider` -> `CryptoProvider`), and the classes
implementing them end in `Impl` (.NET's `AzureKeyVaultSecretCache` is `AzureKeyVaultSecretCacheImpl`,
and its `PipelineDataProtector` is `PipelineDataProtectorImpl`, since the interface already has
that name). Plain data classes and static helpers that implement no interface (`HkdfGuardOptions`,
`KeyFileOptions`, `KeyFileTrust`, `TrustedFile`), and the native module's classes
(`NativeCryptoProviderFactory`, `NativeSecretSource`), keep their .NET names.

## Example

```java
var ring = new KeyRingBuilder()
        .withServiceName("com.example.orders")
        .withCryptoProviderFactory(new NativeCryptoProviderFactory())
        .withKeyFile(3, "/etc/hkdfguard/keys/com.example.orders/v3.key") // AES-256-GCM, the ring's default
        .withEphemeralKey(100)                                            // what new values are encrypted under
        .buildAsync()
        .join();

var protector = ring.createProtector(ProtectedConfigurationPurpose.forKey("ConnectionStrings:Admin"));
var result = new char[protector.getMaxDecryptedLength(encrypted)];
int length = protector.decrypt(encrypted, result);
```

`NativeCryptoProviderFactory` (in `hkdfguard-native`) opens the key file in the native library; the
ephemeral key is managed unless the ring says `withEphemeralKeyStorage(EphemeralKeyStorage.NATIVE)`.
A key file written for ChaCha20-Poly1305 is registered with its algorithm:
`withKeyFile(3, path, AeadAlgorithm.CHACHA20_POLY1305)`, or `withAlgorithm(...)` for the ring's
default. Key files go in a folder per service beneath a key file root of the native policy (on
Linux `/etc/hkdfguard/keys` or `/var/lib/hkdfguard/keys` by default); a key file anywhere else fails
the build with an `AccessDeniedException` for status -40, `FILE_OUTSIDE_ROOTS`, unless the policy's
`[key_files] roots` lists its folder.

A protector's name is its AAD. Names starting `HkdfGuard.` are reserved for HkdfGuard's own AADs
(a protected cache's entries, the health probe, the native library's), apart from the purposes it
publishes for protectors: `ProtectedConfigurationPurpose` (and its bare `PREFIX`, the shared purpose
older configuration values were written under), `HkdfGuard.Integration.*` and `HkdfGuard.Cache.*`
(the Vault token and password purposes). `createProtector` refuses any other `HkdfGuard.` name.

## Differences from .NET, by design

- **Async** is `CompletableFuture`; there is no `CancellationToken` - cancel the future instead.
  Argument errors throw from the call itself; failures revealing a key complete the future
  exceptionally. A cache's `decryptAsync` reports every failure, a null name included, through its
  future. `InvalidDataException` for secrets is `InvalidSecretDataException`. Ephemeral key
  rotation runs on daemon background threads, and opening a native key on a virtual thread.
- **Disposal** is `close()` (blocking) and `closeAsync()`.
- **Spans** (`ReadOnlySpan<char>`/`Span<byte>`) become `CharSequence` for read-only text and
  `byte[]`/`char[]` for buffers. `TryGet...(out ...)` becomes `find...` returning `Optional`/`OptionalInt`.
- **Exceptions**: `ArgumentException` -> `IllegalArgumentException`, `ArgumentNullException` ->
  `NullPointerException`, `ObjectDisposedException`/`InvalidOperationException` ->
  `IllegalStateException`, `KeyNotFoundException` -> `NoSuchElementException`, `FormatException` ->
  `EncryptedFormatException`, `PlatformNotSupportedException` -> `UnsupportedOperationException`,
  and for files `FileNotFoundException` -> `NoSuchFileException`, `UnauthorizedAccessException` ->
  `AccessDeniedException`, `InvalidDataException` -> `InvalidKeyFileException`;
  `CryptographicException`, `AuthenticationTagMismatchException` and
  `EncryptionLimitReachedException` keep their names.
  One difference: `DataProtector.decrypt` reports a value whose key version the ring doesn't hold
  as an `AuthenticationTagMismatchException` with no cause, the same error a tampered value gets, and
  first does the work of one decryption under the current key, so whoever submits values can't learn
  which versions exist. `KeyRing.get` and the caches still throw `NoSuchElementException`.
- **Malformed text** (a `CharSequence` or `char[]` holding an unpaired surrogate) is refused with
  `IllegalArgumentException` rather than encrypted with U+FFFD in its place.
- **Logs and spans** carry an exception's type and stack trace but not its message while sensitive
  logging is off (the default): the logged exception is a `RedactedException` naming the type and
  its causes' types, and a span gets only `exception.type`. Messages can quote secret names, file
  paths and what a remote service answered. `setSensitiveLoggingEnabled(true)` on any
  `HkdfGuardTelemetry` component logs exceptions whole - except HashiCorp Vault's own error text,
  which is never logged or recorded: an exception that quotes it (`VaultRequestException` and its
  subclasses implement `RemoteErrorText`) is logged with its `redactedMessage()` - the status and
  the request - in its place. Exceptions thrown to your code are unchanged, apart from a native
  failed authentication (below). Azure Key Vault error bodies are read up to 64 KiB before
  `SecretClient` quotes them in its `HttpResponseException`.
  While sensitive logging is off, these leave out what they otherwise name: native key-state
  events (suspended, resumed, limits) and failed authentications name only the kind of key, not
  its file or service; an early ephemeral rotation gives its reason, not the provider's message;
  the unprotected-private-key warning omits the file; the Vault client's retry and redirect
  events omit request paths (a redirect names only its target's origin); a pipeline protector's
  wrong-version failure omits the versions; every tag mismatch from `DataProtector.decrypt` has the
  one fixed message and no cause; a Vault refusal whose body isn't Vault's error
  list (a proxy's page, say, or a refused transit batch, whose envelope holds the plaintexts of the
  items that succeeded) gives only the body's length - with sensitive logging on, a JSON body with
  every value replaced by `REDACTED`, another body's first 256 characters; and a Spring Boot startup that can't build the
  ring fails naming only the failure's types - Spring logs a failed startup whole - with a
  `RedactedException` as its cause. Names, paths, configuration values, certificate subjects and server text quoted in
  messages go through `LogText.quote`: cut to a fixed length (128 characters for a name; 1,024 for a
  file path, certificate subject or configuration value; Vault's error list, which `errors()`
  keeps whole, up to 2,048; the name in a sensitive-logging entry or span event, 1,024), with control, formatting,
  line-separator and invisible characters (non-ASCII spaces, combining marks, Hangul fillers)
  replaced by `?`, and so are `'`, `"` and `` ` ``, so quoted text can't close its quotes (a
  backslash is kept, for Windows paths, so escaping them wouldn't do). Combining marks are replaced
  even in scripts that need them: a Devanagari or Thai name, or one with decomposed (NFD) accents,
  shows partly as `?`. `VaultResponse.toString()` omits `data`, Vault's warnings, and its `auth` and
  `wrapInfo` (tokens, accessors, entity id), and `JsonValue.toString()` says only what kind of
  value it is - use `toJson()` for its text.
- **Memory hygiene**: the JVM has no pinned or stack allocation for arrays, so zeroing erases the
  live copy of a secret but not copies a compacting GC may have left. Where .NET says "pinned",
  Java means "zeroed on close". Key files' and native ephemeral keys' DEKs never reach the JVM, so
  this concerns plaintexts, decrypted secrets, and the DEKs of managed ephemeral keys and the
  pipeline. The JCE keeps its own copy of a managed key, in its `SecretKeySpec` and cipher state:
  closing a key zeroes the library's own array and drops the ciphers, but no supported JDK (21 or
  25) can destroy a `SecretKeySpec`, so the JDK's copies stay in the heap until the collector
  reuses that memory. Where that matters, use native ephemeral keys, whose DEKs never reach the JVM. Buffers passed to the native library
  are off-heap and zeroed before release. Process hardening, which blocks core dumps, debugger
  attachment and the JVM's attach and JDWP channels, is what keeps such copies out of reach.
- **Logging**: a null logger means the class's own SLF4J logger. .NET's Critical level is ERROR
  with the `CRITICAL` marker; the event id and name travel as the `event.id` and
  `event.name` key-values, the same keys as the other ports' (the id was `hkdfguard.event_id` before). The ids and
  names are .NET's, plus event 22, `BackgroundTaskTerminated` (11 before), which Python shares; and two of Java's own: event 20,
  `SensitiveLoggingChanged` - a warning whenever sensitive logging is turned on, information when
  it is turned off, since any code in the process can call `setSensitiveLoggingEnabled`; and event
  21, `UnprotectedPrivateKeyLoaded`, a warning each time a certificate's private key is read from
  a file without a password (`File.AllowUnprotectedPrivateKey`, for development only). Events 15-19 come
  from native keys: `NativeKeyAccessSuspended` (critical) and `NativeKeyAccessResumed` as the
  library suspends and resumes a key, `NativeEncryptionLimitReached`, `NativeKeyRotationRequired`
  (critical, a native key past the policy's `encrypt_max_age_seconds`) and `NativePayloadExpired`
  (critical, past `max_age_seconds`), each logged once per change of state. Event 14,
  `EphemeralKeyRotationStarted`, is logged when an early rotation starts (see
  [Key rotation](#key-rotation)).
- **Parsing `enc::v{version}::{base64}`** accepts only the text `format` writes: the version with
  no leading zeros, `-0` or `+`, and canonical base64 with no stray bits before its padding. Any
  other spelling is an `EncryptedFormatException`, so a value has one text.
- **Certificates**: Java has no X509Certificate2, so `CertificateOptionsLoader` returns a
  `LoadedCertificate`. The JDK's `KeyStore` opens fewer stores than .NET's X509Store, and no
  OpenSSL provider key: see [Loading a certificate](#loading-a-certificate) for what is refused.
- **Streams** are `OutputStream`s, written on a virtual thread of the call's own:
  `writeDekAsync`, `writeProtectedSecretFilesAsync` and `writeJsonSecretsAsync` return a
  `CompletableFuture`, and cancelling it interrupts the write (a process's stdin ignores interrupts,
  so a write blocked there finishes first). The JDK has no tar writer, so the PAX archive is written
  by `hkdfguard-pipeline` itself, in .NET's TarWriter layout.
- **Telemetry** goes to `GlobalOpenTelemetry` (read without latching a no-op), or to the instance
  given to `HkdfGuardTelemetry.setOpenTelemetry`.

## Encryption budget

With random 96-bit nonces, NIST SP 800-38D caps one AES-GCM key at 2^32 encryptions, and the same
nonce rule applies to ChaCha20-Poly1305. Every key counts its own encryptions, and refuses to
encrypt past 2^31 - half the limit, because a per-process count can't see other instances sharing
a key - with `EncryptionLimitReachedException`. Decryption is never limited. A managed key counts
in `EncryptionBudget` and logs event 10 (`EncryptionBudgetWarning`) at 2^28; a native key is
counted by the library, which writes its own audit event at 2^28.

That count is kept per process, by design. It is exact for the key an application should encrypt
with at runtime: an ephemeral key, which only one process ever holds. When the current ephemeral
key reaches its limit, the ring rotates early (see [Key rotation](#key-rotation)). Key files are
different. They carry what the deployment pipeline encrypted and are meant to be decrypted at
runtime; every process that loads a key file, and every restart, starts a fresh count for it.

**For encrypt operations, add an ephemeral key** at a version above every key file
(`KeyRingBuilder.withEphemeralKey(2)` beside `withKeyFile(1, ...)`). New values are then encrypted
under it, while the pipeline's values still decrypt under their key files. A value encrypted under
an ephemeral key can't be decrypted once the process exits, which suits caches and other
in-process data; never persist it. If an application does encrypt values that must outlive the
process under a key file, bound that key's use by deploying a new key file at a higher version
regularly, and set the native policy's `encrypt_max_age_seconds` to enforce it.

## Key rotation

The library has no rotation schedule for key files, by design. Each kind of key is rotated by an
event outside the running process, or by the ring itself:

| Key | Rotated when | How |
|---|---|---|
| Key files | Every release | The release pipeline generates a fresh DEK, encrypts that release's configuration under it and delivers it to the host, which wraps it into a new key file deployed at a new version. Nothing is carried over from the previous release. |
| Ephemeral keys (`withEphemeralKey`) | Every 24 hours by default, on every restart, and early when the current one can no longer encrypt | Generated fresh, never written anywhere. The ring adds each new one as the next version, so every later `encrypt` uses it. |

A rotation keeps the key it replaced for a **retention** period (24 hours by default), so values
encrypted just before it still decrypt; the next rotation after that retires it, closing it -
zeroing a managed key's DEK, or releasing a native key's session - and anything still encrypted
under it no longer decrypts. Key files are never retired.

```java
builder.withEphemeralKeyRotation(Duration.ofHours(6));   // 1 hour to ~49 days; default 24 hours
builder.withEphemeralKeyRetention(Duration.ofHours(12)); // at least 1 minute; default 24 hours
builder.withoutEphemeralKeyRotation();                   // keep the startup key until restart (early rotation still happens)
builder.withLogger(logger);                              // logs each rotation, retirement and failure
```

In `HkdfGuardOptions` these are `ephemeralKeyRotationHours` (1-1193),
`ephemeralKeyRetentionHours` (1-87600) and `disableEphemeralKeyRotation`.

**Early rotation.** When an `encrypt` under the ring's current version fails with
`EncryptionLimitReachedException` and that version is an ephemeral key - its budget is spent, or
a native key has reached the policy's `encrypt_max_age_seconds` - the ring starts a rotation in
the background and logs event 14. The failing call still throws; it never waits for a new key,
which for a native key is a KEK operation. A caller that retries after a short delay finds the new
key current. Early rotations start at most once a minute, and happen even with
`withoutEphemeralKeyRotation()`. A rotated key keeps the algorithm of the key it replaces. If
creating a key fails, the current key stays in use and the failure is logged.

**How old a DEK may get is the native policy's.** Every wrapped DEK records, authenticated, when
it was created. The policy's `[payloads]` table limits its age, for key files and native ephemeral
keys alike:

```toml
[payloads]
encrypt_max_age_seconds = 7776000    # 90 days: past it, encrypt throws EncryptionLimitReachedException; decrypt still works
max_age_seconds = 63072000           # 2 years: past it, the key can't be used at all
```

Neither is set by default. Java has no age setting of its own: a key file's write time stopped
meaning its DEK's age once `hkdfguard rewrap` could rewrite a file without changing its DEK. When
a limit stops a key, the ring logs it once (events 18 and 19); the remedy is a new key file at a
higher version. With native ephemeral keys, **set the rotation interval below
`encrypt_max_age_seconds`**, so early rotation stays the exception, and **the retention below
`max_age_seconds`**. Managed ephemeral keys have no age limit; rotation bounds them.

What this means in practice:

- **Release regularly.** A key file's DEK lives as long as its release, so release cadence is
  rotation cadence. If a release stays in production for a long time, redeploy it to rotate its key.
- **Rotate by adding a version.** The native library switches to a key file replaced in place at
  its next refresh, and values the old DEK wrote then fail to decrypt. **Replace a version's key
  file only in the same deployment that replaces every value under that version** with the new
  pipeline run's output.
- **Expect the cache to be empty after a restart.** Everything encrypted under an ephemeral key
  becomes unreadable once the process restarts, so treat cached values as rebuildable.
- **Cached values outlive retirement.** Within one process, the caches keep working when a key
  retires. `ProtectedCacheImpl` re-encrypts every value under the new key each time the ring
  rotates, while the old key still decrypts; a value that can't be re-encrypted is logged (the
  `hkdfguard.cache.re_encrypt` span and operation) and keeps its old key, and once that key retires
  its lookup throws `NoSuchElementException`. The secret-store caches fetch a secret again, and
  `ResolvingProtectedCacheCollection` resolves a template again, when the key its cached value is
  under has retired. The ring tells a cache it rotated through `KeyRing.addRotationCallback`, which
  `KeyRingImpl` implements; over a custom `KeyRing` that doesn't, `ProtectedCacheImpl` gets no
  re-encryption.
- **Keep native ephemeral keys within the session limit.** Each native ephemeral key the rings in
  a process hold is one wrapped-key session, about `retention / interval + 1` per ring. **Keep the
  total across the process's rings under the policy's `[session] max_wrapped_sessions`** (16 by
  default); past it, creating a key fails with a `CryptographicException` naming
  `max_wrapped_sessions`. Key files have a limit of their own, `max_sessions` (8 by default), per
  process and caller identity.

## Configuration

`hkdfguard-options` lets configuration describe the ring. `HkdfGuardOptions` is a JavaBean, so a
binder such as Spring's `@ConfigurationProperties` or Jackson fills it directly; without one,
`HkdfGuardOptions.fromMap` reads a parsed section, matching keys ignoring case, `_` and `-`, so a
.NET `appsettings.json` `HkdfGuard` section reads unchanged. An unknown key is an error, unlike
.NET's binder, so a misspelt setting can't silently fall back to a default. `requireValid()`
reports every problem at once, and `applyTo` copies the settings onto a builder. The fields are
`serviceName`, `algorithm` (`Aes256Gcm`, the default, or `ChaCha20Poly1305`),
`ephemeralKeyStorage` (`Managed`, the default, or `Native`), `ephemeralKeyRotationHours`,
`disableEphemeralKeyRotation`, `ephemeralKeyRetentionHours`, `keyFiles` (each a `version`, a
`path` and an optional `algorithm`) and `ephemeralKeys`. Refresh, fail-open and key age are the
native policy's, not settings here:

```java
// {"ServiceName": "com.example.orders",
//  "KeyFiles": [{"Version": 3, "Path": "/etc/hkdfguard/keys/com.example.orders/v3.key", "Algorithm": "ChaCha20Poly1305"}],
//  "EphemeralKeys": [100]}
var options = HkdfGuardOptions.fromMap(settings).requireValid();
var ring = options.applyTo(new KeyRingBuilder())
        .withCryptoProviderFactory(new NativeCryptoProviderFactory())
        .buildAsync()
        .join();
```

Have the pipeline write the `KeyFiles` entry, version, path and algorithm together, rather than
setting it by hand where the three could drift apart (see
[Deliver a DEK](docs/how-to/deliver-a-dek.md)).

## Loading a certificate

`hkdfguard-options-certificate` describes one certificate and its private key as configuration, and
opens it. `CertificateOptions` sets exactly one source - `windows` or `macOS` (a store location,
store name and the certificate's subject, unless `thumbprint` pins it), `linux` (an OpenSSL provider certificate), or `file` (a
PKCS#12 or PEM file) - with `requirePrivateKey` (true by default) and, optionally, `thumbprint`. It is a JavaBean, and
`CertificateOptions.fromMap` reads the same `appsettings.json` section .NET binds, matching keys and
enum values ignoring case, `_` and `-`. A file's password is never in the options:
`passwordSecretName` names the secret a `ProtectedReadOnlyCache` holds it under - a
`NativeSecretSource` on Linux (see [Certificate passwords](#certificate-passwords)),
`FilePerSecretCacheImpl` or a secret-store cache - and an unprotected key
is refused unless `allowUnprotectedPrivateKey` is set, for development:

```java
var options = CertificateOptions.fromMap(settings); // {"File": {"Path": "/etc/myapp/tls.pfx", "PasswordSecretName": "tls-pfx-password"}}
try (var certificate = new CertificateOptionsLoader(secrets).load(options, "tls")) {
    SSLContext context = certificate.createSslContext(); // or certificate.createKeyManager()
    ...
}
```

`load` validates the options first (`CertificateOptionsValidationException` lists every failure),
then opens the certificate. A certificate that isn't valid now, or has no private key when one is
required, is refused; the result holds a private key only when one is required. `loadAsync` reads
the password with the cache's asynchronous members and returns a `CompletableFuture`; invalid
options throw from the call. The password is decrypted into a `char[]` sized by
`findMaxDecryptedLength`, copied into an exactly sized array for the JDK, and both are zeroed as
soon as the key is read, however the load ends. A `java.time.Clock` given to the loader judges
"valid now".

**From a store**, the certificates whose subject is the one named are found, and the one valid now -
with its private key, when one is required - that expires last is returned, so a renewal under the
same subject needs no configuration change. Subjects are compared attribute by attribute, each value
decoded and compared ignoring the case of ASCII letters only (any other character must be the same,
so a lookalike such as U+017F, long s, can't stand in for an `s`; .NET folds every character's
case): never as a substring, so `CN=api` doesn't match
`CN=api.example.com`; an RDN's attributes in any order, but the RDNs in order; and
`DC=Contoso, DC=com` matches `dc=contoso, dc=COM`, which `X500Principal`'s canonical form wouldn't
(it leaves DC, emailAddress and serialNumber as hex). Whitespace inside a value isn't folded, as in
.NET. Only the chosen certificate's key is asked for, and only when it is required. The loader
never writes to the store, though the JDK opens it with whatever access the account has. Matching by
subject alone trusts whoever can add a certificate to the store to choose it: keep it to a store only
administrators can write, such as LocalMachine's My, or pin the certificate by its thumbprint.

**`thumbprint` pins one certificate**, whichever source it comes from: its SHA-1 (40 hex digits, as
Windows and macOS show it) or SHA-256 (64 hex digits) hash, ignoring case, spaces, colons, hyphens and
the invisible marks Windows' certificate dialog copies along. From a store, only that certificate is
chosen, and `subject` becomes optional (with both, both must match); from a file, a certificate with
any other thumbprint is refused. A renewed certificate has a new thumbprint, so change this with it.
Binding with Spring instead of `fromMap`, set `ignoreUnknownFields = false`: a misspelled
`thumbprint` is otherwise dropped without a word, and the pin with it.

```json
"Certificate": { "Thumbprint": "3A1F...C9", "Windows": { "StoreLocation": "LocalMachine", "StoreName": "My" } }
```

| Configured | Windows (SunMSCAPI, JDK 19+) | macOS (Apple provider) |
|---|---|---|
| CurrentUser My | `Windows-MY-CURRENTUSER` | `KeychainStore`: the identities and certificates of the user's keychain search list - the login keychain, the System keychain and any other on it; a certificate without a key only when user or admin trust settings trust it, or it is self-signed with none |
| LocalMachine My (the default) | `Windows-MY-LOCALMACHINE` | Refused: no JDK KeyStore opens the System keychain alone, and `KeychainStore` would also search the user's own, writable, login keychain |
| CurrentUser Root | `Windows-ROOT-CURRENTUSER` | Refused: no KeyStore reads the user's trust settings alone |
| LocalMachine Root | `Windows-ROOT-LOCALMACHINE` | `KeychainStore-ROOT`: Apple's `/System/Library/Keychains/SystemRootCertificates.keychain`, less any root distrusted in the user, admin or system trust settings; roots an administrator added to the System keychain aren't in it |
| Any other store name (CertificateAuthority, TrustedPeople...) | Refused: SunMSCAPI opens only My and Root | Refused |

On Windows the private key stays in Windows: the loader holds SunMSCAPI's CNG or CryptoAPI handle,
whose `getEncoded()` is null, and every signature - a TLS handshake's included - is made by Windows.
On macOS a private key is refused (`requirePrivateKey` must be false): `KeychainStore.getKey` hands
a key over only by exporting it from the keychain (`SecKeychainItemExport` to PKCS#12) and
re-creating it as a software key in the process, which would defeat keeping it in the keychain. A
macOS keychain source loads the certificate alone; use a `file` source for a key on macOS.

**From Linux**, .NET opens the key through an OpenSSL 3 provider (`tpm2`, `pkcs11`) by its URI. The
JDK has no counterpart - SunPKCS11 is configured with a PKCS#11 library and slot, not a provider name
and key URI - so `LinuxOpenSslProviderOptions` is kept for configuration parity, and the validator
refuses it unless `requirePrivateKey` is false, when the certificate file alone is loaded.

**From a file**, every file - a certificate, a key, a PKCS#12 file, a Linux provider's certificate -
is read through `hkdfguard-securefile`'s `TrustedFile`, as key files and secret files are: only from
where no one but the operating system's administrators and the loader's `KeyFileTrust` could have
written or replaced it, or any folder or symbolic link on its path; never from a network path on
Windows; and never more than 1 MiB of it (`CertificateOptionsLoader.MAX_FILE_BYTES`). A certificate
that is only to be trusted is as trustworthy as whoever can replace its file. The loader's other
constructors trust administrators only; pass a `KeyFileTrust` naming the account that deploys the
files with `new CertificateOptionsLoader(passwords, clock, trust)`. A file somewhere else fails
with an `UncheckedIOException` holding an `AccessDeniedException` that names the folder at fault.
The checks concern who can write a file, not who can read it: keeping an unencrypted key
(`allowUnprotectedPrivateKey`) unreadable to other accounts is the deployment's to do. The module
needs Java 25 and native access for `hkdfguard-securefile` and `hkdfguard-platform`. A password longer than
65,536 chars (`MAX_PASSWORD_LENGTH`) is refused before a buffer is made for it.

A PKCS#12 file is opened through `KeyStore` "PKCS12" (with an empty password when
none is named), its one key entry chosen; it needs its password even for the certificate alone. A
file with more than one key entry is refused, since which is meant isn't said, and the key must be
its certificate's. Before the JDK opens it - the JDK accepts whatever the file's author chose - the
file is held to the rules an encrypted PEM key is: it must carry a MAC over SHA-224/256/384/512
(the PKCS#12 MAC, or PBMAC1), since the MAC is all that ties its certificates to its password; its
key, and its certificates where they are encrypted, must be under PBES2 - PBKDF2 with an HMAC-SHA2,
then AES-128 or AES-256; and every iteration count and salt must be in the range below. A key in the
clear (a keyBag) is refused, whether or not a key is required. OpenSSL 3,
`keytool` and a Windows export with "AES256-SHA256" write such a file. OpenSSL 1.x's defaults and a
Windows "TripleDES-SHA1" export (triple DES, 40-bit RC2, a SHA-1 MAC) don't, and a file written with
BER's indefinite lengths can't be checked; both are refused, with the fix: export it again with
`openssl pkcs12 -export -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg SHA256`. A PEM
certificate is read through `CertificateFactory` (every certificate in the file becomes the chain),
and its key from `keyPath`: an "ENCRYPTED PRIVATE KEY" decrypted through `EncryptedPrivateKeyInfo`
and the JDK's PBES2 cipher - PBKDF2 with HMAC-SHA224/256/384/512, then AES-128 or AES-256 in CBC
mode, what OpenSSL 3 and .NET write - or, with `allowUnprotectedPrivateKey` and no password, a plain
"PRIVATE KEY". Any other scheme (PBES1, a PKCS#12 PBE scheme, DES, PBKDF2 with HMAC-SHA1), fewer
than 2,000 or more than 10,000,000 iterations, and a salt shorter than 8 bytes are refused before
the password is used: re-encrypt such a key with
`openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256`. A PEM key and its password go only to
the JDK's own providers, asked for by name - `SunJCE` decrypts, and `SunRsaSign` (RSA), `SunEC` (EC,
Ed25519, Ed448) or `SUN` (DSA) reads the key and, except for RSA, checks it against its certificate - so
another provider placed before them, such as BouncyCastle, isn't handed either. A runtime without
the one needed fails with a `CryptographicException` that names it. That can't be done for a PKCS#12
file: the JDK's own key store takes its ciphers from whichever provider is first. Nor does it cover
what uses the key afterwards: TLS signs with the first provider that accepts it. The 2,000 minimum is what
Windows and .NET write when they export a `.pfx`, whose iteration counts have the same limits
(OpenSSL writes 2,048 unless told otherwise with `-iter`): it refuses a file weakened on purpose, where one iteration
used to pass as "encrypted", and is no substitute for a long, random password. Both must be PKCS#8: convert a PKCS#1 ("RSA PRIVATE KEY") or SEC1 key with
`openssl pkcs8 -topk8`. The key must be the certificate's. A certificate file - `path`, or a Linux
provider's `certificateFile` - that also holds a private key (any `PRIVATE KEY` PEM block) is
refused with a `CryptographicException`: give the certificate alone there, and the key in its own file. The key file is read as bytes, never a
String, and the DER and the PBE key are zeroed; the JDK's own copies, inside the key object, can't
be. .NET re-imports a PEM key on Windows so SChannel can present it as a TLS server's; JSSE signs
with any JDK key, so the Java loader doesn't. No third-party library is needed.

`LoadedCertificate` holds the leaf `X509Certificate`, its chain (leaf first), and the `PrivateKey`
(null when not required). `createKeyManager()` presents exactly that certificate and key, and
`createSslContext(trustManagers...)` builds a TLS `SSLContext` around it; neither copies the key into
a `KeyStore`, so a store's key handle works as well as a software key. `close()` destroys the key
where it can be destroyed (most JDK keys can't) and drops it; the key manager then presents nothing.

`WindowsCertificateStoreTest` opens the real CurrentUser My store on Windows; its round trip, which
adds a throwaway self-signed certificate and key through `KeyStore`, loads it, signs with it, makes
a TLS handshake with it and removes it, runs only when `HKDFGUARD_TEST_WINDOWS_CERTIFICATE_STORE` is 1.

## Spring Boot

Add `hkdfguard-spring-boot-starter` (Spring Boot 4.1) and configure the ring under `hkdfguard`:

```yaml
hkdfguard:
  service-name: com.example.orders
  key-files:
    - version: 3
      path: /etc/hkdfguard/keys/com.example.orders/v3.key
      algorithm: Aes256Gcm          # the algorithm the pipeline delivered with this key file
  ephemeral-keys: [100]
  ephemeral-key-storage: Managed    # or Native: the DEK stays in the native library
```

- **The ring** is built at startup only when `hkdfguard.service-name` is set (to any value, `false`
  included), and closed with the context. It is never lazy, so under
  `spring.main.lazy-initialization` too a bad setting or a key file that won't open fails startup,
  not the first request. Invalid settings, or a misspelt property under `hkdfguard`, fail startup with every
  problem listed. So does any other `hkdfguard.*` property set without `hkdfguard.service-name`
  (unless you declare your own `KeyRing` bean): configured key files that are never loaded would
  otherwise go unnoticed. Inject it as `KeyRing` (or `KeyRingImpl` for `createProtector`).
- **The crypto provider factory** is `NativeCryptoProviderFactory` when `hkdfguard-native` is on the
  class path (Java 25, run with `--enable-native-access=ALL-UNNAMED`), and otherwise
  `ManagedCryptoProviderFactory`, which holds managed ephemeral keys and can't open key files. Key
  files or native ephemeral keys configured without `hkdfguard-native` fail startup, naming it.
  Declaring a `CryptoProviderFactory`, `EncryptedFormatProvider`, `HkdfGuardOptions` or `KeyRing`
  bean replaces that part.
- **Protected configuration:** a `ProtectedEnvironment` bean reveals configuration values that
  hold protected secrets, in any property source (`application.yml`, environment variables, a
  config server). It is the Spring counterpart of .NET's `ProtectedConfigurationRoot`: the
  configuration only ever holds the `enc::v{n}::...` ciphertext, and `decrypt` reads the property
  fresh on every call, decrypting into a buffer you zero when done. Nothing is cached, so a refreshed
  property takes effect immediately, and no secret lands in an immutable `String`; `@Value` and
  `getProperty` still return the ciphertext.

  ```java
  var maxLength = protectedEnvironment.findMaxDecryptedLength("spring.datasource.password").orElseThrow();
  var password = new char[maxLength];
  try {
      var length = protectedEnvironment.decrypt("spring.datasource.password", password);
      // use password[0..length)
  } finally {
      Arrays.fill(password, '\0');
  }
  ```

  Each value is bound to the property name it is read by, so a value copied to another property
  fails to decrypt. The name is used exactly as given (ignoring ASCII case), so the pipeline must
  encrypt for the same name the application reads: use Spring's canonical form,
  `my-service.api-key`. Spring would also find that value as `my-service.apikey`, but it would not
  decrypt under that spelling. An environment variable (`MY_SERVICE_API_KEY`) holding a value
  encrypted for `my-service.api-key` decrypts under that name.
- **Heap dumps:** with Actuator, the application fails to start while the `heapdump` endpoint is
  available (allowed and exposed, over the web or on Cloud Foundry), since anyone who can call it
  gets every plaintext in the heap. Remove `heapdump` from
  `management.endpoints.web.exposure.include`, or set `management.endpoint.heapdump.access=none`.
  For development, `hkdfguard-hardening.allow-debugging=true` lets it start with a warning. This
  property sits outside the `hkdfguard` prefix, which binds only `HkdfGuardOptions`. Jolokia, or
  another endpoint that reaches MBeans, isn't checked; keep it off.
- **Health:** with Actuator, `/actuator/health` gains an `hkdfguard` component that decrypts a
  random probe the current key encrypted. It reports `DOWN` when that key can't protect new
  values, most often because the native library suspended it after its KEK was revoked or became
  unreachable. Every encryption counts against the key's encryption budget, so a fresh
  probe is encrypted at most once a minute per current key (`PROBE_REENCRYPT_INTERVAL`), and other
  polls only decrypt: polling the endpoint, however often, can't exhaust the key. A key that can
  no longer encrypt shows as `DOWN` within that minute. A failed encryption is tried again only after
  `FAILED_PROBE_RETRY_INTERVAL` (5 seconds); polls in between report the same failure without
  calling the key. Its details are `currentVersion` (the key checked) and, when it is
  `DOWN`, `error`: a fixed message when the probe doesn't decrypt to what was encrypted, or, when
  the check throws, the exception's class and message (added by Spring's
  `AbstractHealthIndicator`). No key material, probe or ciphertext is reported. Turn it off with
  `management.health.hkdfguard.enabled=false`.

## Native access

`hkdfguard-native-interop` calls the native library through FFM, a restricted API; `hkdfguard-native`
calls it through `hkdfguard-native-interop`. `hkdfguard-securefile` (which
`hkdfguard-cache-filepersecret`, `hkdfguard-cache-jsonsecretsfile` and
`hkdfguard-options-certificate` read their files through) makes its owner and permission checks
through FFM too. The checks both share - security descriptors and SIDs
on Windows, file status and the path walk on Linux and macOS - are made by `hkdfguard-platform`,
which both depend on. On the class path, run with `--enable-native-access=ALL-UNNAMED`. On the module
path, grant each of these modules you use and `hkdfguard-platform`:

```text
--enable-native-access=io.github.runsecure.hkdfguard.nativelib.interop,io.github.runsecure.hkdfguard.platform
--enable-native-access=io.github.runsecure.hkdfguard.securefile,io.github.runsecure.hkdfguard.platform
```

The native library is installed separately and
loaded only from its verified location. It holds every key file's and native ephemeral key's DEK,
and receives every plaintext and value encrypted or decrypted under them, which is why the loader
is this strict - exactly as in .NET (path ACLs, Authenticode signer/root/EKU
and PE checks on Windows, and after loading, that the module Windows mapped is the verified file;
ownership, code signature and dyld checks on macOS; ownership, the
dynamic linker's environment, where it would find every dependency (asked before loading) and
every loaded dependency on Linux).

Installed locations:

| Platform | Native library                                              | Command-line tool                        |
|----------|-------------------------------------------------------------|------------------------------------------|
| Windows  | `%ProgramFiles%\HkdfGuard\v1\HkdfGuard.dll`                  | `%ProgramFiles%\HkdfGuard\v1\hkdfguard.exe` |
| Linux    | `/usr/lib/<multiarch>/libhkdfguard.so.1` or `/usr/lib64/libhkdfguard.so.1` (the `libhkdfguard1` package; `hkdfguard-libs` on RPM distributions); x64 and arm64 | `/usr/bin/hkdfguard` |
| macOS    | `/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib`; `~/.hkdfguard/v1/` only if the application allows it | `hkdfguard`, beside the library |

On **Windows**, after the location, ACL, signer and PE checks have all passed, a second
Authenticode verification checks every certificate in the signer's chain for revocation, once per
process, and may fetch revocation information over the network. Only a definite "revoked", or a
certificate this machine explicitly distrusts (one in an Untrusted Certificates store), refuses the
load; if revocation servers can't be reached, or give no answer, the library loads, so a host
with no network still starts. On a host whose network silently drops traffic rather than refusing
it, the first load can stall once until the revocation lookup times out.

On **macOS**, `MacOsNativeLibraryLoader` uses the system install whenever it exists. The per-user
install is used only when there is none and the application has called
`HkdfGuardNative.allowMacUserInstall()` before the first native call; otherwise the load is refused. `~` is the effective user's home from the account
database (`getpwuid_r`), never the `user.home` property, which `-Duser.home` on the command line
could point anywhere; with no usable entry, only the system install is considered. Besides the
location and ownership checks - which read each component's extended ACL too, so an allow entry
letting anyone but its trusted owners modify it fails, as group write would (`/`, `/Library`,
`/Library/Application Support` and `/Users` may be writable by `wheel` or `admin`, but only when
sticky; if one is refused, run `sudo chmod g-w` on it) - and the Developer ID
signature, the library's own version - its `LC_ID_DYLIB` current version, in the Mach-O header
the signature covers - must be at least `MINIMUM_LIBRARY_VERSION` (0.9.4), so an older release,
though genuinely signed, is refused. The file must be a thin arm64 library, as every release is: a
universal (fat) file is refused, because the table that says which slice dyld loads is covered by
no signature, so the slice whose version was read need not be the one loaded. On
Windows the same 0.9.4 floor applies to `HkdfGuard.dll`'s signed version resource; a DLL with none
is refused. On Linux the floor applies to the installed package's version, below.

These checks name the file by path, and `dlopen` opens the path again. So the loader records which
file the path names (device and inode), its size and its times of last change, and the same for
the install's two directories, before the first check, and compares them after loading; if anything
was replaced, renamed or written in between, the library is unloaded and the load refused. Loading
during an install or update can fail this way once; the next call checks again.

A second pass checks the signing certificate and the notarization for revocation with Apple's
servers, once per process. Only a definite "revoked" refuses the load; if the servers can't be
reached, or give no answer, the library loads, so a network outage doesn't become a service outage.
A stolen HkdfGuard signing certificate is therefore stopped once Apple revokes it, on hosts that can
reach Apple; on the others, what remains is that the system install can only be written by an
administrator, and that the minimum version refuses older genuine releases.

A per-user install is not protected from other code running as the same user, with or without a
stolen certificate. That user owns the file, so such code can put another file at the path between
the signature check and the load. The comparison above detects a swap that is undone afterwards
(only root can set a change time back), but the checks and the load are still separate steps, and
code running as the user can interfere with the process in other ways. That is why it is off
unless the application asks: call `HkdfGuardNative.allowMacUserInstall()` for development only, and
use the system install, which only an administrator can write, in production.

On **Linux**, `LinuxNativeLibraryLoader` uses the package's file in the Debian multiarch directory
(`/usr/lib/x86_64-linux-gnu` or `/usr/lib/aarch64-linux-gnu`) if it is there, otherwise the one in
`/usr/lib64`. Only "nothing is there" moves on; a location that can't be examined is refused.
The file's content is not pinned, so path integrity is what the loader enforces: verify the native
package's Sigstore attestation before installing it, naming the workflow and branch, since `--repo`
alone would accept one made by any workflow of that repository, on any branch:

```sh
gh attestation verify hkdfguard_0.9.5-1_amd64.deb --repo runsecure/hkdfguard-native-linux \
  --signer-workflow runsecure/hkdfguard-native-linux/.github/workflows/release.yml \
  --source-ref refs/heads/main
```

0.9.4 was released from its tag: use `--source-ref refs/tags/v0.9.4` for it.

Before loading, it requires all of the following:
- The library is version 0.9.4 or later. From 0.9.5 on it states its version in an ELF note, which the
  loader reads from the file, however it was installed: by a package, from the container overlay image
  or from the tarball. 0.9.4 has no note, so its installed package's version is used: dpkg's status file
  or, where dpkg has no record, `/usr/bin/rpm`. A library with neither is refused, and so is one without
  a note whose package is recorded as 0.9.5 or later, since it can't be that package's file.
- Every directory on the path, every symbolic link followed, and the file itself are owned by root,
  and no directory or file is writable by its group or by others - nor, through a POSIX ACL, by any
  named user or group but root. Links are followed one component
  at a time and each target is checked where it lies, so `/lib -> usr/lib` passes and a link into a
  user's directory does not.
- The dynamic linker's environment is checked. The library is loaded by its
  verified absolute path, which is never searched for, but its dependencies are found by name - and
  `libtss2-esys` receives every ECDH shared secret. So every `LD_LIBRARY_PATH` directory, and every
  path-named `LD_PRELOAD` or `LD_AUDIT` object, must pass the same path checks, and none may be
  relative, empty (the working directory) or use `$ORIGIN`-style tokens. Both the environment the
  process started with (`/proc/self/environ`) and the current one are checked. If
  `/proc/self/environ` can't be read, or one of those three variables in it isn't valid UTF-8 (so
  it couldn't be checked as the very bytes the linker reads), nothing is loaded.
  This check catches a misconfigured environment. It can't stop someone who controls the
  service's environment: whatever `LD_PRELOAD` or `LD_AUDIT` loads runs when the process starts,
  before the check, and can hide from it. Protect the service's environment (its unit file,
  container spec or launch configuration) as carefully as its binaries.
- The executable's own `DT_RPATH` is checked, unless it also has a `DT_RUNPATH`, which makes the
  linker ignore it. The linker searches it for the dependencies of whatever `dlopen` loads, before
  `LD_LIBRARY_PATH`, so every directory on it must pass the same path checks; `$ORIGIN` is the
  executable's directory, and an empty or relative entry or any other token is refused.
  **The JDK's `java` launcher has one**, `$ORIGIN:$ORIGIN/../lib`, so the JDK's `bin` and `lib`, and
  every directory above them, must be owned by root and writable by no one else. A distribution's
  package and the `eclipse-temurin` image are. A JDK unpacked in a user's home (SDKMAN, an IDE's, a
  CI tool cache) isn't, and the library doesn't load under it: install the JDK as root.
- The process's own dynamic linker (its `PT_INTERP`, which must pass the same ownership checks) is
  asked in list mode (`ld.so --list`, what `ldd` uses), under the `LD_LIBRARY_PATH` and
  `LD_PRELOAD` the process started with and nothing else, where it would find every library
  `libhkdfguard.so.1` pulls in. Each must pass the same ownership checks, so a dependency found
  somewhere writable is refused before any of its code runs, and a dependency it can't find refuses
  the load. Preloaded objects are listed too, including ones `LD_PRELOAD` names without a path.

On macOS the loader also refuses while `DYLD_INSERT_LIBRARIES`, `DYLD_FRAMEWORK_PATH`,
`DYLD_VERSIONED_LIBRARY_PATH`, `DYLD_VERSIONED_FRAMEWORK_PATH`, `DYLD_IMAGE_SUFFIX`,
`DYLD_FALLBACK_LIBRARY_PATH` or `DYLD_FALLBACK_FRAMEWORK_PATH` is set: each makes dyld inject code or
substitute a library the native library calls with every DEK and plaintext.
`DYLD_LIBRARY_PATH` may be set, but dyld looks in its
directories, by file name, for the libraries the native library uses, so every directory it names
must be as well protected as the install: an absolute path with no `.` or `..` component and no
symbolic link, with it and every directory above it passing the ownership and write checks the
install's own path must pass - owned by root, or by the current user when the per-user install is
the one in use, and writable by no one else, by mode bits or ACL. A directory that doesn't exist is judged by the nearest one above
it that does. None may hold a `libhkdfguard.dylib`. So `/opt/homebrew/lib`, which a user owns,
refuses the load of a system install. The same
limit applies - dyld acts on them at process start - and the real protection is a host signed with
the Hardened Runtime, which makes dyld ignore them.

After loading, `dladdr` must place the library's export in the verified file, and every object in
its dependency closure, read from each file's `DT_NEEDED` entries, must be bound to a file that
passes the path checks. That catches a dependency the process had already loaded from somewhere
else under the same name; the library is then unloaded and the load refused. A failed check throws
`SecurityException`, a missing package `NativeLibraryNotFoundException`, and an architecture with
no package `UnsupportedOperationException`; there is no fallback and no override. Two things are
outside the loader's reach: the TPM transport module tpm2-tss loads at the first TPM call, which
only the environment check covers, and the JVM's own injection points (`-agentpath`, `-javaagent`,
`JAVA_TOOL_OPTIONS`), which need a protected service command line and environment on every
platform.

**Only the native library reads key files.** Java hands `NativeCryptoProviderFactory` a key file's
path and never opens the file. The library opens it on the first call and at every refresh, and
refuses a file that is missing, unreadable, the wrong size for a wrapped DEK, not a valid wrapped
payload, or that holds what looks like an unwrapped key (32 raw bytes, optionally followed by one
line ending, or their hex or base64) - and a file whose location isn't trusted: not beneath a key
file root of its policy, a symbolic link, junction or other reparse point, an 8.3 short name, a
UNC, mapped or SUBST drive, or a file or folder another account could write or replace. When
`buildAsync` opens a key, each refusal fails the future with an `IOException` naming the key
version, the path and the native status: `NoSuchFileException` (-32), `AccessDeniedException` (-33
access denied, -39 untrusted location, -40 outside every key file root), `InvalidKeyFileException`
(-35 too short - one written before 0.9.4 must be wrapped again - -36 too long, -37 plaintext key,
-38 malformed), or a plain `IOException` (-34). The same refusal later, when the library reopens a
key, is a `CryptographicException` with that exception as its cause.

Other failures of a native key, at any call:

| Status | Java exception | Means |
|---|---|---|
| -112 `SESSION_SUSPENDED` | `CryptographicException` ("Key access is suspended") | Refreshes failed `max_refresh_failures` times; the library wiped the key until one succeeds. See the native audit log |
| -113 `SESSION_LIMIT_REACHED` | `CryptographicException` naming `max_sessions` or `max_wrapped_sessions` | The process holds the policy's maximum of sessions |
| -114 `ENCRYPTION_LIMIT_REACHED` | `EncryptionLimitReachedException` | The key's encryption budget is spent; decryption still works |
| -115 `ALGORITHM_UNSUPPORTED` | `UnsupportedOperationException` (opening), `CryptographicException` (later) | This library build can't use the algorithm |
| -117 `CIPHERTEXT_AUTH_FAILED` | `AuthenticationTagMismatchException` naming the algorithm | The value was altered, its AAD differs, or the key is configured with the wrong algorithm |
| -118 `MEMORY_PROTECTION_FAILED` | `CryptographicException` | The policy requires locked or isolated key memory, and it couldn't be had |
| -119 `KEY_ROTATION_REQUIRED` | `EncryptionLimitReachedException` | Past the policy's `encrypt_max_age_seconds`; deploy a new key file. Decryption still works |
| -120 `PAYLOAD_EXPIRED` | `CryptographicException` | Past the policy's `max_age_seconds`; the key can't be used |
| -17 / -18 `KEK_NOT_FOUND` / `KEK_ACCESS_DENIED` | `CryptographicException` | No KEK for the service, or this account may not use it |
| `NOT_SUPPORTED` | `UnsupportedOperationException` | The installed library lacks this function group; one older than 0.9.4 is refused when it is loaded (`SecurityException`) (`HkdfGuardNative.getCapabilities()`) |

A failed authentication - `CIPHERTEXT_AUTH_FAILED`, `PAYLOAD_AUTH_FAILED` (a key file, wrapped key
or protected secret that doesn't unwrap under the service's KEK) or `ENVELOPE_AUTH_FAILED` - names
only the kind of key ("A key file", "The native ephemeral key", "A protected-secret file"), not its
path, service or secret name, unless sensitive logging is on when it is thrown: whoever hands in
values and reads how they fail learns nothing of what they were tried against. Every other failure
names the key in full, so that it can be fixed.

**Status codes.** The Windows, Linux and macOS native libraries share one `HKDFGUARD_ERR_*` table,
number for number, and every failure message names the status and what it means
(`NativeStatus`, `HkdfGuardNative.describe`):

| Status | Name | | Status | Name |
|---|---|---|---|---|
| 0 | OK | | -40 | FILE_OUTSIDE_ROOTS |
| -1 | INVALID_ARGUMENT | | -64 | WIN_GROUP_INVALID |
| -2 | BUFFER_TOO_SMALL | | -80 | LINUX_GROUP_INVALID |
| -3 | PROVIDER_UNAVAILABLE | | -96 | MAC_ACCESS_CONTROL_CREATION_FAILED |
| -4 | PROVIDER_ERROR | | -97 | MAC_KEY_GENERATION_FAILED |
| -5 | CRYPTO_ERROR | | -98 | MAC_KEYCHAIN_WRITE_FAILED |
| -6 | INTERNAL_ERROR | | -99 | MAC_KEK_VERIFICATION_FAILED |
| -8 | INVALID_SERVICE_NAME | | -100 | MAC_KEYCHAIN_READ_FAILED |
| -9 | POLICY_INVALID | | -112 | SESSION_SUSPENDED |
| -10 | PAYLOAD_MALFORMED | | -113 | SESSION_LIMIT_REACHED |
| -11 | PAYLOAD_AUTH_FAILED | | -114 | ENCRYPTION_LIMIT_REACHED |
| -12 | PAYLOAD_UNSUPPORTED | | -115 | ALGORITHM_UNSUPPORTED |
| -13 | PAYLOAD_VERSION_REFUSED | | -116 | CIPHERTEXT_MALFORMED |
| -16 | KEK_FINGERPRINT_MISMATCH | | -117 | CIPHERTEXT_AUTH_FAILED |
| -17 | KEK_NOT_FOUND | | -118 | MEMORY_PROTECTION_FAILED |
| -18 | KEK_ACCESS_DENIED | | -119 | KEY_ROTATION_REQUIRED |
| -19 | KEK_INVALID | | -120 | PAYLOAD_EXPIRED |
| -20 | PROCESS_HARDENING_FAILED | | -128 | DELIVERY_UNSUPPORTED |
| -32 | FILE_NOT_FOUND | | -129 | DELIVERY_KEY_NOT_FOUND |
| -33 | FILE_ACCESS_DENIED | | -130 | ENVELOPE_MALFORMED |
| -34 | FILE_IO | | -131 | ENVELOPE_WRONG_SERVICE |
| -35 | FILE_TOO_SHORT | | -132 | ENVELOPE_WRONG_DELIVERY_KEY |
| -36 | FILE_TOO_LONG | | -133 | ENVELOPE_SIGNER_UNTRUSTED |
| -37 | FILE_PLAINTEXT_KEY | | -134 | ENVELOPE_SIGNATURE_INVALID |
| -38 | FILE_MALFORMED | | -135 | ENVELOPE_EXPIRED |
| -39 | FILE_UNTRUSTED | | -136 | ENVELOPE_REPLAYED |
| | | | -137 | ENVELOPE_AUTH_FAILED |
| | | | -138 | SIGNED_DELIVERY_REQUIRED |

The envelope statuses come from the `hkdfguard` tool's signed delivery; this library never makes
those calls. Every other negative code is reserved.

## Process hardening

Plaintexts, decrypted secrets, and the DEKs of managed ephemeral keys pass through your process's
memory, so a crash dump, or another process of the same user attaching a debugger or reading that
memory, could recover them. `NativeProcessHardening.apply()`
(in `hkdfguard-native-interop`) calls the native library's `hkdfguard_harden_process_with_flags`
to close that off, on every platform:

| Platform | What it does |
|---|---|
| Windows | Crash reports leave out the heap, and the process's and its threads' access lists are replaced so only SYSTEM can read or write its memory, inject threads or duplicate its handles. Its own account keeps only query, synchronize and terminate. |
| Linux | Core dumps off (hard limit included), and the process marked non-dumpable, which also stops ptrace and `/proc/<pid>/mem` access by the same user. |
| macOS | Core dumps off and debugger attachment denied. Whether code can be injected depends on the host executable's code signature, which the library checks but can't change. |

Neither the native library nor any machine policy does this for you: it changes process-wide
state your application owns, so it is opt-in. Call it once, early in startup - first thing in
`main`, before starting a framework or worker threads on Windows, and after any privilege drop on
Linux:

```java
public static void main(String[] args) {
    NativeProcessHardening.apply();   // throws IllegalStateException if it fails: don't start
    SpringApplication.run(MyApplication.class, args);
}
```

The native hardening doesn't close the JVM's own ways in, which use neither ptrace nor a crash
dump: the **Attach API** (`jcmd`, `jstack`, `jmap`, VisualVM, profilers, dynamically loaded agents),
which any process of the same user can use to dump the heap or load an agent, a **JDWP debug
agent**, which authenticates no one, so whoever reaches its socket can read the heap and run code,
and a **JMX connector**, through which `HotSpotDiagnosticMXBean` writes the heap to a file and the
`DiagnosticCommand` MBean loads an agent. So `apply()` first checks the JVM, and throws
`IllegalStateException` before changing anything unless it was started with these options:

```bash
java -XX:+DisableAttachMechanism \
     --enable-native-access=io.github.runsecure.hkdfguard.nativelib.interop,io.github.runsecure.hkdfguard.platform \
     -jar my-service.jar
```

and without `-agentlib:jdwp`, `-Xrunjdwp` or an `-agentpath:` to the JDWP library, and without any
`com.sun.management.jmxremote*` system property or a `com.sun.management.config.file`, including
any that `JAVA_TOOL_OPTIONS` or `JDK_JAVA_OPTIONS` add. Any JMX property counts, so
`-Dcom.sun.management.jmxremote.authenticate=true` alone is refused too: the check fails closed,
and doesn't echo the properties' values. On a JVM that doesn't report `DisableAttachMechanism`
(one that isn't HotSpot), it can't confirm the Attach API is off and refuses. **Process hardening
is supported on HotSpot JVMs only** (OpenJDK, Oracle, Temurin, Corretto, Zulu and the like); OpenJ9
and other JVMs aren't supported. `ALLOW_DEBUGGING` (below) gets past the refusal, but it also stops
JDWP being refused, so it is no way to run a non-HotSpot JVM in production.
`-XX:+HeapDumpOnOutOfMemoryError`, `-XX:+HeapDumpBeforeFullGC` and `-XX:+HeapDumpAfterFullGC` are
no way in, but they write the heap, plaintexts included, to a file, so `apply()` logs a warning
naming any that is on. On Windows a JVM that crashes can also write its memory to a dump of its own
(`hs_err_pid<pid>.mdmp`), which hardening can't prevent, so `apply()` warns unless the JVM was
started with `-XX:-CreateCoredumpOnCrash`; on Linux and macOS the zero core limit prevents it.

What the check can't see is a way in the application opens itself, inside the JVM: a JMX
connector it starts with `JMXConnectorServerFactory`, or an HTTP endpoint that dumps the heap or
reaches MBeans, such as Spring Boot Actuator's `heapdump` or Jolokia. Those are just as open, so
keep them off. The Spring Boot starter refuses to start while Actuator's `heapdump` endpoint is
available (see [Spring Boot](#spring-boot)). `-XX:-UsePerfData` also keeps the JVM's performance
counters, which other processes of the same user can read, out of a shared file.

**Debugging a hardened application.** Java debuggers (IntelliJ, VS Code, Eclipse) connect through
JDWP, so for a development run pass `ProcessHardeningOption.ALLOW_DEBUGGING`: the attach and JDWP
checks then log a warning instead of throwing, and the native hardening is applied as usual.
Keep it out of production, for example by passing it only when a development profile is active. A
run that doesn't debug needs only `-XX:+DisableAttachMechanism` in its launch configuration.

It loads and verifies the native library after that check, so it can also throw what loading
throws (`NativeLibraryNotFoundException`, `SecurityException`, or `UnsupportedOperationException`
on a platform without one). Native debuggers (lldb, gdb, Visual Studio), `jcmd`, `jstack` and other
attach-based tools, and crash dumps stop working for the process. It is a same-user barrier: it does not stop administrators, root,
SYSTEM, `SeDebugPrivilege`, `CAP_SYS_PTRACE` or the kernel, and it does not keep memory out of
swap, the page file or hibernation files. Nor does it stop the JVM's own injection points
(`-agentpath`, `-javaagent`, `JAVA_TOOL_OPTIONS`), which act before `main`.

`NativeProcessHardening.apply(ProcessHardeningOption.REQUIRE_PROTECTED_SIGNATURE)` is the strict
form the native command-line tools use: it fails unless no other process of the same user can
debug or inject into this one.

- **Windows:** it also closes threads started later, and everything else the process creates
  afterwards without its own security descriptor (child processes, named pipes, named events), to
  its own account. Use it in a service that shares no objects with other processes by name.
- **macOS:** it fails unless the host executable is signed with the Hardened Runtime and without
  the `get-task-allow` or `DYLD_*` entitlements, so an unsigned host, or a JDK launcher whose
  entitlements allow either, can't use it (check with `codesign -d --entitlements - <java>`).
  Without it, a weak signature is only logged.
- **Linux:** it adds nothing; the plain call already guarantees it.

**Java on Windows:** the plain call closes the threads that exist when it runs, and threads started
later keep the default access, which lets other processes of the same user read and change their
registers. A Java application can't call it "before starting threads": the JVM starts threads of its
own before `main` runs (garbage collector, JIT compiler, reference handler and finalizer threads),
and keeps adding more whenever it needs them - more compiler threads, the common `ForkJoinPool`,
virtual-thread carriers, a framework's executors. Calling it first thing in `main` covers the
threads that exist then, not the ones added later, so **use `REQUIRE_PROTECTED_SIGNATURE` for a
Windows service**: it closes later threads too.

The plain call on Windows therefore logs a warning (through `System.Logger`, so wherever the
application's logging sends it) saying that later threads stay open.

The Spring Boot starter deliberately has no property for this: auto-configuration runs after
Spring has started its own threads and loaded the application's classes, too late to be the
"first thing at startup" it should be, so call it in `main` before `SpringApplication.run`.

## Calling Vault's API

`VaultClient` (`hkdfguard-integration-hashicorpvault`, Java 21+) calls HashiCorp Vault's HTTP API
from Java: logging in with any auth method, managing tokens, the KV and cubbyhole secrets engines,
the transit engine, and through generic methods anything else. It's a port of HashiCorp's
vault-client-go - the same options and environment variables, retries, namespaces, MFA, response
wrapping and replication headers - generated from the same OpenAPI spec, but only for the endpoints
`generator.json` names - the same endpoints and models as .NET's `HkdfGuard.Integration.HashiCorpVault`.
It holds tokens the way the rest of HkdfGuard does: only protected by a data protector on the key
ring, decrypted only as each request is sent. A token in a response (a login's, a wrapping token) is
protected straight from the response's bytes, so never becomes a `String`.

```java
var vault = new VaultClient(keyRing.createProtector(VaultClient.TOKEN_PURPOSE),
        VaultClientOptions.builder().address(URI.create("https://vault.example.com:8200")).build());
var login = vault.auth().appRoleLoginAsync(new AppRoleLoginRequest().setRoleId(roleId).setSecretId(secretId)).join();
vault.setToken(login.auth().clientToken());
var config = vault.secrets().kvV2ReadAsync("myapp/config", VaultRequestOptions.builder().mountPath("secret").build()).join();
```

It differs from vault-client-go where the JVM does: no Unix domain sockets (`java.net.http` can't
connect to one), and redirects are refused unless `followRedirects` is set - and even then followed
only to the address's own origin or one `redirectOrigins` lists, such as the cluster's other nodes.
To read a secret into
memory your application uses, prefer `HashiCorpVaultSecretCacheImpl`, which never makes it a
`String`; `VaultClient` returns data as ordinary `String`s and `JsonValue`s, like any API client.

The cache and the pipeline writer don't make their requests through `VaultClient` - each reads
its secret straight into an array of its own - but follow the same rules, through the same code: `VaultHttp` (the address, path, mount path and token checks, the deadline over a whole response, retries
and their backoff, Vault's error responses), the token types and `VaultRequestException`, all in
this module.

[Call Vault's API with the HashiCorp Vault client](docs/how-to/use-hashicorp-vault-client.md) covers
creating a client, logging in, the generated methods and the generic ones, wrapping, errors, and
regenerating the API from a newer spec.

## Reading secrets from a folder, one file per secret

`FilePerSecretCacheImpl` (module `hkdfguard-cache-filepersecret`) is a `ProtectedReadOnlyCache`
over a local folder holding one file per secret: the file named `Db-Password` holds that secret's
value, already encrypted and formatted (`enc::v3::...`). Nothing is read up front: the first lookup
of a name reads that one file, checks its value authenticates, and caches it in memory still
encrypted, exactly as the file holds it. Every later lookup is served from memory:

```java
var deployers = KeyFileTrust.ADMINISTRATORS_ONLY.withWindowsPrincipals("S-1-5-21-...-1005"); // the account that deploys secrets
var secrets = new FilePerSecretCacheImpl(Path.of("C:\\HkdfGuardSecrets\\myapp"), deployers, ring, new DefaultFormatProviderImpl());

var buffer = new char[256];
int written = secrets.decrypt("Db-Password", buffer); // 0 if there's no such file
```

Each file must be encrypted for its own name, with the purpose
`ProtectedConfigurationPurpose.forKey(name)`. That is what pipeline protection
(`PipelineDataProtectorImpl`) writes for the secret identifier `name` - the pipeline writers
write the whole folder (see
[Writing secret files in a provisioning pipeline](#writing-secret-files-in-a-provisioning-pipeline)) - and what
`ring.createProtector(ProtectedConfigurationPurpose.forKey(name))` writes. A file copied under
another name fails with a `CryptographicException` when it is loaded, and isn't cached, so a
corrected file is read on the next lookup.

Every file is read through `TrustedFile`, so it is refused, with an `UncheckedIOException` whose
cause is an `AccessDeniedException`, unless it and every folder above it are owned and modifiable
only by the operating system's administrators and the principals the `KeyFileTrust` adds. Add the
account that deploys secrets, never the one the application runs as: one that can rewrite its own
secrets can be made to roll one back. It needs Java 25 and native access for `hkdfguard-securefile`
and `hkdfguard-platform`
(see [Native access](#native-access)); it is a module of its own, not part of `hkdfguard-cache` as
in .NET, so that `hkdfguard-cache` keeps running on Java 21.

A name is a file name: 1-255 ASCII letters, digits, `-`, `_` and `.`, neither starting nor ending
with `.`, and not a Windows device name (`CON`, `PRN`, `AUX`, `NUL`, `COM0`-`COM9`, `LPT0`-`LPT9`,
in any case, with or without an extension), so it can't reach outside the folder or name a device,
on any platform. Any other name (for example `ConnectionStrings:Admin`), a missing
or empty file and a missing folder all return 0, so the cache can sit in a
`ProtectedCacheCollectionImpl` beside other sources - before any secret-store cache, since a
collection asks its sources in order and a source that throws fails the lookup. A missing secret
isn't remembered, so a file added later is found. Names match ignoring ASCII case on every
platform, as values are bound: `DB-PASSWORD` finds the file `db-password`, on Linux too, and a folder
holding both is refused for that name with `InvalidSecretDataException`. A file over 64 KB throws
`InvalidSecretDataException`; any other read failure throws the `IOException` wrapped in an
`UncheckedIOException`. A file is read on the thread that looks it up, as key files are, so
`decryptAsync` reads it there too and returns a completed future. A cached value isn't refreshed:
a changed file is picked up by a new cache instance. Replace a file by writing a new one beside it and renaming it over the old one: a
rename that lands while the file is being checked is checked again, not refused.

## Reading secrets from one JSON file

`JsonSecretsFileReadOnlyCacheImpl` (module `hkdfguard-cache-jsonsecretsfile`) is a
`ProtectedReadOnlyCache` over one JSON file holding every secret, as a pipeline writer's
`writeJsonSecrets` writes it: a single object mapping each name to its already-encrypted, formatted
value. The first lookup reads the whole file through `TrustedFile`, authenticates every value under
its name, and keeps them in memory still encrypted; every later lookup is served from memory:

```java
var secrets = new JsonSecretsFileReadOnlyCacheImpl(Path.of("/etc/myapp/secrets.json"), deployers, ring, new DefaultFormatProviderImpl());

var buffer = new char[256];
int written = secrets.decrypt("Db-Password", buffer); // 0 if the file has no such secret
```

The file is delivered as one, so it is loaded as one: a value that fails authentication, names a
key version the ring doesn't hold, or isn't a non-empty string, and a file that isn't exactly that
object (malformed, not UTF-8, a name that isn't a `FilePerSecretCacheImpl` name, a name twice
ignoring case), fails the whole load - `CryptographicException`, `NoSuchElementException` or
`InvalidSecretDataException` - and nothing is kept. The failure is remembered for five seconds
(`RETRY_AFTER_FAILURE`): lookups in that time fail at once with it, without reading the file, and
the first lookup after reads it again, so a file that stays broken costs one read every few seconds.
Names match ignoring ASCII case; a name that couldn't be one is reported missing, as is every name
while the file (or its folder) is missing. A file over the maximum (1 MB by default, a constructor
argument) throws `InvalidSecretDataException`. Trust, native access and Java 25 are as for
`FilePerSecretCacheImpl` above, and the file is read on the thread that makes the first lookup;
concurrent lookups wait for that one load. A changed file is picked up by a new cache instance.

## Certificate passwords

`NativeSecretSource` (module `hkdfguard-native`, **Linux only**) is a `ProtectedReadOnlyCache` over
passwords written by `hkdfguard protect`: each wrapped under the service's KEK, bound to its secret
name, in a file only the native library reads back. It is what a `CertificateOptionsLoader` reads a
PKCS#12 or PEM file's password from. On macOS keep the certificate in the keychain, and on Windows
in the certificate store; neither needs a password, so there the constructor throws
`UnsupportedOperationException`. It replaces `hkdfguard-systemdcredentials`, which has been
removed.

```java
var passwords = new NativeSecretSource("com.example.orders",
        Map.of("tls-pfx-password", "/etc/hkdfguard/keys/com.example.orders/tls-pfx-password.secret"));
try (var certificate = new CertificateOptionsLoader(passwords).load(options, "tls")) {
    ...
}
```

Secret names are 1-64 lowercase ASCII letters, digits, `.`, `_` and `-`
(`NativeSecretSource.isValidSecretName`); uppercase is refused rather than folded, since the
library binds the exact name, though lookups ignore ASCII case. A name not in the map returns 0.
Nothing is cached: each lookup reads the file and unwraps the password again, into an array zeroed
once copied out. A file the library refuses fails the lookup with an `UncheckedIOException` whose
cause is a `NoSuchFileException`, an `AccessDeniedException` (unreadable, untrusted, or outside the
policy's key file roots, -40) or an `InvalidKeyFileException`; a wrong service or secret name, or
an altered file, fails with a `CryptographicException`.

See [Protect a certificate's password](docs/how-to/protect-a-certificate-password.md).

## Writing secret files in a provisioning pipeline

The five `hkdfguard-pipeline` modules are the other end of `FilePerSecretCacheImpl`: a provisioning
pipeline pulls a fixed list of secrets from a secret store, encrypts each one with a
`PipelineValueEncryptor` as soon as it is read, keeps only the ciphertext, and writes one file per
secret. Every `PipelineDataProtector` is a `PipelineValueEncryptor`. No key ring is involved - the
protector's in-memory key is the only one - and none of them depends on the runtime caches.
`PipelineDataProtectorImpl` (in `hkdfguard-cryptoprovider-managed`) generates a fresh DEK for each
run; no public constructor, method or option takes one, so no two runs share a DEK. Give it the key
version the host will register the key file at, and the algorithm. Once the files are written,
deliver the DEK to the host's `hkdfguard` tool on standard input, and deploy the key file's version,
path and algorithm with the values:

```java
try (var protector = new PipelineDataProtectorImpl(new DefaultFormatProviderImpl(), 3, AeadAlgorithm.AES_256_GCM);
        var token = new StaticVaultTokenSource(CharBuffer.wrap(vaultToken)); // a char[], never a String
        var writer = new HashiCorpVaultSecretPipelineWriterImpl(
                URI.create("https://vault.example.com:8200"), token, protector,
                List.of("myapp/db#username", "myapp/db#password", "myapp/api"),
                null)) { // KV version 2 at "secret", reading the key "value"
    writer.pullSecretsAsync().join();
    writer.writeProtectedSecretFiles(Path.of("out/secrets"));
    // protector.writeDekAsync(...) to hkdfguard wrap --dek-stdin on the host, or to hkdfguard seal-dek;
    // then deploy {Version: protector.getKeyVersion(), Path: ..., Algorithm: protector.getAlgorithm()}
}
```

[Deliver a DEK from a pipeline to a host](docs/how-to/deliver-a-dek.md) walks through both ways
to deliver it - signed, through `hkdfguard seal-dek` and an envelope only the host can open, and
plaintext, piped to `hkdfguard wrap` - and the configuration the pipeline emits. The two-argument
constructor, `PipelineDataProtectorImpl(format, keyVersion)`, means AES-256-GCM. With
ChaCha20-Poly1305 the values are encrypted under a key derived from the DEK, exactly as the native
library derives it, so they decrypt on the host; `writeDekAsync` and `getKeyAsBase64` still hand
over the DEK itself.

**On Linux, the DEK can stay out of the JVM altogether.** `PipelineAgent` (in
`hkdfguard-cryptoprovider-pipelineagent`) is a `PipelineValueEncryptor` too, so every writer takes it in
the protector's place. It drives `hkdfguard-pipeline`, the native library's pipeline tool (0.9.5 or
later): `start` has the tool generate the DEK in an agent process, in locked memory, `encrypt` sends it
one value at a time, and `exportSealed` has it seal the DEK, signed, to each host pinned in `hosts.toml`,
and end. The values are the same as `PipelineDataProtectorImpl`'s.

```java
try (var agent = PipelineAgent.start(PipelineAgentOptions.builder()
        .serviceName("com.company.orders").hostsFile(Path.of("deploy/hosts.toml"))
        .keyVersion(3).algorithm(AeadAlgorithm.AES_256_GCM)
        .build())) {
    // write the secrets, with agent as the writer's protector, then:
    agent.exportSealed(Path.of("out/release"), ExportSealedOptions.signedWith(Path.of("signer.key"), Duration.ofMinutes(15)));
} // ends the agent, unless exportSealed already has
```

Secret values still pass through the JVM, and each secret's name is an argument of the tool's, which
other accounts on the machine may be able to read. Elsewhere than Linux, `start` throws
`UnsupportedOperationException`: use `PipelineDataProtectorImpl`. [Keep the DEK out of the pipeline's
process](docs/how-to/deliver-a-dek.md#keep-the-dek-out-of-the-pipelines-process-linux) shows a whole
run.

A name is the store's name for a secret, optionally with a key it holds after `#`: `myapp/db#password`
reads the password member of a secret holding a JSON object, and `myapp/api` the whole value (or, for
Vault, whose secrets are all sets of keys, its `defaultKey`). Each secret is read once however many
of its keys are listed. A string member is protected as its text; a number, `true` or `false` as its
JSON text; `null`, an object, an array or an empty value counts as missing, and so does a key of a
value that isn't exactly one JSON object. A value that isn't UTF-8 text is refused with
`InvalidSecretDataException`, since the protector encrypts text, and so is an object naming a key twice.

The file name is the secret name with every `/` and `#` replaced by `__` -
`myapp/db#password` is written as `myapp__db__password` - and each value is encrypted bound to that
file name, the name `FilePerSecretCacheImpl` decrypts it under, so a renamed file fails
authentication. A name the store can't hold, or whose file name `FilePerSecretCacheImpl` couldn't
read (1-255 ASCII letters, digits, `-`, `_` and `.`, neither starting nor ending with `.`, and not a
Windows device name such as `NUL` or `com1.txt`), is refused by the
constructor, and so are two names whose file names differ only in case.

### Name the secrets

So that one file name can come from only one secret, the writer's constructor refuses a name that:

| Rule | Refused | Why: it would be the same file as |
|---|---|---|
| 1. Holds `__` | `prod__orders` | `prod/orders` or `prod#orders` |
| 2. Has `_` beside `/` or `#` | `prod_/orders`, `prod/_orders`, `prod_#key`, `prod#_key` | each other (`prod___orders`) |
| 3. Has an empty part: starts or ends with `/`, or holds `//` | `/prod`, `prod/`, `prod//orders`, `prod/#key` | `__prod`, `prod__`, ... |
| 4. Has `/` or `#` in its key | `prod#orders/key`, `prod#a#b` | `prod/orders#key`, `prod/a#b` |

The `IllegalArgumentException` names the secret and the rule. A `_` anywhere else is fine:
`orders_db/api_key#value_1` is `orders_db__api_key__value_1`. A name without `#` that reads
Vault's `defaultKey` isn't checked against rule 4. File names are unchanged for every name still
accepted.

One pair still makes the same file: `a/b` (the secret at the path `a/b`) and `a#b` (the key `b`
of the secret `a`) are both `a__b`. A single writer refuses the two together. If several runs or
writers write into one folder, pass `false` for `replaceExisting`:

```java
writer.writeProtectedSecretFiles(Path.of("/etc/hkdfguard/secrets/myapp"), false);
```

Then the writer writes nothing if anything is already in the folder by one of its files' names, even
in another case, and fails with `FileAlreadyExistsException` naming them, so one run can't replace
another's value. Each file is then put in place by a hard link that fails if anything has appeared
at its name since, and its temporary file is removed. A file system without hard links is refused,
since nothing else there puts a file in place without a chance of replacing another. Empty the folder before writing the next release into it. The
one-argument `writeProtectedSecretFiles(folder)`, the same as passing `true`, replaces each file
in place, which suits a folder only one run writes. `SecretPipelineWriter` declares both; its
default for the two-argument form, kept for implementations written before it, replaces with
`true` and throws `UnsupportedOperationException` with `false`.

A tar archive from `writeProtectedSecretFilesAsync` is unpacked by the remote `tar`, which replaces
files too: unpack into a folder just emptied, or add GNU tar's `--keep-old-files`.

`pullSecretsAsync` reads every secret, one after another, replacing whatever an earlier pull kept;
`getProtectedSecrets()` then holds each encrypted value by file name. Secrets that don't exist, or
have no such key, are all reported together in one `NoSuchElementException` failing the future,
once every other secret has been kept. What was kept can't be written after such a pull - every
`write` method throws `IllegalStateException` - because a release missing a secret should not look
like a complete one; to write it anyway, construct the writer with `allowPartial` (a last constructor
argument, or `HashiCorpVaultPipelineOptions.allowPartial`). Any other failure (access
denied, the store unreachable) fails the future with the store's exception, and nothing is kept.
`writeProtectedSecretFiles` creates the folder if it doesn't exist and writes one UTF-8 file per
secret, without a byte order mark, replacing a file by that name (unless `replaceExisting` is
`false`, above) and leaving every other file as it is; before a pull it throws `IllegalStateException`. Only ciphertext is written, but
`FilePerSecretCacheImpl` refuses a folder or file anyone but administrators and the principals it
trusts can modify, so write where the deployment can set that. The folder must already be one only
this user and administrators can change, all the way up; where it doesn't exist yet, the lowest folder
above it that does is checked before anything is created. On Windows, a folder made directly under a
drive's root usually lets every signed-in user modify it, and is refused; so is one whose permissions let
anyone else change only the files created in it.
Each file is written to a new file beside it, then renamed over the old one, so a reader never sees
it half written. Whatever was there by that name, a symbolic or hard link included, is replaced
rather than written through, so a link planted in the folder can't redirect the write. Where there
are POSIX permissions a written file is never writable by anyone but its owner: a new one is 0644
less what the umask takes away, and one that replaces a file keeps that file's group and other read
permissions and nothing more - a file somebody once left there world-writable doesn't make the new
one so. On Windows the new file takes the folder's inheritable
permissions. The folder itself is used as given: keep it, and the folders above it, out of reach of
untrusted accounts.

`writeJsonSecrets` writes the same values as one JSON file instead, the file
`JsonSecretsFileReadOnlyCacheImpl` reads: one object, a member per file name in ordinal order,
indented, `+` and `/` kept as they are, UTF-8 without a byte order mark - byte for byte what .NET
writes on the same platform, lines ending in the platform's line separator as .NET's
`Environment.NewLine` does (`{}` when nothing was found). A file already there is replaced, in the
same way.

To deliver to another host without a file on this one, write to a process's standard input and
close it once the future completes. `writeProtectedSecretFilesAsync` writes a PAX tar archive of
the files `writeProtectedSecretFiles` would write (one regular file per secret, mode 0644, modified
now; GNU tar and bsdtar both read it), `writeJsonSecretsAsync` the JSON, and the protector's
`writeDekAsync` the key, as base64 ASCII with no line ending, from an array zeroed once written:

```java
var tar = new ProcessBuilder("ssh", "-T", "app-host", "sudo", "-n", "tar", "-x", "--no-same-owner", "-f", "-", "-C", "/etc/hkdfguard/secrets/myapp").start();
try (var stdin = tar.getOutputStream()) {
    writer.writeProtectedSecretFilesAsync(stdin).join();
}
var wrap = new ProcessBuilder("ssh", "-T", "app-host", "sudo", "-n", "hkdfguard", "wrap",
        "-sn", "com.example.orders", "-kf", "/etc/hkdfguard/keys/com.example.orders/v3.key",
        "-g", "orders", "--dek-stdin").start();
try (var stdin = wrap.getOutputStream()) {
    protector.writeDekAsync(stdin).join();
}
```

Each takes what `getProtectedSecrets()` holds when it is called; the stream is flushed and left open.

As in the caches, a secret never becomes a `String`: each writer takes the value out below the SDK,
before the SDK can parse it into one, encrypts it from an array of its own, and zeroes every array
that held it. The writers need Java 25 only because `FilePerSecretCacheImpl`'s file-name rule lives
in `hkdfguard-cache-filepersecret`; they call nothing native.

| Writer | Constructed from | Notes |
|---|---|---|
| `AwsSecretsManagerSecretPipelineWriterImpl` | `SecretsManagerAsyncClient client, protector, secretNames` | The client is yours to build and close (IRSA or EKS Pod Identity on EKS); the capture rides on each request as a plugin, and the SDK unmarshals an empty object. Needs only `secretsmanager:GetSecretValue`. A SecretBinary is refused, and a response naming another secret is refused with `CryptographicException`. |
| `AzureKeyVaultSecretPipelineWriterImpl` | `SecretClientBuilder builder, protector, secretNames` | Builds its own `SecretClient`, changing the builder as `AzureKeyVaultSecretCacheImpl` does (capture policy added, any `HttpPipeline` cleared, log options that never log bodies). Needs only the **Key Vault Secrets User** role. |
| `GoogleSecretManagerSecretPipelineWriterImpl` | `create(projectId, protector, secretNames)` (Application Default Credentials, Workload Identity on GKE), or `SecretManagerServiceSettings settings, projectId, protector, secretNames` | Owns and closes its client. A payload whose CRC32C doesn't match, or a response naming another secret, is refused with `CryptographicException`. Needs only the **Secret Manager Secret Accessor** role. |
| `HashiCorpVaultSecretPipelineWriterImpl` | `URI address, VaultTokenSource tokenSource, protector, secretNames, HashiCorpVaultPipelineOptions options` | KV version 1 or 2, the mount, default key, namespace, timeout, retries, an `HttpClient` and `VaultTlsOptions` (give it a PEM certificate and key: a key store's password needs a key ring) as for `HashiCorpVaultSecretCacheImpl`. The token is plaintext from the source, since there is no key ring yet, and becomes one `String` per request, as `java.net.http` takes headers; the policy needs only `read`. |

Another store needs only a subclass of `SecretPipelineWriterBase` (in `hkdfguard-pipeline`) that
reads one secret and hands its bytes to `protectSecret`; `readSecretAsync` runs that on a virtual
thread unless overridden:

```java
public final class MySecretStoreWriter extends SecretPipelineWriterBase {
    private final MyClient client;

    public MySecretStoreWriter(MyClient client, PipelineValueEncryptor protector, List<String> secretNames) {
        super(protector, secretNames, name -> name.chars().allMatch(Character::isLetterOrDigit), false); // no partial writes
        this.client = client;
    }

    // Encrypt the value into values, or return without doing so if the secret doesn't exist.
    @Override
    protected void readSecret(String name, List<SecretRequest> requests, Map<String, String> values) {
        byte[] secret = client.get(name); // bytes, never a String
        if (secret == null)
            return;
        try {
            protectSecret(secret, secret.length, requests, values);
        } finally {
            Arrays.fill(secret, (byte) 0);
        }
    }
}
```

## Templates with items

`hkdfguard-integration-configurationresolver` fills the `${name}` items in a template, such as a
connection string, from any protected cache, writing each value straight into your `char[]` or
`byte[]`; no secret becomes a `String`. `ResolvingProtectedCacheCollection` can also hold the
templates themselves. It resolves each one on its first lookup and caches the result encrypted, so
later lookups decrypt straight into your buffer:

```java
var secrets = new ResolvingProtectedCacheCollection(ring)
        .addTemplateSource(local)  // holds "Password=${app-config#password}"
        .add(vault);               // a HashiCorpVaultSecretCacheImpl: its values are never templates
```

The values of a source added with `add` are answered exactly as stored. Only a source added with
`addTemplateSource` may hold templates, and a template can name any value in any source, so whoever
can write one value there can read the rest through it. Use it only for a source as trusted as every
secret the collection reaches, and use `allowReferences` to say which names each template may
reference.

See [docs/how-to/resolve-configuration-templates.md](docs/how-to/resolve-configuration-templates.md).

## Caching secrets from a secret store

Four caches read secrets from a remote store on demand: `AwsSecretsManagerSecretCacheImpl`,
`AzureKeyVaultSecretCacheImpl`, `GoogleSecretManagerSecretCacheImpl` and
`HashiCorpVaultSecretCacheImpl`. Each is a `ProtectedReadOnlyCache`. Nothing is fetched up front:
the first `decrypt` or `findMaxDecryptedLength` for a name reads that one secret, encrypts it under
the ring's current key bound to its name, and caches only the ciphertext; later lookups never call
the store. None of them ever lists secrets, so the application needs only read access to the
secrets it uses.

**How long a secret is cached.** By default a fetched secret is served for the life of the cache.
Three things fetch it again, and each fetch replaces everything cached for that secret - its whole
value and every key - so the keys of one secret always come from one read of it:

- `secrets.invalidate("prod/Db-Password")` forgets the secret; the next lookup fetches it. Call it
  after rotating or revoking a secret in the store.
- `RemoteSecretCacheOptions.maxAge` (off by default) fetches a secret again once it is older than
  that. If that fetch fails, the lookup fails: the old value is not served in its place.
- The ring dropping the key a value was encrypted under. A ring's ephemeral keys rotate, and a
  superseded one is removed after its retention, so the cache fetches the secret again under the
  current key rather than failing.

A fetch that finds the secret gone removes what was cached for it.

```java
var options = RemoteSecretCacheOptions.defaults()
        .withMaxAge(Duration.ofHours(1))          // default: null, never expires
        .withMissRetention(Duration.ofSeconds(5)) // the default; Duration.ZERO to fetch on every miss
        .withFetchTimeout(Duration.ofSeconds(30)); // default: null, the SDK client's own timeouts
var secrets = new AwsSecretsManagerSecretCacheImpl(client, ring, null, options);
```

The AWS, Azure and Google caches take the options as a last constructor argument; the Vault cache
takes them through `HashiCorpVaultSecretCacheOptions.builder().cache(options)`. With a fetch
timeout, a fetch that runs longer is cancelled and every lookup waiting on it fails with a
`TimeoutException` (wrapped in a `CompletionException`).

A secret that doesn't exist, or is empty, returns 0, and so does a key a secret doesn't hold. The
miss is remembered for the miss retention (5 seconds by default), during which the name returns 0
without another call to the store; after that it is looked up again. Any other
failure (access denied, the store unreachable) throws the SDK's exception. A name the store can't
hold, such as the configuration path `ConnectionStrings:Admin`, returns 0 without a call, so a
cache can go last in a `ProtectedCacheCollectionImpl` behind other sources.

**A secret never becomes a `String`.** Each cache takes the value out below the SDK, before the
SDK can parse it into one: the AWS and Azure caches read the raw response body into an array of
their own, hand the value to the cache as bytes (`SecretJsonBody`), and give the SDK the body with
the value blanked; the Vault cache reads its response the same way, with no SDK above it; the
Google cache reads gRPC's message into an array of its own instead of gRPC's reused thread-local
buffer, and zeroes it and the payload once the payload is encrypted (and refuses to run with the
Google SDK's payload logging on; see below). Every array that held a value
is zeroed. Out of reach are the HTTP stack's own buffers (TLS decryption, socket reads, Netty's
pools) and, as everywhere on the JVM, copies a compacting collector left behind.

### AWS Secrets Manager

```java
// The application builds, configures and closes the client.
var client = SecretsManagerAsyncClient.create();
var secrets = new AwsSecretsManagerSecretCacheImpl(client, ring, null);

var buffer = new char[256];
int written = secrets.decrypt("prod/Db-Password", buffer); // 0 if the secret doesn't exist
```

The cache and the AWS pipeline writer refuse to send a request over plain `http`
(`IllegalStateException`), wherever the client's endpoint came from - code, a profile or an
`AWS_ENDPOINT_URL` variable - except to a loopback IP address such as `127.0.0.1`, for a local
emulator (not `localhost`). The SDK doesn't show whether an HTTP client you gave it checks
certificates, so never give it one that doesn't.

`GetSecretValue` reads the secret's `AWSCURRENT` version; the principal needs only
`secretsmanager:GetSecretValue` (plus `kms:Decrypt` on a customer managed key that encrypts it).
Names match exactly, as Secrets Manager's do: anything but 1-512 ASCII letters, digits and
`/_+=.@-` returns 0 without a call, so look secrets up by name, not ARN. A response naming a
secret other than the one asked for is refused with a `CryptographicException`, and nothing it held
is cached. A `SecretString` is cached as its UTF-8 bytes and a `SecretBinary` as its bytes. The capture is attached to each request as a
per-request plugin, so the application's client is left as it is and can be shared.

### Azure Key Vault

```java
var builder = new SecretClientBuilder()
        .vaultUrl("https://myvault.vault.azure.net/")
        .credential(new DefaultAzureCredentialBuilder().build());
var secrets = new AzureKeyVaultSecretCacheImpl(builder, ring);
```

`GetSecret` reads the secret's current version; the application needs only the **Key Vault
Secrets User** role (`get`), never `list`. Names are 1-127 ASCII letters, digits and hyphens,
compared ignoring case as Key Vault compares them. A secret is reported missing only on Key Vault's
own 404 (error code `SecretNotFound`): a 404 from anything else on the way - a proxy, a gateway -
propagates as the SDK's `HttpResponseException`, and is not remembered as a miss. A response whose
`id` doesn't name the secret asked for is refused with a `CryptographicException`: the same scheme,
host and port as `vaultUrl`, and the same secret name. There is no way to turn this off. A reverse
proxy, a custom domain or an emulator that hands the vault's own `id` back under another host fails
every read, so point `vaultUrl` at the host the vault reports itself under. The pipeline writer
checks the same way. The cache builds its own `SecretClient` from the
builder you pass - set the HTTP client, retry options and so on there - and changes that builder:
it adds its capture policy, clears any `HttpPipeline` set on it (which would replace that policy),
and sets HTTP log options that never log bodies (the environment's level, with `BODY` becoming
`NONE` and `BODY_AND_HEADERS` becoming `HEADERS`), since the logging policy sees the response before
the capture does. The builder's vault URL must be `https://{vault}...` alone: with a path, query,
fragment or credentials it is refused with an `IllegalArgumentException`. The bearer token is
requested only for the service the vault is part of: a challenge naming any other resource is refused
with a `CryptographicException` before a token is requested, even if the builder had
`disableChallengeResourceVerification()` called. The pipeline writer does the same.

### Google Cloud Secret Manager

```java
try (var secrets = GoogleSecretManagerSecretCacheImpl.create("my-project", ring, null)) { // ADC
    int written = secrets.decrypt("Db-Password", buffer);
}
```

`AccessSecretVersion` reads the secret's `latest` version; the application needs only the
**Secret Manager Secret Accessor** role. Secret IDs match exactly: anything but 1-255 ASCII
letters, digits, hyphens and underscores returns 0 without a call. A payload whose CRC32C doesn't
match the checksum Google returns, or that comes without one, or a response naming another secret,
is refused with a `CryptographicException`; a response message over 1 MiB is refused before it is
read (Secret Manager's payloads are at most 64 KiB). For your own credentials or endpoint, pass `SecretManagerServiceSettings`
to the constructor: its transport must be an `InstantiatingGrpcChannelProvider` (the default),
which the cache keeps as configured and adds its interceptor to. The cache owns the client it
builds, so close it.

**`GOOGLE_SDK_JAVA_LOGGING` must not be `true`.** With it, the Google SDK logs every response as
JSON at DEBUG, secret payloads included, before the cache sees the message, which no zeroing can
undo. The SDK reads the variable once, at startup, and has no supported way to turn its logging
off for one client, so the cache and the Secret Manager pipeline writer refuse to build their
client (`IllegalStateException`) while it is set. To diagnose a connection problem, reproduce it
in a process that handles no real secrets. Don't turn on gRPC's own transport logging either: its
frame logger (`NettyClientHandler` at `FINE`/`DEBUG`) writes each DATA frame's first 64 bytes after
TLS is removed, before the cache's scrubber runs, so a short secret is logged whole.

### HashiCorp Vault

```java
var tokenProtector = ring.createProtector(HashiCorpVaultSecretCacheImpl.TOKEN_PURPOSE);
try (var secrets = new HashiCorpVaultSecretCacheImpl(
        URI.create("https://vault.example.com:8200"),
        StaticVaultToken.protect(tokenProtector, System.getenv("VAULT_TOKEN")), // held encrypted
        tokenProtector,
        ring,
        HashiCorpVaultSecretCacheOptions.builder().mountPath("secret").build(), // KV version 2 unless set to V1
        null)) {
    int written = secrets.decrypt("myapp/db#password", buffer); // 0 if there's no such secret or key
}
```

A Vault secret holds several keys, so a name is the secret's path with the key after `#`; a name
without one reads `defaultKey` (`value` unless set). The token's policy needs only `read`.
Authentication is left to a `VaultTokenProvider`, asked on every fetch, so a provider can log in
and renew however it likes; it hands the token over encrypted by the token protector, and a fetch
given anything else fails with `IllegalStateException` without calling Vault. The token is
decrypted into a `char[]` that is zeroed, but `java.net.http` takes a header only as a `String`,
which Java can't zero: one is made for each request and dropped once it is sent. The address must
be https - plain http is accepted only when the options set `allowLoopbackHttp`, and then only to a
loopback IP address such as `127.0.0.1`, never a name such as `localhost` - and the cache's own
client follows no redirects, which would carry the token elsewhere; a client you supply that follows redirects is refused unless `allowRedirects` is
set. A private CA or a client certificate is set with `tls`, the same `VaultTlsOptions` the
pipeline writer takes; a file it names is read only through its `fileReader`, which decides whether
the file can be trusted ([how](docs/how-to/use-hashicorp-vault-client.md#2-create-a-client)). "Not found" is Vault's own 404 alone: an empty `errors` list, or the
`data.metadata` of a secret whose latest version is deleted. A 404 with any other body (`{}`, a
proxy's page, anything over 64 KiB) is a failure. A failure throws `VaultRequestException` with Vault's status and
errors, never the token. Transient failures (no answer, a timed-out attempt, 429, a 5xx other than
501) are retried `retryCount` times (3-10), backing off from `retryDelay` up to 10 seconds plus a
random 0-100 ms.

### Secrets holding several keys

Every cache reads one key of a secret holding a JSON object - an AWS key/value secret, a JSON
object kept in a Key Vault secret or Google payload, any Vault KV secret - as `secret#key`:

```java
int written = secrets.decrypt("prod/app#api-credential-21", buffer);
written = secrets.decrypt("prod/app#port", buffer);  // "5432"
written = secrets.decrypt("prod/app", buffer);       // the whole JSON text
```

The first lookup of any key fetches the secret once and caches its whole value and every key,
each encrypted on its own and bound to its own name; concurrent lookups of different keys share
that fetch. A string member is cached as its UTF-8 bytes; a number, `true` or `false` as its JSON
text; `null`, an object, an array, an empty string, or a member whose name isn't a key (1-256
printable ASCII characters other than space, `!` and `#`) is left out. A value that isn't exactly
one JSON object is cached whole only; an object naming a member twice is refused with
`InvalidSecretDataException`. Keys match exactly, even in Key Vault. A key the secret doesn't hold
returns 0 and costs a fetch each time it is asked for.

### Reading asynchronously

Every `ProtectedReadOnlyCache` also has `decryptAsync` (into a `byte[]` or `char[]`) and
`findMaxDecryptedLengthAsync`, returning `CompletableFuture`. On a secret-store cache they fetch a
missing secret without blocking the caller: through the SDK's asynchronous call for AWS and Google,
and on a virtual thread for Azure and Vault. `decrypt` blocks until the store answers.
`ProtectedCacheCollectionImpl` asks each source in turn the same way. Every other cache gets them
from the interface, where they call the synchronous members.

Synchronous and asynchronous lookups of the same uncached secret share one fetch. Cancelling a
lookup's future stops it waiting, and cancels the fetch itself only if that lookup started it; a
lookup whose fetch was cancelled by another starts a new one rather than failing.

### Another secret store

All four derive from `RemoteSecretCache` (in `hkdfguard-cache`), which owns fetching, caching,
encryption, name matching and telemetry. Another store needs only a subclass:

```java
public final class MySecretStoreCache extends RemoteSecretCache {
    private final MyClient client;

    public MySecretStoreCache(MyClient client, KeyRing ring) {
        super(ring, SecretNameMatching.EXACT, null);
        this.client = client;
    }

    @Override
    protected boolean isValidName(String name) {
        return name.chars().allMatch(Character::isLetterOrDigit);
    }

    // Hand the value to the sink, or return without doing so if the secret doesn't exist.
    @Override
    protected void fetch(String name, SecretValueSink value) {
        var secret = client.get(name); // bytes, never a String
        if (secret != null)
            value.setBytes(secret);    // zeroed once encrypted
    }
}
```

Override `fetchAsync` too if the client is asynchronous; without it, `decryptAsync` runs `fetch`
on a virtual thread.

## Known limitations

These are the known gaps that remain, by design or because closing them costs more than it buys.
Each says what can happen, when, and what to do about it.

**File trust**

- **Windows: a planted junction can make the process open an SMB connection before the file is
  refused.** On Windows a secret or certificate file Java reads itself (through `TrustedFile`) is
  opened first, and the folders it was reached through
  are checked for reparse points and their ACLs afterwards, against the path the handle really
  opened. A junction planted in a folder on the path that points at a UNC path (`\\server\share`)
  is therefore followed, and an SMB connection made - which can send the service account's NTLM
  credentials to that server - before the read is refused. Planting one needs write access to a
  folder on the path, which the same check refuses, so this only arises where a folder is already
  misconfigured. Block outbound SMB (TCP 445) from servers that don't need it, and restrict
  outgoing NTLM (`Network security: Restrict NTLM: Outgoing NTLM traffic to remote servers`).
- **Windows: some broad groups aren't refused when named in `KeyFileTrust`.** Naming Everyone,
  Authenticated Users, Users, Interactive or Anonymous in `KeyFileTrust.withWindowsPrincipals` is
  refused, since trusting any of them trusts every account. Guests (`S-1-5-32-546`), NETWORK
  (`S-1-5-2`), and a domain's Domain Users, Domain Guests and Domain Computers (RIDs 513, 514 and
  515) aren't on that list, so naming one would be accepted. Name only the deploying account or a
  group that holds only deployers.
- **Windows: anyone who can read a secret file can stop it being read.** A trusted read opens the
  file with read sharing only, so that nothing can write it while it's read; a process that holds it
  open for writing, or opens it with no sharing at all, makes every trusted read fail until it lets
  go. Doing that needs only read access, so keep read access to secret files to administrators, the
  deploying account and the service account.
- **Linux and macOS: a trusted file can be read while it's being written.** Unix has no read-only
  sharing like Windows', so nothing stops a trusted writer rewriting a file while it's read. A
  trusted read checks that only root and `KeyFileTrust` can write the file and every folder above
  it, then opens it once - never through a symbolic link - and refuses it unless the open
  descriptor is the very file (device, inode, owner, group, permissions) that was checked. The
  contents go through a native buffer zeroed after each read. Replace secret and certificate files
  by renaming a new file into place, as the pipeline writer does, rather than rewriting them.
- **Linux and macOS: trusted files must be on a local filesystem.** A network filesystem (NFS, SMB, a
  virtual machine's shared folder) or a FUSE mount shows whatever owner and permissions its server
  chooses, and an NFSv4 ACL (`system.nfs4_acl`) isn't read, so a secret or certificate file on one is
  refused. FUSE is accepted when root or a `KeyFileTrust` user mounted it. On macOS, so is a volume; one
  that ignores ownership is refused. Docker Desktop's bind mounts, which show every file as root's,
  are accepted for development.

**Memory**

- **Names are `String`s.** Secret names, and the names of the keys inside a JSON secret
  (`prod/app#password`), become `String`s, which can't be zeroed and stay in memory until collected.
  Never put secret material in a name.
- **Copies the library can't reach.** What the JVM copies on its own - a compacting collector
  moving an array, the JCE's own copy of a managed key, an HTTP client's TLS and socket buffers -
  isn't zeroed.
- **A `clientCertificateKeyPem` is held for the options' life.** `VaultTlsOptions` keeps that key
  for as long as it lives, since each client built from it reads it again. Use
  `clientCertificateKeyFile`, which is read only while a client is built.

**Native KEKs**

- **A service name alone doesn't say which KEK you get.** The native library wraps under whichever
  KEK the service name resolves to when it is called. Where another process can replace that KEK -
  on macOS in the legacy keychain mode any process of the same user can delete the keychain item
  and create its own under the same name, and on any platform so can whoever is able to provision
  a service - new DEKs would be sealed to the replacement, whose owner can unwrap them. Existing
  key files then fail to open (status -16), so it is noticed on the next read of an old key, not
  on the next write of a new one. To refuse instead, pass `--fingerprint` to `hkdfguard wrap` with
  the 64 hex characters `hkdfguard provision` printed: `wrap` then writes nothing unless the
  service's KEK is that one (see [Deliver a DEK](docs/how-to/deliver-a-dek.md)). A native
  ephemeral key is wrapped by the library itself, under whichever KEK it finds then, with no such
  check.
- **macOS: a machine KEK can be copied by anyone allowed to use it, and retiring it doesn't recall
  a copy.** A machine-scope KEK is readable by the members of the group it was provisioned for,
  which is what lets them use it. `hkdfguard retire` deletes the key; it can't reach a copy a
  member took before. After removing someone from that group, provision a new service name and
  re-wrap under it rather than relying on `retire`.
- **The native tool's setup commands are slow on purpose.** `provision`, `retire` and reading a
  KEK's fingerprint each take at least a second and hold a process-wide lock (see the native
  libraries' READMEs for why). Encrypting and decrypting aren't affected, and this library
  never makes the setup calls.

**Cryptography**

- **A cloned or restored machine can repeat nonces: restart the application after either.**
  Every encryption uses a random 96-bit nonce, and AES-GCM and ChaCha20-Poly1305 break if one key
  ever encrypts twice with the same nonce. Cloning a running virtual machine, restoring a memory
  snapshot, or checkpointing and restoring a container copies the random generator's state along
  with the keys in memory - the native library's sessions as well as managed ephemeral keys - so
  two copies can go on to produce the same nonces under the same key. For managed keys, on Windows
  the JDK's default generator keeps its state in the process, so the copies repeat until one is
  restarted; on Linux and macOS each nonce is drawn through the kernel's generator, which a copy
  also shares until the kernel reseeds it. Linux 5.18 and later reseed at once when the hypervisor
  reports the clone, and nothing else does so promptly. Start clones from
  a stopped image, not a running one. After a restore or a clone of a running machine, restart the
  process before it encrypts: that gives it new ephemeral keys and a freshly seeded generator.
  Decryption is not affected.
- **A value is bound to its name, not to where it is stored.** The file-per-secret folder, the
  JSON secrets file, the pipeline's output and Spring configuration all bind a value to its name
  with `ProtectedConfigurationPurpose.forKey(name)`, and to nothing else. A value encrypted for
  `Db-Password` in one of them therefore decrypts as `Db-Password` in any other that uses the same
  key ring. Someone who can write to one trusted store could copy in a value taken from another
  under the same name. Give two different secrets two different names across every store that
  shares a key ring, and keep write access to each store to the pipeline that deploys it. Binding
  the store as well would change the encrypted format in every port, so it is not done yet.

**Secret stores**

- **A KV version 1 engine read as version 2 reports every secret missing.** The opposite mistake
  fails loudly, with a `VaultRequestException` saying which version the engine is; this one can't be
  told apart from a missing secret without permission to read the mount's configuration.

**Behaviour that differs from .NET**

The PEM key scheme allowlist, the Vault `redirectOrigins` list, the Vault
response size cap, the KV version mismatch error, the Vault TLS skip-verify warning, the Unix ACL
checks, the stricter Vault client 3xx and path rules, and ASCII-only case folding in
certificate subjects are in this library and not yet in .NET's.

## Upgrading from 0.9.2

This release moves every encryption and decryption under a key file into the native library.
This repository keeps no separate release notes; this section is the list of breaking changes.

**Hosts**

- **The native library 0.9.4 or later** on every host. The loaders refuse anything older, with
  `SecurityException`. On Linux the version is the one the library states itself, which it does from
  0.9.5 on. For 0.9.4 it is the installed dpkg or RPM package's, so a 0.9.4 library copied from the
  container overlay image or the tarball is refused; 0.9.5's loads.
- **Key files wrapped by 0.9.4.** Its wrapped payload records when the DEK was created. A key file
  or protected-secret file written by an earlier build fails with `InvalidKeyFileException`
  (status -35, "must be wrapped again"): deliver the DEK to `hkdfguard wrap` again, or redeploy.
- **Key files beneath a key file root.** The library opens a key file or protected-secret file
  only beneath a folder its policy lists in `[key_files] roots` (on Linux `/etc/hkdfguard/keys` and
  `/var/lib/hkdfguard/keys` by default; macOS `/Library/Application Support/HkdfGuard/keys`;
  Windows `%SystemDrive%\HkdfGuardKeys`). Any other path fails with `AccessDeniedException`
  (status -40, `FILE_OUTSIDE_ROOTS`). Give each service its own folder there, such as
  `/etc/hkdfguard/keys/com.example.orders/`, or add its folder to `roots`; setting `roots`
  replaces the defaults.

**Modules**

| 0.9.2 | Now |
|---|---|
| `hkdfguard-cryptoprovider-aesgcm256` | `hkdfguard-cryptoprovider-managed` (JCE, no BouncyCastle): `ManagedCryptoProviderFactory`, `PipelineDataProtectorImpl` |
| `hkdfguard-keywrapping-v1` | `hkdfguard-native-interop` (the loader and binding) and `hkdfguard-native` (`NativeCryptoProviderFactory`) |
| `hkdfguard-keywrapping-awskms`, `-azurekeyvault`, `-googlekms`, `-hashicorpvault` | Removed. A pipeline delivers each DEK to the host's `hkdfguard` tool instead: see [Deliver a DEK](docs/how-to/deliver-a-dek.md) |
| `hkdfguard-systemdcredentials` | Removed. Certificate passwords come from `hkdfguard protect` files through `NativeSecretSource` (Linux): see [Protect a certificate's password](docs/how-to/protect-a-certificate-password.md) |

**Building a ring**

- `withKeyWrapper` and the `KeyWrapper` interface are gone: pass
  `withCryptoProviderFactory(new NativeCryptoProviderFactory())`, which opens key files in the
  native library. `AesGcmCryptoProviderFactoryImpl` is `ManagedCryptoProviderFactory`, for managed
  ephemeral keys only.
- `withKeyRefreshInterval`, `withMaxRefreshFailures`, `withFailOpenOnRefreshFailure` and
  `withKeyFileMaxAgeDays` are gone, as are `keyRefreshInterval`, `maxRefreshFailures`,
  `failOpenOnRefreshFailure` and `keyFileMaxAgeDays` in `HkdfGuardOptions` and their
  `hkdfguard.*` Spring properties - which, being unknown now, fail validation and startup. Refresh
  and fail-open are the native policy's `[session]` table; key age is its `[payloads]` table (see
  [Key rotation](#key-rotation)).
- New: `withAlgorithm`, `withEphemeralKeyStorage`, and an algorithm argument on `withKeyFile` and
  `withEphemeralKey`; `algorithm`, `ephemeralKeyStorage` and `keyFiles[].algorithm` in the options.
  The default stays AES-256-GCM, so existing key files and values need no change.
- `AesGcmPipelineDataProtectorImpl` is `PipelineDataProtectorImpl`, which also takes an algorithm.
- `KeyRing` has a new default method, `addRotationCallback(IntConsumer)`, which does nothing. A
  custom `KeyRing` still compiles, but a `ProtectedCacheImpl` over it isn't told of rotation, so
  its values fail once their key retires: implement it (holding the callback weakly and calling it
  with each new current version, before the superseded key can retire) if the ring retires keys.
  `KeyRingImpl` implements it. Values cached by `ProtectedCacheImpl`, the secret-store caches and
  `ResolvingProtectedCacheCollection` no longer fail with `NoSuchElementException` once the key
  they were cached under retires.
- A custom `CryptoProvider` now takes and returns the value form (the base64 text after
  `enc::v{n}::`, as ASCII bytes), and a custom `EncryptedFormatProvider`'s `format` takes a value
  and its length.

- `Utf8Utility.encode` refuses text with an unpaired surrogate, with `IllegalArgumentException`, where it
  used to encode U+FFFD in its place: malformed text now fails to encrypt instead of changing. `encodeStrict`,
  which did this, is gone: call `encode`.
- A protector's name can't start with `HkdfGuard.`, which HkdfGuard keeps for its own use, apart from the
  purposes it publishes: `ProtectedConfigurationPurpose`, `HkdfGuard.Integration.*` and `HkdfGuard.Cache.*`.
- One key file can't be registered at two versions.
- Managed keys and `PipelineDataProtectorImpl` use the JDK's `SunJCE` and `SUN` providers by name,
  whatever is before them in the provider list. A Java runtime with either removed, as some FIPS
  configurations have, now fails to create one.

**Vault**

- `HashiCorpVaultSecretCacheImpl` and `HashiCorpVaultSecretPipelineWriterImpl` refuse a 200 that
  lacks Vault's envelope - an object at `data.metadata` for KV version 2, at `data` for version 1 -
  with an `InvalidSecretDataException`. It used to read as a missing secret, so a collection went on
  to its next source. `SecretJsonBody.captureKeys` takes such a required object too.
- A 404 means a missing secret only when its body is Vault's: `{"errors":[]}`, or one without
  `errors` that has an object at `data.metadata`. Any other - `{}`, `{"message":"not found"}`, a
  body over 64 KiB - used to read as missing too, and now fails with a `VaultRequestException`.
- A mount path with a segment that is Vault's own API - `sys`, `auth` or `identity` - is refused, with
  `IllegalArgumentException`, and so is such a secret path for KV version 1: under a namespace it could
  call that API. If an engine really is mounted there, set `allowReservedMountSegments`; the mount path's
  first segment is refused even so. A cache lookup of such a name fails rather than reporting the secret
  missing, so a collection doesn't go on to its next source.
- `VaultClientOptions.fromEnvironment` refuses `VAULT_SKIP_VERIFY=true`, and any of `VAULT_CACERT`,
  `VAULT_CACERT_BYTES` and `VAULT_CAPATH`, with `IllegalArgumentException`: whoever sets them chooses which
  server gets the token. Unset them and give the certificates in `VaultTlsOptions`, or allow them with
  `fromEnvironment(tokenProtector, keyRing, allowInsecureFromEnvironment, allowCaFromEnvironment)`.
- Every file `VaultTlsOptions` names, those the `VAULT_*` variables name included, is read only through the
  `fileReader` you set; without one it fails with `IllegalArgumentException`. Use `TrustedFile` in
  hkdfguard-securefile, which checks who can change the file (it needs Java 25), or
  `VaultFileReader.unchecked()` for a file already protected some other way. A file may be at most 1 MiB.
- `VaultTlsOptions` refuses a PKCS#12 trust store or client key store its password doesn't protect:
  one with no MAC, or with a private key in the clear. JKS stores are unaffected.

**Other secret stores**

- The AWS Secrets Manager cache and pipeline writer refuse a plain-http endpoint, with
  `IllegalStateException`, except to a loopback IP address such as `127.0.0.1` - never the name `localhost`,
  so a local emulator needs the address.
- The Azure Key Vault cache and pipeline writer refuse a vault URL that isn't `https` and the vault's
  address alone (`IllegalArgumentException`), and a sign-in challenge that asks for another service's
  token (`CryptographicException`).
- The Google Secret Manager cache and pipeline writer aren't created while the `GOOGLE_SDK_JAVA_LOGGING`
  environment variable is `true` (`IllegalStateException`), since the SDK would log every secret it reads.

**Files and folders**

- **Linux and macOS: trusted files must be on a local filesystem.** `TrustedFile`, and so the file caches
  and certificate files, refuses one on a network filesystem (NFS, SMB, Ceph, AFS and others), on a cluster
  filesystem (Lustre, GPFS, BeeGFS, OCFS2, GFS2, OrangeFS, PanFS, StorNext, ACFS, Ibrix), in a virtual
  machine's shared folder, or on a FUSE mount or macOS volume that neither root nor a trusted user mounted.
- `FilePerSecretCacheImpl` matches names ignoring ASCII case on Linux too, and refuses, with
  `InvalidSecretDataException`, a name the folder holds two files for in different cases.

**Pipeline writers**

- After a pull that found no value for some of the secrets, writing them fails with
  `IllegalStateException`. To write what was found, make the writer with `allowPartial` (its last
  constructor argument, or `HashiCorpVaultPipelineOptions.allowPartial`). A subclass of
  `SecretPipelineWriterBase` passes it to the base constructor.
- The writers' constructors, and `SecretPipelineWriterBase`'s, take a `PipelineValueEncryptor`, which
  every `PipelineDataProtector` is and which `hkdfguard-cryptoprovider-pipelineagent`'s new
  `PipelineAgent` is too. Code that calls them needs only recompiling.
- The output folder, and every folder above it, must be one only this user and the administrators can
  change, with no link on the way; otherwise nothing is written (`AccessDeniedException`). It used to be
  trusted as given. On Windows a folder made directly under a drive's root usually fails this. The check
  needs `--enable-native-access` for hkdfguard-securefile and hkdfguard-platform.
- `writeProtectedSecretFiles(folder, false)` fails on a filesystem without hard links, such as FAT or
  exFAT, where a file that appeared meanwhile could have been replaced.

**Certificates**

- `CertificateOptionsLoader` refuses a PEM certificate file that also holds a private key. Split a
  combined certificate-and-key file in two. It also refuses a PKCS#12 file with a private key in the
  clear, which the JDK passes over: export it again with the key encrypted, or without it.
- A PEM key is decrypted and read only by the JDK's own providers (`SunJCE`, `SunRsaSign`, `SunEC`,
  `SUN`), whatever else is before them in the provider list. A Java runtime with the one needed
  removed, as some FIPS configurations have, now fails with a `CryptographicException` that names it.
- New: `CertificateOptions.Thumbprint` pins the certificate to load, by SHA-1 or SHA-256, wherever it
  comes from (see [Loading a certificate](#loading-a-certificate)).

**Loading the native library**

- **Linux: the `java` launcher's `DT_RPATH` is checked**, so a JDK installed where anyone but root
  can write no longer loads the library. Install it as root (see [Native access](#native-access)).
- **macOS: a per-user install is refused** (`SecurityException`) unless the application calls
  `HkdfGuardNative.allowMacUserInstall()` before its first native call, since anything running as the
  user can replace it. For development only; install system-wide in production.
- macOS: `DYLD_FALLBACK_LIBRARY_PATH` and `DYLD_FALLBACK_FRAMEWORK_PATH` refuse the load whenever
  they are set.
- Windows: a signer's certificate the revocation provider reports revoked (`CRYPT_E_REVOKED`), or
  this machine explicitly distrusts (`TRUST_E_EXPLICIT_DISTRUST`), refuses the load.

**Telemetry**

- Every decrypt through `ProtectedCacheImpl`, a secret-store cache or another `ProtectedCacheBase`
  is counted in `hkdfguard.cache.operations`, as `success`, `not_found` or `error`; dashboards that
  sum the counter without filtering on the operation will rise. A stored value that can't be
  decrypted is logged as event 2, `OperationFailed`.
- Event 1 (`{operation} completed for {name}`, with sensitive logging on) is logged only once the
  operation has succeeded. It used to be logged first, so it appeared for failures too. The name
  goes through `LogText.quote`, there and in the span event's `hkdfguard.name`, so one holding a
  line break can't forge a log entry.

**Templates**

- **Breaking: `ResolvingProtectedCacheCollection.add` no longer resolves templates.** A source added
  with it has its values answered exactly as stored, `${...}` and `$${` included, as in .NET. Add
  the source holding your templates with the new `addTemplateSource`. Nothing fails to compile: a
  connection string that isn't switched over is returned with its `${...}` still in it.
  `addValuesOnly` is now the same as `add`, and deprecated.
- **`ResolvingProtectedCacheCollection.invalidate` forgets every ASCII-case spelling** of the name:
  `invalidate("conn")` left `Conn` holding the value resolved before a rotation. The collection keeps
  at most eight spellings of one name (`MAX_CACHED_SPELLINGS`), forgetting the oldest, so lookups
  can't cache one value once per spelling.
- **`allowReferences` policies see both names in ASCII upper case.** A policy that compares with
  lower-case names changes meaning without failing to compile: an allow-list such as
  `(t, k) -> k.startsWith("app.")` now refuses everything, and a deny-list such as
  `(t, k) -> !k.equals("root-token")` now allows everything, `root-token` included. Compare with
  upper-case names (`"APP."`, `"ROOT-TOKEN"`), and prefer an allow-list (see
  [Resolve configuration templates](docs/how-to/resolve-configuration-templates.md)).

**Telemetry and logging**

- The `HkdfGuard.CryptoProvider.AesGcm256` instrumentation scope is `HkdfGuard.CryptoProvider.Managed`,
  its spans `hkdfguard.crypto_provider_managed.*`, each with an `hkdfguard.algorithm` attribute;
  no alias is kept. The key-wrapping scope, the `background_refresh` span, its
  `hkdfguard.key_access_suspended` event (`EventNames.KEY_ACCESS_SUSPENDED`) and the
  `consecutive_failures` and `key_file.path` attributes are gone with what produced them.
- Log events 3-5 (refresh), 12-13 (key file age), `FailOpenEnabled` and `KeyWrapperWithoutContext`
  are gone. An entry's event id is the `event.id` key-value (was `hkdfguard.event_id`), and its
  name the new `event.name`: update any log query or alert that uses them.
  `BackgroundTaskTerminated` is event 22 (was 11). The Vault client's entries carry them too:
  `Retrying` (1), `FollowingRedirect` (2) and `CertificateVerificationSkipped` (3). Event 14 is now `EphemeralKeyRotationStarted`, and 15-19 report native key state (see
  [Differences from .NET, by design](#differences-from-net-by-design)).

## Building

```
./mvnw verify        # mvnw.cmd on Windows
```

Releases are published to Maven Central by `.github/workflows/release.yml` when a version tag is
pushed: see [Publish a release to Maven Central](docs/how-to/publish-a-release.md).

## Pipeline agent tests

`hkdfguard-cryptoprovider-pipelineagent`'s tests run `PipelineAgent` against a fake tool, on Linux.
`hkdfguard-pipeline`'s `PipelineAgentIntegrationTest` runs it end to end against the real
`hkdfguard-pipeline` tool, and is skipped without one. It needs no installed library or provisioned
service, only a checkout of `hkdfguard-native-linux` and Rust to build it with:

```bash
scripts/check-pipeline-agent.sh ../hkdfguard-native-linux
```

CI runs that script against a commit of `hkdfguard-native-linux` pinned in `build.yml`. Nothing moves
that commit automatically: when the tool changes, update it there, so that CI tests the agent against
the new one.

## Native integration tests

The native integration tests make real calls against an installed native library (0.9.4 or later)
and a provisioned service. Every test that can't run here is reported as skipped, with the reason,
never as passed:

| Module | Tests | What they check |
|---|---|---|
| hkdfguard-native | `NativeKeyFileIntegrationTest` | The shared AEAD vectors' DEK, delivered with `hkdfguard wrap --dek-stdin`, decrypts every vector under both algorithms; round trips; wrong AAD, flipped bits and truncation refused; missing, untrusted, wrong-service and pre-0.9.4 key files; and, with `HKDFGUARD_TEST_KEY_FILE_ROOTS=1`, a key file outside every root refused with -40 |
| hkdfguard-native | `PipelineToHostIntegrationTest` | `PipelineDataProtectorImpl`, under each algorithm, writes values and pipes its DEK to `hkdfguard wrap`, and a ring over the key file reads every value back |
| hkdfguard-native | `NativeEphemeralKeyIntegrationTest` | Native ephemeral keys round-trip under each algorithm, two don't read each other's values, and a service with no KEK fails `buildAsync` |
| hkdfguard-native | `NativeEndToEndTest` | A tampered or plaintext key file opens no session; a ring holding a key file and a native ephemeral key; a protected cache over native keys |
| hkdfguard-native | `NativeSecretSourceIntegrationTest` | Linux: a password written by `hkdfguard protect` reads back, and is refused under another secret name or service. Elsewhere: construction is refused |
| hkdfguard-native-interop | `LinuxNativeLibraryLoaderSystemTest`, `WindowsNativeLibraryLoaderTest`, `MacOsNativeIntegrationTest` | Each platform's loader against this machine and the installed library |
| hkdfguard-native-interop | `NativeProcessHardeningTest` | Hardening the test JVM itself (see below) |

`HKDFGUARD_TEST_SERVICE` names the service. On Windows and macOS it defaults to
`com.hkdfguard.integration.test.221`, which every HkdfGuard port shares, when the installed
`hkdfguard status` reports it provisioned; on Linux it must be set. Setting it means the native
tests must run. `HKDFGUARD_TEST_SERVICE_OTHER` names a second provisioned service for the
cross-service checks (otherwise they use a service that is never provisioned). The tests only ever
use a provisioned KEK: they never create or delete one.

```bash
HKDFGUARD_TEST_SERVICE=com.hkdfguard.integration.test.221 \
HKDFGUARD_TEST_SERVICE_OTHER=com.hkdfguard.integration.test.221.other \
./mvnw verify
```

**Where the tests' key files go.** The library opens key files only beneath its key file roots, so
the tests write them in a private folder beneath one (`NativeKeyFileDirectories`, in
hkdfguard-test-support), one subfolder per run, and skip the key-file tests, saying why, when that
folder is missing:

| Platform | Folder | Made by |
|---|---|---|
| macOS | `~/.hkdfguard/java-tests` | The tests, on first use. `~/.hkdfguard` is a key file root only while no policy is installed (development mode); a Mac with a policy must list it in `KeyFileRoots` |
| Linux | `/var/lib/hkdfguard/keys/<user>-tests` | `scripts/provision-linux-test-key.sh` (below), or root, once: `sudo install -d -m 0700 -o "$USER" -g "$(id -gn)" /var/lib/hkdfguard/keys/"$USER"-tests` |
| Windows | `%SystemDrive%\HkdfGuardKeys\<user>-tests` | An administrator, once, granting SYSTEM, Administrators and the test account full control and nobody else anything (below). Only the default root is used: a host whose `KeyRootPaths` moves it must make the folder under the default root too |

```powershell
# elevated; replace <user> with the test account
$folder = "$env:SystemDrive\HkdfGuardKeys\<user>-tests"
New-Item -ItemType Directory -Force $folder | Out-Null
icacls $folder /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "<user>:(OI)(CI)F"
```

The Windows library trusts the test account's own key files only under the developer security
model (`SecurityModel` = 1) or, under the production model, when the account is a direct member of
`HkdfGuardDeployers`.

`HKDFGUARD_TEST_KEY_FILE_ROOTS=1` turns on the test that a key file outside every root is refused
(-40). It is opt-in because the library's answer can't tell a build without roots from a broken
one. The Spring Boot starter's tests don't see the process environment, so these variables never
reach its `hkdfguard.*` properties.

**Linux.** The package installs no policy, so nothing can be provisioned until root adds one.
`scripts/provision-linux-test-key.sh` (hkdfguard 0.9.4 or later), run once with `sudo` on a TPM
host from the account that runs the tests, writes a test policy (the developer security model,
every TPM Name pinned), provisions `com.hkdfguard.integration.test.221` and
`com.hkdfguard.integration.test.221.other`, and creates the tests' key file folder, above. It is
the same script every HkdfGuard port ships, under its own marker, and each accepts a policy the
others wrote, so one host runs every port's native tests against the same two KEKs. Re-running it
keeps both keys; `--service` provisions another pair, `--reprovision` replaces them and `--remove`
retires them and removes its policy (`--help` for the rest). The installed-library loader tests
also need the `libhkdfguard1` package.

**Windows.** Install the HkdfGuard native package, then provision the test KEK once, from an
elevated PowerShell at the repository root:

```powershell
./scripts/provision-windows-test-key.ps1
.\mvnw.cmd verify
```

The script runs the installed `hkdfguard.exe provision`, after checking it is the signed tool from
its fixed install location. It is safe to re-run: an existing KEK is re-verified, not replaced.
It also retires the legacy test KEK `com.hkdfguard.native.windows.test`, after asking
(`-KeepLegacyKey` keeps it). `-Remove` retires the test KEKs instead, each only after
`hkdfguard status` confirms its fingerprint; `-WhatIf` shows what either would delete. If the KEK
exists but your account may not use it, add the account to the `HkdfGuardUsers` group (then sign
out and in), or run the tests elevated.

**macOS.** The installed-library tests need `libhkdfguard.dylib` at
`/Library/Application Support/HkdfGuard/v1` (or `~/.hkdfguard/v1`, which the tests allow) and `hkdfguard` beside it. The
first call from the test JVM can raise a keychain dialog (click "Always Allow"); it is made with a
60-second deadline, so a dialog nobody answers fails the run instead of hanging it.

**Sessions.** A process may hold the policy's `max_sessions` key-file sessions (8 by default), and
the library keeps each until its idle timeout, so the hkdfguard-native tests open at most seven key
files between them. On Windows each session also locks 28 KiB of RAM, and a process's default
minimum working set fits only about six, so the test JVM raises its own working set before the first
native test (`WindowsLockedMemory`, in hkdfguard-test-support), as the library asks of every host.

**Process hardening.** This module's test JVM runs with `-XX:+DisableAttachMechanism`, which
`NativeProcessHardening.apply()` requires. Two tests start a hardened child JVM and attach to it
with `jcmd`, whenever the native library is installed: with the flag `jcmd` must fail, and on
Linux and macOS, with `ALLOW_DEBUGGING` and no flag, it must succeed, which is why `apply()` checks
the flag. `NativeProcessHardeningTest`'s Windows and Linux tests harden the test JVM itself, so
they run only with `HKDFGUARD_TEST_PROCESS_HARDENING=1` (and the native library installed). Run them on their own, each in its own JVM, since the plain and strict forms can't be
undone:

```bash
export HKDFGUARD_TEST_PROCESS_HARDENING=1
./mvnw -pl hkdfguard-native-interop -am test -Dsurefire.failIfNoSpecifiedTests=false -Dtest='NativeProcessHardeningTest#apply_OnWindows_ClosesTheProcessToItsOwnAccount'
./mvnw -pl hkdfguard-native-interop -am test -Dsurefire.failIfNoSpecifiedTests=false -Dtest='NativeProcessHardeningTest#apply_OnWindows_WithRequireProtectedSignature_Succeeds'
./mvnw -pl hkdfguard-native-interop -am test -Dsurefire.failIfNoSpecifiedTests=false -Dtest='NativeProcessHardeningTest#apply_OnLinux_*'
```

The secret-store caches and pipeline writers have integration tests of their own against real
stores (`HKDFGUARD_TEST_AWS_*`, `HKDFGUARD_TEST_AZURE_*`, `HKDFGUARD_TEST_GOOGLE_*`,
`HKDFGUARD_TEST_VAULT_*`), skipped unless their variables are set.
