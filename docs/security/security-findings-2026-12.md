# Security review findings: December 2026

| | |
|---|---|
| Reviewed | 2026-12-22 |
| Commit | `194a8fa` on `feature/AddNativeEncryptDecrypt` |
| Scope | All 27 library modules (about 36,000 lines of main source), the Vault client generator, the build and release workflows, the POMs and the scripts |
| Result | No critical or high findings. 3 medium, 20 low, 17 informational |

## Summary

The core cryptography is sound. Nonces, key separation, AAD binding, the value format, the
encryption budget and key rotation all hold up, and no path was found that yields plaintext, a
key, or one secret's value under another name to the attackers in the threat model below.

The findings fall into four groups:

- **A documented protection that the code does not fully deliver.** Process hardening does not
  close the JVM's own attach channel (M-1), and the Google modules do not guard against the
  Google SDK logging secret payloads (M-2).
- **Release process.** The hardened release workflow exists only on this branch; `main` still
  carries the weaker one (M-3).
- **Guards that can be bypassed or fail open at the edges.** The Vault reserved-mount guard, the
  template reference policy's documented example, the Azure cache's retry handling.
- **Doc/code mismatches and memory-hygiene gaps.** Mostly places where a secret or a server's text
  takes a path the README says it never takes.

### How to read the confidence column

Nothing was executed: the review machine had no JDK and no native library, so every finding comes
from reading the code. "Confirmed" means the code and the documentation it contradicts were both
read. "Needs runtime test" means the finding also depends on JDK, SDK, Spring or operating system
behaviour that was checked against source or bytecode where possible, but not run.

### Threat model used

- A local unprivileged user, or a lower-privileged service account on the same host, who can
  create files and links in writable places and race file operations.
- Someone who can supply ciphertext values, secret names, template text or mount paths to the
  application.
- A network party or remote store that returns crafted responses.
- Someone who can read logs, exception messages, telemetry, Actuator endpoints or heap dumps.
- Root, Administrator and SYSTEM are trusted.

Trade-offs the README states outright (managed keys protected only by process memory, values
served until invalidated, soft-fail revocation, and so on) are not listed as findings.

## Findings at a glance

| ID | Severity | Finding | Confidence |
|---|---|---|---|
| M-1 | Medium | Process hardening leaves the JVM attach mechanism open on Linux and macOS | Needs runtime test |
| M-2 | Medium | Google SDK debug logging can write secret payloads to the log | Confirmed (gax bytecode read) |
| M-3 | Medium | The hardened release workflow is not on `main` | Confirmed |
| L-1 | Low | Azure cache: a value from a refused attempt can be cached by a later attempt | Confirmed |
| L-2 | Low | Vault reserved-mount guard checks only the first path segment; cache and pipeline have no guard | Confirmed |
| L-3 | Low | `VAULT_SKIP_VERIFY` in the environment disables certificate verification | Confirmed |
| L-4 | Low | `VaultClient.close()` does nothing when the `HttpClient` was supplied | Confirmed |
| L-5 | Low | Health indicator passes unredacted exception messages to the log and the health payload | Needs runtime test |
| L-6 | Low | The documented `allowReferences` example allows everything for a name without a `.` | Confirmed |
| L-7 | Low | `allowReferences` sees the key as spelled; sources match ignoring ASCII case | Confirmed |
| L-8 | Low | External text reaches exception messages without `LogText.quote` | Confirmed |
| L-9 | Low | `TrustedFile` on Linux and macOS: no writer exclusion, reopened by path, unzeroed read buffer | Confirmed |
| L-10 | Low | Azure: the response body can be collected into an SDK array that is neither bounded nor zeroed | Needs runtime test |
| L-11 | Low | `FilePerSecretCacheImpl` grows without bound on case-insensitive file systems | Confirmed |
| L-12 | Low | `RadiusLoginWithUsernameRequest.password` is a `String` | Confirmed |
| L-13 | Low | `hkdfguard.service-name=false` builds no key ring and passes the startup check | Needs runtime test |
| L-14 | Low | Advisory allow-list wildcards cover the plugin that runs beside the signing key | Confirmed |
| L-15 | Low | The signing key is visible to every plugin in the release build | Confirmed |
| L-16 | Low | Maven Central publish runs before attestation and the GitHub release | Confirmed |
| L-17 | Low | The release gate never runs the native library tests | Confirmed |
| L-18 | Low | Dependabot proposes updates daily with no cooldown | Confirmed |
| L-19 | Low | Pipeline: secret names of 234 to 255 characters pass validation but cannot be written | Confirmed |
| L-20 | Low | Managed keys: `SecretKeySpec.destroy()` never succeeds, so the JCE copy outlives `close()` | Confirmed (OpenJDK 21 and 25 source read) |

Informational findings are listed in [their own section](#informational).

---

## Medium

### M-1. Process hardening leaves the JVM attach mechanism open on Linux and macOS

**Location**
- `hkdfguard-native-interop/.../nativelib/interop/NativeProcessHardening.java:20-34` (claims), `:54-64` and `:91-103` (`apply`)
- `README.md:755-760`

**Issue.** The Javadoc and README say that after `NativeProcessHardening.apply()`, "debuggers,
jcmd, jstack and other attach-based tools, and crash dumps stop working". `apply()` only calls the
native library's `hardenProcess` and checks its status. On Linux that sets the core limit to zero
and clears the dumpable flag; on macOS it denies debugger attachment. HotSpot's Attach API uses
neither ptrace nor `/proc/<pid>/mem`: it uses a signal, a marker file and a UNIX socket in the
temporary directory, authenticated by peer uid. Nothing in the library checks or disables it, and
the repository never mentions `-XX:+DisableAttachMechanism`.

**Impact.** A process running as the service's own uid can run `jcmd <pid> GC.heap_dump` or load an
agent, and obtain every plaintext, decrypted secret and managed ephemeral DEK in the heap. That is
the same-user barrier the hardening is documented to provide. `-XX:+HeapDumpOnOutOfMemoryError`,
JFR and `hs_err` files write heap or stack contents by other routes. Windows is not affected in
the same way, because attach there needs thread injection, which the hardened process denies.

**Recommendation**
1. In `apply()`, read `DisableAttachMechanism` through `HotSpotDiagnosticMXBean.getVMOption` and
   throw, or at least warn as the Windows thread case already does, unless it is true.
2. Document `-XX:+DisableAttachMechanism`, `-XX:-EnableDynamicAgentLoading` and
   `-XX:-HeapDumpOnOutOfMemoryError` as required companions of process hardening.
3. Add a Linux test that attempts an attach against a hardened JVM. That test also settles this
   finding's confidence.

### M-2. Google SDK debug logging can write secret payloads to the log

**Location**
- `hkdfguard-cache-googlesecretmanager/.../GoogleSecretManagerSecretCacheImpl.java:245-262`, `:291-303`
- `hkdfguard-pipeline-googlesecretmanager/.../GoogleSecretManagerSecretPipelineWriterImpl.java:241-258`, `:287-306`
- `README.md:1171-1178`, `:1228-1236` (the claims)

**Issue.** Both modules add one thing to the gRPC channel: `ReceiveBufferScrubber`, which zeroes
the receive buffer. gax always installs its own `GrpcLoggingInterceptor`. When
`GOOGLE_SDK_JAVA_LOGGING=true` and its logger is at DEBUG, that interceptor prints each parsed
response as JSON, including `payload.data`, before the library's code sees the message. Zeroing
the `ByteString` afterwards does not help. The Azure modules force the equivalent body logging
off; the Google modules have no guard.

**Impact.** An operator who turns on Google SDK debug logging to diagnose connectivity writes
every fetched secret to the log, and leaves immutable `String` copies in the heap. This
contradicts the README's statement that a secret never becomes a `String`.

**Recommendation.** At construction, refuse (or warn loudly) when
`com.google.api.gax.logging.LoggingUtils.isLoggingEnabled()` is true, and document the switch in
the README beside the existing claims.

### M-3. The hardened release workflow is not on `main`

**Location**
- `.github/workflows/release.yml` on this branch against `origin/main`
- `docs/how-to/publish-a-release.md` (new on this branch)

**Issue.** Relative to this branch, the workflow on `main`:
- restores the shared Maven cache (`cache: maven`) in the job that holds the PGP key and the
  Central token, where this branch deliberately does not;
- hands the Central token to Maven through `server-username` and `server-password`;
- has no `on-main` job, so a `v*` tag on any commit can be released.

**Impact.** A tag pushed today runs the weaker workflow. The shared cache is written by jobs that
run tests and third-party test dependencies, and Maven trusts any jar already in `~/.m2`, so a
poisoned plugin jar would run with the signing key. A publish to Maven Central is permanent.

**Recommendation.** Merge the workflow, POM and documentation changes to `main` before the next
tag, and do not tag until then.

---

## Low

### L-1. Azure cache: a value from a refused attempt can be cached by a later attempt

**Location**
- `hkdfguard-cache-azurekeyvault/.../AzureKeyVaultSecretCacheImpl.java:150-174`
- `hkdfguard-cache-azurekeyvault/.../SecretCapturePolicy.java:84-119`
- `hkdfguard-cache/.../SecretJsonBody.java:149-154`, `:220-226`

**Issue.** The capture policy runs once per retry, but one `SecretValueSink` serves the whole
fetch. `SecretJsonBody` hands the value to the sink before it has checked for trailing data, a
second `value` member or duplicate keys. An exception thrown from the policy is retried by
azure-core's default strategy. On the 404 path, `fetch` returns without checking or resetting the
sink.

**Impact.** Two outcomes:
- *Benign trigger.* A secret whose JSON value has a duplicate member is refused on the first
  attempt, then every retry fails with `IllegalStateException("A value has already been set...")`.
  The caller gets the wrong exception after several seconds and four requests.
- *Faulty or hostile responder inside TLS.* A 200 whose body is a valid object followed by junk
  puts a value in the sink and is refused. If the retry returns Key Vault's `SecretNotFound`,
  `fetch` returns as "missing", and `RemoteSecretCache.populate` then caches the first attempt's
  value under the requested name. The check of the response's `id` never runs on this path.

The AWS cache and both pipeline writers are not affected: they discard per attempt.

**Recommendation.** Make each attempt atomic: validate the whole body before handing anything
over, or stage values per attempt and commit only after the SDK call succeeds and the `id` check
passes. Discard staged values on every other path, the 404 return included.

### L-2. Vault reserved-mount guard checks only the first path segment; cache and pipeline have no guard

**Location**
- `hkdfguard-integration-hashicorpvault/.../VaultClient.java:544-564` (`secretsMountPathOr`)
- `hkdfguard-integration-hashicorpvault/.../VaultHttp.java:299-301` (`checkSettings`)
- `docs/how-to/use-hashicorp-vault-client.md:225-228`; `README.md:818-821`

**Issue.** The guard refuses a secrets mount path that is `sys`, `auth` or `identity`, "or under
one of them", by testing the first segment only. On Vault Enterprise and HCP Vault a namespace is
a path prefix, so `admin/sys` passes and is sent as `/v1/admin%2Fsys/...`, which Vault decodes. A
test asserts that `team/sys` is allowed. The cache and the pipeline writer validate the mount path
with `isValidPath` alone, although the README says they follow the same rules.

**Impact.** Where a mount path comes from tenant input or configuration, a KV v1 read, write or
delete can be pointed at a namespace's `sys/`, `auth/` or `identity/` API, limited by what the
token's policy allows. For the cache, `kvVersion=V1` with `mountPath="auth/token"` is accepted
without error.

**Recommendation.** Refuse a reserved name in any segment, with an explicit opt-out for a nested
mount that really has that name; move the check into `VaultHttp.checkSettings` so the cache and
pipeline get it. State in the how-to that mount paths are trusted configuration: the guard does
not stop one engine's method reaching another engine (for example a KV read against `database`).

### L-3. `VAULT_SKIP_VERIFY` in the environment disables certificate verification

**Location**
- `hkdfguard-integration-hashicorpvault/.../VaultClientOptions.java:238-240`
- `hkdfguard-integration-hashicorpvault/.../VaultTlsOptions.java:283-284`, `:926-944`
- `docs/how-to/use-hashicorp-vault-client.md:66-70`

**Issue.** `VaultClientOptions.fromEnvironment` honours `VAULT_SKIP_VERIFY`, which installs a trust
manager that accepts any chain and checks no host name. The how-to stresses that the two plain-HTTP
options "can't be set from the environment"; this setting has the same effect and can. The only
signal is one WARN line per client.

**Impact.** A leftover `VAULT_SKIP_VERIFY=1` in a container or CI environment exposes every token,
login credential and secret to an on-path attacker.

**Recommendation.** Ignore or refuse the variable unless the caller opts in from code, as for the
HTTP options. At minimum, state the exception in the how-to.

### L-4. `VaultClient.close()` does nothing when the `HttpClient` was supplied

**Location.** `hkdfguard-integration-hashicorpvault/.../VaultClient.java:210-221`

**Issue.** `close()` returns immediately when `ownsHttp` is false. That is intended for copies,
but it is also the case for an original built with `options.httpClient(...)`. The Javadoc says a
request started after `close()` fails with `IllegalStateException`. The cache and pipeline set
`closed` unconditionally.

**Impact.** A client the application has closed keeps sending authenticated requests for any
component that still holds a reference.

**Recommendation.** Track "is a copy" separately from "owns the HttpClient": always set `closed`
on an original, and skip only `http.close()` for a supplied client. Related: `readRawAsync` has no
deadline, so `close()` on an owned client can block on a stalled server; consider a header-wait
timeout and a bounded close.

### L-5. Health indicator passes unredacted exception messages to the log and the health payload

**Location**
- `hkdfguard-spring-boot-starter/.../HkdfGuardHealthIndicator.java:75`, `:80-104`
- `README.md:178-182` (the promise), `:520-523`

**Issue.** `doHealthCheck` lets exceptions from `getCurrent()`, `encrypt` and `decrypt` propagate.
Spring's `AbstractHealthIndicator` then logs the original exception at WARN and sets the `error`
detail to its class and message. Neither goes through `RedactedException`. Native key exceptions
carry the key file path and service name in their message.

**Impact.** When the current key fails, every poll of `/actuator/health` writes the full exception
to the log, so an unauthenticated poller can flood it. With `show-details=always` the message is
returned to the caller. No key material is exposed.

**Recommendation.** Catch inside `doHealthCheck`, call `builder.down()` with a fixed message plus
`RedactedException.describe(e)` unless sensitive logging is on, and log through
`HkdfGuardLog.operationFailed`.

### L-6. The documented `allowReferences` example allows everything for a name without a `.`

**Location.** `docs/how-to/resolve-configuration-templates.md:151-156`

**Issue.** The example policy is
`key.startsWith(template.substring(0, template.indexOf('.') + 1))`. For a template name with no
`.`, `indexOf` returns -1, the prefix is the empty string, and every key matches.

**Impact.** An operator who copies the example to confine templates to their own prefix leaves any
dot-less template free to reference every secret.

**Recommendation.** Change the example to refuse when `indexOf('.') < 0`.

### L-7. `allowReferences` sees the key as spelled; sources match ignoring ASCII case

**Location**
- `hkdfguard-integration-configurationresolver/.../ResolvingProtectedCacheCollection.java:450-454`
- `hkdfguard-abstractions/.../ProtectedCacheBase.java:98-111`

**Issue.** The policy is given the key exactly as the template spells it. Every source built on
`ProtectedCacheBase`, the JSON file cache and Key Vault then match that key ignoring ASCII case.

**Impact.** A policy that denies names, such as `(t, k) -> !k.equals("root-token")`, is bypassed by
`${ROOT-TOKEN}`. Allow-list and prefix policies written case-sensitively fail closed and are not
affected.

**Recommendation.** Pass the policy the ASCII-upper-cased form of both names, or document that a
policy must be an allow-list and must compare ignoring ASCII case.

### L-8. External text reaches exception messages without `LogText.quote`

**Location (examples)**
- Certificate options: `CertificateOptionsLoader.java:329`, `:335`, `:370-373`, `:407-408`,
  `:439`, `:470-484`; `PemKeys.java:96-101`, `:185-252`; `Pkcs12Policy.java:78`, `:178`;
  `CertificateOptionsValidator.java:148`, `:155`, `:185`
- Options: `HkdfGuardOptions.java:358`, `:361`, `:467`; `CertificateOptions.java:220`, `:223`, `:270`
- Vault: `VaultResponseException.java:61-71`, `:88-103`; `VaultClient.java:163`, `:264`;
  `RequestModifiers.java:85`, `:129`; `VaultHttp.java:301`, `:303`
- Cache: `SecretValueSink.java` (`setKeyBytes` quotes a key taken from a response)

**Issue.** `README.md:183-185` says names and server text quoted in messages are cut to 128
characters with control and invisible characters replaced. These call sites concatenate
configuration values, file paths, certificate subjects and Vault's error text without it.
`VaultResponseException` uses its own sanitiser, which keeps up to 2,048 characters and replaces
ISO control characters only, so bidirectional overrides, zero-width characters and U+2028 pass.

**Impact.** Log forging and oversized messages by whoever controls one configuration source, a
certificate's subject, or input that Vault echoes in an error. No secret is disclosed.

**Recommendation.** Route every externally supplied string in a message through `LogText.quote`,
and either cut to the documented length or correct the README. See also I-1.

### L-9. `TrustedFile` on Linux and macOS: no writer exclusion, reopened by path, unzeroed read buffer

**Location**
- `hkdfguard-securefile/.../TrustedFile.java:57-58`, `:116`, `:130-131` (documentation), `:259-273` (`openUnix`), `:174-182`
- `hkdfguard-platform/.../unix/UnixFiles.java:230`, `:247`, `:264`, `:313`, `:368`

**Issue.** Three related gaps, all in the Unix branch:
1. The Javadoc says a file another process has open for writing is refused, and that no one can
   open it for writing while it is open. That is true only on Windows.
2. After the path walk approves a file, it is opened again by name with `Files.newInputStream`,
   with no `O_NOFOLLOW` and no comparison of the opened descriptor against the inode that was
   checked. The checks encode the path as UTF-8; the open encodes it with the locale's encoding, so
   under a single-byte locale a non-ASCII path can name a different entry.
3. `Files.newInputStream` reads through the JDK's cached per-thread direct buffer, which is not
   zeroed, while the Windows branch zeroes its off-heap copy. The overload that takes a parser
   exists for PKCS#12 and PEM private keys.

**Impact.** No untrusted account can exploit the reopen, because the walk has established that no
untrusted account can write any component. The practical effects are a torn read when a trusted
deployer rewrites a file in place, and file contents left in process memory after a read
documented as zeroed. The reopen becomes a real check-then-use gap if the trust rules are ever
relaxed.

**Recommendation.** Open once through FFM with `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, `fstat` the
descriptor and require the device, inode, owner and mode the walk approved, read into an arena
that is zeroed, and correct the Javadoc. One change closes all three.

### L-10. Azure: the response body can be collected into an SDK array that is neither bounded nor zeroed

**Location**
- `hkdfguard-cache-azurekeyvault/.../SecretCapturePolicy.java:103-115`
- `hkdfguard-pipeline-azurekeyvault/.../PipelineSecretCapturePolicy.java:116-131`

**Issue.** For a body that is not replayable, the policies call `BinaryData.toStream()`. In
azure-core's default implementation that collects the whole response into one array before
returning a stream over it. The library never zeroes that array, and the collection happens before
the 1 MiB limit applies. The JDK HttpClient adapter used in the tests streams instead; the Netty
adapter most applications use is believed to take the default path, which is the part that needs a
runtime test.

**Impact.** A heap dump holds the full Get Secret body despite the zeroing claims, and a hostile
endpoint can force a large allocation.

**Recommendation.** In `processSync`, consume a non-replayable body chunk by chunk, as the
asynchronous path already does, zeroing each chunk.

### L-11. `FilePerSecretCacheImpl` grows without bound on case-insensitive file systems

**Location.** `hkdfguard-cache-filepersecret/.../FilePerSecretCacheImpl.java:113`, `:267-292`

**Issue.** The cache is keyed by the exact spelling looked up. On Windows and default macOS volumes
every case variant of a name opens the same file, authenticates (the AAD ignores ASCII case), and
is stored as a separate entry of up to 64 KB.

**Impact.** Memory and CPU exhaustion where untrusted input reaches a lookup: a 10-letter name has
1,024 spellings, and each costs a trusted-file read and a decryption.

**Recommendation.** Key the map by the ASCII-upper-cased name on case-insensitive stores, or cap
it.

### L-12. `RadiusLoginWithUsernameRequest.password` is a `String`

**Location**
- `tools/hkdfguard-integration-hashicorpvault-generator/.../VaultClientGenerator.java:65-74`
- `hkdfguard-integration-hashicorpvault/src/generated/.../schema/RadiusLoginWithUsernameRequest.java:12`
- `docs/how-to/use-hashicorp-vault-client.md:219-224`

**Issue.** The generator's secret-member pattern requires a schema name ending in `LoginRequest`,
so this model is missed and its password is generated as a `String`. The how-to says credentials
in a request are `char[]`. The sibling `RadiusLoginRequest` is correct.

**Recommendation.** Widen the pattern, regenerate, and add a generator test that fails when a
request member named `password`, `secret_id`, `jwt` or `token` is not `char[]`. Decide at the same
time whether `AwsLoginRequest.nonce` and the transit restore requests' `backup` should follow.

### L-13. `hkdfguard.service-name=false` builds no key ring and passes the startup check

**Location.** `hkdfguard-spring-boot-starter/.../HkdfGuardAutoConfiguration.java:97`, `:183`

**Issue.** The ring bean is conditional on `@ConditionalOnProperty(name = "service-name")`, which
by default does not match the value `false`. The startup check uses `StringUtils.hasText`, which
does. `false` is also a valid service name. With that value the ring, `ProtectedEnvironment` and
the health indicator are all absent and nothing is reported.

**Impact.** Silent misconfiguration; code that injects `KeyRing` optionally runs unprotected.

**Recommendation.** Use one rule for both: a condition that tests for text.

### L-14. Advisory allow-list wildcards cover the plugin that runs beside the signing key

**Location.** `.github/build-plugin-advisories-allowed.txt:16-24`; `scripts/scan-build-plugins.py:88-94`; `pom.xml:645-648`

**Issue.** `central-publishing-maven-plugin * *` allows every present and future advisory on any
library on that plugin's class path. The plugin is loaded as an extension into the Maven process
that has the PGP key and passphrase in its environment. Matching is by plugin, package and
version, never by advisory ID, so the three specific entries also allow any later advisory on the
same versions.

**Impact.** A new advisory, a malicious-package record included, leaves the scan green with no
review.

**Recommendation.** Replace the wildcard with explicit lines, add an advisory-ID column so a new
ID on an allowed version fails the scan, and refuse `MAL-` IDs whatever the list says. The
wildcards for `maven-site-plugin` and `maven-wrapper-plugin` are consistent with their stated
reasons (neither runs in any build).

### L-15. The signing key is visible to every plugin in the release build

**Location.** `.github/workflows/release.yml:176-186`; `pom.xml:624-664`

**Issue.** One Maven invocation builds, documents, signs and bundles with `MAVEN_GPG_KEY` and
`MAVEN_GPG_PASSPHRASE` in its environment, so every plugin and its dependencies can read them.
Plugins are downloaded fresh, which avoids the cache, but are verified only by Maven Central's
TLS.

**Recommendation.** Build and bundle with no key in the environment, run the byte comparison, then
sign in a separate step that runs only the signer. Optionally enable Maven Resolver trusted
checksums for the publish job.

### L-16. Maven Central publish runs before attestation and the GitHub release

**Location.** `.github/workflows/release.yml:249-382`

**Issue.** The upload uses `publishingType=AUTOMATIC`, which is permanent. The provenance
attestation and the GitHub release come afterwards.

**Impact.** An outage in a later step leaves a version on Central with no attestation, and the
documentation rightly forbids re-running.

**Recommendation.** Move the collect and attest steps before the upload; the subjects are final
once the byte comparison passes.

### L-17. The release gate never runs the native library tests

**Location.** `.github/workflows/build.yml:12-13`, `:80-81`

**Issue.** Native integration tests run only where `HKDFGUARD_TEST_SERVICE` names a provisioned
key, which a hosted runner never has. The loader verification and FFM bindings are therefore
signed and published with their real-library tests skipped on all three platforms, and nothing
records that they were run elsewhere.

**Recommendation.** Add a recorded native test run to the checklist in
`docs/how-to/publish-a-release.md`, or a job that installs a pinned, verified native package. If a
self-hosted runner with a TPM is ever added, do not expose it to `pull_request`.

### L-18. Dependabot proposes updates daily with no cooldown

**Location.** `.github/dependabot.yml`

**Issue.** A hijacked upstream release is proposed within a day and can be merged before any
advisory exists. This matters most for the `maven-plugins` group, which feeds the signing job, and
for action SHA bumps.

**Recommendation.** Add a `cooldown` of five to seven days, longer for those two groups. Security
updates bypass it.

### L-19. Pipeline: secret names of 234 to 255 characters pass validation but cannot be written

**Location.** `hkdfguard-pipeline/.../SecretPipelineWriterBase.java:331`, `:687-690`

**Issue.** The temporary file name is the final name plus 22 characters, which exceeds the
255-character limit of the common file systems. The write fails after earlier files have been
replaced, and with `replaceExisting=false` a rerun then fails on its own earlier output.

**Recommendation.** Use a fixed-length temporary name, or cap accepted names at 233 characters.

### L-20. Managed keys: `SecretKeySpec.destroy()` never succeeds, so the JCE copy outlives `close()`

**Location**
- `hkdfguard-cryptoprovider-managed/.../AeadCryptoSession.java:385-399`
- `hkdfguard-cryptoprovider-managed/.../AeadKeys.java:54-68`

**Issue.** `close()` zeroes the session's own key array and calls `keySpec.destroy()`, with the
comment "Older JDKs can't destroy a SecretKeySpec". `SecretKeySpec` does not override `destroy()`
in OpenJDK 21 or 25, so the call throws `DestroyFailedException` on every supported runtime. The
spec's private copy of a managed DEK (and of the DEK passed to HMAC for the ChaCha20 key
derivation) stays in the heap until it is collected and overwritten. The class comment and the
README say the spec is destroyed "where the JDK allows", which reads as a narrower gap than it is.

There is a second consequence worth recording. `close()` does not wait for operations in flight:
an encryption that has already taken a cipher proceeds after `close()` and uses `keySpec`. Today
that is harmless, because the key is intact. If a future JDK implements `destroy()` by zero-filling
the key and still returning it from `getEncoded()`, which is what the internal `clear()` method
does now, that encryption would run under an all-zero key.

**Impact.** Today: memory hygiene only, within the trade-off the README already states for managed
keys. Latent: possible encryption under a known key after a JDK change.

**Recommendation.** Correct the comments and the README to say no current JDK destroys the spec.
Make `close()` safe against a working `destroy()`: either wait for in-flight operations before
destroying, or have each operation re-check `closed` after `cipher.init` and discard its output.
Where the copy matters, native ephemeral keys remain the answer, as the README says.

---

## Informational

| ID | Area | Finding | Location |
|---|---|---|---|
| I-1 | Diagnostics | `LogText.quote` does not replace invisible characters outside the categories it tests (Hangul fillers, braille blank, combining marks, non-breaking spaces), and does not escape quote characters or `=`. The README says "control and invisible characters". | `hkdfguard-diagnostics/.../LogText.java:29-63` |
| I-2 | Diagnostics | The sensitive-logging flag is public, static and mutable by any code in the process, and no entry is logged when it changes. | `hkdfguard-diagnostics/.../ComponentTelemetry.java:80-85` |
| I-3 | Certificates | With a password configured, only the first `ENCRYPTED PRIVATE KEY` block is read; a plaintext key block in the same file goes unnoticed. | `hkdfguard-options-certificate/.../PemKeys.java:85-112`, `:146-166` |
| I-4 | Certificates | If the password secret disappears between the length lookup and the decrypt, the file is opened with an empty password. | `CertificateOptionsLoader.java:189-196`, `:284-291` |
| I-5 | Certificates | Nothing is logged when `allowUnprotectedPrivateKey` accepts a plaintext key, so a development setting can reach production unnoticed. | `CertificateOptionsValidator.java:165-179` |
| I-6 | Spring | Under `spring.main.lazy-initialization=true`, option validation and key file opening run at first injection, not at startup as the README states. It still fails closed. | `HkdfGuardAutoConfiguration.java:75-80`, `:181-207` |
| I-7 | Spring | The health probe's throttle compares key objects by identity, so a custom `KeyRing` that returns a new key object per call makes every poll encrypt. | `HkdfGuardHealthIndicator.java:89` |
| I-8 | Options | An ephemeral version of `Integer.MAX_VALUE` with rotation on is accepted; every rotation then fails and the startup key stays current. | `hkdfguard-options/.../HkdfGuardOptions.java:190-251` |
| I-9 | Resolver | `readKeys(InputStream)` uses `readAllBytes`, which has no size bound and leaves unzeroed internal copies. | `ConfigurationItemReaderImpl.java:49-91` |
| I-10 | Vault | The retry log line includes the transport exception's message, which the README says logs omit while sensitive logging is off. | `VaultClient.java:944-945` |
| I-11 | Vault | A client key in a combined certificate-and-key PEM passed as the certificate is copied into a `String` and unzeroed arrays. | `VaultTlsOptions.java:388-396`, `:512-520`, `:618-624` |
| I-12 | Vault | A generic path holding a character `URI.create` rejects fails asynchronously with a message that quotes the whole URL, query values included. | `VaultClient.java:697-716`, `:794` |
| I-13 | Vault | `VaultResponse.toString()` prints token accessors, entity id, raw server warnings and the protected token text. | `VaultResponse.java:36-41` |
| I-14 | Vault | The pipeline writer reads the body before the status, so an error response of 1 MiB or more is reported as invalid secret data and is not retried. | `HashiCorpVaultSecretPipelineWriterImpl.java:246` |
| I-15 | Azure | The response `id` check uses `equalsIgnoreCase`, which folds some non-ASCII letters onto ASCII, and does not compare the vault host. | `KeyVaultResponses.java:68-91` (both Azure modules) |
| I-16 | Pipeline | The documented fallback for a file system without hard links catches `UnsupportedOperationException`, which the default providers do not throw for that case, so the write fails outright. | `SecretPipelineWriterBase.java:366-374` |
| I-17 | Repository | No `SECURITY.md` or `CODEOWNERS`; no SBOM is published; `.gitignore` omits `*.p12`, `*.pfx`, `*.jks` and `*.pem`. The published parent POM names `hkdfguard-test-support`, which is never published. | Repository root, `.gitignore:40-50`, `pom.xml:280-284` |

Two smaller points that need no ID:

- `WindowsSecurity.securityDescriptorOf` is documented as not following links, but
  `GetNamedSecurityInfoW` probably does. Every current caller checks for a reparse point first, so
  nothing is exposed; correct the comment or open with `FILE_FLAG_OPEN_REPARSE_POINT`
  (`hkdfguard-platform/.../windows/WindowsSecurity.java:161-172`).
- `scripts/provision-linux-test-key.sh --remove` runs `/usr/bin/hkdfguard` as root before the
  package integrity check that the other paths perform (`:161-176` against `:186-212`).

## Not verified

- **GitHub repository settings.** The release controls depend on the `release` environment's
  required reviewer, the tag ruleset and branch protection on `main`. The workflow file is read
  from the tagged commit, so those settings are the real gate. They could not be inspected.
- **Dependency advisories.** No known advisory was identified for the declared versions, but most
  post-date what could be checked offline. The repository's own OSV scan on `main` is the
  authority.
- **Runtime behaviour.** Everything marked "needs runtime test" above.
- **Generated Vault client.** Every request path expression and every request model's fields were
  reviewed, with the generator read in full; the generated methods were sampled, not read line by
  line.

## Reviewed and found sound

**Core cryptography**
- Every encryption draws a fresh random 96-bit nonce from the library's own `SecureRandom`; a
  cipher instance is never shared between threads, so two operations cannot share a nonce.
- Each key counts its encryptions and stops at 2^31; the count is reserved before the cipher runs.
- ChaCha20-Poly1305 keys are derived from the DEK with a labelled SP 800-108 KDF; AES-256-GCM uses
  the DEK directly, and a DEK is bound to one algorithm.
- The value format accepts exactly one text per value: canonical base64, one spelling per version,
  and a 4,096-character cap applied before any copy or cryptographic work.
- AAD is derived with strict UTF-8, so two names cannot collide through surrogate substitution;
  the cache prefix is reserved, so a general protector cannot produce a cache entry's AAD.
- A failed decryption zeroes its output; an unknown key version is reported as a tag mismatch.
- Plaintext buffers are zeroed on every path traced, exceptions included.
- Key ring rotation, retirement and close are serialised; a key created but not added is closed.

**Native library and file trust**
- The native library is found at fixed locations only: no environment variable, system property,
  working directory or `java.library.path` can redirect it. Ownership, permissions and links are
  checked on every path component, with signature checks on Windows and macOS and a re-check of the
  loaded module's path after loading.
- FFM bindings: layouts and offsets were checked against the platform structures, lengths returned
  by native code are bounds-checked, unknown status codes never map to success, and native copies
  of plaintext are zeroed.
- Session handles are reference-counted, with no double release or use after close.

**Remote stores and pipeline**
- The JSON reader is iterative with a depth cap, rejects trailing data, duplicate keys (compared
  unescaped) and malformed escapes.
- Secret names cannot escape the target folder or collide with another secret's file name, apart
  from the pair the README documents.
- The tar writer's headers, checksums and PAX records are correct; entries are plain regular files.
- AWS, Azure and Google identity checks, size caps and (for Google) the CRC32C check hold, and a
  missing checksum is refused.

**Vault client**
- HTTPS is enforced, and plain HTTP needs an explicit option set in code.
- Every typed path and query value is percent-encoded byte by byte, so a name cannot change the
  path or add a query.
- Redirects are refused by default, and when enabled are limited to one hop, never to HTTP, and
  only to allowed origins.
- Tokens are held encrypted, validated against header injection, and never appear in a message,
  `toString` or log line that was found.

**Templates, certificates and Spring**
- Resolved values are never rescanned as templates, cycles are refused, output is capped, and a
  missing reference fails instead of resolving to nothing.
- PKCS#12 and PEM loading accept only modern algorithms within iteration bounds, verify the MAC,
  match the key to the certificate, and zero passwords and key bytes on every path.
- `ProtectedEnvironment` never caches plaintext, and the Actuator endpoints can show only
  ciphertext, paths and versions.

**Build**
- Every GitHub Action is pinned to a commit that matches its stated tag, permissions are minimal,
  no workflow runs untrusted code with secrets, and the Maven wrapper's checksum matches the
  published distribution.
- No credential was found in the tracked files or in the history of any branch.
