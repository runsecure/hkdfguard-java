# Security findings for remediation: 2026-12-23

| | |
|---|---|
| Reviewed | 2026-12-23 |
| Commit | `64b1d76` on `feature/AddNativeEncryptDecrypt` |
| Follows | The review of 2026-12-22 at `194a8fa`, whose findings were fixed in `cf7fe9b`..`5ac57b2` |
| Scope | Every library module, the Vault client generator and generated client, the build and release workflows, the POMs and the scripts |
| Result | No critical or high findings. 2 medium, 21 low, 23 informational open |

## How to use this document

Each open finding has an ID, a location, what is wrong, a fix, and a test that would show it fixed.
The [tracker](#tracker) lists them in a suggested order of work. [Status of the earlier
findings](#status-of-the-2026-12-22-findings) records what the last round of fixes closed.

**Confidence.** Nothing was executed: the review machine had no JDK and no native library.
Findings marked **runtime test** depend on JDK, SDK, Vault or operating system behaviour that was
checked against source or bytecode where possible, but not run. Write the test first for those; if
it passes against the current code, close the finding as not reproducible.

**Threat model.** A local unprivileged user or lower-privileged service account on the host; a
party who can supply ciphertext values, secret names, template text or mount paths; a remote store
or network party returning crafted responses; someone who can read logs, exception messages,
telemetry, Actuator endpoints or heap dumps. Root, Administrator and SYSTEM are trusted. Trade-offs
the README states (managed keys protected only by process memory, values served until invalidated,
and so on) are not findings.

## What held up

No path was found that yields plaintext, a key, or one secret's value under another name. An
independent re-audit of the core confirmed: fresh random nonces with no shared cipher state, the
encryption budget consumed before every encryption, the ChaCha20 key derivation (recomputed against
the test vectors), injective AAD construction across every consumer, strict value parsing, and
output zeroed on every decryption failure. A parser-by-parser audit found no bounds error and no
check-versus-load differential in the native library loaders.

---

## Tracker

Suggested order: the two medium findings, then the findings that can expose secret material
(L-01 to L-05), then the rest.

| ID | Sev. | Finding | Area | Confidence |
|---|---|---|---|---|
| [M-01](#m-01-the-fixes-and-the-hardened-release-workflow-are-not-on-main) | Medium | The fixes and the hardened release workflow are not on `main` | Release | Confirmed |
| [M-02](#m-02-the-health-indicator-is-always-down-when-the-current-key-is-native) | Medium | The health indicator is always DOWN when the current key is native | Spring | Runtime test |
| [L-01](#l-01-signing-runs-in-the-same-job-as-the-maven-build) | Low | Signing runs in the same job as the Maven build | Release | Confirmed |
| [L-02](#l-02-vault-error-bodies-are-quoted-and-retained-and-can-hold-plaintext) | Low | Vault error bodies are quoted and retained, and can hold plaintext | Vault | Runtime test |
| [L-03](#l-03-vault_skip_verify-in-the-environment-disables-certificate-checks) | Low | `VAULT_SKIP_VERIFY` in the environment disables certificate checks | Vault | Confirmed |
| [L-04](#l-04-process-hardening-does-not-check-jmx) | Low | Process hardening does not check JMX | Native | Confirmed |
| [L-05](#l-05-the-readme-recommends-grpc-transport-logging-which-dumps-response-bytes) | Low | The README recommends gRPC transport logging, which dumps response bytes | Google | Runtime test |
| [L-06](#l-06-a-native-tag-mismatch-is-distinguishable-from-an-unknown-version) | Low | A native tag mismatch is distinguishable from an unknown version | Native | Confirmed |
| [L-07](#l-07-the-reference-policy-change-silently-opens-existing-deny-lists) | Low | The reference-policy change silently opens existing deny-lists | Resolver | Confirmed |
| [L-08](#l-08-logtextquote-does-not-escape-the-backslash) | Low | `LogText.quote` does not escape the backslash | Diagnostics | Confirmed |
| [L-09](#l-09-the-vault-mount-guard-is-bypassed-through-the-secret-path) | Low | The Vault mount guard is bypassed through the secret path | Vault | Confirmed |
| [L-10](#l-10-remotesecretcache-runs-one-fetch-per-spelling-and-can-re-cache-an-old-value) | Low | `RemoteSecretCache` runs one fetch per spelling and can re-cache an old value | Cache | Confirmed |
| [L-11](#l-11-invalidate-racing-a-fetch-leaves-a-remembered-miss) | Low | `invalidate` racing a fetch leaves a remembered miss | Cache | Confirmed |
| [L-12](#l-12-a-rotation-can-close-the-key-it-just-made-current) | Low | A rotation can close the key it just made current | Key ring | Confirmed |
| [L-13](#l-13-the-pkcs12-policy-reads-the-pbkdf2-hash-from-the-wrong-element) | Low | The PKCS#12 policy reads the PBKDF2 hash from the wrong element | Certificates | Runtime test |
| [L-14](#l-14-the-pkcs12-policy-does-not-check-the-pbmac1-key-length) | Low | The PKCS#12 policy does not check the PBMAC1 key length | Certificates | Runtime test |
| [L-15](#l-15-a-rejected-custom-header-value-is-quoted-raw) | Low | A rejected custom header value is quoted raw | Vault | Runtime test |
| [L-16](#l-16-x-vault-index-is-cached-unvalidated) | Low | `X-Vault-Index` is cached unvalidated | Vault | Runtime test |
| [L-17](#l-17-the-file-cache-still-grows-per-spelling-on-some-file-systems) | Low | The file cache still grows per spelling on some file systems | Cache | Runtime test |
| [L-18](#l-18-trustedfile-refuses-a-rename-into-place-that-lands-mid-check) | Low | `TrustedFile` refuses a rename-into-place that lands mid-check | File trust | Confirmed |
| [L-19](#l-19-a-failed-status-poll-leaves-a-central-release-with-no-github-release) | Low | A failed status poll leaves a Central release with no GitHub release | Release | Confirmed |
| [L-20](#l-20-native-tests-before-a-release-are-procedural-only) | Low | Native tests before a release are procedural only | Release | Confirmed |
| [L-21](#l-21-external-text-still-reaches-messages-unquoted) | Low | External text still reaches messages unquoted | Several | Confirmed |
| [I-01 to I-23](#informational) | Info | See the table | Several | Mixed |

---

## Medium

### M-01. The fixes and the hardened release workflow are not on `main`

**Location.** All seven commits `cf7fe9b`..`64b1d76` are contained only in
`feature/AddNativeEncryptDecrypt` and its remote. `origin/main:.github/workflows/release.yml` still
has `cache: maven`, `server-username`/`server-password`, the key and token in the Maven step, and
no `on-main` job. `origin/main:.github/dependabot.yml` has no `cooldown`.

**Issue.** A `v*` tag pushed today runs the old workflow with the signing key and the Central
token. Dependabot reads its configuration from the default branch only, so the cooldown is not in
effect. A publish to Maven Central is permanent.

After the merge one gap remains. `on-main` ([release.yml:118](../../.github/workflows/release.yml#L118))
accepts any ancestor of `main`, and the workflow is read from the tagged commit, so a tag on a
commit from before the merge still runs the old workflow if the environment reviewer approves it.

**Fix.**
1. Merge this branch (through `develop`) before the next tag; do not tag until then.
2. Add to [publish-a-release.md](../how-to/publish-a-release.md) that the approver confirms the
   tagged commit is newer than the hardening merge.
3. If the plan allows, protect the `release` environment with a rule that is not read from the
   tagged commit.

**Done when.** `git branch -r --contains 64b1d76` lists `origin/main`.

### M-02. The health indicator is always DOWN when the current key is native

**Location.**
[HkdfGuardHealthIndicator.java:127-128](../../hkdfguard-spring-boot-starter/src/main/java/io/github/runsecure/hkdfguard/springboot/HkdfGuardHealthIndicator.java#L127)
against `NativeCryptoProvider.java:198-200` in `hkdfguard-native`.

**Issue.** The probe decrypts into `new byte[PROBE_LENGTH]` (16 bytes). The native provider requires
`result.length >= getMaxPlaintextLength(value.length)`. A 16-byte probe is a 60-character value, and
`60 / 4 * 3 - 28 = 17`, so every poll throws "Result buffer too small" and reports DOWN. The managed
provider accepts the exact length, which is why the tests pass. This predates the 2026-12-22 fixes.

**Impact.** Availability only, but it hits the configuration the README recommends: native
ephemeral keys, or a key file as the highest version. An orchestrator acting on health would
restart the service repeatedly.

**Fix.** Size the result with `AeadValue.getMaxPlaintextLength(probe.ciphertext().length)` and
compare the first `written` bytes. Zero the buffer afterwards.

**Done when.** A test with a fake provider that enforces the documented `DataEncryptionKey.decrypt`
buffer contract reports UP; ideally also a native integration test.

---

## Low

### L-01. Signing runs in the same job as the Maven build

**Location.** [release.yml:162-179](../../.github/workflows/release.yml#L162) (build),
[:248-292](../../.github/workflows/release.yml#L248) (sign), `:337-341` (upload);
[publish-a-release.md:17-19](../how-to/publish-a-release.md).

**Issue.** The key is no longer in Maven's environment, but `versions:set` and the full
`-Pdist,release deploy` run earlier in the same job, as the same user. Code in any plugin or
dependency loaded there can:
- append to `$GITHUB_PATH` a directory holding a fake `gpg`, `unzip`, `find` or `curl`, which the
  sign step resolves by bare name, and the key arrives on `gpg`'s standard input;
- set `BASH_ENV` through `$GITHUB_ENV`, which bash sources in the later secret-holding steps;
- leave a background process that reads later steps' `/proc/<pid>/environ`;
- overwrite the `tested/` jars, downloaded at line 165 before the build, so the byte comparison
  passes for a jar that was never tested.

The documentation says "No build code sees the signing key."

**Fix.** Make the boundary a job boundary:
1. A `bundle` job with no `environment:` and no `id-token` permission: checkout, build, compare,
   upload the unsigned bundle, and output its SHA-256.
2. A `publish` job in the `release` environment with no checkout, Java or Maven: download the
   bundle, check its SHA-256, sign, attest, upload.

Until then, move "Download the tested jars" after the build and soften the wording.

### L-02. Vault error bodies are quoted and retained, and can hold plaintext

**Location.**
[VaultResponseException.java:62-72](../../hkdfguard-integration-hashicorpvault/src/main/java/io/github/runsecure/hkdfguard/integration/hashicorpvault/VaultResponseException.java#L62),
`:82-88`.

**Issue.** A non-2xx body with no `errors` list has its first 256 characters quoted in the
exception message, and is kept whole and unzeroed in `rawResponseBytes`. For a transit batch decrypt
in which one item fails, Vault answers with an error status and the full envelope, whose
`data.batch_results` holds the successful items' plaintext. The plaintext then reaches the message
and whatever logs it. (Vault's response shape is from its source, not run.)

**Fix.** When a non-2xx body parses as a JSON object with `data`, `auth` or `wrap_info`, do not
quote it and do not keep it raw: report the status and byte count, or parse it as a
`VaultResponse` the exception carries. Quote only bodies that are not Vault envelopes, such as a
proxy's page.

**Done when.** A test with a `400` body `{"data":{"batch_results":[{"plaintext":"c2VjcmV0"}]}}`
produces a message and exception with no `c2VjcmV0`.

### L-03. `VAULT_SKIP_VERIFY` in the environment disables certificate checks

Carried over unchanged from 2026-12-22 (L-3).

**Location.**
[VaultClientOptions.java:238-240](../../hkdfguard-integration-hashicorpvault/src/main/java/io/github/runsecure/hkdfguard/integration/hashicorpvault/VaultClientOptions.java#L238);
[use-hashicorp-vault-client.md:66-70](../how-to/use-hashicorp-vault-client.md).

**Issue.** `fromEnvironment` honours `VAULT_SKIP_VERIFY`, which installs a trust manager that
accepts any chain and checks no host name. The how-to stresses that the plain-HTTP options cannot
be set from the environment; this one has the same effect and can. A leftover development setting
exposes every token and secret to an on-path attacker.

**Fix.** Ignore or refuse the variable unless the caller opts in from code, as for the HTTP
options, and say so in the how-to.

### L-04. Process hardening does not check JMX

**Location.**
[JvmDebugChannels.java:55-65](../../hkdfguard-native-interop/src/main/java/io/github/runsecure/hkdfguard/nativelib/interop/JvmDebugChannels.java#L55);
README process-hardening section.

**Issue.** `NativeProcessHardening.apply()` now refuses an open attach mechanism or JDWP, but not a
JMX connector. With `-Dcom.sun.management.jmxremote` (any form) or
`-Dcom.sun.management.config.file`, a client can call `HotSpotDiagnosticMXBean.dumpHeap`, load an
agent through `DiagnosticCommand`, or turn on `HeapDumpOnOutOfMemoryError` after `apply()`. For the
local connector, HotSpot publishes the address in the same-uid-readable perf data file (runtime
test).

**Fix.** Refuse (or warn under `ALLOW_DEBUGGING`) when the input arguments or system properties hold
`com.sun.management.jmxremote*` or `com.sun.management.config.file`. Document that in-process
endpoints (Actuator `heapdump`, Jolokia) are equivalent, and consider recommending
`-XX:-UsePerfData`.

Related, informational: `HeapDumpBeforeFullGC` and `HeapDumpAfterFullGC` are not read, and the
README lists `-XX:-HeapDumpOnOutOfMemoryError` among options `apply()` requires, which it only
warns about.

### L-05. The README recommends gRPC transport logging, which dumps response bytes

**Location.** [README.md:1276-1281](../../README.md#L1276).

**Issue.** The fix for Google SDK payload logging is sound, but the README then says "To diagnose a
connection problem, enable gRPC's own transport logging instead". grpc-netty's frame logger logs a
DATA frame whole when it is 64 bytes or less, and its first 64 bytes otherwise, after TLS and before
the library's scrubber. A short secret under a short name is logged in full.

**Fix.** Remove the sentence; recommend reproducing in a process with no real secrets. Optionally
refuse or warn at construction when `io.grpc.netty.shaded.io.grpc.netty.NettyClientHandler` is
loggable at FINE. Separately, add a test that pins gax's logging switch to the rule
`GoogleSdkLogging` mirrors, so a gax upgrade that changes it fails the build.

### L-06. A native tag mismatch is distinguishable from an unknown version

**Location.** `NativeErrors.java:132-134` in `hkdfguard-native`;
`DataProtectorImpl.java:114-119` in `hkdfguard-dataencryptionkey`.

**Issue.** An unknown version becomes `AuthenticationTagMismatchException` with the fixed message.
A tampered value under a native key gets a message naming the key file path, the service name and
the algorithm, and no cause. Whoever submits values and sees the message learns which versions
exist, and the path. The README and the comment at `AeadCryptoSession.java:313-314` say the two
cannot be told apart.

**Fix.** Use the fixed message for `CIPHERTEXT_AUTH_FAILED`, with the key detail in a cause or a
log; or have `DataProtectorImpl.decrypt` rethrow every tag mismatch with one fixed message.

**Done when.** A test asserts the same type and message for a tampered value and an unknown version
on a native key.

### L-07. The reference-policy change silently opens existing deny-lists

**Location.**
[ResolvingProtectedCacheCollection.java:457-461](../../hkdfguard-integration-configurationresolver/src/main/java/io/github/runsecure/hkdfguard/integration/configurationresolver/ResolvingProtectedCacheCollection.java#L457).

**Issue.** `allowReferences` policies now receive both names upper-cased. That fixed the case bypass,
but an existing policy `(t, k) -> !k.equals("root-token")` now never matches and allows everything,
without an error. Lower-case allow-lists fail closed instead. No release note records the change.

**Fix.** Record it as a breaking change in the release notes. Consider a new method name or a
parameter type, so existing lambdas stop compiling rather than changing meaning.

### L-08. `LogText.quote` does not escape the backslash

**Location.**
[LogText.java:60-63](../../hkdfguard-diagnostics/src/main/java/io/github/runsecure/hkdfguard/diagnostics/LogText.java#L60).

**Issue.** Quote characters are escaped with a backslash, but a backslash is not. The input `x\'`
becomes `x\\'`, which an escape-aware log parser reads as a literal backslash followed by a closing
quote, so quoted text can still close its quotes and forge fields.

**Fix.** Escape `\` as well, or replace the three quote characters with `?`.

**Done when.** `LogTextTest` covers `x\' level=ERROR`.

### L-09. The Vault mount guard is bypassed through the secret path

**Location.** The four `kvV1*` methods in the generated `SecretsApi.java` (around line 194);
`HashiCorpVaultSecretCacheImpl.java:173`, `:259`; `HashiCorpVaultSecretPipelineWriterImpl.java:151`.

**Issue.** Every mount segment is now checked, but on Vault Enterprise and HCP a namespace is a path
prefix. With the mount path `admin` and the KV v1 path `sys/policies/acl/x`, the request goes to
`/v1/admin/sys%2Fpolicies%2Facl%2Fx`, which Vault decodes to the namespace's `sys/` API.
`kvV1WriteAsync` sends a caller-supplied body. The cache and pipeline with KV v1 do the same for a
secret name starting `sys/`.

**Fix.** For KV v1 and the generic shape, also refuse a reserved first segment in the secret path or
name; or correct the how-to sentence "The check keeps a mount path from reaching Vault's own APIs"
to say it holds only when the mount path really is a mount.

### L-10. `RemoteSecretCache` runs one fetch per spelling and can re-cache an old value

**Location.**
[RemoteSecretCache.java:575-578](../../hkdfguard-cache/src/main/java/io/github/runsecure/hkdfguard/cache/RemoteSecretCache.java#L575),
`:631-633`.

**Issue.** In-flight fetches are keyed by `secretEntryNameOf(name)`, which in
`IGNORE_ASCII_CASE` mode (Azure Key Vault) is the spelling looked up, while the entries are keyed by
canonical name. Two spellings run two fetches of one secret:
1. `maxAge` has passed; `db-pass` starts fetch A, which reads V1 slowly.
2. The secret is rotated to V2.
3. `DB-PASS` starts fetch B, which reads V2 and stores it.
4. A completes and stores V1 with a fresh timestamp, served for another full `maxAge`.

This breaks the documented "never while another fetch of the same secret is running".

**Fix.** Key `fetches` by `canonicalName(secretEntryNameOf(name))`.

### L-11. `invalidate` racing a fetch leaves a remembered miss

**Location.** `RemoteSecretCache.java:506-511`, `:595-596`, `:623-626`, `:638-640`.

**Issue.** A fetch stores its entries, `invalidate` then clears misses and removes the entries, and
the fetch thread then runs `rememberMissIfAbsent`, finds no entry and records a miss. For
`missRetention` (5 seconds by default, configurable to an hour) the secret is reported missing
instead of refetched, contrary to `invalidate`'s contract.

**Fix.** Decide a miss from the fetch's own result (the sink's values) rather than from the shared
map, or have `invalidate` clear misses after `forget` under the same lock.

### L-12. A rotation can close the key it just made current

**Location.**
[KeyRingImpl.java:350-355](../../hkdfguard-dataencryptionkey/src/main/java/io/github/runsecure/hkdfguard/dataencryptionkey/KeyRingImpl.java#L350),
`:482-496`.

**Issue.** `add` registers the key and sets `currentVersion` before its sensitive-logging telemetry
and span close. If either throws, `add` throws with the key registered and current, and the
rotation's error handler closes it. Every encrypt then fails with `IllegalStateException` until the
next scheduled rotation (24 hours by default); no early rotation starts, because it is not a limit
failure. This breaks `add`'s contract that ownership stays with the caller when it throws.

**Fix.** Run telemetry quietly after registration, or roll back on failure. In `rotateUnderGate`,
do not close a key the map still holds.

### L-13. The PKCS#12 policy reads the PBKDF2 hash from the wrong element

**Location.**
[Pkcs12Policy.java:156-163](../../hkdfguard-options-certificate/src/main/java/io/github/runsecure/hkdfguard/options/certificate/Pkcs12Policy.java#L156).

**Issue.** The PRF is taken from the last element of PBKDF2-params. For
`SEQUENCE { salt, 10000, SEQUENCE { hmacWithSHA1 }, SEQUENCE { hmacWithSHA256 } }` the policy sees
SHA-256 and passes. If the JDK reads the first `SEQUENCE` and ignores trailing elements (from
memory of its source), the key is derived with HMAC-SHA1, which the policy claims to refuse.

**Fix.** Check by position: at most four elements; element 2 is either an `INTEGER` key length or
the PRF; at most one `SEQUENCE`; nothing after the PRF.

**Done when.** A test file with the input above is refused.

### L-14. The PKCS#12 policy does not check the PBMAC1 key length

**Location.** `Pkcs12Policy.java:117-129`, `:156-163`.

**Issue.** For a MAC using PBMAC1, the PBKDF2 key length is never read. With `keyLength = 1` and a
JDK that honours it, someone who can write the file but does not know the password can find a valid
MAC in at most 256 tries, defeating the MAC.

**Fix.** Require the key length for PBMAC1 (RFC 9579 does) and require it to be at least the hash
output length.

### L-15. A rejected custom header value is quoted raw

**Location.**
[RequestModifiers.java:131-134](../../hkdfguard-integration-hashicorpvault/src/main/java/io/github/runsecure/hkdfguard/integration/hashicorpvault/RequestModifiers.java#L131).

**Issue.** Custom header values are probed with `HttpRequest.Builder.header`. A value the JDK
refuses, such as a token read from a file with a trailing newline, throws an
`IllegalArgumentException` whose message (from memory, `invalid header value: "..."`) holds the
credential and its control characters.

**Fix.** Catch the JDK's exception and rethrow naming only the quoted header name.

### L-16. `X-Vault-Index` is cached unvalidated

**Location.** `VaultReplication.java:47-48`, `:112-119`;
[VaultClient.java:1038](../../hkdfguard-integration-hashicorpvault/src/main/java/io/github/runsecure/hkdfguard/integration/hashicorpvault/VaultClient.java#L1038).

**Issue.** With `enforceReadYourWritesConsistency`, the first response's `X-Vault-Index` is stored
without parsing. If it holds a character the request builder later refuses (and the response side
let through), every later request throws before sending, so the state is never replaced. One
response disables the client until restart.

**Fix.** Validate the value with `VaultReplicationState` parsing before caching; at replay, catch
the exception and clear the state.

### L-17. The file cache still grows per spelling on some file systems

**Location.**
[FilePerSecretCacheImpl.java:328-342](../../hkdfguard-cache-filepersecret/src/main/java/io/github/runsecure/hkdfguard/cache/filepersecret/FilePerSecretCacheImpl.java#L328).

**Issue.** Entries are now keyed by `toRealPath(NOFOLLOW_LINKS).getFileName()`. On Linux the JDK
returns the name as spelled, so a case-insensitive Linux mount (casefold ext4 or tmpfs, vfat, CIFS,
WSL drvfs) still stores one entry, and does one read and decryption, per spelling. On macOS, an
ancestor the account cannot list makes `toRealPath` fail and the old keying silently returns. A
non-canonical spelling also repeats `toRealPath` on every lookup. There is no cap.

**Fix.** Cap the map, or key by the ASCII-upper-cased name when a one-time probe finds the folder
case-insensitive. Correct the comment at `:111-116`.

### L-18. `TrustedFile` refuses a rename-into-place that lands mid-check

**Location.**
[TrustedFile.java:292-294](../../hkdfguard-securefile/src/main/java/io/github/runsecure/hkdfguard/securefile/TrustedFile.java#L292).

**Issue.** The new descriptor check refuses a file whose inode differs from the one the walk
approved. A trusted deployer that renames a new file over the old one, as the README recommends,
between the walk and the open, gets `AccessDeniedException`; the file caches surface it as
`UncheckedIOException` and the certificate load fails. Fails closed and transient.

**Fix.** On a mismatch, redo the walk and open once or twice before refusing.

### L-19. A failed status poll leaves a Central release with no GitHub release

**Location.** [release.yml:365-372](../../.github/workflows/release.yml#L365), `:391-393`.

**Issue.** After a successful Central upload, a `200` status response that is not JSON makes `jq`
fail in a plain assignment under `set -e`, so the step exits while Central keeps publishing; the
40-minute deadline ends the same way. The `github` job is then skipped, and the documentation says
not to re-run. A failed upload also exits inside the command substitution, so the body
`--fail-with-body` fetched is never printed.

**Fix.** `state="$(jq ... 2>/dev/null || echo unknown)"`; print the upload body on failure; document
creating the GitHub release by hand from the `release-assets` artifact.

### L-20. Native tests before a release are procedural only

Carried over from 2026-12-22 (L-17), now documented but not enforced.

**Location.** [publish-a-release.md:109-116](../how-to/publish-a-release.md), `:127-128`.

**Issue.** The native loader verification and FFM bindings are published with their real-library
tests skipped on every hosted runner. The checklist asks for a recorded run on three platforms;
nothing checks it.

**Fix.** Keep the checklist, and add a job that installs a pinned, verified native package, or a
required status set by the recorded run. Never expose a self-hosted TPM runner to `pull_request`.

### L-21. External text still reaches messages unquoted

Residual of 2026-12-22 L-8: the listed sites are fixed, these remain. Log forging and oversized
messages; no secret disclosure.

| Module | Sites |
|---|---|
| Vault | `VaultTlsOptions.java:328`, `:341`, `:344` (CA paths); `:464`, `:632` (path quoted, then `e.getMessage()` repeats it raw); `VaultClientOptions.java:286-287`; `VaultClient.java:770`, `:779`, `:821`, `:862`, `:970` (generic path in timeouts and logs); `HashiCorpVaultSecretCacheImpl.java:157` (default key) |
| Vault `toString` | `VaultResponse.java:39` (`requestId`, `leaseId`), `VaultResponseAuth.java:42` (`policies`), `VaultResponseWrapInfo.java:30` (`creationPath`): server text |
| Certificates | `LoadedCertificate.java:108` (subject), `:127` and `CertificateOptionsLoader.java:426` (JDK message); `CertificateOptionsValidationException.java:28` |
| Options | `HkdfGuardOptions.java:439` relays `AeadAlgorithm.fromName` (`:49`) and `EphemeralKeyStorage.fromName` (`:42`), which quote the raw value |
| Caches | `FilePerSecretCacheImpl.java:156`; `JsonSecretsFileReadOnlyCacheImpl.java:186`, `:424`; `GoogleSecretManagerSecretCacheImpl.java:280` |
| Pipeline | `SecretPipelineWriterBase.java:156`, `:699-709`; `GoogleSecretManagerSecretPipelineWriterImpl.java:274` |
| Platform | `UnixFiles.java:539-544`, `:589-597`, `:632`, `:664`; `TrustedFile.java:286`, `:293-294`. `hkdfguard-platform` cannot depend on `LogText`, so quote in the callers |

Also: `checkGenericPath` still admits bidirectional and zero-width characters, and
`HkdfGuardLog.unprotectedPrivateKeyLoaded` quotes the path at 128 characters, cutting off the file
name of a deep path (use `MAX_QUOTED_PATH_LENGTH`).

**Fix.** Route each through `LogText.quote` (after L-08 is fixed).

---

## Informational

| ID | Area | Finding | Location |
|---|---|---|---|
| I-01 | Certificates | No warning is logged when `AllowUnprotectedPrivateKey` opens a PKCS#12 with an empty password; the PEM path now warns. | `CertificateOptionsLoader.java:438-439`, `:463-465` |
| I-02 | Native | `ALLOW_DEBUGGING` is the only way to run hardening on a JVM without `DisableAttachMechanism` (OpenJ9), and it also drops the JDWP refusal. Document as unsupported or add a narrower option. | `JvmDebugChannels.java:58-59`, `NativeProcessHardening.java:99-112` |
| I-03 | Platform | `OpenFile` leaks the descriptor if the 64 KiB arena allocation throws, or if `arena.close()` throws in `close()`; `TrustedFile` does not close on `Error`. | `UnixFiles.java:546`, `:569-573`, `:646-659`; `TrustedFile.java:307-310` |
| I-04 | Platform | `open` is bound without `Linker.Option.firstVariadicArg(2)` (works on the supported ABIs); Linux other than x86-64 and arm64 is now refused, and the Javadoc still says "Linux"; the arm64 `O_NOFOLLOW` value is never exercised in CI. | `UnixFiles.java:153`, `:163`, `:549-555`; `TrustedFile.java:34` |
| I-05 | File trust | `requireTrustedLocation` returns a path that a later open re-encodes with the locale's encoding. | `TrustedFile.java:123-129` |
| I-06 | Azure | The response `id` host check has no opt-out; a reverse proxy, custom domain or emulator now fails every fetch. Fails closed. | `KeyVaultResponses.java:354-367` (both modules) |
| I-07 | Azure | The body chunk that trips the 1 MiB limit, and later ones, are not zeroed. | `KeyVaultResponses.java:410-426` |
| I-08 | AWS | The AWS cache never calls `SecretValueSink.discard()`; if the SDK retries after a refused 2xx body, a later empty attempt could cache the refused value. Unconfirmed; harden as for Azure. | `AwsSecretsManagerSecretCacheImpl.fetchAsync` |
| I-09 | Pipeline | The Azure and AWS pipeline writers accept trailing data after the root JSON object; the Vault writer and the caches refuse it. | `AzureKeyVaultSecretPipelineWriterImpl.java:172-216`; `AwsSecretsManagerSecretPipelineWriterImpl.java:183-235` |
| I-10 | Spring | When `encrypt` fails, every health poll repeats `getCurrent()` and `encrypt` (one native call); only the log is throttled. Cache the DOWN result briefly or document Spring's health cache TTL. | `HkdfGuardHealthIndicator.java:119-124` |
| I-11 | Diagnostics | The sensitive-logging change event is logged outside the lock, so concurrent toggles can log out of order. | `ComponentTelemetry.java:88-99` |
| I-12 | Diagnostics | `LogText.quote` now replaces every combining mark, turning legitimate Devanagari, Thai or NFD-accented names into `?` runs. Worth a line in the docs. | `LogText.java:70-82` |
| I-13 | Key ring | The reserved-prefix check covers only `HkdfGuard.Cache:`; `HkdfGuard.Health` and `HkdfGuard.Native:open` are creatable protector names. No exploit today; reserve `HkdfGuard.` except the configuration prefix. | `DataProtectors.java:37` |
| I-14 | Key ring | `closeAsync` returns a completed future while another thread's `close()` is still closing keys. | `KeyRingImpl.java:608-610` |
| I-15 | Format | The 4,096-character cap is checked on `length()` before `toString()`; a `CharSequence` whose two disagree bypasses it. Re-check the snapshot. | `DefaultFormatProviderImpl.java:161-164` |
| I-16 | Abstractions | `Utf8Utility.encode` sizes from one pass and writes in a second; a `CharSequence` mutated between them throws with a partial secret copy unzeroed, or pads with NULs. | `Utf8Utility.java:35-48` |
| I-17 | Hygiene | `AeadCryptoSession.create` on the AES path does not zero the DEK if construction throws; `writeDekAsync` leaves `ascii` unzeroed if `thread.start()` throws; `KeyRingBuilder.Plan.build` catches `Exception` only; native arena copies of the wrapped payload are not zeroed. | `AeadCryptoSession.java:103`; `PipelineDataProtectorImpl.java:230`; `KeyRingBuilder.java:395` |
| I-18 | Vault | `VaultTlsOptions`: a malformed combined PEM leaves a copied block unzeroed when the base64 check throws; the certificate file's bytes are not zeroed if reading the key file throws; a `BEGIN CERTIFICATE` with no `END` is silently skipped. | `VaultTlsOptions.java:390-394`, `:534` |
| I-19 | Vault | `readRawAsync`, `writeFromBytesAsync` and `writeFromStreamAsync` validate the generic path inside the worker, so they fail the future instead of throwing; the stream variant buffers the body first. | `VaultClient.java:436`, `:467`, `:487` |
| I-20 | Generator | The regression test guards five member names; widening `generator.json` could add credentials as `String` unnoticed. `Json.java` has no depth cap and lets the last duplicate key win. `--output` deletes every `*.java` it did not generate. | `VaultClientGeneratorTest.java:72-93`; `Json.java:128-190`; `GeneratorCommand.java:120-131` |
| I-21 | Release | The plugin scan ignores OSV's `next_page_token` and silently skips log lines it cannot parse; the two `* * *` allow-list lines would allow a `GHSA-` malware advisory. | `scan-build-plugins.py:38-40`, `:78-85` |
| I-22 | Release | Not gated on the dependency scan; SBOMs signed but not attested; no published key fingerprint; `gh release create` without `--verify-tag`; the derived Central bearer value is not masked; stale comment and `ubuntu-latest` in `dependency-scan.yml:36-37`, `:52`. | `release.yml`; `SECURITY.md:33` |
| I-23 | Repository | No `CODEOWNERS`. `SECURITY.md` relies on GitHub private vulnerability reporting, which must be enabled in settings, with no fallback contact. | Repository root |

---

## Status of the 2026-12-22 findings

Fixed means fixed on this branch; see [M-01](#m-01-the-fixes-and-the-hardened-release-workflow-are-not-on-main).

| Earlier ID | Finding | Status |
|---|---|---|
| M-1 | Process hardening left the attach mechanism open | Fixed; residual [L-04](#l-04-process-hardening-does-not-check-jmx), I-02 |
| M-2 | Google SDK debug logging | Fixed; residual [L-05](#l-05-the-readme-recommends-grpc-transport-logging-which-dumps-response-bytes) |
| M-3 | Hardened release workflow not on `main` | **Open** as [M-01](#m-01-the-fixes-and-the-hardened-release-workflow-are-not-on-main) |
| L-1 | Azure refused attempt cached | Fixed |
| L-2 | Vault reserved-mount guard | Partly fixed; residual [L-09](#l-09-the-vault-mount-guard-is-bypassed-through-the-secret-path) |
| L-3 | `VAULT_SKIP_VERIFY` | **Open** as [L-03](#l-03-vault_skip_verify-in-the-environment-disables-certificate-checks) |
| L-4 | `VaultClient.close()` with a supplied client | Fixed |
| L-5 | Health indicator leaked exception messages | Fixed |
| L-6 | `allowReferences` example | Fixed |
| L-7 | `allowReferences` case | Fixed; side effect [L-07](#l-07-the-reference-policy-change-silently-opens-existing-deny-lists) |
| L-8 | Unquoted external text | Partly fixed; residual [L-21](#l-21-external-text-still-reaches-messages-unquoted) |
| L-9 | `TrustedFile` on Linux and macOS | Fixed; side effect [L-18](#l-18-trustedfile-refuses-a-rename-into-place-that-lands-mid-check), I-03 to I-05 |
| L-10 | Azure body collected unbounded | Fixed (runtime test); residual I-07 |
| L-11 | File cache growth | Partly fixed; residual [L-17](#l-17-the-file-cache-still-grows-per-spelling-on-some-file-systems) |
| L-12 | `RadiusLoginWithUsernameRequest.password` | Fixed |
| L-13 | `service-name=false` | Fixed |
| L-14 | Allow-list wildcard | Fixed; residual I-21 |
| L-15 | Signing key visible to plugins | Partly fixed; residual [L-01](#l-01-signing-runs-in-the-same-job-as-the-maven-build) |
| L-16 | Publish before attestation | Fixed; residual [L-19](#l-19-a-failed-status-poll-leaves-a-central-release-with-no-github-release) |
| L-17 | Native tests never run before release | Procedural only, [L-20](#l-20-native-tests-before-a-release-are-procedural-only) |
| L-18 | Dependabot cooldown | Fixed on branch, not in effect until merged |
| L-19 | Long pipeline names | Fixed |
| L-20 | `SecretKeySpec.destroy()` | Fixed |
| I-1 | `LogText.quote` categories | Partly fixed; residual [L-08](#l-08-logtextquote-does-not-escape-the-backslash), I-12 |
| I-2 | Sensitive-logging flag | Fixed; residual I-11 |
| I-3, I-4 | PEM blocks; empty password | Fixed |
| I-5 | No warning for unprotected keys | Partly fixed; residual I-01 |
| I-6 to I-16 | Lazy init, probe throttle, max version, `readKeys`, Vault retry log, combined PEM, generic path, `toString`, pipeline error body, Azure id check, hard-link fallback | Fixed; residuals I-06, I-18, I-19, L-21 |
| I-17 | Repository hygiene | Partly fixed; residual I-23 |
| — | `WindowsSecurity` comment; provisioning `--remove` order | Fixed |

## Not verified

- **GitHub repository settings**: the `release` environment's reviewers and tag rule, rulesets,
  branch protection, private vulnerability reporting. These are the real gate on releases.
- **Runtime behaviour** of everything marked runtime test.
- **Partly re-read this round**: the Windows branches of the native loader and `TrustedFile`, the
  macOS ACL parsing, `Win32.java` version-resource parsing, and parts of `VaultTlsOptions` and the
  Google module implementations.
- **Dependency advisories** were not rechecked against a live database; the repository's OSV scan
  is the authority.
