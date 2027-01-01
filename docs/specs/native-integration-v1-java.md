# Java port plan: native-only key handling, version 1

**Status:** Draft for review · **Date:** 2026-12-21
**Ports:** [hkdfguard-dotnet `docs/specs/native-integration-v1.md`](../../../hkdfguard-dotnet/docs/specs/native-integration-v1.md)
("the spec" below; "§n" is its section) and its reference implementation on
`hkdfguard-dotnet` `feature/AddNativeEncryptDecrypt`.
**Branch:** `feature/AddNativeEncryptDecrypt`, based on `bump/0.9.2`.

The spec is normative for behaviour. This document says only how the Java port
maps it: names, modules, Java idioms, and where Java has to differ. If the two
disagree on behaviour, the spec wins.

---

## 1. Modules

| Today | After | Step | Notes |
|---|---|---|---|
| `hkdfguard-keywrapping-awskms`, `-azurekeyvault`, `-googlekms`, `-hashicorpvault` | deleted | 1 | §4, D3 |
| `hkdfguard-keywrapping-v1` | **`hkdfguard-native-interop`** | 1 | The loaders, ELF reader, WinTrust and revocation code move unchanged, with all their tests (§5.1, §14.1). `NativeHkdfKeyWrapperV1Impl`, the wrap/unwrap/open-file bindings and their tests are deleted. A test removed because it is about wrap or unwrap is removed in its own commit that names it |
| `hkdfguard-cryptoprovider-aesgcm256` | **`hkdfguard-cryptoprovider-managed`** | 1 | Both managed AEADs, `InMemoryCryptoProvider`, the pipeline protector. `AesGcmCryptoProviderImpl`, its factory and the refresh loop are deleted |
| (new) | **`hkdfguard-native`** | 2 | `NativeCryptoProviderFactory`, `NativeCryptoProvider`, `NativeSecretSource` |
| `hkdfguard-systemdcredentials` | deleted | 4 | Replaced by `NativeSecretSource` |
| `hkdfguard-securefile` | kept | 1 | `TrustedKeyFile` deleted; `KeyFileTrust`/`TrustedFile` stay, for secrets files and certificates only (D13) |
| `hkdfguard-test-support` | kept | 1–2 | Its `keywrapping.v1.interop` package moves to `native.interop` |

JPMS module names follow the artifacts:
`io.github.runsecure.hkdfguard.native_.interop` is not legal (`native` is a Java
keyword), so the packages are **`io.github.runsecure.hkdfguard.nativelib.interop`**
and **`io.github.runsecure.hkdfguard.nativelib`**, and the modules have the same
names. The artifacts keep the spec's names (`hkdfguard-native-interop`,
`hkdfguard-native`).

`hkdfguard-platform`'s qualified exports to `keywrapping.v1` move to
`nativelib.interop`.

## 2. Abstractions (`hkdfguard-abstractions`), step 1

| .NET | Java |
|---|---|
| `AeadAlgorithm` (`Aes256Gcm = 1`, `ChaCha20Poly1305 = 2`) | `enum AeadAlgorithm { AES_256_GCM(1), CHACHA20_POLY1305(2) }` with `nativeValue()` and `fromName` accepting the spec's spellings `"Aes256Gcm"` / `"ChaCha20Poly1305"` (options, corpus files) |
| `EphemeralKeyStorage` | `enum EphemeralKeyStorage { MANAGED, NATIVE }` |
| `AeadValue` | `final class AeadValue`: `OVERHEAD = 28`, `MAX_PLAINTEXT_LENGTH = 1_610_612_705`, `getLength(n)`, `getMaxPlaintextLength(m)`, and the canonical-base64 check (native §3.4) shared by the format provider and the managed decrypt |
| `ICryptoProvider` | `CryptoProvider extends AutoCloseable`: `getAlgorithm()`, `int encrypt(byte[] plaintext, byte[] aad, byte[] value)`, `int decrypt(byte[] value, byte[] aad, byte[] result)`, `getValueBufferLength(int)`, `getMaxPlaintextLength(int)`, `close()`. The no-AAD overloads, `getEncryptedAllocationLength`, `getDecryptedAllocationLength` and `closeAsync` go (nothing is left to wait for) |
| `ICryptoProviderFactory` | `CryptoProviderFactory`: `CompletableFuture<CryptoProvider> openKeyFileAsync(String serviceName, String keyFilePath, AeadAlgorithm)`, `createNativeEphemeralAsync(String, AeadAlgorithm)`, `CryptoProvider createEphemeral(AeadAlgorithm)`. Cancellation is the future's: cancelling before the native call starts prevents it |
| `IDataEncryptionKey` | `DataEncryptionKey`: `getAlgorithm()`; `byte[] encrypt(byte[] plaintext[, byte[] aad])` returns the value; new `int encrypt(byte[] plaintext, byte[] aad, byte[] value)` and `getValueBufferLength(int)`; `decrypt(byte[] value, …)` |
| `KeyTrackingValue.Value` | `KeyTrackingValue.value()` holds the value (ASCII bytes), not raw ciphertext |
| `IEncryptedFormatProvider.Format(int, ReadOnlySpan<byte>)` | `String format(int keyVersion, byte[] value)` replaces `format(KeyTrackingValue)` |
| `IKeyWrapper`, `WrappedKeyLimits`, `RefreshFailurePolicy` | deleted, with `LocalKeyGeneration` |
| `KeyWrapperFutures` | **renamed `FutureUtility`**: it has nothing to do with key wrapping, and 12 modules use its `unwrap`/`cancelling` |
| `InvalidKeyFileException` | kept: Java's mapping of the spec's `InvalidDataException` row (§11) |

Java has no spans, so a buffer is the whole array, as today. Every method
measures before it writes, as the spec requires (D10).

## 3. Java exception mapping (§11, D11)

The spec's .NET types map to the types Java callers already catch:

| Spec | Java |
|---|---|
| `ArgumentException` | `IllegalArgumentException` |
| `ArgumentOutOfRangeException` | `IllegalArgumentException` |
| `ObjectDisposedException` | `IllegalStateException` ("… has been closed"), as today |
| `PlatformNotSupportedException` | `UnsupportedOperationException` |
| `InvalidOperationException` | `IllegalStateException` |
| `CryptographicException`, `AuthenticationTagMismatchException`, `EncryptionLimitReachedException` | the existing `abstractions` types |
| `FileNotFoundException` | `java.nio.file.NoSuchFileException` |
| `UnauthorizedAccessException` | `java.nio.file.AccessDeniedException` |
| `InvalidDataException` | `InvalidKeyFileException` (an `IOException`) |
| `IOException` | `IOException` |

On open, checked exceptions complete the future exceptionally, as key-file errors
do today. During an operation, the spec's "`CryptographicException`, inner the
same" holds exactly: `CryptographicException` with the I/O exception as its
cause.

## 4. Managed crypto (`hkdfguard-cryptoprovider-managed`), steps 1 and 3

- **Sessions.** `AeadCryptoSession` replaces `AesGcmCryptoSession`. JCE's
  `AES/GCM/NoPadding` and `ChaCha20-Poly1305` (Java 11+, always present) do the
  sealing. The budget check moves before the size check's count, as in .NET's fix
  ("an encrypt into a too-small buffer no longer spends the budget").
- **`K_chacha`** (§7.3): `HMAC-SHA256(DEK, 00000001 ‖ "hkdfguard-aead-v1" ‖ 00 ‖ 02 ‖ 00000100)`,
  one block, written out with `javax.crypto.Mac`, since the JDK has no
  SP 800-108 KDF. It is checked against the vectors' `chachapoly_key` before
  anything uses it (§14.2).
- **Java can't pin memory.** As the existing classes already document, a
  compacting collector may leave copies, and `SecretKeySpec` and the JCE cipher
  keep their own copy of the key. The spec's "pinned" means "zeroed on close"
  here, and the docs say so, as they do today.
- **Value form.** The managed provider seals into scratch, encodes canonical
  base64 into `value`, and on decrypt checks the base64 strictly before decoding
  into scratch. Scratch is zeroed after every call.
- **Vectors.** `aead-sessions-v1-vectors.json` is copied unedited from
  `hkdfguard-native-linux` (with a note naming its commit) into this module's test
  resources.
- **`PipelineDataProtectorImpl`** (step 3, done) replaces `AesGcmPipelineDataProtectorImpl`.
  The interface in `hkdfguard-abstractions` already holds the name `PipelineDataProtector`, so the
  class follows this repo's `*Impl` convention instead of .NET's `PipelineDataProtector`. Java has
  no default arguments, so .NET's one constructor with a defaulted algorithm is two public ones:
  `(EncryptedFormatProvider, int keyVersion)`, which uses AES-256-GCM, and
  `(EncryptedFormatProvider, int keyVersion, AeadAlgorithm)`. A reflection test checks these are
  the only public constructors and that no public method takes key material. The package-private
  constructor over a known DEK is for tests. `getAlgorithm()` sits on the class, not the interface,
  as .NET's `Algorithm` does. For ChaCha20-Poly1305 the session holds `K_chacha`, derived from a
  copy of the DEK; `writeDekAsync` and `getKeyAsBase64` hand over the DEK, never `K_chacha`, and
  close zeroes the DEK, `K_chacha` and the base64 buffer. The four store writers' examples show
  the algorithm argument and §9.3's delivery (the DEK to `wrap`/`seal-dek --dek-stdin`, with the
  version and `getAlgorithm()` deployed as the host's key file entry). The README still names the
  old class: step 5.

## 5. Ring (`hkdfguard-dataencryptionkey`), step 1

- `KeyRingBuilder` follows the spec's table in §8.3. Removed:
  `withKeyWrapper`, `withKeyRefreshInterval`, `withMaxRefreshFailures`,
  `withFailOpenOnRefreshFailure`, `withKeyFileMaxAgeDays` and their constants.
  Added: `withAlgorithm`, `withKeyFile(version, path[, algorithm])`,
  `withEphemeralKey(version[, algorithm])`, `withEphemeralKeyStorage`.
  `withServiceName` becomes required when there is a key file or a native
  ephemeral key.
- **A rotated ephemeral key keeps its predecessor's algorithm**, as the .NET code
  does (its spec's §8.3 says "the ring's default"; decided 2026-12-21). Every
  rotation makes a fresh DEK, and the ring is an ephemeral key's only reader, so
  either choice is safe; the native library itself uses any DEK with either
  algorithm.
- The path is normalized with `Path.of(p).toAbsolutePath().normalize()`, on the
  string alone, never touching the file (D4, D13). The same full path at two
  versions is refused.
- `EncryptionDeadline` and the key-file age read are deleted.
- **Early rotation** (§8.3): `DataEncryptionKeyImpl` reports an
  `EncryptionLimitReachedException` on the current ephemeral version through a
  package-private callback. The ring starts one rotation on a virtual thread,
  merged and at most once per minute (`earlyRotationMinimumGap`, package-private
  for tests). The failing `encrypt` still throws.
- `DefaultFormatProviderImpl.parse` adds the canonical-base64 rule and stops
  decoding. `format` widens the bytes. The decrypted-length bound becomes
  `segment / 4 * 3 - 28`.
- `DataProtectorImpl` encrypts into a buffer from `getValueBufferLength`, formats
  it, and zeroes it.

## 6. Options and Spring Boot, step 1

- `HkdfGuardOptions`: remove the refresh, fail-open and key-file-age settings. Add
  `algorithm` (`"Aes256Gcm"` / `"ChaCha20Poly1305"`), a per-key-file `algorithm`,
  and `ephemeralKeyStorage` (`"Managed"` / `"Native"`).
- `HkdfGuardAutoConfiguration`: the `KeyWrapper` bean becomes a
  `CryptoProviderFactory` bean. In step 1 it is the managed factory, and key files
  are refused with a message saying the native module arrives in step 2. In step
  2, if `hkdfguard-native` is on the class path, it uses `NativeCryptoProviderFactory`.
  It is looked up by class name, as the native key wrapper is today.

## 7. Native interop and runtime, step 2

- **Bindings.** FFM downcalls for `hkdfguard_encrypt`, `_decrypt`,
  `_encrypt_wrapped`, `_decrypt_wrapped`, `_wrapped_key_release`,
  `_generate_and_wrap_dek`, `_open_secret_file`, `_unwrap_secret`,
  `_harden_process_with_flags`. Strings and buffers are copied into a confined
  `Arena`, and plaintext and secret segments are zeroed before the arena closes,
  as `KmsFunctions` does today.
- **Capabilities** (§5.2): looked up once on the verified library's
  `SymbolLookup`. A missing group returns `NativeStatus.NOT_SUPPORTED` without a
  call.
- **Value-form spans in Java.** The library writes into native memory, and the
  value is copied once into the caller's `byte[]`. That copy is the cost FFM
  imposes; there is still no base64 work in Java on a host. The plaintext copied
  into native memory is zeroed there before the arena closes.
- The rest is as the spec says: `NativeStatus` (every header code, plus
  `NOT_SUPPORTED`), `HkdfGuardNative` (public static API, §5.3),
  `NativeCryptoProviderFactory` with the process-wide algorithm map (§7.2), the
  session-opening probe (§6.2), native ephemeral keys (§8.5), and the logging of
  §12 through SLF4J, as `HkdfGuardLog` events 15–19, as the rest of the Java port logs.
- Minimum library version 0.9.4 on macOS and Windows (§5.2).
- **Java shapes.** A call's "status and written" is
  `record NativeCallResult(NativeStatus status, int written)`; `releaseWrappedKey`
  returns the `NativeStatus` alone. `NativeCapability` is an enum, and
  `getCapabilities()` a `Set` of it. `HkdfGuardNative.describe` falls back to
  `NativeStatus.description()` on a platform with no library. The loaders still
  probe for `hkdfguard_wrap_dek`, as the .NET loaders do.
- **Opening runs on a virtual thread.** `openKeyFileAsync` and
  `createNativeEphemeralAsync` throw for bad arguments and complete the future
  exceptionally for everything else, including a missing library. Cancelling
  before the probe starts prevents it; a provider opened for a future cancelled
  meanwhile is closed.
- **Closed means closed.** A call that starts after `close` returns throws, even
  while another call keeps the reference count above zero. (.NET's `TryEnter`
  checks only the count, so there a call can still enter after `Dispose` while
  another is in flight.)
- **Tests.** `hkdfguard-native`'s tests run on the class path: `NativeTestEnvironment`
  sits in the interop module's internal package, to reach its package-private
  loaders, and on the module path that package belongs to the interop module
  alone. Key files go in `NativeKeyFileDirectories` (test-support):
  `~/.hkdfguard/java-tests` on macOS, `/var/lib/hkdfguard/keys/<user>-tests` on
  Linux, `%SystemDrive%\HkdfGuardKeys\<user>-tests` on Windows (the default root
  only: the Windows `KeyRootPaths` policy value isn't read).

## 8. Steps 3–5

As the spec's §17: the pipeline (`PipelineDataProtectorImpl` with both algorithms; done, see §4),
`NativeSecretSource` (done, below), then the docs (`deliver-a-dek.md`,
`protect-a-certificate-password.md`, README, release notes).

**Step 4, done.** `NativeSecretSource` (`hkdfguard-native`) follows .NET's §10.1 class:
construction checks the service name, each secret name (1–64 of `[a-z0-9._-]`; uppercase
refused, `isValidSecretName` public) and each path (absolute, no NUL), copies the map, then
refuses a library without `SECRETS` with `UnsupportedOperationException` (on Linux, "install
0.9.4"; elsewhere, "Linux only", naming the keychain and the certificate store). Every lookup
opens the file and unwraps again; a name not in the map returns 0 without a native call; the
secret array is zeroed in a `finally` on every path; `decrypt(char[])` decodes strict UTF-8
straight into the result (no intermediate `char[]`), zeroing it when it overflows or the bytes
aren't UTF-8. `hkdfguard-systemdcredentials` is deleted with its root-pom entries.
`hkdfguard-options-certificate` already took any `ProtectedReadOnlyCache`, as .NET's loader
takes `IProtectedReadOnlyCache`, so only its javadoc changed; it doesn't depend on
`hkdfguard-native`, as .NET's doesn't. Differences from .NET:

- **File errors are unchecked.** `ProtectedReadOnlyCache.decrypt` declares no checked
  exception, so §11's file statuses (`NoSuchFileException`, `AccessDeniedException`,
  `InvalidKeyFileException`, `IOException`) arrive as the cause of an `UncheckedIOException`, as
  `FilePerSecretCacheImpl` already reports an unreadable file. Other statuses are thrown as
  mapped.
- **No pinned buffer.** The secret is in a heap `byte[]` zeroed after the copy (§4's "Java can't
  pin memory").
- **Platform for the message** comes from `NativeErrors`' platform, which the tests inject, not
  from a second OS check.
- **Integration tests** (`NativeSecretSourceIntegrationTest`) need Linux, the provisioned
  service, a key file folder and the `hkdfguard` command; on macOS and Windows only the
  refusal test runs, against the installed library.

## 9. Compatibility

- Step 0 is done: `hkdfguard-dataencryptionkey/src/test/resources/compatibility/`
  holds `corpus-java-0.9.2.json`, generated at `cd10cfe` (generator deleted), and
  an unedited copy of `corpus-dotnet-0.9.2.json`. `CompatibilityCorpusTest` reads
  both back, so every later step proves that Java still reads values from both
  ports.
- The Java corpus can be offered to hkdfguard-dotnet for its §14.3 cross-port
  check. That is the .NET repo's change to make; this branch doesn't make it.

## 10. Test host notes

The native library installed on the development Mac is already 0.9.4, which
enforces key-file roots. `keywrapping-v1`'s `NativeKeyFileTest` fails against it
today with status -40 (two tests). That module is replaced in step 1, so the
failure goes with it. Step 2's integration tests write key files under
`~/.hkdfguard/java-tests` on macOS (§14.4).
