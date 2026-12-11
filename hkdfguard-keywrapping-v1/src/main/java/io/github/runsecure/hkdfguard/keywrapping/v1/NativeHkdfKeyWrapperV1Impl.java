package io.github.runsecure.hkdfguard.keywrapping.v1;

import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.KeyWrapper;
import io.github.runsecure.hkdfguard.abstractions.ServiceNames;
import io.github.runsecure.hkdfguard.keywrapping.v1.interop.AbstractHkdfGuardKmsLibrary;
import io.github.runsecure.hkdfguard.keywrapping.v1.interop.KmsResult;
import java.io.IOException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.function.Supplier;

/**
 * Protects (wrap) a DEK, or reveals (unwrap) a previously wrapped one, via the current OS's native
 * HkdfGuard KMS library - a TPM2, Secure Enclave, or Platform Crypto Provider key held entirely
 * outside this process, identified only by a service name. The native library owns the KEK, the
 * wrapped payload's format, and its own key derivation. Since unwrap takes its wrapped payload as
 * an explicit argument, a single instance handles both directions, and any number of different
 * wrapped payloads sharing the same service name.
 * <p>
 * The native calls are local and synchronous: each method runs on the calling thread and returns
 * an already completed future, failed with a {@link CryptographicException} naming the native
 * status when the library reports an error. The native library itself is loaded and verified on
 * the first call; a missing or unverifiable library fails that call's future with
 * {@link NativeLibraryNotFoundException} or {@link SecurityException}.
 * <p>
 * Key files are read through the native library too ({@link #readKeyFileAsync}), so the platform's
 * checks on a key file and its location apply before its bytes are ever used.
 */
public final class NativeHkdfKeyWrapperV1Impl implements KeyWrapper {
    private final String serviceName;
    private final AbstractHkdfGuardKmsLibrary library;
    // The only KEK this wrapper accepts; null to accept whichever the service name resolves to.
    private final byte[] kekFingerprint;

    /**
     * @param serviceName identifies the KEK: 1-128 ASCII letters, digits or '.', not starting with
     *                    '.' and without ".." (see {@link ServiceNames})
     * @throws NullPointerException          serviceName is null
     * @throws IllegalArgumentException      serviceName breaks a ServiceNames rule
     * @throws UnsupportedOperationException there is no native KMS library for this platform
     */
    public NativeHkdfKeyWrapperV1Impl(String serviceName) {
        this(serviceName, NativeHost.library());
    }

    /**
     * A wrapper pinned to one KEK: it wraps and unwraps only under the KEK with this fingerprint.
     * <p>
     * A service name alone says which KEK to use, and the native library uses whichever KEK that
     * name resolves to when it is called. Where another process can replace that KEK - on macOS
     * in the legacy keychain mode any process of the same user can, and so can anyone able to
     * provision a service - a wrapper that isn't pinned would seal new DEKs to the replacement,
     * whose owner could then unwrap them. A pinned wrapper refuses instead: a wrap or
     * generate-and-wrap whose payload names another KEK fails, with the payload zeroed, and an
     * unwrap of a payload made under another KEK fails before any native call.
     * <p>
     * The fingerprint is what {@code hkdfguard provision} prints when it creates the KEK, and what
     * {@link #kekFingerprintOf} reads from a key file made under it. Record it where the
     * application's configuration is trusted. It identifies the KEK and is not secret.
     *
     * @param serviceName    identifies the KEK, as for {@link #NativeHkdfKeyWrapperV1Impl(String)}
     * @param kekFingerprint the KEK's 32-byte fingerprint; copied
     * @throws NullPointerException          serviceName or kekFingerprint is null
     * @throws IllegalArgumentException      serviceName breaks a ServiceNames rule, or kekFingerprint
     *                                       isn't 32 bytes
     * @throws UnsupportedOperationException there is no native KMS library for this platform
     */
    public NativeHkdfKeyWrapperV1Impl(String serviceName, byte[] kekFingerprint) {
        this(serviceName, NativeHost.library(), Objects.requireNonNull(kekFingerprint, "kekFingerprint"));
    }

    NativeHkdfKeyWrapperV1Impl(String serviceName, AbstractHkdfGuardKmsLibrary library) {
        this(serviceName, library, null);
    }

    NativeHkdfKeyWrapperV1Impl(String serviceName, AbstractHkdfGuardKmsLibrary library, byte[] kekFingerprint) {
        // Checked here, before the name can ever reach native code.
        ServiceNames.requireValid(serviceName, "serviceName");
        if (kekFingerprint != null && kekFingerprint.length != AbstractHkdfGuardKmsLibrary.KEK_FINGERPRINT_LENGTH)
            throw new IllegalArgumentException("A KEK fingerprint is " + AbstractHkdfGuardKmsLibrary.KEK_FINGERPRINT_LENGTH
                    + " bytes; got " + kekFingerprint.length + ".");
        this.serviceName = serviceName;
        this.library = Objects.requireNonNull(library, "library");
        this.kekFingerprint = kekFingerprint == null ? null : kekFingerprint.clone();
    }

    /**
     * The fingerprint of the KEK a wrapped DEK was made under, read from the wrapped DEK itself:
     * what to give {@link #NativeHkdfKeyWrapperV1Impl(String, byte[])} to pin that KEK. No KEK is
     * touched, and nothing is verified: read it from a key file you already trust.
     *
     * @param wrapped a wrapped DEK, as wrapAsync or readKeyFileAsync returned it
     * @return the 32-byte fingerprint
     * @throws NullPointerException     wrapped is null
     * @throws IllegalArgumentException wrapped is too short to be a wrapped DEK
     */
    public static byte[] kekFingerprintOf(byte[] wrapped) {
        Objects.requireNonNull(wrapped, "wrapped");
        var fingerprint = NativeHost.library().kekFingerprintOf(wrapped, wrapped.length);
        if (fingerprint == null)
            throw new IllegalArgumentException("That isn't a wrapped DEK: it is too short to name the KEK it was made under.");
        return fingerprint;
    }

    @Override
    public CompletableFuture<Integer> wrapAsync(byte[] plaintext, byte[] result) {
        return complete(() -> pinned(library.wrapDek(serviceName, plaintext, result), result), "wrap", null);
    }

    @Override
    public CompletableFuture<Integer> unwrapAsync(byte[] wrapped, byte[] result) {
        // Whatever a failed call left in the DEK buffer is erased.
        return complete(() -> {
            // Refused before the native call: a payload made under another KEK is never unwrapped,
            // even if the service name now resolves to that other KEK.
            requirePinned(wrapped, wrapped.length, null);
            return library.unwrapDek(serviceName, wrapped, result);
        }, "unwrap", result);
    }

    @Override
    public CompletableFuture<Integer> generateAndWrapAsync(byte[] result) {
        return complete(() -> pinned(library.generateAndWrapDek(serviceName, result), result), "generate-and-wrap", null);
    }

    /**
     * Reads a key file through the native library's hkdfguard_open_file rather than Java file I/O.
     * Besides the size and format checks, the native library refuses a file another account could
     * have written or replaced - its path, owner and permissions are checked the way only the
     * platform can - and one holding what looks like an unwrapped key. The bytes come back still
     * wrapped, ready for {@link #unwrapAsync}; no KEK is touched.
     *
     * @param path the key file's path
     * @return completes with the wrapped key the file holds; fails with a
     *         {@link java.nio.file.NoSuchFileException} (the file, or a folder in its path, does not
     *         exist), a {@link java.nio.file.AccessDeniedException} (this account may not read it,
     *         or its path is not trusted), an
     *         {@link io.github.runsecure.hkdfguard.abstractions.InvalidKeyFileException} (the wrong
     *         size, what looks like an unwrapped key, or not a valid wrapped DEK), another
     *         {@link IOException}, or - as for every call - the library failing to load
     */
    @Override
    public CompletableFuture<byte[]> readKeyFileAsync(Path path) {
        try {
            Objects.requireNonNull(path, "path");
            return CompletableFuture.completedFuture(library.openFile(path.toString()));
        } catch (IOException | RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    // A payload the native library just made must name the pinned KEK. One that doesn't was sealed
    // to a KEK someone else may hold, so it is erased rather than handed back.
    private KmsResult pinned(KmsResult made, byte[] payload) {
        if (made.status() == AbstractHkdfGuardKmsLibrary.OK)
            requirePinned(payload, made.bytesWritten(), payload);
        return made;
    }

    private void requirePinned(byte[] payload, int length, byte[] zeroOnMismatch) {
        if (kekFingerprint == null)
            return;

        var actual = length < 0 || length > payload.length ? null : library.kekFingerprintOf(payload, length);
        if (actual != null && MessageDigest.isEqual(actual, kekFingerprint))
            return;

        ArrayUtility.zeroMemory(zeroOnMismatch);
        throw new CryptographicException(actual == null
                ? "The wrapped DEK for service '" + serviceName + "' doesn't say which KEK it was made under, so it can't be checked against "
                        + "the KEK this wrapper is pinned to."
                : "Service '" + serviceName + "' resolves to a KEK other than the one this wrapper is pinned to (fingerprint "
                        + HexFormat.of().formatHex(actual) + ", expected " + HexFormat.of().formatHex(kekFingerprint)
                        + "). The KEK was replaced or re-provisioned, or the wrapped DEK was made under another: nothing was wrapped or revealed.");
    }

    private CompletableFuture<Integer> complete(Supplier<KmsResult> call, String operation, byte[] zeroOnFailure) {
        try {
            var result = call.get();
            if (result.status() == AbstractHkdfGuardKmsLibrary.OK)
                return CompletableFuture.completedFuture(result.bytesWritten());

            ArrayUtility.zeroMemory(zeroOnFailure);
            // Name the status's meaning when it is known - "-18" alone tells an operator nothing.
            var description = library.describeStatus(result.status());
            var meaning = description != null ? " (" + description + ")" : "";
            return CompletableFuture.failedFuture(new CryptographicException(
                    "Native KMS " + operation + " failed for service '" + serviceName + "' with status " + result.status() + meaning + "."));
        } catch (RuntimeException e) {
            ArrayUtility.zeroMemory(zeroOnFailure);
            return CompletableFuture.failedFuture(e);
        }
    }
}
