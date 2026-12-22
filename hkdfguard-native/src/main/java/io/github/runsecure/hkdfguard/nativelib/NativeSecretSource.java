package io.github.runsecure.hkdfguard.nativelib;

import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.ProtectedReadOnlyCache;
import io.github.runsecure.hkdfguard.abstractions.ServiceNames;
import io.github.runsecure.hkdfguard.nativelib.interop.HkdfGuardNative;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCapability;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.function.Consumer;

/**
 * A {@link ProtectedReadOnlyCache} over protected-secret files - passwords written by
 * {@code hkdfguard protect}, each wrapped under a service's KEK and bound to its secret name - for
 * {@code CertificateOptionsLoader}'s password, say (hkdfguard-dotnet
 * docs/specs/native-integration-v1.md §10). Only the native library reads the files, with its
 * ownership, permission and key file root checks.
 * <p>
 * Linux only: a certificate file there needs its password kept somewhere. On macOS a certificate
 * comes from the keychain ({@code CertificateOptions.getMacOS()}), and on Windows from the
 * certificate store ({@code CertificateOptions.getWindows()}); neither needs a password, so those
 * libraries don't protect secrets and this class can't be constructed there.
 *
 * <pre>{@code
 * printf '%s' "$PFX_PASSWORD" | sudo hkdfguard protect -sn com.company.orders \
 *     -sid tls-pfx-password --secret-stdin \
 *     -kf /etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret -g orders
 * }</pre>
 *
 * <pre>{@code
 * var passwords = new NativeSecretSource("com.company.orders",
 *         Map.of("tls-pfx-password", "/etc/hkdfguard/keys/com.company.orders/tls-pfx-password.secret"));
 * var loader = new CertificateOptionsLoader(passwords);
 * }</pre>
 * <p>
 * Nothing is cached: every lookup reads the file and unwraps the secret again, into an array zeroed
 * as soon as it has been copied out, so a password protected again is picked up at the next load.
 * Names are compared ignoring ASCII case, as every ProtectedReadOnlyCache compares them; the native
 * library binds the exact lowercase name, which is the one given here. A name not in the map is
 * reported missing: decrypt returns 0. The async members complete at once.
 * <p>
 * A file the library refuses fails the lookup with an {@link UncheckedIOException} whose cause is a
 * {@link java.nio.file.NoSuchFileException}, an {@link java.nio.file.AccessDeniedException} (unreadable,
 * untrusted, or outside the policy's key file roots), an
 * {@link io.github.runsecure.hkdfguard.abstractions.InvalidKeyFileException} (not a protected-secret
 * file) or another {@link IOException}; a wrong service or secret name, or an altered file, with a
 * {@link CryptographicException}.
 */
public final class NativeSecretSource implements ProtectedReadOnlyCache {
    private final NativeAead nativeAead;
    private final NativeErrors errors;
    private final String serviceName;
    // Keyed by the secret's name, which is lowercase (the rule refuses uppercase), so a lookup folds
    // ASCII case to find it.
    private final Map<String, String> files;

    /** Tests only: receives each decrypt's secret array once it has been zeroed. */
    volatile Consumer<byte[]> secretBufferReleased;

    /**
     * @param serviceName          the service whose KEK protected the secrets
     * @param protectedSecretFiles each secret's name, as given to {@code hkdfguard protect -sid}, and
     *                             the absolute path of the file it wrote. Copied: a later change to it
     *                             isn't seen.
     * @throws NullPointerException          serviceName or protectedSecretFiles is null
     * @throws IllegalArgumentException      serviceName breaks a ServiceNames rule; a secret name isn't
     *                                       1-64 lowercase ASCII letters, digits, '.', '_' and '-'; or a
     *                                       path is empty, contains NUL, or isn't absolute
     * @throws UnsupportedOperationException this isn't Linux, or the installed native library can't
     *                                       unwrap secrets, or there is none for this platform
     * @throws io.github.runsecure.hkdfguard.nativelib.interop.NativeLibraryNotFoundException the native
     *                                       library is not installed
     */
    public NativeSecretSource(String serviceName, Map<String, String> protectedSecretFiles) {
        this(NativeAead.INSTANCE, NativeErrors.CURRENT, serviceName, protectedSecretFiles);
    }

    NativeSecretSource(NativeAead nativeAead, NativeErrors errors, String serviceName, Map<String, String> protectedSecretFiles) {
        Objects.requireNonNull(serviceName, "serviceName");
        ServiceNames.requireValid(serviceName, "serviceName");
        Objects.requireNonNull(protectedSecretFiles, "protectedSecretFiles");

        var copy = new HashMap<String, String>();
        for (var entry : protectedSecretFiles.entrySet()) {
            var name = entry.getKey();
            var path = entry.getValue();
            if (!isValidSecretName(name))
                throw new IllegalArgumentException("protectedSecretFiles: '" + name + "' isn't a secret name: 1 to "
                        + HkdfGuardNative.SECRET_NAME_MAX_LENGTH
                        + " lowercase ASCII letters, digits, '.', '_' and '-', exactly as given to hkdfguard protect -sid.");
            if (path == null || path.isEmpty() || path.indexOf('\0') >= 0 || !isAbsolute(path))
                throw new IllegalArgumentException("protectedSecretFiles: the protected-secret file for '" + name
                        + "' must be an absolute path, not '" + path + "'.");
            copy.put(name, path);
        }

        if (!nativeAead.capabilities().contains(NativeCapability.SECRETS))
            throw new UnsupportedOperationException(noSecretsMessage(errors.isLinux()));

        this.nativeAead = nativeAead;
        this.errors = errors;
        this.serviceName = serviceName;
        this.files = Map.copyOf(copy);
    }

    /**
     * Why a library without the secrets group can't be used: on Linux, an old or broken install;
     * elsewhere, protected secrets don't exist, and the certificate belongs in the OS store.
     */
    static String noSecretsMessage(boolean isLinux) {
        return isLinux
                ? "The installed native HkdfGuard library does not support protected secrets: it is older than 0.9.4, or broken. Install hkdfguard 0.9.4 or later."
                : "Protected-secret files are Linux only. On macOS, load the certificate from the keychain (CertificateOptions macOS); "
                        + "on Windows, from the certificate store (CertificateOptions windows). Neither needs a password.";
    }

    /**
     * Whether {@code name} is a secret name the native library accepts: 1 to 64 lowercase ASCII
     * letters, digits, '.', '_' and '-'. Uppercase is refused, not folded, because the library binds
     * the exact name into the secret's wrapping key.
     *
     * @param name the name to check; null is not a name
     * @return whether the library accepts it
     */
    public static boolean isValidSecretName(String name) {
        if (name == null || name.isEmpty() || name.length() > HkdfGuardNative.SECRET_NAME_MAX_LENGTH)
            return false;
        for (var i = 0; i < name.length(); i++) {
            var c = name.charAt(i);
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'))
                return false;
        }
        return true;
    }

    /**
     * The secret's bytes as they were protected, with no decoding.
     *
     * @return the number of bytes written to result, or 0 if name isn't one of this source's secrets
     * @throws IllegalArgumentException result is smaller than the secret; it is zeroed
     * @throws UncheckedIOException     the library refused the file (see the class description)
     * @throws CryptographicException   wrong service or secret name, the file was altered, or any other refusal (spec §11)
     */
    @Override
    public int decrypt(String name, byte[] result) {
        Objects.requireNonNull(result, "result");
        return reveal(name, (secret, length) -> {
            if (length > result.length) {
                ArrayUtility.zeroMemory(result);
                throw new IllegalArgumentException("result: the secret is " + length + " bytes; result holds " + result.length + ".");
            }
            System.arraycopy(secret, 0, result, 0, length);
            return length;
        });
    }

    /**
     * The secret decoded as strict UTF-8.
     *
     * @return the number of chars written to result, or 0 if name isn't one of this source's secrets
     * @throws IllegalArgumentException result is too small for the secret, or the secret isn't UTF-8 text; result is zeroed
     * @throws UncheckedIOException     the library refused the file (see the class description)
     * @throws CryptographicException   wrong service or secret name, the file was altered, or any other refusal (spec §11)
     */
    @Override
    public int decrypt(String name, char[] result) {
        Objects.requireNonNull(result, "result");
        return reveal(name, (secret, length) -> {
            // Decoded straight into result, so no other array holds the text.
            var decoder = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT);
            var output = CharBuffer.wrap(result);
            try {
                var outcome = decoder.decode(ByteBuffer.wrap(secret, 0, length), output, true);
                if (outcome.isUnderflow())
                    outcome = decoder.flush(output);
                if (outcome.isOverflow()) {
                    ArrayUtility.zeroMemory(result);
                    throw new IllegalArgumentException("result: the secret doesn't fit in " + result.length + " characters.");
                }
                if (outcome.isError())
                    outcome.throwException();
                return output.position();
            } catch (CharacterCodingException e) {
                ArrayUtility.zeroMemory(result);
                throw new IllegalArgumentException("result: the secret isn't UTF-8 text; read it as bytes.");
            }
        });
    }

    /**
     * For a known name, the longest secret the library protects (256 bytes): never less than the
     * secret's length, in bytes or in chars. The file isn't read.
     */
    @Override
    public OptionalInt findMaxDecryptedLength(String name) {
        Objects.requireNonNull(name, "name");
        return files.containsKey(foldAsciiCase(name)) ? OptionalInt.of(HkdfGuardNative.SECRET_MAX_LENGTH) : OptionalInt.empty();
    }

    @Override
    public String toString() {
        return "NativeSecretSource[service=" + serviceName + ", secrets=" + files.keySet() + "]";
    }

    private interface Copy {
        int apply(byte[] secret, int length);
    }

    private int reveal(String name, Copy copy) {
        Objects.requireNonNull(name, "name");
        // The exact name the secret was protected under: the map's key, lowercase.
        var secretName = foldAsciiCase(name);
        var path = files.get(secretName);
        if (path == null)
            return 0;

        var identity = NativeKeyIdentity.forSecret(serviceName, path, secretName);
        // The wrapped payload is ciphertext, not the secret; both are zeroed anyway.
        var wrapped = new byte[HkdfGuardNative.SECRET_WRAPPED_MAX_LENGTH];
        var secret = new byte[HkdfGuardNative.SECRET_MAX_LENGTH];
        try {
            var opened = nativeAead.openSecretFile(path, wrapped);
            if (opened.status() != NativeStatus.OK)
                throw failure(opened.status(), identity);
            var wrappedLength = opened.written();
            if (wrappedLength <= 0 || wrappedLength > wrapped.length)
                throw new CryptographicException(identity + ": the native library reported a payload of " + wrappedLength + " bytes.");

            var payload = wrappedLength == wrapped.length ? wrapped : java.util.Arrays.copyOf(wrapped, wrappedLength);
            try {
                var unwrapped = nativeAead.unwrapSecret(serviceName, secretName, payload, secret);
                if (unwrapped.status() != NativeStatus.OK)
                    throw failure(unwrapped.status(), identity);
                var secretLength = unwrapped.written();
                if (secretLength <= 0 || secretLength > secret.length)
                    throw new CryptographicException(identity + ": the native library reported a secret of " + secretLength + " bytes.");

                return copy.apply(secret, secretLength);
            } finally {
                if (payload != wrapped)
                    ArrayUtility.zeroMemory(payload);
            }
        } finally {
            ArrayUtility.zeroMemory(secret);
            ArrayUtility.zeroMemory(wrapped);
            var released = secretBufferReleased;
            if (released != null)
                released.accept(secret);
        }
    }

    // §11's secret column; a file status is an IOException, which decrypt can't declare.
    private RuntimeException failure(NativeStatus status, NativeKeyIdentity identity) {
        var exception = errors.mapSecret(status, identity, nativeAead);
        if (exception instanceof IOException io)
            return new UncheckedIOException(io.getMessage(), io);
        return (RuntimeException) exception;
    }

    private static String foldAsciiCase(String name) {
        char[] folded = null;
        for (var i = 0; i < name.length(); i++) {
            var c = name.charAt(i);
            if (c >= 'A' && c <= 'Z') {
                if (folded == null)
                    folded = name.toCharArray();
                folded[i] = (char) (c + ('a' - 'A'));
            }
        }
        return folded == null ? name : new String(folded);
    }

    private static boolean isAbsolute(String path) {
        try {
            return Path.of(path).isAbsolute();
        } catch (InvalidPathException e) {
            return false;
        }
    }
}
