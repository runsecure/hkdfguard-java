package io.github.runsecure.hkdfguard.nativelib;

import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import io.github.runsecure.hkdfguard.abstractions.InvalidKeyFileException;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;
import java.util.Locale;

/**
 * Turns a native status into the exception spec §11 gives it, in the Java types of
 * docs/specs/native-integration-v1-java.md §3. Every message names the service and the key (its
 * file, or "native ephemeral key"), and adds the library's own description - except a failed
 * authentication's (a tag that didn't match), which names only the kind of key unless sensitive
 * logging is on ({@link #named}). No message carries plaintext, AAD, a value, a payload or a secret.
 */
final class NativeErrors {
    enum Phase {
        /** openKeyFileAsync or createNativeEphemeralAsync: the session-opening probe. */
        OPEN,
        ENCRYPT,
        DECRYPT,
    }

    /** The host platform, as the policy settings' names differ by it. */
    enum Platform {
        LINUX,
        MAC_OS,
        WINDOWS;

        static final Platform CURRENT = detect(System.getProperty("os.name", ""));

        static Platform detect(String osName) {
            var name = osName.toLowerCase(Locale.ROOT);
            return name.startsWith("windows") ? WINDOWS : name.startsWith("linux") ? LINUX : MAC_OS;
        }
    }

    // Which folders are allowed differs by platform; the library's description, in the detail that
    // follows, names this platform's setting and defaults.
    static final String OUTSIDE_ROOTS_ADVICE =
            "The file is not beneath a folder the native policy allows key files in; move it beneath one, or add its folder to the policy.";

    /**
     * What fixes MEMORY_PROTECTION_FAILED on Windows when SessionUseVbsEnclave is not set: the
     * library locks 28 KiB per session (4 KiB more once per process) with VirtualLock, which the
     * process's minimum working set limits, and leaves raising it to the host. A JVM can't raise its
     * own working set, so the advice names the native setting and the platform tool.
     */
    static final String WINDOWS_WORKING_SET_ADVICE =
            " On Windows this usually means the process's minimum working set is too small for the sessions it holds: raise it by 4 KiB plus "
                    + "28 KiB per session (SessionMaxSessions plus the wrapped-key sessions held at once), for example with the Windows "
                    + "SetProcessWorkingSetSizeEx call or the host's job object, before the first session.";

    private final Platform platform;

    NativeErrors() {
        this(Platform.CURRENT);
    }

    NativeErrors(Platform platform) {
        this.platform = platform;
    }

    static final NativeErrors CURRENT = new NativeErrors();

    /** Whether this is Linux, the only platform whose library protects secrets. */
    boolean isLinux() {
        return platform == Platform.LINUX;
    }

    /**
     * A native policy setting as this platform's policy spells it: Linux's policy.toml
     * ({@code linux}), the macOS policy ({@code macOs}), or the Windows
     * HKLM\Software\Policies\HkdfGuard values ({@code windows}, where they differ from macOS').
     */
    String policySetting(String linux, String macOs, String windows) {
        return switch (platform) {
            case LINUX -> linux;
            case WINDOWS -> windows != null ? windows : macOs;
            case MAC_OS -> macOs;
        };
    }

    String policySetting(String linux, String macOs) {
        return policySetting(linux, macOs, null);
    }

    /**
     * The exception for {@code status}. On {@link Phase#OPEN} a file status is the checked I/O
     * exception itself; during an operation it comes from a reopen, so it is the cause of a
     * {@link CryptographicException} and code that catches that around encrypt keeps working.
     */
    Exception map(NativeStatus status, Phase phase, NativeKeyIdentity key, NativeAead nativeAead) {
        var open = phase == Phase.OPEN;
        var detail = detail(status, nativeAead);
        var file = key.secretName() == null ? "key file" : "protected-secret file";
        var named = named(status, key);

        return switch (status) {
            case FILE_NOT_FOUND -> fileError(open, key,
                    new NoSuchFileException(key.keyFilePath(), null, key + ": the " + file + " was not found. " + detail));
            case FILE_ACCESS_DENIED, FILE_UNTRUSTED -> fileError(open, key,
                    new AccessDeniedException(key.keyFilePath(), null, key + ": the " + file + " was refused. " + detail));
            case FILE_OUTSIDE_ROOTS -> fileError(open, key,
                    new AccessDeniedException(key.keyFilePath(), null, key + ": " + OUTSIDE_ROOTS_ADVICE + " " + detail));
            case FILE_TOO_SHORT, FILE_TOO_LONG, FILE_PLAINTEXT_KEY, FILE_MALFORMED -> fileError(open, key,
                    new InvalidKeyFileException(key + ": the " + file + " is not a valid " + file + ". " + detail));
            case FILE_IO -> fileError(open, key, new IOException(key + ": the " + file + " could not be read. " + detail));

            case SESSION_SUSPENDED -> new CryptographicException("Key access is suspended: the native library could not refresh " + key
                    + " and its policy fails closed; see the native audit log. " + detail);
            case SESSION_LIMIT_REACHED -> {
                var limit = key.keyFilePath() == null
                        ? policySetting("[session] max_wrapped_sessions", "SessionMaxWrappedSessions")
                        : policySetting("[session] max_sessions", "SessionMaxSessions");
                yield new CryptographicException(key + ": the native policy's " + limit + " is reached, so no session could be opened for it. " + detail);
            }
            case ENCRYPTION_LIMIT_REACHED -> new EncryptionLimitReachedException(
                    key + " has reached its encryption limit; values under it still decrypt. " + detail);
            case KEY_ROTATION_REQUIRED -> new EncryptionLimitReachedException(key + " has passed the native policy's "
                    + policySetting("[payloads] encrypt_max_age_seconds", "PayloadEncryptMaxAgeSeconds")
                    + " and no longer encrypts; values under it still decrypt. " + detail);
            case PAYLOAD_EXPIRED -> new CryptographicException(key + " has passed the native policy's "
                    + policySetting("[payloads] max_age_seconds", "PayloadMaxAgeSeconds") + ", or its DEK is dated in the future. " + detail);

            case ALGORITHM_UNSUPPORTED -> open
                    ? new UnsupportedOperationException(key + ": the native library can't use " + key.algorithm().portableName() + ". " + detail)
                    : new CryptographicException(key + ": the native library can't use " + key.algorithm().portableName() + ". " + detail);
            case CIPHERTEXT_MALFORMED -> new CryptographicException(key + ": the native library refused a value as malformed; this is a bug. " + detail);
            case CIPHERTEXT_AUTH_FAILED -> new AuthenticationTagMismatchException(named
                    + ": the value was altered, its AAD differs, or it was encrypted under another algorithm or DEK than this key's ("
                    + key.algorithm().portableName() + ").", null);

            case PAYLOAD_AUTH_FAILED -> new CryptographicException(named + ": the wrapped DEK failed authentication under the service's KEK. " + detail);
            case ENVELOPE_AUTH_FAILED -> new CryptographicException(named + ": the native library failed. " + detail);
            case PAYLOAD_MALFORMED, PAYLOAD_UNSUPPORTED, KEK_FINGERPRINT_MISMATCH ->
                    new CryptographicException(key + ": the native library refused the wrapped DEK. " + detail);
            case KEK_NOT_FOUND -> new CryptographicException(
                    key + ": no KEK is provisioned for service '" + key.serviceName() + "' (hkdfguard provision). " + detail);
            case KEK_ACCESS_DENIED -> new CryptographicException(
                    key + ": this identity may not use the KEK of service '" + key.serviceName() + "'. " + detail);
            case MEMORY_PROTECTION_FAILED -> new CryptographicException(key + ": the native library could not protect the key's memory, as the policy's "
                    + policySetting("require_locked_memory / use_secretmem", "SessionRequireLockedMemory", "SessionRequireLockedMemory / SessionUseVbsEnclave")
                    + " demand." + (platform == Platform.WINDOWS ? WINDOWS_WORKING_SET_ADVICE : "") + " " + detail);

            case NOT_SUPPORTED -> new UnsupportedOperationException(key + ": the installed native library lacks the functions this needs. " + detail);
            case INVALID_ARGUMENT, BUFFER_TOO_SMALL -> new CryptographicException(
                    key + ": the native library refused the call's arguments; this is a bug in the binding. " + detail);
            default -> new CryptographicException(key + ": the native library failed. " + detail);
        };
    }

    /**
     * {@link #map} for an encrypt or decrypt, which never yields a checked exception: a file status
     * there is already wrapped.
     */
    RuntimeException mapOperation(NativeStatus status, Phase phase, NativeKeyIdentity key, NativeAead nativeAead) {
        if (phase == Phase.OPEN)
            throw new IllegalArgumentException("Not an operation phase: " + phase);
        return (RuntimeException) map(status, phase, key, nativeAead);
    }

    /**
     * NativeSecretSource's column of §11: a file status unwrapped, as when a key file is opened,
     * and a failed authentication explained for a secret.
     */
    Exception mapSecret(NativeStatus status, NativeKeyIdentity secret, NativeAead nativeAead) {
        return status == NativeStatus.PAYLOAD_AUTH_FAILED
                ? new CryptographicException(named(status, secret)
                        + ": the secret could not be unwrapped - wrong service or secret name, or the file was altered. " + detail(status, nativeAead))
                : map(status, Phase.OPEN, secret, nativeAead);
    }

    /** Whether status is a failed authentication: a tag that didn't match. */
    static boolean isAuthenticationFailure(NativeStatus status) {
        return status == NativeStatus.CIPHERTEXT_AUTH_FAILED || status == NativeStatus.PAYLOAD_AUTH_FAILED
                || status == NativeStatus.ENVELOPE_AUTH_FAILED;
    }

    /**
     * How a message for status names key. A failed authentication names only the kind of key - "A
     * key file", "The native ephemeral key", "A protected-secret file" - unless sensitive logging is
     * on ({@link NativeKeyIdentity#logged()}): whoever hands in values and
     * reads how they fail learns nothing of which file, service or secret they were tried against.
     * Every other failure names the key in full, so that it can be fixed (a missing file, a refused
     * policy).
     */
    static String named(NativeStatus status, NativeKeyIdentity key) {
        return isAuthenticationFailure(status) ? key.logged() : key.toString();
    }

    private static Exception fileError(boolean open, NativeKeyIdentity key, IOException fileException) {
        return open ? fileException : new CryptographicException(key + " could not be reopened. " + reason(fileException), fileException);
    }

    // A FileSystemException's getMessage prefixes the file; the reason alone already names it.
    private static String reason(IOException exception) {
        return exception instanceof java.nio.file.FileSystemException fs && fs.getReason() != null ? fs.getReason() : exception.getMessage();
    }

    static String detail(NativeStatus status, NativeAead nativeAead) {
        String description;
        try {
            description = nativeAead.describe(status);
        } catch (RuntimeException e) {
            description = null;
        }

        var code = "(native status " + status.name() + ", " + status.code() + ")";
        return description == null ? code : description + " " + code;
    }
}
