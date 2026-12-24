package io.github.runsecure.hkdfguard.nativelib;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardLog;
import io.github.runsecure.hkdfguard.nativelib.interop.HkdfGuardNative;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCallResult;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import org.slf4j.Logger;

/**
 * A key held by the native HkdfGuard library: a key file's DEK, or a native ephemeral key's (a
 * payload the library generated and wrapped, kept here in memory only). The DEK - and, for
 * ChaCha20-Poly1305, K_chacha - never enters the JVM: every call hands the caller's arrays to the
 * library, which encrypts into the value form ({@link AeadValue}) and decrypts from it. Nothing is
 * base64-encoded here.
 * <p>
 * Created only by {@link NativeCryptoProviderFactory}, which opens the key's native session first.
 * Safe for concurrent use. A call that has to reopen the session (after an idle eviction, or a key
 * file change) does so on the calling thread, which on a TPM takes tens to hundreds of
 * milliseconds; every other call is in-memory AEAD.
 * <p>
 * Java can't pin memory: the plaintext and the result are copied once into native memory and back
 * by the FFM binding, which zeroes its native copies before it returns.
 */
public final class NativeCryptoProvider implements CryptoProvider {
    /** The probe's AAD: matches no purpose a protector or cache produces. */
    static final byte[] OPEN_AAD = "HkdfGuard.Native:open".getBytes(StandardCharsets.US_ASCII);

    private static final byte[] NO_AAD = new byte[0];

    private final NativeAead nativeAead;
    private final NativeErrors errors;
    private final NativeKeyIdentity identity;
    private final Logger logger;
    private final String serviceName;
    private final String keyFilePath;
    private final AeadAlgorithm algorithm;

    // A native ephemeral key's payload: never exposed, logged or written anywhere. Null for a key file.
    private final byte[] payload;

    // 1 while the provider is live, plus one per call in flight. close takes the 1 away; whoever
    // brings it to 0 releases a native ephemeral key's session and zeroes its payload - so neither
    // happens under a call still using them, and close never waits.
    private final AtomicInteger references = new AtomicInteger(1);
    private final AtomicBoolean closed = new AtomicBoolean();

    // §12: logged once per change, never per call.
    private final AtomicBoolean suspended = new AtomicBoolean();
    private final AtomicBoolean loggedEncryptionLimit = new AtomicBoolean();
    private final AtomicBoolean loggedRotationRequired = new AtomicBoolean();
    private final AtomicBoolean loggedPayloadExpired = new AtomicBoolean();

    private NativeCryptoProvider(NativeAead nativeAead, NativeErrors errors, String serviceName, String keyFilePath, byte[] payload,
            AeadAlgorithm algorithm, Logger logger) {
        this.nativeAead = nativeAead;
        this.errors = errors;
        this.serviceName = serviceName;
        this.keyFilePath = keyFilePath;
        this.payload = payload;
        this.algorithm = algorithm;
        this.logger = logger;
        this.identity = new NativeKeyIdentity(serviceName, keyFilePath, algorithm, null);
    }

    static NativeCryptoProvider forKeyFile(NativeAead nativeAead, NativeErrors errors, String serviceName, String keyFilePath,
            AeadAlgorithm algorithm, Logger logger) {
        return new NativeCryptoProvider(nativeAead, errors, serviceName, keyFilePath, null, algorithm, logger);
    }

    /** @param payload exactly the payload's length; ownership transfers */
    static NativeCryptoProvider forWrappedKey(NativeAead nativeAead, NativeErrors errors, String serviceName, byte[] payload,
            AeadAlgorithm algorithm, Logger logger) {
        return new NativeCryptoProvider(nativeAead, errors, serviceName, null, payload, algorithm, logger);
    }

    /** The service whose KEK the key is wrapped under. */
    public String getServiceName() {
        return serviceName;
    }

    /** The key file's full path; null for a native ephemeral key. */
    public String getKeyFilePath() {
        return keyFilePath;
    }

    @Override
    public AeadAlgorithm getAlgorithm() {
        return algorithm;
    }

    /** True for a native ephemeral key, whose payload lives only in this provider. */
    boolean isWrapped() {
        return payload != null;
    }

    /** Tests only: whether the payload has been zeroed (after the last reference went). */
    boolean payloadIsZeroed() {
        if (payload == null)
            return false;
        for (var b : payload)
            if (b != 0)
                return false;
        return true;
    }

    /** The value form's length plus one byte, for the NUL the library writes after it. */
    @Override
    public int getValueBufferLength(int plaintextLength) {
        return HkdfGuardNative.aeadValueLength(plaintextLength) + 1;
    }

    @Override
    public int getMaxPlaintextLength(int valueLength) {
        return AeadValue.getMaxPlaintextLength(valueLength);
    }

    /**
     * {@inheritDoc}
     *
     * @throws IllegalArgumentException plaintext is over the native maximum, or value is smaller than
     *                                  {@link #getValueBufferLength}
     * @throws EncryptionLimitReachedException the key reached its encryption budget, or the native
     *                                  policy's encrypt_max_age_seconds
     * @throws CryptographicException   the native library refused (spec §11)
     */
    @Override
    public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
        try {
            Objects.requireNonNull(plaintext, "plaintext");
            Objects.requireNonNull(value, "value");
            if (!tryEnter())
                throw closedException();

            try {
                if (plaintext.length > HkdfGuardNative.AEAD_MAX_PLAINTEXT_LENGTH)
                    throw new IllegalArgumentException("The plaintext is over the native maximum of " + HkdfGuardNative.AEAD_MAX_PLAINTEXT_LENGTH + " bytes.");

                var expected = HkdfGuardNative.aeadValueLength(plaintext.length);
                if (value.length < expected + 1)
                    throw new IllegalArgumentException("Value buffer too small: " + plaintext.length + " bytes of plaintext need " + (expected + 1) + ".");

                var result = payload == null
                        ? nativeAead.encrypt(serviceName, keyFilePath, algorithm, orEmpty(aad), plaintext, value)
                        : nativeAead.encryptWrapped(serviceName, payload, algorithm, orEmpty(aad), plaintext, value);

                if (!result.isOk())
                    throw failed(result.status(), NativeErrors.Phase.ENCRYPT);

                onSuccess();
                if (result.written() != expected) {
                    ArrayUtility.zeroMemory(value);
                    throw new CryptographicException(identity + ": the native library reported writing " + result.written()
                            + " characters, not the " + expected + " a value of " + plaintext.length + " bytes takes.");
                }

                return result.written();
            } finally {
                exit();
            }
        } finally {
            // Every path, including those that never reach the library.
            ArrayUtility.zeroMemory(plaintext);
        }
    }

    /**
     * {@inheritDoc}
     *
     * @throws IllegalArgumentException value can't be a value (its length isn't a multiple of 4, or is
     *                                  below 40), or result is smaller than {@link #getMaxPlaintextLength}
     * @throws AuthenticationTagMismatchException the value was altered, its AAD differs, or it was
     *                                  encrypted under another algorithm or DEK
     * @throws CryptographicException   the native library refused (spec §11)
     */
    @Override
    public int decrypt(byte[] value, byte[] aad, byte[] result) {
        Objects.requireNonNull(value, "value");
        Objects.requireNonNull(result, "result");
        if (!tryEnter())
            throw closedException();

        try {
            // The format provider has already refused anything that isn't canonical: a backstop.
            if (value.length % 4 != 0 || value.length < AeadValue.MIN_LENGTH)
                throw new IllegalArgumentException("Value malformed: " + value.length + " characters is not the length of a value.");

            var max = getMaxPlaintextLength(value.length);
            if (result.length < max)
                throw new IllegalArgumentException("Result buffer too small: a value of " + value.length + " characters needs " + max + " bytes.");

            NativeCallResult call = payload == null
                    ? nativeAead.decrypt(serviceName, keyFilePath, algorithm, orEmpty(aad), value, result)
                    : nativeAead.decryptWrapped(serviceName, payload, algorithm, orEmpty(aad), value, result);

            if (!call.isOk())
                throw failed(call.status(), NativeErrors.Phase.DECRYPT);

            onSuccess();
            if (call.written() < 0 || call.written() > max) {
                ArrayUtility.zeroMemory(result);
                throw new CryptographicException(identity + ": the native library reported " + call.written()
                        + " bytes of plaintext, outside the 0-" + max + " a value of " + value.length + " characters holds.");
            }

            return call.written();
        } finally {
            exit();
        }
    }

    /**
     * The §6.2 probe: an empty plaintext under AAD "HkdfGuard.Native:open", its value discarded.
     * Runs every check a first call runs - key file trust, KEK access, policy, memory locking, the
     * algorithm - so a bad key fails here rather than at the first encrypt.
     *
     * @throws Exception the §11 exception for the open phase, which may be a checked I/O exception
     */
    void open() throws Exception {
        var value = new byte[AeadValue.MIN_LENGTH + 1];
        var plaintext = new byte[0];
        var result = payload == null
                ? nativeAead.encrypt(serviceName, keyFilePath, algorithm, OPEN_AAD, plaintext, value)
                : nativeAead.encryptWrapped(serviceName, payload, algorithm, OPEN_AAD, plaintext, value);
        ArrayUtility.zeroMemory(value);

        if (!result.isOk())
            throw errors.map(result.status(), NativeErrors.Phase.OPEN, identity, nativeAead);
    }

    private RuntimeException failed(NativeStatus status, NativeErrors.Phase phase) {
        logQuietly(status);
        return errors.mapOperation(status, phase, identity, nativeAead);
    }

    private void onSuccess() {
        if (suspended.get() && suspended.compareAndSet(true, false))
            quietly(() -> HkdfGuardLog.nativeKeyAccessResumed(logger, identity.loggedInSentence()));
    }

    private void logQuietly(NativeStatus status) {
        if (logger == null)
            return;

        // The file and service only while sensitive logging is on; else the kind of key.
        var key = identity.logged();
        switch (status) {
            case SESSION_SUSPENDED -> {
                if (suspended.compareAndSet(false, true))
                    quietly(() -> HkdfGuardLog.nativeKeyAccessSuspended(logger, identity.loggedInSentence()));
            }
            case ENCRYPTION_LIMIT_REACHED -> {
                if (loggedEncryptionLimit.compareAndSet(false, true))
                    quietly(() -> HkdfGuardLog.nativeEncryptionLimitReached(logger, key));
            }
            case KEY_ROTATION_REQUIRED -> {
                if (loggedRotationRequired.compareAndSet(false, true))
                    quietly(() -> HkdfGuardLog.nativeKeyRotationRequired(logger, key, payload == null
                            ? "Deploy a new key file at a higher version."
                            : "The ring rotates to a new ephemeral key."));
            }
            case PAYLOAD_EXPIRED -> {
                if (loggedPayloadExpired.compareAndSet(false, true))
                    quietly(() -> HkdfGuardLog.nativePayloadExpired(logger, key));
            }
            default -> {
            }
        }
    }

    // The application's logger is run quietly: an exception from it must never replace the
    // exception a call is about to throw, nor fail a call that succeeded.
    private static void quietly(Runnable action) {
        try {
            action.run();
        } catch (RuntimeException | LinkageError ignored) {
            // Deliberately ignored: see above.
        }
    }

    // Refuses once close has been called, even while another call keeps the count above zero: a
    // call that starts after close returns must fail, whatever is still in flight.
    private boolean tryEnter() {
        if (closed.get())
            return false;

        var current = references.get();
        while (current > 0) {
            var seen = references.compareAndExchange(current, current + 1);
            if (seen == current)
                return true;
            current = seen;
        }
        return false;
    }

    private void exit() {
        if (references.decrementAndGet() == 0)
            releaseNativeKey();
    }

    // The last reference is gone: a native ephemeral key's session is ended now rather than at its
    // idle timeout, and its payload zeroed. A key file's session is the library's to end (spec §6.3).
    private void releaseNativeKey() {
        if (payload == null)
            return;

        try {
            var status = nativeAead.releaseWrappedKey(serviceName, payload);
            if (status != NativeStatus.OK)
                quietly(() -> HkdfGuardLog.operationFailed(logger, "hkdfguard.native.release_wrapped_key",
                        errors.map(status, NativeErrors.Phase.OPEN, identity, nativeAead)));
        } catch (RuntimeException e) {
            // Idle eviction ends the session anyway, and the payload is about to be gone.
            quietly(() -> HkdfGuardLog.operationFailed(logger, "hkdfguard.native.release_wrapped_key", e));
        } finally {
            ArrayUtility.zeroMemory(payload);
        }
    }

    private IllegalStateException closedException() {
        return new IllegalStateException(identity + ": this NativeCryptoProvider has been closed.");
    }

    private static byte[] orEmpty(byte[] aad) {
        return aad == null ? NO_AAD : aad;
    }

    /**
     * Marks the provider closed; later calls throw {@link IllegalStateException}, with the plaintext
     * zeroed. Never blocks. A key file's native session is left to the library, which wipes it after
     * its idle timeout, when the file changes, or at process exit. A native ephemeral key's session is
     * released, and its payload zeroed, as soon as calls already in flight finish. Safe to call more
     * than once.
     */
    @Override
    public void close() {
        if (closed.compareAndSet(false, true))
            exit();
    }

    /** Names the service and the key file (or "native ephemeral key"), and the algorithm; never the payload. */
    @Override
    public String toString() {
        return identity + " (" + algorithm.portableName() + ")";
    }
}
