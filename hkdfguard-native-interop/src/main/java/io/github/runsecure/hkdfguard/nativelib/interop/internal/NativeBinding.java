package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCallResult;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCapability;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.Set;

/**
 * The rules every native call follows, around a {@link NativeApi} (hkdfguard-dotnet
 * docs/specs/native-integration-v1.md §5.3):
 * <ul>
 * <li>Arguments the header calls invalid are refused before any native call: a null string or
 * array ({@link NullPointerException}), a string with a NUL or an unpaired surrogate
 * ({@link IllegalArgumentException}), and an output array that is also an input
 * ({@link IllegalArgumentException}).</li>
 * <li>A call into a group the library lacks returns {@link NativeStatus#NOT_SUPPORTED} without
 * calling native code.</li>
 * <li>The capacity passed is the output array's length, and the written count comes back. A count
 * outside 0..capacity on OK breaks the native contract: the output is zeroed and a
 * {@link CryptographicException} thrown. On any other status the output is zeroed too, whatever
 * the library promised about it.</li>
 * <li>Nothing here copies plaintext or a secret into a Java array of its own: callers own those.</li>
 * </ul>
 * Internal: {@code HkdfGuardNative} is the public face.
 */
public final class NativeBinding {
    private final NativeApi api;

    public NativeBinding(NativeApi api) {
        this.api = Objects.requireNonNull(api, "api");
    }

    /** The groups the library exports. */
    public Set<NativeCapability> capabilities() {
        return NativeCapability.fromBits(api.capabilities());
    }

    public NativeCallResult encrypt(String service, String keyFilePath, AeadAlgorithm algorithm, byte[] aad, byte[] plaintext, byte[] value) {
        checkString(service, "service");
        checkString(keyFilePath, "keyFilePath");
        Objects.requireNonNull(algorithm, "algorithm");
        refuseOverlap(value, "value", aad, plaintext);
        if (!has(NativeCapability.AEAD))
            return notSupported();

        var outLen = new int[] {value.length};
        var status = api.encrypt(service, keyFilePath, algorithm.nativeValue(), aad, plaintext, value, outLen);
        return complete(status, outLen[0], value, "hkdfguard_encrypt");
    }

    public NativeCallResult decrypt(String service, String keyFilePath, AeadAlgorithm algorithm, byte[] aad, byte[] value, byte[] plaintext) {
        checkString(service, "service");
        checkString(keyFilePath, "keyFilePath");
        Objects.requireNonNull(algorithm, "algorithm");
        refuseOverlap(plaintext, "plaintext", aad, value);
        if (!has(NativeCapability.AEAD))
            return notSupported();

        var outLen = new int[] {plaintext.length};
        var status = api.decrypt(service, keyFilePath, algorithm.nativeValue(), aad, value, plaintext, outLen);
        return complete(status, outLen[0], plaintext, "hkdfguard_decrypt");
    }

    public NativeCallResult generateAndWrapDek(String service, byte[] payload) {
        checkString(service, "service");
        Objects.requireNonNull(payload, "payload");
        if (!has(NativeCapability.WRAPPED))
            return notSupported();

        var outLen = new int[] {payload.length};
        var status = api.generateAndWrapDek(service, payload, outLen);
        return complete(status, outLen[0], payload, "hkdfguard_generate_and_wrap_dek");
    }

    public NativeCallResult encryptWrapped(String service, byte[] payload, AeadAlgorithm algorithm, byte[] aad, byte[] plaintext, byte[] value) {
        checkString(service, "service");
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(algorithm, "algorithm");
        refuseOverlap(value, "value", aad, plaintext, payload);
        if (!has(NativeCapability.WRAPPED))
            return notSupported();

        var outLen = new int[] {value.length};
        var status = api.encryptWrapped(service, payload, algorithm.nativeValue(), aad, plaintext, value, outLen);
        return complete(status, outLen[0], value, "hkdfguard_encrypt_wrapped");
    }

    public NativeCallResult decryptWrapped(String service, byte[] payload, AeadAlgorithm algorithm, byte[] aad, byte[] value, byte[] plaintext) {
        checkString(service, "service");
        Objects.requireNonNull(payload, "payload");
        Objects.requireNonNull(algorithm, "algorithm");
        refuseOverlap(plaintext, "plaintext", aad, value, payload);
        if (!has(NativeCapability.WRAPPED))
            return notSupported();

        var outLen = new int[] {plaintext.length};
        var status = api.decryptWrapped(service, payload, algorithm.nativeValue(), aad, value, plaintext, outLen);
        return complete(status, outLen[0], plaintext, "hkdfguard_decrypt_wrapped");
    }

    public NativeStatus releaseWrappedKey(String service, byte[] payload) {
        checkString(service, "service");
        Objects.requireNonNull(payload, "payload");
        if (!has(NativeCapability.WRAPPED))
            return NativeStatus.NOT_SUPPORTED;
        return statusOf(api.wrappedKeyRelease(service, payload));
    }

    public NativeCallResult openSecretFile(String path, byte[] wrapped) {
        checkString(path, "path");
        Objects.requireNonNull(wrapped, "wrapped");
        if (!has(NativeCapability.SECRETS))
            return notSupported();

        var outLen = new int[] {wrapped.length};
        var status = api.openSecretFile(path, wrapped, outLen);
        return complete(status, outLen[0], wrapped, "hkdfguard_open_secret_file");
    }

    public NativeCallResult unwrapSecret(String service, String secretName, byte[] wrapped, byte[] secret) {
        checkString(service, "service");
        checkString(secretName, "secretName");
        refuseOverlap(secret, "secret", wrapped);
        if (!has(NativeCapability.SECRETS))
            return notSupported();

        var outLen = new int[] {secret.length};
        var status = api.unwrapSecret(service, secretName, wrapped, secret, outLen);
        return complete(status, outLen[0], secret, "hkdfguard_unwrap_secret");
    }

    /** hkdfguard_harden_process_with_flags' status code; {@link NativeStatus#NOT_SUPPORTED}'s code without the group. */
    public int hardenProcess(int flags) {
        return has(NativeCapability.HARDENING) ? api.hardenProcess(flags) : NativeStatus.NOT_SUPPORTED.code();
    }

    private boolean has(NativeCapability group) {
        return (api.capabilities() & group.bit()) == group.bit();
    }

    private static NativeCallResult notSupported() {
        return new NativeCallResult(NativeStatus.NOT_SUPPORTED, 0);
    }

    // A code the header doesn't define is reported as INTERNAL_ERROR, so a caller always gets a
    // status it can map; the original code is gone, but no defined status can be lost this way.
    private static NativeStatus statusOf(int code) {
        var status = NativeStatus.fromCode(code);
        return status != null ? status : NativeStatus.INTERNAL_ERROR;
    }

    /**
     * Holds the library to its contract and the output to the header's promise: on failure the
     * output is zeroed (a library that broke its promise mid-decrypt can't leave plaintext behind),
     * and on OK a count outside 0..capacity zeroes it and throws.
     */
    private static NativeCallResult complete(int code, int written, byte[] output, String function) {
        var status = statusOf(code);
        if (status != NativeStatus.OK) {
            ArrayUtility.zeroMemory(output);
            return new NativeCallResult(status, written);
        }
        if (written < 0 || written > output.length) {
            ArrayUtility.zeroMemory(output);
            throw new CryptographicException(function + " reported " + written + " bytes written into a " + output.length
                    + "-byte buffer; the result was discarded.");
        }
        return new NativeCallResult(status, written);
    }

    // The header refuses an output that overlaps an input. Java arrays can't partly overlap, so
    // the only overlap is the same array passed twice.
    private static void refuseOverlap(byte[] output, String name, byte[]... inputs) {
        Objects.requireNonNull(output, name);
        for (var input : inputs) {
            Objects.requireNonNull(input, "an input array is null");
            if (input == output && output.length > 0)
                throw new IllegalArgumentException("The " + name + " array must not also be an input.");
        }
    }

    /**
     * The header reads a NUL-terminated UTF-8 string: a NUL inside it would cut it short, while
     * every message here named the whole string, and an unpaired surrogate would be replaced, so
     * two different Java strings could name the same service, path or secret.
     */
    static void checkString(String value, String name) {
        Objects.requireNonNull(value, name);
        if (value.indexOf('\0') >= 0)
            throw new IllegalArgumentException("The " + name + " contains a NUL character.");
        try {
            StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(value));
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("The " + name + " is not valid UTF-16 (it has an unpaired surrogate).", e);
        }
    }
}
