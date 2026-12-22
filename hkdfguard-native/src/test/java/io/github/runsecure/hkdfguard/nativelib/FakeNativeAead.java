package io.github.runsecure.hkdfguard.nativelib;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.nativelib.interop.HkdfGuardNative;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCallResult;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCapability;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

/**
 * A scripted native library, as .NET's fake INativeAead: every call is recorded (with copies of
 * its inputs, taken when it is made) and answers the next of {@link #statuses}, else
 * {@link #status}. On OK, encrypt writes a value of the right length ('A's), decrypt writes
 * {@link #plaintext} (by default 2 bytes, the most a 40-character value holds), generate writes a {@link #payloadLength}-byte payload of 0x5A. Thread-safe.
 */
final class FakeNativeAead implements NativeAead {
    /** One call, as made. {@code input} is the plaintext or value; {@code payload} the wrapped key. */
    record Call(String name, String service, String keyFilePath, AeadAlgorithm algorithm, byte[] aad, byte[] input, byte[] payload,
            String thread) {
    }

    Set<NativeCapability> capabilities = EnumSet.allOf(NativeCapability.class);
    RuntimeException capabilitiesFailure;
    NativeStatus status = NativeStatus.OK;
    final Deque<NativeStatus> statuses = new ArrayDeque<>();
    NativeStatus releaseStatus = NativeStatus.OK;
    RuntimeException releaseFailure;
    Integer written;
    byte[] plaintext = {1, 2};
    int payloadLength = 200;
    /** openSecretFile writes this many bytes of 0x5B, and reports {@link #secretPayloadWritten} if set. */
    int secretPayloadLength = 120;
    Integer secretPayloadWritten;
    /** What unwrapSecret writes: the protected secret. Its call records the secret name's UTF-8 as {@code input}. */
    byte[] secret = "correct horse".getBytes(java.nio.charset.StandardCharsets.UTF_8);
    String description = "the library's own words";
    boolean describeThrows;
    /** Runs inside every encrypt and decrypt, before it answers: a gate for the concurrency tests. */
    volatile Runnable during = () -> {
    };

    private final List<Call> calls = new ArrayList<>();

    synchronized List<Call> calls() {
        return List.copyOf(calls);
    }

    synchronized List<String> callNames() {
        return calls.stream().map(Call::name).toList();
    }

    static String path(String name) {
        return Path.of(System.getProperty("java.io.tmpdir"), "hkdfguard-fake-keys", name).toAbsolutePath().toString();
    }

    private synchronized NativeStatus record(String name, String service, String path, AeadAlgorithm algorithm, byte[] aad, byte[] input,
            byte[] payload) {
        calls.add(new Call(name, service, path, algorithm, copy(aad), copy(input), copy(payload), Thread.currentThread().getName()));
        return statuses.isEmpty() ? status : statuses.poll();
    }

    private static byte[] copy(byte[] data) {
        return data == null ? null : data.clone();
    }

    @Override
    public Set<NativeCapability> capabilities() {
        if (capabilitiesFailure != null)
            throw capabilitiesFailure;
        return capabilities;
    }

    private NativeCallResult encrypted(NativeStatus answer, byte[] plaintextIn, byte[] value) {
        during.run();
        if (answer != NativeStatus.OK)
            return new NativeCallResult(answer, 0);
        var length = HkdfGuardNative.aeadValueLength(plaintextIn.length);
        Arrays.fill(value, 0, Math.min(length, value.length), (byte) 'A');
        return new NativeCallResult(answer, written != null ? written : length);
    }

    private NativeCallResult decrypted(NativeStatus answer, byte[] result) {
        during.run();
        if (answer != NativeStatus.OK)
            return new NativeCallResult(answer, 0);
        System.arraycopy(plaintext, 0, result, 0, Math.min(plaintext.length, result.length));
        return new NativeCallResult(answer, written != null ? written : plaintext.length);
    }

    @Override
    public NativeCallResult encrypt(String service, String keyFilePath, AeadAlgorithm algorithm, byte[] aad, byte[] plaintextIn, byte[] value) {
        return encrypted(record("encrypt", service, keyFilePath, algorithm, aad, plaintextIn, null), plaintextIn, value);
    }

    @Override
    public NativeCallResult decrypt(String service, String keyFilePath, AeadAlgorithm algorithm, byte[] aad, byte[] value, byte[] result) {
        return decrypted(record("decrypt", service, keyFilePath, algorithm, aad, value, null), result);
    }

    @Override
    public NativeCallResult generateAndWrapDek(String service, byte[] payload) {
        var answer = record("generateAndWrapDek", service, null, null, null, null, null);
        if (answer != NativeStatus.OK)
            return new NativeCallResult(answer, 0);
        Arrays.fill(payload, 0, Math.min(payloadLength, payload.length), (byte) 0x5A);
        return new NativeCallResult(answer, written != null ? written : payloadLength);
    }

    @Override
    public NativeCallResult encryptWrapped(String service, byte[] payload, AeadAlgorithm algorithm, byte[] aad, byte[] plaintextIn, byte[] value) {
        return encrypted(record("encryptWrapped", service, null, algorithm, aad, plaintextIn, payload), plaintextIn, value);
    }

    @Override
    public NativeCallResult decryptWrapped(String service, byte[] payload, AeadAlgorithm algorithm, byte[] aad, byte[] value, byte[] result) {
        return decrypted(record("decryptWrapped", service, null, algorithm, aad, value, payload), result);
    }

    @Override
    public NativeStatus releaseWrappedKey(String service, byte[] payload) {
        synchronized (this) {
            calls.add(new Call("releaseWrappedKey", service, null, null, null, null, copy(payload), Thread.currentThread().getName()));
        }
        if (releaseFailure != null)
            throw releaseFailure;
        return releaseStatus;
    }

    @Override
    public NativeCallResult openSecretFile(String path, byte[] wrapped) {
        var answer = record("openSecretFile", null, path, null, null, null, null);
        if (answer != NativeStatus.OK)
            return new NativeCallResult(answer, 0);
        Arrays.fill(wrapped, 0, Math.min(secretPayloadLength, wrapped.length), (byte) 0x5B);
        return new NativeCallResult(answer, secretPayloadWritten != null ? secretPayloadWritten : secretPayloadLength);
    }

    @Override
    public NativeCallResult unwrapSecret(String service, String secretName, byte[] wrapped, byte[] secretOut) {
        NativeStatus answer;
        synchronized (this) {
            calls.add(new Call("unwrapSecret", service, null, null, null, secretName.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                    copy(wrapped), Thread.currentThread().getName()));
            answer = statuses.isEmpty() ? status : statuses.poll();
        }
        if (answer != NativeStatus.OK)
            return new NativeCallResult(answer, 0);
        System.arraycopy(secret, 0, secretOut, 0, Math.min(secret.length, secretOut.length));
        return new NativeCallResult(answer, written != null ? written : secret.length);
    }

    @Override
    public String describe(NativeStatus answer) {
        if (describeThrows)
            throw new IllegalStateException("describe failed");
        return answer == NativeStatus.OK ? null : description;
    }
}
