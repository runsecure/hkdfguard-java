package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import io.github.runsecure.hkdfguard.nativelib.interop.NativeCapability;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * A scripted native function table, as .NET's FakeNativeApi: every call is recorded, answers
 * {@link #status}, writes {@link #emit} into the output (as much as fits), and reports
 * {@link #written} - or, when that is null, the bytes it emitted.
 */
final class FakeNativeApi implements NativeApi {
    int capabilities;
    int status = AbstractHkdfGuardNativeLibrary.OK;
    byte[] emit = new byte[0];
    Integer written;
    final List<String> calls = new ArrayList<>();

    FakeNativeApi(NativeCapability... groups) {
        for (var group : groups)
            capabilities |= group.bit();
    }

    static FakeNativeApi withEverything() {
        return new FakeNativeApi(NativeCapability.values());
    }

    @Override
    public int capabilities() {
        return capabilities;
    }

    private int answer(String call, byte[] out, int[] outLen) {
        calls.add(call);
        var count = Math.min(emit.length, out.length);
        System.arraycopy(emit, 0, out, 0, count);
        outLen[0] = written != null ? written : count;
        return status;
    }

    @Override
    public int encrypt(String service, String keyFilePath, int algorithm, byte[] aad, byte[] plaintext, byte[] out, int[] outLen) {
        return answer("encrypt", out, outLen);
    }

    @Override
    public int decrypt(String service, String keyFilePath, int algorithm, byte[] aad, byte[] value, byte[] out, int[] outLen) {
        return answer("decrypt", out, outLen);
    }

    @Override
    public int generateAndWrapDek(String service, byte[] out, int[] outLen) {
        return answer("generateAndWrapDek", out, outLen);
    }

    @Override
    public int encryptWrapped(String service, byte[] payload, int algorithm, byte[] aad, byte[] plaintext, byte[] out, int[] outLen) {
        return answer("encryptWrapped", out, outLen);
    }

    @Override
    public int decryptWrapped(String service, byte[] payload, int algorithm, byte[] aad, byte[] value, byte[] out, int[] outLen) {
        return answer("decryptWrapped", out, outLen);
    }

    @Override
    public int wrappedKeyRelease(String service, byte[] payload) {
        calls.add("wrappedKeyRelease");
        return status;
    }

    @Override
    public int openSecretFile(String path, byte[] out, int[] outLen) {
        return answer("openSecretFile", out, outLen);
    }

    @Override
    public int unwrapSecret(String service, String secretName, byte[] wrapped, byte[] out, int[] outLen) {
        return answer("unwrapSecret", out, outLen);
    }

    @Override
    public int hardenProcess(int flags) {
        calls.add("hardenProcess");
        return status;
    }

    static byte[] filled(int length) {
        var bytes = new byte[length];
        Arrays.fill(bytes, (byte) 0x5A);
        return bytes;
    }
}
