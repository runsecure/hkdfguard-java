package io.github.runsecure.hkdfguard.nativelib.interop;

import io.github.runsecure.hkdfguard.nativelib.interop.internal.AbstractHkdfGuardNativeLibrary;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeApi;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeResult;
import java.util.function.IntFunction;

/** A scriptable stand-in for a platform's native library, recording every call. */
final class FakeHkdfGuardNativeLibrary extends AbstractHkdfGuardNativeLibrary {
    int generateAndWrapDekStatus = OK;
    byte[] generateAndWrapPayloadToEmit;
    String lastService;
    int generateAndWrapCallCount;

    /** When set, answers describeStatus; otherwise the base class (the shared descriptions). */
    IntFunction<String> describe;

    /** What hardenProcess returns. */
    int hardenStatus = OK;
    int hardenCallCount;
    Integer lastHardenFlags;

    /** When set, every call throws this, as a binding whose library failed to load does. */
    RuntimeException throwOnCall;

    @Override
    public String describeStatus(int status) {
        return describe == null ? super.describeStatus(status) : describe.apply(status);
    }

    @Override
    public NativeApi api() {
        throw new UnsupportedOperationException("FakeHkdfGuardNativeLibrary scripts only generateAndWrapDek and hardenProcess.");
    }

    @Override
    public String libraryPath() {
        return "/fake/libhkdfguard";
    }

    @Override
    public String libraryVersion() {
        return null;
    }

    @Override
    public NativeResult generateAndWrapDek(String service, byte[] destination) {
        generateAndWrapCallCount++;
        lastService = service;
        if (throwOnCall != null)
            throw throwOnCall;

        if (generateAndWrapDekStatus != OK)
            return new NativeResult(generateAndWrapDekStatus, 0);

        var payload = generateAndWrapPayloadToEmit != null ? generateAndWrapPayloadToEmit : new byte[64];
        System.arraycopy(payload, 0, destination, 0, payload.length);
        return new NativeResult(OK, payload.length);
    }

    @Override
    public int hardenProcess(int flags) {
        hardenCallCount++;
        lastHardenFlags = flags;
        if (throwOnCall != null)
            throw throwOnCall;
        return hardenStatus;
    }
}
