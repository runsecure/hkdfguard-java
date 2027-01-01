package io.github.runsecure.hkdfguard.nativelib.interop;

import java.util.Objects;

/**
 * What one {@link HkdfGuardNative} call returned: the native status, and the header's written
 * count - on {@link NativeStatus#OK}, the bytes written into the output (for encrypt, the
 * characters of the value, without the NUL); on {@link NativeStatus#BUFFER_TOO_SMALL}, the
 * capacity needed; otherwise 0 or whatever the library reported, which callers ignore. Java has no
 * out-parameters, so the two travel together; .NET returns the status and an out int.
 *
 * @param status  the native status
 * @param written see above
 */
public record NativeCallResult(NativeStatus status, int written) {
    public NativeCallResult {
        Objects.requireNonNull(status, "status");
    }

    /** Whether the status is {@link NativeStatus#OK}. */
    public boolean isOk() {
        return status == NativeStatus.OK;
    }
}
