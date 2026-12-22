package io.github.runsecure.hkdfguard.nativelib.interop.internal;

/**
 * What one native call returned.
 *
 * @param status       {@link AbstractHkdfGuardNativeLibrary#OK}, or a negative, platform-specific error
 * @param bytesWritten on success, the bytes written to the destination; on a buffer-too-small
 *                     failure, the capacity required
 */
public record NativeResult(int status, int bytesWritten) {
}
