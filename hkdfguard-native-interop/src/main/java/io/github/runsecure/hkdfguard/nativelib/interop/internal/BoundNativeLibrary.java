package io.github.runsecure.hkdfguard.nativelib.interop.internal;

/**
 * A binding that calls its platform's native library through {@link NativeFunctions}, binding
 * them on the first call. A failed bind (library missing, or refused by verification) isn't
 * cached, so a fixed installation is picked up on the next call.
 */
abstract sealed class BoundNativeLibrary extends AbstractHkdfGuardNativeLibrary
        permits WindowsHkdfGuardNativeLibrary, LinuxHkdfGuardNativeLibrary, MacOsHkdfGuardNativeLibrary {
    private volatile NativeFunctions functions;

    /** Loads (and verifies) the platform's library and binds its functions. */
    protected abstract NativeFunctions bind();

    /** The path the platform's loader loaded, or null before it has. */
    protected abstract String loadedPath();

    /** The version the platform's loader read, or null before it has loaded or where there is none. */
    protected abstract String loadedVersion();

    private NativeFunctions functions() {
        var bound = functions;
        if (bound != null)
            return bound;

        synchronized (this) {
            if (functions == null)
                functions = bind();
            return functions;
        }
    }

    @Override
    public final NativeApi api() {
        return functions();
    }

    @Override
    public final String libraryPath() {
        functions();
        return loadedPath();
    }

    @Override
    public final String libraryVersion() {
        functions();
        return loadedVersion();
    }

    @Override
    public final NativeResult generateAndWrapDek(String service, byte[] destination) {
        java.util.Objects.requireNonNull(service, "service");
        java.util.Objects.requireNonNull(destination, "destination");
        var outLen = new int[] {destination.length};
        var status = functions().generateAndWrapDek(service, destination, outLen);
        if (status == OK && (outLen[0] < 0 || outLen[0] > destination.length)) {
            io.github.runsecure.hkdfguard.abstractions.ArrayUtility.zeroMemory(destination);
            throw new IllegalStateException("The native call reported " + outLen[0] + " bytes written into a "
                    + destination.length + "-byte buffer.");
        }
        return new NativeResult(status, outLen[0]);
    }

    @Override
    public final int hardenProcess(int flags) {
        return new NativeBinding(functions()).hardenProcess(flags);
    }
}
