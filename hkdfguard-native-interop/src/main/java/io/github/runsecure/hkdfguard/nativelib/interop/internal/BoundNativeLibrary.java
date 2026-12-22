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
    public final NativeResult generateAndWrapDek(String service, byte[] destination) {
        return functions().generateAndWrapDek(service, destination);
    }

    @Override
    public final int hardenProcess(int flags) {
        return functions().hardenProcess(flags);
    }
}
