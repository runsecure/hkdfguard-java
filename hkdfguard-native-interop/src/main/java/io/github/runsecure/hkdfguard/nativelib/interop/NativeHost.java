package io.github.runsecure.hkdfguard.nativelib.interop;

import io.github.runsecure.hkdfguard.nativelib.interop.internal.AbstractHkdfGuardNativeLibrary;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.LinuxHkdfGuardNativeLibrary;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.MacOsHkdfGuardNativeLibrary;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.WindowsHkdfGuardNativeLibrary;

/**
 * Resolves the current OS's native HkdfGuard binding exactly once per process (binding the
 * wrong platform's library would fail on first native call anyway, so there's nothing to gain by
 * re-resolving per instance). Resolving binds nothing yet: each binding loads and verifies its
 * native library on its first call.
 */
final class NativeHost {
    private static AbstractHkdfGuardNativeLibrary library;

    private NativeHost() {
    }

    /**
     * This platform's binding.
     *
     * @throws UnsupportedOperationException there is no native library for this platform
     */
    static synchronized AbstractHkdfGuardNativeLibrary library() {
        if (library == null)
            library = resolve(OsPlatform.current(), System.getProperty("os.name") + " " + System.getProperty("os.version"));
        return library;
    }

    /**
     * @param platform      the platform, or null when it is not one a native library exists for
     * @param osDescription named in the exception for an unsupported platform
     * @throws UnsupportedOperationException platform is null
     */
    static AbstractHkdfGuardNativeLibrary resolve(OsPlatform platform, String osDescription) {
        if (platform == null)
            throw new UnsupportedOperationException("HkdfGuard has no native library for '" + osDescription + "'.");

        return switch (platform) {
            case WINDOWS -> new WindowsHkdfGuardNativeLibrary();
            case LINUX -> new LinuxHkdfGuardNativeLibrary();
            case MAC_OS -> new MacOsHkdfGuardNativeLibrary();
        };
    }
}
