package io.github.runsecure.hkdfguard.nativelib.interop;

import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.nativelib.interop.internal.LinuxHkdfGuardNativeLibrary;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.MacOsHkdfGuardNativeLibrary;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.WindowsHkdfGuardNativeLibrary;
import org.junit.jupiter.api.Test;

class NativeHostTest {
    @Test
    void library_IsTheSameInstanceAcrossCalls() {
        var first = NativeHost.library();

        assertNotNull(first);
        assertSame(first, NativeHost.library());
    }

    @Test
    void library_MatchesThisPlatform() {
        var library = NativeHost.library();

        switch (OsPlatform.current()) {
            case WINDOWS -> assertInstanceOf(WindowsHkdfGuardNativeLibrary.class, library);
            case LINUX -> assertInstanceOf(LinuxHkdfGuardNativeLibrary.class, library);
            case MAC_OS -> assertInstanceOf(MacOsHkdfGuardNativeLibrary.class, library);
        }
    }

    @Test
    void resolve_ReturnsEachPlatformsBinding() {
        assertInstanceOf(WindowsHkdfGuardNativeLibrary.class, NativeHost.resolve(OsPlatform.WINDOWS, "Windows"));
        assertInstanceOf(LinuxHkdfGuardNativeLibrary.class, NativeHost.resolve(OsPlatform.LINUX, "Linux"));
        assertInstanceOf(MacOsHkdfGuardNativeLibrary.class, NativeHost.resolve(OsPlatform.MAC_OS, "macOS"));
    }

    @Test
    void resolve_OnAnUnsupportedPlatform_ThrowsNamingIt() {
        var exception = assertThrows(UnsupportedOperationException.class, () -> NativeHost.resolve(null, "FreeBSD 14"));

        assertTrue(exception.getMessage().contains("FreeBSD 14"));
    }
}
