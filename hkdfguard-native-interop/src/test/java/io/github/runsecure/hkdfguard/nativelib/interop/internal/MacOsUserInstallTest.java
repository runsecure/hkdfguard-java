package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.foreign.MemorySegment;
import java.lang.reflect.Field;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** When the application may opt in to the per-user install: only before the library is loaded. */
class MacOsUserInstallTest {
    private Object handle;
    private Object allowed;

    private static Field field(String name) throws ReflectiveOperationException {
        var field = MacOsNativeLibraryLoader.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    @BeforeEach
    void startWithNothingLoaded() throws ReflectiveOperationException {
        handle = field("handle").get(null);
        allowed = field("userInstallAllowed").get(null);
        field("handle").set(null, null);
        field("userInstallAllowed").set(null, false);
    }

    @AfterEach
    void restore() throws ReflectiveOperationException {
        field("handle").set(null, handle);
        field("userInstallAllowed").set(null, allowed);
    }

    @Test
    void beforeTheLibraryLoads_ItIsAllowed_AndARepeatedCallDoesNothing() throws ReflectiveOperationException {
        MacOsHkdfGuardNativeLibrary.allowUserInstall();
        assertTrue((boolean) field("userInstallAllowed").get(null));

        field("handle").set(null, MemorySegment.ofAddress(1));
        assertDoesNotThrow(MacOsHkdfGuardNativeLibrary::allowUserInstall);
    }

    @Test
    void onceTheLibraryIsLoaded_ItIsRefused() throws ReflectiveOperationException {
        field("handle").set(null, MemorySegment.ofAddress(1));

        var ex = assertThrows(IllegalStateException.class, MacOsHkdfGuardNativeLibrary::allowUserInstall);
        assertTrue(ex.getMessage().contains("already loaded"), ex.getMessage());
    }
}
