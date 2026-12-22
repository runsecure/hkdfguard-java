package io.github.runsecure.hkdfguard.testsupport;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;

import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.util.Locale;

/**
 * Raises this test JVM's working set on Windows, as the native library's admin guide ("Locked
 * memory and the working set") asks of every host (hkdfguard-dotnet's WindowsLockedMemory). The
 * Windows library locks each session's keys into RAM with VirtualLock - 28 KiB a session, 4 KiB
 * more once per process - and VirtualLock is limited by the process's minimum working set, which
 * by default (200 KiB) fits about six sessions. The library never raises it itself, and a key
 * file's session lives until the library's idle timeout, so the native tests sharing one surefire
 * JVM open more than that, and the open past the limit fails with MEMORY_PROTECTION_FAILED (-118).
 *
 * <p>Called once, before the first native test opens a session; a no-op off Windows. A failure is
 * ignored: without the room, a test that runs out fails with MEMORY_PROTECTION_FAILED, whose message
 * says to raise the working set.
 */
@SuppressWarnings("restricted") // GetProcessWorkingSetSize / SetProcessWorkingSetSize.
public final class WindowsLockedMemory {
    /** Room for the policy ceilings: 64 key file sessions and 64 wrapped-key sessions. */
    public static final long EXTRA_BYTES = 4096 + (28L * 1024 * (64 + 64));

    private static boolean raised;

    private WindowsLockedMemory() {
    }

    /** Raises the working set by {@link #EXTRA_BYTES}, once per JVM; a no-op off Windows. */
    public static synchronized void raise() {
        if (raised)
            return;
        raised = true;
        if (!System.getProperty("os.name", "").toLowerCase(Locale.ROOT).startsWith("windows"))
            return;

        try (var arena = Arena.ofConfined()) {
            var linker = Linker.nativeLinker();
            // kernel32 is a KnownDLL, always mapped from System32.
            var kernel32 = SymbolLookup.libraryLookup("kernel32.dll", arena);
            var getCurrentProcess = linker.downcallHandle(kernel32.find("GetCurrentProcess").orElseThrow(),
                    FunctionDescriptor.of(ADDRESS));
            var getSize = linker.downcallHandle(kernel32.find("GetProcessWorkingSetSize").orElseThrow(),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, ADDRESS, ADDRESS));
            var setSize = linker.downcallHandle(kernel32.find("SetProcessWorkingSetSize").orElseThrow(),
                    FunctionDescriptor.of(JAVA_INT, ADDRESS, JAVA_LONG, JAVA_LONG));

            var self = (MemorySegment) getCurrentProcess.invokeExact();
            var minimum = arena.allocate(JAVA_LONG);
            var maximum = arena.allocate(JAVA_LONG);
            if ((int) getSize.invokeExact(self, minimum, maximum) == 0)
                return;

            // Both together: the minimum can't exceed the maximum.
            var unused = (int) setSize.invokeExact(self,
                    minimum.get(JAVA_LONG, 0) + EXTRA_BYTES, maximum.get(JAVA_LONG, 0) + EXTRA_BYTES);
        } catch (Throwable ignored) {
            // Deliberately ignored: see the class comment.
        }
    }
}
