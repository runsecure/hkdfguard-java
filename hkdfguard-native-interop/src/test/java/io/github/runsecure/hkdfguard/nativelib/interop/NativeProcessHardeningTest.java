package io.github.runsecure.hkdfguard.nativelib.interop;

import static java.lang.foreign.ValueLayout.ADDRESS;
import static java.lang.foreign.ValueLayout.JAVA_INT;
import static java.lang.foreign.ValueLayout.JAVA_LONG;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.nativelib.interop.internal.AbstractHkdfGuardNativeLibrary;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeTestEnvironment;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.lang.foreign.Arena;
import java.lang.foreign.FunctionDescriptor;
import java.lang.foreign.Linker;
import java.lang.foreign.MemoryLayout;
import java.lang.foreign.MemorySegment;
import java.lang.foreign.SymbolLookup;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class NativeProcessHardeningTest {
    /**
     * Set to 1 to run the tests that harden this very test process. Afterwards no debugger can
     * attach to the test JVM and it writes no core dump or heap-bearing crash report, so run them in
     * their own JVM (see the README).
     */
    static final String VARIABLE = "HKDFGUARD_TEST_PROCESS_HARDENING";

    @Test
    void dumpWarnings_NameEachFileTheJvmMayWriteItsMemoryTo() {
        var heapDump = List.of("HeapDumpOnOutOfMemoryError");
        assertEquals(List.of(), NativeProcessHardening.dumpWarnings(new JvmDebugChannels.Jvm(List.of(), "true")));
        assertEquals(List.of(NativeProcessHardening.CRASH_DUMP_WARNING),
                NativeProcessHardening.dumpWarnings(new JvmDebugChannels.Jvm(List.of(), "true", List.of(), List.of(), true)));
        assertEquals(List.of(NativeProcessHardening.heapDumpWarning(List.of("-XX:+HeapDumpOnOutOfMemoryError")), NativeProcessHardening.CRASH_DUMP_WARNING),
                NativeProcessHardening.dumpWarnings(new JvmDebugChannels.Jvm(List.of(), "true", heapDump, List.of(), true)));
    }

    @Test
    void apply_Succeeds_WhenTheLibraryReportsOk() {
        var library = new FakeHkdfGuardNativeLibrary();

        NativeProcessHardening.apply(library, 0);

        assertEquals(1, library.hardenCallCount);
    }

    @Test
    void leavesLaterThreadsOpen_OnlyOnWindowsWithoutTheStrictFlag() {
        var strict = AbstractHkdfGuardNativeLibrary.HARDEN_REQUIRE_PROTECTED_SIGNATURE;

        assertTrue(NativeProcessHardening.leavesLaterThreadsOpen(OsPlatform.WINDOWS, 0));
        assertEquals(false, NativeProcessHardening.leavesLaterThreadsOpen(OsPlatform.WINDOWS, strict));
        for (var platform : OsPlatform.values())
            if (platform != OsPlatform.WINDOWS)
                assertEquals(false, NativeProcessHardening.leavesLaterThreadsOpen(platform, 0), platform.toString());
    }

    @Test
    void apply_ByDefault_PassesNoFlags() {
        var library = new FakeHkdfGuardNativeLibrary();

        NativeProcessHardening.apply(library, NativeProcessHardening.flagsOf());

        assertEquals(0, library.lastHardenFlags);
    }

    @Test
    void apply_RequireProtectedSignature_PassesTheNativeFlag() {
        var library = new FakeHkdfGuardNativeLibrary();

        NativeProcessHardening.apply(library, NativeProcessHardening.flagsOf(ProcessHardeningOption.REQUIRE_PROTECTED_SIGNATURE));

        assertEquals(AbstractHkdfGuardNativeLibrary.HARDEN_REQUIRE_PROTECTED_SIGNATURE, library.lastHardenFlags);
        assertEquals(0x1, AbstractHkdfGuardNativeLibrary.HARDEN_REQUIRE_PROTECTED_SIGNATURE);
    }

    @Test
    void flagsOf_ARepeatedOption_SetsItsBitOnce() {
        assertEquals(0x1, NativeProcessHardening.flagsOf(ProcessHardeningOption.REQUIRE_PROTECTED_SIGNATURE,
                ProcessHardeningOption.REQUIRE_PROTECTED_SIGNATURE));
    }

    @ParameterizedTest
    @ValueSource(ints = {2, 3, -1, 0x80000000})
    void apply_RefusesAnUnknownFlag_BeforeReachingTheNativeLibrary(int flags) {
        var library = new FakeHkdfGuardNativeLibrary();

        assertThrows(IllegalArgumentException.class, () -> NativeProcessHardening.apply(library, flags));
        assertEquals(0, library.hardenCallCount);
    }

    @Test
    void apply_RefusesNullOptions_BeforeLoadingTheNativeLibrary() {
        assertThrows(NullPointerException.class, () -> NativeProcessHardening.apply((ProcessHardeningOption[]) null));
        assertThrows(NullPointerException.class, () -> NativeProcessHardening.apply((ProcessHardeningOption) null));
        assertThrows(NullPointerException.class,
                () -> NativeProcessHardening.apply(ProcessHardeningOption.REQUIRE_PROTECTED_SIGNATURE, null));
    }

    @Test
    void apply_RefusesANullLibrary() {
        assertThrows(NullPointerException.class, () -> NativeProcessHardening.apply(null, 0));
    }

    @Test
    void apply_Throws_NamingTheStatusAndItsMeaning() {
        var library = new FakeHkdfGuardNativeLibrary();
        library.hardenStatus = NativeStatus.PROCESS_HARDENING_FAILED.code();
        library.describe = status -> status == NativeStatus.PROCESS_HARDENING_FAILED.code() ? "could not disable core dumps" : null;

        var exception = assertThrows(IllegalStateException.class, () -> NativeProcessHardening.apply(library, 0));

        assertEquals("Native process hardening failed with status -20 (could not disable core dumps).", exception.getMessage());
    }

    @Test
    void apply_Throws_WithJustTheStatus_WhenItsMeaningIsUnknown() {
        var library = new FakeHkdfGuardNativeLibrary();
        library.hardenStatus = -150;

        var exception = assertThrows(IllegalStateException.class, () -> NativeProcessHardening.apply(library, 0));

        assertTrue(exception.getMessage().endsWith("status -150."), exception.getMessage());
    }

    @Test
    void apply_ReportsTheNativeLibrarysOwnRefusalOfAFlag() {
        var library = new FakeHkdfGuardNativeLibrary();
        library.hardenStatus = NativeStatus.INVALID_ARGUMENT.code();

        var exception = assertThrows(IllegalStateException.class, () -> NativeProcessHardening.apply(library, 0));

        assertTrue(exception.getMessage().startsWith("Native process hardening failed with status -1 (invalid argument"), exception.getMessage());
    }

    @Test
    void apply_LetsALoadFailurePropagate() {
        var library = new FakeHkdfGuardNativeLibrary();
        library.throwOnCall = new SecurityException("refused");

        assertSame(library.throwOnCall, assertThrows(SecurityException.class, () -> NativeProcessHardening.apply(library, 0)));
    }

    // ---- The JVM's own ways in ----

    private static JvmDebugChannels.Jvm jvm(String disableAttach, String... arguments) {
        return new JvmDebugChannels.Jvm(List.of(arguments), disableAttach);
    }

    @Test
    void checkJvm_Passes_WhenAttachIsOffAndNoJdwpAgentIsLoaded() {
        NativeProcessHardening.checkJvm(jvm("true"), false);
    }

    @Test
    void checkJvm_RefusesTheAttachApi_NamingTheFlagAndTheOptOut() {
        var exception = assertThrows(IllegalStateException.class, () -> NativeProcessHardening.checkJvm(jvm("false"), false));

        assertTrue(exception.getMessage().contains("-XX:+DisableAttachMechanism"), exception.getMessage());
        assertTrue(exception.getMessage().contains("ALLOW_DEBUGGING"), exception.getMessage());
    }

    @Test
    void checkJvm_RefusesAJdwpAgent_WithoutEchoingItsSettings() {
        var exception = assertThrows(IllegalStateException.class,
                () -> NativeProcessHardening.checkJvm(jvm("true", "-agentlib:jdwp=transport=dt_socket,address=10.1.2.3:5005"), false));

        assertTrue(exception.getMessage().contains("JDWP"), exception.getMessage());
        assertFalse(exception.getMessage().contains("10.1.2.3"), exception.getMessage());
    }

    @Test
    void heapDumpWarning_NamesEveryOptionThatIsOn() {
        assertEquals("Process hardening was applied, but the JVM runs with -XX:+HeapDumpOnOutOfMemoryError, which writes the whole "
                + "heap, plaintexts included, to a file. Start it without it.",
                NativeProcessHardening.heapDumpWarning(List.of("-XX:+HeapDumpOnOutOfMemoryError")));
        assertEquals("Process hardening was applied, but the JVM runs with -XX:+HeapDumpBeforeFullGC, -XX:+HeapDumpAfterFullGC, "
                + "which write the whole heap, plaintexts included, to a file. Start it without them.",
                NativeProcessHardening.heapDumpWarning(List.of("-XX:+HeapDumpBeforeFullGC", "-XX:+HeapDumpAfterFullGC")));
    }

    @Test
    void checkJvm_RefusesAJmxConnector_WithoutEchoingItsSettings_AndWarnsWithAllowDebugging() {
        var jvm = new JvmDebugChannels.Jvm(List.of("-Dcom.sun.management.jmxremote.port=9010"), "true", List.of(),
                List.of("com.sun.management.jmxremote.authenticate", "com.sun.management.jmxremote.port"), false);

        var exception = assertThrows(IllegalStateException.class, () -> NativeProcessHardening.checkJvm(jvm, false));

        assertTrue(exception.getMessage().contains("a JMX connector is configured"), exception.getMessage());
        assertTrue(exception.getMessage().contains("ALLOW_DEBUGGING"), exception.getMessage());
        assertFalse(exception.getMessage().contains("9010"), exception.getMessage());
        NativeProcessHardening.checkJvm(jvm, true);
    }

    @Test
    void checkJvm_RefusesAJvmThatDoesntReportTheAttachOption() {
        assertThrows(IllegalStateException.class, () -> NativeProcessHardening.checkJvm(jvm(null), false));
    }

    @Test
    void checkJvm_WithAllowDebugging_OnlyWarns() {
        NativeProcessHardening.checkJvm(jvm("false", "-agentlib:jdwp=transport=dt_socket"), true);
    }

    @Test
    void allowDebugging_SetsNoNativeFlag() {
        assertEquals(0, NativeProcessHardening.flagsOf(ProcessHardeningOption.ALLOW_DEBUGGING));
        assertEquals(AbstractHkdfGuardNativeLibrary.HARDEN_REQUIRE_PROTECTED_SIGNATURE, NativeProcessHardening.flagsOf(
                ProcessHardeningOption.ALLOW_DEBUGGING, ProcessHardeningOption.REQUIRE_PROTECTED_SIGNATURE));
    }

    @Test
    void allowsDebugging_OnlyWithTheOption() {
        assertFalse(NativeProcessHardening.allowsDebugging());
        assertFalse(NativeProcessHardening.allowsDebugging(ProcessHardeningOption.REQUIRE_PROTECTED_SIGNATURE));
        assertTrue(NativeProcessHardening.allowsDebugging(ProcessHardeningOption.REQUIRE_PROTECTED_SIGNATURE,
                ProcessHardeningOption.ALLOW_DEBUGGING));
    }

    // ---- A child JVM, attached to with jcmd: the attach checks for real. ----

    /**
     * A JVM started without -XX:+DisableAttachMechanism is refused before anything changes - no
     * native library needed, since the check comes first.
     */
    @Test
    void apply_InAJvmWithTheAttachApiOn_IsRefused() throws Exception {
        try (var child = HardenedChild.start(false)) {
            var exit = child.awaitExit();
            assertEquals(2, exit, child.output());
            assertTrue(child.output().contains("Process hardening refused"), child.output());
            assertTrue(child.output().contains("-XX:+DisableAttachMechanism"), child.output());
        }
    }

    /** Hardened and started with -XX:+DisableAttachMechanism: jcmd can't attach. */
    @Test
    void apply_WithAttachDisabled_jcmdCantAttach() throws Exception {
        NativeTestEnvironment.assumeLibraryInstalled();
        var jcmd = assumeJcmd();

        try (var child = HardenedChild.start(true)) {
            child.awaitReady();
            var run = jcmd(jcmd, child.pid());
            assertNotEquals(0, run.exitCode(), run.output());
        }
    }

    /**
     * Why the check exists (security review M-1): on Linux and macOS the native hardening alone
     * leaves the Attach API working, so jcmd attaches to a hardened JVM that has it on. On Windows
     * the hardening denies the thread injection attach needs, so this is Linux and macOS only.
     */
    @Test
    void apply_WithAllowDebugging_OnLinuxAndMacOs_LeavesAttachWorking() throws Exception {
        Assumptions.assumeFalse(NativeTestEnvironment.isWindows(), "Windows' hardening blocks attach itself.");
        NativeTestEnvironment.assumeLibraryInstalled();
        var jcmd = assumeJcmd();

        try (var child = HardenedChild.start(false, ProcessHardeningOption.ALLOW_DEBUGGING)) {
            child.awaitReady();
            var run = jcmd(jcmd, child.pid());
            assertEquals(0, run.exitCode(), run.output());
        }
    }

    private static Path assumeJcmd() {
        var jcmd = Path.of(System.getProperty("java.home"), "bin", NativeTestEnvironment.isWindows() ? "jcmd.exe" : "jcmd");
        Assumptions.assumeTrue(Files.isExecutable(jcmd), "No jcmd in this Java runtime.");
        return jcmd;
    }

    private static NativeTestEnvironment.ToolRun jcmd(Path jcmd, long pid) throws Exception {
        var process = new ProcessBuilder(jcmd.toString(), Long.toString(pid), "VM.version").redirectErrorStream(true).start();
        process.getOutputStream().close();
        var output = new CompletableFuture<String>();
        Thread.ofVirtual().start(() -> {
            try {
                output.complete(new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8));
            } catch (Exception e) {
                output.completeExceptionally(e);
            }
        });
        if (!process.waitFor(60, TimeUnit.SECONDS)) {
            process.destroyForcibly();
            throw new AssertionError("jcmd didn't finish within 60 seconds.");
        }
        return new NativeTestEnvironment.ToolRun(process.exitValue(), output.get(10, TimeUnit.SECONDS));
    }

    /** A JVM running {@link HardenedJvmMain} on this test's class path and module path. */
    private static final class HardenedChild implements AutoCloseable {
        private final Process process;
        private final StringBuffer output = new StringBuffer();
        private final CompletableFuture<Void> ready = new CompletableFuture<>();

        private HardenedChild(Process process) {
            this.process = process;
            Thread.ofVirtual().start(() -> {
                try (var reader = new BufferedReader(new InputStreamReader(process.getInputStream(), StandardCharsets.UTF_8))) {
                    for (var line = reader.readLine(); line != null; line = reader.readLine()) {
                        output.append(line).append('\n');
                        if (line.equals(HardenedJvmMain.READY))
                            ready.complete(null);
                    }
                    ready.completeExceptionally(new AssertionError("The child JVM ended without hardening:\n" + output));
                } catch (Exception e) {
                    ready.completeExceptionally(e);
                }
            });
        }

        static HardenedChild start(boolean disableAttach, ProcessHardeningOption... options) throws Exception {
            var java = ProcessHandle.current().info().command().orElseThrow();
            var command = new ArrayList<String>();
            command.add(java);
            if (disableAttach)
                command.add("-XX:+DisableAttachMechanism");
            command.add("--enable-native-access=ALL-UNNAMED");
            command.add("-cp");
            command.add(classPath());
            command.add(HardenedJvmMain.class.getName());
            for (var option : options)
                command.add(option.name());
            return new HardenedChild(new ProcessBuilder(command).redirectErrorStream(true).start());
        }

        /** Everything this test JVM loads from, on one class path: the child needs no module setup. */
        private static String classPath() {
            var entries = new LinkedHashSet<String>();
            for (var property : new String[] {"jdk.module.path", "java.class.path"}) {
                var value = System.getProperty(property, "");
                if (!value.isEmpty())
                    entries.addAll(List.of(value.split(File.pathSeparator)));
            }
            for (var type : new Class<?>[] {HardenedJvmMain.class, NativeProcessHardening.class}) {
                var source = type.getProtectionDomain().getCodeSource();
                if (source != null)
                    try {
                        entries.add(Path.of(source.getLocation().toURI()).toString());
                    } catch (Exception e) {
                        // A location that isn't a file: the properties above must cover it.
                    }
            }
            return String.join(File.pathSeparator, entries);
        }

        long pid() {
            return process.pid();
        }

        String output() {
            return output.toString();
        }

        void awaitReady() throws Exception {
            ready.get(60, TimeUnit.SECONDS);
        }

        int awaitExit() throws Exception {
            if (!process.waitFor(60, TimeUnit.SECONDS))
                throw new AssertionError("The child JVM didn't exit within 60 seconds:\n" + output);
            // Let the reader drain what the child printed last.
            ready.handle((ignored, failure) -> null).get(10, TimeUnit.SECONDS);
            return process.exitValue();
        }

        @Override
        public void close() throws Exception {
            process.getOutputStream().close();
            if (!process.waitFor(10, TimeUnit.SECONDS))
                process.destroyForcibly().waitFor(10, TimeUnit.SECONDS);
        }
    }

    // ---- Opt-in: these harden this very test process. ----

    /**
     * On Linux with the package installed: core dumps off, hard limit included, and the dumpable
     * flag cleared, so no debugger of the same user can attach to the test JVM.
     */
    @Test
    void apply_OnLinux_DisablesCoreDumpsAndClearsTheDumpableFlag() throws Throwable {
        assumeOptedIn();
        NativeTestEnvironment.assumeLinuxLibraryInstalled();

        NativeProcessHardening.apply();

        assertEquals(0, Libc.dumpable());
        var limits = Libc.coreLimits();
        assertEquals(0L, limits[0]); // soft
        assertEquals(0L, limits[1]); // hard
    }

    /**
     * On Windows with the native library installed: the process's access list then grants its own
     * account only query, synchronize and terminate - so even this process, asking without
     * SeDebugPrivilege, can no longer open itself to read its memory, though it can still query it.
     */
    @Test
    void apply_OnWindows_ClosesTheProcessToItsOwnAccount() throws Throwable {
        assumeOptedIn();
        NativeTestEnvironment.assumeWindowsLibraryInstalled();

        NativeProcessHardening.apply();

        var readable = Kernel32.openOwnProcess(Kernel32.PROCESS_VM_READ);
        assertEquals(0L, readable.handle(), "PROCESS_VM_READ was still granted");
        assertEquals(Kernel32.ERROR_ACCESS_DENIED, readable.lastError());

        var queryable = Kernel32.openOwnProcess(Kernel32.PROCESS_QUERY_LIMITED_INFORMATION);
        assertNotEquals(0L, queryable.handle(), "PROCESS_QUERY_LIMITED_INFORMATION was refused, error " + queryable.lastError());

        // This thread existed when the hardening ran, so it is closed too (Go's
        // TestWindowsNative_HardenProcess_ClosesTheProcessToItsOwnAccount).
        var context = Kernel32.openThreadContext(Kernel32.currentThreadId());
        assertEquals(0L, context.handle(), "THREAD_GET_CONTEXT on an existing thread was still granted");
        assertEquals(Kernel32.ERROR_ACCESS_DENIED, context.lastError());

        // Idempotent: hardening an already hardened process succeeds.
        NativeProcessHardening.apply();
    }

    /**
     * The strict form, on Windows: a console process sharing no named objects - this test JVM -
     * can meet REQUIRE_PROTECTED_SIGNATURE, and threads started afterwards are closed too.
     */
    @Test
    void apply_OnWindows_WithRequireProtectedSignature_Succeeds() throws Throwable {
        assumeOptedIn();
        NativeTestEnvironment.assumeWindowsLibraryInstalled();

        NativeProcessHardening.apply(ProcessHardeningOption.REQUIRE_PROTECTED_SIGNATURE);

        var readable = Kernel32.openOwnProcess(Kernel32.PROCESS_VM_READ);
        assertEquals(0L, readable.handle(), "PROCESS_VM_READ was still granted");
        assertEquals(Kernel32.ERROR_ACCESS_DENIED, readable.lastError());

        // The JVM still works afterwards: it can start threads and run them to completion - and a
        // thread started afterwards is closed to this account too (Go's
        // TestWindowsNative_HardenProcess_WithRequireProtectedSignature_ClosesLaterThreadsToo).
        var started = new CompletableFuture<Integer>();
        var release = new CountDownLatch(1);
        var thread = Thread.ofPlatform().start(() -> {
            try {
                started.complete(Kernel32.currentThreadId());
                release.await();
            } catch (Throwable t) {
                started.completeExceptionally(t);
            }
        });
        try {
            var context = Kernel32.openThreadContext(started.get());
            assertEquals(0L, context.handle(), "THREAD_GET_CONTEXT on a thread started afterwards was still granted");
            assertEquals(Kernel32.ERROR_ACCESS_DENIED, context.lastError());
        } finally {
            release.countDown();
            thread.join();
        }
    }

    private static void assumeOptedIn() {
        Assumptions.assumeTrue("1".equals(System.getenv(VARIABLE)), "Hardens the test process itself; set " + VARIABLE + "=1 to run it.");
    }

    /** OpenProcess and CloseHandle, with GetLastError captured right after the call. */
    @SuppressWarnings("restricted") // Test-only native calls; the tests run with --enable-native-access.
    private static final class Kernel32 {
        static final int PROCESS_VM_READ = 0x0010;
        static final int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
        static final int THREAD_GET_CONTEXT = 0x0008;
        static final int ERROR_ACCESS_DENIED = 5;

        private static final Linker LINKER = Linker.nativeLinker();
        private static final SymbolLookup KERNEL32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());
        private static final MemoryLayout CAPTURED = Linker.Option.captureStateLayout();
        private static final VarHandle LAST_ERROR = CAPTURED.varHandle(MemoryLayout.PathElement.groupElement("GetLastError"));
        // HANDLE OpenProcess(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwProcessId)
        private static final MethodHandle OPEN_PROCESS = LINKER.downcallHandle(KERNEL32.find("OpenProcess").orElseThrow(),
                FunctionDescriptor.of(ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT), Linker.Option.captureCallState("GetLastError"));
        // BOOL CloseHandle(HANDLE hObject)
        private static final MethodHandle CLOSE_HANDLE = LINKER.downcallHandle(KERNEL32.find("CloseHandle").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, ADDRESS));

        // HANDLE OpenThread(DWORD dwDesiredAccess, BOOL bInheritHandle, DWORD dwThreadId)
        private static final MethodHandle OPEN_THREAD = LINKER.downcallHandle(KERNEL32.find("OpenThread").orElseThrow(),
                FunctionDescriptor.of(ADDRESS, JAVA_INT, JAVA_INT, JAVA_INT), Linker.Option.captureCallState("GetLastError"));
        // DWORD GetCurrentThreadId(void)
        private static final MethodHandle GET_CURRENT_THREAD_ID = LINKER.downcallHandle(KERNEL32.find("GetCurrentThreadId").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT));

        record Opened(long handle, int lastError) {
        }

        /** The calling platform thread's Windows thread id. */
        static int currentThreadId() throws Throwable {
            return (int) GET_CURRENT_THREAD_ID.invokeExact();
        }

        /** Opens a thread of this process for THREAD_GET_CONTEXT, closing any handle it got. */
        static Opened openThreadContext(int threadId) throws Throwable {
            try (var arena = Arena.ofConfined()) {
                var state = arena.allocate(CAPTURED);
                var handle = (MemorySegment) OPEN_THREAD.invokeExact(state, THREAD_GET_CONTEXT, 0, threadId);
                var lastError = (int) LAST_ERROR.get(state, 0L);
                if (handle.address() != 0)
                    assertNotEquals(0, (int) CLOSE_HANDLE.invokeExact(handle));
                return new Opened(handle.address(), lastError);
            }
        }

        /** Opens this process for {@code access}, closing any handle it got: only the outcome is kept. */
        static Opened openOwnProcess(int access) throws Throwable {
            try (var arena = Arena.ofConfined()) {
                var state = arena.allocate(CAPTURED);
                var handle = (MemorySegment) OPEN_PROCESS.invokeExact(state, access, 0, (int) ProcessHandle.current().pid());
                var lastError = (int) LAST_ERROR.get(state, 0L);
                if (handle.address() != 0)
                    assertNotEquals(0, (int) CLOSE_HANDLE.invokeExact(handle));
                return new Opened(handle.address(), lastError);
            }
        }
    }

    /** prctl(PR_GET_DUMPABLE) and getrlimit(RLIMIT_CORE). */
    @SuppressWarnings("restricted") // Test-only native calls; the tests run with --enable-native-access.
    private static final class Libc {
        private static final int PR_GET_DUMPABLE = 3;
        private static final int RLIMIT_CORE = 4;

        private static final Linker LINKER = Linker.nativeLinker();
        // int prctl(int option, ...)
        private static final MethodHandle PRCTL = LINKER.downcallHandle(LINKER.defaultLookup().find("prctl").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, JAVA_LONG, JAVA_LONG, JAVA_LONG, JAVA_LONG), Linker.Option.firstVariadicArg(1));
        // int getrlimit(int resource, struct rlimit* rlim) - rlim_t is 64 bits on every supported architecture
        private static final MethodHandle GETRLIMIT = LINKER.downcallHandle(LINKER.defaultLookup().find("getrlimit").orElseThrow(),
                FunctionDescriptor.of(JAVA_INT, JAVA_INT, ADDRESS));

        static int dumpable() throws Throwable {
            return (int) PRCTL.invokeExact(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L);
        }

        /** {soft, hard} */
        static long[] coreLimits() throws Throwable {
            try (var arena = Arena.ofConfined()) {
                var limits = arena.allocate(JAVA_LONG, 2);
                assertEquals(0, (int) GETRLIMIT.invokeExact(RLIMIT_CORE, limits));
                return new long[] {limits.getAtIndex(JAVA_LONG, 0), limits.getAtIndex(JAVA_LONG, 1)};
            }
        }
    }
}
