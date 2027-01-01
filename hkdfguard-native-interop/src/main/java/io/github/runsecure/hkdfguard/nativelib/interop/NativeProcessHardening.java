package io.github.runsecure.hkdfguard.nativelib.interop;

import java.util.ArrayList;
import java.util.List;

import io.github.runsecure.hkdfguard.nativelib.interop.internal.AbstractHkdfGuardNativeLibrary;
import java.util.Objects;

/**
 * Opt-in hardening of the whole process, through the native library's
 * hkdfguard_harden_process_with_flags. The DEKs stay in the native library's protected
 * memory, but every plaintext and secret the application encrypts or decrypts passes through this
 * process's memory, so a crash dump, or another process of the same user attaching a debugger or
 * reading its memory, could recover them. The native library never does this on its own, and no machine policy turns it on: it
 * changes process-wide state the application owns. What it does:
 * <ul>
 * <li><b>Windows:</b> crash reports leave out the heap (WerSetFlags NOHEAP), and the process's
 * and its existing threads' access lists are replaced so that only SYSTEM may read or write its
 * memory, inject threads or duplicate its handles - the account it runs as keeps only query,
 * synchronize and terminate. Threads started later keep the default access unless
 * {@link ProcessHardeningOption#REQUIRE_PROTECTED_SIGNATURE} is passed; call it early, before
 * starting worker threads.</li>
 * <li><b>Linux:</b> the core dump limit is set to zero (hard limit included) and the process's
 * dumpable flag is cleared, which also stops ptrace and /proc/&lt;pid&gt;/mem access by other
 * processes of the same user.</li>
 * <li><b>macOS:</b> core dumps are disabled and debugger attachment is denied; the host
 * executable's code signature decides whether code injection is possible, which the library can
 * check but not change.</li>
 * </ul>
 * <p>
 * None of that closes the JVM's own ways in, which use none of ptrace, /proc/&lt;pid&gt;/mem or a
 * crash dump: the Attach API (jcmd, jstack, jmap, profilers, dynamically loaded agents), which any
 * process of the same user can use, a JDWP debug agent, which anyone who reaches its socket can
 * use, and a JMX connector, through which a heap dump is written or an agent loaded. So it first
 * checks the JVM and throws, before changing anything, unless the JVM was started with
 * {@code -XX:+DisableAttachMechanism}, without {@code -agentlib:jdwp} or {@code -Xrunjdwp}, and
 * without {@code com.sun.management.jmxremote*} or {@code com.sun.management.config.file} system
 * properties (JAVA_TOOL_OPTIONS included). A JMX connector the application starts itself, or a
 * framework's heap-dump endpoint (the Spring Boot starter refuses Actuator's), is beyond this check. {@link ProcessHardeningOption#ALLOW_DEBUGGING}
 * turns that refusal into a warning, for development. It also warns when
 * {@code -XX:+HeapDumpOnOutOfMemoryError}, {@code -XX:+HeapDumpBeforeFullGC} or
 * {@code -XX:+HeapDumpAfterFullGC} is on, since those write the heap to a file, and on Windows when
 * the JVM would write a dump of its own if it crashed (the default on Windows Server), unless started
 * with {@code -XX:-CreateCoredumpOnCrash}.
 * <p>
 * It is opt-in because it is process-wide: native debuggers (lldb, gdb, Visual Studio), the
 * attach-based tools and crash dumps stop working for the application. Java debuggers keep working
 * only under {@link ProcessHardeningOption#ALLOW_DEBUGGING}. Call it once, early - first thing in
 * {@code main}, before starting a framework or worker threads - and after any privilege drop (on
 * Linux the kernel resets the dumpable flag when a process's credentials change). It is a
 * same-user barrier: it does not stop administrators, root, SYSTEM, a process with CAP_SYS_PTRACE
 * or SeDebugPrivilege, or the kernel, and it does not keep memory out of swap, the page file or
 * hibernation files; those are host settings.
 */
public final class NativeProcessHardening {
    private NativeProcessHardening() {
    }

    /**
     * Applies the hardening, loading (and verifying) the native library if it isn't already.
     * With {@link ProcessHardeningOption#REQUIRE_PROTECTED_SIGNATURE} it fails unless no other
     * process of the same user can debug or inject into this one.
     *
     * @param options how strict to be; none for the plain hardening
     * @throws NullPointerException           options, or one of them, is null
     * @throws IllegalStateException          the JVM leaves the Attach API on, loads a JDWP agent or
     *                                        configures a JMX connector
     *                                        (without {@link ProcessHardeningOption#ALLOW_DEBUGGING}),
     *                                        the hardening failed, or the process can't meet
     *                                        {@link ProcessHardeningOption#REQUIRE_PROTECTED_SIGNATURE};
     *                                        treat it as a reason not to start
     * @throws NativeLibraryNotFoundException the native library is not installed
     * @throws SecurityException              the installed native library failed verification
     * @throws UnsupportedOperationException  there is no native library for this platform
     */
    public static void apply(ProcessHardeningOption... options) {
        // The options, then the JVM, are checked before the native library is loaded.
        var flags = flagsOf(options);
        var jvm = JvmDebugChannels.current();
        checkJvm(jvm, allowsDebugging(options));
        apply(NativeHost.library(), flags);
        var logger = System.getLogger(NativeProcessHardening.class.getName());
        for (var warning : dumpWarnings(jvm))
            logger.log(System.Logger.Level.WARNING, warning);
        if (leavesLaterThreadsOpen(OsPlatform.current(), flags))
            logger.log(System.Logger.Level.WARNING,
                    "Process hardening was applied without REQUIRE_PROTECTED_SIGNATURE. On Windows that covers only the threads that "
                            + "exist now; the JVM starts more whenever it needs them, and other processes of this user can still read and "
                            + "change those. Pass ProcessHardeningOption.REQUIRE_PROTECTED_SIGNATURE unless this process shares named "
                            + "objects with others.");
    }

    /** The warnings for the files {@code jvm} may write its memory to by itself. */
    static List<String> dumpWarnings(JvmDebugChannels.Jvm jvm) {
        var warnings = new ArrayList<String>(2);
        var heapDumpFlags = JvmDebugChannels.heapDumpFlags(jvm);
        if (!heapDumpFlags.isEmpty())
            warnings.add(heapDumpWarning(heapDumpFlags));
        if (jvm.writesCrashDump())
            warnings.add(CRASH_DUMP_WARNING);
        return warnings;
    }

    /** The warning for a JVM on Windows that writes a dump of its memory when it crashes. */
    static final String CRASH_DUMP_WARNING = "Process hardening was applied, but if this JVM crashes it writes its memory, which can hold "
            + "plaintexts and secrets, to a dump file of its own (hs_err_pid<pid>.mdmp), which the hardening can't prevent on Windows. "
            + "Start it with -XX:-CreateCoredumpOnCrash.";

    /** The warning for a JVM that writes its heap to a file by itself, with these options. */
    static String heapDumpWarning(List<String> heapDumpFlags) {
        return "Process hardening was applied, but the JVM runs with " + String.join(", ", heapDumpFlags) + ", which write"
                + (heapDumpFlags.size() == 1 ? "s" : "") + " the whole heap, plaintexts included, to a file. Start it without "
                + (heapDumpFlags.size() == 1 ? "it" : "them") + ".";
    }

    /** Whether {@code options} (already checked for nulls) include ALLOW_DEBUGGING. */
    static boolean allowsDebugging(ProcessHardeningOption... options) {
        for (var option : options)
            if (option == ProcessHardeningOption.ALLOW_DEBUGGING)
                return true;
        return false;
    }

    /**
     * The decision on the JVM's own ways in: throws if {@code jvm} leaves any open, or with
     * {@code allowDebugging} logs a warning naming them instead.
     *
     * @throws IllegalStateException the JVM leaves one open and {@code allowDebugging} is false
     */
    static void checkJvm(JvmDebugChannels.Jvm jvm, boolean allowDebugging) {
        var open = JvmDebugChannels.open(jvm);
        if (open.isEmpty())
            return;
        var channels = String.join("; ", open);
        if (!allowDebugging)
            throw new IllegalStateException("Process hardening refused: the JVM has its own ways in to its heap, which the "
                    + "native hardening can't close: " + channels + ". Pass ProcessHardeningOption.ALLOW_DEBUGGING to harden "
                    + "anyway in development.");
        System.getLogger(NativeProcessHardening.class.getName()).log(System.Logger.Level.WARNING,
                "Process hardening is being applied with ALLOW_DEBUGGING, so it doesn't keep plaintexts from other processes: "
                        + channels + ". Don't use ALLOW_DEBUGGING in production.");
    }

    /**
     * Whether a successful call with {@code flags} on {@code platform} leaves threads started
     * later open to other processes of the same user: Windows without the strict flag. A JVM can't
     * avoid starting threads later, so there it is worth a warning.
     */
    static boolean leavesLaterThreadsOpen(OsPlatform platform, int flags) {
        return platform == OsPlatform.WINDOWS && (flags & AbstractHkdfGuardNativeLibrary.HARDEN_REQUIRE_PROTECTED_SIGNATURE) == 0;
    }

    /** The HKDFGUARD_HARDEN_* bits {@code options} set. */
    static int flagsOf(ProcessHardeningOption... options) {
        Objects.requireNonNull(options, "options");
        var flags = 0;
        for (var option : options)
            flags |= Objects.requireNonNull(option, "options contains null").nativeFlag();
        return flags;
    }

    /**
     * The decision, against any binding: calls it with {@code flags} and turns a failure into an
     * exception naming the status and its meaning.
     *
     * @throws IllegalArgumentException flags has a bit this library doesn't define - checked here
     *                                  so it never reaches native code, which would refuse it anyway
     */
    static void apply(AbstractHkdfGuardNativeLibrary library, int flags) {
        Objects.requireNonNull(library, "library");
        if ((flags & ~AbstractHkdfGuardNativeLibrary.HARDEN_REQUIRE_PROTECTED_SIGNATURE) != 0)
            throw new IllegalArgumentException("Unknown process hardening flags: 0x" + Integer.toHexString(flags) + ".");

        var status = library.hardenProcess(flags);
        if (status == AbstractHkdfGuardNativeLibrary.OK)
            return;

        var description = library.describeStatus(status);
        var meaning = description != null ? " (" + description + ")" : "";
        throw new IllegalStateException("Native process hardening failed with status " + status + meaning + ".");
    }
}
