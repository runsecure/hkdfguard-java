package io.github.runsecure.hkdfguard.nativelib.interop;

import com.sun.management.HotSpotDiagnosticMXBean;
import com.sun.management.VMOption;
import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Properties;
import java.util.function.Function;

/**
 * The JVM's own ways in for a debugger or diagnostic tool, which the native hardening can't close
 * because they don't use ptrace, /proc/&lt;pid&gt;/mem or a crash dump:
 * <ul>
 * <li><b>The Attach API</b> - jcmd, jstack, jmap, VisualVM, profilers and dynamically loaded
 * agents. HotSpot serves it through a signal, a marker file and a UNIX socket (a named pipe on
 * Windows), checked only against the caller's user, so any process of the same user can take a
 * heap dump or load an agent. {@code -XX:+DisableAttachMechanism} turns it off.</li>
 * <li><b>A JDWP agent</b> ({@code -agentlib:jdwp}, {@code -Xrunjdwp}), what Java debuggers connect
 * to. It authenticates no one: whoever reaches its socket can read the heap and run code.</li>
 * <li><b>A JMX connector</b> the JVM's management agent starts from {@code com.sun.management.jmxremote*}
 * system properties or a {@code com.sun.management.config.file}: remote with
 * {@code jmxremote.port} (unauthenticated with {@code jmxremote.authenticate=false}), local to the
 * same user with {@code jmxremote}. Through it, HotSpotDiagnosticMXBean.dumpHeap writes the heap to a
 * file and the DiagnosticCommand MBean runs jcmd's commands - GC.heap_dump, and JVMTI.agent_load,
 * which runs code. Any such property counts: the check fails closed. A connector the application
 * starts itself (JMXConnectorServerFactory) can't be seen from here.</li>
 * </ul>
 * The {@linkplain #HEAP_DUMP_OPTIONS heap-dump options}, and on Windows the JVM's own crash dump
 * ({@link #CRASH_DUMP_OPTION}), are reported apart from these: they are no way in, but write the
 * heap to a file.
 */
final class JvmDebugChannels {
    static final String ATTACH_API = "the Attach API (jcmd, jstack, jmap, profilers, dynamically loaded agents) is enabled: "
            + "start the JVM with -XX:+DisableAttachMechanism";
    static final String ATTACH_API_UNKNOWN = "the Attach API may be enabled: this JVM doesn't report DisableAttachMechanism, "
            + "so it can't be confirmed off; process hardening supports HotSpot JVMs only (not OpenJ9)";
    static final String JDWP = "a JDWP debug agent is loaded (-agentlib:jdwp or -Xrunjdwp, perhaps through JAVA_TOOL_OPTIONS): "
            + "anyone who reaches its socket can read the heap and run code; remove it";
    static final String JMX = "a JMX connector is configured (com.sun.management.jmxremote* or com.sun.management.config.file, "
            + "perhaps through JAVA_TOOL_OPTIONS): through it HotSpotDiagnosticMXBean writes the heap to a file and the DiagnosticCommand "
            + "MBean loads agents; remove those properties";

    /**
     * The HotSpot options that make the JVM write its whole heap to a file by itself: when memory
     * runs out, or before or after each full collection.
     */
    static final List<String> HEAP_DUMP_OPTIONS = List.of("HeapDumpOnOutOfMemoryError", "HeapDumpBeforeFullGC", "HeapDumpAfterFullGC");

    /**
     * The HotSpot option that makes the JVM write a dump of its memory when it crashes. On Windows it
     * writes that file itself (MiniDumpWriteDump), so the native hardening's crash-report flags don't
     * reach it. On Linux and macOS it only aborts, and the core file limit the hardening sets to zero
     * keeps the core from being written.
     */
    static final String CRASH_DUMP_OPTION = "CreateCoredumpOnCrash";

    private JvmDebugChannels() {
    }

    /**
     * What the JVM was started with: its input arguments, the value of DisableAttachMechanism (null
     * where the JVM doesn't report it), those of the {@link #HEAP_DUMP_OPTIONS} that are on, and the
     * names of the system properties that configure its JMX management agent ({@link #isJmxProperty}),
     * and whether it writes a dump of its own when it crashes ({@link #writesCrashDump}).
     */
    record Jvm(List<String> inputArguments, String disableAttachMechanism, List<String> heapDumpOptions, List<String> jmxProperties,
               boolean writesCrashDump) {
        Jvm {
            inputArguments = List.copyOf(inputArguments);
            heapDumpOptions = List.copyOf(heapDumpOptions);
            jmxProperties = List.copyOf(jmxProperties);
        }

        /** A JVM with no heap-dump option on, no JMX connector and no crash dump. */
        Jvm(List<String> inputArguments, String disableAttachMechanism) {
            this(inputArguments, disableAttachMechanism, List.of(), List.of(), false);
        }
    }

    /** This JVM. */
    static Jvm current() {
        return new Jvm(ManagementFactory.getRuntimeMXBean().getInputArguments(),
                vmOption("DisableAttachMechanism"), heapDumpOptions(JvmDebugChannels::vmOption), jmxProperties(System.getProperties()),
                writesCrashDump(System.getProperty("os.name", ""), vmOption(CRASH_DUMP_OPTION), isDefault(CRASH_DUMP_OPTION)));
    }

    /**
     * Whether a JVM on {@code osName} writes a dump of its memory when it crashes: on Windows, with
     * {@link #CRASH_DUMP_OPTION} on. It is on by default, but a desktop edition of Windows ignores the
     * default and writes one only if the option was given.
     *
     * @param option    the option's value, or null where the JVM doesn't report it
     * @param isDefault whether nothing set it
     */
    static boolean writesCrashDump(String osName, String option, boolean isDefault) {
        return osName.startsWith("Windows") && "true".equals(option) && (!isDefault || osName.contains("Server"));
    }

    /** Those of the {@link #HEAP_DUMP_OPTIONS} that {@code vmOption} reports as true, in that order. */
    static List<String> heapDumpOptions(Function<String, String> vmOption) {
        return HEAP_DUMP_OPTIONS.stream().filter(name -> "true".equals(vmOption.apply(name))).toList();
    }

    /**
     * The names of the properties among {@code properties} that configure the JMX management agent
     * ({@link #isJmxProperty}), sorted. The system properties hold every {@code -D} option, those
     * from JAVA_TOOL_OPTIONS and JDK_JAVA_OPTIONS included.
     */
    static List<String> jmxProperties(Properties properties) {
        return properties.stringPropertyNames().stream().filter(JvmDebugChannels::isJmxProperty).sorted().toList();
    }

    /**
     * Whether a system property of this name configures the JMX management agent: any
     * {@code com.sun.management.jmxremote} setting, or {@code com.sun.management.config.file}, which
     * can hold them.
     */
    static boolean isJmxProperty(String name) {
        return name.startsWith("com.sun.management.jmxremote") || name.equals("com.sun.management.config.file");
    }

    /**
     * What {@code jvm} leaves open, as sentences for a message; empty when nothing is. An option
     * the JVM doesn't report counts as open: the check fails closed.
     */
    static List<String> open(Jvm jvm) {
        Objects.requireNonNull(jvm, "jvm");
        var open = new ArrayList<String>(3);
        if (jvm.disableAttachMechanism() == null)
            open.add(ATTACH_API_UNKNOWN);
        else if (!"true".equals(jvm.disableAttachMechanism()))
            open.add(ATTACH_API);
        if (loadsJdwp(jvm.inputArguments()))
            open.add(JDWP);
        if (!jvm.jmxProperties().isEmpty())
            open.add(JMX);
        return open;
    }

    /**
     * The options with which {@code jvm} writes its heap to a file by itself, as they are given on
     * the command line ({@code -XX:+HeapDumpOnOutOfMemoryError}); empty when it doesn't.
     */
    static List<String> heapDumpFlags(Jvm jvm) {
        return Objects.requireNonNull(jvm, "jvm").heapDumpOptions().stream().map(name -> "-XX:+" + name).toList();
    }

    /**
     * Whether any of {@code arguments} loads the JDWP agent: {@code -agentlib:jdwp},
     * {@code -Xrunjdwp}, or {@code -agentpath:} naming a library with jdwp in its file name. The
     * input arguments include those taken from JAVA_TOOL_OPTIONS and JDK_JAVA_OPTIONS.
     */
    static boolean loadsJdwp(List<String> arguments) {
        for (var argument : arguments) {
            if (argument == null)
                continue;
            if (isOption(argument, "-agentlib:jdwp") || isOption(argument, "-Xrunjdwp"))
                return true;
            if (argument.startsWith("-agentpath:")) {
                var path = argument.substring("-agentpath:".length());
                var equals = path.indexOf('=');
                if (equals >= 0)
                    path = path.substring(0, equals);
                var fileName = path.substring(Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\')) + 1);
                if (fileName.toLowerCase(Locale.ROOT).contains("jdwp"))
                    return true;
            }
        }
        return false;
    }

    /** {@code argument} is {@code name}, or {@code name} followed by '=' or ':' and its settings. */
    private static boolean isOption(String argument, String name) {
        if (!argument.startsWith(name))
            return false;
        if (argument.length() == name.length())
            return true;
        var next = argument.charAt(name.length());
        return next == '=' || next == ':';
    }

    /** Whether nothing set a HotSpot option; false if this JVM doesn't report it. */
    private static boolean isDefault(String name) {
        try {
            var diagnostics = ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class);
            return diagnostics != null && diagnostics.getVMOption(name).getOrigin() == VMOption.Origin.DEFAULT;
        } catch (IllegalArgumentException | UnsupportedOperationException | SecurityException e) {
            return false;
        }
    }

    /** The value of a HotSpot option, or null if this JVM doesn't report it. */
    private static String vmOption(String name) {
        try {
            var diagnostics = ManagementFactory.getPlatformMXBean(HotSpotDiagnosticMXBean.class);
            return diagnostics == null ? null : diagnostics.getVMOption(name).getValue();
        } catch (IllegalArgumentException | UnsupportedOperationException | SecurityException e) {
            return null;
        }
    }
}
