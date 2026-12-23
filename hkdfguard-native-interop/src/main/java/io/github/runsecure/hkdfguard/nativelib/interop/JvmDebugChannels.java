package io.github.runsecure.hkdfguard.nativelib.interop;

import com.sun.management.HotSpotDiagnosticMXBean;
import java.lang.management.ManagementFactory;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Objects;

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
 * </ul>
 * {@code -XX:+HeapDumpOnOutOfMemoryError} is reported apart from these: it is no way in, but writes
 * the heap to a file.
 */
final class JvmDebugChannels {
    static final String ATTACH_API = "the Attach API (jcmd, jstack, jmap, profilers, dynamically loaded agents) is enabled: "
            + "start the JVM with -XX:+DisableAttachMechanism";
    static final String ATTACH_API_UNKNOWN = "the Attach API may be enabled: this JVM doesn't report DisableAttachMechanism, "
            + "so it can't be confirmed off";
    static final String JDWP = "a JDWP debug agent is loaded (-agentlib:jdwp or -Xrunjdwp, perhaps through JAVA_TOOL_OPTIONS): "
            + "anyone who reaches its socket can read the heap and run code; remove it";

    private JvmDebugChannels() {
    }

    /**
     * What the JVM was started with: its input arguments, and the values of two HotSpot options,
     * each null where the JVM doesn't report it.
     */
    record Jvm(List<String> inputArguments, String disableAttachMechanism, String heapDumpOnOutOfMemoryError) {
        Jvm {
            inputArguments = List.copyOf(inputArguments);
        }
    }

    /** This JVM. */
    static Jvm current() {
        return new Jvm(ManagementFactory.getRuntimeMXBean().getInputArguments(),
                vmOption("DisableAttachMechanism"), vmOption("HeapDumpOnOutOfMemoryError"));
    }

    /**
     * What {@code jvm} leaves open, as sentences for a message; empty when nothing is. An option
     * the JVM doesn't report counts as open: the check fails closed.
     */
    static List<String> open(Jvm jvm) {
        Objects.requireNonNull(jvm, "jvm");
        var open = new ArrayList<String>(2);
        if (jvm.disableAttachMechanism() == null)
            open.add(ATTACH_API_UNKNOWN);
        else if (!"true".equals(jvm.disableAttachMechanism()))
            open.add(ATTACH_API);
        if (loadsJdwp(jvm.inputArguments()))
            open.add(JDWP);
        return open;
    }

    /** Whether {@code jvm} writes the heap to a file when it runs out of memory. */
    static boolean writesHeapDumps(Jvm jvm) {
        return "true".equals(Objects.requireNonNull(jvm, "jvm").heapDumpOnOutOfMemoryError());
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
