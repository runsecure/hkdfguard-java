package io.github.runsecure.hkdfguard.nativelib.interop;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class JvmDebugChannelsTest {
    private static JvmDebugChannels.Jvm jvm(String disableAttach, String... arguments) {
        return new JvmDebugChannels.Jvm(List.of(arguments), disableAttach);
    }

    @Test
    void open_NothingOpen_WhenAttachIsOffAndNoJdwpAgentIsLoaded() {
        assertEquals(List.of(), JvmDebugChannels.open(jvm("true", "-Xmx1g", "-XX:+DisableAttachMechanism")));
    }

    @Test
    void open_ReportsTheAttachApi_WhenItIsOn() {
        assertEquals(List.of(JvmDebugChannels.ATTACH_API), JvmDebugChannels.open(jvm("false")));
    }

    @Test
    void open_FailsClosed_WhenTheJvmDoesntReportTheAttachOption() {
        assertEquals(List.of(JvmDebugChannels.ATTACH_API_UNKNOWN), JvmDebugChannels.open(jvm(null)));
    }

    @Test
    void open_ReportsBoth_WhenAttachIsOnAndJdwpIsLoaded() {
        assertEquals(List.of(JvmDebugChannels.ATTACH_API, JvmDebugChannels.JDWP),
                JvmDebugChannels.open(jvm("false", "-agentlib:jdwp=transport=dt_socket,server=y,address=5005")));
    }

    @Test
    void open_ReportsAJmxConnector_EvenWithAttachOff() {
        var jvm = new JvmDebugChannels.Jvm(List.of("-Dcom.sun.management.jmxremote.port=9010"), "true", List.of(),
                List.of("com.sun.management.jmxremote.port"), false);

        assertEquals(List.of(JvmDebugChannels.JMX), JvmDebugChannels.open(jvm));
    }

    @Test
    void open_ReportsAllThree_InOrder() {
        var jvm = new JvmDebugChannels.Jvm(List.of("-agentlib:jdwp"), "false", List.of(), List.of("com.sun.management.jmxremote"), false);

        assertEquals(List.of(JvmDebugChannels.ATTACH_API, JvmDebugChannels.JDWP, JvmDebugChannels.JMX), JvmDebugChannels.open(jvm));
    }

    @Test
    void jmxProperties_AreTheManagementAgentsSettings_Sorted() {
        var properties = new java.util.Properties();
        properties.setProperty("com.sun.management.jmxremote.port", "9010");
        properties.setProperty("com.sun.management.jmxremote.authenticate", "false");
        properties.setProperty("com.sun.management.jmxremote", "");
        properties.setProperty("com.sun.management.config.file", "/etc/jmx.properties");
        properties.setProperty("com.sun.management.other", "x");
        properties.setProperty("java.version", "25");

        assertEquals(List.of("com.sun.management.config.file", "com.sun.management.jmxremote", "com.sun.management.jmxremote.authenticate",
                "com.sun.management.jmxremote.port"), JvmDebugChannels.jmxProperties(properties));
        assertEquals(List.of(), JvmDebugChannels.jmxProperties(new java.util.Properties()));
    }

    @Test
    void open_ReportsJdwp_EvenWithAttachOff() {
        assertEquals(List.of(JvmDebugChannels.JDWP), JvmDebugChannels.open(jvm("true", "-Xrunjdwp:transport=dt_socket")));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "-agentlib:jdwp",
            "-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=*:5005",
            "-Xrunjdwp",
            "-Xrunjdwp:transport=dt_socket,server=y",
            "-agentpath:/usr/lib/jvm/java-25/lib/libjdwp.so=transport=dt_socket",
            "-agentpath:C:\\Java\\bin\\JDWP.dll=transport=dt_socket",
            "-agentpath:/opt/jdwp"})
    void loadsJdwp_RecognisesEachSpelling(String argument) {
        assertTrue(JvmDebugChannels.loadsJdwp(List.of("-Xmx1g", argument)), argument);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "-agentlib:jdwpx",
            "-agentlib:hprof",
            "-javaagent:/opt/jdwp-helper.jar",
            "-agentpath:/opt/jdwp/libprofiler.so=jdwp",
            "-Dfoo=-agentlib:jdwp",
            "-Xdebug",
            "-XX:+DisableAttachMechanism"})
    void loadsJdwp_IgnoresWhatDoesntLoadIt(String argument) {
        assertFalse(JvmDebugChannels.loadsJdwp(Arrays.asList(argument, null)), argument);
    }

    @Test
    void heapDumpOptions_AreThoseReportedTrue_InOrder() {
        var values = new java.util.HashMap<String, String>();
        values.put("HeapDumpOnOutOfMemoryError", "false");
        values.put("HeapDumpAfterFullGC", "true");
        assertEquals(List.of("HeapDumpAfterFullGC"), JvmDebugChannels.heapDumpOptions(values::get));
        values.put("HeapDumpBeforeFullGC", "true");
        values.put("HeapDumpOnOutOfMemoryError", "true");
        assertEquals(JvmDebugChannels.HEAP_DUMP_OPTIONS, JvmDebugChannels.heapDumpOptions(values::get));
        assertEquals(List.of(), JvmDebugChannels.heapDumpOptions(name -> null));
    }

    @Test
    void writesCrashDump_IsOnlyForWindows_WhereADesktopEditionNeedsTheOptionGiven() {
        assertTrue(JvmDebugChannels.writesCrashDump("Windows Server 2022", "true", true));
        assertTrue(JvmDebugChannels.writesCrashDump("Windows Server 2022", "true", false));
        assertTrue(JvmDebugChannels.writesCrashDump("Windows 11", "true", false));
        assertFalse(JvmDebugChannels.writesCrashDump("Windows 11", "true", true));
        assertFalse(JvmDebugChannels.writesCrashDump("Windows Server 2022", "false", false));
        assertFalse(JvmDebugChannels.writesCrashDump("Windows Server 2022", null, false));
        assertFalse(JvmDebugChannels.writesCrashDump("Linux", "true", false));
        assertFalse(JvmDebugChannels.writesCrashDump("Mac OS X", "true", true));
    }

    @Test
    void heapDumpFlags_AreTheCommandLineOptions() {
        assertEquals(List.of("-XX:+HeapDumpOnOutOfMemoryError", "-XX:+HeapDumpBeforeFullGC"), JvmDebugChannels.heapDumpFlags(
                new JvmDebugChannels.Jvm(List.of(), "true", List.of("HeapDumpOnOutOfMemoryError", "HeapDumpBeforeFullGC"), List.of(), false)));
        assertEquals(List.of(), JvmDebugChannels.heapDumpFlags(new JvmDebugChannels.Jvm(List.of(), "true")));
    }

    @Test
    void open_RefusesANullJvm() {
        assertThrows(NullPointerException.class, () -> JvmDebugChannels.open(null));
    }

    /** HotSpot reports both options, so the check doesn't fall back to failing closed on it. */
    @Test
    void current_ReadsThisJvmsOptions() {
        var current = JvmDebugChannels.current();
        assertTrue(List.of("true", "false").contains(current.disableAttachMechanism()), current.toString());
        assertTrue(JvmDebugChannels.HEAP_DUMP_OPTIONS.containsAll(current.heapDumpOptions()), current.toString());
    }
}
