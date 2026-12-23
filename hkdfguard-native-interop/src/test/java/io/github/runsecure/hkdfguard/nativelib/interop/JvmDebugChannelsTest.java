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
        return new JvmDebugChannels.Jvm(List.of(arguments), disableAttach, "false");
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
    void writesHeapDumps_OnlyWhenTheOptionIsTrue() {
        assertTrue(JvmDebugChannels.writesHeapDumps(new JvmDebugChannels.Jvm(List.of(), "true", "true")));
        assertFalse(JvmDebugChannels.writesHeapDumps(new JvmDebugChannels.Jvm(List.of(), "true", "false")));
        assertFalse(JvmDebugChannels.writesHeapDumps(new JvmDebugChannels.Jvm(List.of(), "true", null)));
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
        assertTrue(List.of("true", "false").contains(current.heapDumpOnOutOfMemoryError()), current.toString());
    }
}
