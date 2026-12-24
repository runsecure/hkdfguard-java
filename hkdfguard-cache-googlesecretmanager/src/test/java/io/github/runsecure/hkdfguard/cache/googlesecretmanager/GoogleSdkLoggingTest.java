package io.github.runsecure.hkdfguard.cache.googlesecretmanager;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class GoogleSdkLoggingTest {
    @ParameterizedTest
    @ValueSource(strings = {"true", "TRUE", "True"})
    void refuseIfEnabled_Refuses_WhenTheSdkLogsPayloads(String value) {
        var exception = assertThrows(IllegalStateException.class,
                () -> GoogleSdkLogging.refuseIfEnabled(Map.of(GoogleSdkLogging.VARIABLE, value)::get));

        assertTrue(exception.getMessage().contains(GoogleSdkLogging.VARIABLE), exception.getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = {"false", "", "1", "yes", " true"})
    void refuseIfEnabled_Allows_WhatGaxDoesntTreatAsOn(String value) {
        assertDoesNotThrow(() -> GoogleSdkLogging.refuseIfEnabled(Map.of(GoogleSdkLogging.VARIABLE, value)::get));
    }

    @Test
    void refuseIfEnabled_Allows_WhenTheVariableIsUnset() {
        assertDoesNotThrow(() -> GoogleSdkLogging.refuseIfEnabled(name -> null));
    }

    /**
     * Security review L-05: refuseIfEnabled mirrors gax's own rule (LoggingUtils, internal API). A
     * gax upgrade that changes it - other values, another variable - fails here: each value is
     * given to gax itself, in a JVM of its own, since gax reads the variable once when it loads.
     */
    @ParameterizedTest
    @ValueSource(strings = {"true", "TRUE", "false", "1", "yes", "on"})
    void theRule_IsGaxsOwn(String value) throws Exception {
        var launcher = java.nio.file.Path.of(System.getProperty("java.home"), "bin", "java").toString();
        var builder = new ProcessBuilder(launcher, "-cp", System.getProperty("java.class.path"), GaxProbe.class.getName()).redirectErrorStream(true);
        builder.environment().put(GoogleSdkLogging.VARIABLE, value);
        var process = builder.start();
        var output = new String(process.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8).strip();
        org.junit.jupiter.api.Assertions.assertEquals(0, process.waitFor(), output);

        var refused = false;
        try {
            GoogleSdkLogging.refuseIfEnabled(Map.of(GoogleSdkLogging.VARIABLE, value)::get);
        } catch (IllegalStateException e) {
            refused = true;
        }
        org.junit.jupiter.api.Assertions.assertEquals(output, Boolean.toString(refused), "gax and GoogleSdkLogging disagree on " + value);
    }

    /** Prints whether gax turned its payload logging on, for theRule_IsGaxsOwn. */
    static final class GaxProbe {
        public static void main(String[] args) {
            System.out.print(com.google.api.gax.logging.LoggingUtils.isLoggingEnabled());
        }
    }
}
