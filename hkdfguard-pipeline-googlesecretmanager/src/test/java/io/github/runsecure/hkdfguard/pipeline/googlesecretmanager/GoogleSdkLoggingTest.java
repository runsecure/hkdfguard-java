package io.github.runsecure.hkdfguard.pipeline.googlesecretmanager;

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
}
