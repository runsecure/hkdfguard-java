package io.github.runsecure.hkdfguard.diagnostics;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Map;
import org.junit.jupiter.api.Test;

class HkdfGuardLogTest {
    @Test
    void anEntry_CarriesItsEventIdAndName() {
        var logger = new RecordingLogger();

        HkdfGuardLog.operationFailed(logger, "encrypt", new IllegalStateException("boom"));

        assertEquals(Map.of("event.id", 2, "event.name", "OperationFailed"), logger.entries().get(0).keyValues());
    }

    @Test
    void theNumberSharedWithPython_IsNoneOfDotNets() {
        assertEquals(22, HkdfGuardLog.BACKGROUND_TASK_TERMINATED);
    }
}
