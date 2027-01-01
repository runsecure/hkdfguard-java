package io.github.runsecure.hkdfguard.springboot;

import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.StandardEnvironment;

/**
 * Context runners that don't see the process environment. Spring's relaxed binding reads an
 * environment variable such as {@code HKDFGUARD_TEST_SERVICE} or {@code HKDFGUARD_TEST_KEY_FILE_ROOTS}
 * as an {@code hkdfguard.test.*} property, and the starter refuses to start when an
 * {@code hkdfguard.*} property is set without {@code hkdfguard.service-name}. The integration test
 * variables other modules read would then fail these tests whenever a tester sets them, so every
 * runner here starts from the properties the test itself gives.
 */
final class TestContextRunners {

    private TestContextRunners() {
    }

    /** A runner whose environment has no system environment property source. */
    static ApplicationContextRunner withoutProcessEnvironment() {
        return new ApplicationContextRunner().withInitializer(context -> context.getEnvironment().getPropertySources()
                .remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME));
    }
}
