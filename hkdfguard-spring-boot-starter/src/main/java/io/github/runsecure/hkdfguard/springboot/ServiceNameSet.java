package io.github.runsecure.hkdfguard.springboot;

import org.springframework.boot.autoconfigure.condition.ConditionOutcome;
import org.springframework.boot.autoconfigure.condition.SpringBootCondition;
import org.springframework.context.annotation.ConditionContext;
import org.springframework.core.env.PropertyResolver;
import org.springframework.core.type.AnnotatedTypeMetadata;

/**
 * Matches when {@code hkdfguard.service-name} is set, to any value: the one rule both the key ring
 * bean and the startup check go by. {@code @ConditionalOnProperty} would not do: it treats the
 * value "false" as unset, though "false" is a valid service name, so a ring named that would
 * silently not be built while the startup check passed. A blank value counts as set, so the ring
 * is built and its options validation reports the missing name.
 */
final class ServiceNameSet extends SpringBootCondition {
    static final String PROPERTY = HkdfGuardAutoConfiguration.PREFIX + ".service-name";

    /** Whether {@code properties} set the service name, to any value. */
    static boolean isSet(PropertyResolver properties) {
        return properties.getProperty(PROPERTY) != null;
    }

    @Override
    public ConditionOutcome getMatchOutcome(ConditionContext context, AnnotatedTypeMetadata metadata) {
        return isSet(context.getEnvironment())
                ? ConditionOutcome.match(PROPERTY + " is set")
                : ConditionOutcome.noMatch(PROPERTY + " is not set");
    }
}
