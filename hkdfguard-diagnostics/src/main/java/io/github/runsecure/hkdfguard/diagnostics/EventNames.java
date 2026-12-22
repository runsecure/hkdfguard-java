package io.github.runsecure.hkdfguard.diagnostics;

/**
 * Fixed span event names. Unlike the operation-specific {@link SpanNames}, an event's own name
 * stays constant regardless of which operation raised it - the operation itself is carried as the
 * {@link AttributeNames#OPERATION_NAME} attribute instead - so event names stay low-cardinality
 * and stable for dashboards/queries.
 */
public final class EventNames {
    public static final String SENSITIVE_OPERATION = "hkdfguard.sensitive_operation";

    /**
     * Raised once, on the encrypt span that crosses a key's encryption-count warning threshold -
     * carries {@link AttributeNames#ENCRYPTION_COUNT} and {@link AttributeNames#ENCRYPTION_LIMIT}.
     */
    public static final String ENCRYPTION_BUDGET_WARNING = "hkdfguard.encryption_budget_warning";

    private EventNames() {
    }
}
