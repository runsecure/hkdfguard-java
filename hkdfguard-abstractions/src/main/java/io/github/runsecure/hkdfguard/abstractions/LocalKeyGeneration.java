package io.github.runsecure.hkdfguard.abstractions;

import java.security.SecureRandom;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;

/**
 * {@link KeyWrapper#generateAndWrapAsync} for a key wrapper whose KMS has no "generate data key"
 * (e.g. Azure Key Vault, Google Cloud KMS): the DEK is generated in this process, wrapped, and
 * zeroed - it is never returned.
 */
public final class LocalKeyGeneration {
    private static final SecureRandom RANDOM = new SecureRandom();

    private LocalKeyGeneration() {
    }

    /**
     * Generates a fresh {@code length}-byte DEK, wraps it with {@code wrapper}, and zeroes it once
     * the wrap has completed - successfully, exceptionally or by cancellation - so a wrapper that
     * reads the plaintext after {@link KeyWrapper#wrapAsync} returns still wraps the whole key. If
     * wrapAsync throws, or returns no future, the DEK is zeroed at once.
     *
     * @param wrapper wraps the generated DEK
     * @param length  the DEK's length, in bytes
     * @param result  the wrapped key
     * @return the future the wrapper's {@link KeyWrapper#wrapAsync} returned
     * @throws NullPointerException wrapper or result is null, or wrapAsync returned null
     */
    public static CompletableFuture<Integer> generateAndWrap(KeyWrapper wrapper, int length, byte[] result) {
        Objects.requireNonNull(wrapper, "wrapper");
        Objects.requireNonNull(result, "result");
        var dek = new byte[length];
        CompletableFuture<Integer> wrapped;
        try {
            RANDOM.nextBytes(dek);
            wrapped = Objects.requireNonNull(wrapper.wrapAsync(dek, result), "wrapAsync returned null");
        } catch (RuntimeException | Error e) {
            ArrayUtility.zeroMemory(dek);
            throw e;
        }

        // The wrapper's own future is returned, so cancelling it still reaches the wrapper's call.
        wrapped.whenComplete((written, error) -> ArrayUtility.zeroMemory(dek));
        return wrapped;
    }
}
