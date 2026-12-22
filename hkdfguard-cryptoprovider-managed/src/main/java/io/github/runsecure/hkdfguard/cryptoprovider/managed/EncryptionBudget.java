package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Counts how many times one DEK has encrypted, under either AEAD. With random 96-bit nonces, NIST
 * SP 800-38D caps an AES-GCM key at 2^32 encryptions; past that the chance of a repeated nonce -
 * which breaks both confidentiality and integrity for everything under the key - is no longer
 * negligible. ChaCha20-Poly1305 has the same 96-bit random nonce, so the same limit applies. One
 * instance is shared by every session built on the same key (the key, not the session, is what
 * the limit applies to). Thread-safe.
 */
final class EncryptionBudget {
    /**
     * Hard stop: half the NIST limit, leaving headroom below it. A managed key's DEK never leaves
     * its process (the pipeline's leaves only for the host, which counts its own encryptions), so
     * this count is the whole of it; key files are counted by the native library.
     */
    static final long DEFAULT_LIMIT = 1L << 31;

    /** Where a telemetry warning is raised - one eighth of the limit. */
    static final long DEFAULT_WARNING_THRESHOLD = 1L << 28;

    private final long warningThreshold;
    private final long limit;
    private final AtomicLong count = new AtomicLong();

    EncryptionBudget() {
        this(DEFAULT_WARNING_THRESHOLD, DEFAULT_LIMIT);
    }

    /**
     * @throws IllegalArgumentException limit is not positive, or warningThreshold is not between 1 and the limit
     */
    EncryptionBudget(long warningThreshold, long limit) {
        if (limit < 1)
            throw new IllegalArgumentException("Limit must be positive; it is " + limit + ".");
        if (warningThreshold < 1 || warningThreshold > limit)
            throw new IllegalArgumentException("Warning threshold must be between 1 and the limit; it is " + warningThreshold + ".");

        this.warningThreshold = warningThreshold;
        this.limit = limit;
    }

    long getWarningThreshold() {
        return warningThreshold;
    }

    long getLimit() {
        return limit;
    }

    /** Encryptions performed so far under this key. */
    long getCount() {
        return count.get();
    }

    /**
     * Reserves one encryption. Returns true exactly once, for the reservation that reaches the
     * warning threshold, so the caller can raise a single warning.
     *
     * @throws EncryptionLimitReachedException the limit has been reached; the key must be rotated
     */
    boolean consume() {
        var reserved = count.incrementAndGet();
        if (reserved > limit) {
            count.decrementAndGet();
            throw new EncryptionLimitReachedException(
                    "This key has reached its encryption limit of " + limit + " and must be rotated; decryption still works.");
        }

        return reserved == warningThreshold;
    }
}
