package io.github.runsecure.hkdfguard.cache;

import java.time.Duration;
import java.util.Objects;

/**
 * How long a {@link RemoteSecretCache} keeps what it fetched, and how long it waits for a fetch.
 * Immutable: start from {@link #defaults()} and change what is needed.
 *
 * @param maxAge        how long a fetched secret is served before it is fetched again, or null -
 *                      the default - to keep it for the life of the cache (or until
 *                      {@link RemoteSecretCache#invalidate}). Once a secret is older than this, the
 *                      next lookup of it fetches it again and replaces every value cached for it;
 *                      if that fetch fails, the lookup fails, and the old value is not served.
 * @param missRetention how long a name the store had no value for is reported missing without
 *                      another fetch; zero to fetch on every lookup. Default
 *                      {@link #DEFAULT_MISS_RETENTION}.
 * @param fetchTimeout  the longest one fetch may take, across every retry the store's client
 *                      makes, or null - the default - to leave timeouts to that client. A fetch
 *                      that runs longer is cancelled, and every lookup waiting on it fails with a
 *                      {@link java.util.concurrent.TimeoutException} (wrapped in a
 *                      {@link java.util.concurrent.CompletionException}).
 */
public record RemoteSecretCacheOptions(Duration maxAge, Duration missRetention, Duration fetchTimeout) {
    /** How long a miss is remembered unless configured otherwise. */
    public static final Duration DEFAULT_MISS_RETENTION = Duration.ofSeconds(5);

    /** The longest a miss can be remembered. */
    public static final Duration MAX_MISS_RETENTION = Duration.ofHours(1);

    /**
     * @throws NullPointerException     missRetention is null
     * @throws IllegalArgumentException maxAge or fetchTimeout is zero or negative, or missRetention
     *                                  is negative or over {@link #MAX_MISS_RETENTION}
     */
    public RemoteSecretCacheOptions {
        Objects.requireNonNull(missRetention, "missRetention");
        if (maxAge != null && (maxAge.isZero() || maxAge.isNegative()))
            throw new IllegalArgumentException("maxAge must be positive, or null to keep a fetched secret for the life of the cache.");
        if (missRetention.isNegative() || missRetention.compareTo(MAX_MISS_RETENTION) > 0)
            throw new IllegalArgumentException("missRetention must be from zero to " + MAX_MISS_RETENTION.toHours() + " hour.");
        if (fetchTimeout != null && (fetchTimeout.isZero() || fetchTimeout.isNegative()))
            throw new IllegalArgumentException("fetchTimeout must be positive, or null to leave timeouts to the store's client.");
    }

    /** No maximum age, misses remembered for {@link #DEFAULT_MISS_RETENTION}, no fetch timeout. */
    public static RemoteSecretCacheOptions defaults() {
        return new RemoteSecretCacheOptions(null, DEFAULT_MISS_RETENTION, null);
    }

    /** These options with {@link #maxAge} changed. */
    public RemoteSecretCacheOptions withMaxAge(Duration maxAge) {
        return new RemoteSecretCacheOptions(maxAge, missRetention, fetchTimeout);
    }

    /** These options with {@link #missRetention} changed. */
    public RemoteSecretCacheOptions withMissRetention(Duration missRetention) {
        return new RemoteSecretCacheOptions(maxAge, missRetention, fetchTimeout);
    }

    /** These options with {@link #fetchTimeout} changed. */
    public RemoteSecretCacheOptions withFetchTimeout(Duration fetchTimeout) {
        return new RemoteSecretCacheOptions(maxAge, missRetention, fetchTimeout);
    }
}
