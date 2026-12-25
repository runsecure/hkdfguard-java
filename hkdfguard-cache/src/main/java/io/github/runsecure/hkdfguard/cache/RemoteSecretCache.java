package io.github.runsecure.hkdfguard.cache;

import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import io.github.runsecure.hkdfguard.abstractions.KeyTrackingValue;
import io.github.runsecure.hkdfguard.abstractions.FutureUtility;
import io.github.runsecure.hkdfguard.abstractions.ProtectedCacheBase;
import io.github.runsecure.hkdfguard.abstractions.ProtectedReadOnlyCache;
import io.github.runsecure.hkdfguard.diagnostics.AttributeNames;
import io.github.runsecure.hkdfguard.diagnostics.CacheMetrics;
import io.github.runsecure.hkdfguard.diagnostics.ComponentTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardLog;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import io.opentelemetry.api.trace.Span;
import java.time.Duration;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.function.LongSupplier;
import org.slf4j.Logger;

/**
 * The shared plumbing of a {@link ProtectedReadOnlyCache} over a remote secret store: nothing is
 * fetched up front; the first decrypt/findMaxDecryptedLength for a name that isn't cached yet calls
 * {@link #fetch} for that one secret, encrypts every value it hands over under the ring's current
 * key, and caches the ciphertext; every later lookup is served from the cache. A subclass supplies
 * only {@link #isValidName} and {@link #fetch} - one call that reads one secret by name, never a
 * listing.
 * <p>
 * A name is a secret's name, optionally followed by {@link #KEY_SEPARATOR} and a key:
 * "app-config#api-key" is the api-key key of the secret app-config, which {@link #fetch} hands over
 * with {@link SecretValueSink#setKeyBytes} (or, for a secret holding a JSON object,
 * {@link SecretValueSink#setBytesWithJsonKeys}), and "app-config" is the secret's whole value, or its
 * {@link #defaultKey} where the store has one. One fetch caches the whole value and every key it
 * hands over, so the first lookup of any of them fetches the secret once and the rest are already
 * cached. A key is 1-{@link #MAX_KEY_LENGTH} printable ASCII characters other than space, '!' and
 * '#' (see {@link #isValidKey}), and is matched exactly whatever the store's matching.
 * <p>
 * A name whose secret {@link #isValidName} rejects, or whose key isn't one, is reported missing
 * without a fetch, so a cache can sit in a {@link ProtectedCacheCollectionImpl} beside sources with
 * other naming rules. A name the fetch hands no value for, or an empty one, is reported missing -
 * decrypt returns 0 - and the miss is remembered for
 * {@link RemoteSecretCacheOptions#missRetention()} (5 seconds unless configured), during which the
 * name is reported missing without another fetch; a key a cached secret doesn't hold is remembered
 * the same way. An exception from {@link #fetch} propagates to the caller unchanged, and nothing
 * that fetch handed over is cached. Concurrent lookups of the same uncached secret - of any of its
 * keys, synchronous or asynchronous - share one fetch.
 * <p>
 * <b>How long a value is cached.</b> Unless {@link RemoteSecretCacheOptions#maxAge()} is set, a
 * fetched secret is served for the life of the instance, or until {@link #invalidate} forgets it.
 * It is fetched again when a lookup finds it older than the maximum age, when a lookup asks for a
 * key it wasn't fetched with, and when the ring no longer holds the key it was encrypted under (a
 * superseded ephemeral key whose retention ran out). Every successful fetch replaces all that was
 * cached for the secret - its whole value and every key - with what that fetch handed over, so
 * the keys of one secret come from one read of it; a fetch that finds the secret gone removes
 * them. When a secret that must be fetched again can't be, the lookup fails with the fetch's
 * exception: the old value is not served in its place.
 * <p>
 * With {@link RemoteSecretCacheOptions#fetchTimeout()} set, a fetch that runs longer is cancelled
 * and every lookup waiting on it fails with a {@link TimeoutException} wrapped in a
 * {@link CompletionException}; decrypt and findMaxDecryptedLength then fetch through
 * {@link #fetchAsync} too, waiting for it, so that the fetch can be abandoned.
 * <p>
 * decryptAsync and findMaxDecryptedLengthAsync fetch through {@link #fetchAsync}, which a store
 * with an asynchronous client overrides, so a miss doesn't block the caller's thread; decrypt and
 * findMaxDecryptedLength fetch through {@link #fetch}, blocking until it returns. Cancelling a
 * lookup's future cancels the fetch only if that lookup started it; a lookup whose shared fetch was
 * cancelled by the lookup that started it starts a new one.
 * <p>
 * Encryption, name binding and key rotation are {@link ProtectedCacheBase}'s. It matches names
 * ignoring ASCII case, so keys - and, under {@link SecretNameMatching#EXACT}, secret names - are
 * stored there under a case-escaped spelling: every upper-case ASCII letter becomes '!' and its
 * lower-case form, so "prod/Db" and "prod/db" are different entries, each bound to its own
 * spelling.
 * <p>
 * Telemetry: each fetch is a {@link SpanNames.Cache#POPULATE} span on
 * {@link HkdfGuardTelemetry#CACHE}, counted in {@link CacheMetrics#operations()} as "success",
 * "not_found" or "error"; with sensitive logging on, the secret's name (never a value) is logged
 * once the fetch has returned. Each decrypt is counted there too, and a cached value that couldn't be
 * decrypted is logged as an error.
 */
public abstract class RemoteSecretCache implements ProtectedReadOnlyCache {
    /** Separates a secret's name from a key it holds: "app-config#api-key". */
    public static final char KEY_SEPARATOR = '#';

    /** The longest key a name can hold. */
    public static final int MAX_KEY_LENGTH = 256;

    private static final char UPPER_CASE_MARKER = '!';

    private static final AttributeKey<String> NAME = AttributeKey.stringKey(AttributeNames.NAME);
    private static final AttributeKey<String> OPERATION_NAME = AttributeKey.stringKey(AttributeNames.OPERATION_NAME);
    private static final AttributeKey<String> RESULT = AttributeKey.stringKey(AttributeNames.RESULT);

    // The most misses remembered at once; past it, expired ones are dropped, then all of them.
    private static final int MAX_REMEMBERED_MISSES = 10_000;

    private final Store store;
    private final SecretNameMatching matching;
    private final Logger logger;
    private final RemoteSecretCacheOptions options;
    private final long maxAgeNanos;        // 0: no maximum age
    private final long missRetentionNanos; // 0: misses aren't remembered
    private final long fetchTimeoutNanos;  // 0: no timeout

    /** The clock ages are measured on: System.nanoTime, which a test replaces to move time. */
    volatile LongSupplier nanoTime = System::nanoTime;

    /**
     * @param keyRing  supplies the key every fetched secret is encrypted under. Owned by the
     *                 caller: the cache never closes keys.
     * @param matching how the secret store matches names
     * @param logger   optional; receives a debug log per fetched name when sensitive logging is
     *                 enabled, and an error log per failed fetch
     * @throws NullPointerException keyRing or matching is null
     */
    protected RemoteSecretCache(KeyRing keyRing, SecretNameMatching matching, Logger logger) {
        this(keyRing, matching, logger, null);
    }

    /**
     * @param keyRing  supplies the key every fetched secret is encrypted under. Owned by the
     *                 caller: the cache never closes keys.
     * @param matching how the secret store matches names
     * @param logger   optional; receives a debug log per fetched name when sensitive logging is
     *                 enabled, and an error log per failed fetch
     * @param options  how long fetched secrets and misses are kept, and how long a fetch may take;
     *                 null for {@link RemoteSecretCacheOptions#defaults()}
     * @throws NullPointerException keyRing or matching is null
     */
    protected RemoteSecretCache(KeyRing keyRing, SecretNameMatching matching, Logger logger, RemoteSecretCacheOptions options) {
        this.store = new Store(this, Objects.requireNonNull(keyRing, "keyRing"));
        this.matching = Objects.requireNonNull(matching, "matching");
        this.logger = logger;
        this.options = options != null ? options : RemoteSecretCacheOptions.defaults();
        this.maxAgeNanos = nanos(this.options.maxAge());
        this.missRetentionNanos = nanos(this.options.missRetention());
        this.fetchTimeoutNanos = nanos(this.options.fetchTimeout());
    }

    // duration in nanoseconds, 0 for null, saturating at Long.MAX_VALUE.
    private static long nanos(Duration duration) {
        if (duration == null)
            return 0;
        try {
            return duration.toNanos();
        } catch (ArithmeticException e) {
            return Long.MAX_VALUE;
        }
    }

    /** How long this cache keeps fetched secrets and misses, and how long it waits for a fetch. */
    public final RemoteSecretCacheOptions options() {
        return options;
    }

    /**
     * Forgets everything cached for the secret {@code name} belongs to - its whole value and every
     * key, whichever of them name is - and any miss remembered for it, so the next lookup fetches
     * the secret again. Call it after rotating or revoking a secret in the store, to stop this
     * cache serving the old value. A fetch of the secret already running when this is called still
     * caches what it read.
     *
     * @return true if a value was cached for the secret
     * @throws NullPointerException name is null
     */
    public final boolean invalidate(String name) {
        var entryName = entryNameFor(name);
        return entryName != null && store.invalidate(Store.secretEntryNameOf(entryName));
    }

    /**
     * The key a name without one reads, for a store whose secrets are all sets of keys (HashiCorp
     * Vault's KV); null - the default - when such a name reads the secret's whole value.
     */
    protected String defaultKey() {
        return null;
    }

    /** Whether the secret store can hold a secret named name; a name it can't is never fetched. */
    protected abstract boolean isValidName(String name);

    /**
     * Reads the one secret named name and hands its current value, and any keys it holds, to
     * {@code value}, or returns without doing so if it doesn't exist. Any other failure should
     * throw. Called only for a name {@link #isValidName} accepts, and never while another fetch of
     * the same secret is running.
     */
    protected abstract void fetch(String name, SecretValueSink value);

    /**
     * {@link #fetch} without blocking the caller, for decryptAsync and findMaxDecryptedLengthAsync.
     * The default implementation calls fetch on a new virtual thread, which cancelling the returned
     * future interrupts; a store with an asynchronous client overrides it. Cancelling the returned
     * future should cancel the read: anything handed to {@code value} after it has completed is
     * refused.
     *
     * @return completes once the secret has been read, or fails as fetch would throw
     */
    protected CompletableFuture<Void> fetchAsync(String name, SecretValueSink value) {
        var fetched = new CompletableFuture<Void>();
        var thread = Thread.ofVirtual().name("hkdfguard-secret-fetch").unstarted(() -> {
            try {
                fetch(name, value);
                fetched.complete(null);
            } catch (Throwable e) {
                fetched.completeExceptionally(e);
            }
        });
        fetched.whenComplete((ignored, error) -> {
            if (fetched.isCancelled())
                thread.interrupt();
        });
        thread.start();
        return fetched;
    }

    /**
     * Whether key can follow {@link #KEY_SEPARATOR} in a name: 1-{@link #MAX_KEY_LENGTH} printable
     * ASCII characters other than space, '!' and '#'.
     */
    public static boolean isValidKey(String key) {
        if (key == null || key.isEmpty() || key.length() > MAX_KEY_LENGTH)
            return false;

        for (var i = 0; i < key.length(); i++) {
            var c = key.charAt(i);
            if (c <= ' ' || c > '~' || c == UPPER_CASE_MARKER || c == KEY_SEPARATOR)
                return false;
        }
        return true;
    }

    /** @throws NullPointerException name is null */
    @Override
    public int decrypt(String name, byte[] result) {
        var entryName = entryNameFor(name);
        return entryName == null ? 0 : store.decrypt(entryName, result);
    }

    /** @throws NullPointerException name is null */
    @Override
    public int decrypt(String name, char[] result) {
        var entryName = entryNameFor(name);
        return entryName == null ? 0 : store.decrypt(entryName, result);
    }

    /** @throws NullPointerException name is null */
    @Override
    public OptionalInt findMaxDecryptedLength(String name) {
        var entryName = entryNameFor(name);
        return entryName == null ? OptionalInt.empty() : store.findMaxDecryptedLength(entryName);
    }

    /** Fails with NullPointerException when name is null. */
    @Override
    public CompletableFuture<Integer> decryptAsync(String name, byte[] result) {
        try {
            var entryName = entryNameFor(name);
            return entryName == null ? CompletableFuture.completedFuture(0) : store.decryptAsync(entryName, result);
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    /** Fails with NullPointerException when name is null. */
    @Override
    public CompletableFuture<Integer> decryptAsync(String name, char[] result) {
        try {
            var entryName = entryNameFor(name);
            return entryName == null ? CompletableFuture.completedFuture(0) : store.decryptAsync(entryName, result);
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    /** Fails with NullPointerException when name is null. */
    @Override
    public CompletableFuture<OptionalInt> findMaxDecryptedLengthAsync(String name) {
        try {
            var entryName = entryNameFor(name);
            return entryName == null
                    ? CompletableFuture.completedFuture(OptionalInt.empty())
                    : store.findMaxDecryptedLengthAsync(entryName);
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    /**
     * The case-escaped spelling of a name or key: each upper-case ASCII letter becomes '!' and its
     * lower-case form, so the result holds no upper-case letters and matching it ignoring ASCII
     * case is matching it exactly. "prod/Db" is "prod/!db"; "prod/db" stays as it is.
     */
    static String entryName(String secretName) {
        var builder = new StringBuilder(secretName.length() + 8);
        for (var i = 0; i < secretName.length(); i++) {
            var c = secretName.charAt(i);
            if (c >= 'A' && c <= 'Z')
                builder.append(UPPER_CASE_MARKER).append((char) (c + ('a' - 'A')));
            else
                builder.append(c);
        }
        return builder.toString();
    }

    /** The secret name {@link #entryName} made {@code entryName} from. */
    static String secretName(String entryName) {
        var builder = new StringBuilder(entryName.length());
        for (var i = 0; i < entryName.length(); i++) {
            if (entryName.charAt(i) == UPPER_CASE_MARKER)
                builder.append((char) (entryName.charAt(++i) - ('a' - 'A')));
            else
                builder.append(entryName.charAt(i));
        }
        return builder.toString();
    }

    // The entry a name is stored under - its secret's entry name, then '#' and the case-escaped key,
    // if any - or null if the name is missing without a fetch.
    private String entryNameFor(String name) {
        Objects.requireNonNull(name, "name");

        var separator = name.indexOf(KEY_SEPARATOR);
        var secretName = separator < 0 ? name : name.substring(0, separator);
        var key = separator < 0 ? defaultKey() : name.substring(separator + 1);
        if ((key != null && !isValidKey(key))
                || !isValidName(secretName)
                || (matching == SecretNameMatching.EXACT && secretName.indexOf(UPPER_CASE_MARKER) >= 0))
            return null;

        var secretEntryName = matching == SecretNameMatching.EXACT ? entryName(secretName) : secretName;
        return key == null ? secretEntryName : secretEntryName + KEY_SEPARATOR + entryName(key);
    }

    private String secretNameOf(String secretEntryName) {
        return matching == SecretNameMatching.EXACT ? secretName(secretEntryName) : secretEntryName;
    }

    // Fetches the secret stored under secretEntryName through fetch, caching everything handed
    // over; false if nothing was.
    private boolean populate(String secretEntryName) {
        var secretName = secretNameOf(secretEntryName);
        try (var op = HkdfGuardTelemetry.CACHE.startSpan(SpanNames.Cache.POPULATE)) {
            tracePopulate(op.span(), secretName);
            var sink = new SecretValueSink(store, secretEntryName);
            try {
                fetch(secretName, sink);
                return cache(secretEntryName, sink);
            } catch (RuntimeException | Error e) {
                fail(sink, op.span(), e);
                throw e;
            }
        }
    }

    // populate through fetchAsync. Its failure is wrapped in a CompletionException, so a fetch's
    // own CancellationException fails the lookup rather than reading as the caller's cancellation;
    // cancelling the result cancels the fetch.
    private CompletableFuture<Boolean> populateAsync(String secretEntryName) {
        var secretName = secretNameOf(secretEntryName);
        var span = HkdfGuardTelemetry.CACHE.getTracer().spanBuilder(SpanNames.Cache.POPULATE).startSpan();
        tracePopulate(span, secretName);
        var sink = new SecretValueSink(store, secretEntryName);

        CompletableFuture<Void> fetched;
        try {
            fetched = Objects.requireNonNull(fetchAsync(secretName, sink), "fetchAsync returned null");
        } catch (RuntimeException | Error e) {
            fetched = CompletableFuture.failedFuture(e);
        }

        var populated = new CompletableFuture<Boolean>();
        fetched.whenComplete((ignored, error) -> {
            try {
                if (error != null) {
                    var cause = FutureUtility.unwrap(error);
                    fail(sink, span, cause);
                    populated.completeExceptionally(new CompletionException(cause));
                } else {
                    populated.complete(cache(secretEntryName, sink));
                }
            } catch (RuntimeException | Error e) {
                populated.completeExceptionally(new CompletionException(e));
            } finally {
                span.end();
            }
        });
        return FutureUtility.cancelling(populated, fetched);
    }

    private static void tracePopulate(Span span, String secretName) {
        var telemetry = HkdfGuardTelemetry.CACHE;
        if (telemetry.isSensitiveLoggingEnabled())
            telemetry.logSensitiveOperation(span, SpanNames.Cache.POPULATE, Attributes.of(NAME, secretName));
    }

    // Once a fetch has returned, whether or not it found the secret: an entry that says "completed"
    // must not precede the outcome.
    private void logPopulated(String secretEntryName) {
        if (HkdfGuardTelemetry.CACHE.isSensitiveLoggingEnabled())
            HkdfGuardLog.sensitiveOperationLogged(logger, SpanNames.Cache.POPULATE, secretNameOf(secretEntryName));
    }

    // Closes the sink and caches what it holds in place of whatever was cached for the secret;
    // false if it holds nothing, which also removes what was cached - the secret is gone.
    private boolean cache(String secretEntryName, SecretValueSink sink) {
        var values = sink.close();
        if (values.isEmpty()) {
            store.forget(secretEntryName);
            logPopulated(secretEntryName);
            recordOperation("not_found");
            return false;
        }

        store.replace(secretEntryName, values);
        logPopulated(secretEntryName);
        recordOperation("success");
        return true;
    }

    private void fail(SecretValueSink sink, Span span, Throwable e) {
        sink.close();
        ComponentTelemetry.recordException(span, e);
        HkdfGuardLog.operationFailed(logger, SpanNames.Cache.POPULATE, e);
        recordOperation("error");
    }

    private static void recordOperation(String result) {
        CacheMetrics.operations().add(1, Attributes.of(OPERATION_NAME, SpanNames.Cache.POPULATE, RESULT, result));
    }

    // A failure rethrown on the thread that waited for it.
    private static RuntimeException propagate(Throwable failure) {
        var cause = FutureUtility.unwrap(failure);
        if (cause instanceof RuntimeException runtime)
            return runtime;
        if (cause instanceof Error error)
            throw error;
        return new CompletionException(cause);
    }

    /** The entries, keyed by entry name, and the fetches filling them. */
    static final class Store extends ProtectedCacheBase {
        private final RemoteSecretCache owner;
        private final KeyRing keyRing;

        // One fetch per uncached secret at a time, whichever of its names was asked for, in whatever
        // spelling, and however: keyed by canonical secret entry name, as the entries are. Removed
        // once it completes, whatever the outcome.
        private final ConcurrentHashMap<String, Fetch> fetches = new ConcurrentHashMap<>();

        // Counts invalidations. A fetch notes it when it starts; one that finishes after an
        // invalidation remembers no miss, since what it didn't find may have been removed by that
        // invalidation rather than missing from the store. Changed, and checked against, only while
        // holding replacing.
        private long invalidations;

        // A fetch's future, with the invalidation count when it started.
        private static final class Fetch extends CompletableFuture<Boolean> {
            final long invalidationsAtStart;

            Fetch(long invalidationsAtStart) {
                this.invalidationsAtStart = invalidationsAtStart;
            }
        }

        private Fetch newFetch() {
            synchronized (replacing) {
                return new Fetch(invalidations);
            }
        }

        // By canonical secret entry name: the entries the secret's last fetch stored, and when.
        // Changed, with those entries, only while holding replacing.
        private final ConcurrentHashMap<String, Fetched> fetched = new ConcurrentHashMap<>();
        private final Object replacing = new Object();

        // By canonical entry name: when a lookup last found the store had no value for it.
        private final ConcurrentHashMap<String, Long> misses = new ConcurrentHashMap<>();

        private record Fetched(Set<String> entryNames, long at) {
        }

        Store(RemoteSecretCache owner, KeyRing keyRing) {
            super(keyRing);
            this.owner = owner;
            this.keyRing = keyRing;
        }

        @Override
        protected void onDecryptFailed(Throwable failure) {
            HkdfGuardLog.operationFailed(owner.logger, SpanNames.Cache.DECRYPT, failure);
        }

        KeyTrackingValue encryptEntry(String entryName, byte[] plaintext) {
            return encrypt(entryName, plaintext);
        }

        // Stores values as everything cached for the secret, removing what an earlier fetch stored
        // and this one didn't hand over.
        void replace(String secretEntryName, Map<String, KeyTrackingValue> values) {
            var names = new HashSet<String>();
            values.keySet().forEach(entryName -> names.add(canonicalName(entryName)));

            synchronized (replacing) {
                var previous = fetched.put(canonicalName(secretEntryName), new Fetched(Set.copyOf(names), owner.nanoTime.getAsLong()));
                values.forEach(this::putEntry);
                if (previous != null) {
                    for (var entryName : previous.entryNames())
                        if (!names.contains(entryName))
                            removeEntry(entryName);
                }
            }
            names.forEach(misses::remove);
        }

        // Removes everything cached for the secret; true if anything was.
        boolean forget(String secretEntryName) {
            synchronized (replacing) {
                var previous = fetched.remove(canonicalName(secretEntryName));
                if (previous == null)
                    return false;

                previous.entryNames().forEach(this::removeEntry);
                return true;
            }
        }

        // forget, and the misses remembered for the secret and its keys too. A fetch running now
        // remembers no miss when it finishes (see Fetch).
        boolean invalidate(String secretEntryName) {
            var secret = canonicalName(secretEntryName);
            var keyPrefix = secret + KEY_SEPARATOR;
            synchronized (replacing) {
                invalidations++;
                misses.keySet().removeIf(entryName -> entryName.equals(secret) || entryName.startsWith(keyPrefix));
            }
            return forget(secretEntryName);
        }

        // An entry is fetched again once the ring has dropped the key it was encrypted under - it
        // can no longer be decrypted - or its secret is older than the maximum age.
        @Override
        protected boolean isStale(String name, KeyTrackingValue entry) {
            if (keyRing.find(entry.keyVersion()).isEmpty())
                return true;
            if (owner.maxAgeNanos == 0)
                return false;

            var last = fetched.get(canonicalName(secretEntryNameOf(name)));
            return last != null && owner.nanoTime.getAsLong() - last.at() >= owner.maxAgeNanos;
        }

        private boolean isRememberedMiss(String name) {
            if (owner.missRetentionNanos == 0)
                return false;

            var entryName = canonicalName(name);
            var at = misses.get(entryName);
            if (at == null)
                return false;
            if (owner.nanoTime.getAsLong() - at < owner.missRetentionNanos)
                return true;

            misses.remove(entryName, at);
            return false;
        }

        private void rememberMiss(String name) {
            var retention = owner.missRetentionNanos;
            if (retention == 0)
                return;

            var now = owner.nanoTime.getAsLong();
            if (misses.size() >= MAX_REMEMBERED_MISSES) {
                misses.values().removeIf(at -> now - at >= retention);
                if (misses.size() >= MAX_REMEMBERED_MISSES)
                    misses.clear();
            }
            misses.put(canonicalName(name), now);
        }

        // Fetches the secret name belongs to, or waits for the fetch already running;
        // ProtectedCacheBase then looks name up again.
        @Override
        protected boolean tryPopulate(String name) {
            if (isRememberedMiss(name))
                return false;

            // Either way, the miss is remembered before the fetch finishes (rememberMissIfAbsent).
            if (owner.fetchTimeoutNanos > 0) {
                // Through fetchAsync, which - unlike a fetch on this thread - can be abandoned.
                try {
                    return startOrJoinAsync(name).join();
                } catch (CompletionException e) {
                    throw propagate(e);
                }
            }
            return fetchOrJoin(name);
        }

        private boolean fetchOrJoin(String name) {
            var secretEntryName = secretEntryNameOf(name);
            var fetchKey = canonicalName(secretEntryName);
            while (true) {
                var fetch = newFetch();
                var running = fetches.putIfAbsent(fetchKey, fetch);
                if (running != null) {
                    try {
                        var populated = running.join();
                        // name may be another key of the secret the running fetch was started for.
                        rememberMissIfAbsent(name, running);
                        return populated;
                    } catch (CancellationException e) {
                        // Cancelled by the lookup that started it: fetch again.
                        fetches.remove(fetchKey, running);
                        continue;
                    } catch (CompletionException e) {
                        throw propagate(e);
                    }
                }

                try {
                    var populated = owner.populate(secretEntryName);
                    rememberMissIfAbsent(name, fetch);
                    fetches.remove(fetchKey, fetch);
                    fetch.complete(populated);
                    return populated;
                } catch (RuntimeException | Error e) {
                    fetches.remove(fetchKey, fetch);
                    fetch.completeExceptionally(new CompletionException(e));
                    throw e;
                }
            }
        }

        // As tryPopulate, without blocking. The lookup that starts a fetch is handed the shared
        // future itself, so cancelling it cancels the fetch; every other lookup is handed one of its
        // own, so cancelling it only stops that lookup waiting.
        @Override
        protected CompletableFuture<Boolean> tryPopulateAsync(String name) {
            if (isRememberedMiss(name))
                return CompletableFuture.completedFuture(false);

            return startOrJoinAsync(name);
        }

        // Remembers a miss for name once its fetch has finished without an entry for it. Called
        // before the fetch leaves fetches and before any lookup's future completes, so a lookup
        // made the moment one completes - even on the completing thread - sees the miss instead
        // of starting another fetch.
        // Not after an invalidation since fetch started: the entry may be missing because that
        // invalidation removed it.
        private void rememberMissIfAbsent(String name, Fetch fetch) {
            synchronized (replacing) {
                if (invalidations == fetch.invalidationsAtStart && getEntry(name) == null)
                    rememberMiss(name);
            }
        }

        // Records the miss for name itself (see rememberMissIfAbsent) before completing the
        // future it hands back.
        private CompletableFuture<Boolean> startOrJoinAsync(String name) {
            var secretEntryName = secretEntryNameOf(name);
            var fetchKey = canonicalName(secretEntryName);
            var fetch = newFetch();
            var running = fetches.putIfAbsent(fetchKey, fetch);
            if (running != null)
                return join(name, fetchKey, running);

            var population = owner.populateAsync(secretEntryName);
            population.whenComplete((populated, error) -> {
                if (error == null)
                    rememberMissIfAbsent(name, fetch);
                fetches.remove(fetchKey, fetch);
                if (error != null)
                    fetch.completeExceptionally(error instanceof CompletionException ? error : new CompletionException(error));
                else
                    fetch.complete(populated);
            });
            fetch.whenComplete((populated, error) -> {
                if (fetch.isCancelled()) {
                    fetches.remove(fetchKey, fetch);
                    population.cancel(true);
                }
            });

            if (owner.fetchTimeoutNanos > 0) {
                CompletableFuture.delayedExecutor(owner.fetchTimeoutNanos, TimeUnit.NANOSECONDS).execute(() -> {
                    // Fails every lookup waiting on the fetch first, so that they see the timeout
                    // and not the cancellation that follows it.
                    var timedOut = new TimeoutException("Fetching a secret took longer than the cache's fetch timeout ("
                            + owner.options.fetchTimeout() + "); the fetch was cancelled.");
                    if (fetch.completeExceptionally(new CompletionException(timedOut))) {
                        fetches.remove(fetchKey, fetch);
                        population.cancel(true);
                    }
                });
            }
            return fetch;
        }

        private CompletableFuture<Boolean> join(String name, String fetchKey, Fetch running) {
            var joined = new CompletableFuture<Boolean>();
            running.whenComplete((populated, error) -> {
                if (error == null) {
                    // name may be another key of the secret the running fetch was started for.
                    rememberMissIfAbsent(name, running);
                    joined.complete(populated);
                } else if (running.isCancelled()) {
                    // Cancelled by the lookup that started it: fetch again, unless this one has
                    // stopped waiting too.
                    fetches.remove(fetchKey, running);
                    if (!joined.isDone())
                        relay(startOrJoinAsync(name), joined);
                } else {
                    joined.completeExceptionally(error);
                }
            });
            return joined;
        }

        private static void relay(CompletableFuture<Boolean> from, CompletableFuture<Boolean> to) {
            from.whenComplete((populated, error) -> {
                if (error != null)
                    to.completeExceptionally(error);
                else
                    to.complete(populated);
            });
            to.whenComplete((populated, error) -> {
                if (to.isCancelled())
                    from.cancel(true);
            });
        }

        static String secretEntryNameOf(String name) {
            var separator = name.indexOf(KEY_SEPARATOR);
            return separator < 0 ? name : name.substring(0, separator);
        }
    }
}
