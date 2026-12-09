package io.github.runsecure.hkdfguard.cache;

import static io.github.runsecure.hkdfguard.cache.RemoteSecretCacheTest.decryptString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import io.github.runsecure.hkdfguard.abstractions.VersionedKey;
import io.github.runsecure.hkdfguard.cache.RemoteSecretCacheTest.Unreachable;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingImpl;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.OptionalInt;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * How long RemoteSecretCache keeps what it fetched: re-fetching once an entry's key has left the
 * ring or its secret is past the maximum age, invalidate, remembered misses and the fetch timeout.
 */
class RemoteSecretCacheLifetimeTest {
    private final KeyRingImpl ring = TestRings.ring();
    private final AtomicLong now = new AtomicLong();

    @AfterEach
    void closeRing() {
        ring.close();
    }

    private FakeRemoteSecretCache create(RemoteSecretCacheOptions options) {
        return create(ring, SecretNameMatching.EXACT, options);
    }

    private FakeRemoteSecretCache create(KeyRing keyRing, SecretNameMatching matching, RemoteSecretCacheOptions options) {
        var cache = new FakeRemoteSecretCache(keyRing, matching, null, options);
        cache.nanoTime = now::get;
        return cache;
    }

    private void advance(Duration duration) {
        now.addAndGet(duration.toNanos());
    }

    private static void setJson(SecretValueSink sink, String json) {
        sink.setBytesWithJsonKeys(json.getBytes(StandardCharsets.UTF_8));
    }

    /** A ring that stops holding a version when told to, as a ring does once an ephemeral key's retention runs out. */
    private static final class RetiringRing implements KeyRing {
        private final KeyRingImpl ring;
        private final Set<Integer> retired = ConcurrentHashMap.newKeySet();

        RetiringRing(KeyRingImpl ring) {
            this.ring = ring;
        }

        void rotateAndRetire(int newVersion) {
            var old = ring.getCurrentVersion();
            ring.add(newVersion, TestRings.newKey());
            retired.add(old);
        }

        @Override
        public int getCurrentVersion() {
            return ring.getCurrentVersion();
        }

        @Override
        public VersionedKey getCurrent() {
            return ring.getCurrent();
        }

        @Override
        public DataEncryptionKey get(int version) {
            if (retired.contains(version))
                throw new NoSuchElementException("No key is registered for version " + version + ".");
            return ring.get(version);
        }

        @Override
        public Optional<DataEncryptionKey> find(int version) {
            return retired.contains(version) ? Optional.empty() : ring.find(version);
        }
    }

    // --- An entry whose key has left the ring ---------------------------------------------------

    @Test
    void anEntryWhoseKeyHasLeftTheRing_IsFetchedAgain_UnderTheCurrentKey() {
        var retiring = new RetiringRing(ring);
        var cache = create(retiring, SecretNameMatching.EXACT, null);
        cache.set("item", "value");
        assertEquals("value", decryptString(cache, "item"));

        retiring.rotateAndRetire(2);

        assertEquals("value", decryptString(cache, "item"));
        assertTrue(cache.findMaxDecryptedLength("item").isPresent());
        assertEquals(2, cache.fetches.size());

        // Served from the cache again, now that it is under a key the ring holds.
        assertEquals("value", decryptString(cache, "item"));
        assertEquals(2, cache.fetches.size());
    }

    @Test
    void anEntryWhoseKeyHasLeftTheRing_IsFetchedAgain_Asynchronously() {
        var retiring = new RetiringRing(ring);
        var cache = create(retiring, SecretNameMatching.EXACT, null);
        cache.set("item", "value");
        assertEquals("value", decryptString(cache, "item"));

        retiring.rotateAndRetire(2);
        cache.set("item", "newer");

        var chars = new char[16];
        var written = Futures.await(cache.decryptAsync("item", chars));
        assertEquals("newer", new String(chars, 0, written));
        assertTrue(Futures.await(cache.findMaxDecryptedLengthAsync("item")).isPresent());
        assertEquals(1, cache.asyncFetches.size());
    }

    @Test
    void everyKeyOfASecretWhoseKeyHasLeftTheRing_IsReplacedByOneFetch() {
        var retiring = new RetiringRing(ring);
        var cache = create(retiring, SecretNameMatching.EXACT, null);
        cache.onFetch = (name, sink) -> setJson(sink, "{\"a\":\"1\",\"b\":\"2\"}");
        assertEquals("1", decryptString(cache, "s#a"));

        retiring.rotateAndRetire(2);

        assertEquals("2", decryptString(cache, "s#b"));
        assertEquals("1", decryptString(cache, "s#a"));
        assertEquals(2, cache.fetches.size());
    }

    @Test
    void whenTheReFetchFails_TheLookupFails_AndIsRetried() {
        var retiring = new RetiringRing(ring);
        var cache = create(retiring, SecretNameMatching.EXACT, null);
        cache.set("item", "value");
        assertEquals("value", decryptString(cache, "item"));
        retiring.rotateAndRetire(2);

        cache.onFetch = (name, sink) -> {
            throw new Unreachable("unreachable");
        };
        assertThrows(Unreachable.class, () -> cache.decrypt("item", new byte[16]));

        cache.onFetch = null;
        assertEquals("value", decryptString(cache, "item"));
    }

    @Test
    void whenTheReFetchFindsTheSecretGone_ItIsMissing() {
        var retiring = new RetiringRing(ring);
        var cache = create(retiring, SecretNameMatching.EXACT, null);
        cache.onFetch = (name, sink) -> setJson(sink, "{\"a\":\"1\"}");
        assertEquals("1", decryptString(cache, "s#a"));
        retiring.rotateAndRetire(2);

        cache.onFetch = (name, sink) -> {
        };
        assertEquals(0, cache.decrypt("s#a", new byte[16]));
        assertEquals(OptionalInt.empty(), cache.findMaxDecryptedLength("s"));
    }

    // --- Maximum age ----------------------------------------------------------------------------

    @Test
    void withoutAMaximumAge_AValueIsServedHoweverOldItIs() {
        var cache = create(null);
        cache.set("item", "value");
        assertEquals("value", decryptString(cache, "item"));

        advance(Duration.ofDays(3650));
        cache.set("item", "newer");

        assertEquals("value", decryptString(cache, "item"));
        assertEquals(1, cache.fetches.size());
    }

    @Test
    void pastTheMaximumAge_ASecretIsFetchedAgain_AndReplaced() {
        var cache = create(RemoteSecretCacheOptions.defaults().withMaxAge(Duration.ofMinutes(10)));
        cache.set("item", "value");
        assertEquals("value", decryptString(cache, "item"));

        cache.set("item", "rotated");
        advance(Duration.ofMinutes(10).minusNanos(1));
        assertEquals("value", decryptString(cache, "item"));
        assertEquals(1, cache.fetches.size());

        advance(Duration.ofNanos(1));
        assertEquals("rotated", decryptString(cache, "item"));
        assertEquals(2, cache.fetches.size());

        // The age is counted from the latest fetch.
        advance(Duration.ofMinutes(9));
        assertEquals("rotated", decryptString(cache, "item"));
        assertEquals(2, cache.fetches.size());
    }

    @Test
    void pastTheMaximumAge_AFailedFetch_FailsTheLookup_RatherThanServingTheOldValue() {
        var cache = create(RemoteSecretCacheOptions.defaults().withMaxAge(Duration.ofMinutes(10)));
        cache.set("item", "value");
        assertEquals("value", decryptString(cache, "item"));
        advance(Duration.ofMinutes(10));

        cache.onFetch = (name, sink) -> {
            throw new Unreachable("unreachable");
        };
        assertThrows(Unreachable.class, () -> cache.decrypt("item", new byte[16]));
        Futures.assertFailsWith(Unreachable.class, cache.decryptAsync("item", new byte[16]));
    }

    @Test
    void pastTheMaximumAge_ASecretDeletedFromTheStore_IsMissing_WithEveryKeyItHeld() {
        var cache = create(RemoteSecretCacheOptions.defaults().withMaxAge(Duration.ofMinutes(10)));
        cache.onFetch = (name, sink) -> setJson(sink, "{\"a\":\"1\",\"b\":\"2\"}");
        assertEquals("1", decryptString(cache, "s#a"));
        advance(Duration.ofMinutes(10));

        cache.onFetch = (name, sink) -> {
        };
        assertEquals(0, cache.decrypt("s#a", new byte[16]));
        assertEquals(0, cache.decrypt("s#b", new byte[16]));
        assertEquals(0, cache.decrypt("s", new byte[64]));
    }

    @Test
    void aReFetch_RemovesTheKeysTheSecretNoLongerHolds() {
        var cache = create(RemoteSecretCacheOptions.defaults().withMaxAge(Duration.ofMinutes(10)));
        cache.onFetch = (name, sink) -> setJson(sink, "{\"a\":\"1\",\"b\":\"2\"}");
        assertEquals("2", decryptString(cache, "s#b"));
        advance(Duration.ofMinutes(10));

        cache.onFetch = (name, sink) -> setJson(sink, "{\"a\":\"3\"}");
        assertEquals("3", decryptString(cache, "s#a"));
        assertEquals(0, cache.decrypt("s#b", new byte[16]));
    }

    // --- invalidate -----------------------------------------------------------------------------

    @Test
    void invalidate_ForgetsTheSecret_SoTheNextLookupFetchesItAgain() {
        var cache = create(null);
        cache.set("item", "value");
        assertEquals("value", decryptString(cache, "item"));
        cache.set("item", "rotated");

        assertTrue(cache.invalidate("item"));
        assertFalse(cache.invalidate("item"));

        assertEquals("rotated", decryptString(cache, "item"));
        assertEquals(2, cache.fetches.size());
    }

    @Test
    void invalidate_ByOneKey_ForgetsTheWholeSecret() {
        var cache = create(null);
        cache.onFetch = (name, sink) -> setJson(sink, "{\"a\":\"1\",\"b\":\"2\"}");
        assertEquals("1", decryptString(cache, "s#a"));

        assertTrue(cache.invalidate("s#b"));

        cache.onFetch = (name, sink) -> setJson(sink, "{\"a\":\"3\",\"b\":\"4\"}");
        assertEquals("3", decryptString(cache, "s#a"));
        assertEquals("4", decryptString(cache, "s#b"));
        assertEquals(2, cache.fetches.size());
    }

    @Test
    void invalidate_WhereNamesIgnoreCase_MatchesAnySpelling() {
        var cache = create(ring, SecretNameMatching.IGNORE_ASCII_CASE, null);
        cache.set("item", "value");
        assertEquals("value", decryptString(cache, "Item"));

        assertTrue(cache.invalidate("ITEM"));
        assertEquals("value", decryptString(cache, "item"));
        assertEquals(2, cache.fetches.size());
    }

    @Test
    void invalidate_ForgetsARememberedMiss() {
        var cache = create(null);
        assertEquals(0, cache.decrypt("later", new byte[16]));
        cache.set("later", "now here");

        assertFalse(cache.invalidate("later"));

        assertEquals("now here", decryptString(cache, "later"));
    }

    @Test
    void invalidate_OfANameTheStoreCantHold_IsFalse_AndANullNameThrows() {
        var cache = create(null);

        assertFalse(cache.invalidate("not:valid"));
        assertFalse(cache.invalidate("never-fetched"));
        assertThrows(NullPointerException.class, () -> cache.invalidate(null));
    }

    // --- Remembered misses ----------------------------------------------------------------------

    @Test
    void aKeyACachedSecretDoesntHold_IsRememberedMissing_ForTheMissRetention() {
        var cache = create(null);
        cache.onFetch = (name, sink) -> setJson(sink, "{\"a\":\"1\"}");
        assertEquals("1", decryptString(cache, "s#a"));

        assertEquals(0, cache.decrypt("s#b", new byte[16]));
        assertEquals(0, cache.decrypt("s#b", new byte[16]));
        assertEquals(OptionalInt.empty(), cache.findMaxDecryptedLength("s#b"));
        assertEquals(2, cache.fetches.size());

        advance(RemoteSecretCacheOptions.DEFAULT_MISS_RETENTION);
        assertEquals(0, cache.decrypt("s#b", new byte[16]));
        assertEquals(3, cache.fetches.size());
    }

    @Test
    void aRememberedMiss_IsForgotten_WhenAnotherLookupFetchesTheValue() {
        var cache = create(null);
        cache.onFetch = (name, sink) -> setJson(sink, "{\"a\":\"1\"}");
        assertEquals(0, cache.decrypt("s#b", new byte[16]));

        // A lookup of another missing key fetches the secret, which now holds b too.
        cache.onFetch = (name, sink) -> setJson(sink, "{\"a\":\"1\",\"b\":\"2\"}");
        assertEquals(0, cache.decrypt("s#c", new byte[16]));

        assertEquals("2", decryptString(cache, "s#b"));
    }

    @Test
    void withAZeroMissRetention_EveryMissFetches() {
        var cache = create(RemoteSecretCacheOptions.defaults().withMissRetention(Duration.ZERO));

        assertEquals(0, cache.decrypt("later", new byte[16]));
        assertEquals(0, cache.decrypt("later", new byte[16]));
        assertEquals(0, Futures.await(cache.decryptAsync("later", new byte[16])));
        assertEquals(3, cache.fetches.size());
        assertEquals(1, cache.asyncFetches.size());
    }

    @Test
    void aFailedFetch_IsNotRememberedAsAMiss() {
        var cache = create(null);
        cache.onFetch = (name, sink) -> {
            throw new Unreachable("unreachable");
        };
        assertThrows(Unreachable.class, () -> cache.decrypt("item", new byte[16]));

        cache.onFetch = null;
        cache.set("item", "value");
        assertEquals("value", decryptString(cache, "item"));
    }

    // --- Fetch timeout --------------------------------------------------------------------------

    @Test
    void aFetchPastTheTimeout_IsCancelled_AndFailsTheLookup_ThenTheNextLookupFetchesAgain() throws Exception {
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.EXACT, null,
                RemoteSecretCacheOptions.defaults().withFetchTimeout(Duration.ofMillis(100)));
        var interrupted = new CountDownLatch(1);
        var hang = new AtomicBoolean(true);
        cache.onFetch = (name, sink) -> {
            if (!hang.get()) {
                sink.setText("value");
                return;
            }
            try {
                new CountDownLatch(1).await();
            } catch (InterruptedException e) {
                interrupted.countDown();
                throw new Unreachable("interrupted");
            }
        };

        var failure = assertThrows(CompletionException.class, () -> cache.decrypt("item", new byte[16]));
        assertInstanceOf(TimeoutException.class, failure.getCause());
        assertTrue(interrupted.await(10, TimeUnit.SECONDS), "the fetch was not interrupted");

        hang.set(false);
        assertEquals("value", decryptString(cache, "item"));
    }

    @Test
    void aFetchPastTheTimeout_FailsEveryAsynchronousLookupWaitingOnIt_AndCachesNothing() {
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.EXACT, null,
                RemoteSecretCacheOptions.defaults().withFetchTimeout(Duration.ofMillis(100)));
        var fetch = new CompletableFuture<Void>();
        var sinks = new SecretValueSink[1];
        cache.onFetchAsync = (name, sink) -> {
            sinks[0] = sink;
            return fetch;
        };

        var first = cache.decryptAsync("item", new byte[16]);
        var second = cache.findMaxDecryptedLengthAsync("item");

        Futures.assertFailsWith(TimeoutException.class, first);
        Futures.assertFailsWith(TimeoutException.class, second);
        assertTrue(fetch.isCancelled());
        assertThrows(IllegalStateException.class, () -> sinks[0].setText("late"));
        assertEquals(1, cache.asyncFetches.size());
    }

    @Test
    void aFetchWithinTheTimeout_IsCached() {
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.EXACT, null,
                RemoteSecretCacheOptions.defaults().withFetchTimeout(Duration.ofSeconds(30)));
        cache.set("item", "value");

        assertEquals("value", decryptString(cache, "item"));
        assertEquals("value", decryptString(cache, "item"));
        assertEquals(1, cache.fetches.size());
    }

    // --- Options --------------------------------------------------------------------------------

    @Test
    void options_DefaultToNoMaximumAge_AFiveSecondMissRetention_AndNoTimeout() {
        var options = RemoteSecretCacheOptions.defaults();

        assertEquals(null, options.maxAge());
        assertEquals(Duration.ofSeconds(5), options.missRetention());
        assertEquals(null, options.fetchTimeout());
        assertEquals(options, create(null).options());
    }

    @Test
    void options_RejectValuesOutOfRange() {
        var options = RemoteSecretCacheOptions.defaults();

        assertThrows(IllegalArgumentException.class, () -> options.withMaxAge(Duration.ZERO));
        assertThrows(IllegalArgumentException.class, () -> options.withMaxAge(Duration.ofSeconds(-1)));
        assertThrows(NullPointerException.class, () -> options.withMissRetention(null));
        assertThrows(IllegalArgumentException.class, () -> options.withMissRetention(Duration.ofSeconds(-1)));
        assertThrows(IllegalArgumentException.class, () -> options.withMissRetention(RemoteSecretCacheOptions.MAX_MISS_RETENTION.plusNanos(1)));
        assertThrows(IllegalArgumentException.class, () -> options.withFetchTimeout(Duration.ZERO));
        assertEquals(Duration.ofDays(1), options.withMaxAge(Duration.ofDays(1)).maxAge());
        assertEquals(Duration.ofSeconds(2), options.withFetchTimeout(Duration.ofSeconds(2)).fetchTimeout());
    }
}
