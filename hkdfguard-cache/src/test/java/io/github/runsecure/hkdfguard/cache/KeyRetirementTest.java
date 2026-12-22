package io.github.runsecure.hkdfguard.cache;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import io.github.runsecure.hkdfguard.abstractions.ProtectedReadOnlyCache;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import java.lang.ref.WeakReference;
import java.nio.charset.StandardCharsets;
import java.util.NoSuchElementException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.slf4j.event.Level;

/**
 * Once the ring retires the key a cached value was encrypted under, the value can never be
 * decrypted again. A remote cache drops it and fetches the secret again (RemoteSecretCacheLifetimeTest
 * covers the rest of that); ProtectedCacheImpl re-encrypts its values when the ring rotates, before
 * the old key can retire; on a ring that doesn't report rotation, it still throws
 * NoSuchElementException.
 */
class KeyRetirementTest {
    private final RetiringRing ring = new RetiringRing();

    @AfterEach
    void closeRing() {
        ring.close();
    }

    private static String decryptString(ProtectedReadOnlyCache cache, String name) {
        var result = new char[256];
        return new String(result, 0, cache.decrypt(name, result));
    }

    private static String decryptStringAsync(ProtectedReadOnlyCache cache, String name) {
        var result = new char[256];
        return new String(result, 0, Futures.await(cache.decryptAsync(name, result)));
    }

    // --- Remote caches ---------------------------------------------------------------------------

    @Test
    void remoteCache_TheLengthOfAValueUnderARetiredKey_IsThatOfTheValueFetchedAgain() {
        var cache = new FakeRemoteSecretCache(ring, SecretNameMatching.EXACT);
        cache.set("item", "short");
        assertEquals("short", decryptString(cache, "item"));

        // Changed in the store: the cached value would otherwise be kept, but it can't be read now.
        cache.set("item", "x".repeat(200));
        ring.rotate();
        ring.retireSuperseded();

        assertTrue(cache.findMaxDecryptedLength("item").orElseThrow() >= 200);
        assertEquals("x".repeat(200), decryptString(cache, "item"));
        assertEquals(2, cache.fetches.size());
    }

    @Test
    void collection_ARemoteValueUnderARetiredKey_NoLongerFailsTheLookup() {
        var remote = new FakeRemoteSecretCache(ring, SecretNameMatching.EXACT);
        remote.set("item", "value");
        var collection = new ProtectedCacheCollectionImpl().add(remote);
        assertEquals("value", decryptString(collection, "item"));

        ring.rotate();
        ring.retireSuperseded();

        assertEquals("value", decryptString(collection, "item"));
        assertEquals("value", decryptStringAsync(collection, "item"));
    }

    @Test
    void collection_AProtectedCacheValueUnderARetiredKey_NoLongerFailsTheLookup_OrBlocksLaterSources() {
        var local = new ProtectedCacheImpl(ring);
        local.add("item", "value".toCharArray());
        var remote = new FakeRemoteSecretCache(ring, SecretNameMatching.EXACT);
        remote.set("other", "remote");
        var collection = new ProtectedCacheCollectionImpl().add(local).add(remote);

        ring.rotate();
        ring.retireSuperseded();

        assertEquals("value", decryptString(collection, "item"));
        assertEquals("remote", decryptString(collection, "other"));
    }

    // --- ProtectedCacheImpl ----------------------------------------------------------------------

    @Test
    void protectedCache_ValuesAreReEncryptedOnRotation_AndOutliveTheOldKey() {
        var cache = new ProtectedCacheImpl(ring);
        cache.add("chars", "value".toCharArray());
        cache.add("bytes", "other".getBytes(StandardCharsets.UTF_8));

        ring.rotate();
        ring.retireSuperseded();

        assertEquals("value", decryptString(cache, "chars"));
        var result = new byte[16];
        assertEquals("other", new String(result, 0, cache.decrypt("bytes", result), StandardCharsets.UTF_8));
        assertEquals("value", decryptStringAsync(cache, "chars"));
    }

    @Test
    void protectedCache_AValueThatCantBeReEncrypted_IsLogged_KeepsItsOldKey_AndDoesntFailTheRotation() {
        var logger = new RecordingLogger();
        var cache = new ProtectedCacheImpl(ring, logger);
        cache.add("item", "value".toCharArray());

        // The new key refuses to encrypt, so the re-encryption fails; the add still succeeds.
        assertEquals(2, ring.rotate(new RefusingKey()));

        var failures = logger.entries().stream().filter(entry -> entry.message().contains(SpanNames.Cache.RE_ENCRYPT)).toList();
        assertEquals(1, failures.size());
        assertEquals(Level.ERROR, failures.getFirst().level());
        // Still under version 1, which the ring holds until it retires.
        assertEquals("value", decryptString(cache, "item"));
    }

    /** A key that refuses every encryption, as one past its limit would. */
    private static final class RefusingKey implements DataEncryptionKey {
        @Override
        public AeadAlgorithm getAlgorithm() {
            return AeadAlgorithm.AES_256_GCM;
        }

        @Override
        public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
            throw new CryptographicException("This key encrypts nothing.");
        }

        @Override
        public int getValueBufferLength(int plaintextLength) {
            return AeadValue.getLength(plaintextLength);
        }

        @Override
        public int decrypt(byte[] value, byte[] aad, byte[] result) {
            throw new CryptographicException("This key decrypts nothing.");
        }
    }

    @Test
    void protectedCache_SurvivesManyRotations() {
        var cache = new ProtectedCacheImpl(ring);
        cache.add("item", "value".toCharArray());

        for (var i = 0; i < 5; i++) {
            ring.rotate();
            ring.retireSuperseded();
        }

        assertEquals("value", decryptString(cache, "item"));
    }

    @Test
    void protectedCache_AValueUpdatedAfterTheRotation_IsKept() {
        var cache = new ProtectedCacheImpl(ring);
        cache.add("item", "first".toCharArray());

        ring.rotate();
        cache.addOrUpdate("item", "second".toCharArray());
        ring.rotate();
        ring.retireSuperseded();

        assertEquals("second", decryptString(cache, "item"));
    }

    @Test
    void protectedCache_OnARingThatDoesNotReportRotation_AValueUnderARetiredKey_StillThrowsNoSuchElement() {
        // Nothing tells the cache to re-encrypt, and it holds only what the application added, so
        // there is nowhere to get the value again.
        try (var silent = new RetiringRing(false)) {
            var cache = new ProtectedCacheImpl(silent);
            cache.add("item", "value".toCharArray());

            silent.rotate();
            silent.retireSuperseded();

            assertThrows(NoSuchElementException.class, () -> decryptString(cache, "item"));
        }
    }

    @Test
    void protectedCache_OverTheDefaultRing_IsBuiltAsBefore() {
        // A KeyRing that doesn't implement addRotationCallback gets the default, which does nothing.
        KeyRing plain = new KeyRing() {
            @Override
            public int getCurrentVersion() {
                return ring.getCurrentVersion();
            }

            @Override
            public io.github.runsecure.hkdfguard.abstractions.VersionedKey getCurrent() {
                return ring.getCurrent();
            }

            @Override
            public DataEncryptionKey get(int version) {
                return ring.get(version);
            }

            @Override
            public java.util.Optional<DataEncryptionKey> find(int version) {
                return ring.find(version);
            }
        };

        var cache = assertDoesNotThrow(() -> new ProtectedCacheImpl(plain));
        cache.add("item", "value".toCharArray());
        assertEquals("value", decryptString(cache, "item"));
    }

    @Test
    void protectedCache_IsNotKeptAliveByTheRing() throws InterruptedException {
        var reference = addCache(ring);

        for (var i = 0; i < 50 && reference.get() != null; i++) {
            System.gc();
            Thread.sleep(10);
        }

        assertNull(reference.get());
        assertDoesNotThrow(() -> { ring.rotate(); }); // a callback whose cache is gone is dropped, not run
    }

    // Its own method, so no local in the test keeps the cache reachable.
    private static WeakReference<ProtectedCacheImpl> addCache(KeyRing ring) {
        var cache = new ProtectedCacheImpl(ring);
        cache.add("item", "value".toCharArray());
        return new WeakReference<>(cache);
    }
}
