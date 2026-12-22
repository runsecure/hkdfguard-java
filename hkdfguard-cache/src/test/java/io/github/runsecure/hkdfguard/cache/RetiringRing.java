package io.github.runsecure.hkdfguard.cache;

import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import io.github.runsecure.hkdfguard.abstractions.VersionedKey;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingImpl;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.IntConsumer;

/**
 * A real KeyRingImpl that a test can rotate and then retire a version of at once, as the ring's own
 * retention does after its interval and retention have run: a retired version is gone from
 * get/find, and get throws NoSuchElementException for it as KeyRingImpl does. The ring's own
 * retirement runs only on its schedule, so tests do it by hand here. Rotation callbacks are the
 * real ring's, run by {@link #rotate}; with {@code notifiesRotation} false, the ring stands in for
 * one that never reports rotation.
 */
final class RetiringRing implements KeyRing, AutoCloseable {
    private final KeyRingImpl ring = TestRings.ring();
    private final Set<Integer> retired = ConcurrentHashMap.newKeySet();
    private final boolean notifiesRotation;

    RetiringRing() {
        this(true);
    }

    RetiringRing(boolean notifiesRotation) {
        this.notifiesRotation = notifiesRotation;
    }

    /** Adds a fresh key as the next version, as a scheduled rotation does. */
    int rotate() {
        return rotate(TestRings.newKey());
    }

    /** Adds {@code key} as the next version. */
    int rotate(DataEncryptionKey key) {
        var version = ring.getCurrentVersion() + 1;
        ring.add(version, key);
        return version;
    }

    /** Retires every version below the current one, as retention does once it runs out. */
    void retireSuperseded() {
        for (var version = 1; version < ring.getCurrentVersion(); version++)
            retired.add(version);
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

    @Override
    public void addRotationCallback(IntConsumer onRotated) {
        if (notifiesRotation)
            ring.addRotationCallback(onRotated);
    }

    @Override
    public void close() {
        ring.close();
    }
}
