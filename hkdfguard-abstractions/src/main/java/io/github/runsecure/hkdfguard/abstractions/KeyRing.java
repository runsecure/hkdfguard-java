package io.github.runsecure.hkdfguard.abstractions;

import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.function.IntConsumer;

/**
 * A set of data encryption keys tracked by version, one of which is current. Anything that
 * encrypts asks for the current key on every operation, so it follows rotation automatically;
 * anything that decrypts asks for the exact version the value was encrypted under, so values
 * encrypted before a rotation still decrypt.
 */
public interface KeyRing {
    /**
     * The version new values are encrypted under - the highest one registered.
     *
     * @throws IllegalStateException no key has been registered yet
     */
    int getCurrentVersion();

    /**
     * The current version together with its key, read atomically.
     *
     * @throws IllegalStateException no key has been registered yet
     */
    VersionedKey getCurrent();

    /**
     * The key registered for {@code version}.
     *
     * @throws NoSuchElementException no key is registered for this version
     */
    DataEncryptionKey get(int version);

    /** The key registered for {@code version}, without throwing on a miss. */
    Optional<DataEncryptionKey> find(int version);

    /**
     * Has the ring call {@code onRotated}, with the new current version, each time a version it adds
     * becomes current (a scheduled or early rotation, or an add above the current version), before
     * any version that one superseded can be retired. A cache uses it to re-encrypt what it holds
     * under the new key while the old key still decrypts.
     * <p>
     * The ring holds the callback weakly, so it never keeps its owner alive: keep a reference to
     * {@code onRotated} for as long as it should run. It runs on the thread that added the version,
     * and an exception from it is ignored. The default does nothing, for a ring that never retires a
     * key; a ring that retires keys should implement it, or a cache over it can't keep values past
     * their key's retirement.
     *
     * @param onRotated called with the version that became current
     * @throws NullPointerException onRotated is null (in an implementation that checks it)
     */
    default void addRotationCallback(IntConsumer onRotated) {
        // A ring that never retires a key has nothing to report.
    }
}
