package io.github.runsecure.hkdfguard.integration.hashicorpvault;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.abstractions.DataProtector;
import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import io.github.runsecure.hkdfguard.abstractions.VersionedKey;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.InMemoryCryptoProvider;
import io.github.runsecure.hkdfguard.dataencryptionkey.DataEncryptionKeyImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.DataProtectors;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingImpl;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.IntConsumer;

/**
 * A real KeyRingImpl a test can rotate and then retire versions of at once, as the ring's own
 * retention does once it runs out: a retired version is gone from get/find. (The cache module's
 * tests have the same helper.) Its protectors read this ring, so they miss a retired version too.
 */
final class RetiringRing implements KeyRing, AutoCloseable {
    private final KeyRingImpl ring = TestRings.ring();
    private final Set<Integer> retired = ConcurrentHashMap.newKeySet();

    /** A real protector on this ring. */
    DataProtector createProtector(String purpose) {
        return DataProtectors.create(this, purpose, new DefaultFormatProviderImpl());
    }

    /** Adds a fresh key as the next version, as a scheduled rotation does. */
    int rotate() {
        var version = ring.getCurrentVersion() + 1;
        ring.add(version, new DataEncryptionKeyImpl(InMemoryCryptoProvider.create(AeadAlgorithm.AES_256_GCM)));
        return version;
    }

    /** Retires every version below the current one. */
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
        ring.addRotationCallback(onRotated);
    }

    @Override
    public void close() {
        ring.close();
    }
}
