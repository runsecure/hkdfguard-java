package io.github.runsecure.hkdfguard.dataencryptionkey;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory;
import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatProvider;
import io.github.runsecure.hkdfguard.abstractions.EphemeralKeyStorage;
import io.github.runsecure.hkdfguard.abstractions.ServiceNames;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.ExecutionException;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Builds a {@link KeyRingImpl} from key files and/or ephemeral keys, suitable for creating once at
 * startup and sharing. Build asks the {@link CryptoProviderFactory} for one provider per key file -
 * {@link CryptoProviderFactory#openKeyFileAsync}, with the service name and the file's full path -
 * and one per ephemeral version: {@link CryptoProviderFactory#createEphemeral}, or
 * {@link CryptoProviderFactory#createNativeEphemeralAsync} with the service name when
 * {@link #withEphemeralKeyStorage} is {@link EphemeralKeyStorage#NATIVE}. Java never reads a key
 * file: each path is made absolute and normalized as a string, and only the native library opens
 * it. Every provider is wrapped in a {@link DataEncryptionKeyImpl} owned by the ring.
 * <p>
 * Each key has one algorithm, resolved at build and never changed: the one given with the key, or
 * the ring's default ({@link #withAlgorithm}, AES-256-GCM unless set).
 * <p>
 * Key files are rotated by deployment, not here: each release brings its own freshly generated key
 * files. Ephemeral keys are rotated here: a ring with any ephemeral key adds a fresh one as its new
 * current version every {@link #getEphemeralKeyRotationInterval()} (24 hours unless configured
 * otherwise), and early, whenever the current ephemeral key can no longer encrypt. Rotation adds at
 * the current version + 1, so a ring that rotates must have its highest ephemeral version above
 * every key file - otherwise the first rotation would supersede the key file and new values would
 * be encrypted under a key that does not survive a restart; build refuses that layout unless
 * rotation is turned off with {@link #withoutEphemeralKeyRotation()}.
 */
public final class KeyRingBuilder {
    /** How often a ring with ephemeral keys adds a fresh one as its current version, unless configured otherwise. */
    public static final Duration DEFAULT_EPHEMERAL_KEY_ROTATION_INTERVAL = Duration.ofHours(24);

    /**
     * Shortest rotation interval {@link #withEphemeralKeyRotation} accepts. Every rotation creates a key,
     * through the KEK when ephemeral keys are native, so rotating faster than this buys no security
     * and only loads the KMS.
     */
    public static final Duration MIN_EPHEMERAL_KEY_ROTATION_INTERVAL = Duration.ofHours(1);

    /** Longest rotation interval {@link #withEphemeralKeyRotation} accepts - about 49.7 days, as on every port. */
    public static final Duration MAX_EPHEMERAL_KEY_ROTATION_INTERVAL = Duration.ofMillis(0xFFFFFFFFL - 1);

    /**
     * How long a superseded ephemeral key stays in the ring for decryption, unless configured
     * otherwise: values encrypted under it remain readable for at least this long after a rotation
     * replaced it, then it is closed (zeroing its DEK) and removed.
     */
    public static final Duration DEFAULT_EPHEMERAL_KEY_RETENTION = Duration.ofHours(24);

    /** Shortest retention {@link #withEphemeralKeyRetention} accepts. */
    public static final Duration MIN_EPHEMERAL_KEY_RETENTION = Duration.ofMinutes(1);

    private record KeyFile(String path, AeadAlgorithm algorithm) {
    }

    private record EphemeralKey(int version, AeadAlgorithm algorithm) {
    }

    private final TreeMap<Integer, KeyFile> keyFiles = new TreeMap<>();
    private final List<EphemeralKey> ephemeralKeys = new ArrayList<>();
    private CryptoProviderFactory cryptoProviderFactory;
    private EncryptedFormatProvider formatProvider = new DefaultFormatProviderImpl();
    private Logger logger;
    private String serviceName;
    private AeadAlgorithm algorithm = AeadAlgorithm.AES_256_GCM;
    private EphemeralKeyStorage ephemeralKeyStorage = EphemeralKeyStorage.MANAGED;
    private Duration ephemeralKeyRotationInterval = DEFAULT_EPHEMERAL_KEY_ROTATION_INTERVAL;
    private Duration ephemeralKeyRetention = DEFAULT_EPHEMERAL_KEY_RETENTION;

    /** A builder with nothing registered yet, and every default in place. */
    public KeyRingBuilder() {
    }

    /** The service name identifying this ring's KEK to the native library, if one was given. */
    public String getServiceName() {
        return serviceName;
    }

    /** The algorithm of every key registered without one, and of none other. Defaults to AES-256-GCM. */
    public AeadAlgorithm getAlgorithm() {
        return algorithm;
    }

    /** Where ephemeral keys' DEKs live. Defaults to {@link EphemeralKeyStorage#MANAGED}. */
    public EphemeralKeyStorage getEphemeralKeyStorage() {
        return ephemeralKeyStorage;
    }

    /**
     * How often the built ring adds a fresh ephemeral key as its new current version. Defaults to
     * {@link #DEFAULT_EPHEMERAL_KEY_ROTATION_INTERVAL}; null only after
     * {@link #withoutEphemeralKeyRotation()}. Applies only to a ring with at least one ephemeral key.
     */
    public Duration getEphemeralKeyRotationInterval() {
        return ephemeralKeyRotationInterval;
    }

    /**
     * How long a superseded ephemeral key stays registered for decryption after a rotation replaces
     * it. Defaults to {@link #DEFAULT_EPHEMERAL_KEY_RETENTION}.
     */
    public Duration getEphemeralKeyRetention() {
        return ephemeralKeyRetention;
    }

    /**
     * The ring's default algorithm: every key file and ephemeral key registered without its own
     * algorithm uses it. AES-256-GCM unless set. Every value under a version is encrypted and
     * decrypted with that version's algorithm.
     */
    public KeyRingBuilder withAlgorithm(AeadAlgorithm algorithm) {
        this.algorithm = Objects.requireNonNull(algorithm, "algorithm");
        return this;
    }

    /**
     * Where ephemeral keys' DEKs live: {@link EphemeralKeyStorage#MANAGED} (the default) in this
     * process's memory, or {@link EphemeralKeyStorage#NATIVE} inside the native library, which needs
     * a service name and a factory with a native library.
     */
    public KeyRingBuilder withEphemeralKeyStorage(EphemeralKeyStorage storage) {
        this.ephemeralKeyStorage = Objects.requireNonNull(storage, "storage");
        return this;
    }

    /**
     * Sets how often the built ring rotates its ephemeral encryption key: each interval it generates
     * a fresh ephemeral key and adds it at the current version + 1, so every later encrypt uses it.
     *
     * @throws IllegalArgumentException interval is outside {@link #MIN_EPHEMERAL_KEY_ROTATION_INTERVAL}
     *                                  to {@link #MAX_EPHEMERAL_KEY_ROTATION_INTERVAL}
     */
    public KeyRingBuilder withEphemeralKeyRotation(Duration interval) {
        Objects.requireNonNull(interval, "interval");
        if (interval.compareTo(MIN_EPHEMERAL_KEY_ROTATION_INTERVAL) < 0 || interval.compareTo(MAX_EPHEMERAL_KEY_ROTATION_INTERVAL) > 0)
            throw new IllegalArgumentException("The ephemeral key rotation interval must be between " + MIN_EPHEMERAL_KEY_ROTATION_INTERVAL
                    + " and " + MAX_EPHEMERAL_KEY_ROTATION_INTERVAL + "; it is " + interval + ".");

        ephemeralKeyRotationInterval = interval;
        return this;
    }

    /**
     * Turns scheduled ephemeral key rotation off: the ephemeral key built at startup stays current
     * until the process restarts. A later {@link #withEphemeralKeyRotation} call replaces this.
     */
    public KeyRingBuilder withoutEphemeralKeyRotation() {
        ephemeralKeyRotationInterval = null;
        return this;
    }

    /** Tests only: any positive interval, so rotation can be observed in milliseconds. */
    KeyRingBuilder withEphemeralKeyRotationForTesting(Duration interval) {
        ephemeralKeyRotationInterval = interval;
        return this;
    }

    /**
     * Sets how long a superseded ephemeral key stays registered for decryption after a rotation
     * replaces it. Once that long has passed - checked at the next rotation - the key is closed,
     * zeroing its DEK, and removed. Keys read from key files are never retired.
     *
     * @throws IllegalArgumentException retention is below {@link #MIN_EPHEMERAL_KEY_RETENTION}
     */
    public KeyRingBuilder withEphemeralKeyRetention(Duration retention) {
        Objects.requireNonNull(retention, "retention");
        if (retention.compareTo(MIN_EPHEMERAL_KEY_RETENTION) < 0)
            throw new IllegalArgumentException("The ephemeral key retention must be at least " + MIN_EPHEMERAL_KEY_RETENTION + "; it is " + retention + ".");

        ephemeralKeyRetention = retention;
        return this;
    }

    /** Tests only: any positive retention, so retirement can be observed in milliseconds. */
    KeyRingBuilder withEphemeralKeyRetentionForTesting(Duration retention) {
        ephemeralKeyRetention = retention;
        return this;
    }

    /**
     * Receives an info entry for every ephemeral key rotation and retirement and an error for every
     * failed one; null (the default) for {@link KeyRingImpl}'s own SLF4J logger.
     */
    public KeyRingBuilder withLogger(Logger logger) {
        this.logger = logger;
        return this;
    }

    /**
     * The service name identifying this ring's KEK to the native library: 1-128 ASCII letters,
     * digits or '.', not starting with '.' and without "..". Required with key files or native
     * ephemeral keys.
     *
     * @throws NullPointerException     serviceName is null
     * @throws IllegalArgumentException serviceName breaks a {@link ServiceNames} rule
     */
    public KeyRingBuilder withServiceName(String serviceName) {
        ServiceNames.requireValid(serviceName, "serviceName");
        this.serviceName = serviceName;
        return this;
    }

    /**
     * The factory build uses to create each key's provider - required. A managed factory makes
     * ephemeral keys only; key files and native ephemeral keys need a native one.
     */
    public KeyRingBuilder withCryptoProviderFactory(CryptoProviderFactory cryptoProviderFactory) {
        this.cryptoProviderFactory = cryptoProviderFactory;
        return this;
    }

    /** Overrides the format provider the built ring uses for its protectors. Defaults to {@link DefaultFormatProviderImpl}. */
    public KeyRingBuilder withFormatProvider(EncryptedFormatProvider formatProvider) {
        this.formatProvider = Objects.requireNonNull(formatProvider, "formatProvider");
        return this;
    }

    /**
     * Registers a version whose DEK the native library opens from {@code path} when build runs,
     * with the ring's default algorithm. The highest version registered across every
     * withKeyFile/withEphemeralKey call becomes the built ring's current version.
     *
     * @throws IllegalArgumentException a key file is already registered for this version
     */
    public KeyRingBuilder withKeyFile(int version, String path) {
        return withKeyFile(version, path, null);
    }

    /**
     * {@link #withKeyFile(int, String)} with the key's own algorithm; null takes the ring's
     * default. The path is made absolute and normalized as a string at build, and handed to the
     * factory; Java never reads the file.
     *
     * @throws IllegalArgumentException a key file is already registered for this version
     */
    public KeyRingBuilder withKeyFile(int version, String path, AeadAlgorithm algorithm) {
        Objects.requireNonNull(path, "path");
        if (keyFiles.putIfAbsent(version, new KeyFile(path, algorithm)) != null)
            throw new IllegalArgumentException("A key file is already registered for version " + version + ".");
        return this;
    }

    /** {@link #withKeyFile(int, String)} for a {@link Path}. */
    public KeyRingBuilder withKeyFile(int version, Path path) {
        return withKeyFile(version, Objects.requireNonNull(path, "path").toString(), null);
    }

    /** {@link #withKeyFile(int, String, AeadAlgorithm)} for a {@link Path}. */
    public KeyRingBuilder withKeyFile(int version, Path path, AeadAlgorithm algorithm) {
        return withKeyFile(version, Objects.requireNonNull(path, "path").toString(), algorithm);
    }

    /**
     * Registers a version whose DEK is generated fresh at build time and never written to or read
     * from disk - it lives only as long as the built ring - with the ring's default algorithm.
     * Unless rotation is turned off, the highest ephemeral version must be above every key file's
     * version, so rotation never replaces a key file as the current version.
     */
    public KeyRingBuilder withEphemeralKey(int version) {
        return withEphemeralKey(version, null);
    }

    /**
     * {@link #withEphemeralKey(int)} with the key's own algorithm; null takes the ring's default. A
     * rotation that replaces this version keeps it.
     */
    public KeyRingBuilder withEphemeralKey(int version, AeadAlgorithm algorithm) {
        ephemeralKeys.add(new EphemeralKey(version, algorithm));
        return this;
    }

    /**
     * Opens each registered key file and mints each registered ephemeral key through the factory,
     * and returns a populated ring - on a background thread, so the caller never blocks on the
     * native library. If anything fails partway (a key file that won't open, a duplicate version),
     * every provider created so far is closed and the future fails with the cause; a factory that
     * can't make what was asked for fails it with {@link UnsupportedOperationException}.
     *
     * @throws IllegalStateException no crypto provider factory, or no key files/ephemeral keys were
     *                               configured; a key file or native ephemeral key is registered
     *                               without a service name; one key file is registered at two
     *                               versions; or ephemeral key rotation is on and a key file's
     *                               version is above every ephemeral version
     */
    public CompletableFuture<KeyRingImpl> buildAsync() {
        if (cryptoProviderFactory == null)
            throw new IllegalStateException("A crypto provider factory is required - call withCryptoProviderFactory first.");
        if (keyFiles.isEmpty() && ephemeralKeys.isEmpty())
            throw new IllegalStateException("At least one key file or ephemeral key is required - call withKeyFile or withEphemeralKey first.");
        if (!keyFiles.isEmpty() && serviceName == null)
            throw new IllegalStateException("A service name is required with key files - call withServiceName first.");
        if (ephemeralKeyStorage == EphemeralKeyStorage.NATIVE && !ephemeralKeys.isEmpty() && serviceName == null)
            throw new IllegalStateException("A service name is required with native ephemeral keys - call withServiceName first.");

        // Made absolute and normalized on the string alone; nothing else is done with the path. One
        // DEK under two version numbers would be one key counted twice, so the same file at two
        // versions is refused. This catches a configuration mistake, by the full path as given: it
        // can't see that a hard link, a copy, or another case names the same DEK, since only the
        // native library looks at key files. Symbolic links the native library refuses.
        var resolvedKeyFiles = new TreeMap<Integer, KeyFile>();
        var versionsByPath = new HashMap<String, Integer>();
        for (var entry : keyFiles.entrySet()) {
            var fullPath = Path.of(entry.getValue().path()).toAbsolutePath().normalize().toString();
            var other = versionsByPath.putIfAbsent(fullPath, entry.getKey());
            if (other != null)
                throw new IllegalStateException("Key file '" + fullPath + "' is registered at versions " + other + " and " + entry.getKey()
                        + "; each key file holds one DEK and belongs at one version.");
            var keyAlgorithm = entry.getValue().algorithm();
            resolvedKeyFiles.put(entry.getKey(), new KeyFile(fullPath, keyAlgorithm != null ? keyAlgorithm : algorithm));
        }

        // Each rotation adds its key at the current version + 1: above a key file, it would make an
        // in-memory key current and every later encrypt would be lost on restart.
        if (!ephemeralKeys.isEmpty() && ephemeralKeyRotationInterval != null && !keyFiles.isEmpty()) {
            int highestKeyFile = keyFiles.lastKey();
            int highestEphemeral = ephemeralKeys.stream().mapToInt(EphemeralKey::version).max().getAsInt();
            if (highestKeyFile > highestEphemeral)
                throw new IllegalStateException("Key file version " + highestKeyFile + " is above every ephemeral version, so the first scheduled "
                        + "rotation would replace it as the current version and new values would be encrypted under a key that does not survive "
                        + "a restart. Register the ephemeral key at a version above every key file, or call withoutEphemeralKeyRotation().");
        }

        var resolvedEphemeralKeys = new ArrayList<EphemeralKey>(ephemeralKeys.size());
        for (var key : ephemeralKeys)
            resolvedEphemeralKeys.add(new EphemeralKey(key.version(), key.algorithm() != null ? key.algorithm() : algorithm));

        // A snapshot: changing the builder afterwards doesn't change a build in progress.
        var plan = new Plan(Map.copyOf(resolvedKeyFiles), List.copyOf(resolvedEphemeralKeys), cryptoProviderFactory, formatProvider,
                logger != null ? logger : LoggerFactory.getLogger(KeyRingImpl.class), serviceName, ephemeralKeyStorage,
                ephemeralKeyRotationInterval, ephemeralKeyRetention);

        var result = new CompletableFuture<KeyRingImpl>();
        // A platform thread: the build may call the native library, which blocks in native code -
        // that pins a virtual thread's carrier.
        Thread.ofPlatform().daemon().name("hkdfguard-key-ring-build").start(() -> {
            try {
                result.complete(plan.build());
            } catch (Throwable t) {
                result.completeExceptionally(t);
            }
        });
        return result;
    }

    private record Plan(Map<Integer, KeyFile> keyFiles, List<EphemeralKey> ephemeralKeys, CryptoProviderFactory factory,
                        EncryptedFormatProvider formatProvider, Logger logger, String serviceName, EphemeralKeyStorage storage,
                        Duration rotationInterval, Duration retention) {

        KeyRingImpl build() throws Exception {
            var ring = new KeyRingImpl(formatProvider);
            try {
                for (var keyFile : new TreeMap<>(keyFiles).entrySet()) {
                    var provider = await(factory.openKeyFileAsync(serviceName, keyFile.getValue().path(), keyFile.getValue().algorithm()));
                    addOwned(ring, keyFile.getKey(), provider);
                }

                if (!ephemeralKeys.isEmpty()) {
                    // Each rotation, scheduled or early, creates its key exactly as an ephemeral
                    // version below is created, with the algorithm of the version it replaces.
                    Function<AeadAlgorithm, CompletableFuture<DataEncryptionKey>> createKey = keyAlgorithm -> createEphemeral(keyAlgorithm)
                            .thenApply(provider -> (DataEncryptionKey) new DataEncryptionKeyImpl(provider));
                    ring.configureEphemeralKeyCreation(createKey, logger);

                    for (var ephemeral : ephemeralKeys) {
                        var provider = await(createEphemeral(ephemeral.algorithm()));
                        var key = addOwned(ring, ephemeral.version(), provider);
                        ring.trackEphemeralKey(ephemeral.version(), key);
                    }

                    ring.configureEphemeralKeyRetention(retention, ephemeralKeys.stream().map(EphemeralKey::version).toList());
                    if (rotationInterval != null)
                        ring.startEphemeralKeyRotation(rotationInterval);
                }

                return ring;
            } catch (Exception | Error e) {
                // Errors too (an OutOfMemoryError, a LinkageError from a provider): the keys
                // already added are released either way.
                try {
                    ring.close();
                } catch (RuntimeException | Error closing) {
                    e.addSuppressed(closing);
                }
                throw e;
            }
        }

        private CompletableFuture<CryptoProvider> createEphemeral(AeadAlgorithm keyAlgorithm) {
            if (storage == EphemeralKeyStorage.NATIVE)
                return factory.createNativeEphemeralAsync(serviceName, keyAlgorithm);
            try {
                return CompletableFuture.completedFuture(factory.createEphemeral(keyAlgorithm));
            } catch (RuntimeException e) {
                return CompletableFuture.failedFuture(e);
            }
        }

        private static <T> T await(CompletableFuture<T> future) throws Exception {
            try {
                return future.get();
            } catch (ExecutionException e) {
                throw e.getCause() instanceof Exception cause ? cause : e;
            } catch (CompletionException e) {
                throw e.getCause() instanceof Exception cause ? cause : e;
            }
        }

        private static DataEncryptionKeyImpl addOwned(KeyRingImpl ring, int version, CryptoProvider provider) {
            var key = new DataEncryptionKeyImpl(provider);
            try {
                ring.add(version, key);
                return key;
            } catch (RuntimeException e) {
                key.close();
                throw e;
            }
        }
    }
}
