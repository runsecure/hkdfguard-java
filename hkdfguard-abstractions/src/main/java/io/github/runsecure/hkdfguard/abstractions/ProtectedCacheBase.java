package io.github.runsecure.hkdfguard.abstractions;

import io.github.runsecure.hkdfguard.diagnostics.AttributeNames;
import io.github.runsecure.hkdfguard.diagnostics.CacheMetrics;
import io.github.runsecure.hkdfguard.diagnostics.ComponentTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.ToIntFunction;

/**
 * Shared {@link ProtectedReadOnlyCache} plumbing for every cache in this library: a
 * {@link KeyRing} to encrypt and decrypt through, a concurrent map of encrypted entries keyed by
 * name, and the encrypt/decrypt/telemetry logic every concrete cache needs. decrypt and
 * findMaxDecryptedLength fall back to {@link #tryPopulate} on a miss before giving up - the default
 * implementation here returns false (nothing to pull from), but a subclass backed by an external
 * source (e.g. a remote secret store) overrides it to fetch the plaintext value and encrypt it in
 * on demand, so nothing here ever holds plaintext beyond the duration of a single call.
 * decryptAsync and findMaxDecryptedLengthAsync fall back to {@link #tryPopulateAsync} instead,
 * which calls tryPopulate unless it is overridden too.
 * <p>
 * <b>Keys come from the ring, so the cache follows rotation.</b> Every value is encrypted under the
 * ring's current key at the moment it is stored, and its entry records that key's version. Decrypt
 * uses exactly that version, so values stored before a rotation still decrypt while new values use
 * the new key. The cache never owns or closes keys; the ring does.
 * <p>
 * <b>An entry under a retired key.</b> Once the ring retires a version (a superseded ephemeral key
 * whose retention has run out), an entry encrypted under it can never be decrypted again, and
 * decrypt fails with {@link NoSuchElementException}. A cache that can get the value again - one that
 * fetches or derives it in {@link #tryPopulate} - treats such an entry as stale (see
 * {@link #isStale} and {@link #isKeyVersionRegistered}), so the lookup populates it again. A cache
 * that can't - one holding only what the application added - re-encrypts its entries when the ring
 * rotates, before the old key can retire (see {@link #reEncryptUnderCurrentKey}).
 * <p>
 * <b>Every entry is bound to its name.</b> Each value is encrypted with Additional Authenticated
 * Data derived from the name it is stored under (see {@link #aadFor}), and decrypted with the AAD
 * of the name it is looked up by. A ciphertext that ends up under any other name fails
 * authentication rather than decrypting as that name's value.
 * <p>
 * Names are matched ignoring ASCII case only (see {@link #canonicalName}): "Item" and "ITEM" are
 * one entry, but "café" and "CAFÉ" are two. The AAD follows exactly the same rule, so every
 * spelling that reaches an entry also authenticates against it - the same case rule
 * {@link ProtectedConfigurationPurpose} uses.
 * <p>
 * <b>Telemetry.</b> Each decrypt is a {@link SpanNames.Cache#DECRYPT} span, counted once in
 * {@link CacheMetrics#operations()} as "success", "not_found" or "error" (see
 * {@link #countsDecrypts}). A stored entry that couldn't be decrypted is also reported to
 * {@link #onDecryptFailed}, for a cache with a logger to log.
 */
public abstract class ProtectedCacheBase implements ProtectedReadOnlyCache {
    /** The prefix of every cache entry's AAD, keeping it distinct from any other purpose. */
    public static final String AAD_PREFIX = "HkdfGuard.Cache:";

    private static final AttributeKey<String> NAME = AttributeKey.stringKey(AttributeNames.NAME);
    private static final AttributeKey<String> OPERATION_NAME = AttributeKey.stringKey(AttributeNames.OPERATION_NAME);
    private static final AttributeKey<String> RESULT = AttributeKey.stringKey(AttributeNames.RESULT);

    private final KeyRing keyRing;

    // Keyed by canonicalName, so lookups match exactly the names whose AAD they produce.
    private final ConcurrentHashMap<String, KeyTrackingValue> data = new ConcurrentHashMap<>();

    protected ProtectedCacheBase(KeyRing keyRing) {
        this.keyRing = Objects.requireNonNull(keyRing, "keyRing");
    }

    /**
     * The Additional Authenticated Data a value stored under {@code name} is bound to: the UTF-8
     * bytes of {@link #AAD_PREFIX} + name, with ASCII a-z upper-cased.
     *
     * @throws NullPointerException     name is null
     * @throws IllegalArgumentException name is not valid UTF-16 (an unpaired surrogate)
     */
    public static byte[] aadFor(String name) {
        Objects.requireNonNull(name, "name");
        var nameBytes = Utf8Utility.encodeStrict(name);
        var prefix = AAD_PREFIX.getBytes(StandardCharsets.US_ASCII);

        var aad = new byte[prefix.length + nameBytes.length];
        System.arraycopy(prefix, 0, aad, 0, prefix.length);
        // Upper-casing at the byte level is exact: in UTF-8, bytes 0x61-0x7A only ever encode
        // those ASCII letters.
        for (var i = 0; i < nameBytes.length; i++) {
            var b = nameBytes[i];
            aad[prefix.length + i] = b >= 'a' && b <= 'z' ? (byte) (b - ('a' - 'A')) : b;
        }
        return aad;
    }

    /**
     * How names are matched: two names are the same entry exactly when their canonical names are
     * equal - ASCII a-z upper-cased, every other character compared as-is.
     *
     * @throws NullPointerException name is null
     */
    protected static String canonicalName(String name) {
        Objects.requireNonNull(name, "name");
        for (var i = 0; i < name.length(); i++) {
            var c = name.charAt(i);
            if (c >= 'a' && c <= 'z') {
                var chars = name.toCharArray();
                for (var j = i; j < chars.length; j++)
                    if (chars[j] >= 'a' && chars[j] <= 'z')
                        chars[j] = (char) (chars[j] - ('a' - 'A'));
                return new String(chars);
            }
        }
        return name;
    }

    /**
     * Called when name isn't already stored, before decrypt/findMaxDecryptedLength give up. The
     * default implementation does nothing - override to pull a value in from an external source and
     * store it (via {@link #encrypt}/{@link #encryptChars} for this same name, then
     * {@link #putEntry}) before returning true.
     *
     * @return true if name was populated as a result of this call
     */
    protected boolean tryPopulate(String name) {
        return false;
    }

    /**
     * {@link #tryPopulate} for decryptAsync/findMaxDecryptedLengthAsync: override it too, to do the
     * same without blocking. The default implementation calls tryPopulate. Cancelling a lookup
     * cancels the future this returned.
     *
     * @return completes with true if name was populated as a result of this call
     */
    protected CompletableFuture<Boolean> tryPopulateAsync(String name) {
        try {
            return CompletableFuture.completedFuture(tryPopulate(name));
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }
    }

    /**
     * Whether the entry stored under name should be populated again before it is used: decrypt and
     * findMaxDecryptedLength then call {@link #tryPopulate} (or {@link #tryPopulateAsync}) as they
     * do for a name that isn't stored, and use whatever is stored afterwards. If that call returns
     * false the name is reported missing, so an override that returns true must also replace or
     * remove the entry when it populates. The default implementation returns false: an entry is
     * used for as long as it is stored.
     */
    protected boolean isStale(String name, KeyTrackingValue entry) {
        return false;
    }

    /**
     * Called when a stored entry couldn't be decrypted - an authentication failure, a key version the
     * ring no longer holds, a result too small - before decrypt throws {@code failure}. A failure to
     * populate a missing name isn't reported here: whatever populates reports its own. The default
     * implementation does nothing; a cache with a logger overrides it to log the failure.
     */
    protected void onDecryptFailed(Throwable failure) {
    }

    /**
     * Whether decrypts are counted in {@link CacheMetrics#operations()}: true, unless overridden by a
     * cache that is another's private store, whose lookups aren't the application's.
     */
    protected boolean countsDecrypts() {
        return true;
    }

    private void recordDecrypt(String result) {
        if (countsDecrypts())
            CacheMetrics.operations().add(1, Attributes.of(OPERATION_NAME, SpanNames.Cache.DECRYPT, RESULT, result));
    }

    /** Stores an entry from {@link #encrypt}/{@link #encryptChars} for this same name, replacing any. */
    protected final void putEntry(String name, KeyTrackingValue entry) {
        data.put(canonicalName(name), Objects.requireNonNull(entry, "entry"));
    }

    /**
     * Stores an entry from {@link #encrypt}/{@link #encryptChars} for this same name, unless one is
     * already stored.
     *
     * @return true if it was stored
     */
    protected final boolean putEntryIfAbsent(String name, KeyTrackingValue entry) {
        return data.putIfAbsent(canonicalName(name), Objects.requireNonNull(entry, "entry")) == null;
    }

    /** The entry stored under name, or null - without falling back to {@link #tryPopulate}. */
    protected final KeyTrackingValue getEntry(String name) {
        return data.get(canonicalName(name));
    }

    /** Removes the entry stored under name; true if there was one. */
    protected final boolean removeEntry(String name) {
        return data.remove(canonicalName(name)) != null;
    }

    /**
     * Removes the entry stored under name only if it is still {@code entry}, so a replacement stored
     * meanwhile is kept; true if it was removed.
     */
    protected final boolean removeEntry(String name, KeyTrackingValue entry) {
        return data.remove(canonicalName(name), entry);
    }

    /**
     * Whether the ring still holds {@code version}. Once the ring retires a version (a superseded
     * ephemeral key whose retention has run out), an entry encrypted under it can never be decrypted
     * again: decrypt then fails with {@link NoSuchElementException}. A cache that can get the value
     * again treats such an entry as stale (see {@link #isStale}).
     */
    protected final boolean isKeyVersionRegistered(int version) {
        return keyRing.find(version).isPresent();
    }

    /**
     * Re-encrypts, under the ring's current key, every entry whose version is older than the current
     * one but still registered, so it outlives that version's retirement. Call it when the ring
     * rotates (see {@link KeyRing#addRotationCallback}). Each entry is replaced only if it is still
     * the one read, so a value stored meanwhile is kept. An entry that fails is left as it was and its
     * exception returned; the rest are still re-encrypted. Each plaintext is held only for the
     * duration of its re-encryption, and zeroed afterwards.
     *
     * @return the failures, by entry; empty when every entry was re-encrypted
     */
    protected final List<RuntimeException> reEncryptUnderCurrentKey() {
        int current;
        try {
            current = keyRing.getCurrentVersion();
        } catch (IllegalStateException e) {
            return List.of();
        }

        List<RuntimeException> failures = null;
        for (var stored : data.entrySet()) {
            var entry = stored.getValue();
            if (entry.keyVersion() == current || !isKeyVersionRegistered(entry.keyVersion()))
                continue;

            try {
                // Keyed by canonical name, whose AAD is the same as every spelling's (see aadFor).
                data.replace(stored.getKey(), entry, reEncrypt(stored.getKey(), entry));
            } catch (RuntimeException e) {
                if (failures == null)
                    failures = new ArrayList<>();
                failures.add(e);
            }
        }
        return failures == null ? List.of() : List.copyOf(failures);
    }

    private KeyTrackingValue reEncrypt(String name, KeyTrackingValue entry) {
        var plaintext = new byte[AeadValue.getMaxPlaintextLength(entry.value().length)];
        byte[] exact = null;
        try {
            var written = decryptEntry(name, entry, plaintext);
            exact = written == plaintext.length ? plaintext : Arrays.copyOf(plaintext, written);
            return encrypt(name, exact);
        } finally {
            ArrayUtility.zeroMemory(plaintext);
            ArrayUtility.zeroMemory(exact);
        }
    }

    /**
     * {@inheritDoc}
     *
     * @throws NoSuchElementException the entry's key version is no longer in the ring
     */
    @Override
    public int decrypt(String name, byte[] result) {
        return decryptTraced(name, entry -> decryptEntry(name, entry, result));
    }

    /**
     * {@inheritDoc}
     *
     * @throws NoSuchElementException the entry's key version is no longer in the ring
     */
    @Override
    public int decrypt(String name, char[] result) {
        return decryptTraced(name, entry -> decryptEntry(name, entry, result));
    }

    @Override
    public OptionalInt findMaxDecryptedLength(String name) {
        return maxDecryptedLength(findEntry(name));
    }

    /**
     * {@inheritDoc}
     * <p>
     * Fails with {@link NoSuchElementException} when the entry's key version is no longer in the
     * ring.
     */
    @Override
    public CompletableFuture<Integer> decryptAsync(String name, byte[] result) {
        return decryptTracedAsync(name, entry -> decryptEntry(name, entry, result));
    }

    /**
     * {@inheritDoc}
     * <p>
     * Fails with {@link NoSuchElementException} when the entry's key version is no longer in the
     * ring.
     */
    @Override
    public CompletableFuture<Integer> decryptAsync(String name, char[] result) {
        return decryptTracedAsync(name, entry -> decryptEntry(name, entry, result));
    }

    @Override
    public CompletableFuture<OptionalInt> findMaxDecryptedLengthAsync(String name) {
        var lookup = findEntryAsync(name);
        return FutureUtility.cancelling(lookup.thenApply(ProtectedCacheBase::maxDecryptedLength), lookup);
    }

    private static OptionalInt maxDecryptedLength(KeyTrackingValue entry) {
        return entry == null ? OptionalInt.empty() : OptionalInt.of(AeadValue.getMaxPlaintextLength(entry.value().length));
    }

    private int decryptTraced(String name, ToIntFunction<KeyTrackingValue> decrypt) {
        try (var op = HkdfGuardTelemetry.ROOT.startSpan(SpanNames.Cache.DECRYPT)) {
            if (HkdfGuardTelemetry.ROOT.isSensitiveLoggingEnabled())
                HkdfGuardTelemetry.ROOT.logSensitiveOperation(op.span(), SpanNames.Cache.DECRYPT, Attributes.of(NAME, name));

            try {
                var written = decryptFound(findEntry(name), decrypt);
                recordDecrypt(resultOf(written));
                return written;
            } catch (RuntimeException e) {
                op.recordException(e);
                recordDecrypt("error");
                throw e;
            }
        }
    }

    // The value entry holds, or 0 for null: nothing was found.
    private int decryptFound(KeyTrackingValue entry, ToIntFunction<KeyTrackingValue> decrypt) {
        if (entry == null)
            return 0;
        try {
            return decrypt.applyAsInt(entry);
        } catch (RuntimeException e) {
            onDecryptFailed(e);
            throw e;
        }
    }

    // An empty value is never stored, so nothing written is nothing found.
    private static String resultOf(int written) {
        return written == 0 ? "not_found" : "success";
    }

    // decryptTraced across a lookup that may complete later, on another thread: the span isn't made
    // current, and ends when the returned future completes.
    private CompletableFuture<Integer> decryptTracedAsync(String name, ToIntFunction<KeyTrackingValue> decrypt) {
        var span = HkdfGuardTelemetry.ROOT.getTracer().spanBuilder(SpanNames.Cache.DECRYPT).startSpan();
        if (HkdfGuardTelemetry.ROOT.isSensitiveLoggingEnabled())
            HkdfGuardTelemetry.ROOT.logSensitiveOperation(span, SpanNames.Cache.DECRYPT, Attributes.of(NAME, String.valueOf(name)));

        var lookup = findEntryAsync(name);
        var decrypted = FutureUtility.cancelling(lookup.thenApply(entry -> decryptFound(entry, decrypt)), lookup);
        decrypted.whenComplete((written, error) -> {
            if (error != null)
                ComponentTelemetry.recordException(span, FutureUtility.unwrap(error));
            recordDecrypt(error != null ? "error" : resultOf(written));
            span.end();
        });
        return decrypted;
    }

    private int decryptEntry(String name, KeyTrackingValue entry, byte[] result) {
        var key = keyRing.get(entry.keyVersion());
        return key.decrypt(entry.value(), aadFor(name), result);
    }

    private int decryptEntry(String name, KeyTrackingValue entry, char[] result) {
        // The entry holds a value, base64 of nonce, ciphertext and tag, so its plaintext is at most
        // AeadValue.getMaxPlaintextLength of its length: a safe bound for the decrypted UTF-8 bytes.
        return Utf8Utility.decodeWritten(AeadValue.getMaxPlaintextLength(entry.value().length), bytes -> decryptEntry(name, entry, bytes), result);
    }

    private KeyTrackingValue findEntry(String name) {
        var entry = getEntry(name);
        if (entry != null && !isStale(name, entry))
            return entry;

        return tryPopulate(name) ? getEntry(name) : null;
    }

    // findEntry through tryPopulateAsync; cancelling the result cancels the population.
    private CompletableFuture<KeyTrackingValue> findEntryAsync(String name) {
        CompletableFuture<Boolean> population;
        try {
            var entry = getEntry(name);
            if (entry != null && !isStale(name, entry))
                return CompletableFuture.completedFuture(entry);

            population = Objects.requireNonNull(tryPopulateAsync(name), "tryPopulateAsync returned null");
        } catch (RuntimeException e) {
            return CompletableFuture.failedFuture(e);
        }

        return FutureUtility.cancelling(population.thenApply(populated -> populated ? getEntry(name) : null), population);
    }

    /**
     * Encrypts plaintext under the ring's current key, bound to {@code name} - store the result
     * under that same name. The entry records the key version, so it keeps decrypting after the
     * ring rotates. plaintext is zeroed as a side effect, on every path.
     *
     * @throws IllegalArgumentException plaintext is empty - decrypt reports a missing name as 0
     *                                  bytes, so an empty value would be indistinguishable from no
     *                                  value - or name is not valid UTF-16
     * @throws IllegalStateException    the ring has no key yet
     */
    protected final KeyTrackingValue encrypt(String name, byte[] plaintext) {
        Objects.requireNonNull(plaintext, "plaintext");
        if (plaintext.length == 0)
            throw new IllegalArgumentException("An empty value cannot be cached: decrypt reports a missing name as 0 bytes.");

        try {
            var aad = aadFor(name);

            // Resolved on every call, so a value stored after a rotation uses the new key.
            var current = keyRing.getCurrent();
            return new KeyTrackingValue(current.version(), current.key().encrypt(plaintext, aad));
        } finally {
            // Normally already done by the key; this covers a failure before encrypting.
            ArrayUtility.zeroMemory(plaintext);
        }
    }

    /**
     * Encrypts plaintext (as UTF-8 bytes) under the ring's current key, bound to {@code name} -
     * store the result under that same name. plaintext is zeroed as a side effect, on every path.
     *
     * @throws IllegalArgumentException plaintext is empty, or name is not valid UTF-16
     * @throws IllegalStateException    the ring has no key yet
     */
    protected final KeyTrackingValue encryptChars(String name, char[] plaintext) {
        Objects.requireNonNull(plaintext, "plaintext");
        byte[] plaintextBytes = null;
        try {
            if (plaintext.length == 0)
                throw new IllegalArgumentException("An empty value cannot be cached: decrypt reports a missing name as 0 bytes.");

            plaintextBytes = Utf8Utility.encode(java.nio.CharBuffer.wrap(plaintext));
            return encrypt(name, plaintextBytes);
        } finally {
            // Zeroed here, not left to whichever key/provider is underneath.
            ArrayUtility.zeroMemory(plaintextBytes);
            ArrayUtility.zeroMemory(plaintext);
        }
    }
}
