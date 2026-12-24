package io.github.runsecure.hkdfguard.springboot;

import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardLog;
import io.github.runsecure.hkdfguard.diagnostics.RedactedException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Arrays;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.health.contributor.AbstractHealthIndicator;
import org.springframework.boot.health.contributor.Health;

/**
 * Reports whether the key ring's current key still works, by decrypting a random probe it
 * encrypted. The probe stays in memory and touches no KMS, so the check is cheap enough for every
 * health poll.
 *
 * <p>Each encryption counts against the key's AES-GCM encryption limit, and a health endpoint may
 * be polled often - by anyone, when it is exposed without authentication. So a fresh probe is
 * encrypted at most once per {@link #PROBE_REENCRYPT_INTERVAL} for each current key, and every
 * other poll only decrypts the last one. A key that has failed closed fails that decrypt at once;
 * a key that can no longer encrypt (past its key file's age, or its encryption limit) is reported
 * within one interval. A failed encryption is tried again only after
 * {@link #FAILED_PROBE_RETRY_INTERVAL}; polls in between report the same failure without calling
 * the key, so polling a failed key costs no provider call.
 *
 * <p>DOWN means new values can't be protected: most often the current key's provider has failed
 * closed after too many failed refreshes - its KEK was revoked or became unreachable - and has
 * zeroed the key. The {@code currentVersion} detail names the key checked; no key material, probe
 * or ciphertext is ever reported.
 *
 * <p>A check that throws is caught here rather than left to Spring, which would log the whole
 * exception at WARN on every poll and could put its message (a key file's path, a service name)
 * in the health response. The response's {@code error} detail names only the exception's types,
 * and the failure is logged through {@link HkdfGuardLog#operationFailed} - with its message only
 * while sensitive logging is on - at most once per {@link #PROBE_REENCRYPT_INTERVAL}, so polling a
 * failed key can't flood the log.
 */
public final class HkdfGuardHealthIndicator extends AbstractHealthIndicator {
    /** The longest a probe is reused before the current key encrypts a fresh one. */
    public static final Duration PROBE_REENCRYPT_INTERVAL = Duration.ofMinutes(1);

    /** The least time between a failed probe encryption and the next try. */
    public static final Duration FAILED_PROBE_RETRY_INTERVAL = Duration.ofSeconds(5);

    // Distinct from every protector and cache AAD, so a probe ciphertext could never pass as a value.
    private static final byte[] AAD = "HkdfGuard.Health".getBytes(StandardCharsets.US_ASCII);
    private static final int PROBE_LENGTH = 16;

    /**
     * A probe the current key encrypted: random, not secret, and only ever decrypted by the key of
     * the same version. Kept by version, not by the key object, so a ring that hands out a new
     * object for the same key on each call doesn't make every poll encrypt.
     */
    private record Probe(int version, byte[] plaintext, byte[] ciphertext, long encryptedAt) {
        // By the arrays' contents, not their identity.
        @Override
        public boolean equals(Object other) {
            return other instanceof Probe that && version == that.version && encryptedAt == that.encryptedAt
                    && Arrays.equals(plaintext, that.plaintext) && Arrays.equals(ciphertext, that.ciphertext);
        }

        @Override
        public int hashCode() {
            return 31 * (31 * (31 * version + Arrays.hashCode(plaintext)) + Arrays.hashCode(ciphertext)) + Long.hashCode(encryptedAt);
        }

        // Lengths only: nothing a probe holds belongs in a log.
        @Override
        public String toString() {
            return "Probe[version=" + version + ", plaintext=" + plaintext.length + " bytes, ciphertext=" + ciphertext.length
                    + " bytes, encryptedAt=" + encryptedAt + "]";
        }
    }

    private static final Logger LOGGER = LoggerFactory.getLogger(HkdfGuardHealthIndicator.class);

    private final KeyRing keyRing;
    private final LongSupplier nanoTime;
    private final SecureRandom random = new SecureRandom();
    private final AtomicReference<Probe> last = new AtomicReference<>();
    // The last failed probe encryption: the version, the failure's types (never its message), when.
    private record FailedProbe(int version, String description, long failedAt) {
    }

    private final AtomicReference<FailedProbe> lastFailedProbe = new AtomicReference<>();
    // When a failure was last logged, on nanoTime's clock; NEVER until the first.
    private static final long NEVER = Long.MIN_VALUE;
    private final AtomicLong lastFailureLogged = new AtomicLong(NEVER);

    /** @param keyRing the ring whose current key to check */
    public HkdfGuardHealthIndicator(KeyRing keyRing) {
        this(keyRing, System::nanoTime);
    }

    /** Tests: the monotonic clock the probe's age is measured with. */
    HkdfGuardHealthIndicator(KeyRing keyRing, LongSupplier nanoTime) {
        super("The HkdfGuard key ring health check failed");
        this.keyRing = Objects.requireNonNull(keyRing, "keyRing");
        this.nanoTime = Objects.requireNonNull(nanoTime, "nanoTime");
    }

    @Override
    protected void doHealthCheck(Health.Builder builder) {
        var now = nanoTime.getAsLong();
        try {
            check(builder, now);
        } catch (RuntimeException e) {
            // Types only, never the message: the response may go to anyone who can poll it.
            builder.down().withDetail("error", "The current key could not be checked: " + RedactedException.describe(e));
            logFailure(e, now);
        }
    }

    private void check(Health.Builder builder, long now) {
        var current = keyRing.getCurrent();
        builder.withDetail("currentVersion", current.version());

        var key = current.key();
        var probe = last.get();
        // A rotation makes another key current: it gets a probe of its own at once.
        if (probe == null || probe.version() != current.version() || now - probe.encryptedAt() >= PROBE_REENCRYPT_INTERVAL.toNanos()) {
            var failed = lastFailedProbe.get();
            if (failed != null && failed.version() == current.version() && now - failed.failedAt() < FAILED_PROBE_RETRY_INTERVAL.toNanos()) {
                builder.down().withDetail("error", "The current key could not be checked: " + failed.description());
                return;
            }
            var plaintext = new byte[PROBE_LENGTH];
            random.nextBytes(plaintext);
            byte[] ciphertext;
            try {
                // Encrypting zeroes the plaintext it is given, so it gets a copy and the probe survives to compare.
                ciphertext = key.encrypt(plaintext.clone(), AAD);
            } catch (RuntimeException e) {
                lastFailedProbe.set(new FailedProbe(current.version(), RedactedException.describe(e), now));
                throw e;
            }
            lastFailedProbe.set(null);
            probe = new Probe(current.version(), plaintext, ciphertext, now);
            last.set(probe);
        }

        // Sized as DataEncryptionKey.decrypt requires: the bound the value's length gives, which can
        // be over the plaintext's (the native library refuses a smaller buffer).
        var result = new byte[AeadValue.getMaxPlaintextLength(probe.ciphertext().length)];
        try {
            var written = key.decrypt(probe.ciphertext(), AAD, result);
            if (written == PROBE_LENGTH && MessageDigest.isEqual(probe.plaintext(), Arrays.copyOf(result, PROBE_LENGTH)))
                builder.up();
            else
                builder.down().withDetail("error", "The current key did not decrypt what it encrypted.");
        } finally {
            Arrays.fill(result, (byte) 0);
        }
    }

    // At most once per interval, however often the endpoint is polled.
    private void logFailure(RuntimeException e, long now) {
        var previous = lastFailureLogged.get();
        if (previous != NEVER && now - previous < PROBE_REENCRYPT_INTERVAL.toNanos())
            return;
        // One of any concurrent polls logs it.
        if (lastFailureLogged.compareAndSet(previous, now))
            HkdfGuardLog.operationFailed(LOGGER, "The HkdfGuard health check", e);
    }
}
