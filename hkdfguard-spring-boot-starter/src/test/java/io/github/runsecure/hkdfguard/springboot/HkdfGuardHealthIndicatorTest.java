package io.github.runsecure.hkdfguard.springboot;

import static org.assertj.core.api.Assertions.assertThat;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import io.github.runsecure.hkdfguard.abstractions.VersionedKey;
import java.util.Arrays;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.springframework.boot.health.contributor.Status;

/** How often the health probe spends an encryption: the key's AES-GCM budget is finite. */
class HkdfGuardHealthIndicatorTest {
    private static final long INTERVAL = HkdfGuardHealthIndicator.PROBE_REENCRYPT_INTERVAL.toNanos();
    private static final long RETRY = HkdfGuardHealthIndicator.FAILED_PROBE_RETRY_INTERVAL.toNanos();

    /**
     * A key that counts its operations; its "ciphertext" is a value of the real length
     * ({@link AeadValue#getLength}) holding the plaintext reversed and, last, its length, so it
     * round-trips. Like the native provider, it refuses a result buffer smaller than
     * {@link AeadValue#getMaxPlaintextLength} of the value's length, as DataEncryptionKey.decrypt
     * documents.
     */
    private static class CountingKey implements DataEncryptionKey {
        final AtomicInteger encryptions = new AtomicInteger();
        final AtomicInteger decryptions = new AtomicInteger();
        volatile RuntimeException encryptFailure;
        volatile RuntimeException decryptFailure;
        volatile Runnable onEncrypt = () -> { };

        @Override
        public AeadAlgorithm getAlgorithm() {
            return AeadAlgorithm.AES_256_GCM;
        }

        @Override
        public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
            try {
                onEncrypt.run();
                if (encryptFailure != null)
                    throw encryptFailure;
                encryptions.incrementAndGet();
                var length = AeadValue.getLength(plaintext.length);
                for (int i = 0; i < plaintext.length; i++)
                    value[i] = plaintext[plaintext.length - 1 - i];
                value[length - 1] = (byte) plaintext.length;
                return length;
            } finally {
                Arrays.fill(plaintext, (byte) 0);
            }
        }

        @Override
        public int getValueBufferLength(int plaintextLength) {
            return AeadValue.getLength(plaintextLength);
        }

        @Override
        public int decrypt(byte[] ciphertext, byte[] aad, byte[] result) {
            if (decryptFailure != null)
                throw decryptFailure;
            if (result.length < AeadValue.getMaxPlaintextLength(ciphertext.length))
                throw new IllegalArgumentException("Result buffer too small.");
            decryptions.incrementAndGet();
            var length = ciphertext[ciphertext.length - 1];
            for (int i = 0; i < length; i++)
                result[i] = ciphertext[length - 1 - i];
            return length;
        }
    }

    /** A ring whose current key a test can replace, as a rotation would. */
    private static class SwitchableRing implements KeyRing {
        volatile VersionedKey current;

        SwitchableRing(int version, DataEncryptionKey key) {
            current = new VersionedKey(version, key);
        }

        @Override
        public int getCurrentVersion() {
            return current.version();
        }

        @Override
        public VersionedKey getCurrent() {
            return current;
        }

        @Override
        public DataEncryptionKey get(int version) {
            return find(version).orElseThrow(NoSuchElementException::new);
        }

        @Override
        public Optional<DataEncryptionKey> find(int version) {
            var key = current;
            return key.version() == version ? Optional.of(key.key()) : Optional.empty();
        }
    }

    private final AtomicLong clock = new AtomicLong(1_000_000_000L);
    private final CountingKey key = new CountingKey();
    private final SwitchableRing ring = new SwitchableRing(3, key);
    private final HkdfGuardHealthIndicator indicator = new HkdfGuardHealthIndicator(ring, clock::get);

    @Test
    void manyPollsWithinTheInterval_EncryptOnce_AndEachDecrypts() {
        for (int i = 0; i < 1_000; i++)
            assertThat(indicator.health().getStatus()).isEqualTo(Status.UP);

        assertThat(key.encryptions).hasValue(1);
        assertThat(key.decryptions).hasValue(1_000);
    }

    @Test
    void aPollAfterTheInterval_EncryptsAFreshProbe() {
        indicator.health();
        clock.addAndGet(INTERVAL - 1);
        indicator.health();
        assertThat(key.encryptions).hasValue(1);

        clock.addAndGet(1);
        assertThat(indicator.health().getStatus()).isEqualTo(Status.UP);
        assertThat(key.encryptions).hasValue(2);
    }

    @Test
    void anotherCurrentKey_IsProbedAtOnce() {
        indicator.health();
        var rotated = new CountingKey();
        ring.current = new VersionedKey(4, rotated);

        var health = indicator.health();

        assertThat(health.getStatus()).isEqualTo(Status.UP);
        assertThat(health.getDetails()).containsEntry("currentVersion", 4);
        assertThat(rotated.encryptions).hasValue(1);
        assertThat(rotated.decryptions).hasValue(1);
    }

    @Test
    void aKeyThatFailsClosedBetweenProbes_IsDownOnTheNextPoll() {
        indicator.health();
        key.decryptFailure = new IllegalStateException("The key has failed closed.");

        var health = indicator.health();

        assertThat(health.getStatus()).isEqualTo(Status.DOWN);
        // Security review L-5: the exception's types, never its message.
        assertThat(String.valueOf(health.getDetails().get("error")))
                .contains(IllegalStateException.class.getName())
                .doesNotContain("The key has failed closed.");
        assertThat(key.encryptions).hasValue(1);
    }

    @Test
    void aKeyThatStopsEncrypting_IsDownWithinOneInterval() {
        indicator.health();
        key.encryptFailure = new EncryptionLimitReachedException("The key file is past its age.");
        assertThat(indicator.health().getStatus()).isEqualTo(Status.UP);

        clock.addAndGet(INTERVAL);
        var health = indicator.health();

        assertThat(health.getStatus()).isEqualTo(Status.DOWN);
        assertThat(String.valueOf(health.getDetails().get("error")))
                .contains(EncryptionLimitReachedException.class.getName())
                .doesNotContain("past its age");
    }

    /** Security review L-5: a ring that can't give its current key is DOWN, with no message from it. */
    @Test
    void aRingThatThrows_IsDown_WithoutTheExceptionsMessage() {
        var failing = new SwitchableRing(3, key) {
            @Override
            public VersionedKey getCurrent() {
                throw new IllegalStateException("/var/lib/hkdfguard/keys/com.example.orders.key could not be opened");
            }
        };
        var health = new HkdfGuardHealthIndicator(failing, clock::get).health();

        assertThat(health.getStatus()).isEqualTo(Status.DOWN);
        assertThat(health.getDetails().toString()).doesNotContain("com.example.orders").doesNotContain("/var/lib");
    }

    /** I-7: a ring that hands out a new object for the same key on each call still encrypts once per interval. */
    @Test
    void aNewKeyObjectOfTheSameVersion_DoesNotMakeEveryPollEncrypt() {
        for (int i = 0; i < 100; i++) {
            // A new object each time, for the same key.
            ring.current = new VersionedKey(3, new DataEncryptionKey() {
                @Override
                public AeadAlgorithm getAlgorithm() {
                    return key.getAlgorithm();
                }

                @Override
                public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
                    return key.encrypt(plaintext, aad, value);
                }

                @Override
                public int getValueBufferLength(int plaintextLength) {
                    return key.getValueBufferLength(plaintextLength);
                }

                @Override
                public int decrypt(byte[] ciphertext, byte[] aad, byte[] result) {
                    return key.decrypt(ciphertext, aad, result);
                }
            });
            assertThat(indicator.health().getStatus()).isEqualTo(Status.UP);
        }

        assertThat(key.encryptions).hasValue(1);
    }

    @Test
    void aFailedEncrypt_IsRetriedAfterTheRetryInterval_NotOnEveryPoll() {
        var attempts = new AtomicInteger();
        key.encryptFailure = new IllegalStateException("Suspended.");
        key.onEncrypt = attempts::incrementAndGet;
        var first = indicator.health();
        assertThat(first.getStatus()).isEqualTo(Status.DOWN);

        // Polls within the retry interval report the same failure without calling the key.
        for (int i = 0; i < 50; i++) {
            clock.addAndGet(RETRY / 100);
            var health = indicator.health();
            assertThat(health.getStatus()).isEqualTo(Status.DOWN);
            assertThat(health.getDetails().get("error")).isEqualTo(first.getDetails().get("error"));
        }
        assertThat(attempts).hasValue(1);
        assertThat(key.decryptions).hasValue(0);

        key.encryptFailure = null;
        clock.addAndGet(RETRY);

        assertThat(indicator.health().getStatus()).isEqualTo(Status.UP);
        assertThat(attempts).hasValue(2);
        assertThat(key.encryptions).hasValue(1);
    }

    @Test
    void aFailedEncrypt_DoesntHoldBackAnotherCurrentKey() {
        key.encryptFailure = new IllegalStateException("Suspended.");
        assertThat(indicator.health().getStatus()).isEqualTo(Status.DOWN);

        ring.current = new io.github.runsecure.hkdfguard.abstractions.VersionedKey(4, new CountingKey());

        assertThat(indicator.health().getStatus()).isEqualTo(Status.UP);
    }

    // The native provider refuses a result buffer smaller than the bound the value's length gives
    // (17 bytes for a 16-byte probe's 60-byte value); the fake key does too.
    @Test
    void theProbe_IsDecryptedIntoABufferAsLargeAsTheValueAllows() {
        assertThat(AeadValue.getMaxPlaintextLength(AeadValue.getLength(16))).isGreaterThan(16);

        assertThat(indicator.health().getStatus()).isEqualTo(Status.UP);
        assertThat(key.decryptions).hasValue(1);
    }
}
