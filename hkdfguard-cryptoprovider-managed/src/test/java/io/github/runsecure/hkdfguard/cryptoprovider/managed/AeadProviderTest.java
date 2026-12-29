package io.github.runsecure.hkdfguard.cryptoprovider.managed;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import java.security.Provider;
import java.security.Security;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/** With another provider first in the process's list, offering everything this module uses. */
@Isolated
class AeadProviderTest {
    private static final String NAME = "HkdfGuardTestFirst";
    private static final AtomicInteger ASKED = new AtomicInteger();

    private static final class First extends Provider {
        private static final long serialVersionUID = 1L;

        First() {
            super(NAME, "1", "Counts what it is asked for");
            offer("Cipher", "AES/GCM/NoPadding");
            offer("Cipher", "ChaCha20-Poly1305");
            offer("Mac", "HmacSHA256");
            offer("SecureRandom", "NativePRNG");
        }

        private void offer(String type, String algorithm) {
            putService(new Service(this, type, algorithm, "none", List.of(), null) {
                @Override
                public Object newInstance(Object parameter) throws java.security.NoSuchAlgorithmException {
                    ASKED.incrementAndGet();
                    throw new java.security.NoSuchAlgorithmException("asked for " + type);
                }

                @Override
                public boolean supportsParameter(Object parameter) {
                    ASKED.incrementAndGet();
                    return true;
                }
            });
        }
    }

    @BeforeEach
    void putFirst() {
        ASKED.set(0);
        assertEquals(1, Security.insertProviderAt(new First(), 1));
    }

    @AfterEach
    void remove() {
        Security.removeProvider(NAME);
    }

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void keysGoOnlyToTheJdksOwnProvider(AeadAlgorithm algorithm) {
        try (var provider = InMemoryCryptoProvider.create(algorithm)) {
            var aad = new byte[] {1};
            var value = new byte[provider.getValueBufferLength(3)];
            provider.encrypt(new byte[] {1, 2, 3}, aad, value);
            assertEquals(3, provider.decrypt(value, aad, new byte[provider.getMaxPlaintextLength(value.length)]));
        }
        assertEquals(0, ASKED.get());
    }

    @Test
    void theRandomSourceIsTheJdksOwn() {
        assertEquals("SUN", AeadCryptoSession.RANDOM.getProvider().getName());
        assertEquals("SUN", AeadCryptoSession.newRandom().getProvider().getName());
        assertTrue(List.of("NativePRNG", "DRBG").contains(AeadCryptoSession.newRandom().getAlgorithm()));
        assertEquals(0, ASKED.get());
    }
}
