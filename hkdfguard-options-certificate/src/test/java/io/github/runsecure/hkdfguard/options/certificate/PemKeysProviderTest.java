package io.github.runsecure.hkdfguard.options.certificate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.Security;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Isolated;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Security review J-5: which providers a PEM key and its password are handed to. */
@Isolated
class PemKeysProviderTest {
    private static final String FIRST = "HkdfGuardTestFirst";
    private static final String PASSWORD = "passw0rd-123";
    private static final String SCHEME = "PBEWithHmacSHA256AndAES_256";

    /** Offers every algorithm the JDK does of the kinds that are handed a password or a key, and notes each one asked for. */
    private static final class First extends Provider {
        private static final long serialVersionUID = 1L;
        private static final List<String> KINDS = List.of("Cipher", "SecretKeyFactory", "KeyFactory", "Signature", "Mac");
        private final transient List<String> asked = Collections.synchronizedList(new ArrayList<>());

        First() {
            super(FIRST, "1", "Notes what it is asked for");
            for (var provider : Security.getProviders()) {
                for (var service : provider.getServices()) {
                    if (KINDS.contains(service.getType()))
                        offer(service.getType(), service.getAlgorithm());
                }
            }
        }

        private void offer(String type, String algorithm) {
            putService(new Service(this, type, algorithm, "none", List.of(), null) {
                @Override
                public Object newInstance(Object parameter) throws NoSuchAlgorithmException {
                    asked.add(type + " " + algorithm);
                    throw new NoSuchAlgorithmException("asked for " + type);
                }

                @Override
                public boolean supportsParameter(Object parameter) {
                    asked.add(type + " " + algorithm);
                    return true;
                }
            });
        }
    }

    private static KeyPair pair(String algorithm) throws GeneralSecurityException {
        var generator = KeyPairGenerator.getInstance(algorithm);
        switch (algorithm) {
            case "RSA", "RSASSA-PSS", "DSA" -> generator.initialize(2048);
            case "EC" -> generator.initialize(256);
            default -> { }
        }
        return generator.generateKeyPair();
    }

    private static byte[] ascii(String pem) {
        return pem.getBytes(StandardCharsets.US_ASCII);
    }

    @ParameterizedTest
    @ValueSource(strings = { "RSA", "RSASSA-PSS", "EC", "Ed25519", "Ed448", "DSA" })
    void aKeyAndItsPassword_GoOnlyToTheJdksOwnProviders(String algorithm) throws Exception {
        var pair = pair(algorithm);
        var other = pair(algorithm);
        var encrypted = ascii(TestCertificates.encryptedPbes2Pem(pair.getPrivate(), PASSWORD.toCharArray(), SCHEME, 2_048));
        var plain = ascii(TestCertificates.pem("PRIVATE KEY", pair.getPrivate().getEncoded()));

        var first = new First();
        assertEquals(1, Security.insertProviderAt(first, 1));
        try {
            for (var key : List.of(PemKeys.read(encrypted, PASSWORD.toCharArray(), "tls.key"), PemKeys.read(plain, null, "tls.key"))) {
                assertEquals(pair.getPrivate(), key);
                assertTrue(PemKeys.matches(key, pair.getPublic()));
                assertFalse(PemKeys.matches(key, other.getPublic()));
            }
        } finally {
            Security.removeProvider(FIRST);
        }
        assertEquals(List.of(), first.asked);
    }

    /** A missing provider is named; it isn't reported as a wrong password or a damaged key. */
    @ParameterizedTest
    @CsvSource({ "RSA, SunJCE", "RSA, SunRsaSign", "EC, SunEC", "Ed25519, SunEC" })
    void aRuntimeWithoutTheProviderNeeded_FailsNamingIt(String algorithm, String provider) throws Exception {
        var pem = ascii(TestCertificates.encryptedPbes2Pem(pair(algorithm).getPrivate(), PASSWORD.toCharArray(), SCHEME, 2_048));

        var e = without(provider, () -> assertThrows(CryptographicException.class, () -> PemKeys.read(pem, PASSWORD.toCharArray(), "tls.key")));

        assertTrue(e.getMessage().contains("no " + provider + " provider"), e.getMessage());
        assertFalse(e.getMessage().contains("password"), e.getMessage());
    }

    /** Nor is a key that can't be checked reported as another certificate's. */
    @Test
    void aKeyThatCantBeChecked_ForWantOfItsProvider_IsNotCalledAMismatch() throws Exception {
        var pair = pair("EC");

        var e = without("SunEC", () -> assertThrows(CryptographicException.class, () -> PemKeys.matches(pair.getPrivate(), pair.getPublic())));

        assertTrue(e.getMessage().contains("no SunEC provider"), e.getMessage());
    }

    private static <T> T without(String name, java.util.function.Supplier<T> action) {
        var provider = Security.getProvider(name);
        var position = List.of(Security.getProviders()).indexOf(provider) + 1;
        Security.removeProvider(name);
        try {
            return action.get();
        } finally {
            assertEquals(position, Security.insertProviderAt(provider, position));
        }
    }
}
