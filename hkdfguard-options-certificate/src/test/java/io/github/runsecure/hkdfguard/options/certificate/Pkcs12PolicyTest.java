package io.github.runsecure.hkdfguard.options.certificate;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import java.io.ByteArrayOutputStream;
import java.security.KeyStore;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * The PKCS#12 rules against files the JDK itself writes, with the protection its
 * keystore.pkcs12.* security properties ask for - what OpenSSL 1.x and old Windows exports chose,
 * among them.
 */
@ResourceLock(Resources.GLOBAL)
class Pkcs12PolicyTest {
    private static final char[] PASSWORD = "passw0rd-123".toCharArray();
    private static final String[] PROPERTIES = {
            "keystore.pkcs12.keyProtectionAlgorithm", "keystore.pkcs12.certProtectionAlgorithm", "keystore.pkcs12.macAlgorithm",
            "keystore.pkcs12.keyPbeIterationCount", "keystore.pkcs12.certPbeIterationCount", "keystore.pkcs12.macIterationCount"};

    // A PKCS#12 file of one key and its certificate (or, without a key, the certificate alone),
    // written under the keystore.pkcs12.* properties given as name=value pairs.
    private static byte[] pkcs12(boolean withKey, String... properties) throws Exception {
        var saved = new LinkedHashMap<String, String>();
        for (var name : PROPERTIES)
            saved.put(name, Security.getProperty(name));
        try {
            for (var property : properties) {
                var equals = property.indexOf('=');
                Security.setProperty("keystore.pkcs12." + property.substring(0, equals), property.substring(equals + 1));
            }
            var key = TestCertificates.ec();
            var certificate = TestCertificates.selfSigned(key, "CN=api.example.com", Instant.now().minusSeconds(60), Instant.now().plusSeconds(3600));
            var keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            if (withKey)
                keyStore.setKeyEntry("tls", key.getPrivate(), PASSWORD, new X509Certificate[] {certificate});
            else
                keyStore.setCertificateEntry("tls", certificate);
            var out = new ByteArrayOutputStream();
            keyStore.store(out, PASSWORD);
            return out.toByteArray();
        } finally {
            for (Map.Entry<String, String> entry : saved.entrySet())
                Security.setProperty(entry.getKey(), entry.getValue() == null ? "" : entry.getValue());
        }
    }

    private static CryptographicException refused(byte[] pfx) {
        return assertThrows(CryptographicException.class, () -> Pkcs12Policy.requireProtected(pfx, "/etc/tls/tls.pfx"));
    }

    @Test
    void whatTheJdkWritesByDefault_IsAccepted() throws Exception {
        assertDoesNotThrow(() -> Pkcs12Policy.requireProtected(pkcs12(true), "tls.pfx"));
        assertDoesNotThrow(() -> Pkcs12Policy.requireProtected(pkcs12(false), "ca.pfx"));
    }

    @ParameterizedTest
    @CsvSource({
            // What OpenSSL 3 writes: 2,048 iterations throughout.
            "keyPbeIterationCount=2048,certPbeIterationCount=2048,macIterationCount=2048",
            "keyProtectionAlgorithm=PBEWithHmacSHA512AndAES_128,certProtectionAlgorithm=PBEWithHmacSHA384AndAES_128,macAlgorithm=HmacPBESHA512",
            // Certificates are public, and the MAC covers them.
            "certProtectionAlgorithm=NONE,macAlgorithm=HmacPBESHA256,macIterationCount=10000"})
    void pbes2WithSha2AndAes_UnderASha2Mac_IsAccepted(String first, String second, String third) throws Exception {
        var pfx = pkcs12(true, first, second, third);

        assertDoesNotThrow(() -> Pkcs12Policy.requireProtected(pfx, "tls.pfx"));
    }

    @ParameterizedTest
    @CsvSource({
            "keyProtectionAlgorithm=PBEWithSHA1AndDESede,a private key is encrypted with triple DES with SHA-1",
            "keyProtectionAlgorithm=PBEWithSHA1AndRC2_40,a private key is encrypted with RC2 (40-bit) with SHA-1",
            "certProtectionAlgorithm=PBEWithSHA1AndRC2_40,its certificates is encrypted with RC2 (40-bit) with SHA-1",
            "certProtectionAlgorithm=PBEWithSHA1AndDESede,its certificates is encrypted with triple DES with SHA-1",
            "keyProtectionAlgorithm=PBEWithHmacSHA1AndAES_256,PBKDF2 for a private key uses HMAC-SHA1",
            "macAlgorithm=HmacPBESHA1,its MAC is over SHA-1",
            "macAlgorithm=NONE,it has no MAC",
            "keyPbeIterationCount=2047,a private key asks for 2047 iterations",
            "certPbeIterationCount=1,its certificates asks for 1 iterations",
            "macIterationCount=1000,its MAC asks for 1000 iterations"})
    void aLegacyOrWeakenedFile_IsRefused_SayingWhatIsWrongAndHowToExportItAgain(String property, String why) throws Exception {
        var e = refused(pkcs12(true, property));

        assertTrue(e.getMessage().contains(why), e.getMessage());
        assertTrue(e.getMessage().contains("'/etc/tls/tls.pfx'") && e.getMessage().contains("openssl pkcs12 -export"), e.getMessage());
    }

    @Test
    void aFileWithNoProtectionAtAll_IsRefused() throws Exception {
        // What keytool writes for a password-less store: nothing encrypted, no MAC.
        var e = refused(pkcs12(false, "certProtectionAlgorithm=NONE", "macAlgorithm=NONE"));

        assertTrue(e.getMessage().contains("no MAC"), e.getMessage());
    }

    @Test
    void whatIsntDerPkcs12_IsRefused_NotGuessedAt() throws Exception {
        var good = pkcs12(true);
        var truncated = java.util.Arrays.copyOf(good, good.length / 2);
        var trailing = java.util.Arrays.copyOf(good, good.length + 1);
        // BER's indefinite length, as some older tools write the outer SEQUENCE.
        var indefinite = good.clone();
        indefinite[1] = (byte) 0x80;

        for (var pfx : new byte[][] {new byte[0], {0x30, 0x00}, "-----BEGIN CERTIFICATE-----".getBytes(java.nio.charset.StandardCharsets.US_ASCII),
                truncated, trailing, indefinite}) {
            var e = refused(pfx);
            assertTrue(e.getMessage().contains("can be checked"), e.getMessage());
        }
    }
}
