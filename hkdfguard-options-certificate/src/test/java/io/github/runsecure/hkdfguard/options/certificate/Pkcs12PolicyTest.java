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
            // What Windows and .NET export: 2,000 iterations throughout.
            "keyPbeIterationCount=2000,certPbeIterationCount=2000,macIterationCount=2000",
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
            "keyPbeIterationCount=1999,a private key asks for 1999 iterations",
            "certPbeIterationCount=1999,its certificates asks for 1999 iterations",
            "macIterationCount=1999,its MAC asks for 1999 iterations",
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

    // A PKCS#12 file built by hand, for structures no tool writes: one shrouded key bag whose
    // PBKDF2-params are keyKdf, under macData.
    private static final class Built {
        static byte[] tlv(int tag, byte[]... parts) {
            var body = new ByteArrayOutputStream();
            for (var part : parts)
                body.writeBytes(part);
            var out = new ByteArrayOutputStream();
            out.write(tag);
            var length = body.size();
            if (length < 0x80) {
                out.write(length);
            } else {
                var bytes = java.math.BigInteger.valueOf(length).toByteArray();
                var start = bytes[0] == 0 ? 1 : 0;
                out.write(0x80 | (bytes.length - start));
                out.write(bytes, start, bytes.length - start);
            }
            out.writeBytes(body.toByteArray());
            return out.toByteArray();
        }

        static byte[] seq(byte[]... parts) {
            return tlv(0x30, parts);
        }

        static byte[] integer(long value) {
            return tlv(0x02, java.math.BigInteger.valueOf(value).toByteArray());
        }

        static byte[] octets(int length) {
            return tlv(0x04, new byte[length]);
        }

        static byte[] octets(byte[] contents) {
            return tlv(0x04, contents);
        }

        static byte[] explicit(byte[] inner) {
            return tlv(0xA0, inner);
        }

        static byte[] oid(String dotted) {
            var arcs = dotted.split("\\.");
            var out = new ByteArrayOutputStream();
            base128(out, Long.parseLong(arcs[0]) * 40 + Long.parseLong(arcs[1]));
            for (var i = 2; i < arcs.length; i++)
                base128(out, Long.parseLong(arcs[i]));
            return tlv(0x06, out.toByteArray());
        }

        private static void base128(ByteArrayOutputStream out, long value) {
            var groups = new java.util.ArrayDeque<Integer>();
            do {
                groups.push((int) (value & 0x7F));
                value >>>= 7;
            } while (value != 0);
            while (!groups.isEmpty()) {
                var group = groups.pop();
                out.write(groups.isEmpty() ? group : group | 0x80);
            }
        }

        static byte[] algorithm(String oid, byte[] parameters) {
            return seq(oid(oid), parameters);
        }

        static byte[] pbkdf2(byte[]... parameters) {
            return algorithm("1.2.840.113549.1.5.12", seq(parameters));
        }

        static byte[] hmacSha1() {
            return algorithm("1.2.840.113549.2.7", tlv(0x05));
        }

        static byte[] hmacSha256() {
            return algorithm("1.2.840.113549.2.9", tlv(0x05));
        }

        static byte[] shaMac() {
            return seq(seq(algorithm("2.16.840.1.101.3.4.2.1", tlv(0x05)), octets(32)), octets(16), integer(10000));
        }

        static byte[] pbmac1(byte[] kdf) {
            var pbmac1 = algorithm("1.2.840.113549.1.5.14", seq(kdf, hmacSha256()));
            return seq(seq(pbmac1, octets(32)), octets(16), integer(1));
        }

        static byte[] pfx(byte[] keyKdf, byte[] macData) {
            var pbes2 = algorithm("1.2.840.113549.1.5.13", seq(keyKdf, algorithm("2.16.840.1.101.3.4.1.42", octets(16))));
            return pfxOf(bag(2, seq(pbes2, octets(48))), macData);
        }

        // A SafeBag of PKCS#12's bag type number: 1 a key in the clear, 2 an encrypted one, 6 nested bags.
        static byte[] bag(int type, byte[] value) {
            return seq(oid("1.2.840.113549.1.12.10.1." + type), explicit(value));
        }

        static byte[] nested(int depth, byte[] bag) {
            return depth == 0 ? bag : bag(6, seq(nested(depth - 1, bag)));
        }

        static byte[] pfxOf(byte[] bag, byte[] macData) {
            var data = seq(oid("1.2.840.113549.1.7.1"), explicit(octets(seq(bag))));
            var authSafe = seq(oid("1.2.840.113549.1.7.1"), explicit(octets(seq(data))));
            return seq(integer(3), authSafe, macData);
        }

        static byte[] goodKdf() {
            return pbkdf2(octets(16), integer(10000), integer(32), hmacSha256());
        }
    }

    @Test
    void aHandBuiltFile_IsAccepted_SoTheRefusalsBelowAreForWhatTheyChange() {
        assertDoesNotThrow(() -> Pkcs12Policy.requireProtected(Built.pfx(Built.goodKdf(), Built.shaMac()), "tls.pfx"));
        assertDoesNotThrow(() -> Pkcs12Policy.requireProtected(Built.pfx(Built.goodKdf(), Built.pbmac1(Built.goodKdf())), "tls.pfx"));
        // The PRF may follow the salt and count directly, with no key length.
        var noKeyLength = Built.pbkdf2(Built.octets(16), Built.integer(10000), Built.hmacSha256());
        assertDoesNotThrow(() -> Pkcs12Policy.requireProtected(Built.pfx(noKeyLength, Built.shaMac()), "tls.pfx"));
    }

    @ParameterizedTest
    @CsvSource({"0", "1", "8"})
    void aPrivateKeyInTheClear_IsRefused_HoweverItIsNested(int depth) {
        var e = refused(Built.pfxOf(Built.nested(depth, Built.bag(1, Built.seq(Built.integer(0)))), Built.shaMac()));

        assertTrue(e.getMessage().contains("it holds a private key in the clear"), e.getMessage());
    }

    @Test
    void nestedBags_AreHeldToTheSameRules_AndMayNotNestWithoutBound() {
        var certificate = Built.bag(3, Built.seq(Built.integer(0)));
        assertDoesNotThrow(() -> Pkcs12Policy.requireProtected(Built.pfxOf(Built.nested(8, certificate), Built.shaMac()), "tls.pfx"));

        var tooDeep = refused(Built.pfxOf(Built.nested(9, certificate), Built.shaMac()));
        assertTrue(tooDeep.getMessage().contains("nested too deeply"), tooDeep.getMessage());

        var tripleDes = Built.seq(Built.algorithm("1.2.840.113549.1.12.1.3", Built.seq()), Built.octets(48));
        var legacy = refused(Built.pfxOf(Built.nested(1, Built.bag(2, tripleDes)), Built.shaMac()));
        assertTrue(legacy.getMessage().contains("triple DES with SHA-1"), legacy.getMessage());
    }

    // The PRF is read where it stands, not from the end: an HMAC-SHA1 followed by an HMAC-SHA256
    // isn't taken for the second.
    @Test
    void pbkdf2Parameters_OutOfPlace_OrWithMoreAfterThePrf_CantBeChecked() {
        var sha1ThenSha256 = Built.pbkdf2(Built.octets(16), Built.integer(10000), Built.hmacSha1(), Built.hmacSha256());
        var twoLengths = Built.pbkdf2(Built.octets(16), Built.integer(10000), Built.integer(32), Built.integer(32));
        var prfThenLength = Built.pbkdf2(Built.octets(16), Built.integer(10000), Built.hmacSha256(), Built.integer(32));
        var five = Built.pbkdf2(Built.octets(16), Built.integer(10000), Built.integer(32), Built.hmacSha256(), Built.hmacSha256());
        var negativeLength = Built.pbkdf2(Built.octets(16), Built.integer(10000), Built.integer(-1), Built.hmacSha256());

        for (var kdf : new byte[][] {sha1ThenSha256, twoLengths, prfThenLength, five, negativeLength}) {
            for (var pfx : new byte[][] {Built.pfx(kdf, Built.shaMac()), Built.pfx(Built.goodKdf(), Built.pbmac1(kdf))}) {
                var e = refused(pfx);
                assertTrue(e.getMessage().contains("can be checked"), e.getMessage());
            }
        }
    }

    @Test
    void anHmacSha1Prf_IsRefused_WithOrWithoutAKeyLength() {
        for (var kdf : new byte[][] {
                Built.pbkdf2(Built.octets(16), Built.integer(10000), Built.integer(32), Built.hmacSha1()),
                Built.pbkdf2(Built.octets(16), Built.integer(10000), Built.hmacSha1()),
                // No PRF at all: HMAC-SHA1 by default.
                Built.pbkdf2(Built.octets(16), Built.integer(10000))}) {
            var e = refused(Built.pfx(kdf, Built.shaMac()));
            assertTrue(e.getMessage().contains("PBKDF2 for a private key uses HMAC-SHA1"), e.getMessage());
        }
    }

    // RFC 9579 requires PBMAC1's key length; one shorter than the HMAC's output would let whoever can
    // write the file find a passing MAC by trying every key.
    @ParameterizedTest
    @CsvSource({
            "-1,don't say how long its key is",
            "1,its MAC's key is 1 byte(s); 32-64 are accepted for HMAC-SHA256",
            "31,its MAC's key is 31 byte(s); 32-64 are accepted for HMAC-SHA256",
            "65,its MAC's key is 65 byte(s); 32-64 are accepted for HMAC-SHA256",
            "999999999999999,its MAC's key is more than 2147483647 byte(s)"})
    void aPbmac1Key_WithNoLength_OrOneOutsideItsHmacsOutputTo64Bytes_IsRefused(long keyLength, String why) {
        var kdf = keyLength < 0
                ? Built.pbkdf2(Built.octets(16), Built.integer(10000), Built.hmacSha256())
                : Built.pbkdf2(Built.octets(16), Built.integer(10000), Built.integer(keyLength), Built.hmacSha256());

        var e = refused(Built.pfx(Built.goodKdf(), Built.pbmac1(kdf)));

        assertTrue(e.getMessage().contains(why), e.getMessage());
    }
}
