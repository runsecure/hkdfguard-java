package io.github.runsecure.hkdfguard.options.certificate;

import io.github.runsecure.hkdfguard.diagnostics.LogText;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Holds a PKCS#12 file to the rules {@link PemKeys} holds an encrypted PEM key to, before the JDK
 * opens it: the JDK's own KeyStore accepts whatever the file's author chose - 40-bit RC2, triple DES
 * under SHA-1, one iteration, no integrity check at all.
 * <ul>
 * <li>The file must carry a MAC, over SHA-224, SHA-256, SHA-384 or SHA-512 - the PKCS#12 MAC, or
 * PBMAC1 with PBKDF2 and an HMAC-SHA2. The MAC is all that ties the certificates in the file to its
 * password: without one, whoever can write the file can put other certificates in it.</li>
 * <li>Every private key, and every encrypted set of certificates, must be encrypted under PBES2:
 * PBKDF2 with HMAC-SHA224/256/384/512, then AES-128 or AES-256 in CBC mode. Certificates that
 * aren't encrypted are accepted: they are public, and the MAC covers them. A private key in the clear
 * (a keyBag, nested in a safeContentsBag or not) is refused, though the JDK would pass it over.</li>
 * <li>A PBMAC1 MAC must say how long its key is (RFC 9579 requires it), and that must be from its
 * HMAC's output length to 64 bytes: a shorter key would let whoever can write the file find a MAC
 * that passes by trying every key, without the password.</li>
 * <li>Every iteration count must be from {@link PemKeys#MIN_ITERATIONS} to
 * {@link PemKeys#MAX_ITERATIONS}, and every salt at least {@link PemKeys#MIN_SALT_LENGTH} bytes.</li>
 * </ul>
 * OpenSSL 3, the JDK's keytool and a Windows export with "AES256-SHA256" all write such a file;
 * OpenSSL 1.x's defaults and a Windows "TripleDES-SHA1" export don't. Only the file's structure is
 * read here, never its password or anything the password protects; the JDK then checks the MAC and
 * decrypts. A file that isn't DER - one written with BER's indefinite lengths - can't be checked and
 * is refused.
 */
final class Pkcs12Policy {
    private static final int INTEGER = 0x02;
    private static final int OCTET_STRING = 0x04;
    private static final int EXPLICIT_0 = 0xA0;

    private static final String DATA = "1.2.840.113549.1.7.1";
    private static final String ENCRYPTED_DATA = "1.2.840.113549.1.7.6";
    private static final String KEY_BAG = "1.2.840.113549.1.12.10.1.1";
    private static final String SHROUDED_KEY_BAG = "1.2.840.113549.1.12.10.1.2";
    private static final String SAFE_CONTENTS_BAG = "1.2.840.113549.1.12.10.1.6";
    // How deep safeContentsBags may nest: real files don't nest them at all, and a deeper one is
    // refused rather than read without bound.
    private static final int MAX_NESTING = 8;
    private static final String PBES2 = "1.2.840.113549.1.5.13";
    private static final String PBKDF2 = "1.2.840.113549.1.5.12";
    private static final String PBMAC1 = "1.2.840.113549.1.5.14";

    private static final String HMAC_SHA1 = "1.2.840.113549.2.7";
    // Each HMAC-SHA2 and its output length in bytes: SHA-224, 256, 384, 512.
    private static final Map<String, Integer> HMAC_SHA2 = Map.of(
            "1.2.840.113549.2.8", 28, "1.2.840.113549.2.9", 32, "1.2.840.113549.2.10", 48, "1.2.840.113549.2.11", 64);
    // The longest PBMAC1 key accepted: an HMAC-SHA512's output. Anything longer only makes PBKDF2
    // run longer for every attempt to open the file.
    private static final int MAX_MAC_KEY_LENGTH = 64;
    private static final Set<String> AES_CBC = Set.of("2.16.840.1.101.3.4.1.2", "2.16.840.1.101.3.4.1.42");
    private static final Set<String> SHA2 = Set.of(
            "2.16.840.1.101.3.4.2.4", "2.16.840.1.101.3.4.2.1", "2.16.840.1.101.3.4.2.2", "2.16.840.1.101.3.4.2.3");

    // What the schemes most often refused are called, for the message.
    private static final Map<String, String> NAMES = Map.ofEntries(
            Map.entry("1.2.840.113549.1.12.1.1", "RC4 (128-bit) with SHA-1"),
            Map.entry("1.2.840.113549.1.12.1.2", "RC4 (40-bit) with SHA-1"),
            Map.entry("1.2.840.113549.1.12.1.3", "triple DES with SHA-1"),
            Map.entry("1.2.840.113549.1.12.1.4", "two-key triple DES with SHA-1"),
            Map.entry("1.2.840.113549.1.12.1.5", "RC2 (128-bit) with SHA-1"),
            Map.entry("1.2.840.113549.1.12.1.6", "RC2 (40-bit) with SHA-1"),
            Map.entry("1.3.14.3.2.26", "SHA-1"),
            Map.entry("1.2.840.113549.2.7", "HMAC-SHA1"),
            Map.entry("1.2.840.113549.3.7", "triple DES"),
            Map.entry("2.16.840.1.101.3.4.1.22", "AES-192"),
            Map.entry("1.2.840.113549.2.8", "HMAC-SHA224"),
            Map.entry("1.2.840.113549.2.9", "HMAC-SHA256"),
            Map.entry("1.2.840.113549.2.10", "HMAC-SHA384"),
            Map.entry("1.2.840.113549.2.11", "HMAC-SHA512"));

    static final String REEXPORT = "export it again with openssl pkcs12 -export -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg SHA256"
            + " (OpenSSL 3's defaults), with keytool, or from Windows with the AES256-SHA256 encryption option";

    private Pkcs12Policy() {
    }

    /**
     * Refuses {@code pfx}, a PKCS#12 file's bytes, unless it is protected as the class describes.
     *
     * @param path the file, for messages
     * @throws CryptographicException it isn't, or it isn't a DER PKCS#12 file
     */
    static void requireProtected(byte[] pfx, String path) {
        try {
            inspect(pfx, path);
        } catch (CryptographicException e) {
            throw e;
        } catch (RuntimeException e) {
            // Der's IllegalArgumentException, or a structure with a part missing.
            throw new CryptographicException("'" + quoted(path) + "' isn't a PKCS#12 file whose protection can be checked: it isn't PKCS#12, or isn't DER-encoded ("
                    + REEXPORT + ").", e);
        }
    }

    // PFX ::= SEQUENCE { version, authSafe ContentInfo, macData MacData OPTIONAL }
    private static void inspect(byte[] pfx, String path) {
        var parts = sequence(Der.parse(pfx));
        var authSafe = sequence(parts.get(1));
        if (!oid(authSafe.get(0)).equals(DATA))
            throw refused(path, "its contents aren't protected by a password (they are " + oid(authSafe.get(0)) + " content)");
        if (parts.size() < 3)
            throw refused(path, "it has no MAC, so nothing ties the certificates in it to its password");
        checkMac(sequence(parts.get(2)), path);

        // AuthenticatedSafe ::= SEQUENCE OF ContentInfo, inside the OCTET STRING.
        for (var item : sequence(inner(explicit(authSafe.get(1))))) {
            var contentInfo = sequence(item);
            var type = oid(contentInfo.get(0));
            if (type.equals(DATA)) {
                checkSafeContents(inner(explicit(contentInfo.get(1))), path, 0);
            } else if (type.equals(ENCRYPTED_DATA)) {
                // EncryptedData ::= SEQUENCE { version, EncryptedContentInfo { contentType, contentEncryptionAlgorithm, [0] content } }
                var encryptedContentInfo = sequence(sequence(explicit(contentInfo.get(1))).get(1));
                checkPbes2(sequence(encryptedContentInfo.get(1)), "its certificates", path);
            } else {
                throw refused(path, "it holds " + type + " content, which isn't protected by its password");
            }
        }
    }

    // SafeContents ::= SEQUENCE OF SafeBag { bagId, [0] bagValue, attributes OPTIONAL }. A
    // safeContentsBag's value is itself a SafeContents, held to the same rules: whether the JDK
    // honours a key nested there or not, the file's password must protect it.
    private static void checkSafeContents(Der.Value safeContents, String path, int depth) {
        for (var bag : sequence(safeContents)) {
            var safeBag = sequence(bag);
            switch (oid(safeBag.get(0))) {
                case KEY_BAG -> throw refused(path, "it holds a private key in the clear (a keyBag), not encrypted under its password");
                // EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm, encryptedData }
                case SHROUDED_KEY_BAG -> checkPbes2(sequence(sequence(explicit(safeBag.get(1))).get(0)), "a private key", path);
                case SAFE_CONTENTS_BAG -> {
                    if (depth >= MAX_NESTING)
                        throw refused(path, "its bags are nested too deeply to check");
                    checkSafeContents(explicit(safeBag.get(1)), path, depth + 1);
                }
                default -> {
                    // Certificates and CRLs are public.
                }
            }
        }
    }

    // MacData ::= SEQUENCE { mac DigestInfo { digestAlgorithm, digest }, macSalt, iterations DEFAULT 1 }
    private static void checkMac(List<Der.Value> macData, String path) {
        var algorithm = sequence(sequence(macData.get(0)).get(0));
        var digest = oid(algorithm.get(0));
        if (digest.equals(PBMAC1)) {
            // PBMAC1-params ::= SEQUENCE { keyDerivationFunc, messageAuthScheme }; macData's own
            // salt and iterations aren't used.
            var parameters = sequence(algorithm.get(1));
            var derivation = sequence(parameters.get(0));
            if (!oid(derivation.get(0)).equals(PBKDF2))
                throw refused(path, "its MAC's key is derived with " + name(oid(derivation.get(0))) + ", not PBKDF2");
            var keyLength = checkPbkdf2(sequence(derivation.get(1)), "its MAC", path);
            var scheme = oid(sequence(parameters.get(1)).get(0));
            var outputLength = HMAC_SHA2.get(scheme);
            if (outputLength == null)
                throw refused(path, "its MAC is " + name(scheme) + ", not an HMAC-SHA2");
            if (keyLength < 0)
                throw refused(path, "its MAC's PBKDF2 parameters don't say how long its key is, as RFC 9579 requires");
            if (keyLength < outputLength || keyLength > MAX_MAC_KEY_LENGTH)
                throw refused(path, "its MAC's key is " + (keyLength == Long.MAX_VALUE ? "more than " + Integer.MAX_VALUE : Long.toString(keyLength))
                        + " byte(s); " + outputLength + "-" + MAX_MAC_KEY_LENGTH + " are accepted for " + name(scheme));
            return;
        }

        if (!SHA2.contains(digest))
            throw refused(path, "its MAC is over " + name(digest) + ", not SHA-224, SHA-256, SHA-384 or SHA-512");
        checkSalt(macData.get(1), "its MAC", path);
        checkIterations(macData.size() > 2 ? integer(macData.get(2)) : 1, "its MAC", path);
    }

    // AlgorithmIdentifier { PBES2, PBES2-params ::= SEQUENCE { keyDerivationFunc, encryptionScheme } }
    private static void checkPbes2(List<Der.Value> algorithm, String what, String path) {
        var scheme = oid(algorithm.get(0));
        if (!scheme.equals(PBES2))
            throw refused(path, what + " is encrypted with " + name(scheme) + ", not PBES2 (PBKDF2 with HMAC-SHA224/256/384/512, then AES-128 or AES-256)");
        var parameters = sequence(algorithm.get(1));
        var derivation = sequence(parameters.get(0));
        if (!oid(derivation.get(0)).equals(PBKDF2))
            throw refused(path, "the key for " + what + " is derived with " + name(oid(derivation.get(0))) + ", not PBKDF2");
        checkPbkdf2(sequence(derivation.get(1)), what, path);
        var cipher = oid(sequence(parameters.get(1)).get(0));
        if (!AES_CBC.contains(cipher))
            throw refused(path, what + " is encrypted with " + name(cipher) + ", not AES-128 or AES-256 in CBC mode");
    }

    // PBKDF2-params ::= SEQUENCE { salt, iterationCount, keyLength INTEGER OPTIONAL, prf DEFAULT hmacWithSHA1 }
    // Read by position, as the JDK reads it: an element out of place, or one after the PRF, makes
    // the structure one that can't be checked. Returns the key length, or -1 if there is none.
    private static long checkPbkdf2(List<Der.Value> parameters, String what, String path) {
        if (parameters.size() < 2 || parameters.size() > 4)
            throw new IllegalArgumentException("PBKDF2-params has " + parameters.size() + " elements.");
        checkSalt(parameters.get(0), what, path);
        checkIterations(integer(parameters.get(1)), what, path);

        var next = 2;
        var keyLength = -1L;
        if (next < parameters.size() && parameters.get(next).tag() == INTEGER) {
            keyLength = integer(parameters.get(next++));
            if (keyLength < 0)
                throw new IllegalArgumentException("A negative PBKDF2 key length.");
        }
        var prf = HMAC_SHA1;
        if (next < parameters.size()) {
            var algorithm = sequence(parameters.get(next++));
            prf = oid(algorithm.get(0));
        }
        if (next != parameters.size())
            throw new IllegalArgumentException("PBKDF2-params has elements after its PRF.");
        if (!HMAC_SHA2.containsKey(prf))
            throw refused(path, "PBKDF2 for " + what + " uses " + name(prf) + ", not HMAC-SHA224, 256, 384 or 512");
        return keyLength;
    }

    private static void checkSalt(Der.Value salt, String what, String path) {
        if (salt.tag() != OCTET_STRING)
            throw new IllegalArgumentException("A salt isn't an OCTET STRING.");
        if (salt.length() < PemKeys.MIN_SALT_LENGTH)
            throw refused(path, "the salt for " + what + " is " + salt.length() + " byte(s); at least " + PemKeys.MIN_SALT_LENGTH + " are required");
    }

    private static void checkIterations(long iterations, String what, String path) {
        if (iterations < PemKeys.MIN_ITERATIONS || iterations > PemKeys.MAX_ITERATIONS)
            throw refused(path, what + " asks for " + (iterations == Long.MAX_VALUE ? "more than " + Integer.MAX_VALUE : Long.toString(iterations))
                    + " iterations; " + PemKeys.MIN_ITERATIONS + "-" + PemKeys.MAX_ITERATIONS + " are accepted");
    }

    private static CryptographicException refused(String path, String why) {
        return new CryptographicException("The PKCS#12 file '" + quoted(path) + "' isn't accepted: " + why + ". " + Character.toUpperCase(REEXPORT.charAt(0))
                + REEXPORT.substring(1) + ".");
    }

    private static String name(String oid) {
        var name = NAMES.get(oid);
        return name == null ? oid : name + " (" + oid + ")";
    }

    private static List<Der.Value> sequence(Der.Value value) {
        if (value.tag() != Der.SEQUENCE)
            throw new IllegalArgumentException("Not a SEQUENCE.");
        return value.children();
    }

    // The one value inside an explicit [0] tag.
    private static Der.Value explicit(Der.Value value) {
        if (value.tag() != EXPLICIT_0)
            throw new IllegalArgumentException("Not an explicit [0].");
        return whole(value);
    }

    // The one value encoded inside a primitive OCTET STRING.
    private static Der.Value inner(Der.Value value) {
        if (value.tag() != OCTET_STRING)
            throw new IllegalArgumentException("Not a primitive OCTET STRING.");
        return whole(value);
    }

    private static Der.Value whole(Der.Value value) {
        var end = value.offset() + value.length();
        var inside = Der.read(value.buffer(), value.offset(), end);
        if (inside.offset() + inside.length() != end)
            throw new IllegalArgumentException("DER has trailing data.");
        return inside;
    }

    private static String oid(Der.Value value) {
        return PemKeys.oidToString(value);
    }

    // A non-negative INTEGER; Long.MAX_VALUE for one too large to matter.
    private static long integer(Der.Value value) {
        if (value.tag() != INTEGER || value.length() == 0)
            throw new IllegalArgumentException("Not an INTEGER.");
        if (value.buffer()[value.offset()] < 0)
            return -1;
        if (value.length() > 5)
            return Long.MAX_VALUE;
        long result = 0;
        for (var i = 0; i < value.length(); i++)
            result = (result << 8) | (value.buffer()[value.offset() + i] & 0xFF);
        return result;
    }

    // Text from configuration, a file or a certificate, as a message may quote it (LogText.quote).
    private static String quoted(Object value) {
        return LogText.quote(String.valueOf(value), LogText.MAX_QUOTED_PATH_LENGTH);
    }
}
