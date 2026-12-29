package io.github.runsecure.hkdfguard.options.certificate;

import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.diagnostics.LogText;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.RSAPrivateCrtKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.EncryptedPrivateKeyInfo;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;
import javax.security.auth.DestroyFailedException;

/**
 * A PKCS#8 private key from a PEM file: "ENCRYPTED PRIVATE KEY", decrypted with its password through
 * the JDK's PBES2 cipher - PBKDF2 with HMAC-SHA224/256/384/512, then AES-128 or AES-256 in CBC mode,
 * what OpenSSL 3 and .NET write - or, only when no password is given, a plain "PRIVATE KEY". Any
 * other scheme the file names (PBES1, the PKCS#12 PBE schemes, DES, RC2, RC4, PBKDF2 with HMAC-SHA1)
 * is refused before the password is used, as is an iteration count over
 * {@link #MAX_ITERATIONS}, so a hostile file can't make startup derive a key for hours, one under
 * {@link #MIN_ITERATIONS}, or a salt shorter than {@link #MIN_SALT_LENGTH} bytes: a key "encrypted"
 * with one iteration is protected by its password in name only. The file
 * is read as bytes, never as a String, and every buffer that held the decrypted key is zeroed: the
 * DER, and the PBE key the password derived. The JDK's own copies - inside the PKCS8EncodedKeySpec,
 * and the key object itself - can't be.
 *
 * <p>The password and the key are handed only to the JDK's own providers, asked for by name, so
 * another provider placed before them in the process's list never receives either here (security
 * review J-5). A runtime without one of them fails, naming it, rather than fall back to another.
 */
final class PemKeys {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final String ENCRYPTED = "ENCRYPTED PRIVATE KEY";
    private static final String PLAIN = "PRIVATE KEY";
    private static final String PBES2_OID = "1.2.840.113549.1.5.13";

    /** The most PBKDF2 iterations accepted: far above what OpenSSL (2,048) and .NET write. */
    static final int MAX_ITERATIONS = 10_000_000;

    /**
     * The fewest PBKDF2 iterations accepted: what Windows and .NET write when they export a .pfx, the
     * lowest count a mainstream tool produces (OpenSSL's default is 2,048). It refuses a file weakened on purpose; it is not a count
     * that makes a guessable password safe - use a long random one, or more iterations
     * (openssl's -iter).
     */
    static final int MIN_ITERATIONS = 2_000;

    /** The shortest PBKDF2 salt accepted, in bytes: what OpenSSL writes, and the least RFC 8018 recommends. */
    static final int MIN_SALT_LENGTH = 8;

    // The JDK's names for the PBES2 schemes accepted: PBKDF2 with an HMAC-SHA2, then AES.
    private static final Pattern ALLOWED_PBES2 = Pattern.compile("PBEWithHmacSHA(224|256|384|512)AndAES_(128|256)");

    // The JDK's own providers, asked for by name: which one is first in the process's list is up to
    // whatever else runs in it.
    private static final String PBE_PROVIDER = "SunJCE";
    private static final String RSA_PROVIDER = "SunRsaSign";
    private static final String EC_PROVIDER = "SunEC";
    private static final String DSA_PROVIDER = "SUN";

    private static final String REENCRYPT = "re-encrypt it with openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256";

    // The PKCS#8 algorithms the JDK has a KeyFactory for, by OID.
    private static final Map<String, String> KEY_ALGORITHMS = Map.of(
            "1.2.840.113549.1.1.1", "RSA",
            "1.2.840.113549.1.1.10", "RSASSA-PSS",
            "1.2.840.10045.2.1", "EC",
            "1.3.101.112", "Ed25519",
            "1.3.101.113", "Ed448",
            "1.2.840.10040.4.1", "DSA");

    // The provider of each of KEY_ALGORITHMS' KeyFactory.
    private static final Map<String, String> KEY_PROVIDERS = Map.of(
            "RSA", RSA_PROVIDER,
            "RSASSA-PSS", RSA_PROVIDER,
            "EC", EC_PROVIDER,
            "Ed25519", EC_PROVIDER,
            "Ed448", EC_PROVIDER,
            "DSA", DSA_PROVIDER);

    private PemKeys() {
    }

    /**
     * The private key in {@code pem}.
     *
     * @param pem      the file's bytes; the caller zeroes them
     * @param password the key's password, or {@code null} for a plain key
     * @param path     the file, for messages
     * @throws CryptographicException it holds no such key, the password is wrong, or the key isn't one the JDK reads
     */
    static PrivateKey read(byte[] pem, char[] password, String path) {
        // One key, so the one read is the only one there: an encrypted key read while a plain key
        // sits beside it would leave that plain key unnoticed (security review I-3).
        if (privateKeyBlocks(pem) > 1)
            throw new CryptographicException("'" + quoted(path) + "' holds more than one PEM private key block; it must hold exactly one.");
        var label = password == null ? PLAIN : ENCRYPTED;
        var der = block(pem, label);
        if (der == null) {
            var other = password == null ? ENCRYPTED : PLAIN;
            // Decoded only to learn that it is there - and, when a password was configured, the key
            // itself, in the clear: zeroed before the refusal.
            var otherDer = block(pem, other);
            if (otherDer != null) {
                ArrayUtility.zeroMemory(otherDer);
                throw new CryptographicException(password == null
                        ? "The key in '" + quoted(path) + "' is encrypted, but no File.PasswordSecretName names its password."
                        : "The key in '" + quoted(path) + "' isn't encrypted, but File.PasswordSecretName names a password: encrypt it as PKCS#8 "
                                + "(openssl pkcs8 -topk8 -v2 aes-256-cbc), or unset the password and set File.AllowUnprotectedPrivateKey.");
            }
            throw new CryptographicException("'" + quoted(path) + "' holds no PEM \"" + label + "\" block: the key must be PKCS#8"
                    + (password == null ? "" : ", encrypted") + " (convert a PKCS#1 or SEC1 key with openssl pkcs8 -topk8).");
        }

        byte[] pkcs8 = null;
        try {
            pkcs8 = password == null ? der : decrypt(der, password, path);
            return generate(pkcs8, path);
        } finally {
            ArrayUtility.zeroMemory(der);
            ArrayUtility.zeroMemory(pkcs8);
        }
    }

    /**
     * Whether {@code key} is the private half of {@code publicKey}: the same modulus and exponent for
     * RSA, else a signature it makes that the public key verifies. For a key read from a file, not
     * a store's key handle, which only its own provider can sign with.
     *
     * @throws CryptographicException it isn't a kind of key that can be checked, or the runtime lacks the provider that checks it
     */
    static boolean matches(PrivateKey key, PublicKey publicKey) {
        if (key instanceof RSAPrivateCrtKey rsa)
            return publicKey instanceof RSAPublicKey pub && rsa.getModulus().equals(pub.getModulus()) && rsa.getPublicExponent().equals(pub.getPublicExponent());

        var algorithm = switch (key.getAlgorithm()) {
            case "EC" -> "SHA256withECDSA";
            case "EdDSA", "Ed25519", "Ed448" -> key.getAlgorithm();
            case "DSA" -> "SHA256withDSA";
            default -> throw new CryptographicException("A " + key.getAlgorithm() + " key can't be checked against its certificate.");
        };
        var provider = algorithm.equals("SHA256withDSA") ? DSA_PROVIDER : EC_PROVIDER;
        try {
            var challenge = new byte[32];
            RANDOM.nextBytes(challenge);
            var signer = Signature.getInstance(algorithm, provider);
            signer.initSign(key);
            signer.update(challenge);
            var signature = signer.sign();
            var verifier = Signature.getInstance(algorithm, provider);
            verifier.initVerify(publicKey);
            verifier.update(challenge);
            return verifier.verify(signature);
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new CryptographicException("A " + key.getAlgorithm() + " key can't be checked against its certificate: "
                    + missing(provider, algorithm), e);
        } catch (GeneralSecurityException e) {
            return false;
        }
    }

    private static final byte[] BEGIN = "-----BEGIN ".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] DASHES = "-----".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PRIVATE_KEY = "PRIVATE KEY".getBytes(StandardCharsets.US_ASCII);

    /** Whether any PEM block in {@code pem} is a private key: its label ends in "PRIVATE KEY". */
    static boolean holdsPrivateKey(byte[] pem) {
        return privateKeyBlocks(pem) > 0;
    }

    // How many PEM blocks in pem are a private key of any kind - PRIVATE KEY, ENCRYPTED PRIVATE KEY,
    // RSA PRIVATE KEY, EC PRIVATE KEY... - by their BEGIN lines' labels, without decoding any.
    private static int privateKeyBlocks(byte[] pem) {
        var count = 0;
        for (var at = indexOf(pem, BEGIN, 0); at >= 0; at = indexOf(pem, BEGIN, at + BEGIN.length)) {
            var labelStart = at + BEGIN.length;
            var labelEnd = indexOf(pem, DASHES, labelStart);
            if (labelEnd < 0)
                break;
            if (labelEnd - labelStart >= PRIVATE_KEY.length
                    && Arrays.equals(pem, labelEnd - PRIVATE_KEY.length, labelEnd, PRIVATE_KEY, 0, PRIVATE_KEY.length))
                count++;
        }
        return count;
    }

    // The DER of the first PEM block with label, or null if there is none. Searched as bytes, so the
    // file never becomes a String.
    private static byte[] block(byte[] pem, String label) {
        var begin = ("-----BEGIN " + label + "-----").getBytes(StandardCharsets.US_ASCII);
        var end = ("-----END " + label + "-----").getBytes(StandardCharsets.US_ASCII);
        var start = indexOf(pem, begin, 0);
        if (start < 0)
            return null;
        var bodyStart = start + begin.length;
        var bodyEnd = indexOf(pem, end, bodyStart);
        if (bodyEnd < 0)
            return null;
        try {
            var decoded = Base64.getMimeDecoder().decode(ByteBuffer.wrap(pem, bodyStart, bodyEnd - bodyStart));
            var der = new byte[decoded.remaining()];
            decoded.get(der);
            if (decoded.hasArray())
                ArrayUtility.zeroMemory(decoded.array());
            return der;
        } catch (IllegalArgumentException e) {
            throw new CryptographicException("A PEM \"" + label + "\" block isn't valid Base64.", e);
        }
    }

    private static int indexOf(byte[] haystack, byte[] needle, int from) {
        outer:
        for (var i = from; i <= haystack.length - needle.length; i++) {
            for (var j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j])
                    continue outer;
            }
            return i;
        }
        return -1;
    }

    private static byte[] decrypt(byte[] der, char[] password, String path) {
        EncryptedPrivateKeyInfo info;
        try {
            info = new EncryptedPrivateKeyInfo(der);
        } catch (IOException e) {
            throw new CryptographicException("The key in '" + quoted(path) + "' isn't an encrypted PKCS#8 key.", e);
        }

        // PBES2 names its key derivation and cipher in its parameters: the JDK's cipher name for them
        // ("PBEWithHmacSHA256AndAES_256") is the parameters' toString. They are read here, not taken
        // from info, which reads them with whichever provider is first.
        var parameters = pbes2Parameters(der, path);
        var algorithm = parameters == null ? info.getAlgName() : parameters.toString();
        if (parameters == null || !ALLOWED_PBES2.matcher(algorithm).matches())
            throw new CryptographicException("The key in '" + quoted(path) + "' is encrypted with " + quoted(algorithm) + ", which isn't accepted (PBKDF2 with"
                    + " HMAC-SHA224/256/384/512 and AES-128 or AES-256 is): " + REENCRYPT + ".");
        int iterations;
        int saltLength;
        try {
            var pbe = parameters.getParameterSpec(PBEParameterSpec.class);
            iterations = pbe.getIterationCount();
            saltLength = pbe.getSalt().length;
        } catch (GeneralSecurityException e) {
            throw new CryptographicException("The key in '" + quoted(path) + "' has PBES2 parameters the JDK can't read.", e);
        }
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS)
            throw new CryptographicException("The key in '" + quoted(path) + "' asks for " + iterations + " PBKDF2 iterations; " + MIN_ITERATIONS + "-"
                    + MAX_ITERATIONS + " are accepted: " + REENCRYPT + ".");
        if (saltLength < MIN_SALT_LENGTH)
            throw new CryptographicException("The key in '" + quoted(path) + "' has a PBKDF2 salt of " + saltLength + " byte(s); at least " + MIN_SALT_LENGTH
                    + " are required: " + REENCRYPT + ".");

        var spec = new PBEKeySpec(password);
        javax.crypto.SecretKey key = null;
        try {
            key = SecretKeyFactory.getInstance(algorithm, PBE_PROVIDER).generateSecret(spec);
            var cipher = Cipher.getInstance(algorithm, PBE_PROVIDER);
            cipher.init(Cipher.DECRYPT_MODE, key, parameters);
            return cipher.doFinal(info.getEncryptedData());
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new CryptographicException("The key in '" + quoted(path) + "' can't be decrypted: " + missing(PBE_PROVIDER, algorithm), e);
        } catch (GeneralSecurityException e) {
            throw new CryptographicException("The key in '" + quoted(path) + "' couldn't be decrypted: its password is wrong, or the file is damaged.", e);
        } finally {
            spec.clearPassword();
            if (key != null && !key.isDestroyed()) {
                try {
                    key.destroy();
                } catch (DestroyFailedException e) {
                    // A provider whose PBE key can't be destroyed: nothing more to do.
                }
            }
        }
    }

    // The parameters of the encrypted PKCS#8 key der, or null if its scheme isn't PBES2 or they are
    // ones the JDK doesn't read, such as scrypt's.
    private static AlgorithmParameters pbes2Parameters(byte[] der, String path) {
        byte[] encoded;
        try {
            // EncryptedPrivateKeyInfo ::= SEQUENCE { encryptionAlgorithm AlgorithmIdentifier, encryptedData OCTET STRING }
            // AlgorithmIdentifier ::= SEQUENCE { algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL }
            var scheme = Der.parse(der).children().get(0);
            var oid = scheme.children().get(0);
            if (!PBES2_OID.equals(oidToString(oid)))
                return null;
            encoded = Arrays.copyOfRange(der, oid.offset() + oid.length(), scheme.offset() + scheme.length());
        } catch (RuntimeException e) {
            throw new CryptographicException("The key in '" + quoted(path) + "' isn't an encrypted PKCS#8 key.", e);
        }
        try {
            var parameters = AlgorithmParameters.getInstance("PBES2", PBE_PROVIDER);
            parameters.init(encoded);
            return parameters;
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new CryptographicException("The key in '" + quoted(path) + "' can't be decrypted: " + missing(PBE_PROVIDER, "PBES2"), e);
        } catch (IOException e) {
            return null;
        }
    }

    private static PrivateKey generate(byte[] pkcs8, String path) {
        String oid;
        try {
            // PrivateKeyInfo ::= SEQUENCE { version INTEGER, privateKeyAlgorithm AlgorithmIdentifier, privateKey OCTET STRING, ... }
            var info = Der.parse(pkcs8).children();
            oid = oidToString(info.get(1).children().get(0));
        } catch (RuntimeException e) {
            throw new CryptographicException("The key in '" + quoted(path) + "' couldn't be decrypted: its password is wrong, or it isn't a PKCS#8 key.", e);
        }
        var algorithm = KEY_ALGORITHMS.get(oid);
        if (algorithm == null)
            throw new CryptographicException("The key in '" + quoted(path) + "' is a " + quoted(oid) + " key, which isn't RSA, EC, EdDSA or DSA.");
        var provider = KEY_PROVIDERS.get(algorithm);
        try {
            return KeyFactory.getInstance(algorithm, provider).generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        } catch (NoSuchAlgorithmException | NoSuchProviderException e) {
            throw new CryptographicException("The key in '" + quoted(path) + "' can't be read: " + missing(provider, algorithm), e);
        } catch (GeneralSecurityException e) {
            throw new CryptographicException("The key in '" + quoted(path) + "' isn't a valid " + quoted(algorithm) + " key.", e);
        }
    }

    // Why a key can't be used on a runtime that lacks provider, or algorithm in it.
    private static String missing(String provider, String algorithm) {
        return "this Java runtime has no " + provider + " provider offering " + algorithm
                + ", and a key is never handed to another provider in its place.";
    }

    static String oidToString(Der.Value value) {
        if (value.tag() != Der.OBJECT_IDENTIFIER || value.length() == 0)
            throw new IllegalArgumentException("Not an OBJECT IDENTIFIER.");
        var bytes = value.contents();
        var text = new StringBuilder();
        long component = 0;
        var first = true;
        for (var b : bytes) {
            component = (component << 7) | (b & 0x7F);
            if ((b & 0x80) != 0)
                continue;
            if (first) {
                var top = component < 40 ? 0 : component < 80 ? 1 : 2;
                text.append(top).append('.').append(component - 40L * top);
                first = false;
            } else {
                text.append('.').append(component);
            }
            component = 0;
        }
        return text.toString();
    }

    // Text from configuration, a file or a certificate, as a message may quote it (LogText.quote).
    private static String quoted(Object value) {
        return LogText.quote(String.valueOf(value), LogText.MAX_QUOTED_PATH_LENGTH);
    }
}
