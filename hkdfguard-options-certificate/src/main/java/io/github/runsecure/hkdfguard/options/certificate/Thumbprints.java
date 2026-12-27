package io.github.runsecure.hkdfguard.options.certificate;

import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.HexFormat;
import java.util.Locale;

/**
 * The thumbprint rule {@link CertificateOptions#getThumbprint()} follows: a certificate's SHA-1 (40
 * hex digits) or SHA-256 (64 hex digits) hash, written however an administrator copied it.
 */
final class Thumbprints {
    /** The longest thumbprint, separators and all, that is read. */
    static final int MAX_LENGTH = 256;

    private Thumbprints() {
    }

    /**
     * The thumbprint as upper-case hex alone, with spaces, tabs, colons, hyphens and the invisible
     * direction marks Windows' certificate dialog copies along removed; null if what's left isn't 40
     * or 64 hex digits, or if {@code thumbprint} is null.
     */
    static String normalize(String thumbprint) {
        if (thumbprint == null || thumbprint.length() > MAX_LENGTH)
            return null;
        var hex = new StringBuilder(64);
        for (var i = 0; i < thumbprint.length(); i++) {
            var c = thumbprint.charAt(i);
            if (isIgnored(c))
                continue;
            if (!HexFormat.isHexDigit(c))
                return null;
            hex.append(c);
        }
        return hex.length() == 40 || hex.length() == 64 ? hex.toString().toUpperCase(Locale.ROOT) : null;
    }

    // By number: U+200E, U+200F and U+FEFF can't be seen in source.
    private static boolean isIgnored(char c) {
        return c == ' ' || c == '\t' || c == ':' || c == '-' || c == 0x200E || c == 0x200F || c == 0xFEFF;
    }

    /** Whether the certificate's hash - SHA-1 or SHA-256, by the normalized thumbprint's length - is it. */
    static boolean matches(X509Certificate certificate, String normalized) {
        return hash(certificate, normalized.length() == 40 ? "SHA-1" : "SHA-256").equals(normalized);
    }

    /** The certificate's SHA-1 thumbprint, as Windows and macOS show it: upper-case hex. */
    static String of(X509Certificate certificate) {
        return hash(certificate, "SHA-1");
    }

    private static String hash(X509Certificate certificate, String algorithm) {
        try {
            return HexFormat.of().withUpperCase().formatHex(MessageDigest.getInstance(algorithm).digest(certificate.getEncoded()));
        } catch (CertificateEncodingException | NoSuchAlgorithmException e) {
            throw new CryptographicException("The certificate's thumbprint couldn't be computed.", e);
        }
    }
}
