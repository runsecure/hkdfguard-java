package io.github.runsecure.hkdfguard.options.certificate;

import java.io.ByteArrayOutputStream;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.Security;
import java.security.cert.X509Certificate;

/** PKCS#12 files protected as old tools protected them, written by the JDK under its keystore.pkcs12.* properties. */
final class Pkcs12PolicyTestFiles {
    private static final String[][] LEGACY = {
            {"keystore.pkcs12.keyProtectionAlgorithm", "PBEWithSHA1AndDESede"},
            {"keystore.pkcs12.certProtectionAlgorithm", "PBEWithSHA1AndRC2_40"},
            {"keystore.pkcs12.macAlgorithm", "HmacPBESHA1"}};

    private Pkcs12PolicyTestFiles() {
    }

    /** What OpenSSL 1.x and a Windows "TripleDES-SHA1" export write: triple DES, 40-bit RC2 and a SHA-1 MAC. */
    static synchronized byte[] legacy(KeyPair key, X509Certificate certificate, char[] password) throws Exception {
        var saved = new String[LEGACY.length];
        try {
            for (var i = 0; i < LEGACY.length; i++) {
                saved[i] = Security.getProperty(LEGACY[i][0]);
                Security.setProperty(LEGACY[i][0], LEGACY[i][1]);
            }
            var keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            keyStore.setKeyEntry("tls", key.getPrivate(), password, new X509Certificate[] {certificate});
            var out = new ByteArrayOutputStream();
            keyStore.store(out, password);
            return out.toByteArray();
        } finally {
            for (var i = 0; i < LEGACY.length; i++)
                Security.setProperty(LEGACY[i][0], saved[i] == null ? "" : saved[i]);
        }
    }
}
