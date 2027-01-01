/**
 * Where one certificate and its private key are opened from, as plain data:
 * {@link io.github.runsecure.hkdfguard.options.certificate.CertificateOptions} is read from
 * configuration, checked by
 * {@link io.github.runsecure.hkdfguard.options.certificate.CertificateOptionsValidator}, and opened by
 * {@link io.github.runsecure.hkdfguard.options.certificate.CertificateOptionsLoader} into a
 * {@link io.github.runsecure.hkdfguard.options.certificate.LoadedCertificate}. A certificate, key or
 * PKCS#12 file is read through {@code hkdfguard-securefile}'s TrustedFile, so grant that module, and
 * io.github.runsecure.hkdfguard.platform, native access with the JVM option
 * {@code --enable-native-access=io.github.runsecure.hkdfguard.securefile,io.github.runsecure.hkdfguard.platform}.
 */
module io.github.runsecure.hkdfguard.options.certificate {
    requires transitive io.github.runsecure.hkdfguard.abstractions;
    requires transitive io.github.runsecure.hkdfguard.securefile;

    exports io.github.runsecure.hkdfguard.options.certificate;
}
