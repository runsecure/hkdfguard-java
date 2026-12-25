package io.github.runsecure.hkdfguard.nativelib.interop.internal;

/**
 * What the macOS loader's revocation pass ({@code MacOsNative.checkCodeSignatureRevocation})
 * decides, as {@link WindowsRevocationPolicy} does on Windows: the load is refused only when macOS
 * definitively reports the signing certificate, or the notarization, revoked. Any other result -
 * success, Apple's servers unreachable, an incomplete check - lets the load continue, so a host with
 * no network still starts. The signature and the requirement were already validated by the first
 * pass; this pass only adds revocation. No macOS calls, so it is tested on every platform.
 */
final class MacOsRevocationPolicy {
    /** errSecCertificateRevoked: a certificate in the signer's chain was revoked. */
    static final int CERTIFICATE_REVOKED = -67820;

    /** errSecCSRevokedNotarization: Apple's notarization service reports the code revoked. */
    static final int NOTARIZATION_REVOKED = -66992;

    /** CSSMERR_TP_CERT_REVOKED: the same verdict as the older trust policy reports it. */
    static final int TRUST_POLICY_CERTIFICATE_REVOKED = -2147409652;

    private MacOsRevocationPolicy() {
    }

    /** Whether a revocation pass that returned {@code status} refuses the load. */
    static boolean refuses(int status) {
        return status == CERTIFICATE_REVOKED || status == NOTARIZATION_REVOKED || status == TRUST_POLICY_CERTIFICATE_REVOKED;
    }

    /**
     * Throws if {@code status} refuses loading {@code path}.
     *
     * @throws SecurityException the signing certificate or notarization has been revoked
     */
    static void verify(String path, int status) {
        if (refuses(status))
            throw new SecurityException("'" + path + "' is signed with a certificate, or notarized under a ticket, that has been revoked (OSStatus "
                    + status + "); refusing to load it. Install a current release.");
    }
}
