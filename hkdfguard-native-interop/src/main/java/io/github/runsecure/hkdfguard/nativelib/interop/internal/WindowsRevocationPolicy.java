package io.github.runsecure.hkdfguard.nativelib.interop.internal;

/**
 * What the Windows loader's revocation pass ({@code Win32.checkRevocation}) decides: the load is
 * refused only when Windows definitively reports a certificate in the signer's chain revoked, or
 * distrusted by this machine (in an Untrusted Certificates store). Any other result - success, revocation servers unreachable, no revocation information, or any other
 * failure - lets the load continue, so a host with no network still starts. The signature and the
 * pinned signer were already validated by the first pass; this pass only adds revocation.
 * No Windows calls, so it is tested on every platform.
 */
final class WindowsRevocationPolicy {
    /** CERT_E_REVOKED: a certificate was explicitly revoked by its issuer. */
    static final int CERTIFICATE_REVOKED = 0x800B010C;

    /** CRYPT_E_REVOKED: the same, as the revocation provider reports it. */
    static final int CRYPT_REVOKED = 0x80092010;

    /** TRUST_E_EXPLICIT_DISTRUST: a certificate is in one of this machine's Untrusted Certificates stores. */
    static final int EXPLICIT_DISTRUST = 0x800B0111;

    private WindowsRevocationPolicy() {
    }

    /** Whether a revocation pass that returned {@code status} refuses the load. */
    static boolean refuses(int status) {
        return status == CERTIFICATE_REVOKED || status == CRYPT_REVOKED || status == EXPLICIT_DISTRUST;
    }

    /**
     * Throws if {@code status} refuses loading {@code path}.
     *
     * @throws SecurityException a certificate in the signer's chain has been revoked, or is explicitly distrusted
     */
    static void verify(String path, int status) {
        if (status == EXPLICIT_DISTRUST)
            throw new SecurityException("'" + path + "' is signed with a certificate this machine explicitly distrusts (it is in an Untrusted Certificates store); refusing to load it.");
        if (refuses(status))
            throw new SecurityException("'" + path + "' is signed with a certificate that has been revoked; refusing to load it. Install a current release.");
    }
}
