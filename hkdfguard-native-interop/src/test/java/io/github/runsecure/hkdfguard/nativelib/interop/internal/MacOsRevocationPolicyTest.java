package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

// The decision only - no macOS calls - so it runs on every platform.
class MacOsRevocationPolicyTest {
    private static final String PATH = "/Library/Application Support/HkdfGuard/v1/libhkdfguard.dylib";

    @ParameterizedTest
    @ValueSource(ints = {
            -67820,      // errSecCertificateRevoked
            -66992,      // errSecCSRevokedNotarization
            -2147409652, // CSSMERR_TP_CERT_REVOKED
    })
    void aRevocation_RefusesTheLoad(int status) {
        assertTrue(MacOsRevocationPolicy.refuses(status));

        var ex = assertThrows(SecurityException.class, () -> MacOsNativeLibraryLoader.verifyNotRevoked(PATH, (path, requirement) -> {
            assertEquals(PATH, path);
            assertEquals(MacOsNativeLibraryLoader.CODE_REQUIREMENT, requirement);
            return status;
        }));
        assertTrue(ex.getMessage().contains(PATH), ex.getMessage());
        assertTrue(ex.getMessage().contains("revoked"), ex.getMessage());
    }

    @ParameterizedTest
    @ValueSource(ints = {
            0,           // success: checked, not revoked
            -67635,      // errSecIncompleteCertRevocationCheck: no definite answer
            -2147409654, // another trust policy result
            -67050,      // errSecCSReqFailed: the first pass's to refuse
            -1,          // the check couldn't be made
    })
    void anyOtherResult_LetsTheLoadContinue(int status) {
        assertFalse(MacOsRevocationPolicy.refuses(status));
        assertDoesNotThrow(() -> MacOsNativeLibraryLoader.verifyNotRevoked(PATH, (path, requirement) -> status));
    }
}
