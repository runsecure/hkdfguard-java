package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

class NativeLibraryContractTest {
    /** Every status code, exactly as every platform's hkdfguard.h defines it: {constant, header value}. */
    static Stream<Arguments> sharedStatusCodes() {
        return Stream.of(
                Arguments.of(NativeStatus.INVALID_ARGUMENT.code(), -1),
                Arguments.of(NativeStatus.BUFFER_TOO_SMALL.code(), -2),
                Arguments.of(NativeStatus.PROVIDER_UNAVAILABLE.code(), -3),
                Arguments.of(NativeStatus.PROVIDER_ERROR.code(), -4),
                Arguments.of(NativeStatus.CRYPTO_ERROR.code(), -5),
                Arguments.of(NativeStatus.INTERNAL_ERROR.code(), -6),
                Arguments.of(NativeStatus.INVALID_SERVICE_NAME.code(), -8),
                Arguments.of(NativeStatus.POLICY_INVALID.code(), -9),
                Arguments.of(NativeStatus.PAYLOAD_MALFORMED.code(), -10),
                Arguments.of(NativeStatus.PAYLOAD_AUTH_FAILED.code(), -11),
                Arguments.of(NativeStatus.PAYLOAD_UNSUPPORTED.code(), -12),
                Arguments.of(NativeStatus.PAYLOAD_VERSION_REFUSED.code(), -13),
                Arguments.of(NativeStatus.KEK_FINGERPRINT_MISMATCH.code(), -16),
                Arguments.of(NativeStatus.KEK_NOT_FOUND.code(), -17),
                Arguments.of(NativeStatus.KEK_ACCESS_DENIED.code(), -18),
                Arguments.of(NativeStatus.KEK_INVALID.code(), -19),
                Arguments.of(NativeStatus.PROCESS_HARDENING_FAILED.code(), -20),
                Arguments.of(NativeStatus.FILE_NOT_FOUND.code(), -32),
                Arguments.of(NativeStatus.FILE_ACCESS_DENIED.code(), -33),
                Arguments.of(NativeStatus.FILE_IO.code(), -34),
                Arguments.of(NativeStatus.FILE_TOO_SHORT.code(), -35),
                Arguments.of(NativeStatus.FILE_TOO_LONG.code(), -36),
                Arguments.of(NativeStatus.FILE_PLAINTEXT_KEY.code(), -37),
                Arguments.of(NativeStatus.FILE_MALFORMED.code(), -38),
                Arguments.of(NativeStatus.FILE_UNTRUSTED.code(), -39),
                Arguments.of(NativeStatus.FILE_OUTSIDE_ROOTS.code(), -40),
                Arguments.of(NativeStatus.WIN_GROUP_INVALID.code(), -64),
                Arguments.of(NativeStatus.LINUX_GROUP_INVALID.code(), -80),
                Arguments.of(NativeStatus.MAC_ACCESS_CONTROL_CREATION_FAILED.code(), -96),
                Arguments.of(NativeStatus.MAC_KEY_GENERATION_FAILED.code(), -97),
                Arguments.of(NativeStatus.MAC_KEYCHAIN_WRITE_FAILED.code(), -98),
                Arguments.of(NativeStatus.MAC_KEK_VERIFICATION_FAILED.code(), -99),
                Arguments.of(NativeStatus.MAC_KEYCHAIN_READ_FAILED.code(), -100),
                Arguments.of(NativeStatus.SESSION_SUSPENDED.code(), -112),
                Arguments.of(NativeStatus.SESSION_LIMIT_REACHED.code(), -113),
                Arguments.of(NativeStatus.ENCRYPTION_LIMIT_REACHED.code(), -114),
                Arguments.of(NativeStatus.ALGORITHM_UNSUPPORTED.code(), -115),
                Arguments.of(NativeStatus.CIPHERTEXT_MALFORMED.code(), -116),
                Arguments.of(NativeStatus.CIPHERTEXT_AUTH_FAILED.code(), -117),
                Arguments.of(NativeStatus.MEMORY_PROTECTION_FAILED.code(), -118),
                Arguments.of(NativeStatus.KEY_ROTATION_REQUIRED.code(), -119),
                Arguments.of(NativeStatus.PAYLOAD_EXPIRED.code(), -120),
                Arguments.of(NativeStatus.DELIVERY_UNSUPPORTED.code(), -128),
                Arguments.of(NativeStatus.DELIVERY_KEY_NOT_FOUND.code(), -129),
                Arguments.of(NativeStatus.ENVELOPE_MALFORMED.code(), -130),
                Arguments.of(NativeStatus.ENVELOPE_WRONG_SERVICE.code(), -131),
                Arguments.of(NativeStatus.ENVELOPE_WRONG_DELIVERY_KEY.code(), -132),
                Arguments.of(NativeStatus.ENVELOPE_SIGNER_UNTRUSTED.code(), -133),
                Arguments.of(NativeStatus.ENVELOPE_SIGNATURE_INVALID.code(), -134),
                Arguments.of(NativeStatus.ENVELOPE_EXPIRED.code(), -135),
                Arguments.of(NativeStatus.ENVELOPE_REPLAYED.code(), -136),
                Arguments.of(NativeStatus.ENVELOPE_AUTH_FAILED.code(), -137),
                Arguments.of(NativeStatus.SIGNED_DELIVERY_REQUIRED.code(), -138));
    }

    private static int[] definedCodes() {
        return sharedStatusCodes().mapToInt(arguments -> (int) arguments.get()[1]).toArray();
    }

    private static AbstractHkdfGuardNativeLibrary libraryFor(String platform) {
        return switch (platform) {
            case "Windows" -> new WindowsHkdfGuardNativeLibrary();
            case "Linux" -> new LinuxHkdfGuardNativeLibrary();
            default -> new MacOsHkdfGuardNativeLibrary();
        };
    }

    @Test
    void sharedConstants_MatchTheNativeHeaders() {
        assertEquals(284, AbstractHkdfGuardNativeLibrary.WRAPPED_MAX_LENGTH);
        assertEquals(0, AbstractHkdfGuardNativeLibrary.OK);
        assertEquals(0x1, AbstractHkdfGuardNativeLibrary.HARDEN_REQUIRE_PROTECTED_SIGNATURE);
    }

    @ParameterizedTest
    @CsvSource({"Windows, access lists", "Linux, ptrace", "macOS, Hardened Runtime"})
    void eachPlatform_DescribesAHardeningFailureInItsOwnTerms(String platform, String hint) {
        var description = libraryFor(platform).describeStatus(NativeStatus.PROCESS_HARDENING_FAILED.code());

        assertTrue(description.startsWith("process hardening failed: "), description);
        assertTrue(description.contains(hint), description);
    }

    @ParameterizedTest
    @MethodSource("sharedStatusCodes")
    void theStatusCodes_MatchTheNativeHeader(int constant, int expected) {
        assertEquals(expected, constant);
    }

    @ParameterizedTest
    @ValueSource(strings = {"Windows", "Linux", "macOS"})
    void everyPlatform_DescribesEveryDefinedStatus_AndNothingElse(String platform) {
        var library = libraryFor(platform);

        for (var status : definedCodes()) {
            var description = library.describeStatus(status);
            assertFalse(description == null || description.isEmpty(), platform + ": no description for " + status);
        }

        // Reserved and unassigned codes, and anything positive or zero, have no meaning to describe.
        var defined = definedCodes();
        IntStream.rangeClosed(-160, 1)
                .filter(status -> IntStream.of(defined).noneMatch(code -> code == status))
                .forEach(status -> assertNull(library.describeStatus(status), platform + ": described reserved status " + status));
    }

    @ParameterizedTest
    @ValueSource(strings = {"Windows", "Linux", "macOS"})
    void everyPlatform_SaysHowToProvisionAMissingKek(String platform) {
        assertTrue(libraryFor(platform).describeStatus(NativeStatus.KEK_NOT_FOUND.code()).contains("provision"));
    }

    @Test
    void windows_SaysWhichGroupGrantsAccessToAKek() {
        var description = new WindowsHkdfGuardNativeLibrary().describeStatus(NativeStatus.KEK_ACCESS_DENIED.code());

        assertTrue(description.contains("not authorized"));
        assertTrue(description.contains("HkdfGuardUsers"));
        assertTrue(description.contains("KeyUseGroups"));
    }

    @Test
    void windows_NamesTheMachinePolicyKey() {
        assertTrue(new WindowsHkdfGuardNativeLibrary().describeStatus(NativeStatus.POLICY_INVALID.code())
                .contains("HKLM\\Software\\Policies\\HkdfGuard"));
    }

    @Test
    void windows_NamesTheCurrentCommandLineTool() {
        var description = new WindowsHkdfGuardNativeLibrary().describeStatus(NativeStatus.KEK_NOT_FOUND.code());

        assertTrue(description.contains("hkdfguard provision"));
        assertFalse(description.contains("v1-initialize"));
    }

    @Test
    void windows_NamesThePolicyThatSelectsThePayloadVersion() {
        var library = new WindowsHkdfGuardNativeLibrary();

        assertTrue(library.describeStatus(NativeStatus.PAYLOAD_VERSION_REFUSED.code()).contains("ClassicalMode"));
        assertTrue(library.describeStatus(NativeStatus.PROVIDER_UNAVAILABLE.code()).contains("ClassicalMode"));
    }

    @Test
    void linux_NamesThePolicyFile_AndTheCurrentCommandLineTool() {
        var library = new LinuxHkdfGuardNativeLibrary();

        assertTrue(library.describeStatus(NativeStatus.POLICY_INVALID.code()).contains("/etc/hkdfguard/policy.toml"));
        assertTrue(library.describeStatus(NativeStatus.KEK_FINGERPRINT_MISMATCH.code()).contains("different KEK"));
        assertTrue(library.describeStatus(NativeStatus.KEK_NOT_FOUND.code()).contains("hkdfguard provision"));
    }

    @Test
    void macOs_NamesTheKeychain() {
        var library = new MacOsHkdfGuardNativeLibrary();

        assertTrue(library.describeStatus(NativeStatus.KEK_ACCESS_DENIED.code()).contains("keychain"));
        assertTrue(library.describeStatus(NativeStatus.PROVIDER_UNAVAILABLE.code()).contains("Secure Enclave"));
    }

    @Test
    void macOs_NamesThePolicyThatRefusesAPayloadSuite() {
        assertTrue(new MacOsHkdfGuardNativeLibrary().describeStatus(NativeStatus.PAYLOAD_UNSUPPORTED.code())
                .contains("RequirePostQuantum"));
    }

    @Test
    void aPlatformFallsBackToTheSharedDescriptions() {
        for (var platform : new String[] {"Windows", "Linux", "macOS"})
            assertEquals(NativeStatus.FILE_NOT_FOUND.description(), libraryFor(platform).describeStatus(NativeStatus.FILE_NOT_FOUND.code()));
    }

    @Test
    void aPlaintextKeyFile_IsDescribedAsAKeyExposure() {
        assertTrue(libraryFor("Linux").describeStatus(NativeStatus.FILE_PLAINTEXT_KEY.code()).contains("key exposure"));
    }

    @Test
    void everyStatus_IsFoundByItsCode_AndDescribed() {
        for (var status : NativeStatus.values()) {
            assertSame(status, NativeStatus.fromCode(status.code()));
            if (status != NativeStatus.OK)
                assertFalse(status.description() == null || status.description().isEmpty(), status + " has no description");
        }
        assertNull(NativeStatus.OK.description());
        assertNull(NativeStatus.fromCode(-7));
    }

    @Test
    void notSupported_IsJavasOwnCode_AndSaysToInstall094() {
        assertEquals(Integer.MIN_VALUE, NativeStatus.NOT_SUPPORTED.code());
        assertTrue(NativeStatus.NOT_SUPPORTED.description().contains("0.9.4"));
    }

    @ParameterizedTest
    @CsvSource({"Windows, KeyRootPaths", "Linux, [key_files] roots", "macOS, KeyFileRoots"})
    void eachPlatform_NamesWhereItsKeyFileRootsAreSet(String platform, String setting) {
        var description = libraryFor(platform).describeStatus(NativeStatus.FILE_OUTSIDE_ROOTS.code());

        assertTrue(description.contains(setting), description);
        assertTrue(description.contains("was not opened"), description);
    }

    @ParameterizedTest
    @CsvSource({"Windows, PayloadEncryptMaxAgeSeconds, PayloadMaxAgeSeconds", "Linux, encrypt_max_age_seconds, max_age_seconds",
            "macOS, PayloadEncryptMaxAgeSeconds, PayloadMaxAgeSeconds"})
    void eachPlatform_NamesItsAgeLimits(String platform, String encryptLimit, String limit) {
        assertTrue(libraryFor(platform).describeStatus(NativeStatus.KEY_ROTATION_REQUIRED.code()).contains(encryptLimit));
        assertTrue(libraryFor(platform).describeStatus(NativeStatus.PAYLOAD_EXPIRED.code()).contains(limit));
    }

    @Test
    void aFileWrittenBeforeThePayloadChange_IsToBeWrappedAgain() {
        for (var status : new NativeStatus[] {NativeStatus.FILE_TOO_SHORT, NativeStatus.FILE_MALFORMED, NativeStatus.PAYLOAD_MALFORMED})
            assertTrue(status.description().contains("must be wrapped again"), status.toString());
    }
}
