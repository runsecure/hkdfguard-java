package io.github.runsecure.hkdfguard.nativelib;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import io.github.runsecure.hkdfguard.abstractions.InvalidKeyFileException;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.nativelib.NativeErrors.Phase;
import io.github.runsecure.hkdfguard.nativelib.NativeErrors.Platform;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.io.IOException;
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * Every row of spec §11, in the Java types of the port plan's §3: what each native status becomes
 * when a key is opened, and during an encrypt or decrypt.
 */
class NativeErrorsTest {
    private static final String SERVICE = "com.example.orders";
    private static final String PATH = FakeNativeAead.path("orders-v1.key");
    private static final NativeKeyIdentity KEY_FILE = NativeKeyIdentity.forKeyFile(SERVICE, PATH, AeadAlgorithm.CHACHA20_POLY1305);
    private static final NativeKeyIdentity WRAPPED = NativeKeyIdentity.forWrappedKey(SERVICE, AeadAlgorithm.AES_256_GCM);

    private final FakeNativeAead nativeAead = new FakeNativeAead();

    /** status; on open; during an operation (a file status: CryptographicException, its cause the open type). */
    static Stream<Arguments> rows() {
        return Stream.of(
                Arguments.of(NativeStatus.FILE_NOT_FOUND, NoSuchFileException.class, CryptographicException.class),
                Arguments.of(NativeStatus.FILE_ACCESS_DENIED, AccessDeniedException.class, CryptographicException.class),
                Arguments.of(NativeStatus.FILE_UNTRUSTED, AccessDeniedException.class, CryptographicException.class),
                Arguments.of(NativeStatus.FILE_OUTSIDE_ROOTS, AccessDeniedException.class, CryptographicException.class),
                Arguments.of(NativeStatus.FILE_TOO_SHORT, InvalidKeyFileException.class, CryptographicException.class),
                Arguments.of(NativeStatus.FILE_TOO_LONG, InvalidKeyFileException.class, CryptographicException.class),
                Arguments.of(NativeStatus.FILE_PLAINTEXT_KEY, InvalidKeyFileException.class, CryptographicException.class),
                Arguments.of(NativeStatus.FILE_MALFORMED, InvalidKeyFileException.class, CryptographicException.class),
                Arguments.of(NativeStatus.FILE_IO, IOException.class, CryptographicException.class),
                Arguments.of(NativeStatus.SESSION_SUSPENDED, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.SESSION_LIMIT_REACHED, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.ENCRYPTION_LIMIT_REACHED, EncryptionLimitReachedException.class, EncryptionLimitReachedException.class),
                Arguments.of(NativeStatus.KEY_ROTATION_REQUIRED, EncryptionLimitReachedException.class, EncryptionLimitReachedException.class),
                Arguments.of(NativeStatus.PAYLOAD_EXPIRED, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.ALGORITHM_UNSUPPORTED, UnsupportedOperationException.class, CryptographicException.class),
                Arguments.of(NativeStatus.CIPHERTEXT_MALFORMED, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.CIPHERTEXT_AUTH_FAILED, AuthenticationTagMismatchException.class, AuthenticationTagMismatchException.class),
                Arguments.of(NativeStatus.PAYLOAD_AUTH_FAILED, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.PAYLOAD_MALFORMED, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.PAYLOAD_UNSUPPORTED, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.KEK_FINGERPRINT_MISMATCH, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.KEK_NOT_FOUND, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.KEK_ACCESS_DENIED, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.MEMORY_PROTECTION_FAILED, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.NOT_SUPPORTED, UnsupportedOperationException.class, UnsupportedOperationException.class),
                Arguments.of(NativeStatus.INVALID_ARGUMENT, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.BUFFER_TOO_SMALL, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.INTERNAL_ERROR, CryptographicException.class, CryptographicException.class),
                Arguments.of(NativeStatus.POLICY_INVALID, CryptographicException.class, CryptographicException.class));
    }

    @ParameterizedTest
    @MethodSource("rows")
    void eachStatus_OnOpen_IsItsRowsException_NamingTheKeyAndTheCode(NativeStatus status, Class<? extends Exception> onOpen) {
        var e = NativeErrors.CURRENT.map(status, Phase.OPEN, KEY_FILE, nativeAead);

        assertEquals(onOpen, e.getClass());
        assertNamesTheKey(status, e.getMessage());
        if (status != NativeStatus.CIPHERTEXT_AUTH_FAILED)
            assertTrue(e.getMessage().contains("(native status " + status.name() + ", " + status.code() + ")"), e.getMessage());
    }

    @ParameterizedTest
    @MethodSource("rows")
    void eachStatus_DuringAnOperation_IsItsRowsException_AFileStatusWrapped(NativeStatus status, Class<? extends Exception> onOpen,
            Class<? extends Exception> duringOperation) {
        for (var phase : new Phase[] {Phase.ENCRYPT, Phase.DECRYPT}) {
            var e = NativeErrors.CURRENT.mapOperation(status, phase, KEY_FILE, nativeAead);

            assertEquals(duringOperation, e.getClass());
            assertNamesTheKey(status, e.getMessage());
            if (status.name().startsWith("FILE_")) {
                assertEquals(onOpen, e.getCause().getClass());
                assertTrue(e.getMessage().contains("could not be reopened"), e.getMessage());
            }
        }
    }

    // The key in full - unless the status is a failed authentication, which names only its kind.
    private static void assertNamesTheKey(NativeStatus status, String message) {
        if (NativeErrors.isAuthenticationFailure(status)) {
            assertTrue(message.startsWith("A key file: "), message);
            assertFalse(message.contains(PATH) || message.contains(SERVICE), message);
        } else {
            assertTrue(message.contains(KEY_FILE.toString()), message);
        }
    }

    @ParameterizedTest
    @EnumSource(value = NativeStatus.class, names = {"CIPHERTEXT_AUTH_FAILED", "PAYLOAD_AUTH_FAILED", "ENVELOPE_AUTH_FAILED"})
    void aFailedAuthentication_NamesOnlyTheKindOfKey_UnlessSensitiveLoggingIsOn(NativeStatus status) {
        var ephemeral = NativeKeyIdentity.forWrappedKey(SERVICE, AeadAlgorithm.AES_256_GCM);
        var secret = NativeKeyIdentity.forSecret(SERVICE, PATH, "tls-private-key");

        for (var phase : new Phase[] {Phase.OPEN, Phase.DECRYPT}) {
            for (var message : new String[] {
                    NativeErrors.CURRENT.map(status, phase, KEY_FILE, nativeAead).getMessage(),
                    NativeErrors.CURRENT.map(status, phase, ephemeral, nativeAead).getMessage()})
                assertFalse(message.contains(PATH) || message.contains(SERVICE), message);
        }
        // A protected-secret file's only authentication is its unwrap.
        if (status == NativeStatus.PAYLOAD_AUTH_FAILED) {
            var message = NativeErrors.CURRENT.mapSecret(status, secret, nativeAead).getMessage();
            assertFalse(message.contains(PATH) || message.contains(SERVICE) || message.contains("tls-private-key"), message);
        }
        assertTrue(NativeErrors.CURRENT.map(status, Phase.DECRYPT, ephemeral, nativeAead).getMessage().startsWith("The native ephemeral key: "));
        if (status == NativeStatus.PAYLOAD_AUTH_FAILED)
            assertTrue(NativeErrors.CURRENT.mapSecret(status, secret, nativeAead).getMessage().startsWith("A protected-secret file: "));

        HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(true);
        try {
            assertTrue(NativeErrors.CURRENT.map(status, Phase.DECRYPT, KEY_FILE, nativeAead).getMessage().startsWith(KEY_FILE + ": "));
            assertTrue(NativeErrors.CURRENT.map(status, Phase.DECRYPT, ephemeral, nativeAead).getMessage().startsWith(ephemeral + ": "));
            if (status == NativeStatus.PAYLOAD_AUTH_FAILED)
                assertTrue(NativeErrors.CURRENT.mapSecret(status, secret, nativeAead).getMessage().startsWith(secret + ": "));
        } finally {
            HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(false);
        }
    }

    @Test
    void aMissingKeyFile_NamesItsPath() {
        var e = (NoSuchFileException) NativeErrors.CURRENT.map(NativeStatus.FILE_NOT_FOUND, Phase.OPEN, KEY_FILE, nativeAead);

        assertEquals(PATH, e.getFile());
    }

    @Test
    void aWrappedFileStatus_DoesNotRepeatThePathTwice() {
        var e = NativeErrors.CURRENT.mapOperation(NativeStatus.FILE_NOT_FOUND, Phase.DECRYPT, KEY_FILE, nativeAead);

        assertEquals(3, e.getMessage().split(java.util.regex.Pattern.quote(PATH), -1).length, e.getMessage()); // reopened + not found
    }

    @Test
    void outsideTheRoots_GivesTheAdvice() {
        var e = NativeErrors.CURRENT.map(NativeStatus.FILE_OUTSIDE_ROOTS, Phase.OPEN, KEY_FILE, nativeAead);

        assertTrue(e.getMessage().contains(NativeErrors.OUTSIDE_ROOTS_ADVICE), e.getMessage());
    }

    @Test
    void aFailedAuthentication_NamesTheAlgorithm_AndNotTheLibrarysDescription() {
        var e = NativeErrors.CURRENT.map(NativeStatus.CIPHERTEXT_AUTH_FAILED, Phase.DECRYPT, KEY_FILE, nativeAead);

        assertTrue(e.getMessage().contains("ChaCha20Poly1305"), e.getMessage());
        assertFalse(e.getMessage().contains(nativeAead.description), e.getMessage());
        assertNull(e.getCause());
    }

    @Test
    void theLibrarysDescription_IsInTheMessage_AndAFailingDescribeLeavesTheCode() {
        assertTrue(NativeErrors.CURRENT.map(NativeStatus.KEK_NOT_FOUND, Phase.OPEN, KEY_FILE, nativeAead).getMessage()
                .contains(nativeAead.description + " (native status KEK_NOT_FOUND, -17)"));

        nativeAead.describeThrows = true;
        assertTrue(NativeErrors.CURRENT.map(NativeStatus.KEK_NOT_FOUND, Phase.OPEN, KEY_FILE, nativeAead).getMessage()
                .endsWith("(hkdfguard provision). (native status KEK_NOT_FOUND, -17)"));
    }

    @ParameterizedTest
    @CsvSource({
            "LINUX, false, '[session] max_sessions'",
            "LINUX, true, '[session] max_wrapped_sessions'",
            "MAC_OS, false, SessionMaxSessions",
            "MAC_OS, true, SessionMaxWrappedSessions",
            "WINDOWS, false, SessionMaxSessions",
            "WINDOWS, true, SessionMaxWrappedSessions",
    })
    void theSessionLimit_NamesThisPlatformsSetting_ForAKeyFileOrAWrappedKey(Platform platform, boolean wrapped, String setting) {
        var e = new NativeErrors(platform).map(NativeStatus.SESSION_LIMIT_REACHED, Phase.OPEN, wrapped ? WRAPPED : KEY_FILE, nativeAead);

        assertTrue(e.getMessage().contains("policy's " + setting + " is reached"), e.getMessage());
    }

    @ParameterizedTest
    @CsvSource({
            "LINUX, '[payloads] encrypt_max_age_seconds', '[payloads] max_age_seconds', 'require_locked_memory / use_secretmem'",
            "MAC_OS, PayloadEncryptMaxAgeSeconds, PayloadMaxAgeSeconds, SessionRequireLockedMemory",
            "WINDOWS, PayloadEncryptMaxAgeSeconds, PayloadMaxAgeSeconds, 'SessionRequireLockedMemory / SessionUseVbsEnclave'",
    })
    void theAgeAndMemorySettings_AreNamedAsThisPlatformsPolicySpellsThem(Platform platform, String encryptAge, String maxAge, String memory) {
        var errors = new NativeErrors(platform);

        assertTrue(errors.map(NativeStatus.KEY_ROTATION_REQUIRED, Phase.ENCRYPT, KEY_FILE, nativeAead).getMessage().contains(encryptAge));
        assertTrue(errors.map(NativeStatus.PAYLOAD_EXPIRED, Phase.ENCRYPT, KEY_FILE, nativeAead).getMessage().contains(maxAge));
        var memoryMessage = errors.map(NativeStatus.MEMORY_PROTECTION_FAILED, Phase.OPEN, KEY_FILE, nativeAead).getMessage();
        assertTrue(memoryMessage.contains("policy's " + memory + " demand"), memoryMessage);
        assertEquals(platform == Platform.WINDOWS, memoryMessage.contains(NativeErrors.WINDOWS_WORKING_SET_ADVICE), memoryMessage);
    }

    @ParameterizedTest
    @CsvSource({"Windows 11, WINDOWS", "Linux, LINUX", "Mac OS X, MAC_OS"})
    void thePlatform_IsReadFromTheOsName(String osName, Platform expected) {
        assertEquals(expected, Platform.detect(osName));
    }

    @Test
    void theIdentity_NamesTheKeyFile_TheEphemeralKey_OrTheSecret() {
        assertEquals("Key file '" + PATH + "' of service 'com.example.orders'", KEY_FILE.toString());
        assertEquals("The native ephemeral key of service 'com.example.orders'", WRAPPED.toString());
        assertEquals("Protected-secret file '/s.secret' (secret 'tls') of service 'com.example.orders'",
                NativeKeyIdentity.forSecret(SERVICE, "/s.secret", "tls").toString());
    }

    @Test
    void aSecret_ExplainsAFailedUnwrap_AndOtherwiseMapsAsAnOpen() {
        var secret = NativeKeyIdentity.forSecret(SERVICE, "/s.secret", "tls");

        var e = NativeErrors.CURRENT.mapSecret(NativeStatus.PAYLOAD_AUTH_FAILED, secret, nativeAead);
        assertTrue(e.getMessage().contains("wrong service or secret name"), e.getMessage());

        var missing = NativeErrors.CURRENT.mapSecret(NativeStatus.FILE_NOT_FOUND, secret, nativeAead);
        assertInstanceOf(NoSuchFileException.class, missing);
        assertTrue(missing.getMessage().contains("protected-secret file was not found"), missing.getMessage());
    }

    @ParameterizedTest
    @EnumSource(value = Phase.class, names = "OPEN")
    void mapOperation_RefusesTheOpenPhase(Phase phase) {
        assertThrows(IllegalArgumentException.class, () -> NativeErrors.CURRENT.mapOperation(NativeStatus.OK, phase, KEY_FILE, nativeAead));
    }

    @Test
    void theOpenAad_IsTheSpecs() {
        assertEquals("HkdfGuard.Native:open", new String(NativeCryptoProvider.OPEN_AAD, java.nio.charset.StandardCharsets.US_ASCII));
    }
}
