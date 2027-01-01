package io.github.runsecure.hkdfguard.nativelib;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.AuthenticationTagMismatchException;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.EncryptionLimitReachedException;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardLog;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.nativelib.interop.HkdfGuardNative;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.slf4j.event.Level;

/**
 * NativeCryptoProvider over a fake library (spec §6.3, §8.5, §12, §14.1): the plaintext zeroed on
 * every path, the checks that keep a call from reaching native code, the written counts it holds
 * the library to, logging once per change, and a native ephemeral key's release.
 */
class NativeCryptoProviderTest {
    private static final String SERVICE = "com.example.orders";
    private static final String PATH = FakeNativeAead.path("orders-v1.key");
    private static final byte[] AAD = "orders/v1".getBytes(StandardCharsets.US_ASCII);

    private final FakeNativeAead nativeAead = new FakeNativeAead();
    private final RecordingLogger logger = new RecordingLogger();

    private NativeCryptoProvider keyFile(AeadAlgorithm algorithm) {
        return NativeCryptoProvider.forKeyFile(nativeAead, NativeErrors.CURRENT, SERVICE, PATH, algorithm, logger);
    }

    private NativeCryptoProvider wrapped(AeadAlgorithm algorithm) {
        var payload = new byte[200];
        Arrays.fill(payload, (byte) 0x5A);
        return NativeCryptoProvider.forWrappedKey(nativeAead, NativeErrors.CURRENT, SERVICE, payload, algorithm, logger);
    }

    private NativeCryptoProvider provider(boolean isWrapped, AeadAlgorithm algorithm) {
        return isWrapped ? wrapped(algorithm) : keyFile(algorithm);
    }

    private static byte[] secret() {
        return "a secret worth keeping".getBytes(StandardCharsets.UTF_8);
    }

    private static void assertZero(byte[] data) {
        assertArrayEquals(new byte[data.length], data);
    }

    // --- The plaintext is zeroed on every path, under both algorithms and both kinds of key ----------------

    @Test
    void thePlaintext_IsZeroed_OnEveryPath_UnderEitherAlgorithm_ForEitherKind() {
        for (var isWrapped : new boolean[] {false, true}) {
            for (var algorithm : AeadAlgorithm.values()) {
                var what = (isWrapped ? "wrapped " : "key file ") + algorithm;

                // Success.
                var provider = provider(isWrapped, algorithm);
                var plaintext = secret();
                provider.encrypt(plaintext, AAD, new byte[provider.getValueBufferLength(plaintext.length)]);
                assertZero(plaintext);

                // The library refused.
                nativeAead.status = NativeStatus.SESSION_SUSPENDED;
                var refused = secret();
                assertThrows(CryptographicException.class, () -> provider.encrypt(refused, AAD, new byte[100]), what);
                assertZero(refused);
                nativeAead.status = NativeStatus.OK;

                // A written count the library got wrong.
                nativeAead.written = 7;
                var miscounted = secret();
                assertThrows(CryptographicException.class, () -> provider.encrypt(miscounted, AAD, new byte[100]), what);
                assertZero(miscounted);
                nativeAead.written = null;

                // Too small a buffer: never reaches the library.
                var tooSmall = secret();
                assertThrows(IllegalArgumentException.class, () -> provider.encrypt(tooSmall, AAD, new byte[10]), what);
                assertZero(tooSmall);

                // A null value.
                var noValue = secret();
                assertThrows(NullPointerException.class, () -> provider.encrypt(noValue, AAD, null), what);
                assertZero(noValue);

                // Closed.
                provider.close();
                var afterClose = secret();
                var e = assertThrows(IllegalStateException.class, () -> provider.encrypt(afterClose, AAD, new byte[100]), what);
                assertTrue(e.getMessage().contains("has been closed"), e.getMessage());
                assertZero(afterClose);
            }
        }
    }

    @Test
    void thePlaintext_IsZeroed_WhenTheLibraryThrows() {
        nativeAead.during = () -> {
            throw new IllegalStateException("The native call failed.");
        };
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);
        var plaintext = secret();

        assertThrows(IllegalStateException.class, () -> provider.encrypt(plaintext, AAD, new byte[100]));
        assertZero(plaintext);
    }

    // --- Checks that never reach native code ----------------------------------------------------------------

    @Test
    void anEncryptIntoTooSmallABuffer_IsRefused_WithoutANativeCall() {
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);
        var plaintext = new byte[3];

        // The value's length (44) is not enough: the library writes a NUL after it.
        assertThrows(IllegalArgumentException.class, () -> provider.encrypt(plaintext, AAD, new byte[HkdfGuardNative.aeadValueLength(3)]));
        assertEquals(List.of(), nativeAead.callNames());
    }

    @Test
    void aDecryptOfSomethingThatCantBeAValue_OrIntoTooSmallABuffer_IsRefused_WithoutANativeCall() {
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);

        assertThrows(IllegalArgumentException.class, () -> provider.decrypt(new byte[41], AAD, new byte[100]));
        assertThrows(IllegalArgumentException.class, () -> provider.decrypt(new byte[36], AAD, new byte[100]));
        assertThrows(IllegalArgumentException.class, () -> provider.decrypt(new byte[44], AAD, new byte[2]));
        assertThrows(NullPointerException.class, () -> provider.decrypt(null, AAD, new byte[2]));
        assertEquals(List.of(), nativeAead.callNames());
    }

    @Test
    void aCallAfterClose_NeverReachesNativeCode() {
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);
        provider.close();

        assertThrows(IllegalStateException.class, () -> provider.encrypt(new byte[1], AAD, new byte[100]));
        assertThrows(IllegalStateException.class, () -> provider.decrypt(new byte[40], AAD, new byte[100]));
        assertEquals(List.of(), nativeAead.callNames());
    }

    // --- What reaches the library ----------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void aKeyFile_PassesItsServicePathAndAlgorithm_AndTheCallersAad(AeadAlgorithm algorithm) {
        var provider = keyFile(algorithm);
        var value = new byte[provider.getValueBufferLength(3)];

        assertEquals(44, provider.encrypt(new byte[] {9, 8, 7}, AAD, value));
        assertEquals(2, provider.decrypt(Arrays.copyOf(value, 44), AAD, new byte[provider.getMaxPlaintextLength(44)]));

        for (var call : nativeAead.calls()) {
            assertEquals(SERVICE, call.service());
            assertEquals(PATH, call.keyFilePath());
            assertEquals(algorithm, call.algorithm());
            assertArrayEquals(AAD, call.aad());
        }
        assertArrayEquals(new byte[] {9, 8, 7}, nativeAead.calls().getFirst().input());
        assertEquals(List.of("encrypt", "decrypt"), nativeAead.callNames());
    }

    @Test
    void aWrappedKey_PassesItsPayload_ToTheWrappedFunctions() {
        var provider = wrapped(AeadAlgorithm.CHACHA20_POLY1305);

        provider.encrypt(new byte[1], AAD, new byte[provider.getValueBufferLength(1)]);
        provider.decrypt(new byte[40], AAD, new byte[12]);

        assertEquals(List.of("encryptWrapped", "decryptWrapped"), nativeAead.callNames());
        for (var call : nativeAead.calls()) {
            assertEquals(200, call.payload().length);
            assertEquals(AeadAlgorithm.CHACHA20_POLY1305, call.algorithm());
        }
    }

    @Test
    void aNullAad_IsSentAsEmpty() {
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);

        provider.encrypt(new byte[1], null, new byte[provider.getValueBufferLength(1)]);

        assertArrayEquals(new byte[0], nativeAead.calls().getFirst().aad());
    }

    @Test
    void theDecryptedPlaintext_IsWrittenIntoTheCallersArray() {
        nativeAead.plaintext = new byte[] {4, 5, 6, 7};
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);
        var result = new byte[12];

        assertEquals(4, provider.decrypt(new byte[44], AAD, result));
        assertArrayEquals(new byte[] {4, 5, 6, 7}, Arrays.copyOf(result, 4));
    }

    // --- Written counts the provider holds the library to ----------------------------------------------------

    @Test
    void anEncryptReportingAnotherLength_ZeroesTheValueAndThrows() {
        nativeAead.written = 43;
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);
        var value = new byte[provider.getValueBufferLength(3)];

        var e = assertThrows(CryptographicException.class, () -> provider.encrypt(new byte[3], AAD, value));

        assertTrue(e.getMessage().contains("43 characters, not the 44"), e.getMessage());
        assertZero(value);
    }

    @Test
    void aDecryptReportingMoreThanTheValueHolds_ZeroesTheResultAndThrows() {
        nativeAead.written = 3; // a 40-character value holds at most 2 bytes; the buffer has 13
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);
        var result = new byte[13];

        assertThrows(CryptographicException.class, () -> provider.decrypt(new byte[40], AAD, result));
        assertZero(result);
    }

    @Test
    void theValueBuffer_IsTheValuePlusTheNul_AndTheMaximumMatchesTheValueForm() {
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);

        assertEquals(41, provider.getValueBufferLength(0));
        assertEquals(AeadValue.getLength(1000) + 1, provider.getValueBufferLength(1000));
        assertEquals(AeadValue.getMaxPlaintextLength(44), provider.getMaxPlaintextLength(44));
        assertThrows(IllegalArgumentException.class, () -> provider.getValueBufferLength(-1));
    }

    // --- Statuses ---------------------------------------------------------------------------------------------

    @Test
    void aFailedAuthentication_IsATagMismatch_AndTheResultIsNotLeftWithPlaintext() {
        nativeAead.status = NativeStatus.CIPHERTEXT_AUTH_FAILED;
        var provider = keyFile(AeadAlgorithm.CHACHA20_POLY1305);

        var e = assertThrows(AuthenticationTagMismatchException.class, () -> provider.decrypt(new byte[40], AAD, new byte[12]));
        assertTrue(e.getMessage().contains("ChaCha20Poly1305"), e.getMessage());
    }

    @Test
    void theEncryptionLimit_AndRequiredRotation_AreEncryptionLimitReached_WhichStartsEarlyRotation() {
        var provider = wrapped(AeadAlgorithm.AES_256_GCM);

        nativeAead.status = NativeStatus.ENCRYPTION_LIMIT_REACHED;
        assertThrows(EncryptionLimitReachedException.class, () -> provider.encrypt(new byte[1], AAD, new byte[100]));
        nativeAead.status = NativeStatus.KEY_ROTATION_REQUIRED;
        assertThrows(EncryptionLimitReachedException.class, () -> provider.encrypt(new byte[1], AAD, new byte[100]));
    }

    @Test
    void aFileStatusDuringAnOperation_IsACryptographicException_CausedByTheFileError() {
        nativeAead.status = NativeStatus.FILE_NOT_FOUND;
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);

        var e = assertThrows(CryptographicException.class, () -> provider.decrypt(new byte[40], AAD, new byte[12]));
        assertInstanceOf(java.nio.file.NoSuchFileException.class, e.getCause());
    }

    @Test
    void theProbe_EncryptsNothingUnderTheOpenAad_AndThrowsTheOpenPhasesException() throws Exception {
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);
        provider.open();

        var probe = nativeAead.calls().getFirst();
        assertEquals("encrypt", probe.name());
        assertArrayEquals(new byte[0], probe.input());
        assertArrayEquals("HkdfGuard.Native:open".getBytes(StandardCharsets.US_ASCII), probe.aad());

        nativeAead.status = NativeStatus.FILE_NOT_FOUND;
        assertThrows(java.nio.file.NoSuchFileException.class, provider::open);
    }

    // --- §12: logged once per change -----------------------------------------------------------------------

    @Test
    void aSuspension_IsLoggedOnce_AndItsEnd_Once() {
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);

        nativeAead.status = NativeStatus.SESSION_SUSPENDED;
        for (var i = 0; i < 3; i++)
            assertThrows(CryptographicException.class, () -> provider.decrypt(new byte[40], AAD, new byte[12]));
        nativeAead.status = NativeStatus.OK;
        provider.decrypt(new byte[40], AAD, new byte[12]);
        provider.decrypt(new byte[40], AAD, new byte[12]);

        assertEquals(List.of(HkdfGuardLog.NATIVE_KEY_ACCESS_SUSPENDED, HkdfGuardLog.NATIVE_KEY_ACCESS_RESUMED), logger.eventIds());
        var suspended = logger.entries().getFirst();
        assertEquals(Level.ERROR, suspended.level());
        assertTrue(suspended.markers().contains(HkdfGuardLog.CRITICAL));
        // The kind of key alone: its file and service only while sensitive logging is on.
        assertTrue(suspended.message().startsWith("Key access suspended for a key file:"), suspended.message());
        assertFalse(suspended.message().contains(PATH) || suspended.message().contains(SERVICE), suspended.message());
        assertEquals(Level.INFO, logger.entries().get(1).level());
        assertEquals("Key access resumed for a key file.", logger.entries().get(1).message());
    }

    @Test
    void withSensitiveLogging_TheKeyStateEvents_NameTheFileAndService() {
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);

        HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(true);
        try {
            nativeAead.status = NativeStatus.SESSION_SUSPENDED;
            assertThrows(CryptographicException.class, () -> provider.decrypt(new byte[40], AAD, new byte[12]));
            nativeAead.status = NativeStatus.ENCRYPTION_LIMIT_REACHED;
            assertThrows(CryptographicException.class, () -> provider.encrypt(new byte[1], AAD, new byte[100]));
        } finally {
            HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(false);
        }

        for (var entry : logger.entries())
            assertTrue(entry.message().contains("Key file '" + PATH + "' of service '" + SERVICE + "'"), entry.message());
    }

    @Test
    void eachLimit_IsLoggedOnce() {
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);

        for (var status : List.of(NativeStatus.ENCRYPTION_LIMIT_REACHED, NativeStatus.KEY_ROTATION_REQUIRED, NativeStatus.PAYLOAD_EXPIRED)) {
            nativeAead.status = status;
            for (var i = 0; i < 2; i++)
                assertThrows(CryptographicException.class, () -> provider.encrypt(new byte[1], AAD, new byte[100]));
        }

        assertEquals(List.of(HkdfGuardLog.NATIVE_ENCRYPTION_LIMIT_REACHED, HkdfGuardLog.NATIVE_KEY_ROTATION_REQUIRED,
                HkdfGuardLog.NATIVE_PAYLOAD_EXPIRED), logger.eventIds());
        assertTrue(logger.entries().get(1).message().endsWith("Deploy a new key file at a higher version."));
    }

    @Test
    void aRequiredRotation_OfANativeEphemeralKey_SaysTheRingRotates() {
        nativeAead.status = NativeStatus.KEY_ROTATION_REQUIRED;
        var provider = wrapped(AeadAlgorithm.AES_256_GCM);

        assertThrows(EncryptionLimitReachedException.class, () -> provider.encrypt(new byte[1], AAD, new byte[100]));

        var entry = logger.entries().getFirst();
        assertTrue(entry.message().startsWith("The native ephemeral key has passed"), entry.message());
        assertFalse(entry.message().contains(SERVICE), entry.message());
        assertTrue(entry.message().endsWith("The ring rotates to a new ephemeral key."), entry.message());
    }

    @Test
    void aFailingLogger_NeitherReplacesTheCallsException_NorFailsASuccess() {
        var provider = NativeCryptoProvider.forKeyFile(nativeAead, NativeErrors.CURRENT, SERVICE, PATH, AeadAlgorithm.AES_256_GCM,
                new RecordingLogger(true));

        nativeAead.status = NativeStatus.SESSION_SUSPENDED;
        var e = assertThrows(CryptographicException.class, () -> provider.decrypt(new byte[40], AAD, new byte[12]));
        assertTrue(e.getMessage().startsWith("Key access is suspended"), e.getMessage());

        nativeAead.status = NativeStatus.OK;
        assertEquals(2, provider.decrypt(new byte[40], AAD, new byte[12])); // logs "resumed", which throws
    }

    // --- A native ephemeral key's payload ------------------------------------------------------------------

    @Test
    void closingAWrappedKey_ReleasesItsSession_ThenZeroesItsPayload_Once() {
        var provider = wrapped(AeadAlgorithm.AES_256_GCM);
        assertTrue(provider.isWrapped());

        provider.close();
        provider.close();

        assertEquals(List.of("releaseWrappedKey"), nativeAead.callNames());
        var released = nativeAead.calls().getFirst().payload();
        assertEquals(200, released.length);
        assertFalse(Arrays.equals(new byte[200], released), "released after zeroing");
        assertTrue(provider.payloadIsZeroed());
    }

    @Test
    void closingAKeyFile_LeavesItsSessionToTheLibrary() {
        var provider = keyFile(AeadAlgorithm.AES_256_GCM);

        provider.close();

        assertEquals(List.of(), nativeAead.callNames());
        assertFalse(provider.isWrapped());
    }

    @Test
    void aFailedRelease_IsLogged_AndThePayloadStillZeroed() {
        nativeAead.releaseStatus = NativeStatus.INVALID_SERVICE_NAME;
        var refused = wrapped(AeadAlgorithm.AES_256_GCM);
        refused.close();

        nativeAead.releaseFailure = new IllegalStateException("The native call failed.");
        var threw = wrapped(AeadAlgorithm.AES_256_GCM);
        threw.close();

        assertTrue(refused.payloadIsZeroed());
        assertTrue(threw.payloadIsZeroed());
        assertEquals(List.of(HkdfGuardLog.OPERATION_FAILED, HkdfGuardLog.OPERATION_FAILED), logger.eventIds());
    }

    @Test
    void closeDuringACall_ReleasesOnlyAfterTheCallEnds() throws Exception {
        var inCall = new CountDownLatch(1);
        var finish = new CountDownLatch(1);
        nativeAead.during = () -> {
            inCall.countDown();
            try {
                assertTrue(finish.await(10, TimeUnit.SECONDS));
            } catch (InterruptedException e) {
                throw new AssertionError(e);
            }
        };
        var provider = wrapped(AeadAlgorithm.AES_256_GCM);

        var call = CompletableFuture.runAsync(() -> provider.encrypt(new byte[1], AAD, new byte[100]));
        assertTrue(inCall.await(10, TimeUnit.SECONDS));
        provider.close(); // never waits

        assertFalse(nativeAead.callNames().contains("releaseWrappedKey"));
        assertFalse(provider.payloadIsZeroed());
        assertThrows(IllegalStateException.class, () -> provider.decrypt(new byte[40], AAD, new byte[12]));

        finish.countDown();
        call.get(10, TimeUnit.SECONDS);
        assertEquals("releaseWrappedKey", nativeAead.callNames().getLast());
        assertTrue(provider.payloadIsZeroed());
    }

    @Test
    void thePayload_IsNeverInAMessageOrToString() {
        var payloadHex = HexFormat.of().formatHex(new byte[] {0x5A, 0x5A, 0x5A, 0x5A});
        var provider = wrapped(AeadAlgorithm.AES_256_GCM);

        assertEquals("The native ephemeral key of service 'com.example.orders' (Aes256Gcm)", provider.toString());
        for (var status : NativeStatus.values()) {
            if (status == NativeStatus.OK)
                continue;
            nativeAead.status = status;
            var e = assertThrows(RuntimeException.class, () -> provider.encrypt(new byte[1], AAD, new byte[100]));
            for (Throwable t = e; t != null; t = t.getCause()) {
                assertFalse(t.getMessage().toLowerCase().contains(payloadHex), t.getMessage());
                assertFalse(t.getMessage().contains("ZZZZ"), t.getMessage()); // 0x5A as text
            }
        }
    }

    @Test
    void theAccessors_NameTheKey() {
        var provider = keyFile(AeadAlgorithm.CHACHA20_POLY1305);

        assertEquals(SERVICE, provider.getServiceName());
        assertEquals(PATH, provider.getKeyFilePath());
        assertEquals(AeadAlgorithm.CHACHA20_POLY1305, provider.getAlgorithm());
        assertEquals("Key file '" + PATH + "' of service 'com.example.orders' (ChaCha20Poly1305)", provider.toString());
    }
}
