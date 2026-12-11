package io.github.runsecure.hkdfguard.keywrapping.v1;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.InvalidKeyFileException;
import io.github.runsecure.hkdfguard.abstractions.KeyWrapper;
import io.github.runsecure.hkdfguard.keywrapping.v1.interop.AbstractHkdfGuardKmsLibrary;
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class NativeHkdfKeyWrapperV1ImplTest {
    private static Throwable failureOf(CompletableFuture<?> future) {
        assertTrue(future.isDone(), "native calls complete synchronously");
        var thrown = assertThrows(ExecutionException.class, future::get);
        return thrown.getCause();
    }

    @Test
    void wrapAsync_DelegatesToTheLibrary() throws Exception {
        var library = new FakeHkdfGuardKmsLibrary();
        library.wrapPayloadToEmit = new byte[] {10, 20, 30, 40};
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.a", library);
        var plaintext = new byte[] {1, 2, 3, 4, 5};
        var result = new byte[16];

        var written = wrapper.wrapAsync(plaintext, result).get();

        assertEquals(4, written);
        assertEquals(1, library.wrapCallCount);
        assertEquals("service.a", library.lastService);
        assertArrayEquals(plaintext, library.lastWrapPlaintext);
        assertArrayEquals(new byte[] {10, 20, 30, 40}, Arrays.copyOf(result, 4));
    }

    @ParameterizedTest
    // Reserved codes: no platform returns them, so there is no meaning to add.
    @ValueSource(ints = {-7, -14, -40})
    void wrapAsync_WhenTheLibraryFails_FailsWithACryptographicExceptionNamingTheStatus(int status) {
        var library = new FakeHkdfGuardKmsLibrary();
        library.wrapDekStatus = status;
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.d", library);

        var failure = assertInstanceOf(CryptographicException.class, failureOf(wrapper.wrapAsync(new byte[] {1, 2, 3}, new byte[8])));

        assertEquals("Native KMS wrap failed for service 'service.d' with status " + status + ".", failure.getMessage());
        assertEquals(1, library.wrapCallCount);
    }

    @Test
    void aFailureTheLibraryCanDescribe_NamesWhatTheStatusMeans() {
        var library = new FakeHkdfGuardKmsLibrary();
        library.unwrapDekStatus = -18;
        library.describe = status -> status == -18 ? "this account is not authorized to use the KEK" : null;
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.d", library);

        var failure = failureOf(wrapper.unwrapAsync(new byte[] {1}, new byte[32]));

        assertEquals("Native KMS unwrap failed for service 'service.d' with status -18 (this account is not authorized to use the KEK).", failure.getMessage());
    }

    @Test
    void aFailure_NamesTheStatusAndItsSharedMeaning() {
        var library = new FakeHkdfGuardKmsLibrary();
        library.unwrapDekStatus = AbstractHkdfGuardKmsLibrary.ERR_KEK_NOT_FOUND;
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.d", library);

        var failure = failureOf(wrapper.unwrapAsync(new byte[] {1}, new byte[32]));

        assertEquals("Native KMS unwrap failed for service 'service.d' with status -17 "
                + "(no KEK is provisioned for this service; run hkdfguard provision).", failure.getMessage());
    }

    @Test
    void unwrapAsync_DelegatesToTheLibrary() throws Exception {
        var library = new FakeHkdfGuardKmsLibrary();
        library.unwrapPayloadToEmit = new byte[] {1, 2, 3, 4, 5};
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.a", library);
        var wrapped = new byte[] {10, 20, 30, 40};
        var result = new byte[16];

        var written = wrapper.unwrapAsync(wrapped, result).get();

        assertEquals(5, written);
        assertEquals(1, library.unwrapCallCount);
        assertEquals("service.a", library.lastService);
        assertArrayEquals(wrapped, library.lastUnwrapWrapped);
        assertArrayEquals(new byte[] {1, 2, 3, 4, 5}, Arrays.copyOf(result, 5));
    }

    @ParameterizedTest
    // Reserved codes: no platform returns them, so there is no meaning to add.
    @ValueSource(ints = {-7, -14, -40})
    void unwrapAsync_WhenTheLibraryFails_FailsAndZeroesTheResultBuffer(int status) {
        var library = new FakeHkdfGuardKmsLibrary();
        library.unwrapDekStatus = status;
        library.unwrapGarbageOnFailure = new byte[] {9, 9, 9, 9};
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.d", library);
        var result = new byte[8];
        Arrays.fill(result, (byte) 0xFF);

        var failure = failureOf(wrapper.unwrapAsync(new byte[] {10, 20, 30}, result));

        assertEquals("Native KMS unwrap failed for service 'service.d' with status " + status + ".", failure.getMessage());
        assertEquals(1, library.unwrapCallCount);
        // Whatever the native call left in the DEK buffer before failing is gone.
        assertArrayEquals(new byte[8], result);
    }

    @Test
    void generateAndWrapAsync_DelegatesToTheLibrary() throws Exception {
        var library = new FakeHkdfGuardKmsLibrary();
        library.generateAndWrapPayloadToEmit = new byte[] {11, 22, 33, 44, 55};
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.e", library);
        var result = new byte[16];

        var written = wrapper.generateAndWrapAsync(result).get();

        assertEquals(5, written);
        assertEquals(1, library.generateAndWrapCallCount);
        assertEquals("service.e", library.lastService);
        assertArrayEquals(new byte[] {11, 22, 33, 44, 55}, Arrays.copyOf(result, 5));
    }

    @ParameterizedTest
    // Reserved codes: no platform returns them, so there is no meaning to add.
    @ValueSource(ints = {-7, -14, -40})
    void generateAndWrapAsync_WhenTheLibraryFails_FailsWithACryptographicException(int status) {
        var library = new FakeHkdfGuardKmsLibrary();
        library.generateAndWrapDekStatus = status;
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.f", library);

        var failure = failureOf(wrapper.generateAndWrapAsync(new byte[16]));

        assertEquals("Native KMS generate-and-wrap failed for service 'service.f' with status " + status + ".", failure.getMessage());
        assertEquals(1, library.generateAndWrapCallCount);
    }

    @Test
    void aLibraryThatFailsToLoad_FailsTheFuture_RatherThanThrowing() {
        var library = new FakeHkdfGuardKmsLibrary();
        var refusal = new SecurityException("not signed by the HkdfGuard publisher");
        library.throwOnCall = refusal;
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.g", library);
        var result = new byte[] {1, 2, 3};

        assertSame(refusal, failureOf(wrapper.unwrapAsync(new byte[] {1}, result)));
        assertSame(refusal, failureOf(wrapper.wrapAsync(new byte[32], new byte[64])));
        assertSame(refusal, failureOf(wrapper.generateAndWrapAsync(new byte[64])));
        assertArrayEquals(new byte[3], result);
    }

    // --- Key files: read through the native library ---------------------------------------------

    @Test
    void readKeyFileAsync_ReadsThroughTheNativeLibrary_NotJavaFileIo() throws Exception {
        var library = new FakeHkdfGuardKmsLibrary();
        library.openFilePayloadToEmit = new byte[132];
        for (var i = 0; i < 132; i++)
            library.openFilePayloadToEmit[i] = (byte) i;
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.h", library);
        var path = Path.of("no", "such", "dek.bin");

        // The path doesn't exist: only the native library is asked about it.
        var read = wrapper.readKeyFileAsync(path).get();

        assertArrayEquals(library.openFilePayloadToEmit, read);
        assertEquals(1, library.openFileCallCount);
        assertEquals(path.toString(), library.lastOpenFilePath);
    }

    @Test
    void readKeyFileAsync_ThroughTheInterface_ReachesTheNativeLibrary() throws Exception {
        var library = new FakeHkdfGuardKmsLibrary();
        KeyWrapper wrapper = new NativeHkdfKeyWrapperV1Impl("service.h", library);

        wrapper.readKeyFileAsync(Path.of("dek.bin")).get();

        assertEquals(1, library.openFileCallCount);
    }

    @Test
    void readKeyFileAsync_SurfacesARefusalThroughTheReturnedFuture() {
        var library = new FakeHkdfGuardKmsLibrary();
        library.openFileStatus = AbstractHkdfGuardKmsLibrary.ERR_FILE_PLAINTEXT_KEY;
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.h", library);

        var failure = assertInstanceOf(InvalidKeyFileException.class, failureOf(wrapper.readKeyFileAsync(Path.of("dek.bin"))));

        assertTrue(failure.getMessage().contains("status -37"));
        assertTrue(failure.getMessage().contains("key exposure"));
    }

    @Test
    void readKeyFileAsync_SurfacesEachFileSystemRefusalAsItsJavaException() {
        var library = new FakeHkdfGuardKmsLibrary();
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.h", library);

        library.openFileStatus = AbstractHkdfGuardKmsLibrary.ERR_FILE_NOT_FOUND;
        assertInstanceOf(NoSuchFileException.class, failureOf(wrapper.readKeyFileAsync(Path.of("dek.bin"))));
        library.openFileStatus = AbstractHkdfGuardKmsLibrary.ERR_FILE_UNTRUSTED;
        assertInstanceOf(AccessDeniedException.class, failureOf(wrapper.readKeyFileAsync(Path.of("dek.bin"))));
    }

    @Test
    void readKeyFileAsync_AnEmptyOrNullPath_NeverReachesTheLibrary() {
        var library = new FakeHkdfGuardKmsLibrary();
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.h", library);

        assertInstanceOf(IllegalArgumentException.class, failureOf(wrapper.readKeyFileAsync(Path.of(""))));
        assertInstanceOf(NullPointerException.class, failureOf(wrapper.readKeyFileAsync(null)));
        assertEquals(0, library.openFileCallCount);
    }

    @Test
    void readKeyFileAsync_ALibraryThatFailsToLoad_FailsTheFuture() {
        var library = new FakeHkdfGuardKmsLibrary();
        var refusal = new SecurityException("not signed by the HkdfGuard publisher");
        library.throwOnCall = refusal;
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.h", library);

        assertSame(refusal, failureOf(wrapper.readKeyFileAsync(Path.of("dek.bin"))));
    }

    // --- Service names: a bad one is rejected at construction, so it never reaches native code ----

    @ParameterizedTest
    @ValueSource(strings = {"", ".service", "my..service", "my-service"})
    void constructor_RejectsAnInvalidName_BeforeAnyNativeCall(String serviceName) {
        var library = new FakeHkdfGuardKmsLibrary();

        assertThrows(IllegalArgumentException.class, () -> new NativeHkdfKeyWrapperV1Impl(serviceName, library));

        assertEquals(0, library.totalCalls());
    }

    @Test
    void constructor_RejectsANullName() {
        assertThrows(NullPointerException.class, () -> new NativeHkdfKeyWrapperV1Impl(null, new FakeHkdfGuardKmsLibrary()));
    }

    @Test
    void constructor_RejectsAnOverlongName() {
        assertThrows(IllegalArgumentException.class, () -> new NativeHkdfKeyWrapperV1Impl("a".repeat(129), new FakeHkdfGuardKmsLibrary()));
    }

    @Test
    void thePublicConstructor_BindsThisPlatformsLibrary_WithoutLoadingIt() {
        assertNotNull(new NativeHkdfKeyWrapperV1Impl("test.service"));
    }

    // A payload as the fake emits it: some ciphertext, then the 32-byte fingerprint of its KEK.
    private static byte[] payloadUnder(byte[] fingerprint) {
        var payload = new byte[8 + fingerprint.length];
        Arrays.fill(payload, 0, 8, (byte) 0x5A);
        System.arraycopy(fingerprint, 0, payload, 8, fingerprint.length);
        return payload;
    }

    private static byte[] fingerprint(int fill) {
        var fingerprint = new byte[AbstractHkdfGuardKmsLibrary.KEK_FINGERPRINT_LENGTH];
        Arrays.fill(fingerprint, (byte) fill);
        return fingerprint;
    }

    private static boolean isAllZero(byte[] bytes) {
        for (var b : bytes)
            if (b != 0)
                return false;
        return true;
    }

    @Test
    void pinned_WrapAndGenerateAndUnwrap_UnderThePinnedKek_Succeed() throws Exception {
        var library = new FakeHkdfGuardKmsLibrary();
        var pin = fingerprint(0x11);
        library.wrapPayloadToEmit = payloadUnder(pin);
        library.generateAndWrapPayloadToEmit = payloadUnder(pin);
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.pin", library, pin);

        assertEquals(40, wrapper.wrapAsync(new byte[] {1, 2, 3}, new byte[64]).get());
        assertEquals(40, wrapper.generateAndWrapAsync(new byte[64]).get());
        assertEquals(40, wrapper.unwrapAsync(payloadUnder(pin), new byte[64]).get());
    }

    @Test
    void pinned_WrapAsync_WhenTheServiceResolvesToAnotherKek_FailsAndZeroesThePayload() {
        var library = new FakeHkdfGuardKmsLibrary();
        library.wrapPayloadToEmit = payloadUnder(fingerprint(0x22));
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.pin", library, fingerprint(0x11));
        var result = new byte[64];

        var failure = assertInstanceOf(CryptographicException.class, failureOf(wrapper.wrapAsync(new byte[] {1, 2, 3}, result)));

        assertTrue(failure.getMessage().contains("resolves to a KEK other than the one this wrapper is pinned to"), failure.getMessage());
        assertTrue(failure.getMessage().contains("22".repeat(32)), failure.getMessage());
        assertTrue(failure.getMessage().contains("11".repeat(32)), failure.getMessage());
        assertTrue(isAllZero(result), "a payload sealed to another KEK is not handed back");
    }

    @Test
    void pinned_GenerateAndWrapAsync_WhenTheServiceResolvesToAnotherKek_FailsAndZeroesThePayload() {
        var library = new FakeHkdfGuardKmsLibrary();
        library.generateAndWrapPayloadToEmit = payloadUnder(fingerprint(0x22));
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.pin", library, fingerprint(0x11));
        var result = new byte[64];

        assertInstanceOf(CryptographicException.class, failureOf(wrapper.generateAndWrapAsync(result)));

        assertTrue(isAllZero(result));
    }

    @Test
    void pinned_UnwrapAsync_OfAPayloadUnderAnotherKek_FailsWithoutCallingTheLibrary() {
        var library = new FakeHkdfGuardKmsLibrary();
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.pin", library, fingerprint(0x11));
        var result = new byte[64];
        Arrays.fill(result, (byte) 7);

        assertInstanceOf(CryptographicException.class, failureOf(wrapper.unwrapAsync(payloadUnder(fingerprint(0x22)), result)));

        assertEquals(0, library.unwrapCallCount);
        assertTrue(isAllZero(result));
    }

    @Test
    void pinned_WhenThePayloadCannotNameItsKek_FailsClosed() {
        var library = new FakeHkdfGuardKmsLibrary();
        var pin = fingerprint(0x11);
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.pin", library, pin);

        // Too short to hold a fingerprint.
        library.wrapPayloadToEmit = new byte[] {1, 2, 3, 4};
        var result = new byte[64];
        var tooShort = assertInstanceOf(CryptographicException.class, failureOf(wrapper.wrapAsync(new byte[] {9}, result)));
        assertTrue(tooShort.getMessage().contains("doesn't say which KEK"), tooShort.getMessage());
        assertTrue(isAllZero(result));

        // A binding that doesn't know its platform's layout.
        library.fingerprintAt = FakeHkdfGuardKmsLibrary.FingerprintAt.NOWHERE;
        assertInstanceOf(CryptographicException.class, failureOf(wrapper.unwrapAsync(payloadUnder(pin), new byte[64])));
        assertEquals(0, library.unwrapCallCount);

        // A length the library reports beyond the buffer is never read past.
        library.fingerprintAt = FakeHkdfGuardKmsLibrary.FingerprintAt.END;
        library.wrapPayloadToEmit = payloadUnder(pin);
        library.bytesWrittenOverride = 65;
        assertInstanceOf(CryptographicException.class, failureOf(wrapper.wrapAsync(new byte[] {9}, new byte[64])));
    }

    @Test
    void pinned_AFailedNativeCall_KeepsItsOwnError() {
        var library = new FakeHkdfGuardKmsLibrary();
        library.wrapDekStatus = -7;
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.pin", library, fingerprint(0x11));

        var failure = failureOf(wrapper.wrapAsync(new byte[] {1}, new byte[64]));

        assertEquals("Native KMS wrap failed for service 'service.pin' with status -7.", failure.getMessage());
    }

    @Test
    void pinned_KeepsItsOwnCopyOfTheFingerprint() throws Exception {
        var library = new FakeHkdfGuardKmsLibrary();
        var pin = fingerprint(0x11);
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.pin", library, pin);
        Arrays.fill(pin, (byte) 0x22);

        assertEquals(40, wrapper.unwrapAsync(payloadUnder(fingerprint(0x11)), new byte[64]).get());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 31, 33, 64})
    void pinned_RefusesAFingerprintOfTheWrongLength(int length) {
        var library = new FakeHkdfGuardKmsLibrary();

        assertThrows(IllegalArgumentException.class, () -> new NativeHkdfKeyWrapperV1Impl("service.pin", library, new byte[length]));
    }

    @Test
    void unpinned_AcceptsWhicheverKekTheServiceResolvesTo() throws Exception {
        var library = new FakeHkdfGuardKmsLibrary();
        library.wrapPayloadToEmit = payloadUnder(fingerprint(0x22));
        var wrapper = new NativeHkdfKeyWrapperV1Impl("service.any", library);

        assertEquals(40, wrapper.wrapAsync(new byte[] {1}, new byte[64]).get());
    }

    @Test
    void theFingerprint_IsReadFromWhereThePlatformsPayloadHoldsIt() {
        var library = new FakeHkdfGuardKmsLibrary();
        var payload = new byte[48];
        for (var i = 0; i < payload.length; i++)
            payload[i] = (byte) i;

        assertArrayEquals(Arrays.copyOfRange(payload, 16, 48), library.kekFingerprintOf(payload, 48));
        // Only the payload's own bytes count, not the rest of the buffer.
        assertArrayEquals(Arrays.copyOfRange(payload, 8, 40), library.kekFingerprintOf(payload, 40));
        library.fingerprintAt = FakeHkdfGuardKmsLibrary.FingerprintAt.START;
        assertArrayEquals(Arrays.copyOfRange(payload, 0, 32), library.kekFingerprintOf(payload, 48));
        // A fingerprint and nothing else is no payload.
        assertEquals(null, library.kekFingerprintOf(payload, 32));
        assertEquals(null, library.kekFingerprintOf(payload, 49));
    }
}
