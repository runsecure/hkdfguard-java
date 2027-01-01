package io.github.runsecure.hkdfguard.nativelib;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.InvalidKeyFileException;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.nativelib.NativeErrors.Platform;
import io.github.runsecure.hkdfguard.nativelib.interop.HkdfGuardNative;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCapability;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.NoSuchFileException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

/** NativeSecretSource over a fake library (spec §10.1, §11's secret column, §14.1). */
class NativeSecretSourceTest {
    private static final String SERVICE = "com.example.orders";
    private static final String NAME = "tls-pfx-password";
    private static final String PATH = FakeNativeAead.path("tls-pfx-password.secret");

    private final FakeNativeAead fake = new FakeNativeAead();

    private NativeSecretSource source() {
        return source(Platform.LINUX);
    }

    private NativeSecretSource source(Platform platform) {
        return new NativeSecretSource(fake, new NativeErrors(platform), SERVICE, Map.of(NAME, PATH));
    }

    private static NativeSecretSource sourceWith(FakeNativeAead fake, Map<String, String> files) {
        return new NativeSecretSource(fake, new NativeErrors(Platform.LINUX), SERVICE, files);
    }

    @ParameterizedTest
    @ValueSource(strings = {"correct horse", "pässwörd 密码", "x"})
    void aSecret_ReadsBackAsText(String secret) {
        fake.secret = secret.getBytes(StandardCharsets.UTF_8);
        var result = new char[HkdfGuardNative.SECRET_MAX_LENGTH];

        var count = source().decrypt(NAME, result);

        assertEquals(secret, new String(result, 0, count));
        assertEquals(List.of("openSecretFile", "unwrapSecret"), fake.callNames());
        assertEquals(PATH, fake.calls().get(0).keyFilePath());
        assertEquals(SERVICE, fake.calls().get(1).service());
    }

    @Test
    void aSecret_ReadsBackAsItsBytes_Undecoded() {
        fake.secret = new byte[] {(byte) 0xFF, 0, (byte) 0xC3};
        var result = new byte[10];

        var count = source().decrypt(NAME, result);

        assertArrayEquals(fake.secret, Arrays.copyOf(result, count));
    }

    @Test
    void theWrappedPayload_IsHandedOn_AtTheLengthTheLibraryReported() {
        fake.secretPayloadLength = 77;

        source().decrypt(NAME, new byte[256]);

        var wrapped = fake.calls().get(1).payload();
        assertEquals(77, wrapped.length);
        for (var b : wrapped)
            assertEquals((byte) 0x5B, b);
    }

    @Test
    void names_AreComparedIgnoringAsciiCase_AndUnwrappedUnderTheExactProtectedName() {
        var source = source();

        assertTrue(source.decrypt("TLS-PFX-Password", new char[256]) > 0);
        assertTrue(source.findMaxDecryptedLength("Tls-Pfx-Password").isPresent());
        assertEquals(NAME, new String(fake.calls().get(1).input(), StandardCharsets.UTF_8));
    }

    @Test
    void anUnknownName_IsMissing_WithoutReachingTheLibrary() {
        var source = source();

        assertEquals(0, source.decrypt("other", new char[256]));
        assertEquals(0, source.decrypt("other", new byte[256]));
        assertFalse(source.findMaxDecryptedLength("other").isPresent());
        // Non-ASCII case isn't folded: "ä" never matches "Ä", and isn't a valid name anyway.
        assertEquals(0, source.decrypt("tls-pfx-passwörd", new char[256]));
        assertTrue(fake.calls().isEmpty());
    }

    @Test
    void theMaximum_IsTheLongestSecret_WithoutReadingTheFile() {
        assertEquals(HkdfGuardNative.SECRET_MAX_LENGTH, source().findMaxDecryptedLength(NAME).getAsInt());
        assertTrue(fake.calls().isEmpty());
    }

    @Test
    void nothingIsCached_ASecretProtectedAgainIsReadAtTheNextLookup() {
        var source = source();
        var result = new char[256];
        assertEquals("correct horse", new String(result, 0, source.decrypt(NAME, result)));

        fake.secret = "battery staple".getBytes(StandardCharsets.UTF_8);

        assertEquals("battery staple", new String(result, 0, source.decrypt(NAME, result)));
        assertEquals(4, fake.calls().size());
    }

    @Test
    void theSecretBuffer_IsZeroedOnEveryPath() {
        var source = source();
        var released = new ArrayList<byte[]>();
        source.secretBufferReleased = released::add;

        source.decrypt(NAME, new char[256]);
        source.decrypt(NAME, new byte[256]);
        assertThrows(IllegalArgumentException.class, () -> source.decrypt(NAME, new byte[2]));
        assertThrows(IllegalArgumentException.class, () -> source.decrypt(NAME, new char[2]));
        fake.statuses.add(NativeStatus.OK);
        fake.statuses.add(NativeStatus.PAYLOAD_AUTH_FAILED);
        assertThrows(CryptographicException.class, () -> source.decrypt(NAME, new char[256]));
        fake.statuses.add(NativeStatus.FILE_NOT_FOUND);
        assertThrows(UncheckedIOException.class, () -> source.decrypt(NAME, new char[256]));

        assertEquals(6, released.size());
        for (var buffer : released) {
            assertEquals(HkdfGuardNative.SECRET_MAX_LENGTH, buffer.length);
            for (var b : buffer)
                assertEquals(0, b);
        }
    }

    @Test
    void aTooSmallResult_IsZeroed() {
        var bytes = new byte[4];
        Arrays.fill(bytes, (byte) 7);
        assertThrows(IllegalArgumentException.class, () -> source().decrypt(NAME, bytes));
        assertArrayEquals(new byte[4], bytes);

        var chars = new char[4];
        Arrays.fill(chars, 'z');
        assertThrows(IllegalArgumentException.class, () -> source().decrypt(NAME, chars));
        assertArrayEquals(new char[4], chars);
    }

    @Test
    void aSecretThatIsNotUtf8_IsRefusedAsText_AndTheResultZeroed() {
        fake.secret = new byte[] {'a', 'b', (byte) 0xC3};
        var chars = new char[16];
        Arrays.fill(chars, 'z');

        var e = assertThrows(IllegalArgumentException.class, () -> source().decrypt(NAME, chars));

        assertTrue(e.getMessage().contains("isn't UTF-8"), e.getMessage());
        assertArrayEquals(new char[16], chars);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1, HkdfGuardNative.SECRET_MAX_LENGTH + 1})
    void aSecretLengthOutsideTheBuffer_IsRefused(int written) {
        fake.written = written;

        var e = assertThrows(CryptographicException.class, () -> source().decrypt(NAME, new byte[256]));

        assertTrue(e.getMessage().contains("reported a secret of " + written + " bytes"), e.getMessage());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1, HkdfGuardNative.SECRET_WRAPPED_MAX_LENGTH + 1})
    void aPayloadLengthOutsideTheBuffer_IsRefused(int written) {
        fake.secretPayloadWritten = written;

        var e = assertThrows(CryptographicException.class, () -> source().decrypt(NAME, new byte[256]));

        assertTrue(e.getMessage().contains("reported a payload of " + written + " bytes"), e.getMessage());
        assertEquals(List.of("openSecretFile"), fake.callNames());
    }

    static Stream<Arguments> fileStatuses() {
        return Stream.of(
                Arguments.of(NativeStatus.FILE_NOT_FOUND, NoSuchFileException.class),
                Arguments.of(NativeStatus.FILE_ACCESS_DENIED, AccessDeniedException.class),
                Arguments.of(NativeStatus.FILE_UNTRUSTED, AccessDeniedException.class),
                Arguments.of(NativeStatus.FILE_OUTSIDE_ROOTS, AccessDeniedException.class),
                Arguments.of(NativeStatus.FILE_TOO_SHORT, InvalidKeyFileException.class),
                Arguments.of(NativeStatus.FILE_MALFORMED, InvalidKeyFileException.class),
                Arguments.of(NativeStatus.FILE_IO, IOException.class));
    }

    @ParameterizedTest
    @MethodSource("fileStatuses")
    void openingTheFile_MapsEachFileStatus_Unwrapped(NativeStatus status, Class<? extends IOException> expected) {
        fake.status = status;

        var e = assertThrows(UncheckedIOException.class, () -> source().decrypt(NAME, new char[256]));

        assertEquals(expected, e.getCause().getClass());
        assertTrue(e.getMessage().contains(PATH), e.getMessage());
        assertTrue(e.getMessage().contains(SERVICE), e.getMessage());
        assertTrue(e.getMessage().contains(NAME), e.getMessage());
        assertTrue(e.getMessage().contains(fake.description), e.getMessage());
        if (status == NativeStatus.FILE_OUTSIDE_ROOTS)
            assertTrue(e.getMessage().contains(NativeErrors.OUTSIDE_ROOTS_ADVICE), e.getMessage());
    }

    static Stream<Arguments> otherStatuses() {
        return Stream.of(
                Arguments.of(NativeStatus.KEK_NOT_FOUND, CryptographicException.class),
                Arguments.of(NativeStatus.KEK_ACCESS_DENIED, CryptographicException.class),
                Arguments.of(NativeStatus.PAYLOAD_MALFORMED, CryptographicException.class),
                Arguments.of(NativeStatus.PAYLOAD_UNSUPPORTED, CryptographicException.class),
                Arguments.of(NativeStatus.KEK_FINGERPRINT_MISMATCH, CryptographicException.class),
                Arguments.of(NativeStatus.NOT_SUPPORTED, UnsupportedOperationException.class),
                Arguments.of(NativeStatus.INVALID_ARGUMENT, CryptographicException.class),
                Arguments.of(NativeStatus.BUFFER_TOO_SMALL, CryptographicException.class),
                Arguments.of(NativeStatus.INTERNAL_ERROR, CryptographicException.class));
    }

    @ParameterizedTest
    @MethodSource("otherStatuses")
    void eachOtherStatus_MapsAsSpecSection11Says_FromEitherCall(NativeStatus status, Class<? extends RuntimeException> expected) {
        fake.statuses.add(status);
        assertEquals(expected, assertThrows(RuntimeException.class, () -> source().decrypt(NAME, new char[256])).getClass());

        fake.statuses.add(NativeStatus.OK);
        fake.statuses.add(status);
        var e = assertThrows(RuntimeException.class, () -> source().decrypt(NAME, new char[256]));
        assertEquals(expected, e.getClass());
        assertTrue(e.getMessage().contains(PATH), e.getMessage());
    }

    @Test
    void aWrongServiceOrName_SaysSo() {
        fake.statuses.add(NativeStatus.OK);
        fake.statuses.add(NativeStatus.PAYLOAD_AUTH_FAILED);

        var e = assertThrows(CryptographicException.class, () -> source().decrypt(NAME, new char[256]));

        assertTrue(e.getMessage().contains("wrong service or secret name, or the file was altered"), e.getMessage());
        // A failed authentication names neither the service, the file nor the secret unless
        // sensitive logging is on.
        assertFalse(e.getMessage().contains(SERVICE) || e.getMessage().contains(NAME), e.getMessage());

        fake.statuses.add(NativeStatus.OK);
        fake.statuses.add(NativeStatus.PAYLOAD_AUTH_FAILED);
        HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(true);
        try {
            var named = assertThrows(CryptographicException.class, () -> source().decrypt(NAME, new char[256]));
            assertTrue(named.getMessage().contains(SERVICE), named.getMessage());
        } finally {
            HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(false);
        }
    }

    @Test
    void noMessage_CarriesTheSecret() {
        fake.secret = "hunter2-secret".getBytes(StandardCharsets.UTF_8);
        var messages = new ArrayList<String>();
        messages.add(assertThrows(IllegalArgumentException.class, () -> source().decrypt(NAME, new char[2])).getMessage());
        messages.add(assertThrows(IllegalArgumentException.class, () -> source().decrypt(NAME, new byte[2])).getMessage());
        fake.written = 300;
        messages.add(assertThrows(CryptographicException.class, () -> source().decrypt(NAME, new byte[2])).getMessage());
        messages.add(source().toString());

        for (var message : messages)
            assertFalse(message.contains("hunter2"), message);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "Tls-Password", "tls password", "tls/password", "pässwort",
            "a2345678901234567890123456789012345678901234567890123456789012345"})
    void aSecretNameTheLibraryRefuses_IsRefusedAtConstruction(String name) {
        var e = assertThrows(IllegalArgumentException.class, () -> sourceWith(fake, Map.of(name, PATH)));

        assertTrue(e.getMessage().contains("isn't a secret name"), e.getMessage());
        assertFalse(NativeSecretSource.isValidSecretName(name));
    }

    @Test
    void aNullSecretName_IsRefused() {
        var files = new HashMap<String, String>();
        files.put(null, PATH);

        assertThrows(IllegalArgumentException.class, () -> sourceWith(fake, files));
        assertFalse(NativeSecretSource.isValidSecretName(null));
    }

    @Test
    void secretNames_UpTo64Characters_AreAccepted() {
        var longest = "a".repeat(HkdfGuardNative.SECRET_NAME_MAX_LENGTH);

        assertNotNull(sourceWith(fake, Map.of(longest, PATH, "0._-z", PATH)));
        assertTrue(NativeSecretSource.isValidSecretName(longest));
    }

    @ParameterizedTest
    @ValueSource(strings = {"relative/path.secret", "", "/etc/hkdfguard/with\0nul.secret"})
    void aPathThatIsNotAbsolute_IsRefused(String path) {
        var e = assertThrows(IllegalArgumentException.class, () -> sourceWith(fake, Map.of(NAME, path)));

        assertTrue(e.getMessage().contains("must be an absolute path"), e.getMessage());
    }

    @Test
    void aNullPath_IsRefused() {
        var files = new HashMap<String, String>();
        files.put(NAME, null);

        assertThrows(IllegalArgumentException.class, () -> sourceWith(fake, files));
    }

    @Test
    void aBadServiceName_IsRefused() {
        assertThrows(IllegalArgumentException.class,
                () -> new NativeSecretSource(fake, new NativeErrors(Platform.LINUX), "not a service", Map.of(NAME, PATH)));
        assertThrows(NullPointerException.class,
                () -> new NativeSecretSource(fake, new NativeErrors(Platform.LINUX), null, Map.of(NAME, PATH)));
        assertThrows(NullPointerException.class,
                () -> new NativeSecretSource(fake, new NativeErrors(Platform.LINUX), SERVICE, null));
    }

    @Test
    void theMapIsCopied() {
        var files = new HashMap<String, String>();
        files.put(NAME, PATH);
        var source = sourceWith(fake, files);

        files.put("other", PATH);

        assertFalse(source.findMaxDecryptedLength("other").isPresent());
    }

    @Test
    void aLibraryWithoutSecrets_IsNotSupported_AndNeverCalled() {
        fake.capabilities = EnumSet.complementOf(EnumSet.of(NativeCapability.SECRETS));

        assertThrows(UnsupportedOperationException.class, this::source);
        assertTrue(fake.calls().isEmpty());
    }

    @Test
    void withoutSecrets_LinuxBlamesTheInstall_AndElsewhereTheOsStoresAreNamed() {
        fake.capabilities = EnumSet.of(NativeCapability.AEAD, NativeCapability.HARDENING, NativeCapability.WRAPPED);

        var linux = assertThrows(UnsupportedOperationException.class, () -> source(Platform.LINUX));
        assertEquals(NativeSecretSource.noSecretsMessage(true), linux.getMessage());
        assertTrue(linux.getMessage().contains("0.9.4"));

        for (var platform : List.of(Platform.MAC_OS, Platform.WINDOWS)) {
            var e = assertThrows(UnsupportedOperationException.class, () -> source(platform));
            assertEquals(NativeSecretSource.noSecretsMessage(false), e.getMessage());
            assertTrue(e.getMessage().contains("Linux only"));
            assertTrue(e.getMessage().contains("keychain"));
            assertTrue(e.getMessage().contains("certificate store"));
        }
    }

    @Test
    void aLibraryThatCantLoad_FailsConstruction() {
        fake.capabilitiesFailure = new UnsupportedOperationException("no library for this platform");

        assertThrows(UnsupportedOperationException.class, this::source);
    }

    @Test
    void theAsyncMembers_GiveTheSameAnswers() throws Exception {
        var source = source();
        var chars = new char[256];

        assertEquals("correct horse", new String(chars, 0, source.decryptAsync(NAME, chars).get()));
        assertEquals(13, source.decryptAsync(NAME, new byte[256]).get());
        assertEquals(HkdfGuardNative.SECRET_MAX_LENGTH, source.findMaxDecryptedLengthAsync(NAME).get().getAsInt());
        assertEquals(0, source.decryptAsync("other", chars).get());

        fake.status = NativeStatus.FILE_NOT_FOUND;
        var failed = source.decryptAsync(NAME, chars);
        assertTrue(failed.isCompletedExceptionally());
        var e = assertThrows(java.util.concurrent.ExecutionException.class, failed::get);
        assertInstanceOf(UncheckedIOException.class, e.getCause());
    }
}
