package io.github.runsecure.hkdfguard.nativelib.interop.internal;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.nativelib.interop.HkdfGuardNative;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCallResult;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCapability;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.lang.foreign.Linker;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;

/**
 * NativeBinding's rules (hkdfguard-dotnet docs/specs/native-integration-v1.md §5.2, §5.3, §14.1)
 * over a fake function table: the NOT_SUPPORTED short-circuit for each group, a written count
 * outside the buffer on OK, failures zeroing the output, and the argument checks that keep a call
 * from reaching native code.
 */
class NativeBindingTest {
    private static final String SERVICE = "com.example.orders";
    private static final String PATH = "/etc/hkdfguard/keys/orders/v1.key";
    private static final AeadAlgorithm ALG = AeadAlgorithm.AES_256_GCM;

    /** One binding method, called with the given output array; the group it needs. */
    record Method(String name, NativeCapability group, BiFunction<NativeBinding, byte[], NativeCallResult> call) {
        @Override
        public String toString() {
            return name;
        }
    }

    static List<Method> methods() {
        return List.of(
                new Method("encrypt", NativeCapability.AEAD, (b, out) -> b.encrypt(SERVICE, PATH, ALG, new byte[0], new byte[4], out)),
                new Method("decrypt", NativeCapability.AEAD, (b, out) -> b.decrypt(SERVICE, PATH, ALG, new byte[0], new byte[40], out)),
                new Method("generateAndWrapDek", NativeCapability.WRAPPED, NativeBindingTest::generate),
                new Method("encryptWrapped", NativeCapability.WRAPPED,
                        (b, out) -> b.encryptWrapped(SERVICE, new byte[200], ALG, new byte[0], new byte[4], out)),
                new Method("decryptWrapped", NativeCapability.WRAPPED,
                        (b, out) -> b.decryptWrapped(SERVICE, new byte[200], ALG, new byte[0], new byte[40], out)),
                new Method("openSecretFile", NativeCapability.SECRETS, (b, out) -> b.openSecretFile("/etc/hkdfguard/keys/a.secret", out)),
                new Method("unwrapSecret", NativeCapability.SECRETS, (b, out) -> b.unwrapSecret(SERVICE, "tls-password", new byte[300], out)));
    }

    private static NativeCallResult generate(NativeBinding binding, byte[] out) {
        return binding.generateAndWrapDek(SERVICE, out);
    }

    static Stream<Arguments> everyMethod() {
        return methods().stream().map(Arguments::of);
    }

    @ParameterizedTest
    @MethodSource("everyMethod")
    void aMissingGroup_ReturnsNotSupported_WithoutCallingNativeCode(Method method) {
        var others = EnumSet.allOf(NativeCapability.class);
        others.remove(method.group());
        var api = new FakeNativeApi(others.toArray(NativeCapability[]::new));
        var out = FakeNativeApi.filled(64);

        var result = method.call().apply(new NativeBinding(api), out);

        assertEquals(NativeStatus.NOT_SUPPORTED, result.status());
        assertEquals(0, result.written());
        assertTrue(api.calls.isEmpty(), "native code was called: " + api.calls);
    }

    @ParameterizedTest
    @MethodSource("everyMethod")
    void itsGroupPresent_TheCallReachesNativeCode_AndCopiesBackWhatWasWritten(Method method) {
        var api = new FakeNativeApi(method.group());
        api.emit = new byte[] {1, 2, 3};
        var out = new byte[64];

        var result = method.call().apply(new NativeBinding(api), out);

        assertEquals(NativeStatus.OK, result.status());
        assertEquals(3, result.written());
        assertEquals(List.of(method.name()), api.calls);
        assertEquals(1, out[0]);
    }

    @ParameterizedTest
    @MethodSource("everyMethod")
    void aWrittenCountPastTheBuffer_OnOk_ZeroesTheOutputAndThrows(Method method) {
        var api = FakeNativeApi.withEverything();
        api.emit = FakeNativeApi.filled(64);
        api.written = 65;
        var out = new byte[64];

        var e = assertThrows(CryptographicException.class, () -> method.call().apply(new NativeBinding(api), out));

        assertTrue(e.getMessage().contains("65 bytes written into a 64-byte buffer"), e.getMessage());
        assertArrayEquals(new byte[64], out);
    }

    @ParameterizedTest
    @MethodSource("everyMethod")
    void aNegativeWrittenCount_OnOk_ZeroesTheOutputAndThrows(Method method) {
        var api = FakeNativeApi.withEverything();
        api.emit = FakeNativeApi.filled(64);
        api.written = -1;
        var out = new byte[64];

        assertThrows(CryptographicException.class, () -> method.call().apply(new NativeBinding(api), out));
        assertArrayEquals(new byte[64], out);
    }

    @ParameterizedTest
    @MethodSource("everyMethod")
    void aFailure_ReturnsItsStatus_AndZeroesTheOutput_WhateverTheLibraryLeftThere(Method method) {
        var api = FakeNativeApi.withEverything();
        api.status = NativeStatus.CIPHERTEXT_AUTH_FAILED.code();
        api.emit = FakeNativeApi.filled(64);
        var out = new byte[64];

        var result = method.call().apply(new NativeBinding(api), out);

        assertEquals(NativeStatus.CIPHERTEXT_AUTH_FAILED, result.status());
        assertArrayEquals(new byte[64], out);
    }

    @Test
    void anUndefinedStatusCode_IsReportedAsAnInternalError() {
        var api = FakeNativeApi.withEverything();
        api.status = -7; // reserved in the header

        assertEquals(NativeStatus.INTERNAL_ERROR, new NativeBinding(api).encrypt(SERVICE, PATH, ALG, new byte[0], new byte[0], new byte[41]).status());
    }

    @Test
    void releaseWrappedKey_WithoutTheWrappedGroup_IsNotSupported_WithoutACall() {
        var api = new FakeNativeApi(NativeCapability.AEAD);

        assertEquals(NativeStatus.NOT_SUPPORTED, new NativeBinding(api).releaseWrappedKey(SERVICE, new byte[200]));
        assertTrue(api.calls.isEmpty());
    }

    @Test
    void releaseWrappedKey_ReturnsTheLibrarysStatus() {
        var api = FakeNativeApi.withEverything();
        api.status = NativeStatus.INVALID_SERVICE_NAME.code();

        assertEquals(NativeStatus.INVALID_SERVICE_NAME, new NativeBinding(api).releaseWrappedKey(SERVICE, new byte[200]));
        assertEquals(List.of("wrappedKeyRelease"), api.calls);
    }

    @Test
    void hardenProcess_WithoutTheHardeningGroup_IsNotSupported_WithoutACall() {
        var api = new FakeNativeApi(NativeCapability.AEAD);

        assertEquals(NativeStatus.NOT_SUPPORTED.code(), new NativeBinding(api).hardenProcess(0));
        assertTrue(api.calls.isEmpty());
    }

    static Stream<Arguments> badStrings() {
        return Stream.of(Arguments.of("with\0nul"), Arguments.of("lone \uD800 surrogate"));
    }

    @ParameterizedTest
    @MethodSource("badStrings")
    void aStringTheHeaderCantTake_IsRefusedBeforeAnyNativeCall(String bad) {
        var api = FakeNativeApi.withEverything();
        var binding = new NativeBinding(api);

        assertThrows(IllegalArgumentException.class, () -> binding.encrypt(bad, PATH, ALG, new byte[0], new byte[0], new byte[41]));
        assertThrows(IllegalArgumentException.class, () -> binding.decrypt(SERVICE, bad, ALG, new byte[0], new byte[40], new byte[12]));
        assertThrows(IllegalArgumentException.class, () -> binding.openSecretFile(bad, new byte[510]));
        assertThrows(IllegalArgumentException.class, () -> binding.unwrapSecret(SERVICE, bad, new byte[300], new byte[256]));
        assertTrue(api.calls.isEmpty());
    }

    @Test
    void nullArguments_AreRefusedBeforeAnyNativeCall() {
        var api = FakeNativeApi.withEverything();
        var binding = new NativeBinding(api);

        assertThrows(NullPointerException.class, () -> binding.encrypt(null, PATH, ALG, new byte[0], new byte[0], new byte[41]));
        assertThrows(NullPointerException.class, () -> binding.encrypt(SERVICE, PATH, null, new byte[0], new byte[0], new byte[41]));
        assertThrows(NullPointerException.class, () -> binding.encrypt(SERVICE, PATH, ALG, null, new byte[0], new byte[41]));
        assertThrows(NullPointerException.class, () -> binding.decrypt(SERVICE, PATH, ALG, new byte[0], new byte[40], null));
        assertThrows(NullPointerException.class, () -> binding.encryptWrapped(SERVICE, null, ALG, new byte[0], new byte[0], new byte[41]));
        assertTrue(api.calls.isEmpty());
    }

    @Test
    void anOutputAlsoPassedAsAnInput_IsRefusedBeforeAnyNativeCall() {
        var api = FakeNativeApi.withEverything();
        var binding = new NativeBinding(api);
        var shared = new byte[64];

        assertThrows(IllegalArgumentException.class, () -> binding.encrypt(SERVICE, PATH, ALG, new byte[0], shared, shared));
        assertThrows(IllegalArgumentException.class, () -> binding.decrypt(SERVICE, PATH, ALG, shared, new byte[40], shared));
        assertThrows(IllegalArgumentException.class, () -> binding.encryptWrapped(SERVICE, shared, ALG, new byte[0], new byte[0], shared));
        assertThrows(IllegalArgumentException.class, () -> binding.unwrapSecret(SERVICE, "a", shared, shared));
        assertTrue(api.calls.isEmpty());
    }

    @ParameterizedTest
    @EnumSource(NativeCapability.class)
    void capabilities_AreTheGroupsInTheTable(NativeCapability only) {
        assertEquals(Set.of(only), new NativeBinding(new FakeNativeApi(only)).capabilities());
    }

    @Test
    void aeadValueLength_MatchesTheHeadersMacro() {
        assertEquals(40, HkdfGuardNative.aeadValueLength(0));
        assertEquals(40, HkdfGuardNative.aeadValueLength(2));
        assertEquals(44, HkdfGuardNative.aeadValueLength(3));
        assertEquals(2_147_483_644, HkdfGuardNative.aeadValueLength(HkdfGuardNative.AEAD_MAX_PLAINTEXT_LENGTH));
        assertThrows(IllegalArgumentException.class, () -> HkdfGuardNative.aeadValueLength(-1));
        assertThrows(IllegalArgumentException.class, () -> HkdfGuardNative.aeadValueLength(HkdfGuardNative.AEAD_MAX_PLAINTEXT_LENGTH + 1));
    }

    // The real table's group detection, with a C library function standing in for every export:
    // only the addresses matter until a call, which this never makes.
    @ParameterizedTest
    @EnumSource(NativeCapability.class)
    void nativeFunctions_LeaveAGroupOut_WhenOneOfItsExportsIsMissing(NativeCapability group) {
        var stand_in = Linker.nativeLinker().defaultLookup().find("strlen").orElseThrow();
        var missing = group.exports().getLast();

        var functions = NativeFunctions.bind(name -> {
            if (name.equals(missing))
                throw new IllegalStateException("no " + name);
            return stand_in;
        });

        var expected = EnumSet.allOf(NativeCapability.class);
        expected.remove(group);
        assertEquals(expected, NativeCapability.fromBits(functions.capabilities()));
    }

    @Test
    void nativeFunctions_WithEveryExport_HaveEveryGroup() {
        var stand_in = Linker.nativeLinker().defaultLookup().find("strlen").orElseThrow();

        assertEquals(EnumSet.allOf(NativeCapability.class), NativeCapability.fromBits(NativeFunctions.bind(name -> stand_in).capabilities()));
    }
}
