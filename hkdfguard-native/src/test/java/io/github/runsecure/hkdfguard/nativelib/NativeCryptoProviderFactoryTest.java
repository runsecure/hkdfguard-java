package io.github.runsecure.hkdfguard.nativelib;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.FutureUtility;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.InMemoryCryptoProvider;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCapability;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeLibraryNotFoundException;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.nio.file.NoSuchFileException;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * NativeCryptoProviderFactory over a fake library (spec §6.2, §7.2, §8.5): the argument checks that
 * keep a call from reaching native code, the capability checks, the open probe, the process-wide
 * algorithm map, native ephemeral keys' payloads, and running off the caller's thread.
 */
class NativeCryptoProviderFactoryTest {
    private static final String SERVICE = "com.example.orders";

    private final FakeNativeAead nativeAead = new FakeNativeAead();
    private final List<Runnable> queued = new ArrayList<>();

    /** Runs each task on the calling thread, at once. */
    private NativeCryptoProviderFactory factory() {
        return factory(Runnable::run);
    }

    private NativeCryptoProviderFactory factory(Executor executor) {
        return new NativeCryptoProviderFactory(nativeAead, NativeErrors.CURRENT, executor, new RecordingLogger());
    }

    /** A key file path no other test uses: the algorithm map is process-wide. */
    private static String uniquePath() {
        return FakeNativeAead.path(UUID.randomUUID() + ".key");
    }

    private static Throwable failure(CompletableFuture<?> future) {
        var e = assertThrows(ExecutionException.class, () -> future.get(10, TimeUnit.SECONDS));
        return FutureUtility.unwrap(e);
    }

    // --- Arguments: thrown by the call, before any native call --------------------------------------------

    @Test
    void badArguments_AreThrownByTheCall_WithoutANativeCall() {
        var factory = factory();
        var path = uniquePath();

        assertThrows(NullPointerException.class, () -> factory.openKeyFileAsync(null, path, AeadAlgorithm.AES_256_GCM));
        assertThrows(IllegalArgumentException.class, () -> factory.openKeyFileAsync("has space", path, AeadAlgorithm.AES_256_GCM));
        assertThrows(NullPointerException.class, () -> factory.openKeyFileAsync(SERVICE, null, AeadAlgorithm.AES_256_GCM));
        assertThrows(IllegalArgumentException.class, () -> factory.openKeyFileAsync(SERVICE, "", AeadAlgorithm.AES_256_GCM));
        assertThrows(IllegalArgumentException.class, () -> factory.openKeyFileAsync(SERVICE, path + "\0x", AeadAlgorithm.AES_256_GCM));
        assertThrows(IllegalArgumentException.class, () -> factory.openKeyFileAsync(SERVICE, "keys/v1.key", AeadAlgorithm.AES_256_GCM));
        assertThrows(NullPointerException.class, () -> factory.openKeyFileAsync(SERVICE, path, null));
        assertThrows(IllegalArgumentException.class, () -> factory.createNativeEphemeralAsync("", AeadAlgorithm.AES_256_GCM));
        assertThrows(NullPointerException.class, () -> factory.createNativeEphemeralAsync(SERVICE, null));

        assertEquals(List.of(), nativeAead.callNames());
    }

    // --- Capabilities --------------------------------------------------------------------------------------

    @Test
    void aLibraryWithoutEncryptAndDecrypt_CantOpenAKeyFile() {
        nativeAead.capabilities = EnumSet.complementOf(EnumSet.of(NativeCapability.AEAD));

        var e = failure(factory().openKeyFileAsync(SERVICE, uniquePath(), AeadAlgorithm.AES_256_GCM));

        assertInstanceOf(UnsupportedOperationException.class, e);
        assertTrue(e.getMessage().contains("Install hkdfguard 0.9.4 or later"), e.getMessage());
        assertEquals(List.of(), nativeAead.callNames());
    }

    @Test
    void aLibraryWithoutWrappedKeys_CantMakeANativeEphemeralKey() {
        nativeAead.capabilities = EnumSet.of(NativeCapability.AEAD);

        assertInstanceOf(UnsupportedOperationException.class, failure(factory().createNativeEphemeralAsync(SERVICE, AeadAlgorithm.AES_256_GCM)));
        assertEquals(List.of(), nativeAead.callNames());
    }

    @Test
    void aLibraryThatIsMissing_FailsTheFuture_NotTheCall() {
        nativeAead.capabilitiesFailure = new NativeLibraryNotFoundException("The native library is not installed.");

        assertInstanceOf(NativeLibraryNotFoundException.class, failure(factory().openKeyFileAsync(SERVICE, uniquePath(), AeadAlgorithm.AES_256_GCM)));
    }

    // --- Opening a key file ----------------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void openingAKeyFile_ProbesIt_AndReturnsAProviderBoundToIt(AeadAlgorithm algorithm) throws Exception {
        var path = uniquePath();

        var provider = (NativeCryptoProvider) factory().openKeyFileAsync(SERVICE, path, algorithm).get();

        assertEquals(path, provider.getKeyFilePath());
        assertEquals(algorithm, provider.getAlgorithm());
        var probe = nativeAead.calls().getFirst();
        assertEquals("encrypt", probe.name());
        assertEquals(path, probe.keyFilePath());
        assertEquals(algorithm, probe.algorithm());
    }

    @Test
    void aProbeThatFails_FailsTheFuture_WithTheOpenPhasesException() {
        nativeAead.status = NativeStatus.FILE_NOT_FOUND;
        var path = uniquePath();

        var e = failure(factory().openKeyFileAsync(SERVICE, path, AeadAlgorithm.AES_256_GCM));

        assertInstanceOf(NoSuchFileException.class, e);
        assertEquals(path, ((NoSuchFileException) e).getFile());
        assertTrue(e.getMessage().contains(SERVICE), e.getMessage());
    }

    @Test
    void aKeyFile_OpensUnderOneAlgorithmOnly_ForTheLifeOfTheProcess() throws Exception {
        var path = uniquePath();
        factory().openKeyFileAsync(SERVICE, path, AeadAlgorithm.AES_256_GCM).get().close();

        // Another factory, the provider closed: still refused.
        var e = failure(factory().openKeyFileAsync(SERVICE, path, AeadAlgorithm.CHACHA20_POLY1305));

        assertInstanceOf(IllegalStateException.class, e);
        assertTrue(e.getMessage().contains("was opened in this process with Aes256Gcm, and can't be opened with ChaCha20Poly1305"), e.getMessage());
        assertEquals(1, nativeAead.callNames().size(), "the second open made no native call");

        // The same algorithm again is fine, and so is the same path under another service.
        factory().openKeyFileAsync(SERVICE, path, AeadAlgorithm.AES_256_GCM).get();
        factory().openKeyFileAsync("com.example.invoices", path, AeadAlgorithm.CHACHA20_POLY1305).get();
    }

    @Test
    void aKeyFileThatFailedToOpen_IsNotBoundToAnAlgorithm() throws Exception {
        var path = uniquePath();
        nativeAead.statuses.add(NativeStatus.FILE_NOT_FOUND);
        failure(factory().openKeyFileAsync(SERVICE, path, AeadAlgorithm.AES_256_GCM));

        factory().openKeyFileAsync(SERVICE, path, AeadAlgorithm.CHACHA20_POLY1305).get();
    }

    @Test
    void openingsThatRaceUnderBothAlgorithms_LeaveOneWinner() throws Exception {
        var path = uniquePath();
        var factory = factory(queued::add);
        var aes = factory.openKeyFileAsync(SERVICE, path, AeadAlgorithm.AES_256_GCM);
        var chacha = factory.openKeyFileAsync(SERVICE, path, AeadAlgorithm.CHACHA20_POLY1305);

        // The ChaCha20-Poly1305 open runs to the end inside the AES-256-GCM one's probe: both pass
        // the first check, and the AES-256-GCM one finds the other registered when its probe returns.
        var first = new java.util.concurrent.atomic.AtomicBoolean(true);
        nativeAead.during = () -> {
            if (first.getAndSet(false))
                queued.get(1).run();
        };
        queued.getFirst().run();

        assertEquals(AeadAlgorithm.CHACHA20_POLY1305, chacha.get().getAlgorithm());
        var e = failure(aes);
        assertInstanceOf(IllegalStateException.class, e);
        assertEquals(List.of("encrypt", "encrypt"), nativeAead.callNames(), "both probes ran");
    }

    // --- Off the caller's thread, and cancellation ------------------------------------------------------------

    @Test
    void theProbe_RunsOffTheCallersThread() throws Exception {
        var factory = new NativeCryptoProviderFactory(nativeAead, NativeErrors.CURRENT,
                task -> Thread.ofVirtual().name("hkdfguard-native-open").start(task), null);

        factory.openKeyFileAsync(SERVICE, uniquePath(), AeadAlgorithm.AES_256_GCM).get(10, TimeUnit.SECONDS);
        factory.createNativeEphemeralAsync(SERVICE, AeadAlgorithm.AES_256_GCM).get(10, TimeUnit.SECONDS);

        for (var call : nativeAead.calls())
            assertNotEquals(Thread.currentThread().getName(), call.thread());
    }

    @Test
    void theDefaultFactory_LoadsNothingUntilAKeyIsOpened() {
        // No native library is touched by construction, nor by a managed key.
        var factory = new NativeCryptoProviderFactory();

        try (var provider = factory.createEphemeral(AeadAlgorithm.CHACHA20_POLY1305)) {
            assertInstanceOf(InMemoryCryptoProvider.class, provider);
            assertEquals(AeadAlgorithm.CHACHA20_POLY1305, provider.getAlgorithm());
        }
    }

    @Test
    void cancellingBeforeTheProbeStarts_PreventsIt() {
        var factory = factory(queued::add);
        var future = factory.openKeyFileAsync(SERVICE, uniquePath(), AeadAlgorithm.AES_256_GCM);

        future.cancel(true);
        queued.forEach(Runnable::run);

        assertEquals(List.of(), nativeAead.callNames());
    }

    @Test
    void aNativeEphemeralKey_OpenedForAFutureCancelledMeanwhile_IsReleased() {
        var factory = factory(queued::add);
        var future = factory.createNativeEphemeralAsync(SERVICE, AeadAlgorithm.AES_256_GCM);
        // Cancelled while its probe runs: the native calls have started, so they finish.
        nativeAead.during = () -> future.cancel(true);

        queued.forEach(Runnable::run);

        assertTrue(future.isCancelled());
        assertEquals(List.of("generateAndWrapDek", "encryptWrapped", "releaseWrappedKey"), nativeAead.callNames());
    }

    @Test
    void anExecutorThatRefuses_FailsTheFuture() {
        var factory = factory(task -> {
            throw new java.util.concurrent.RejectedExecutionException("shut down");
        });

        assertInstanceOf(java.util.concurrent.RejectedExecutionException.class,
                failure(factory.openKeyFileAsync(SERVICE, uniquePath(), AeadAlgorithm.AES_256_GCM)));
    }

    // --- Native ephemeral keys --------------------------------------------------------------------------------

    @ParameterizedTest
    @EnumSource(AeadAlgorithm.class)
    void aNativeEphemeralKey_HoldsExactlyThePayloadWritten_AndIsProbedWithIt(AeadAlgorithm algorithm) throws Exception {
        nativeAead.payloadLength = 173;

        var provider = (NativeCryptoProvider) factory().createNativeEphemeralAsync(SERVICE, algorithm).get();

        assertTrue(provider.isWrapped());
        assertEquals(algorithm, provider.getAlgorithm());
        assertEquals(List.of("generateAndWrapDek", "encryptWrapped"), nativeAead.callNames());
        var probe = nativeAead.calls().get(1);
        assertEquals(173, probe.payload().length);
        assertEquals(algorithm, probe.algorithm());
        assertEquals(SERVICE, probe.service());

        provider.close();
        assertTrue(provider.payloadIsZeroed());
    }

    @Test
    void aNativeEphemeralKeyWhoseProbeFails_IsReleased_AndItsPayloadZeroed() {
        nativeAead.statuses.add(NativeStatus.OK); // generate
        nativeAead.statuses.add(NativeStatus.SESSION_LIMIT_REACHED); // the probe

        var e = failure(factory().createNativeEphemeralAsync(SERVICE, AeadAlgorithm.AES_256_GCM));

        assertInstanceOf(CryptographicException.class, e);
        assertTrue(e.getMessage().startsWith("The native ephemeral key of service 'com.example.orders'"), e.getMessage());
        assertEquals(List.of("generateAndWrapDek", "encryptWrapped", "releaseWrappedKey"), nativeAead.callNames());
    }

    @Test
    void aRefusedGeneration_FailsTheFuture_NamingTheService() {
        nativeAead.status = NativeStatus.KEK_NOT_FOUND;

        var e = failure(factory().createNativeEphemeralAsync(SERVICE, AeadAlgorithm.AES_256_GCM));

        assertInstanceOf(CryptographicException.class, e);
        assertTrue(e.getMessage().contains("no KEK is provisioned for service 'com.example.orders'"), e.getMessage());
        assertEquals(List.of("generateAndWrapDek"), nativeAead.callNames());
    }

    @ParameterizedTest
    @ValueSource(ints = {0, -1})
    void anEmptyPayload_IsRefused(int written) {
        nativeAead.written = written;

        var e = failure(factory().createNativeEphemeralAsync(SERVICE, AeadAlgorithm.AES_256_GCM));

        assertInstanceOf(CryptographicException.class, e);
        assertFalse(e.getMessage().contains("ZZ"), e.getMessage());
    }

    @Test
    void managedEphemeralKeys_NeedNoLibrary() {
        nativeAead.capabilitiesFailure = new UnsupportedOperationException("No library here.");

        CryptoProvider provider = factory().createEphemeral(AeadAlgorithm.AES_256_GCM);

        assertInstanceOf(InMemoryCryptoProvider.class, provider);
        assertEquals(List.of(), nativeAead.callNames());
        assertSame(AeadAlgorithm.AES_256_GCM, provider.getAlgorithm());
    }
}
