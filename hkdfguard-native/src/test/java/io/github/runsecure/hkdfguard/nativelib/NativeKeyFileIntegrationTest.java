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
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptographicException;
import io.github.runsecure.hkdfguard.abstractions.DataProtector;
import io.github.runsecure.hkdfguard.abstractions.FutureUtility;
import io.github.runsecure.hkdfguard.abstractions.InvalidKeyFileException;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingBuilder;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeKeyFileDirectories;
import io.github.runsecure.hkdfguard.nativelib.interop.internal.NativeTestEnvironment;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;

/**
 * NativeCryptoProvider over key files, against the installed native library and the provisioned
 * test service (spec §14.4). Key files go in {@link NativeKeyFileDirectories#create}, beneath a key
 * file root. The library keeps a key file's session until its idle timeout, and a process may hold
 * only the policy's max_sessions (by default 8) at once, so the class opens four key files
 * successfully in all - a fresh DEK and the vectors' DEK, under each algorithm - plus one in the
 * pipeline test for each algorithm.
 */
class NativeKeyFileIntegrationTest {
    private static final List<AeadAlgorithm> ALGORITHMS = List.of(AeadAlgorithm.AES_256_GCM, AeadAlgorithm.CHACHA20_POLY1305);
    private static final byte[] AAD = "orders/v1".getBytes(StandardCharsets.US_ASCII);
    private static final HexFormat HEX = HexFormat.of();

    private static final Map<String, Path> KEY_FILES = new HashMap<>();
    private static Path directory;

    private static synchronized Path directory() throws IOException {
        if (directory == null)
            directory = NativeKeyFileDirectories.create("hkdfguard-native-");
        return directory;
    }

    @AfterAll
    static synchronized void deleteKeyFiles() throws IOException {
        if (directory != null)
            NativeTestEnvironment.deleteRecursively(directory);
    }

    /** A key file holding a fresh DEK, for use under {@code algorithm} only. */
    private static synchronized Path fresh(String service, AeadAlgorithm algorithm) throws IOException {
        var path = KEY_FILES.get("fresh-" + algorithm);
        if (path == null)
            KEY_FILES.put("fresh-" + algorithm, path = NativeHost.newKeyFile(directory(), service));
        return path;
    }

    /** A key file holding the vectors' DEK, delivered with hkdfguard wrap, for use under {@code algorithm} only. */
    private static synchronized Path vectors(String service, AeadAlgorithm algorithm) throws Exception {
        var path = KEY_FILES.get("vectors-" + algorithm);
        if (path == null)
            KEY_FILES.put("vectors-" + algorithm, path = NativeHost.wrap(directory(), service, HEX.parseHex((String) VECTORS.get("dek"))));
        return path;
    }

    private static NativeCryptoProvider open(String service, Path path, AeadAlgorithm algorithm) throws Exception {
        try {
            return (NativeCryptoProvider) new NativeCryptoProviderFactory().openKeyFileAsync(service, path.toString(), algorithm)
                    .get(NativeTestEnvironment.NATIVE_CALL_TIMEOUT.toSeconds(), TimeUnit.SECONDS);
        } catch (ExecutionException e) {
            if (FutureUtility.unwrap(e) instanceof Exception cause)
                throw cause;
            throw e;
        }
    }

    private static byte[] encrypt(CryptoProvider provider, byte[] plaintext, byte[] aad) {
        var value = new byte[provider.getValueBufferLength(plaintext.length)];
        var written = provider.encrypt(plaintext.clone(), aad, value);
        return Arrays.copyOf(value, written);
    }

    private static byte[] decrypt(CryptoProvider provider, byte[] value, byte[] aad) {
        var plaintext = new byte[provider.getMaxPlaintextLength(value.length)];
        var written = provider.decrypt(value, aad, plaintext);
        return Arrays.copyOf(plaintext, written);
    }

    @Test
    void theVectors_DecryptThroughAKeyFileHoldingTheirDek_DeliveredWithHkdfguardWrap() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        NativeHost.assumeTool();
        var providers = new EnumMap<AeadAlgorithm, NativeCryptoProvider>(AeadAlgorithm.class);
        for (var algorithm : ALGORITHMS) // one DEK, one algorithm: a key file for each
            providers.put(algorithm, open(service, vectors(service, algorithm), algorithm));

        try {
            var algorithmsSeen = new java.util.TreeSet<Integer>();
            for (var vector : group("valid")) {
                var algorithm = algorithm(vector);
                algorithmsSeen.add(algorithm.nativeValue());
                var value = ((String) vector.get("value")).getBytes(StandardCharsets.US_ASCII);
                assertArrayEquals(HEX.parseHex((String) vector.get("plaintext")),
                        decrypt(providers.get(algorithm), value, HEX.parseHex((String) vector.get("aad"))), (String) vector.get("id"));
            }
            assertEquals(java.util.Set.of(1, 2), algorithmsSeen);

            for (var vector : group("invalid")) {
                var id = (String) vector.get("id");
                var number = (Integer) vector.get("algorithm");
                var algorithm = ALGORITHMS.stream().filter(a -> a.nativeValue() == number).findFirst().orElse(null);
                if (algorithm == null)
                    continue; // an algorithm the API can't name
                var value = ((String) vector.get("value")).getBytes(StandardCharsets.US_ASCII);
                var aad = vector.containsKey("aad") ? HEX.parseHex((String) vector.get("aad")) : new byte[0];
                var e = assertThrows(RuntimeException.class, () -> decrypt(providers.get(algorithm), value, aad), id);

                if ("CIPHERTEXT_AUTH_FAILED".equals(vector.get("expect")))
                    assertInstanceOf(AuthenticationTagMismatchException.class, e, id);
                else
                    assertTrue(e instanceof IllegalArgumentException || e instanceof CryptographicException, id + ": " + e); // malformed
            }
        } finally {
            providers.values().forEach(NativeCryptoProvider::close);
        }
    }

    @Test
    void values_RoundTrip_UnderEachAlgorithm_AtEverySize() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        var random = new SecureRandom();
        for (var algorithm : ALGORITHMS) {
            try (var provider = open(service, fresh(service, algorithm), algorithm)) {
                for (var size : new int[] {0, 1, 2, 3, 32, 1024, 65536}) {
                    var plaintext = new byte[size];
                    random.nextBytes(plaintext);
                    var value = encrypt(provider, plaintext, AAD);

                    assertEquals(AeadValue.getLength(size), value.length);
                    assertTrue(AeadValue.isCanonical(value));
                    assertArrayEquals(plaintext, decrypt(provider, value, AAD));
                }
            }
        }
    }

    @Test
    void theCallersPlaintext_IsZeroed_ByARealEncrypt() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        try (var provider = open(service, fresh(service, AeadAlgorithm.AES_256_GCM), AeadAlgorithm.AES_256_GCM)) {
            var plaintext = "zero me".getBytes(StandardCharsets.UTF_8);

            provider.encrypt(plaintext, AAD, new byte[provider.getValueBufferLength(plaintext.length)]);

            assertArrayEquals(new byte[plaintext.length], plaintext);
        }
    }

    @Test
    void aWrongAad_AFlippedBit_OrATruncation_IsRefused() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        try (var provider = open(service, fresh(service, AeadAlgorithm.CHACHA20_POLY1305), AeadAlgorithm.CHACHA20_POLY1305)) {
            var value = encrypt(provider, "a secret worth keeping".getBytes(StandardCharsets.UTF_8), AAD);

            assertThrows(AuthenticationTagMismatchException.class, () -> decrypt(provider, value, "orders/v2".getBytes(StandardCharsets.US_ASCII)));
            assertThrows(AuthenticationTagMismatchException.class, () -> decrypt(provider, value, new byte[0]));

            var flipped = value.clone();
            flipped[20] = flipped[20] == 'A' ? (byte) 'B' : (byte) 'A';
            assertThrows(AuthenticationTagMismatchException.class, () -> decrypt(provider, flipped, AAD));

            assertThrows(AuthenticationTagMismatchException.class, () -> decrypt(provider, Arrays.copyOf(value, value.length - 4), AAD)); // a whole quantum
            assertThrows(IllegalArgumentException.class, () -> decrypt(provider, Arrays.copyOf(value, value.length - 1), AAD)); // not a value
        }
    }

    @Test
    void aValue_IsNotReadByAnotherKeyFile_NorUnderTheOtherAlgorithm() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        NativeHost.assumeTool();
        var path = fresh(service, AeadAlgorithm.AES_256_GCM);
        try (var aes = open(service, path, AeadAlgorithm.AES_256_GCM);
                var other = open(service, vectors(service, AeadAlgorithm.AES_256_GCM), AeadAlgorithm.AES_256_GCM)) {
            var value = encrypt(aes, "x".getBytes(StandardCharsets.US_ASCII), AAD);

            assertThrows(AuthenticationTagMismatchException.class, () -> decrypt(other, value, AAD));
            assertThrows(IllegalStateException.class, () -> open(service, path, AeadAlgorithm.CHACHA20_POLY1305));
        }
    }

    @Test
    void aMissingKeyFile_FailsTheOpen() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        var path = directory().resolve("missing.key");

        var e = assertThrows(NoSuchFileException.class, () -> open(service, path, AeadAlgorithm.AES_256_GCM));

        assertEquals(path.toString(), e.getFile());
        assertTrue(e.getMessage().contains(service), e.getMessage());
    }

    @Test
    void aKeyFileOthersCouldRewrite_IsUntrusted() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        Assumptions.assumeFalse(NativeTestEnvironment.isWindows(), "The Windows variant needs an ACL edit this port's tests don't make.");
        var path = NativeHost.newKeyFile(directory(), service);
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-rw----"));

        assertThrows(AccessDeniedException.class, () -> open(service, path, AeadAlgorithm.AES_256_GCM));
    }

    @Test
    void aKeyFile_UnderAnotherService_IsRefused() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        var path = NativeHost.newKeyFile(directory(), service);
        var other = NativeTestEnvironment.otherServiceName();

        var e = assertThrows(CryptographicException.class, () -> open(other, path, AeadAlgorithm.AES_256_GCM));

        assertFalse(e instanceof AuthenticationTagMismatchException, e.toString());
        assertTrue(e.getMessage().contains(other), e.getMessage());
    }

    @Test
    void aKeyFileFromBefore094_AsksToBeWrappedAgain() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        var path = NativeHost.newPre094KeyFile(directory(), service);

        var e = assertThrows(InvalidKeyFileException.class, () -> open(service, path, AeadAlgorithm.AES_256_GCM));

        assertTrue(e.getMessage().contains("must be wrapped again"), e.getMessage());
    }

    @Test
    void aKeyFileOutsideTheKeyFileRoots_SaysWhereKeyFilesMayLive() throws Exception {
        Assumptions.assumeTrue("1".equals(System.getenv(NativeKeyFileDirectories.KEY_FILE_ROOTS_VARIABLE)),
                "Set " + NativeKeyFileDirectories.KEY_FILE_ROOTS_VARIABLE + "=1 where the installed library enforces key file roots.");
        var service = NativeTestEnvironment.assumeService();
        var outside = NativeKeyFileDirectories.createOutsideRoots("hkdfguard-native-outside-");
        try {
            // A genuine key file, trusted in every other way: only its location is wrong.
            var path = NativeHost.newKeyFile(outside, service);

            var e = assertThrows(AccessDeniedException.class, () -> open(service, path, AeadAlgorithm.AES_256_GCM));

            assertTrue(e.getMessage().contains(NativeErrors.OUTSIDE_ROOTS_ADVICE), e.getMessage());
            var setting = NativeTestEnvironment.isMacOs() ? "KeyFileRoots" : NativeTestEnvironment.isWindows() ? "KeyRootPaths" : "[key_files] roots";
            assertTrue(e.getMessage().contains(setting), e.getMessage());
            assertTrue(e.getMessage().contains(String.valueOf(NativeStatus.FILE_OUTSIDE_ROOTS.code())), e.getMessage());
        } finally {
            NativeTestEnvironment.deleteRecursively(outside);
        }
    }

    @Test
    void aRing_OverKeyFiles_ProtectsAndReadsBack_UnderEachAlgorithm() throws Exception {
        var service = NativeHost.assumeKeyFiles();
        var aes = fresh(service, AeadAlgorithm.AES_256_GCM);
        var chacha = fresh(service, AeadAlgorithm.CHACHA20_POLY1305);

        String first;
        try (var ring = new KeyRingBuilder()
                .withServiceName(service)
                .withCryptoProviderFactory(new NativeCryptoProviderFactory())
                .withKeyFile(1, aes, AeadAlgorithm.AES_256_GCM)
                .buildAsync().get()) {
            first = ring.createProtector("orders").encrypt("written under version 1");
        }

        try (var rotated = new KeyRingBuilder()
                .withServiceName(service)
                .withCryptoProviderFactory(new NativeCryptoProviderFactory())
                .withKeyFile(1, aes, AeadAlgorithm.AES_256_GCM)
                .withKeyFile(2, chacha, AeadAlgorithm.CHACHA20_POLY1305)
                .buildAsync().get()) {
            var protector = rotated.createProtector("orders");
            var second = protector.encrypt("written under version 2");

            assertTrue(second.startsWith("enc::v2::"), second);
            assertEquals("written under version 1", read(protector, first));
            assertEquals("written under version 2", read(protector, second));
            assertThrows(CryptographicException.class, () -> read(rotated.createProtector("invoices"), second));
        }
    }

    static String read(DataProtector protector, String formatted) {
        var result = new char[protector.getMaxDecryptedLength(formatted)];
        return new String(result, 0, protector.decrypt(formatted, result));
    }

    // --- The vectors -------------------------------------------------------------------------------------

    private static final Map<String, Object> VECTORS = loadVectors();

    private static AeadAlgorithm algorithm(Map<String, Object> vector) {
        var number = (Integer) vector.get("algorithm");
        return ALGORITHMS.stream().filter(a -> a.nativeValue() == number).findFirst().orElseThrow();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> group(String name) {
        return (List<Map<String, Object>>) VECTORS.get(name);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> loadVectors() {
        try (var in = Objects.requireNonNull(NativeKeyFileIntegrationTest.class.getResourceAsStream("/vectors/aead-sessions-v1-vectors.json"))) {
            return (Map<String, Object>) new MiniJson(new String(in.readAllBytes(), StandardCharsets.UTF_8)).value();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }
}
