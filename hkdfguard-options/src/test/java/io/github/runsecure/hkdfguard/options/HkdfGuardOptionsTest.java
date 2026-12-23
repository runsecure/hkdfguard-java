package io.github.runsecure.hkdfguard.options;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory;
import io.github.runsecure.hkdfguard.abstractions.EphemeralKeyStorage;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.InMemoryCryptoProvider;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingBuilder;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingImpl;
import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Stream;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class HkdfGuardOptionsTest {
    /**
     * Opens every key file as a fresh in-memory key, recording each path and algorithm it was asked
     * for: isolates applyTo/build from the native library while still running a real KeyRingBuilder
     * build.
     */
    static final class TestFactory implements CryptoProviderFactory {
        final List<String> opened = new ArrayList<>();

        @Override
        public CompletableFuture<CryptoProvider> openKeyFileAsync(String serviceName, String keyFilePath, AeadAlgorithm algorithm) {
            opened.add(Path.of(keyFilePath).getFileName() + " " + algorithm);
            return CompletableFuture.completedFuture(InMemoryCryptoProvider.create(algorithm));
        }

        @Override
        public CompletableFuture<CryptoProvider> createNativeEphemeralAsync(String serviceName, AeadAlgorithm algorithm) {
            return CompletableFuture.completedFuture(InMemoryCryptoProvider.create(algorithm));
        }

        @Override
        public CryptoProvider createEphemeral(AeadAlgorithm algorithm) {
            return InMemoryCryptoProvider.create(algorithm);
        }
    }

    @TempDir
    Path directory;

    private Path keyFile() throws IOException {
        return Files.write(directory.resolve("wrapped-dek-v1.bin"), "wrapped".getBytes(StandardCharsets.US_ASCII));
    }

    private static KeyRingImpl build(KeyRingBuilder builder) {
        return build(builder, new TestFactory());
    }

    private static KeyRingImpl build(KeyRingBuilder builder, TestFactory factory) {
        return builder.withCryptoProviderFactory(factory).buildAsync().join();
    }

    private static HkdfGuardOptions validOptions() {
        var options = new HkdfGuardOptions();
        options.setServiceName("my.service");
        options.setEphemeralKeys(List.of(1));
        return options;
    }

    private static boolean anyFailure(HkdfGuardOptions options, String fragment) {
        return options.validate().stream().anyMatch(f -> f.contains(fragment));
    }

    @Nested
    class ApplyTo {
        @Test
        void returnsTheSameBuilderForChaining() {
            var builder = new KeyRingBuilder();
            assertSame(builder, new HkdfGuardOptions().applyTo(builder));
        }

        @Test
        void setsServiceNameAlgorithmAndEphemeralKeyStorage() {
            var options = new HkdfGuardOptions();
            options.setServiceName("my.service");
            options.setAlgorithm(AeadAlgorithm.CHACHA20_POLY1305);
            options.setEphemeralKeyStorage(EphemeralKeyStorage.NATIVE);

            var builder = options.applyTo(new KeyRingBuilder());

            assertEquals("my.service", builder.getServiceName());
            assertEquals(AeadAlgorithm.CHACHA20_POLY1305, builder.getAlgorithm());
            assertEquals(EphemeralKeyStorage.NATIVE, builder.getEphemeralKeyStorage());
        }

        @Test
        void unsetFieldsLeaveTheBuilderDefaultsUntouched() {
            var builder = new HkdfGuardOptions().applyTo(new KeyRingBuilder());

            assertNull(builder.getServiceName());
            assertEquals(AeadAlgorithm.AES_256_GCM, builder.getAlgorithm());
            assertEquals(EphemeralKeyStorage.MANAGED, builder.getEphemeralKeyStorage());
            assertEquals(Duration.ofHours(24), builder.getEphemeralKeyRotationInterval());
            assertEquals(KeyRingBuilder.DEFAULT_EPHEMERAL_KEY_RETENTION, builder.getEphemeralKeyRetention());
        }

        @Test
        void ephemeralKeyRotationHoursSetsTheInterval() {
            var options = new HkdfGuardOptions();
            options.setEphemeralKeyRotationHours(6);
            assertEquals(Duration.ofHours(6), options.applyTo(new KeyRingBuilder()).getEphemeralKeyRotationInterval());
        }

        @Test
        void ephemeralKeyRetentionHoursSetsTheRetention() {
            var options = new HkdfGuardOptions();
            options.setEphemeralKeyRetentionHours(48);
            assertEquals(Duration.ofHours(48), options.applyTo(new KeyRingBuilder()).getEphemeralKeyRetention());
        }

        @Test
        void disableEphemeralKeyRotationTurnsItOff() {
            var options = new HkdfGuardOptions();
            options.setDisableEphemeralKeyRotation(true);
            assertNull(options.applyTo(new KeyRingBuilder()).getEphemeralKeyRotationInterval());
        }

        @Test
        void anOptionTheBuilderRejectsThrows() {
            // applyTo doesn't validate; the builder's own checks still hold.
            var options = new HkdfGuardOptions();
            options.setEphemeralKeyRotationHours(0);
            assertThrows(IllegalArgumentException.class, () -> options.applyTo(new KeyRingBuilder()));
        }

        @Test
        void aNullBuilderThrows() {
            assertThrows(NullPointerException.class, () -> new HkdfGuardOptions().applyTo(null));
        }

        @Test
        void withEphemeralKeysRegistersEachOnBuild() {
            var options = new HkdfGuardOptions();
            options.setEphemeralKeys(List.of(1, 2));

            try (var ring = build(options.applyTo(new KeyRingBuilder()))) {
                assertEquals(2, ring.getCurrentVersion());
            }
        }

        @Test
        void withKeyFilesRegistersEachOnBuild() throws IOException {
            var options = new HkdfGuardOptions();
            options.setServiceName("my.service");
            options.setKeyFiles(List.of(new KeyFileOptions(1, keyFile().toString())));

            try (var ring = build(options.applyTo(new KeyRingBuilder()))) {
                assertEquals(1, ring.getCurrentVersion());
            }
        }

        @Test
        void eachKeyFileOpensWithItsOwnAlgorithm_OrTheRings() throws IOException {
            var options = new HkdfGuardOptions();
            options.setServiceName("my.service");
            options.setAlgorithm(AeadAlgorithm.CHACHA20_POLY1305);
            var second = Files.write(directory.resolve("wrapped-dek-v2.bin"), new byte[] {1});
            options.setKeyFiles(List.of(new KeyFileOptions(1, keyFile().toString()),
                    new KeyFileOptions(2, second.toString(), AeadAlgorithm.AES_256_GCM)));
            var factory = new TestFactory();

            try (var ring = build(options.applyTo(new KeyRingBuilder()), factory)) {
                assertEquals(2, ring.getCurrentVersion());
            }
            assertEquals(List.of("wrapped-dek-v1.bin CHACHA20_POLY1305", "wrapped-dek-v2.bin AES_256_GCM"), factory.opened);
        }

        @Test
        void withKeyFilesAndEphemeralKeysTheHighestVersionBecomesCurrent() throws IOException {
            var options = new HkdfGuardOptions();
            options.setServiceName("my.service");
            options.setKeyFiles(List.of(new KeyFileOptions(1, keyFile().toString())));
            options.setEphemeralKeys(List.of(2));

            try (var ring = build(options.applyTo(new KeyRingBuilder()))) {
                assertEquals(2, ring.getCurrentVersion());
            }
        }
    }

    @Nested
    class Validate {
        @Test
        void validOptionsHaveNoFailures() {
            assertEquals(List.of(), validOptions().validate());
        }

        static Stream<Arguments> serviceNamesBreakingARule() {
            return Stream.of(Arguments.of(".service", "can't start with '.'"), Arguments.of("my..service", "can't contain '..'"),
                    Arguments.of("my-service", "U+002D"));
        }

        @ParameterizedTest
        @MethodSource("serviceNamesBreakingARule")
        void aServiceNameBreakingARuleFailsWithTheReason(String serviceName, String reason) {
            var options = validOptions();
            options.setServiceName(serviceName);
            assertTrue(options.validate().stream().anyMatch(f -> f.startsWith("serviceName is invalid") && f.contains(reason)));
        }

        @Test
        void aServiceNameOverTheLimitFails() {
            var options = validOptions();
            options.setServiceName("a".repeat(129));
            assertFalse(options.validate().isEmpty());
        }

        @ParameterizedTest
        @NullAndEmptySource
        @ValueSource(strings = "   ")
        void aMissingServiceNameFails(String serviceName) {
            var options = validOptions();
            options.setServiceName(serviceName);
            assertTrue(anyFailure(options, "serviceName"));
        }

        @Test
        void noKeyFilesOrEphemeralKeysFails() {
            var options = validOptions();
            options.setEphemeralKeys(List.of());
            assertTrue(anyFailure(options, "key file or ephemeral key"));
        }

        @Test
        void keyFilesWithoutAServiceNameFail() {
            var options = new HkdfGuardOptions();
            options.setKeyFiles(List.of(new KeyFileOptions(1, "/tmp/dek.bin")));
            assertTrue(options.validate().contains("serviceName is required with key files: it names the KEK they are wrapped under."));
        }

        @Test
        void nativeEphemeralKeysWithoutAServiceNameFail() {
            var options = new HkdfGuardOptions();
            options.setEphemeralKeyStorage(EphemeralKeyStorage.NATIVE);
            options.setEphemeralKeys(List.of(1));
            assertTrue(options.validate().contains("serviceName is required with native ephemeral keys: it names the KEK they are wrapped under."));
        }

        @Test
        void managedEphemeralKeysNeedNoServiceNameForThat() {
            var options = new HkdfGuardOptions();
            options.setEphemeralKeys(List.of(1));
            assertFalse(anyFailure(options, "required with"));
        }

        @Test
        void anAlgorithmAndAStorageAreValid() {
            var options = validOptions();
            options.setAlgorithm(AeadAlgorithm.CHACHA20_POLY1305);
            options.setEphemeralKeyStorage(EphemeralKeyStorage.NATIVE);
            options.setKeyFiles(List.of(new KeyFileOptions(0, "/tmp/dek.bin", AeadAlgorithm.AES_256_GCM)));
            assertEquals(List.of(), options.validate());
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "   "})
        void aKeyFileWithoutAPathFails(String path) {
            var options = validOptions();
            options.setEphemeralKeys(List.of());
            options.setKeyFiles(List.of(new KeyFileOptions(1, path)));
            assertTrue(anyFailure(options, "missing a path"));
        }

        @Test
        void aVersionRegisteredTwiceAcrossKeyFilesAndEphemeralKeysFails() {
            var options = validOptions();
            options.setKeyFiles(List.of(new KeyFileOptions(1, "/tmp/dek.bin")));
            assertTrue(anyFailure(options, "Version 1 is registered more than once"));
        }

        @Test
        void aVersionRepeatedWithinEphemeralKeysFails() {
            var options = validOptions();
            options.setEphemeralKeys(List.of(1, 1));
            assertTrue(anyFailure(options, "more than once"));
        }

        @Test
        void uniqueVersionsAcrossKeyFilesAndEphemeralKeysSucceed() {
            var options = validOptions();
            options.setEphemeralKeys(List.of(2));
            options.setKeyFiles(List.of(new KeyFileOptions(1, "/tmp/dek.bin")));
            assertEquals(List.of(), options.validate());
        }

        @Test
        void aKeyFileAboveEveryEphemeralKeyWithRotationOnFails() {
            // The first rotation would replace the key file as current with a key lost on restart.
            var options = validOptions();
            options.setKeyFiles(List.of(new KeyFileOptions(3, "/tmp/dek.bin")));
            assertTrue(anyFailure(options, "Key file version 3 is above every ephemeral version"));
        }

        @Test
        void aKeyFileAboveEveryEphemeralKeyWithRotationDisabledSucceeds() {
            var options = validOptions();
            options.setKeyFiles(List.of(new KeyFileOptions(3, "/tmp/dek.bin")));
            options.setDisableEphemeralKeyRotation(true);
            assertEquals(List.of(), options.validate());
        }

        /** Security review I-8: no version is left above the highest for a rotation to add. */
        @Test
        void theHighestEphemeralVersion_WithRotationOn_Fails_AndWithItOff_Succeeds() {
            var options = validOptions();
            options.setEphemeralKeys(List.of(Integer.MAX_VALUE));
            assertTrue(anyFailure(options, "Ephemeral version " + Integer.MAX_VALUE + " leaves no version for a rotation to add"));

            options.setDisableEphemeralKeyRotation(true);
            assertEquals(List.of(), options.validate());
        }

        @Test
        void aNullKeyFileOrEphemeralKeyEntryFails() {
            // A binder can leave a gap in a list; applying it would otherwise fail deep in the builder.
            var options = validOptions();
            options.setKeyFiles(Arrays.asList(new KeyFileOptions(2, "a.bin"), null));
            options.setEphemeralKeys(Arrays.asList(3, null));

            assertEquals(List.of("keyFiles[1] is missing.", "ephemeralKeys[1] is missing."), options.validate());
        }

        @ParameterizedTest
        @ValueSource(ints = {1, 24, HkdfGuardOptions.MAX_EPHEMERAL_KEY_ROTATION_HOURS})
        void ephemeralKeyRotationHoursInRangeSucceed(int hours) {
            var options = validOptions();
            options.setEphemeralKeyRotationHours(hours);

            assertEquals(List.of(), options.validate());
            assertDoesNotThrow(() -> options.applyTo(new KeyRingBuilder())); // and the builder accepts every hour validation does
        }

        @ParameterizedTest
        @ValueSource(ints = {0, -1, HkdfGuardOptions.MAX_EPHEMERAL_KEY_ROTATION_HOURS + 1})
        void ephemeralKeyRotationHoursOutOfRangeFail(int hours) {
            var options = validOptions();
            options.setEphemeralKeyRotationHours(hours);
            assertTrue(anyFailure(options, "ephemeralKeyRotationHours"));
        }

        @Test
        void theRotationHourLimitIsTheBuildersLimit() {
            var limit = Duration.ofHours(HkdfGuardOptions.MAX_EPHEMERAL_KEY_ROTATION_HOURS);
            assertTrue(limit.compareTo(KeyRingBuilder.MAX_EPHEMERAL_KEY_ROTATION_INTERVAL) <= 0);
            assertTrue(limit.plusHours(1).compareTo(KeyRingBuilder.MAX_EPHEMERAL_KEY_ROTATION_INTERVAL) > 0);
        }

        @ParameterizedTest
        @ValueSource(ints = {1, 24, 24 * 365, HkdfGuardOptions.MAX_EPHEMERAL_KEY_RETENTION_HOURS})
        void ephemeralKeyRetentionHoursInRangeSucceed(int hours) {
            var options = validOptions();
            options.setEphemeralKeyRetentionHours(hours);

            assertEquals(List.of(), options.validate());
            assertEquals(Duration.ofHours(hours), options.applyTo(new KeyRingBuilder()).getEphemeralKeyRetention());
        }

        @ParameterizedTest
        @ValueSource(ints = {0, -1, HkdfGuardOptions.MAX_EPHEMERAL_KEY_RETENTION_HOURS + 1})
        void ephemeralKeyRetentionHoursOutOfRangeFail(int hours) {
            var options = validOptions();
            options.setEphemeralKeyRetentionHours(hours);
            assertTrue(anyFailure(options, "ephemeralKeyRetentionHours"));
        }

        @Test
        void disablingRotationWhileSchedulingItFails() {
            var options = validOptions();
            options.setDisableEphemeralKeyRotation(true);
            options.setEphemeralKeyRotationHours(12);
            assertTrue(anyFailure(options, "disableEphemeralKeyRotation"));
        }

        @Test
        void disablingRotationAloneSucceeds() {
            var options = validOptions();
            options.setDisableEphemeralKeyRotation(true);
            assertEquals(List.of(), options.validate());
        }

        @Test
        void validateReportsEveryFailureAtOnce() {
            var options = new HkdfGuardOptions();
            options.setServiceName("bad..name");
            options.setEphemeralKeyRotationHours(0);
            options.setEphemeralKeyRetentionHours(0);

            assertEquals(4, options.validate().size()); // service name, rotation, retention, and no keys
        }

        @Test
        void requireValidReturnsTheSameOptions() {
            var options = validOptions();
            assertSame(options, options.requireValid());
        }

        @Test
        void requireValidThrowsWithEveryFailure() {
            var options = new HkdfGuardOptions();
            options.setEphemeralKeyRotationHours(0);

            var thrown = assertThrows(OptionsValidationException.class, options::requireValid);

            assertEquals(3, thrown.getFailures().size());
            assertInstanceOf(IllegalArgumentException.class, thrown);
            assertTrue(thrown.getMessage().contains("ephemeralKeyRotationHours must be between 1 and 1193."));
        }
    }

    @Nested
    class Properties {
        @Test
        void listSettersCopyAndTreatNullAsEmpty() {
            var options = new HkdfGuardOptions();
            var versions = new ArrayList<>(List.of(1));
            options.setEphemeralKeys(versions);
            versions.add(2);
            options.setKeyFiles(null);

            assertEquals(List.of(1), options.getEphemeralKeys());
            assertEquals(List.of(), options.getKeyFiles());
        }

        @Test
        void listGettersAreLiveForBindersThatAddToThem() {
            var options = new HkdfGuardOptions();
            options.getEphemeralKeys().add(1);
            options.getKeyFiles().add(new KeyFileOptions(2, "a.bin"));

            assertEquals(List.of(1), options.getEphemeralKeys());
            assertEquals(List.of(new KeyFileOptions(2, "a.bin")), options.getKeyFiles());
        }

        @Test
        void keyFileOptionsIsABeanWithANeverNullPath() {
            var keyFile = new KeyFileOptions();
            assertEquals(0, keyFile.getVersion());
            assertEquals("", keyFile.getPath());
            assertNull(keyFile.getAlgorithm());

            keyFile.setVersion(3);
            keyFile.setPath(null);
            assertEquals(new KeyFileOptions(3, ""), keyFile);
            assertEquals(new KeyFileOptions(3, "").hashCode(), keyFile.hashCode());
            assertEquals("KeyFileOptions[version=3, path=, algorithm=null]", keyFile.toString());

            keyFile.setAlgorithm(AeadAlgorithm.CHACHA20_POLY1305);
            assertEquals(new KeyFileOptions(3, "", AeadAlgorithm.CHACHA20_POLY1305), keyFile);
            assertFalse(keyFile.equals(new KeyFileOptions(3, "")));
        }

        @Test
        void optionsCompareByValue() {
            assertEquals(validOptions(), validOptions());
            assertEquals(validOptions().hashCode(), validOptions().hashCode());
            assertFalse(validOptions().equals(new HkdfGuardOptions()));
            assertTrue(validOptions().toString().contains("serviceName=my.service"));
        }

        @Test
        void theValidationExceptionKeepsItsFailuresImmutable() {
            var exception = new OptionsValidationException(new ArrayList<>(List.of("a.", "b.")));
            assertEquals(List.of("a.", "b."), exception.getFailures());
            assertThrows(UnsupportedOperationException.class, () -> exception.getFailures().add("c."));
        }
    }

    @Nested
    class FromMap {
        @Test
        void readsADotnetAppsettingsSection() {
            // As Jackson or any JSON parser hands back appsettings.json's "HkdfGuard" section.
            var settings = Map.<String, Object>of(
                    "ServiceName", "com.example.orders",
                    "Algorithm", "ChaCha20Poly1305",
                    "EphemeralKeyStorage", "Native",
                    "EphemeralKeyRotationHours", 12,
                    "EphemeralKeyRetentionHours", 48,
                    "KeyFiles", List.of(Map.of("Version", 1, "Path", "/etc/myapp/wrapped-dek-v1.bin", "Algorithm", "Aes256Gcm")),
                    "EphemeralKeys", List.of(2));

            var options = HkdfGuardOptions.fromMap(settings);

            var expected = new HkdfGuardOptions();
            expected.setServiceName("com.example.orders");
            expected.setAlgorithm(AeadAlgorithm.CHACHA20_POLY1305);
            expected.setEphemeralKeyStorage(EphemeralKeyStorage.NATIVE);
            expected.setEphemeralKeyRotationHours(12);
            expected.setEphemeralKeyRetentionHours(48);
            expected.setKeyFiles(List.of(new KeyFileOptions(1, "/etc/myapp/wrapped-dek-v1.bin", AeadAlgorithm.AES_256_GCM)));
            expected.setEphemeralKeys(List.of(2));
            assertEquals(expected, options);
            assertEquals(List.of(), options.validate());
        }

        @Test
        void readsSpringStyleKebabCaseAndSnakeCase() {
            var options = HkdfGuardOptions.fromMap(Map.of(
                    "service-name", "a.b",
                    "ephemeral_key_storage", "managed",
                    "algorithm", "AES_256_GCM",
                    "disable_ephemeral_key_rotation", true,
                    "ephemeralKeys", List.of(1)));

            assertEquals("a.b", options.getServiceName());
            assertEquals(EphemeralKeyStorage.MANAGED, options.getEphemeralKeyStorage());
            assertEquals(AeadAlgorithm.AES_256_GCM, options.getAlgorithm());
            assertTrue(options.isDisableEphemeralKeyRotation());
            assertEquals(List.of(1), options.getEphemeralKeys());
        }

        @Test
        void convertsStringsAsPropertiesFilesAndEnvironmentVariablesSupplyThem() {
            var options = HkdfGuardOptions.fromMap(Map.of(
                    "EphemeralKeyRotationHours", " 60 ",
                    "EphemeralKeyRetentionHours", "+3",
                    "Algorithm", " chacha20poly1305 ",
                    "DisableEphemeralKeyRotation", "TRUE",
                    "EphemeralKeys", List.of("1", 2L),
                    "KeyFiles", List.of(Map.of("Version", "3", "Path", "k.bin"))));

            assertEquals(60, options.getEphemeralKeyRotationHours());
            assertEquals(3, options.getEphemeralKeyRetentionHours());
            assertEquals(AeadAlgorithm.CHACHA20_POLY1305, options.getAlgorithm());
            assertTrue(options.isDisableEphemeralKeyRotation());
            assertEquals(List.of(1, 2), options.getEphemeralKeys());
            assertEquals(List.of(new KeyFileOptions(3, "k.bin")), options.getKeyFiles());
        }

        @Test
        void acceptsEveryIntegralNumberType() {
            var options = HkdfGuardOptions.fromMap(Map.of("EphemeralKeys", List.of((byte) 1, (short) 2, 3, 4L, BigInteger.valueOf(5))));
            assertEquals(List.of(1, 2, 3, 4, 5), options.getEphemeralKeys());
        }

        @Test
        void treatsNullAsUnset() {
            var settings = new HashMap<String, Object>();
            for (var key : List.of("ServiceName", "Algorithm", "EphemeralKeyStorage", "DisableEphemeralKeyRotation", "KeyFiles", "EphemeralKeys"))
                settings.put(key, null);

            assertEquals(new HkdfGuardOptions(), HkdfGuardOptions.fromMap(settings));
        }

        @Test
        void anEmptySectionIsAllDefaults() {
            assertEquals(new HkdfGuardOptions(), HkdfGuardOptions.fromMap(Map.of()));
        }

        @Test
        void acceptsKeyFileOptionsAndPathObjects() {
            var options = HkdfGuardOptions.fromMap(Map.of("KeyFiles", List.of(new KeyFileOptions(1, "a.bin"), Map.of("Version", 2, "Path", Path.of("b.bin")))));
            assertEquals(List.of(new KeyFileOptions(1, "a.bin"), new KeyFileOptions(2, Path.of("b.bin").toString())), options.getKeyFiles());
        }

        @Test
        void leavesValidationToTheCaller() {
            assertTrue(anyFailure(HkdfGuardOptions.fromMap(Map.of("EphemeralKeyRotationHours", 0)), "ephemeralKeyRotationHours"));
        }

        @Test
        void aKeyFileWithoutAPathReadsAndThenFailsValidation() {
            var options = HkdfGuardOptions.fromMap(Map.of("ServiceName", "a.b", "KeyFiles", List.of(Map.of("Version", 1))));
            assertEquals(List.of("keyFiles version 1 is missing a path."), options.validate());
        }

        @Test
        void thenRequireValidThenApplyToBuildsARing() throws IOException {
            var settings = Map.of("ServiceName", "my.service",
                    "KeyFiles", List.of(Map.of("Version", 1, "Path", keyFile().toString())), "EphemeralKeys", List.of(2));

            var builder = HkdfGuardOptions.fromMap(settings).requireValid().applyTo(new KeyRingBuilder());
            try (var ring = build(builder)) {
                assertEquals(2, ring.getCurrentVersion());
            }
        }

        @Test
        void aNullSectionThrows() {
            assertThrows(NullPointerException.class, () -> HkdfGuardOptions.fromMap(null));
        }

        static Stream<Arguments> badSettings() {
            var twice = new LinkedHashMap<String, Object>();
            twice.put("ServiceName", "a.b");
            twice.put("service_name", "c.d");
            return Stream.of(
                    Arguments.of(Map.of("ServiceNmae", "a.b"), "settings has an unknown key 'ServiceNmae'"),
                    Arguments.of(twice, "settings gives 'serviceName' more than once"),
                    Arguments.of(Map.of("ServiceName", 5), "settings.serviceName must be a string; it is Integer"),
                    Arguments.of(Map.of("EphemeralKeyRotationHours", "sixty"), "settings.ephemeralKeyRotationHours must be an integer; it is 'sixty'"),
                    Arguments.of(Map.of("EphemeralKeyRotationHours", 60.5), "must be an integer; it is 60.5 (Double)"),
                    Arguments.of(Map.of("EphemeralKeyRotationHours", true), "must be an integer"),
                    Arguments.of(Map.of("EphemeralKeyRotationHours", 1L << 31), "settings.ephemeralKeyRotationHours is out of range for an integer"),
                    Arguments.of(Map.of("EphemeralKeyRotationHours", "99999999999"), "out of range"),
                    Arguments.of(Map.of("DisableEphemeralKeyRotation", "yes"), "settings.disableEphemeralKeyRotation must be true or false"),
                    Arguments.of(Map.of("DisableEphemeralKeyRotation", 1), "must be true or false"),
                    Arguments.of(Map.of("Algorithm", "Aes128Gcm"), "settings.algorithm: 'Aes128Gcm' is not an AEAD algorithm"),
                    Arguments.of(Map.of("Algorithm", 1), "settings.algorithm must be Aes256Gcm or ChaCha20Poly1305; it is 1 (Integer)"),
                    Arguments.of(Map.of("EphemeralKeyStorage", "Tpm"), "settings.ephemeralKeyStorage: 'Tpm' is not an ephemeral key storage"),
                    Arguments.of(Map.of("EphemeralKeyStorage", true), "settings.ephemeralKeyStorage must be Managed or Native"),
                    Arguments.of(Map.of("KeyFiles", List.of(Map.of("Version", 1, "Path", "a", "Algorithm", "Rot13"))), "settings.keyFiles[0].algorithm: 'Rot13'"),
                    Arguments.of(Map.of("EphemeralKeys", "1"), "settings.ephemeralKeys must be a list; it is String"),
                    Arguments.of(Map.of("EphemeralKeys", 1), "must be a list"),
                    Arguments.of(Map.of("EphemeralKeys", List.of(1, "x")), "settings.ephemeralKeys[1] must be an integer"),
                    Arguments.of(Map.of("EphemeralKeys", Arrays.asList(1, null)), "settings.ephemeralKeys[1] is missing"),
                    Arguments.of(Map.of("KeyFiles", List.of(Map.of("Path", "a.bin"))), "settings.keyFiles[0] is missing its version"),
                    Arguments.of(Map.of("KeyFiles", List.of(Map.of("Version", 1, "Path", 7))), "settings.keyFiles[0].path must be a path"),
                    Arguments.of(Map.of("KeyFiles", List.of(Map.of("Version", 1, "Path", "a", "Size", 3))), "settings.keyFiles[0] has an unknown key 'Size'"),
                    Arguments.of(Map.of("KeyFiles", List.of("a.bin")), "settings.keyFiles[0] must be a map; it is String"),
                    Arguments.of(Map.of("KeyFiles", List.of(Map.of(1, "a.bin"))), "settings.keyFiles[0] has a key that is not a string"));
        }

        @ParameterizedTest
        @MethodSource("badSettings")
        void rejectsBadSettingsNamingWhere(Map<String, ?> settings, String message) {
            var thrown = assertThrows(IllegalArgumentException.class, () -> HkdfGuardOptions.fromMap(settings));
            assertTrue(thrown.getMessage().contains(message), thrown.getMessage());
        }
    }
}
