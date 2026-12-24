package io.github.runsecure.hkdfguard.springboot;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.CryptoProvider;
import io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory;
import io.github.runsecure.hkdfguard.abstractions.DataEncryptionKey;
import io.github.runsecure.hkdfguard.abstractions.EphemeralKeyStorage;
import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import io.github.runsecure.hkdfguard.abstractions.VersionedKey;
import io.github.runsecure.hkdfguard.cryptoprovider.managed.ManagedCryptoProviderFactory;
import io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingImpl;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.RedactedException;
import io.github.runsecure.hkdfguard.options.HkdfGuardOptions;
import io.github.runsecure.hkdfguard.options.KeyFileOptions;
import io.github.runsecure.hkdfguard.options.OptionsValidationException;
import io.github.runsecure.hkdfguard.springboot.TestCryptoProviders.TestKekFactory;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.context.ConfigurationPropertiesAutoConfiguration;
import org.springframework.boot.health.contributor.Status;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

class HkdfGuardAutoConfigurationTest {
    /** A ring holding one key, standing in for an application's own KeyRing bean. */
    record SingleKeyRing(DataEncryptionKey key) implements KeyRing {
        @Override
        public int getCurrentVersion() {
            return 7;
        }

        @Override
        public VersionedKey getCurrent() {
            return new VersionedKey(7, key);
        }

        @Override
        public DataEncryptionKey get(int version) {
            return find(version).orElseThrow(NoSuchElementException::new);
        }

        @Override
        public Optional<DataEncryptionKey> find(int version) {
            return version == 7 ? Optional.of(key) : Optional.empty();
        }
    }

    /** A key that has stopped working, as one whose native library refuses it. */
    static final class FailedClosedKey implements DataEncryptionKey {
        @Override
        public AeadAlgorithm getAlgorithm() {
            return AeadAlgorithm.AES_256_GCM;
        }

        @Override
        public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
            throw new IllegalStateException("The key has failed closed.");
        }

        @Override
        public int getValueBufferLength(int plaintextLength) {
            return plaintextLength;
        }

        @Override
        public int decrypt(byte[] value, byte[] aad, byte[] result) {
            throw new IllegalStateException("The key has failed closed.");
        }
    }

    /** A key that "decrypts" to zeros, whatever it encrypted. */
    static final class CorruptKey implements DataEncryptionKey {
        @Override
        public AeadAlgorithm getAlgorithm() {
            return AeadAlgorithm.AES_256_GCM;
        }

        @Override
        public int encrypt(byte[] plaintext, byte[] aad, byte[] value) {
            System.arraycopy(plaintext, 0, value, 0, plaintext.length);
            return plaintext.length;
        }

        @Override
        public int getValueBufferLength(int plaintextLength) {
            return plaintextLength;
        }

        @Override
        public int decrypt(byte[] value, byte[] aad, byte[] result) {
            return value.length;
        }
    }

    private static final FilteredClassLoader WITHOUT_NATIVE = new FilteredClassLoader("io.github.runsecure.hkdfguard.nativelib");

    // The native factory is filtered out unless a test asks for it: the real one loads the library.
    private final ApplicationContextRunner runner = TestContextRunners.withoutProcessEnvironment()
            .withConfiguration(AutoConfigurations.of(ConfigurationPropertiesAutoConfiguration.class, HkdfGuardAutoConfiguration.class,
                    HkdfGuardHealthAutoConfiguration.class))
            .withClassLoader(WITHOUT_NATIVE);

    // Ephemeral keys only: the managed factory builds it.
    private final ApplicationContextRunner configured = runner
            .withPropertyValues("hkdfguard.service-name=com.example.orders", "hkdfguard.ephemeral-keys[0]=1", "hkdfguard.ephemeral-keys[1]=2");

    @TempDir
    Path directory;

    // --- The ring ------------------------------------------------------------------------------

    @Test
    void withoutAServiceNameNothingIsBuilt() {
        runner.run(context -> {
            assertThat(context).hasNotFailed();
            assertThat(context).hasSingleBean(HkdfGuardOptions.class);
            assertThat(context).hasSingleBean(CryptoProviderFactory.class);
            assertThat(context).doesNotHaveBean(KeyRing.class);
            assertThat(context).doesNotHaveBean(HkdfGuardHealthIndicator.class);
        });
    }

    @Test
    void propertiesWithoutAServiceNameFailStartup_NamingThem() {
        runner.withPropertyValues("hkdfguard.algorithm=chacha20poly1305", "hkdfguard.key-files[0].version=3",
                        "hkdfguard.key-files[0].path=/etc/dek-v3.bin", "hkdfguard.ephemeral-keys[0]=4")
                .run(context -> {
                    assertThat(context).hasFailed();
                    assertThat(context.getStartupFailure()).rootCause()
                            .isInstanceOf(IllegalStateException.class)
                            .hasMessageContaining("hkdfguard.service-name is not set")
                            .hasMessageContaining("hkdfguard.algorithm")
                            .hasMessageContaining("key-files")
                            .hasMessageContaining("ephemeral-keys")
                            // The properties' names, never their values.
                            .hasMessageNotContaining("dek-v3");
                });
    }

    @Test
    void aRingThatCantBeBuilt_FailsStartupNamingTypesOnly_UnlessSensitiveLoggingIsOn() {
        var cause = new java.nio.file.NoSuchFileException("/etc/hkdfguard/dek-v3.bin", null,
                "Key file '/etc/hkdfguard/dek-v3.bin' of service 'com.example.orders': the key file was not found.");

        var redacted = HkdfGuardAutoConfiguration.buildFailure(cause);
        var printed = new java.io.StringWriter();
        redacted.printStackTrace(new java.io.PrintWriter(printed));
        assertThat(redacted).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("java.nio.file.NoSuchFileException")
                .hasMessageContaining("setSensitiveLoggingEnabled(true)");
        assertThat(printed.toString()).doesNotContain("dek-v3").doesNotContain("com.example.orders");

        var runtime = new IllegalStateException("Key file '/etc/hkdfguard/dek-v3.bin' was refused.");
        HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(true);
        try {
            assertThat(HkdfGuardAutoConfiguration.buildFailure(cause)).hasMessageContaining("dek-v3").hasCause(cause);
            assertThat(HkdfGuardAutoConfiguration.buildFailure(runtime)).isSameAs(runtime);
        } finally {
            HkdfGuardTelemetry.ROOT.setSensitiveLoggingEnabled(false);
        }
        assertThat(HkdfGuardAutoConfiguration.buildFailure(runtime)).isNotSameAs(runtime).hasMessageNotContaining("dek-v3");
    }

    // Actuator declares its heapdump endpoint bean only when the endpoint is available (allowed and
    // exposed); web exposure needs a web application, which this module's tests don't have, so the
    // bean is declared here directly, as Actuator would in a web application exposing it.
    private ApplicationContextRunner withHeapDumpEndpoint() {
        return configured.withBean(org.springframework.boot.actuate.management.HeapDumpWebEndpoint.class);
    }

    @Test
    void anAvailableHeapDumpEndpoint_FailsStartup_NamingTheFixAndTheOptOut() {
        withHeapDumpEndpoint().run(context -> assertThat(context.getStartupFailure()).rootCause()
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("heapdump endpoint is available")
                .hasMessageContaining("management.endpoints.web.exposure.include")
                .hasMessageContaining(HkdfGuardAutoConfiguration.ALLOW_DEBUGGING_PROPERTY + "=true"));
        withHeapDumpEndpoint().withPropertyValues(HkdfGuardAutoConfiguration.ALLOW_DEBUGGING_PROPERTY + "=false")
                .run(context -> assertThat(context).hasFailed());
    }

    @Test
    void anAvailableHeapDumpEndpoint_WithAllowDebugging_OnlyWarns() {
        withHeapDumpEndpoint().withPropertyValues(HkdfGuardAutoConfiguration.ALLOW_DEBUGGING_PROPERTY + "=true")
                .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    void aHeapDumpEndpointThatIsntAvailable_IsNoProblem() {
        // Actuator's own auto-configuration, which declares no endpoint bean here (not exposed on the web).
        configured.withConfiguration(AutoConfigurations.of(
                        org.springframework.boot.actuate.autoconfigure.management.HeapDumpWebEndpointAutoConfiguration.class))
                .withPropertyValues("management.endpoints.web.exposure.include=heapdump", "management.endpoint.heapdump.access=NONE")
                .run(context -> assertThat(context).hasNotFailed());
        // Without Actuator at all: the starter's own runner.
        configured.run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    void aBlankServiceNameFailsStartupToo() {
        runner.withPropertyValues("hkdfguard.service-name=  ", "hkdfguard.disable-ephemeral-key-rotation=true")
                .run(context -> assertThat(context.getStartupFailure()).rootCause()
                        .hasMessageContaining("A service name is required"));
    }

    @Test
    void theServiceNameCheckRunsUnderLazyInitialization() {
        runner.withPropertyValues("hkdfguard.ephemeral-keys[0]=1")
                .withInitializer(context -> context.addBeanFactoryPostProcessor(
                        new org.springframework.boot.LazyInitializationBeanFactoryPostProcessor()))
                .run(context -> assertThat(context.getStartupFailure()).rootCause()
                        .hasMessageContaining("hkdfguard.service-name is not set"));
    }

    /** Security review L-13: "false" is a service name like any other, so it builds a ring. */
    @Test
    void theServiceNameFalse_BuildsARing() {
        runner.withPropertyValues("hkdfguard.service-name=false", "hkdfguard.ephemeral-keys[0]=1")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context).hasSingleBean(KeyRing.class);
                    assertThat(context.getBean(KeyRing.class).getCurrentVersion()).isEqualTo(1);
                });
    }

    /** I-6: under lazy initialization, invalid options still fail startup, not the first injection. */
    @Test
    void theRingIsBuiltAtStartup_EvenUnderLazyInitialization() {
        runner.withPropertyValues("hkdfguard.service-name=com.example.orders", "hkdfguard.ephemeral-keys[0]=1", "hkdfguard.ephemeral-key-rotation-hours=0")
                .withInitializer(context -> context.addBeanFactoryPostProcessor(
                        new org.springframework.boot.LazyInitializationBeanFactoryPostProcessor()))
                .run(context -> assertThat(context).hasFailed());
        configured.withInitializer(context -> context.addBeanFactoryPostProcessor(
                        new org.springframework.boot.LazyInitializationBeanFactoryPostProcessor()))
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.getBeanFactory().containsSingleton("hkdfGuardKeyRing")).isTrue();
                });
    }

    @Test
    void propertiesWithoutAServiceNameAreTheApplicationsToUseWhenItDeclaresItsOwnRing() {
        runner.withBean(KeyRing.class, () -> new SingleKeyRing(new CorruptKey()))
                .withPropertyValues("hkdfguard.ephemeral-key-rotation-hours=12", "hkdfguard.ephemeral-keys[0]=4")
                .run(context -> {
                    assertThat(context).hasNotFailed();
                    assertThat(context.getBean(HkdfGuardOptions.class).getEphemeralKeyRotationHours()).isEqualTo(12);
                });
    }

    @Test
    void otherPropertiesNeverCount() {
        runner.withPropertyValues("management.health.hkdfguard.enabled=true", "hkdfguardian.name=x", "spring.application.name=orders")
                .run(context -> assertThat(context).hasNotFailed());
    }

    @Test
    void bindsKebabCasePropertiesOntoTheOptions() {
        runner.withBean(KeyRing.class, () -> new SingleKeyRing(new CorruptKey()))
                .withPropertyValues("hkdfguard.algorithm=ChaCha20Poly1305", "hkdfguard.ephemeral-key-storage=native",
                        "hkdfguard.ephemeral-key-rotation-hours=12", "hkdfguard.ephemeral-key-retention-hours=48", "hkdfguard.key-files[0].version=3",
                        "hkdfguard.key-files[0].path=/etc/dek-v3.bin", "hkdfguard.key-files[0].algorithm=Aes256Gcm")
                .run(context -> {
                    var options = context.getBean(HkdfGuardOptions.class);
                    assertThat(options.getAlgorithm()).isEqualTo(AeadAlgorithm.CHACHA20_POLY1305);
                    assertThat(options.getEphemeralKeyStorage()).isEqualTo(EphemeralKeyStorage.NATIVE);
                    assertThat(options.getEphemeralKeyRotationHours()).isEqualTo(12);
                    assertThat(options.getEphemeralKeyRetentionHours()).isEqualTo(48);
                    assertThat(options.getKeyFiles()).containsExactly(new KeyFileOptions(3, "/etc/dek-v3.bin", AeadAlgorithm.AES_256_GCM));
                });
    }

    @Test
    void buildsTheRingFromProperties_WithTheManagedFactory_WhenTheNativeOneIsUnavailable() {
        configured.run(context -> {
            assertThat(context).hasNotFailed();
            var ring = context.getBean(KeyRing.class);
            assertThat(ring).isInstanceOf(KeyRingImpl.class);
            assertThat(ring.getCurrentVersion()).isEqualTo(2);
            assertThat(context.getBean(CryptoProviderFactory.class)).isInstanceOf(ManagedCryptoProviderFactory.class);

            var protector = ((KeyRingImpl) ring).createProtector("ConnectionStrings:Admin");
            var result = new char[64];
            var written = protector.decrypt(protector.encrypt("secret"), result);
            assertThat(new String(result, 0, written)).isEqualTo("secret");
        });
    }

    @Test
    void buildsKeyFileVersionsFromProperties() throws IOException {
        var factory = new TestKekFactory();
        var keyFile = Files.write(directory.resolve("wrapped-dek-v5.bin"), factory.wrap(TestCryptoProviders.randomKey()));
        runner.withBean(CryptoProviderFactory.class, () -> factory)
                .withPropertyValues("hkdfguard.service-name=com.example.orders",
                        "hkdfguard.key-files[0].version=5", "hkdfguard.key-files[0].path=" + keyFile, "hkdfguard.key-files[0].algorithm=chacha20poly1305")
                .run(context -> {
                    assertThat(context.getBean(KeyRing.class).getCurrentVersion()).isEqualTo(5);
                    assertThat(context.getBean(KeyRing.class).getCurrent().key().getAlgorithm()).isEqualTo(AeadAlgorithm.CHACHA20_POLY1305);
                });
    }

    @Test
    void keyFilesWithTheManagedFactoryFailStartup_NamingHkdfguardNative() {
        runner.withPropertyValues("hkdfguard.service-name=com.example.orders", "hkdfguard.key-files[0].version=5",
                        "hkdfguard.key-files[0].path=/etc/dek-v5.bin")
                .run(context -> assertThat(context.getStartupFailure()).rootCause()
                        .isInstanceOf(IllegalStateException.class)
                        .hasMessageContaining("only the native library opens key files")
                        .hasMessageContaining("hkdfguard-native"));
    }

    @Test
    void nativeEphemeralKeysWithTheManagedFactoryFailStartup_NamingHkdfguardNative() {
        runner.withPropertyValues("hkdfguard.service-name=com.example.orders", "hkdfguard.ephemeral-key-storage=native",
                        "hkdfguard.ephemeral-keys[0]=1")
                .run(context -> assertThat(context.getStartupFailure()).rootCause()
                        .isInstanceOf(IllegalStateException.class)
                        .hasMessageContaining("hkdfguard.ephemeral-key-storage is native")
                        .hasMessageContaining("hkdfguard-native"));
    }

    @Test
    void closingTheContextClosesTheRing() {
        var ring = new KeyRing[1];
        configured.run(context -> ring[0] = context.getBean(KeyRing.class));

        var key = ring[0].getCurrent().key();
        assertThatThrownBy(() -> key.encrypt(new byte[] {1})).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void invalidOptionsFailStartupListingEveryProblem() {
        configured.withPropertyValues("hkdfguard.ephemeral-key-rotation-hours=0", "hkdfguard.ephemeral-key-retention-hours=0").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause()
                    .isInstanceOf(OptionsValidationException.class)
                    .satisfies(e -> assertThat(((OptionsValidationException) e).getFailures()).containsExactly(
                            "ephemeralKeyRotationHours must be between 1 and 1193.", "ephemeralKeyRetentionHours must be between 1 and 87600."));
        });
    }

    @Test
    void aRetentionAboveTenYearsFailsStartup() {
        configured.withPropertyValues("hkdfguard.ephemeral-key-retention-hours=87601").run(context -> {
            assertThat(context).hasFailed();
            assertThat(context.getStartupFailure()).rootCause()
                    .isInstanceOf(OptionsValidationException.class)
                    .satisfies(e -> assertThat(((OptionsValidationException) e).getFailures()).containsExactly(
                            "ephemeralKeyRetentionHours must be between 1 and 87600."));
        });
    }

    @Test
    void anInvalidServiceNameFailsStartup() {
        configured.withPropertyValues("hkdfguard.service-name=bad..name")
                .run(context -> assertThat(context.getStartupFailure()).rootCause().hasMessageContaining("can't contain '..'"));
    }

    @Test
    void anUnknownPropertyFailsStartup() {
        configured.withPropertyValues("hkdfguard.ephemeral-key-rotaton-hours=12")
                .run(context -> assertThat(context.getStartupFailure()).hasStackTraceContaining("ephemeral-key-rotaton-hours"));
    }

    @Test
    void theRemovedRefreshAndAgePropertiesFailStartup() {
        for (var removed : new String[] {"key-refresh-interval=60", "max-refresh-failures=3", "fail-open-on-refresh-failure=true",
                "key-file-max-age-days=365"})
            configured.withPropertyValues("hkdfguard." + removed)
                    .run(context -> assertThat(context.getStartupFailure()).hasStackTraceContaining(removed.substring(0, removed.indexOf('='))));
    }

    @Test
    void aCryptoProviderFactoryThatFailsFailsStartup() {
        runner.withBean(CryptoProviderFactory.class, () -> new CryptoProviderFactory() {
                    @Override
                    public CompletableFuture<CryptoProvider> openKeyFileAsync(String serviceName, String keyFilePath, AeadAlgorithm algorithm) {
                        return CompletableFuture.failedFuture(new UnsupportedOperationException());
                    }

                    @Override
                    public CompletableFuture<CryptoProvider> createNativeEphemeralAsync(String serviceName, AeadAlgorithm algorithm) {
                        return CompletableFuture.failedFuture(new UnsupportedOperationException());
                    }

                    @Override
                    public CryptoProvider createEphemeral(AeadAlgorithm algorithm) {
                        throw new SecurityException("The KEK is not provisioned.");
                    }
                })
                .withPropertyValues("hkdfguard.service-name=com.example.orders", "hkdfguard.ephemeral-keys[0]=1")
                // The failure's type: its message only while sensitive logging is on (buildFailure).
                .run(context -> assertThat(context.getStartupFailure()).rootCause()
                        .isInstanceOf(RedactedException.class).hasMessage("java.lang.SecurityException"));
    }

    @Test
    void anApplicationsOwnBeansReplaceTheDefaults() {
        var options = new HkdfGuardOptions();
        var factory = new ManagedCryptoProviderFactory();
        var ring = new SingleKeyRing(new CorruptKey());
        runner.withBean(HkdfGuardOptions.class, () -> options)
                .withBean(CryptoProviderFactory.class, () -> factory)
                .withBean(KeyRing.class, () -> ring)
                .withPropertyValues("hkdfguard.service-name=com.example.orders")
                .run(context -> {
                    assertThat(context.getBean(HkdfGuardOptions.class)).isSameAs(options);
                    assertThat(context.getBean(CryptoProviderFactory.class)).isSameAs(factory);
                    assertThat(context.getBean(KeyRing.class)).isSameAs(ring);
                });
    }

    @Test
    void createsTheNativeFactoryByNameWhenItsClassIsAvailable() {
        // hkdfguard-native is a test dependency: the real factory, whose constructor loads no library.
        TestContextRunners.withoutProcessEnvironment()
                .withConfiguration(AutoConfigurations.of(ConfigurationPropertiesAutoConfiguration.class, HkdfGuardAutoConfiguration.class))
                .withBean(KeyRing.class, () -> new SingleKeyRing(new CorruptKey()))
                .withPropertyValues("hkdfguard.service-name=com.example.orders")
                .run(context -> assertThat(context.getBean(CryptoProviderFactory.class).getClass().getName())
                        .isEqualTo(HkdfGuardAutoConfiguration.NATIVE_FACTORY_CLASS));
    }

    @Test
    void theManagedFactoryIsUsedWhenTheNativeClassIsUnavailable() {
        runner.withPropertyValues("hkdfguard.service-name=com.example.orders")
                .withBean(KeyRing.class, () -> new SingleKeyRing(new CorruptKey()))
                .run(context -> assertThat(context.getBean(CryptoProviderFactory.class)).isInstanceOf(ManagedCryptoProviderFactory.class));
    }

    // --- Health --------------------------------------------------------------------------------

    @Test
    void healthIsUpAndNamesTheCurrentVersion() {
        configured.run(context -> {
            var health = context.getBean("hkdfguardHealthIndicator", HkdfGuardHealthIndicator.class).health();
            assertThat(health.getStatus()).as(health.getDetails().toString()).isEqualTo(Status.UP);
            assertThat(health.getDetails()).containsExactlyEntriesOf(Map.of("currentVersion", 2));
        });
    }

    @Test
    void healthIsDownWhenTheCurrentKeyHasFailedClosed() {
        var health = new HkdfGuardHealthIndicator(new SingleKeyRing(new FailedClosedKey())).health();

        assertThat(health.getStatus()).isEqualTo(Status.DOWN);
        assertThat(health.getDetails()).containsEntry("currentVersion", 7);
        assertThat(String.valueOf(health.getDetails().get("error"))).doesNotContain("The key has failed closed.");
    }

    @Test
    void healthIsDownWhenTheCurrentKeyDoesNotRoundTrip() {
        var health = new HkdfGuardHealthIndicator(new SingleKeyRing(new CorruptKey())).health();

        assertThat(health.getStatus()).isEqualTo(Status.DOWN);
        assertThat(health.getDetails()).containsEntry("error", "The current key did not decrypt what it encrypted.");
    }

    @Test
    void healthIsDownAfterTheRingCloses() {
        var ring = new KeyRing[1];
        configured.run(context -> ring[0] = context.getBean(KeyRing.class));

        assertThat(new HkdfGuardHealthIndicator(ring[0]).health().getStatus()).isEqualTo(Status.DOWN);
    }

    @Test
    void protectedConfigurationIsWiredForAnApplicationsOwnRing_NotOnlyTheBuiltOne() {
        runner.withConfiguration(AutoConfigurations.of(HkdfGuardEncryptedConfigurationAutoConfiguration.class))
                .withBean(KeyRing.class, () -> new SingleKeyRing(new CorruptKey()))
                .run(context -> assertThat(context).hasSingleBean(ProtectedEnvironment.class));
    }

    @Test
    void protectedConfigurationIsWiredForTheBuiltRing() {
        configured.withConfiguration(AutoConfigurations.of(HkdfGuardEncryptedConfigurationAutoConfiguration.class))
                .run(context -> assertThat(context).hasSingleBean(ProtectedEnvironment.class));
    }

    @Test
    void withoutAnyRingNoProtectedConfigurationIsWired() {
        runner.withConfiguration(AutoConfigurations.of(HkdfGuardEncryptedConfigurationAutoConfiguration.class))
                .run(context -> assertThat(context).doesNotHaveBean(ProtectedEnvironment.class));
    }

    @Test
    void healthCoversAnApplicationsOwnRing() {
        runner.withBean(KeyRing.class, () -> new SingleKeyRing(new FailedClosedKey()))
                .run(context -> assertThat(context.getBean(HkdfGuardHealthIndicator.class).health().getStatus()).isEqualTo(Status.DOWN));
    }

    @Test
    void healthCanBeTurnedOff() {
        configured.withPropertyValues("management.health.hkdfguard.enabled=false")
                .run(context -> assertThat(context).doesNotHaveBean(HkdfGuardHealthIndicator.class));
    }

    @Test
    void healthIsSkippedWithoutActuator() {
        configured.withClassLoader(new FilteredClassLoader("io.github.runsecure.hkdfguard.nativelib", "org.springframework.boot.health"))
                .run(context -> {
                    assertThat(context).hasSingleBean(KeyRing.class);
                    assertThat(context).doesNotHaveBean("hkdfguardHealthIndicator");
                });
    }

    @Test
    void theNullRingIsRejected() {
        assertThatThrownBy(() -> new HkdfGuardHealthIndicator(null)).isInstanceOf(NullPointerException.class);
    }
}
