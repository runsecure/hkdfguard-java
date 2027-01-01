package io.github.runsecure.hkdfguard.pipeline;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.PipelineValueEncryptor;
import io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent.ExportSealedOptions;
import io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent.PipelineAgent;
import io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent.PipelineAgentOptions;
import io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent.PipelineToolException;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/**
 * PipelineAgent end to end over the real hkdfguard-pipeline: a pipeline whose DEK never enters the JVM
 * encrypts a secret store's values and seals the DEK, and a host wraps it from the envelope and decrypts
 * them. The host is hkdfguard built with --cfg hkdfguard_test_paths, so that it reads the policy a test
 * writes and needs no root, TPM or installed policy. scripts/check-pipeline-agent.sh builds both tools
 * and runs these.
 */
@EnabledOnOs(OS.LINUX)
@EnabledIfEnvironmentVariable(named = "HKDFGUARD_TEST_PIPELINE_TOOL", matches = ".+", disabledReason = "scripts/check-pipeline-agent.sh runs these")
@EnabledIfEnvironmentVariable(named = "HKDFGUARD_TEST_PIPELINE_HOST_TOOL", matches = ".+", disabledReason = "scripts/check-pipeline-agent.sh runs these")
@Timeout(120)
class PipelineAgentIntegrationTest {
    private static final String SERVICE = "com.example.orders";
    private static final int KEY_VERSION = 3;

    @ParameterizedTest
    @CsvSource({"AES_256_GCM, aesgcm256", "CHACHA20_POLY1305, chachapoly"})
    void secrets_areReadOnTheHostTheDekWasSealedTo(AeadAlgorithm algorithm, String toolName) throws Exception {
        var secrets = Map.of("prod/api-key", "k-0123456789", "prod/greeting", "pässwörd with a newline\n");
        try (var host = new Host()) {
            var agent = host.startAgent(algorithm);
            try (var writer = new InMemoryStoreWriter(agent, secrets)) {
                writer.pullSecretsAsync().join();
                writer.writeProtectedSecretFiles(host.path("out"));
            }
            var release = agent.exportSealed(host.path("release"), ExportSealedOptions.signedWith(host.path("signer.key"), Duration.ofMinutes(10)));
            host.requireNoAgent();

            assertTrue(release.signed());
            assertEquals(host.signerFingerprint, release.signerFingerprint());
            assertEquals(1, release.hosts().size());
            var sealed = release.hosts().getFirst();
            assertEquals("host-01", sealed.name());
            assertEquals(Duration.ofMinutes(10), Duration.between(sealed.createdAt(), sealed.expiresAt()));
            var keyFile = host.wrap(sealed.envelopeFile());
            for (var secret : secrets.entrySet()) {
                var fileName = SecretPipelineWriterBase.getFileName(secret.getKey());
                var stored = Files.readString(host.path("out").resolve(fileName));
                var prefix = "enc::v" + KEY_VERSION + "::";
                assertTrue(stored.startsWith(prefix), stored);
                var value = stored.substring(prefix.length());
                assertEquals(secret.getValue(), host.decrypt(keyFile, fileName, toolName, value));
                assertThrows(IllegalStateException.class, () -> host.decrypt(keyFile, "another", toolName, value));
            }
        }
    }

    @Test
    void withAnOutsideSigner_theEnvelopesAreUnsigned() throws Exception {
        try (var host = new Host()) {
            var agent = host.startAgent(AeadAlgorithm.AES_256_GCM);
            var release = agent.exportSealed(host.path("release"), ExportSealedOptions.unsignedFor(host.path("signer.pub"), Duration.ofMinutes(1)));

            assertFalse(release.signed());
            assertEquals(host.signerFingerprint, release.signerFingerprint());
            assertEquals(64, Files.size(release.hosts().getFirst().muFile()));
            assertThrows(IllegalStateException.class, () -> host.wrap(release.hosts().getFirst().envelopeFile()));
        }
    }

    @Test
    void closed_itExportsNothing() throws Exception {
        try (var host = new Host()) {
            var agent = host.startAgent(AeadAlgorithm.AES_256_GCM);
            agent.encrypt("", "empty");
            // A signing key that isn't there leaves the agent running, to be asked again.
            assertThrows(PipelineToolException.class, () -> agent.exportSealed(host.path("release"),
                    ExportSealedOptions.signedWith(host.path("absent"), Duration.ofMinutes(1))));
            agent.encrypt("x", "still-here");
            agent.close();
            host.requireNoAgent();
            assertFalse(Files.exists(host.path("release")));
        }
    }

    private static final class InMemoryStoreWriter extends SecretPipelineWriterBase {
        private final Map<String, String> secrets;

        InMemoryStoreWriter(PipelineValueEncryptor protector, Map<String, String> secrets) {
            super(protector, List.copyOf(secrets.keySet()), name -> true, false);
            this.secrets = secrets;
        }

        @Override
        protected void readSecret(String name, List<SecretRequest> requests, Map<String, String> values) {
            var secret = secrets.get(name).getBytes(StandardCharsets.UTF_8);
            protectSecret(secret, secret.length, requests, values);
        }

        @Override
        public void close() {
        }
    }

    /** A host and its pipeline, on this machine. */
    private static final class Host implements AutoCloseable {
        final String signerFingerprint;
        private final Path folder;
        private final List<PipelineAgent> agents = new ArrayList<>();

        Host() throws IOException, InterruptedException {
            // Neither the agent nor the host uses a folder beneath /tmp.
            var set = System.getenv("HKDFGUARD_TEST_TMPDIR");
            var parent = set != null && !set.isEmpty() ? Path.of(set) : Path.of(System.getProperty("user.home"), ".cache");
            folder = Files.createTempDirectory(parent, "hkg-"); // which only this user can enter
            for (var name : List.of("secrets", "delivery", "delivery/state", "keys", "run"))
                Files.createDirectory(path(name), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));

            var secret = new byte[32];
            new SecureRandom().nextBytes(secret);
            write("secrets/" + SERVICE, secret);
            run("signer-key", "create", "--private-key-out", path("signer.key").toString(), "--public-key-out", path("signer.pub").toString());
            signerFingerprint = run("delivery-signer", "fingerprint", "--public-key", path("signer.pub").toString()).strip();
            write("policy.toml", """
                    security_model = "developer"
                    [selection]
                    mode = "require"
                    provider = "external-secret"
                    [external_secret]
                    dir = "%1$s/secrets"
                    [startup_behavior]
                    setup_min_delay_ms = 0
                    [key_files]
                    roots = ["%1$s"]
                    [delivery]
                    key_dir = "%1$s/delivery"
                    [delivery.pinned_signers]
                    "%2$s" = ["%3$s"]
                    """.formatted(folder, SERVICE, signerFingerprint).getBytes(StandardCharsets.UTF_8));
            var key = run("delivery-key", "create", "--service-name", SERVICE, "--public-key-out", path("host-01.ek").toString()).strip();
            write("hosts.toml", """
                    [[hosts]]
                    name = "host-01"
                    encapsulation_key = "host-01.ek"
                    fingerprint = "%s"
                    """.formatted(key).getBytes(StandardCharsets.UTF_8));
        }

        @Override
        public void close() throws IOException {
            // First: an agent whose socket has been deleted can't be told to end.
            for (var agent : agents)
                agent.close();
            try (var files = Files.walk(folder)) {
                for (var file : files.sorted(Comparator.reverseOrder()).toList())
                    Files.delete(file);
            }
        }

        Path path(String name) {
            return folder.resolve(name);
        }

        PipelineAgent startAgent(AeadAlgorithm algorithm) throws InterruptedException {
            var agent = PipelineAgent.start(PipelineAgentOptions.builder().serviceName(SERVICE).hostsFile(path("hosts.toml")).keyVersion(KEY_VERSION)
                    .algorithm(algorithm).toolPath(Path.of(System.getenv("HKDFGUARD_TEST_PIPELINE_TOOL"))).agentFolder(path("run"))
                    .lifetime(Duration.ofMinutes(2)).build());
            agents.add(agent);
            return agent;
        }

        String wrap(Path envelope) throws IOException, InterruptedException {
            var keyFile = path("keys/orders.key").toString();
            run("wrap", "-sn", SERVICE, "-kf", keyFile, "--dek-envelope-file", envelope.toString());
            return keyFile;
        }

        String decrypt(String keyFile, String secretName, String algorithm, String value) throws IOException, InterruptedException {
            return run("decrypt", "-sn", SERVICE, "-kf", keyFile, "--secret-name", secretName, "--algorithm", algorithm, "--value", value, "--raw");
        }

        /** Runs hkdfguard; its standard error is in the message of the exception a failure throws. */
        String run(String... arguments) throws IOException, InterruptedException {
            var command = new ArrayList<>(List.of(System.getenv("HKDFGUARD_TEST_PIPELINE_HOST_TOOL")));
            command.addAll(List.of(arguments));
            var errors = path("stderr");
            var builder = new ProcessBuilder(command).redirectError(errors.toFile());
            builder.environment().put("HKDFGUARD_POLICY_FILE", path("policy.toml").toString());
            var process = builder.start();
            process.getOutputStream().close();
            var output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            if (process.waitFor() != 0)
                throw new IllegalStateException("hkdfguard " + arguments[0] + ": " + Files.readString(errors));
            return output;
        }

        /** The agent answers just before it removes its folder. */
        void requireNoAgent() throws IOException, InterruptedException {
            for (var deadline = System.nanoTime() + Duration.ofSeconds(30).toNanos(); ; Thread.sleep(5)) {
                try (var left = Files.list(path("run"))) {
                    if (left.findAny().isEmpty())
                        return;
                }
                assertTrue(System.nanoTime() < deadline, "The agent is still there.");
            }
        }

        private void write(String name, byte[] contents) throws IOException {
            try (var file = Files.newByteChannel(path(name), EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))) {
                file.write(ByteBuffer.wrap(contents));
            }
        }
    }
}
