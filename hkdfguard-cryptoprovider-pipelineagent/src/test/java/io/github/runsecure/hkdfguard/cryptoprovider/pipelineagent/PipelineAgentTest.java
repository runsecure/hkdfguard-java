package io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatException;
import io.github.runsecure.hkdfguard.abstractions.PipelineValueEncryptor;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.ServerSocketChannel;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * PipelineAgent against a fake tool. hkdfguard-pipeline's PipelineAgentIntegrationTest runs the real
 * one.
 */
@Timeout(120)
class PipelineAgentTest {
    @Test
    @DisabledOnOs(OS.LINUX)
    void start_elsewhereThanLinux_saysWhatToUse() {
        var options = PipelineAgentOptions.builder().build();
        var error = assertThrows(UnsupportedOperationException.class, () -> PipelineAgent.start(options));
        assertTrue(error.getMessage().contains("PipelineDataProtectorImpl"));
    }

    @Nested
    @EnabledOnOs(OS.LINUX)
    class OnLinux {
        private static final ExportSealedOptions SEAL = ExportSealedOptions.signedWith(Path.of("/k/s.key"), Duration.ofMinutes(15));

        private FakeTool tool;

        @BeforeEach
        void setUp() throws IOException {
            tool = new FakeTool();
        }

        @AfterEach
        void tearDown() throws IOException {
            tool.close();
        }

        @Test
        void start_runsASealedAgent_withNoCredentialInItsEnvironment() throws Exception {
            assertEquals("do-not-pass-on", System.getenv("HKDFGUARD_TEST_FAKE_CREDENTIAL"));
            try (var agent = PipelineAgent.start(tool.options().lifetime(Duration.ofMinutes(5)).build())) {
                assertEquals(List.of("start", "--service-name", "com.company.orders", "--export", "sealed", "--hosts", "/deploy/hosts.toml",
                        "--ttl", "300", "--agent-dir", "/run/agents"), tool.lines("start.args"));
                // PWD, SHLVL, OLDPWD and _ are the fake's shell's own.
                var allowed = List.of("PATH", "HOME", "LANG", "TZ", "PWD", "SHLVL", "OLDPWD", "_");
                for (var variable : tool.lines("start.env"))
                    assertTrue(allowed.contains(variable.split("=")[0]), variable);
                assertTrue(tool.lines("start.env").contains("PATH=" + System.getenv("PATH")));
                assertEquals(3, agent.getKeyVersion());
                assertEquals(AeadAlgorithm.AES_256_GCM, agent.getAlgorithm());
                assertEquals("PipelineAgent(Aes256Gcm, key version 3)", agent.toString());
            }
        }

        @Test
        void start_refusesOptions_beforeRunningTheTool() {
            assertThrows(NullPointerException.class, () -> PipelineAgent.start(null));
            List<Consumer<PipelineAgentOptions.Builder>> missing = List.of(o -> o.serviceName(null), o -> o.hostsFile(null), o -> o.algorithm(null),
                    o -> o.toolPath(null), o -> o.lifetime(null));
            for (var change : missing)
                assertThrows(NullPointerException.class, () -> start(change));
            assertThrows(NullPointerException.class, () -> PipelineAgent.start(PipelineAgentOptions.builder().serviceName("s").build()));
            List<Consumer<PipelineAgentOptions.Builder>> refused = List.of(o -> o.serviceName(""), o -> o.serviceName("a b"),
                    o -> o.hostsFile(Path.of("")), o -> o.keyVersion(-1), o -> o.toolPath(Path.of("hkdfguard-pipeline")), o -> o.toolPath(Path.of("")),
                    o -> o.agentFolder(Path.of("")), o -> o.lifetime(Duration.ofSeconds(1)), o -> o.lifetime(Duration.ofHours(25)),
                    o -> o.lifetime(Duration.ofMillis(60_001)));
            for (var change : refused)
                assertThrows(IllegalArgumentException.class, () -> start(change));
            assertEquals(List.of(), tool.calls());
        }

        private PipelineAgent start(Consumer<PipelineAgentOptions.Builder> change) throws InterruptedException {
            var options = tool.options();
            change.accept(options);
            return PipelineAgent.start(options.build());
        }

        @Test
        void start_usesTheUsersRuntimeFolder_andFullPaths() throws Exception {
            try (var agent = start(o -> o.agentFolder(null).hostsFile(Path.of("deploy/../hosts.toml")))) {
                assertEquals(System.getenv("XDG_RUNTIME_DIR"), tool.lines("start.args").getLast());
                assertTrue(tool.lines("start.args").contains(Path.of("hosts.toml").toAbsolutePath().toString()));
            }
            for (var unset : new String[] {null, ""})
                assertThrows(IllegalArgumentException.class, () -> PipelineAgent.agentFolder(null, unset));
        }

        @Test
        void start_reportsTheToolsRefusal_madePrintable() throws Exception {
            tool.write("start.sh", "printf 'error: RLIMIT_MEMLOCK is \\033[31mtoo low\\nraise it\\n' >&2; exit 1");
            var error = assertThrows(PipelineToolException.class, tool::start);
            assertEquals("start", error.getCommand());
            assertEquals(1, error.getExitCode());
            assertEquals("RLIMIT_MEMLOCK is ?[31mtoo low raise it", error.getToolMessage());

            tool.write("start.sh", "kill -9 $$");
            assertEquals(137, assertThrows(PipelineToolException.class, tool::start).getExitCode());
        }

        @Test
        void start_reportsAMissingTool() {
            var absent = tool.folder.resolve("absent");
            var error = assertThrows(PipelineAgentException.class, () -> start(o -> o.toolPath(absent)));
            assertTrue(error.getMessage().contains(absent.toString()));
            assertInstanceOf(IOException.class, error.getCause());
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "HKDFGUARD_PIPELINE_AGENT=\n", "HKDFGUARD_PIPELINE_AGENT=relative\n", "OTHER=/a\n", "/a\n",
                "HKDFGUARD_PIPELINE_AGENT=/a\n/b\n"})
        void start_refusesAnAnswerThatIsNotASocket(String answer) throws Exception {
            tool.write("start.out", answer);
            assertThrows(PipelineAgentException.class, tool::start);
        }

        @Test
        void start_interrupted_leavesNoAgent() throws Exception {
            Thread.currentThread().interrupt();
            assertThrows(InterruptedException.class, tool::start);
            assertEquals(List.of(), tool.calls());

            tool.write("start.sh", "sleep 0.3");
            var starting = new Running<>(tool::start);
            FakeTool.until(() -> tool.calls().equals(List.of("start")));
            starting.thread.interrupt();
            assertInstanceOf(InterruptedException.class, starting.failure());
            assertEquals(List.of("start", "stop"), tool.calls());
        }

        @Test
        void encrypt_sendsTheValueOnStandardInputOnly() throws Exception {
            try (var agent = tool.start()) {
                var value = "pässwörd\n";
                var want = tool.answers(3, FakeTool.utf8Length(value));

                assertEquals(want, ((PipelineValueEncryptor) agent).encrypt(value, "prod__orders__key"));

                assertEquals(value, tool.read("encrypt.stdin"));
                assertEquals(List.of("encrypt", "--agent", tool.socket.toString(), "--secret-name", "prod__orders__key", "--purpose", "configuration",
                        "--algorithm", "aesgcm256", "--key-version", "3", "--value-stdin"), tool.lines("encrypt.args"));
            }
        }

        @Test
        void encrypt_takesAnEmptyValue_andTheLongest() throws Exception {
            try (var agent = start(o -> o.formatProvider(new DefaultFormatProviderImpl(2 << 20)))) {
                for (var value : List.of("", "x".repeat(PipelineAgent.MAX_PLAINTEXT_LENGTH))) {
                    var want = tool.answers(3, value.length());
                    assertEquals(want, agent.encrypt(value, "name"));
                    assertEquals(value, tool.read("encrypt.stdin"));
                }
            }
        }

        @Test
        void encrypt_namesChaCha20Poly1305_asTheToolDoes() throws Exception {
            try (var agent = start(o -> o.algorithm(AeadAlgorithm.CHACHA20_POLY1305))) {
                tool.answers(3, 1);
                agent.encrypt("x", "name");
                assertTrue(tool.lines("encrypt.args").contains("chachapoly"));
            }
        }

        // Java writes a process's arguments in the locale's charset: '?' for what LANG=C can't hold, which
        // would bind the value to another name. scripts/check-pipeline-agent.sh runs this in both.
        @Test
        void encrypt_passesANameThatIsNotAscii_orRefusesIt() throws Exception {
            var name = "café-🔑";
            try (var agent = tool.start()) {
                tool.answers(3, 1);
                if (Charset.forName(System.getProperty("sun.jnu.encoding")).equals(StandardCharsets.UTF_8)) {
                    agent.encrypt("x", name);
                    assertTrue(tool.lines("encrypt.args").contains(name));
                } else {
                    var error = assertThrows(PipelineAgentException.class, () -> agent.encrypt("x", name));
                    assertTrue(error.getMessage().contains("UTF-8 locale"));
                    assertFalse(error.getMessage().contains("caf"));
                    assertEquals(List.of("start"), tool.calls());
                }
            }
        }

        @Test
        void encrypt_refusesAnythingButTheValueEncrypted() throws Exception {
            try (var agent = tool.start()) {
                var value = tool.answers(3, 1);
                for (var answer : List.of("", value.substring("enc::v3::".length()), value + "\nmore")) {
                    tool.write("encrypt.out", answer + "\n");
                    assertThrows(EncryptedFormatException.class, () -> agent.encrypt("x", "name"));
                }

                // Another version, and lengths that take as many characters.
                for (var other : new int[][] {{4, 1}, {3, 0}, {3, 2}}) {
                    tool.answers(other[0], other[1]);
                    assertThrows(PipelineAgentException.class, () -> agent.encrypt("x", "name"));
                }
            }
        }

        @Test
        void encrypt_refusesAValueOverTheHostsFormatLimit() throws Exception {
            var value = "x".repeat(4000);
            var want = tool.answers(3, value.length());
            try (var agent = tool.start(); var wider = start(o -> o.formatProvider(new DefaultFormatProviderImpl(8192)))) {
                assertThrows(EncryptedFormatException.class, () -> agent.encrypt(value, "name"));
                assertEquals(want, wider.encrypt(value, "name"));
            }
        }

        @Test
        void encrypt_refusesBadArguments_withoutRunningTheTool() throws Exception {
            try (var agent = tool.start()) {
                for (var name : List.of("", "\ud800", "private\0name"))
                    assertFalse(trace(assertThrows(IllegalArgumentException.class, () -> agent.encrypt("x", name))).contains("private\0"));
                for (var value : List.of("\ud800", "x".repeat(PipelineAgent.MAX_PLAINTEXT_LENGTH + 1)))
                    assertThrows(IllegalArgumentException.class, () -> agent.encrypt(value, "name"));
                assertThrows(NullPointerException.class, () -> agent.encrypt(null, "name"));
                assertThrows(NullPointerException.class, () -> agent.encrypt("x", null));
                assertEquals(List.of("start"), tool.calls());
            }
        }

        @Test
        void encrypt_neverQuotesTheNameOrTheValue_whenTheToolHangsOrIsGone() throws Exception {
            var agent = start(o -> o.callTimeout(Duration.ofSeconds(3)));
            tool.write("encrypt.sh", "sleep 30"); // sleep, left behind, holds the pipes open
            var started = System.nanoTime();
            var hung = assertThrows(PipelineAgentException.class, () -> agent.encrypt("s3cret", "private-name"));
            assertTrue(System.nanoTime() - started < TimeUnit.SECONDS.toNanos(20));
            assertTrue(hung.getMessage().contains("took over 3 seconds"));

            Files.delete(tool.toolPath);
            var gone = assertThrows(PipelineAgentException.class, () -> agent.encrypt("s3cret", "private-name"));
            for (var error : List.of(hung, gone)) {
                assertFalse(trace(error).contains("private-name"));
                assertFalse(trace(error).contains("s3cret"));
            }
            agent.close(); // its tool is gone, and so is its socket
        }

        @Test
        void encrypt_interrupted_killsTheTool_andLeavesTheThreadInterrupted() throws Exception {
            try (var agent = tool.start()) {
                tool.write("encrypt.sh", "echo $$ > \"$here/pid\"; exec sleep 30");
                var encrypting = new Running<>(() -> {
                    try {
                        return agent.encrypt("x", "name");
                    } finally {
                        assertTrue(Thread.currentThread().isInterrupted());
                    }
                });
                FakeTool.until(() -> !tool.lines("pid").isEmpty());
                encrypting.thread.interrupt();
                assertInstanceOf(PipelineAgentException.class, encrypting.failure());
                var pid = Long.parseLong(tool.lines("pid").getFirst());
                FakeTool.until(() -> ProcessHandle.of(pid).isEmpty());
            }
        }

        @Test
        void encrypt_givesTheReason_ofAToolThatEndsWithoutReadingTheValue() throws Exception {
            try (var agent = tool.start()) {
                tool.write("unread", "");
                tool.write("encrypt.sh", "echo 'the agent has ended' >&2; exit 1");
                var error = assertThrows(PipelineToolException.class, () -> agent.encrypt("x".repeat(PipelineAgent.MAX_PLAINTEXT_LENGTH), "name"));
                assertEquals("the agent has ended", error.getToolMessage());
            }
        }

        @Test
        void encrypt_refusesOutputPastTheLimit() throws Exception {
            try (var agent = tool.start()) {
                tool.write("encrypt.sh", "head -c 5000000 /dev/zero");
                assertTrue(assertThrows(PipelineAgentException.class, () -> agent.encrypt("x", "name")).getMessage().contains("printed over"));
            }
        }

        @Test
        void encrypt_tracesAFailure_withoutTheName() throws Exception {
            tool.write("encrypt.sh", "echo 'error: private-name is refused' >&2; exit 1");
            try (var agent = tool.start(); var capture = new SpanCapture()) {
                assertTrue(assertThrows(PipelineToolException.class, () -> agent.encrypt("s3cret", "private-name")).getMessage().contains("private-name"));
                var quiet = capture.spans(SpanNames.DataProtection.PROTECTOR_ENCRYPT).getLast().toString();
                assertTrue(quiet.contains("PipelineToolException"), quiet);
                assertFalse(quiet.contains("private-name"), quiet);

                // Asked to, it names it; the value, never.
                HkdfGuardTelemetry.DATA_PROTECTION.setSensitiveLoggingEnabled(true);
                try {
                    assertThrows(PipelineToolException.class, () -> agent.encrypt("s3cret", "private-name"));
                } finally {
                    HkdfGuardTelemetry.DATA_PROTECTION.setSensitiveLoggingEnabled(false);
                }
                var full = capture.spans(SpanNames.DataProtection.PROTECTOR_ENCRYPT).getLast().toString();
                assertTrue(full.contains("private-name"), full);
                assertFalse(full.contains("s3cret"), full);
            }
        }

        @Test
        void close_endsTheAgentOnce_andEncryptingAndExporting() throws Exception {
            var agent = tool.start();
            // On the common pool, which a small machine gives as few threads as there are closes here: the
            // one waiting for the other mustn't keep it from learning that the tool has ended.
            var started = System.nanoTime();
            CompletableFuture.allOf(CompletableFuture.runAsync(agent::close), CompletableFuture.runAsync(agent::close)).join();
            assertTrue(System.nanoTime() - started < TimeUnit.SECONDS.toNanos(20));
            agent.close();
            assertEquals(List.of("start", "stop"), tool.calls());
            assertEquals(List.of("stop", "--agent", tool.socket.toString()), tool.lines("stop.args"));
            assertThrows(IllegalStateException.class, () -> agent.encrypt("x", "name"));
            assertThrows(IllegalStateException.class, () -> agent.exportSealed(tool.out, SEAL));
            assertEquals(List.of("start", "stop"), tool.calls());
        }

        @Test
        void close_waitsForAnEncryptUnderWay() throws Exception {
            var agent = tool.start();
            var want = tool.answers(3, 1);
            tool.write("encrypt.sh", "while [ ! -f \"$here/go\" ]; do sleep 0.01; done");
            var encrypting = new Running<>(() -> agent.encrypt("x", "name"));
            FakeTool.until(() -> tool.calls().equals(List.of("start", "encrypt")));

            var closing = new Running<>(() -> {
                agent.close();
                return null;
            });
            FakeTool.until(() -> closing.thread.getState() == Thread.State.WAITING);
            assertEquals(List.of("start", "encrypt"), tool.calls());

            tool.write("go", "");
            assertEquals(want, encrypting.result());
            closing.result();
            assertEquals(List.of("start", "encrypt", "stop"), tool.calls());
        }

        @Test
        void close_succeedsOnceTheAgentIsGone_andOnlyThen() throws Exception {
            tool.write("stop.sh", "echo 'error: no' >&2; exit 1");
            var agent = tool.start();
            try (var listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
                listener.bind(UnixDomainSocketAddress.of(tool.socket));
                assertThrows(PipelineToolException.class, agent::close);

                // It doesn't hide the failure that led to it.
                var error = assertThrows(IllegalStateException.class, () -> {
                    try (agent) {
                        throw new IllegalStateException("first");
                    }
                });
                assertInstanceOf(PipelineToolException.class, error.getSuppressed()[0]);
            }

            // Killed, an agent leaves its socket behind with nothing listening.
            assertTrue(Files.exists(tool.socket));
            agent.close();

            // Its socket deleted, as an agent does when its lifetime is over.
            Files.delete(tool.socket);
            assertDoesNotThrow(tool.start()::close);
        }

        @Test
        void close_onAnInterruptedThread_stillEndsTheAgent() throws Exception {
            var agent = tool.start();
            Thread.currentThread().interrupt();
            agent.close();
            assertTrue(Thread.interrupted());
            assertEquals(List.of("start", "stop"), tool.calls());

            // Nor does an interrupt make it take an agent that is there for one that isn't, or the reverse.
            tool.write("stop.sh", "exit 1");
            var gone = tool.start();
            Thread.currentThread().interrupt();
            gone.close();
            assertTrue(Thread.interrupted());
            var there = tool.start();
            try (var listener = ServerSocketChannel.open(StandardProtocolFamily.UNIX)) {
                listener.bind(UnixDomainSocketAddress.of(tool.socket));
                Thread.currentThread().interrupt();
                assertThrows(PipelineToolException.class, there::close);
                assertTrue(Thread.interrupted());
            }
        }

        @ParameterizedTest
        @ValueSource(booleans = {true, false})
        void export_returnsEachHostsFiles_andEndsTheAgent(boolean signed) throws Exception {
            var agent = tool.start();
            tool.exports(FakeTool.manifest(signed, "orders-01"));
            var release = agent.exportSealed(tool.out, signed ? SEAL : ExportSealedOptions.unsignedFor(Path.of("/k/s.pub"), Duration.ofMinutes(15)));

            var arguments = tool.lines("export.args");
            assertEquals(List.of("export", "--agent", tool.socket.toString(), "--out", tool.out.toString(), "--expires-in", "900"), arguments.subList(0, 7));
            assertEquals(signed ? List.of("--sign-key", "/k/s.key") : List.of("--unsigned", "--signer-public-key", "/k/s.pub"),
                    arguments.subList(7, arguments.size()));
            var folder = tool.out.resolve("hosts/orders-01");
            assertEquals(new SealedRelease(tool.out, tool.out.resolve("manifest.json"), "ab", signed, List.of(
                    new SealedHost("orders-01", folder.resolve("dek.envelope"), signed ? null : folder.resolve("dek.message"),
                            signed ? null : folder.resolve("dek.mu"), "cd", "ef", Instant.ofEpochSecond(100), Instant.ofEpochSecond(1000)))), release);

            assertThrows(IllegalStateException.class, () -> agent.encrypt("x", "name"));
            agent.close();
            assertFalse(tool.calls().contains("stop"));
        }

        @Test
        void export_canBeMadeAgain_onceRefusedOrInterrupted() throws Exception {
            try (var agent = tool.start()) {
                tool.write("export.sh", "echo 'error: no key' >&2; exit 1");
                assertEquals("no key", assertThrows(PipelineToolException.class, () -> agent.exportSealed(tool.out, SEAL)).getToolMessage());

                tool.write("export.sh", "sleep 30"); // sleep, left behind, holds the pipes open
                var started = System.nanoTime();
                var exporting = new Running<>(() -> agent.exportSealed(tool.out, SEAL));
                FakeTool.until(() -> tool.calls().equals(List.of("start", "export", "export")));
                exporting.thread.interrupt();
                assertInstanceOf(InterruptedException.class, exporting.failure());
                assertTrue(System.nanoTime() - started < TimeUnit.SECONDS.toNanos(20));

                tool.answers(3, 1);
                agent.encrypt("x", "name");
                tool.exports(FakeTool.manifest());
                agent.exportSealed(tool.out, SEAL);
            }
        }

        @Test
        void export_refusesOptions_withoutRunningTheTool() throws Exception {
            var time = Duration.ofMinutes(1);
            for (var wrong : List.of(Duration.ZERO, Duration.ofDays(2), Duration.ofMillis(60_500)))
                assertThrows(IllegalArgumentException.class, () -> ExportSealedOptions.signedWith(Path.of("k"), wrong));
            assertThrows(IllegalArgumentException.class, () -> ExportSealedOptions.signedWith(Path.of(""), time));
            assertThrows(NullPointerException.class, () -> ExportSealedOptions.unsignedFor(null, time));
            try (var agent = tool.start()) {
                assertThrows(IllegalArgumentException.class, () -> agent.exportSealed(Path.of(""), SEAL));
                assertThrows(NullPointerException.class, () -> agent.exportSealed(null, SEAL));
                assertThrows(NullPointerException.class, () -> agent.exportSealed(tool.out, null));
                assertEquals(List.of("start"), tool.calls());
            }
        }

        @Test
        void export_refusesAReleaseItCannotTrust() throws Exception {
            var good = FakeTool.manifest();
            var refused = List.of("", "{", "[]", "null", "[".repeat(200_000), good + "x", good.replace("manifest-v1", "manifest-v2"),
                    good.replace("\"sealed\"", "\"plain\""), FakeTool.manifest(false, "orders-01"), good.replace("true", "1"),
                    good.replace("\"hosts\"", "\"others\""), FakeTool.manifest(true, "../orders-01"), FakeTool.manifest(true, "."),
                    FakeTool.manifest(true, ".."), FakeTool.manifest(true, ""), FakeTool.manifest(true, "a\\u0000b"),
                    FakeTool.manifest(true, "orders-02"), FakeTool.manifest(true, "/" + "x".repeat(200)), good.replace("1000", "\"1000\""),
                    good.replace("1000", "1.5"), good.replace("1000", "9".repeat(18)), good.replace("1000", "9".repeat(30)),
                    good.replace("\"cd\"", "1"), good.replace("\"cd\"", "null"), good.replace("{\"name\"", "1, {\"name\""),
                    good.substring(0, good.indexOf("[{")) + "[]}");
            for (var manifest : refused) {
                assertNotEquals(good, manifest);
                var agent = tool.start();
                tool.exports(manifest);
                var error = assertThrows(PipelineAgentException.class, () -> agent.exportSealed(tool.out, SEAL));
                assertTrue(error.getMessage().contains("start again with a new agent"));
                assertFalse(error.getMessage().endsWith("null"), error.getMessage());
                agent.close();
            }
            assertFalse(tool.calls().contains("stop"));
        }

        @ParameterizedTest
        @ValueSource(strings = {
                ": > \"$out/hosts/orders-01/dek.envelope\"", // empty
                "ln -sf /etc/passwd \"$out/hosts/orders-01/dek.envelope\"", // a link
                "rm \"$out/hosts/orders-01/dek.envelope\"; mkdir \"$out/hosts/orders-01/dek.envelope\"", // a folder
                "rm \"$out/manifest.json\"",
                "truncate -s 67108865 \"$out/manifest.json\"", // over the limit
        })
        void export_refusesAReleaseWithoutItsFiles(String damage) throws Exception {
            var agent = tool.start();
            tool.exports(FakeTool.manifest());
            tool.write("export.sh", tool.read("export.sh") + damage);
            var error = assertThrows(PipelineAgentException.class, () -> agent.exportSealed(tool.out, SEAL));
            assertTrue(error.getMessage().contains("start again with a new agent"));
        }
    }

    private static String trace(Throwable error) {
        var text = new StringWriter();
        error.printStackTrace(new PrintWriter(text));
        return text.toString();
    }

    /** work on a thread of its own, to interrupt. */
    private static final class Running<T> {
        final Thread thread;
        private final FutureTask<T> task;

        Running(Callable<T> work) {
            task = new FutureTask<>(work);
            thread = Thread.ofPlatform().start(task);
        }

        T result() throws Exception {
            return task.get(60, TimeUnit.SECONDS);
        }

        Throwable failure() {
            return assertThrows(ExecutionException.class, this::result).getCause();
        }
    }
}
