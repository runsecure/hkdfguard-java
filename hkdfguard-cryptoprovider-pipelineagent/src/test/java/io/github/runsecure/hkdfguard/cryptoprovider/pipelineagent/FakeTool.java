package io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;

import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.Base64;
import java.util.Comparator;
import java.util.List;
import java.util.function.BooleanSupplier;

/**
 * A shell script in hkdfguard-pipeline's place: it records how it was called, and answers from files
 * beside it.
 */
final class FakeTool implements AutoCloseable {
    private static final String SCRIPT = """
            #!/bin/sh
            here=$(dirname "$0")
            command=$1
            { for a in "$@"; do printf '%s\\n' "$a"; done; } > "$here/$command.args"
            env > "$here/$command.env"
            [ "$command" = encrypt ] && [ ! -f "$here/unread" ] && cat > "$here/encrypt.stdin"
            echo "$command" >> "$here/calls"
            [ -f "$here/$command.sh" ] && . "$here/$command.sh"
            [ -f "$here/$command.out" ] && cat "$here/$command.out"
            exit 0
            """;

    final Path folder;
    final Path toolPath;
    final Path socket;
    /** The folder {@link #exports}'s release goes in. */
    final Path out;

    FakeTool() throws IOException {
        // Short: a socket's path has at most 107 characters.
        folder = Files.createTempDirectory("hkg-");
        toolPath = folder.resolve("tool");
        socket = folder.resolve("agent.sock");
        out = folder.resolve("out");
        write("tool", SCRIPT);
        Files.setPosixFilePermissions(toolPath, PosixFilePermissions.fromString("rwx------"));
        write("start.out", "HKDFGUARD_PIPELINE_AGENT=" + socket + "\n");
    }

    @Override
    public void close() throws IOException {
        try (var files = Files.walk(folder)) {
            for (var file : files.sorted(Comparator.reverseOrder()).toList())
                Files.delete(file);
        }
    }

    void write(String name, String contents) throws IOException {
        Files.writeString(folder.resolve(name), contents);
    }

    String read(String name) throws IOException {
        return Files.readString(folder.resolve(name));
    }

    List<String> lines(String name) {
        try {
            var file = folder.resolve(name);
            if (Files.notExists(file))
                return List.of();
            var lines = Files.readString(file).split("\n", -1);
            return Arrays.asList(lines).subList(0, lines.length - 1);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    List<String> calls() {
        return lines("calls");
    }

    /** Has encrypt print a value of the form a plaintext of length bytes has. */
    String answers(int version, int length) throws IOException {
        var value = "enc::v" + version + "::" + Base64.getEncoder().encodeToString(new byte[length + AeadValue.OVERHEAD]);
        write("encrypt.out", value + "\n");
        return value;
    }

    /** Has export write a release for one host, orders-01, with this manifest. */
    void exports(String manifest) throws IOException {
        write("manifest", manifest);
        write("export.sh", """
                out=$5; mkdir -p "$out/hosts/orders-01"; cp "$here/manifest" "$out/manifest.json"
                for n in envelope message mu; do echo x > "$out/hosts/orders-01/dek.$n"; done
                """);
    }

    static String manifest(boolean signed, String host) {
        return """
                {"format":"hkdfguard-pipeline-manifest-v1","mode":"sealed","signer_fingerprint":"ab","signed":%s,"values":[],
                "hosts":[{"name":"%s","delivery_key_id":"cd","envelope_id":"ef","created_at":100,"expires_at":1000}],"added_later":1}
                """.formatted(signed, host);
    }

    static String manifest() {
        return manifest(true, "orders-01");
    }

    /** What the tests start an agent with, to change. */
    PipelineAgentOptions.Builder options() {
        return PipelineAgentOptions.builder().serviceName("com.company.orders").hostsFile(Path.of("/deploy/hosts.toml"))
                .keyVersion(3).algorithm(AeadAlgorithm.AES_256_GCM).toolPath(toolPath).agentFolder(Path.of("/run/agents"));
    }

    PipelineAgent start() throws InterruptedException {
        return PipelineAgent.start(options().build());
    }

    static void until(BooleanSupplier condition) throws InterruptedException {
        for (var deadline = System.nanoTime() + 30_000_000_000L; !condition.getAsBoolean(); Thread.sleep(5))
            assertTrue(System.nanoTime() < deadline, "It never happened.");
    }

    static int utf8Length(String text) {
        return text.getBytes(StandardCharsets.UTF_8).length;
    }
}
