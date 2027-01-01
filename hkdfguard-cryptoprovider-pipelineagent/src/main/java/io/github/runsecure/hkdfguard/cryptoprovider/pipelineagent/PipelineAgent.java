package io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.AeadValue;
import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatProvider;
import io.github.runsecure.hkdfguard.abstractions.PipelineValueEncryptor;
import io.github.runsecure.hkdfguard.abstractions.ProtectedConfigurationPurpose;
import io.github.runsecure.hkdfguard.abstractions.ServiceNames;
import io.github.runsecure.hkdfguard.abstractions.Utf8Utility;
import io.github.runsecure.hkdfguard.dataencryptionkey.formatprovider.DefaultFormatProviderImpl;
import io.github.runsecure.hkdfguard.diagnostics.AttributeNames;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;
import io.github.runsecure.hkdfguard.diagnostics.SpanNames;
import io.opentelemetry.api.common.AttributeKey;
import io.opentelemetry.api.common.Attributes;
import java.io.IOException;
import java.net.ConnectException;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.SocketChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Encrypts a pipeline's secrets under a data encryption key (DEK) that never enters this process. It
 * drives hkdfguard-pipeline, the native library's pipeline tool: {@link #start} has the tool generate
 * the DEK in an agent process of its own, in locked memory; {@link #encrypt} sends it one value at a
 * time; and {@link #exportSealed} has it seal the DEK, signed, to each host pinned when it started, and
 * end. Every pipeline secret writer takes one where it takes a PipelineDataProtectorImpl:
 * <pre>{@code
 * try (var agent = PipelineAgent.start(PipelineAgentOptions.builder()
 *                 .serviceName("com.company.orders").hostsFile(Path.of("deploy/hosts.toml"))
 *                 .keyVersion(3).algorithm(AeadAlgorithm.AES_256_GCM)
 *                 .build());
 *         var writer = new AwsSecretsManagerSecretPipelineWriterImpl(client, agent, List.of("prod/orders#db-password"))) {
 *     writer.pullSecretsAsync().join();
 *     writer.writeJsonSecrets(Path.of("out/secrets.json"));
 *     var release = agent.exportSealed(Path.of("out/release"),
 *             ExportSealedOptions.signedWith(Path.of("signer.key"), Duration.ofMinutes(15)));
 *     // Deliver secrets.json, and each of release.hosts()' envelopeFile() to its host, for
 *     // hkdfguard wrap --dek-envelope-file.
 * }
 * }</pre>
 * Write the encrypted secrets before exporting: the agent ends with its one export, so nothing can be
 * encrypted under that DEK afterwards. It is safe for concurrent use.
 * <p>
 * <b>Requirements.</b> The tool runs on Linux only; elsewhere, use PipelineDataProtectorImpl. The agent
 * needs 4 MiB of lockable memory ({@code ulimit -l}), and a folder for its socket that only this user or
 * root can change, all the way up, {@code $XDG_RUNTIME_DIR} by default. The same goes for the hosts file.
 * Nothing beneath /tmp will do. A secret's name, or a path, that isn't ASCII needs the JVM started in a
 * UTF-8 locale, such as {@code LC_ALL=C.UTF-8}; in another it is refused.
 * <p>
 * <b>What is exposed.</b> A value goes to the tool on its standard input, never as an argument, and the
 * tool is given none of this process's environment but PATH, HOME, LANG and TZ, so no cloud, vault or CI
 * credential reaches it. This process's own copy of a value is zeroed, but Java can't pin memory, and the
 * JDK's process stream may buffer another: that is best effort. A secret's name - the identifier its
 * value is bound to - is an argument, which every account on the machine may be able to read while the
 * call runs, and the release's manifest.json lists every name. Don't put anything secret in a name.
 * <p>
 * While the agent runs, any process of the same user can use it: to encrypt a value, to end it, or to
 * export it, though only to the hosts pinned when it started. None can read its DEK. If the JVM ends
 * without closing or exporting it, as Ctrl-C would end it, the agent stays until its lifetime runs out
 * or the CI runner ends the job's processes, and then wipes the DEK.
 */
public final class PipelineAgent implements PipelineValueEncryptor, AutoCloseable {
    /** Where the native library's documentation installs hkdfguard-pipeline. */
    public static final Path DEFAULT_TOOL_PATH = Path.of("/usr/local/bin/hkdfguard-pipeline");

    /**
     * The longest value the tool encrypts, in UTF-8 bytes. The format provider's own limit is usually
     * far lower: about 3 KB for DefaultFormatProviderImpl's default.
     */
    public static final int MAX_PLAINTEXT_LENGTH = 1024 * 1024;

    /** How long an agent lives unless told otherwise: an hour. */
    public static final Duration DEFAULT_LIFETIME = Duration.ofHours(1);

    /** The shortest an agent, or an envelope, may live: a minute. */
    public static final Duration MIN_LIFETIME = Duration.ofMinutes(1);

    /** The longest an agent, or an envelope, may live: a day. */
    public static final Duration MAX_LIFETIME = Duration.ofHours(24);

    // What start prints the agent's socket after.
    private static final String AGENT_VARIABLE = "HKDFGUARD_PIPELINE_AGENT=";

    private static final AttributeKey<String> NAME = AttributeKey.stringKey(AttributeNames.NAME);
    private static final AttributeKey<Long> PLAINTEXT_LENGTH = AttributeKey.longKey(AttributeNames.PLAINTEXT_LENGTH);

    private final PipelineTool tool;
    private final String socket;
    private final EncryptedFormatProvider formatProvider;
    private final int keyVersion;
    private final AeadAlgorithm algorithm;
    private final Duration callTimeout;
    private final Duration exportTimeout;

    // Shared by the encrypts under way; an export or a close waits for them, and holds it alone.
    private final ReentrantReadWriteLock lock = new ReentrantReadWriteLock();
    private boolean ended; // exported or closed; guarded by lock

    private PipelineAgent(PipelineTool tool, String socket, PipelineAgentOptions options) {
        this.tool = tool;
        this.socket = socket;
        formatProvider = options.formatProvider != null ? options.formatProvider : new DefaultFormatProviderImpl();
        keyVersion = options.keyVersion;
        algorithm = options.algorithm;
        callTimeout = options.callTimeout;
        exportTimeout = options.exportTimeout;
    }

    /**
     * Has the tool check the hosts file and every key it pins, generate a DEK in a new agent process,
     * and leave it running. Close the agent, or export it, when done.
     *
     * @param options what to start it with
     * @return the running agent
     * @throws UnsupportedOperationException this isn't Linux
     * @throws NullPointerException          an option that must be set isn't
     * @throws IllegalArgumentException      an option the tool isn't run with
     * @throws PipelineToolException         the tool refused
     * @throws PipelineAgentException        the tool couldn't be run, didn't answer, or didn't say where
     *                                       its agent is
     * @throws InterruptedException          this thread was interrupted; an agent the tool had begun to
     *                                       start was waited for, and ended
     */
    public static PipelineAgent start(PipelineAgentOptions options) throws InterruptedException {
        Objects.requireNonNull(options, "options");
        if (!System.getProperty("os.name").equals("Linux"))
            throw new UnsupportedOperationException(
                    "hkdfguard-pipeline runs on Linux only: use hkdfguard-cryptoprovider-managed's PipelineDataProtectorImpl.");

        ServiceNames.requireValid(options.serviceName, "serviceName");
        if (Objects.requireNonNull(options.keyVersion, "keyVersion") < 0)
            throw new IllegalArgumentException("keyVersion must not be negative; it is " + options.keyVersion + ".");
        Objects.requireNonNull(options.algorithm, "algorithm");
        if (!Objects.requireNonNull(options.toolPath, "toolPath").isAbsolute())
            throw new IllegalArgumentException("toolPath must be an absolute path.");
        // Sealed, never plain: the agent then refuses to export the DEK in plaintext to anyone.
        var arguments = List.of("--service-name", options.serviceName, "--export", "sealed",
                "--hosts", Arguments.fullPath(options.hostsFile, "hostsFile"),
                "--ttl", Arguments.wholeSeconds(options.lifetime, "lifetime"),
                "--agent-dir", Arguments.fullPath(agentFolder(options.agentFolder, System.getenv("XDG_RUNTIME_DIR")), "agentFolder"));
        if (Thread.interrupted())
            throw new InterruptedException();

        // Killed part-way, start could leave behind an agent nobody knows the socket of. So an interrupt
        // doesn't stop it: the agent is ended once its socket is known.
        var tool = new PipelineTool(options.toolPath);
        var agent = new PipelineAgent(tool, socketPath(tool.runUninterruptibly("start", arguments, options.callTimeout)), options);
        if (Thread.interrupted()) {
            var interrupted = new InterruptedException();
            try {
                agent.close();
            } catch (PipelineAgentException e) {
                interrupted.addSuppressed(e);
            }
            throw interrupted;
        }
        return agent;
    }

    /**
     * The version stamped on every value.
     *
     * @return the version each host's key file entry must name
     */
    public int getKeyVersion() {
        return keyVersion;
    }

    /**
     * The one algorithm the DEK is used with.
     *
     * @return the algorithm each host's key file entry must name
     */
    public AeadAlgorithm getAlgorithm() {
        return algorithm;
    }

    /**
     * Has the agent encrypt plaintext bound to {@code secretIdentifier}, which is an argument of the
     * tool's: see the class. Blocks until the tool answers, some milliseconds: the writers encrypt each
     * value as they read it, so none waits in memory.
     *
     * @param plaintext        the secret to protect; read-only, so it is not zeroed (its UTF-8 copy
     *                         inside this call is)
     * @param secretIdentifier the configuration key or file name the value will be stored under
     * @return the formatted, encrypted string
     * @throws IllegalArgumentException secretIdentifier is empty, not valid UTF-16 or holds a NUL; or
     *                                  plaintext isn't valid UTF-16, or is over
     *                                  {@link #MAX_PLAINTEXT_LENGTH} bytes
     * @throws io.github.runsecure.hkdfguard.abstractions.EncryptedFormatException no host could read the
     *                                  value: it is over the format provider's limit
     * @throws IllegalStateException    the agent has been exported or closed
     * @throws PipelineToolException    the tool refused, as it does once the agent's lifetime has run out
     * @throws PipelineAgentException   the tool couldn't be run, didn't answer, or printed something
     *                                  else; or this thread was interrupted, which it still is
     */
    @Override
    public String encrypt(CharSequence plaintext, CharSequence secretIdentifier) {
        Objects.requireNonNull(plaintext, "plaintext");
        var telemetry = HkdfGuardTelemetry.DATA_PROTECTION;
        try (var op = telemetry.startSpan(SpanNames.DataProtection.PROTECTOR_ENCRYPT)) {
            if (telemetry.isSensitiveLoggingEnabled())
                telemetry.logSensitiveOperation(op.span(), SpanNames.DataProtection.PROTECTOR_ENCRYPT,
                        Attributes.of(NAME, String.valueOf(secretIdentifier), PLAINTEXT_LENGTH, (long) plaintext.length()));

            try {
                Objects.requireNonNull(secretIdentifier, "secretIdentifier");
                var name = secretIdentifier.toString();
                // The tool derives the same bytes itself; this is for its checks.
                ProtectedConfigurationPurpose.aadFor(name);
                if (name.indexOf('\0') >= 0)
                    throw new IllegalArgumentException("The configuration key must not hold a NUL.");
                var length = Utf8Utility.encodedLength(plaintext);
                if (length > MAX_PLAINTEXT_LENGTH)
                    throw new IllegalArgumentException("The value is " + length + " bytes, over the tool's limit of " + MAX_PLAINTEXT_LENGTH + ".");

                var bytes = Utf8Utility.encode(plaintext);
                try {
                    return encrypt(bytes, name);
                } finally {
                    ArrayUtility.zeroMemory(bytes);
                }
            } catch (RuntimeException e) {
                op.recordException(e);
                throw e;
            }
        }
    }

    private String encrypt(byte[] plaintext, String secretIdentifier) {
        var arguments = List.of("--agent", socket, "--secret-name", secretIdentifier, "--purpose", "configuration",
                "--algorithm", switch (algorithm) {
                    case AES_256_GCM -> "aesgcm256";
                    case CHACHA20_POLY1305 -> "chachapoly";
                }, "--key-version", Integer.toString(keyVersion), "--value-stdin");
        String formatted;
        lock.readLock().lock();
        try {
            requireRunning();
            formatted = withoutNewline(tool.run("encrypt", arguments, plaintext, callTimeout));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new PipelineAgentException("Interrupted while hkdfguard-pipeline encrypted a value.", e);
        } finally {
            lock.readLock().unlock();
        }

        var value = formatProvider.parse(formatted);
        // Base64's padding tells apart lengths that take as many characters.
        var sealed = new byte[value.value().length]; // ciphertext, not secret
        if (value.keyVersion() != keyVersion || AeadValue.tryDecode(value.value(), sealed) != plaintext.length + AeadValue.OVERHEAD)
            throw new PipelineAgentException("hkdfguard-pipeline encrypt printed something other than this value, encrypted.");
        return formatted;
    }

    /**
     * Has the agent seal the DEK to every host pinned when it started, and end, wiping it. Write the
     * encrypted secrets first: nothing can be encrypted, or exported again, afterwards.
     * <p>
     * A refusal, such as a signing key the tool can't read, leaves the agent running, so the call can be
     * made again. Where the tool failed after sealing, writing the envelopes, its message says the agent
     * has ended: start again with a new one. Close the agent after any failure.
     *
     * @param folder  made by the tool, in a folder that exists; it must not exist itself
     * @param options how to seal it
     * @return what was made
     * @throws IllegalArgumentException folder is empty
     * @throws IllegalStateException    the agent has been exported or closed
     * @throws PipelineToolException    the tool refused
     * @throws PipelineAgentException   the tool couldn't be run or didn't answer, or the DEK was sealed
     *                                  but the release can't be used
     * @throws InterruptedException     this thread was interrupted; the agent may or may not have ended
     */
    public SealedRelease exportSealed(Path folder, ExportSealedOptions options) throws InterruptedException {
        var path = Arguments.fullPath(folder, "folder");
        var arguments = new ArrayList<>(List.of("--agent", socket, "--out", path));
        arguments.addAll(List.of(options.toArguments()));

        lock.writeLock().lockInterruptibly();
        try {
            requireRunning();
            tool.run("export", arguments, new byte[0], exportTimeout);
            ended = true;
        } finally {
            lock.writeLock().unlock();
        }
        return ReleaseReader.read(Path.of(path), options.signed());
    }

    /**
     * Ends the agent, which wipes the DEK and exports nothing. After {@link #exportSealed}, or a second
     * time, it does nothing. When it fails the agent may still be running, until its lifetime ends; it
     * can be called again. An interrupt doesn't stop it.
     *
     * @throws PipelineToolException  the tool refused
     * @throws PipelineAgentException the tool couldn't be run, or didn't answer
     */
    @Override
    public void close() {
        lock.writeLock().lock();
        try {
            if (ended)
                return;
            try {
                tool.runUninterruptibly("stop", List.of("--agent", socket), callTimeout);
            } catch (PipelineAgentException e) {
                if (!nothingListens())
                    throw e;
                // It ended by itself, or was killed.
            }
            ended = true;
        } finally {
            lock.writeLock().unlock();
        }
    }

    /** Describes the agent by its algorithm and key version. It holds no key. */
    @Override
    public String toString() {
        return "PipelineAgent(" + algorithm.portableName() + ", key version " + keyVersion + ")";
    }

    private void requireRunning() {
        if (ended)
            throw new IllegalStateException("This pipeline agent has been exported or closed.");
    }

    // Whether nothing listens on the agent's socket: it ended by itself, or was killed.
    private boolean nothingListens() {
        // An interrupted thread can't connect: a channel closes itself instead.
        var interrupted = Thread.interrupted();
        try {
            SocketChannel.open(UnixDomainSocketAddress.of(socket)).close();
            return false;
        } catch (ConnectException e) {
            return true;
        } catch (IOException e) {
            return Files.notExists(Path.of(socket), LinkOption.NOFOLLOW_LINKS);
        } finally {
            if (interrupted)
                Thread.currentThread().interrupt();
        }
    }

    static Path agentFolder(Path folder, String runtimeFolder) {
        if (folder != null)
            return folder;
        if (runtimeFolder == null || runtimeFolder.isEmpty())
            throw new IllegalArgumentException(
                    "There is no $XDG_RUNTIME_DIR here: set agentFolder to a folder only this user can change, not beneath /tmp.");
        return Path.of(runtimeFolder);
    }

    private static String withoutNewline(String output) {
        return output.endsWith("\n") ? output.substring(0, output.length() - 1) : output;
    }

    private static String socketPath(String output) {
        var line = withoutNewline(output);
        var path = line.startsWith(AGENT_VARIABLE) ? line.substring(AGENT_VARIABLE.length()) : "";
        if (!path.startsWith("/") || path.indexOf('\n') >= 0)
            throw new PipelineAgentException(
                    "hkdfguard-pipeline start didn't print its agent's socket, so an agent may be left running until its lifetime ends.");
        return path;
    }
}
