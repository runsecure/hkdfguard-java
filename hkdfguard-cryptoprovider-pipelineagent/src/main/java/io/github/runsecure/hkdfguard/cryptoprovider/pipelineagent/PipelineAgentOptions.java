package io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.abstractions.EncryptedFormatProvider;
import java.nio.file.Path;
import java.time.Duration;

/**
 * What a {@link PipelineAgent} is started with, made by {@link #builder()} and checked by
 * {@link PipelineAgent#start}. All of it is fixed for the agent's life.
 */
public final class PipelineAgentOptions {
    final String serviceName;
    final Path hostsFile;
    final Integer keyVersion;
    final AeadAlgorithm algorithm;
    final EncryptedFormatProvider formatProvider;
    final Path toolPath;
    final Path agentFolder;
    final Duration lifetime;
    final Duration callTimeout;
    final Duration exportTimeout;

    private PipelineAgentOptions(Builder builder) {
        serviceName = builder.serviceName;
        hostsFile = builder.hostsFile;
        keyVersion = builder.keyVersion;
        algorithm = builder.algorithm;
        formatProvider = builder.formatProvider;
        toolPath = builder.toolPath;
        agentFolder = builder.agentFolder;
        lifetime = builder.lifetime;
        callTimeout = builder.callTimeout;
        exportTimeout = builder.exportTimeout;
    }

    /**
     * A builder. serviceName, hostsFile, keyVersion and algorithm must be set; the rest have defaults.
     *
     * @return a new builder
     */
    public static Builder builder() {
        return new Builder();
    }

    /** Makes a {@link PipelineAgentOptions}. */
    public static final class Builder {
        private String serviceName;
        private Path hostsFile;
        private Integer keyVersion;
        private AeadAlgorithm algorithm;
        private EncryptedFormatProvider formatProvider;
        private Path toolPath = PipelineAgent.DEFAULT_TOOL_PATH;
        private Path agentFolder;
        private Duration lifetime = PipelineAgent.DEFAULT_LIFETIME;
        // How long a call may take before the tool is taken to have hung. An export seals and signs for
        // every host. Shorter in tests.
        private Duration callTimeout = Duration.ofSeconds(60);
        private Duration exportTimeout = Duration.ofMinutes(5);

        private Builder() {
        }

        /**
         * Required: the native service whose hosts receive the DEK.
         *
         * @param value the service name
         * @return this builder
         */
        public Builder serviceName(String value) {
            serviceName = value;
            return this;
        }

        /**
         * Required: the hosts.toml naming each host the DEK may be sealed to, with its pinned delivery
         * key fingerprint. Keep it in the repository, changed only through review: it decides who can
         * read the release. The tool refuses one that anyone but this user or root can change.
         *
         * @param value the file's path
         * @return this builder
         */
        public Builder hostsFile(Path value) {
            hostsFile = value;
            return this;
        }

        /**
         * Required: the version stamped on every value, which each host registers the DEK's key file
         * under.
         *
         * @param value the version, not negative
         * @return this builder
         */
        public Builder keyVersion(int value) {
            keyVersion = value;
            return this;
        }

        /**
         * Required: the one algorithm the DEK is used with, which each host must configure for its key
         * file.
         *
         * @param value the algorithm
         * @return this builder
         */
        public Builder algorithm(AeadAlgorithm value) {
            algorithm = value;
            return this;
        }

        /**
         * The format provider the hosts read values with. Every value the tool returns is parsed with it,
         * so one no host could read - one over its length limit - fails in the pipeline instead.
         *
         * @param value the format provider; null for a new DefaultFormatProviderImpl, the default
         * @return this builder
         */
        public Builder formatProvider(EncryptedFormatProvider value) {
            formatProvider = value;
            return this;
        }

        /**
         * Where hkdfguard-pipeline is: {@link PipelineAgent#DEFAULT_TOOL_PATH} by default. It is never
         * looked up on PATH, since whatever runs is given the secrets.
         *
         * @param value the tool's absolute path
         * @return this builder
         */
        public Builder toolPath(Path value) {
            toolPath = value;
            return this;
        }

        /**
         * An existing folder for the agent's socket, that only this user or root can change, all the way
         * up.
         *
         * @param value the folder; null for $XDG_RUNTIME_DIR, the default
         * @return this builder
         */
        public Builder agentFolder(Path value) {
            agentFolder = value;
            return this;
        }

        /**
         * How long the agent may live before it wipes the DEK and ends by itself:
         * {@link PipelineAgent#DEFAULT_LIFETIME} by default.
         *
         * @param value whole seconds, {@link PipelineAgent#MIN_LIFETIME} to
         *              {@link PipelineAgent#MAX_LIFETIME}
         * @return this builder
         */
        public Builder lifetime(Duration value) {
            lifetime = value;
            return this;
        }

        Builder callTimeout(Duration value) {
            callTimeout = value;
            return this;
        }

        /**
         * The options set so far.
         *
         * @return the options, for {@link PipelineAgent#start}
         */
        public PipelineAgentOptions build() {
            return new PipelineAgentOptions(this);
        }
    }
}
