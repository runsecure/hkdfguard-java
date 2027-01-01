package io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;

import java.nio.file.Path;
import java.time.Duration;

/**
 * How {@link PipelineAgent#exportSealed} seals the DEK: signed with a key file
 * ({@link #signedWith}), or left for a signer outside the pipeline ({@link #unsignedFor}).
 */
public final class ExportSealedOptions {
    private final boolean signed;
    private final Path signerFile;
    private final Duration expiresIn;

    private ExportSealedOptions(boolean signed, Path signerFile, Duration expiresIn) {
        this.signed = signed;
        this.signerFile = signerFile;
        this.expiresIn = expiresIn;
        toArguments(); // to refuse them here
    }

    /**
     * Envelopes signed with a key file, ready for the hosts.
     *
     * @param signingKeyFile the ML-DSA-87 signing key that {@code hkdfguard signer-key create} made. The
     *                       agent opens it itself: the key never enters this process
     * @param expiresIn      how long each host may still accept its envelope: whole seconds,
     *                       {@link PipelineAgent#MIN_LIFETIME} to {@link PipelineAgent#MAX_LIFETIME}. Keep
     *                       it at or below the hosts' max_envelope_lifetime_seconds, an hour by default
     * @return the options
     * @throws IllegalArgumentException the path is empty, or expiresIn isn't such a time
     */
    public static ExportSealedOptions signedWith(Path signingKeyFile, Duration expiresIn) {
        return new ExportSealedOptions(true, signingKeyFile, expiresIn);
    }

    /**
     * Unsigned envelopes, for a signer outside the pipeline, such as a KMS or HSM. Each is written with
     * its {@link SealedHost#messageFile()} and {@link SealedHost#muFile()}: sign either, and complete the
     * envelope with {@code hkdfguard attach-signature} before it expires.
     *
     * @param signerPublicKeyFile the outside signer's public key
     * @param expiresIn           as for {@link #signedWith}
     * @return the options
     * @throws IllegalArgumentException the path is empty, or expiresIn isn't such a time
     */
    public static ExportSealedOptions unsignedFor(Path signerPublicKeyFile, Duration expiresIn) {
        return new ExportSealedOptions(false, signerPublicKeyFile, expiresIn);
    }

    boolean signed() {
        return signed;
    }

    // As the tool takes them.
    String[] toArguments() {
        var time = Arguments.wholeSeconds(expiresIn, "expiresIn");
        return signed
                ? new String[] {"--expires-in", time, "--sign-key", Arguments.fullPath(signerFile, "signingKeyFile")}
                : new String[] {"--expires-in", time, "--unsigned", "--signer-public-key", Arguments.fullPath(signerFile, "signerPublicKeyFile")};
    }
}
