package io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;

import java.nio.file.Path;
import java.util.List;

/**
 * What {@link PipelineAgent#exportSealed} made. None of it is secret.
 *
 * @param folder            the absolute path of the folder it is in
 * @param manifestFile      the absolute path of its manifest.json
 * @param signerFingerprint the signer's fingerprint, as the hosts pin it: 64 hex digits
 * @param signed            false when the envelopes still need the outside signer's signature
 * @param hosts             the hosts file's hosts, in its order
 */
public record SealedRelease(Path folder, Path manifestFile, String signerFingerprint, boolean signed, List<SealedHost> hosts) {
    /** Takes a copy of hosts. */
    public SealedRelease {
        hosts = List.copyOf(hosts);
    }
}
