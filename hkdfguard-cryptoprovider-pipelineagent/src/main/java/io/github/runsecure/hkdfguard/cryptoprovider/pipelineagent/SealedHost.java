package io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;

import java.nio.file.Path;
import java.time.Instant;

/**
 * One host's envelope in a {@link SealedRelease}. None of it is secret.
 *
 * @param name          the host's name in the hosts file
 * @param envelopeFile  the absolute path of its envelope, for {@code hkdfguard wrap --dek-envelope-file}
 * @param messageFile   what an outside signer signs, or muFile instead; null in a signed release
 * @param muFile        what an outside signer signs, or messageFile instead; null in a signed release
 * @param deliveryKeyId the fingerprint of the delivery key the envelope is sealed to
 * @param envelopeId    the envelope's own identifier, which the host's audit log records
 * @param createdAt     when the envelope was sealed
 * @param expiresAt     when the host stops accepting it
 */
public record SealedHost(String name, Path envelopeFile, Path messageFile, Path muFile, String deliveryKeyId, String envelopeId,
                         Instant createdAt, Instant expiresAt) {
}
