/**
 * An AES-256-GCM {@link io.github.runsecure.hkdfguard.abstractions.CryptoProvider} built on
 * BouncyCastle: revealed keys are refreshed in the background, each key's encryptions are counted
 * and capped at half the NIST random-nonce limit within one process, and key access fails closed
 * when the KEK goes away. The count is kept in memory: it starts again with each process and isn't
 * shared between processes, so a key file used by many processes, or for years, is bounded by its
 * maximum age (keyFileMaxAgeDays) and by rotation, not by this count alone.
 */
module io.github.runsecure.hkdfguard.cryptoprovider.aesgcm256 {
    requires transitive io.github.runsecure.hkdfguard.abstractions;
    requires org.bouncycastle.provider;

    exports io.github.runsecure.hkdfguard.cryptoprovider.aesgcm256;
}
