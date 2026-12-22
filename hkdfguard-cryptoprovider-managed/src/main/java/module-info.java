/**
 * The managed ciphers, AES-256-GCM and ChaCha20-Poly1305, built on BouncyCastle: in-memory
 * ephemeral keys ({@link io.github.runsecure.hkdfguard.cryptoprovider.managed.InMemoryCryptoProvider}),
 * a {@link io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory} that mints only those,
 * and the pipeline's data protector. Nothing here touches native code: key files and native
 * ephemeral keys are the native library's. Each key's encryptions are counted and capped at half
 * the NIST random-nonce limit; a managed key never leaves its process, so the count is the whole of it.
 */
module io.github.runsecure.hkdfguard.cryptoprovider.managed {
    requires transitive io.github.runsecure.hkdfguard.abstractions;
    requires org.bouncycastle.provider;

    exports io.github.runsecure.hkdfguard.cryptoprovider.managed;
}
