/**
 * Internal to HkdfGuard: {@link io.github.runsecure.hkdfguard.remote.JsonReader}, which reads a
 * secret out of a JSON response body without making it a String (and hkdfguard-pipeline's manifest), and
 * {@link io.github.runsecure.hkdfguard.remote.LoopbackHost}, the hosts plain http may be sent to. Exported only to the modules that
 * use it. (The Vault rules it once held too are VaultHttp in hkdfguard-integration-hashicorpvault.)
 */
module io.github.runsecure.hkdfguard.remote {
    exports io.github.runsecure.hkdfguard.remote to
            io.github.runsecure.hkdfguard.cache,
            io.github.runsecure.hkdfguard.cache.awssecretsmanager,
            io.github.runsecure.hkdfguard.cache.azurekeyvault,
            io.github.runsecure.hkdfguard.cache.jsonsecretsfile,
            io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent,
            io.github.runsecure.hkdfguard.integration.hashicorpvault,
            io.github.runsecure.hkdfguard.pipeline,
            io.github.runsecure.hkdfguard.pipeline.hashicorpvault,
            io.github.runsecure.hkdfguard.pipeline.awssecretsmanager,
            io.github.runsecure.hkdfguard.pipeline.azurekeyvault;
}
