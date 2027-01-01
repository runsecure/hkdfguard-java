/**
 * The pipeline encryptor whose data encryption key never enters the JVM:
 * {@link io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent.PipelineAgent} drives the native
 * library's hkdfguard-pipeline tool, whose agent process holds it. Linux only.
 */
module io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent {
    requires transitive io.github.runsecure.hkdfguard.abstractions;
    requires io.github.runsecure.hkdfguard.dataencryptionkey;
    requires io.github.runsecure.hkdfguard.remote;

    exports io.github.runsecure.hkdfguard.cryptoprovider.pipelineagent;
}
