package io.github.runsecure.hkdfguard.abstractions;

/**
 * All a pipeline's secret writers need of whatever holds the run's data encryption key (DEK): each
 * value encrypted, bound to its name. It says nothing about where the DEK is or how it is delivered.
 * Every {@link PipelineDataProtector} is one, holding its DEK in this process, and so is
 * hkdfguard-cryptoprovider-pipelineagent's PipelineAgent, whose DEK stays in the hkdfguard-pipeline
 * tool's agent process and never enters the JVM.
 */
public interface PipelineValueEncryptor {
    /**
     * Encrypts plaintext bound to {@code secretIdentifier}, and formats the result via the
     * configured {@link EncryptedFormatProvider}.
     *
     * @param plaintext        the secret to protect; read-only, so it is not zeroed (its UTF-8 copy
     *                         inside this call is)
     * @param secretIdentifier the configuration key the value will be stored under; whoever decrypts
     *                         it must name the same secret
     * @return the formatted, encrypted string
     * @throws IllegalArgumentException secretIdentifier is empty or not valid UTF-16
     */
    String encrypt(CharSequence plaintext, CharSequence secretIdentifier);
}
