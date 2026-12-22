package io.github.runsecure.hkdfguard.options;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import java.util.Objects;

/**
 * One {@link io.github.runsecure.hkdfguard.dataencryptionkey.KeyRingBuilder#withKeyFile(int, String, AeadAlgorithm)}
 * registration: a version paired with the path to its key file, and optionally the key's algorithm.
 * Only the native library reads the file. A JavaBean, so
 * configuration binders (Spring's {@code @ConfigurationProperties}, Jackson, MicroProfile Config)
 * can populate it.
 */
public final class KeyFileOptions {
    private int version;
    private String path = "";
    private AeadAlgorithm algorithm;

    /** An empty registration, for binders to populate. */
    public KeyFileOptions() {
    }

    /**
     * @param version the key version the file holds
     * @param path    the key file; {@code null} reads as empty
     */
    public KeyFileOptions(int version, String path) {
        this.version = version;
        setPath(path);
    }

    /**
     * @param version   the key version the file holds
     * @param path      the key file; {@code null} reads as empty
     * @param algorithm the key's algorithm; {@code null} takes the ring's
     */
    public KeyFileOptions(int version, String path, AeadAlgorithm algorithm) {
        this(version, path);
        this.algorithm = algorithm;
    }

    /** @return the key version the file holds */
    public int getVersion() {
        return version;
    }

    /** @param version the key version the file holds */
    public void setVersion(int version) {
        this.version = version;
    }

    /** @return the key file's path; empty when unset */
    public String getPath() {
        return path;
    }

    /** @param path the key file's path; {@code null} reads as empty */
    public void setPath(String path) {
        this.path = path == null ? "" : path;
    }

    /**
     * The key's algorithm: "Aes256Gcm" or "ChaCha20Poly1305" in configuration.
     *
     * @return the algorithm, or {@code null} to take {@link HkdfGuardOptions#getAlgorithm()}
     */
    public AeadAlgorithm getAlgorithm() {
        return algorithm;
    }

    /** @param algorithm the key's algorithm; {@code null} takes the ring's */
    public void setAlgorithm(AeadAlgorithm algorithm) {
        this.algorithm = algorithm;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof KeyFileOptions that && version == that.version && path.equals(that.path) && algorithm == that.algorithm;
    }

    @Override
    public int hashCode() {
        return Objects.hash(version, path, algorithm);
    }

    @Override
    public String toString() {
        return "KeyFileOptions[version=" + version + ", path=" + path + ", algorithm=" + algorithm + "]";
    }
}
