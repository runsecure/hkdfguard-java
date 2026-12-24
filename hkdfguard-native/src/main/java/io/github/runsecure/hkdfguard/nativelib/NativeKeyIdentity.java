package io.github.runsecure.hkdfguard.nativelib;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.diagnostics.HkdfGuardTelemetry;

/**
 * What every message names: the service, and the key file, "native ephemeral key", or the
 * protected-secret file and its secret's name. Never a payload, value or secret.
 *
 * @param keyFilePath the key file's (or protected-secret file's) path; null for a native ephemeral key
 * @param algorithm   the key's algorithm; null for a protected-secret file
 * @param secretName  the secret's name in a protected-secret file; null for a key
 */
record NativeKeyIdentity(String serviceName, String keyFilePath, AeadAlgorithm algorithm, String secretName) {
    static NativeKeyIdentity forKeyFile(String serviceName, String keyFilePath, AeadAlgorithm algorithm) {
        return new NativeKeyIdentity(serviceName, keyFilePath, algorithm, null);
    }

    static NativeKeyIdentity forWrappedKey(String serviceName, AeadAlgorithm algorithm) {
        return new NativeKeyIdentity(serviceName, null, algorithm, null);
    }

    /** A protected-secret file (hkdfguard protect): it has no algorithm. */
    static NativeKeyIdentity forSecret(String serviceName, String path, String secretName) {
        return new NativeKeyIdentity(serviceName, path, null, secretName);
    }

    @Override
    public String toString() {
        if (secretName != null)
            return "Protected-secret file '" + keyFilePath + "' (secret '" + secretName + "') of service '" + serviceName + "'";
        if (keyFilePath == null)
            return "The native ephemeral key of service '" + serviceName + "'";
        return "Key file '" + keyFilePath + "' of service '" + serviceName + "'";
    }

    /**
     * The kind of key alone - "A key file", "The native ephemeral key", "A protected-secret file" -
     * naming no file, service or secret.
     */
    String kind() {
        if (secretName != null)
            return "A protected-secret file";
        return keyFilePath == null ? "The native ephemeral key" : "A key file";
    }

    /**
     * How a log entry names this key: in full ({@link #toString()}) while sensitive logging is on
     * ({@link HkdfGuardTelemetry#isAnySensitiveLoggingEnabled()}), else only its {@link #kind()}.
     */
    String logged() {
        return HkdfGuardTelemetry.isAnySensitiveLoggingEnabled() ? toString() : kind();
    }

    /** {@link #logged()} for the middle of a sentence: the kind in lower case ("a key file"). */
    String loggedInSentence() {
        var logged = logged();
        return HkdfGuardTelemetry.isAnySensitiveLoggingEnabled() ? logged : Character.toLowerCase(logged.charAt(0)) + logged.substring(1);
    }
}
