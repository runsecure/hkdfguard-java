package io.github.runsecure.hkdfguard.nativelib;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;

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
}
