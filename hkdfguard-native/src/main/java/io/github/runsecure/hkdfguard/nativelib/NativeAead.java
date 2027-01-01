package io.github.runsecure.hkdfguard.nativelib;

import io.github.runsecure.hkdfguard.abstractions.AeadAlgorithm;
import io.github.runsecure.hkdfguard.nativelib.interop.HkdfGuardNative;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCallResult;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeCapability;
import io.github.runsecure.hkdfguard.nativelib.interop.NativeStatus;
import java.util.Set;

/**
 * The native calls this package makes: {@link HkdfGuardNative}'s AEAD, wrapped-key and secrets
 * groups. An interface only so the unit tests can stand a fake table in for the library; the one
 * production implementation, {@link #INSTANCE}, forwards each call unchanged.
 */
interface NativeAead {
    /** The installed native library, through {@link HkdfGuardNative}. */
    NativeAead INSTANCE = new Installed();

    /**
     * The function groups the library exports. Loads and verifies it on first use.
     *
     * @throws UnsupportedOperationException no native library exists for this platform or architecture
     * @throws io.github.runsecure.hkdfguard.nativelib.interop.NativeLibraryNotFoundException the library is not installed
     * @throws SecurityException the installed library failed verification
     */
    Set<NativeCapability> capabilities();

    NativeCallResult encrypt(String service, String keyFilePath, AeadAlgorithm algorithm, byte[] aad, byte[] plaintext, byte[] value);

    NativeCallResult decrypt(String service, String keyFilePath, AeadAlgorithm algorithm, byte[] aad, byte[] value, byte[] plaintext);

    NativeCallResult generateAndWrapDek(String service, byte[] payload);

    NativeCallResult encryptWrapped(String service, byte[] payload, AeadAlgorithm algorithm, byte[] aad, byte[] plaintext, byte[] value);

    NativeCallResult decryptWrapped(String service, byte[] payload, AeadAlgorithm algorithm, byte[] aad, byte[] value, byte[] plaintext);

    NativeStatus releaseWrappedKey(String service, byte[] payload);

    NativeCallResult openSecretFile(String path, byte[] wrapped);

    NativeCallResult unwrapSecret(String service, String secretName, byte[] wrapped, byte[] secret);

    /** What {@code status} means, with this platform's advice; null for OK. */
    String describe(NativeStatus status);

    /** Forwards to {@link HkdfGuardNative}; runs in the native integration tests. */
    final class Installed implements NativeAead {
        private Installed() {
        }

        @Override
        public Set<NativeCapability> capabilities() {
            return HkdfGuardNative.getCapabilities();
        }

        @Override
        public NativeCallResult encrypt(String service, String keyFilePath, AeadAlgorithm algorithm, byte[] aad, byte[] plaintext, byte[] value) {
            return HkdfGuardNative.encrypt(service, keyFilePath, algorithm, aad, plaintext, value);
        }

        @Override
        public NativeCallResult decrypt(String service, String keyFilePath, AeadAlgorithm algorithm, byte[] aad, byte[] value, byte[] plaintext) {
            return HkdfGuardNative.decrypt(service, keyFilePath, algorithm, aad, value, plaintext);
        }

        @Override
        public NativeCallResult generateAndWrapDek(String service, byte[] payload) {
            return HkdfGuardNative.generateAndWrapDek(service, payload);
        }

        @Override
        public NativeCallResult encryptWrapped(String service, byte[] payload, AeadAlgorithm algorithm, byte[] aad, byte[] plaintext, byte[] value) {
            return HkdfGuardNative.encryptWrapped(service, payload, algorithm, aad, plaintext, value);
        }

        @Override
        public NativeCallResult decryptWrapped(String service, byte[] payload, AeadAlgorithm algorithm, byte[] aad, byte[] value, byte[] plaintext) {
            return HkdfGuardNative.decryptWrapped(service, payload, algorithm, aad, value, plaintext);
        }

        @Override
        public NativeStatus releaseWrappedKey(String service, byte[] payload) {
            return HkdfGuardNative.releaseWrappedKey(service, payload);
        }

        @Override
        public NativeCallResult openSecretFile(String path, byte[] wrapped) {
            return HkdfGuardNative.openSecretFile(path, wrapped);
        }

        @Override
        public NativeCallResult unwrapSecret(String service, String secretName, byte[] wrapped, byte[] secret) {
            return HkdfGuardNative.unwrapSecret(service, secretName, wrapped, secret);
        }

        @Override
        public String describe(NativeStatus status) {
            return HkdfGuardNative.describe(status);
        }
    }
}
