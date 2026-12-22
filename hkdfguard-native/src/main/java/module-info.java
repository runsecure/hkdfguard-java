/**
 * The {@link io.github.runsecure.hkdfguard.abstractions.CryptoProviderFactory} for a host with the
 * native HkdfGuard library installed (hkdfguard-dotnet docs/specs/native-integration-v1.md):
 * {@link io.github.runsecure.hkdfguard.nativelib.NativeCryptoProviderFactory} opens key files and
 * native ephemeral keys in the library's protected memory, which does every encryption and
 * decryption under them, and mints managed ephemeral keys through
 * io.github.runsecure.hkdfguard.cryptoprovider.managed. Only the native library reads a key file:
 * this module hands it the path. Grant io.github.runsecure.hkdfguard.nativelib.interop and
 * io.github.runsecure.hkdfguard.platform native access.
 */
module io.github.runsecure.hkdfguard.nativelib {
    requires transitive io.github.runsecure.hkdfguard.abstractions;
    requires io.github.runsecure.hkdfguard.nativelib.interop;
    requires io.github.runsecure.hkdfguard.cryptoprovider.managed;
    requires io.github.runsecure.hkdfguard.diagnostics;
    requires org.slf4j;

    exports io.github.runsecure.hkdfguard.nativelib;
}
