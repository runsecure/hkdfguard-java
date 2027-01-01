/**
 Loads and verifies the platform's native HkdfGuard library, and binds its C API through the
 * Java FFM API. The library holds each service's KEK - a TPM or Platform Crypto Provider key on
 * Windows, a Secure Enclave key on macOS, the strongest available provider on Linux - and every DEK
 * on the host, and does the encryption and decryption itself (hkdfguard-dotnet
 * docs/specs/native-integration-v1.md). Every native call of HkdfGuard goes through this module,
 * so the loaders' verification runs before any of them. Grant this module, and
 * io.github.runsecure.hkdfguard.platform, which makes the loaders' location checks, native access
 * with the JVM option
 * {@code --enable-native-access=io.github.runsecure.hkdfguard.nativelib.interop,io.github.runsecure.hkdfguard.platform}.
 */
module io.github.runsecure.hkdfguard.nativelib.interop {
    requires transitive io.github.runsecure.hkdfguard.abstractions;
    requires io.github.runsecure.hkdfguard.platform;
    requires org.bouncycastle.provider;
    // NativeProcessHardening reads the JVM's attach and JDWP settings (JvmDebugChannels).
    requires java.management;
    requires jdk.management;

    exports io.github.runsecure.hkdfguard.nativelib.interop;
}
