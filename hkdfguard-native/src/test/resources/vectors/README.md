# AEAD session vectors

`aead-sessions-v1-vectors.json` is an unedited copy of
`hkdfguard-native-linux/docs/specs/aead-sessions-v1-vectors.json`, taken at
hkdfguard-native-linux commit `5f21143849aaf53d8209c95eade09be62e1f5f85` (the file last changed in `e36006e`). It is
byte-for-byte the same file hkdfguard-dotnet copied (its
`test/HkdfGuard.CryptoProvider.Managed.Test/Vectors/`).

Never edit it (native spec aead-sessions-v1 §1.1). To update it, copy it again and
change the commit above. `NativeKeyFileIntegrationTest` reads it. hkdfguard-cryptoprovider-managed holds the same copy.
