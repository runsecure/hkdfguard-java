package io.github.runsecure.hkdfguard.nativelib.interop;

import java.util.HashMap;
import java.util.Map;

/**
 * Every HKDFGUARD_OK / HKDFGUARD_ERR_* code, by the shared header's numbers, which every platform's
 * library uses number for number; plus {@link #NOT_SUPPORTED}, which is Java's own. A platform band
 * (-64.., -80.., -96..) refines one of the common codes. The counterpart of .NET's
 * {@code HkdfGuard.Native.Interop.NativeStatus}.
 * <p>
 * {@link #description()} is what a status means on every platform. A platform's binding adds what
 * to do about some codes there (which group grants access to a KEK, where the policy and its key
 * file roots live) and falls back to this for the rest.
 */
public enum NativeStatus {
    OK(0, null),
    INVALID_ARGUMENT(-1, "invalid argument: a null pointer, a bad length, a negative buffer capacity, an overlapping output, or a bad path"),
    BUFFER_TOO_SMALL(-2, "the output buffer is too small for the result"),
    PROVIDER_UNAVAILABLE(-3, "no key storage provider could be used at all"),
    PROVIDER_ERROR(-4, "the KEK provider or key could not be opened or created"),
    CRYPTO_ERROR(-5, "a cryptographic operation failed for a reason other than authentication"),
    INTERNAL_ERROR(-6, "an unexpected internal failure in the native library"),
    INVALID_SERVICE_NAME(-8, "the service name is null, empty, too long, or has a character other than an ASCII letter, digit or '.'"),
    POLICY_INVALID(-9, "the machine's HkdfGuard policy is invalid"),
    PAYLOAD_MALFORMED(-10, "the wrapped payload is not a valid wrapped key; one written by an hkdfguard build before 0.9.4's payload change must be wrapped again"),
    PAYLOAD_AUTH_FAILED(-11, "authentication failed: the wrapped payload was altered, or wrapped for another service or secret name"),
    PAYLOAD_UNSUPPORTED(-12, "the wrapped payload's version or suite is not one this native library understands"),
    PAYLOAD_VERSION_REFUSED(-13, "the wrapped payload's version is one this native library understands, but this host's policy does not use"),
    KEK_FINGERPRINT_MISMATCH(-16, "the payload was wrapped under a different KEK than this service's current one"),
    KEK_NOT_FOUND(-17, "no KEK is provisioned for this service; run hkdfguard provision"),
    KEK_ACCESS_DENIED(-18, "the KEK exists, but this account is not authorized to use it"),
    KEK_INVALID(-19, "the existing KEK is unusable as found"),
    PROCESS_HARDENING_FAILED(-20, "process hardening failed"),
    FILE_NOT_FOUND(-32, "the file, or a folder in its path, does not exist"),
    FILE_ACCESS_DENIED(-33, "this account may not read the file"),
    FILE_IO(-34, "the file is not a regular file, is in use by a writer, or could not be read"),
    FILE_TOO_SHORT(-35, "the file is shorter than a wrapped key; one written by an hkdfguard build before 0.9.4's payload change (8 bytes shorter) must be wrapped again"),
    FILE_TOO_LONG(-36, "the file is longer than a wrapped key"),
    FILE_PLAINTEXT_KEY(-37, "the key file holds what looks like an UNWRAPPED key (32 raw bytes, optionally followed by one line ending (LF or CRLF), or its hex or base64): treat it as a key exposure"),
    FILE_MALFORMED(-38, "the file is not a valid wrapped key; one written by an hkdfguard build before 0.9.4's payload change must be wrapped again"),
    FILE_UNTRUSTED(-39, "the file's path is not trusted: a file or folder another account could replace"),
    FILE_OUTSIDE_ROOTS(-40, "the file is not beneath a folder the native policy allows key files in, so it was not opened; move it beneath one, or add its folder to the policy"),
    WIN_GROUP_INVALID(-64, "an HKLM\\Software\\Policies\\HkdfGuard\\KeyUseGroups or DeployerGroups entry is unresolvable, not a group, not host-local, or over-broad"),
    LINUX_GROUP_INVALID(-80, "a deployer group (deployer_groups in the policy, or hkdfguard-deployers) doesn't exist, is over-broad, or can't be looked up; every key-file read fails until it is fixed"),
    MAC_ACCESS_CONTROL_CREATION_FAILED(-96, "the access policy for a new KEK could not be created"),
    MAC_KEY_GENERATION_FAILED(-97, "the Secure Enclave refused to generate a key"),
    MAC_KEYCHAIN_WRITE_FAILED(-98, "the new KEK could not be stored in the keychain"),
    MAC_KEK_VERIFICATION_FAILED(-99, "the new KEK could not be reloaded after it was stored"),
    MAC_KEYCHAIN_READ_FAILED(-100, "the keychain could not be read"),
    SESSION_SUSPENDED(-112, "key access is suspended: the key's refreshes have failed and its cached keys were wiped; retry later, and see the native audit log"),
    SESSION_LIMIT_REACHED(-113, "this process already holds the policy's maximum number of sessions (max_sessions for key files, max_wrapped_sessions for wrapped keys)"),
    ENCRYPTION_LIMIT_REACHED(-114, "this key has reached its encryption limit in this process and must be rotated; decryption still works"),
    ALGORITHM_UNSUPPORTED(-115, "the algorithm is not one this native library build supports"),
    CIPHERTEXT_MALFORMED(-116, "the value is not strict, padded, standard base64, or is too short to hold a nonce and tag"),
    CIPHERTEXT_AUTH_FAILED(-117, "authentication failed: the value was altered or truncated, its AAD differs, or it was encrypted under another algorithm or key"),
    MEMORY_PROTECTION_FAILED(-118, "key memory could not be locked or isolated, and the policy requires it (require_locked_memory, use_secretmem)"),
    KEY_ROTATION_REQUIRED(-119, "the key is older than the policy's encrypt_max_age_seconds: encrypt with a new key; decryption still works"),
    PAYLOAD_EXPIRED(-120, "the key is older than the policy's max_age_seconds, or is dated in the future while an age limit is set, and can't be used"),
    DELIVERY_UNSUPPORTED(-128, "this build cannot do envelope delivery"),
    DELIVERY_KEY_NOT_FOUND(-129, "the service has no delivery key"),
    ENVELOPE_MALFORMED(-130, "not an envelope this version understands"),
    ENVELOPE_WRONG_SERVICE(-131, "the envelope was sealed for another service"),
    ENVELOPE_WRONG_DELIVERY_KEY(-132, "the envelope was sealed to a key that is not this service's current or previous delivery key"),
    ENVELOPE_SIGNER_UNTRUSTED(-133, "the envelope's signer is not pinned for this service"),
    ENVELOPE_SIGNATURE_INVALID(-134, "the envelope's signature does not verify"),
    ENVELOPE_EXPIRED(-135, "the envelope is expired, not yet valid, or has a lifetime longer than the policy allows"),
    ENVELOPE_REPLAYED(-136, "the envelope was already accepted, or is older than one already accepted"),
    ENVELOPE_AUTH_FAILED(-137, "the delivered key failed authentication after decapsulation"),
    SIGNED_DELIVERY_REQUIRED(-138, "a plaintext key was refused by the policy's require_signed_delivery"),
    NOT_SUPPORTED(Integer.MIN_VALUE, "the installed native library lacks the functions this call needs: it is older than 0.9.4, or broken; install 0.9.4 or later (protected-secret files are Linux only)");

    private static final Map<Integer, NativeStatus> BY_CODE = new HashMap<>();

    static {
        for (var status : values())
            BY_CODE.put(status.code, status);
    }

    private final int code;
    private final String description;

    NativeStatus(int code, String description) {
        this.code = code;
        this.description = description;
    }

    /** The header's number for this status; {@link Integer#MIN_VALUE} for {@link #NOT_SUPPORTED}. */
    public int code() {
        return code;
    }

    /** What this status means on every platform, for error messages; null for {@link #OK}. */
    public String description() {
        return description;
    }

    /** The status with this code, or null for a code the header doesn't define (a reserved one). */
    public static NativeStatus fromCode(int code) {
        return BY_CODE.get(code);
    }
}
