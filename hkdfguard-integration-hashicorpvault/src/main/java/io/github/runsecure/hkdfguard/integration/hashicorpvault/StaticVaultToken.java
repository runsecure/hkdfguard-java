package io.github.runsecure.hkdfguard.integration.hashicorpvault;

import io.github.runsecure.hkdfguard.abstractions.ArrayUtility;
import io.github.runsecure.hkdfguard.abstractions.DataProtector;
import io.github.runsecure.hkdfguard.abstractions.KeyRing;
import java.nio.CharBuffer;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.function.IntConsumer;

/**
 * A token held only in protected form: one issued elsewhere (VAULT_TOKEN, say), or one Vault
 * returned to a {@link VaultClient} - {@link VaultResponseAuth#clientToken()} after a login, or
 * {@link VaultResponseWrapInfo#token()} for a wrapped response - which the client protects as it
 * reads the response, so it never becomes a String. Nothing renews or replaces it, so once it
 * expires or is revoked every request fails with 403.
 * <p>
 * The protected form is encrypted under the ring's key of the moment. A ring that rotates and
 * retires keys (one with ephemeral keys does, by default) would leave it undecryptable once that
 * version retires, failing every request until restart. {@link #keepCurrent}, or the
 * {@link #protect(DataProtector, KeyRing, CharSequence)} overload, has it encrypted again under each
 * new key while the old one still decrypts. HashiCorpVaultSecretCacheImpl does that for a
 * StaticVaultToken it is given; a {@link VaultClient} has no ring, so for one, use them.
 */
public final class StaticVaultToken implements VaultTokenProvider {
    private final Object rotationLock = new Object();
    private volatile String protectedToken;

    // The ring holds its rotation callback weakly: this keeps it alive exactly as long as the token.
    // Guarded by rotationLock.
    private IntConsumer onRotated;

    /**
     * @param protectedToken the token as its user's token protector protected it
     *                       ({@code tokenProtector.encrypt(token)}), never the token itself; see
     *                       {@link #protect(DataProtector, CharSequence)}
     * @throws NullPointerException     protectedToken is null
     * @throws IllegalArgumentException protectedToken is empty or whitespace
     */
    public StaticVaultToken(String protectedToken) {
        Objects.requireNonNull(protectedToken, "protectedToken");
        if (protectedToken.isBlank())
            throw new IllegalArgumentException("The protected token must not be empty or whitespace.");
        this.protectedToken = protectedToken;
    }

    /**
     * Protects token with tokenProtector - the protector the client or cache is given - and holds
     * only the result. token is read-only, so it isn't cleared here: pass a
     * {@code CharBuffer.wrap(char[])} to keep the token out of String, and clear the array once this
     * returns. With a ring that retires keys, use the overload taking the ring.
     *
     * @throws NullPointerException     tokenProtector or token is null
     * @throws IllegalArgumentException token is empty, or isn't printable ASCII without spaces
     */
    public static StaticVaultToken protect(DataProtector tokenProtector, CharSequence token) {
        Objects.requireNonNull(tokenProtector, "tokenProtector");
        Objects.requireNonNull(token, "token");
        if (!VaultHttp.isValidToken(token))
            throw new IllegalArgumentException("A Vault token is printable ASCII, with no spaces.");

        return new StaticVaultToken(tokenProtector.encrypt(token));
    }

    /**
     * Protects token with tokenProtector, a protector on keyRing, and keeps it encrypted under the
     * ring's current key as the ring rotates ({@link #keepCurrent}). token is read-only, so it isn't
     * cleared here; see {@link #protect(DataProtector, CharSequence)}.
     *
     * @throws NullPointerException     tokenProtector, keyRing or token is null
     * @throws IllegalArgumentException token is empty, or isn't printable ASCII without spaces
     */
    public static StaticVaultToken protect(DataProtector tokenProtector, KeyRing keyRing, CharSequence token) {
        Objects.requireNonNull(keyRing, "keyRing");
        var result = protect(tokenProtector, token).keepCurrent(tokenProtector, keyRing);
        // A rotation between the encryption and the registration would have gone unseen.
        result.reEncrypt(tokenProtector);
        return result;
    }

    /**
     * Has keyRing re-encrypt this token with tokenProtector, a protector on that ring, each time a
     * new key version becomes current - before the version it superseded can retire - so the token
     * keeps decrypting for as long as the ring does. Call it as soon as the token is protected (for a
     * login's {@link VaultResponseAuth#clientToken()}, on the response): a rotation before the call
     * isn't seen. A later call replaces an earlier one. A re-encryption that fails (the token isn't
     * protected by tokenProtector) leaves the token as it was, so the request that uses it fails as it
     * would have.
     *
     * @return this token
     * @throws NullPointerException tokenProtector or keyRing is null
     */
    public StaticVaultToken keepCurrent(DataProtector tokenProtector, KeyRing keyRing) {
        Objects.requireNonNull(tokenProtector, "tokenProtector");
        Objects.requireNonNull(keyRing, "keyRing");

        IntConsumer callback = version -> reEncrypt(tokenProtector);
        synchronized (rotationLock) {
            onRotated = callback;
        }
        keyRing.addRotationCallback(callback);
        return this;
    }

    // Decrypts into an array, encrypts under the current key, swaps, zeroes. Quietly: the ring
    // ignores a callback's exception, and a request still reports a token that won't decrypt.
    private void reEncrypt(DataProtector tokenProtector) {
        synchronized (rotationLock) {
            char[] token;
            try {
                token = VaultHttp.decryptToken(tokenProtector, protectedToken);
            } catch (IllegalStateException e) {
                return;
            }

            try {
                protectedToken = tokenProtector.encrypt(CharBuffer.wrap(token));
            } finally {
                ArrayUtility.zeroMemory(token);
            }
        }
    }

    @Override
    public CompletableFuture<String> getTokenAsync() {
        return CompletableFuture.completedFuture(protectedToken);
    }

    /** The protected token: what {@link #getTokenAsync} completes with, never the token itself. */
    @Override
    public String toString() {
        return protectedToken;
    }
}
