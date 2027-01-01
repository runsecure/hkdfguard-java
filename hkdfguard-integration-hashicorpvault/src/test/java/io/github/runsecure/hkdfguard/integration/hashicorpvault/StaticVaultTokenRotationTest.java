package io.github.runsecure.hkdfguard.integration.hashicorpvault;

import static io.github.runsecure.hkdfguard.integration.hashicorpvault.Futures.await;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.github.runsecure.hkdfguard.abstractions.DataProtector;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/**
 * A token protected once stops decrypting when the ring retires the key it was protected under,
 * failing every request until restart. keepCurrent, and the protect overload taking the ring, have
 * it encrypted again on each rotation, before the old key can retire.
 */
class StaticVaultTokenRotationTest {
    private final RetiringRing ring = new RetiringRing();
    private final DataProtector protector = ring.createProtector(VaultClient.TOKEN_PURPOSE);

    @AfterEach
    void closeRing() {
        ring.close();
    }

    private String decrypt(StaticVaultToken token) {
        return new String(VaultHttp.decryptToken(protector, token.toString()));
    }

    private void rotateAndRetire() {
        ring.rotate();
        ring.retireSuperseded();
    }

    @Test
    void aTokenProtectedOnce_FailsOnceItsKeyRetires_NamingTheCause() {
        var token = StaticVaultToken.protect(protector, FakeVault.TOKEN);

        rotateAndRetire();

        var e = assertThrows(IllegalStateException.class, () -> decrypt(token));
        assertTrue(e.getMessage().contains("no longer holds"), e.getMessage());
        assertFalse(e.getMessage().contains(token.toString()));
        assertNull(e.getCause());
    }

    @Test
    void protect_WithTheRing_KeepsTheTokenDecrypting_AcrossRotationsAndRetirements() {
        var token = StaticVaultToken.protect(protector, ring, FakeVault.TOKEN);
        var first = token.toString();

        for (var i = 0; i < 3; i++) {
            rotateAndRetire();
            assertEquals(FakeVault.TOKEN, decrypt(token));
        }

        assertNotEquals(first, token.toString());
        assertTrue(await(token.getTokenAsync()).startsWith("enc::v" + ring.getCurrentVersion() + "::"));
    }

    @Test
    void keepCurrent_OnALoginsToken_KeepsItDecrypting() {
        // As the client's response reader makes a login's clientToken.
        var token = new StaticVaultToken(protector.encrypt(FakeVault.TOKEN));

        assertSame(token, token.keepCurrent(protector, ring));
        rotateAndRetire();

        assertEquals(FakeVault.TOKEN, decrypt(token));
    }

    @Test
    void theRingsWeakHold_DoesntLoseTheCallback_WhileTheTokenIsHeld() {
        var token = StaticVaultToken.protect(protector, ring, FakeVault.TOKEN);

        System.gc();
        rotateAndRetire();

        assertEquals(FakeVault.TOKEN, decrypt(token));
    }

    @Test
    void keepCurrent_ATokenTheProtectorCantDecrypt_IsLeftAsItWas() {
        var other = ring.createProtector("another purpose");
        var token = new StaticVaultToken(other.encrypt(FakeVault.TOKEN)).keepCurrent(protector, ring);
        var before = token.toString();

        ring.rotate();

        assertEquals(before, token.toString());
        var e = assertThrows(IllegalStateException.class, () -> decrypt(token));
        assertTrue(e.getMessage().contains("isn't protected by that protector"), e.getMessage());
    }

    @Test
    void keepCurrent_RefusesNulls() {
        var token = StaticVaultToken.protect(protector, FakeVault.TOKEN);

        assertThrows(NullPointerException.class, () -> token.keepCurrent(null, ring));
        assertThrows(NullPointerException.class, () -> token.keepCurrent(protector, null));
        assertThrows(NullPointerException.class, () -> StaticVaultToken.protect(protector, null, FakeVault.TOKEN));
        assertThrows(NullPointerException.class, () -> VaultClientOptions.fromEnvironment(protector, null));
    }

    @Test
    void fromEnvironment_WithTheRing_KeepsVaultTokenDecrypting() {
        var options = VaultClientOptions.fromEnvironment(Map.of("VAULT_TOKEN", "hvs.from-env")::get, protector, ring, false, false);

        rotateAndRetire();

        assertEquals("hvs.from-env", decrypt((StaticVaultToken) options.token()));
    }

    @Test
    void aClient_WhoseTokenKeepsCurrent_StillReadsAfterItsKeyRetires() {
        try (var vault = new FakeVault();
                var client = new VaultClient(protector, VaultClientOptions.builder().allowLoopbackHttp(true).address(vault.address())
                        .retry(VaultRetryOptions.builder().retryWaitMin(Duration.ZERO).retryWaitMax(Duration.ZERO).build())
                        .token(StaticVaultToken.protect(protector, ring, FakeVault.TOKEN)).build())) {
            rotateAndRetire();
            await(client.readAsync("secret/data/app"));

            assertEquals(FakeVault.TOKEN, vault.single().header("X-Vault-Token"));
        }
    }
}
