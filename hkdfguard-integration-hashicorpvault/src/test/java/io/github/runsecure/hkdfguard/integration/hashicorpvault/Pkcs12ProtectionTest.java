package io.github.runsecure.hkdfguard.integration.hashicorpvault;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.io.ByteArrayOutputStream;
import java.security.KeyStore;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class Pkcs12ProtectionTest {
    private static final String NO_MAC = "it has no MAC, so its password protects nothing that is checked";
    private static final String CLEAR_KEY = "it holds a private key in the clear (a keyBag), not encrypted under its password";
    private static final String NOT_PKCS12 = "it isn't a PKCS#12 file";

    private static final byte[] DATA = oid(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01);
    private static final byte[] SIGNED_DATA = oid(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02);
    private static final byte[] ENCRYPTED_DATA = oid(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x06);
    private static final int KEY_BAG = 1;
    private static final int SHROUDED_KEY_BAG = 2;
    private static final int SAFE_CONTENTS_BAG = 6;
    private static final byte[] MAC = tlv(0x30);

    private static byte[] join(byte[]... parts) {
        var out = new ByteArrayOutputStream();
        for (var part : parts)
            out.writeBytes(part);
        return out.toByteArray();
    }

    private static byte[] tlv(int tag, byte[]... parts) {
        var contents = join(parts);
        return join(new byte[] {(byte) tag, (byte) 0x82, (byte) (contents.length >> 8), (byte) contents.length}, contents);
    }

    // BER's indefinite length: the contents, then 00 00.
    private static byte[] indefinite(int tag, byte[]... parts) {
        return join(new byte[] {(byte) tag, (byte) 0x80}, join(parts), new byte[2]);
    }

    private static byte[] oid(int... contents) {
        var bytes = new byte[contents.length];
        for (var i = 0; i < bytes.length; i++)
            bytes[i] = (byte) contents[i];
        return tlv(0x06, bytes);
    }

    private static byte[] bag(int type, byte[] value) {
        return tlv(0x30, oid(0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, type), tlv(0xA0, value));
    }

    private static byte[] data(byte[] contents) {
        return tlv(0x30, DATA, tlv(0xA0, tlv(0x04, contents)));
    }

    private static byte[] pfx(int version, byte[] authSafe, byte[]... mac) {
        return tlv(0x30, tlv(0x02, new byte[] {(byte) version}), authSafe, join(mac));
    }

    // A PKCS#12 file, with a MAC, of one plain safe holding bags.
    private static byte[] withBags(byte[]... bags) {
        return pfx(3, data(tlv(0x30, data(tlv(0x30, bags)))), MAC);
    }

    /** {@code pfx}, a DER PKCS#12 file with a MAC, without it. */
    static byte[] withoutMac(byte[] pfx) {
        var version = next(pfx, contents(pfx, 0));
        var authSafeEnd = next(pfx, version);
        return tlv(0x30, Arrays.copyOfRange(pfx, contents(pfx, 0), authSafeEnd));
    }

    private static int contents(byte[] der, int at) {
        var length = der[at + 1] & 0xFF;
        return at + 2 + (length > 0x80 ? length - 0x80 : 0);
    }

    private static int next(byte[] der, int at) {
        var start = contents(der, at);
        var length = der[at + 1] & 0xFF;
        if (length > 0x80) {
            length = 0;
            for (var i = at + 2; i < start; i++)
                length = length << 8 | (der[i] & 0xFF);
        }
        return start + length;
    }

    @Test
    void aFileTheJdkWrites_IsProtected_AndNotWithoutItsMac() throws Exception {
        var store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        store.setEntry("secret", new KeyStore.SecretKeyEntry(new javax.crypto.spec.SecretKeySpec(new byte[16], "AES")),
                new KeyStore.PasswordProtection("pw".toCharArray()));
        var out = new ByteArrayOutputStream();
        store.store(out, "pw".toCharArray());

        assertNull(Pkcs12Protection.unprotected(out.toByteArray()));
        assertEquals(NO_MAC, Pkcs12Protection.unprotected(withoutMac(out.toByteArray())));
    }

    @Test
    void anEncryptedKeyOrSafe_IsProtected() {
        assertNull(Pkcs12Protection.unprotected(withBags(bag(SHROUDED_KEY_BAG, tlv(0x30)))));
        assertNull(Pkcs12Protection.unprotected(pfx(3, data(tlv(0x30, tlv(0x30, ENCRYPTED_DATA, tlv(0xA0, tlv(0x30))))), MAC)));
        assertNull(Pkcs12Protection.unprotected(withBags(bag(SAFE_CONTENTS_BAG, tlv(0x30, bag(SHROUDED_KEY_BAG, tlv(0x30)))))));
    }

    @Test
    void aKeyInTheClear_IsNot() {
        assertEquals(CLEAR_KEY, Pkcs12Protection.unprotected(withBags(bag(KEY_BAG, tlv(0x30)))));
        assertEquals(CLEAR_KEY, Pkcs12Protection.unprotected(withBags(bag(SHROUDED_KEY_BAG, tlv(0x30)), bag(KEY_BAG, tlv(0x30)))));
    }

    @Test
    void aKeyInTheClear_InNestedBags_IsFound_DownToALimit() {
        var nested = bag(KEY_BAG, tlv(0x30));
        for (var depth = 1; depth <= 8; depth++) {
            nested = bag(SAFE_CONTENTS_BAG, tlv(0x30, nested));
            assertEquals(CLEAR_KEY, Pkcs12Protection.unprotected(withBags(nested)));
        }
        assertEquals("its bags are nested too deeply to check", Pkcs12Protection.unprotected(withBags(bag(SAFE_CONTENTS_BAG, tlv(0x30, nested)))));
    }

    @Test
    void aKeyInTheClear_IsFound_InBersIndefiniteLengths_AndConstructedStrings() {
        var safe = tlv(0x30, bag(KEY_BAG, tlv(0x30)));
        var octets = indefinite(0x24, tlv(0x04, Arrays.copyOf(safe, 5)), tlv(0x24, tlv(0x04, Arrays.copyOfRange(safe, 5, safe.length))));
        var authenticatedSafe = indefinite(0x30, indefinite(0x30, DATA, indefinite(0xA0, octets)));
        var authSafe = indefinite(0x30, DATA, indefinite(0xA0, indefinite(0x24, tlv(0x04, authenticatedSafe))));
        var version = tlv(0x02, new byte[] {3});

        assertEquals(CLEAR_KEY, Pkcs12Protection.unprotected(indefinite(0x30, version, authSafe, MAC)));
        assertEquals(NO_MAC, Pkcs12Protection.unprotected(indefinite(0x30, version, authSafe)));
    }

    @Test
    void aFileThatIsNotVersion3_OrIsSigned_IsNot() {
        assertEquals("it isn't a version 3 PKCS#12 file", Pkcs12Protection.unprotected(pfx(1, data(tlv(0x30)), MAC)));
        assertEquals("its contents are signed with a key, not protected by a password",
                Pkcs12Protection.unprotected(pfx(3, tlv(0x30, SIGNED_DATA, tlv(0xA0, tlv(0x30))), MAC)));
    }

    @Test
    void whatIsNotPkcs12_IsNot_HoweverItIsCut() {
        assertEquals(NOT_PKCS12, Pkcs12Protection.unprotected(new byte[0]));
        assertEquals(NOT_PKCS12, Pkcs12Protection.unprotected("-----BEGIN CERTIFICATE-----".getBytes()));
        var whole = withBags(bag(SHROUDED_KEY_BAG, tlv(0x30)));
        for (var length = 0; length < whole.length; length++)
            assertEquals(NOT_PKCS12, Pkcs12Protection.unprotected(Arrays.copyOf(whole, length)));
        // Endless nesting of indefinite lengths ends at a limit, not in a stack overflow.
        var nested = new byte[200_000];
        for (var i = 0; i < nested.length; i += 2) {
            nested[i] = 0x30;
            nested[i + 1] = (byte) 0x80;
        }
        assertEquals(NOT_PKCS12, Pkcs12Protection.unprotected(nested));
    }

    @ParameterizedTest
    @ValueSource(ints = {0x84, 0x88, 0xFF})
    void aLengthPastTheFile_IsNotPkcs12(int length) {
        var pfx = new byte[200];
        Arrays.fill(pfx, (byte) 0xFF);
        pfx[0] = 0x30;
        pfx[1] = (byte) length;

        assertEquals(NOT_PKCS12, Pkcs12Protection.unprotected(pfx));
    }
}
